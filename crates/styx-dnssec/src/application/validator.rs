//! DNSSEC validator walking chains of trust from anchors to responses.

use styx_core::Clock;
use styx_proto::{Message, Name, Question, RData, ResponseCode};
use tracing::Instrument;

use crate::application::authenticator::{Authenticator, VerificationBudget, WildcardClaim};
use crate::application::denial_verifier::{denial_outcome, verify_denial_proofs, DenialProofs};
use crate::application::descent::{walk_chain_descent, DescentCache, SecureZone};
use crate::application::rrset::group_into_rrsets;
use crate::application::subject::{SectionRrset, Subject};
use crate::domain::answer_chain::{AnswerChain, ChainEnd, ChainLink};
use crate::domain::denial::DenialStrength;
use crate::domain::policy::ValidationPolicy;
use crate::domain::ports::ChainSource;
use crate::domain::trust_anchor::TrustAnchors;
use crate::domain::verdict::{ValidationOutcome, ValidationVerdict, VerdictReason};

/// Pure DNSSEC validator orchestrating chain-of-trust verification.
#[derive(Debug)]
pub struct Validator<C: Clock> {
    authenticator: Authenticator<C>,
    anchors: TrustAnchors,
}

impl<C: Clock> Validator<C> {
    /// Constructs a new [`Validator`] over the trust anchors loaded at startup.
    #[must_use]
    pub fn new(clock: C, policy: ValidationPolicy, anchors: TrustAnchors) -> Self {
        Self {
            authenticator: Authenticator::new(clock, policy),
            anchors,
        }
    }

    /// Evaluates a DNS message and returns a [`ValidationOutcome`].
    ///
    /// Runs for client traffic and its events name what the client asked, so all of them are
    /// at `debug`; a caller that wants a warning raises its own, throttled.
    pub async fn validate<S: ChainSource>(
        &self,
        message: &Message,
        chain_source: &S,
    ) -> ValidationOutcome {
        let Some(question) = message.questions.first() else {
            return ValidationOutcome::indeterminate(VerdictReason::MalformedResponse);
        };

        let span = tracing::debug_span!(
            "dnssec_validate",
            qname = %question.qname,
            qtype = %question.qtype.value(),
        );
        async {
            let outcome = self.validate_inner(message, question, chain_source).await;
            self.log_outcome(&outcome);
            outcome
        }
        .instrument(span)
        .await
    }

    fn log_outcome(&self, outcome: &ValidationOutcome) {
        tracing::debug!(
            verdict = ?outcome.verdict,
            reason = ?outcome.reason,
            failure_mode = ?self.authenticator.policy().failure_mode,
            "DNSSEC validation completed"
        );
    }

    /// Validates every link of the answer chain in the zone that signs it, then the
    /// denial at the end of a chain that dangles, and finally any authority RRsets when
    /// returning `Secure`. The weakest outcome wins.
    async fn validate_inner<S: ChainSource>(
        &self,
        message: &Message,
        question: &Question,
        chain_source: &S,
    ) -> ValidationOutcome {
        let Some(chain) = AnswerChain::follow(question, &message.answers) else {
            return ValidationOutcome::bogus(VerdictReason::MalformedResponse);
        };
        if !is_consistent(message, question, &chain) {
            return ValidationOutcome::bogus(VerdictReason::MalformedResponse);
        }

        let mut state = ValidationState {
            chain_source,
            budget: VerificationBudget::from_policy(self.authenticator.policy()),
            zone_cache: DescentCache::default(),
            denial_proofs: DenialProofs::default(),
        };
        let mut combined = ValidationOutcome::secure(VerdictReason::AnchorMatched);
        // Secure is the identity of `weakest`, so the first real outcome replaces it.
        for link in chain.links() {
            let outcome = self.verify_link(link, message, &mut state).await;
            combined = weakest(combined, outcome);
            if combined.verdict == ValidationVerdict::Bogus {
                return combined;
            }
        }
        if let ChainEnd::Dangling(target) = chain.end() {
            let absence = Subject::Absence {
                target,
                qtype: question.qtype,
            };
            let outcome = self.verify(&absence, message, &mut state).await;
            combined = weakest(combined, outcome);
        }
        if combined.verdict == ValidationVerdict::Secure {
            if let Some(outcome) = self.verify_authorities(message, &mut state).await {
                combined = weakest(combined, outcome);
            }
        }
        combined
    }

    /// Verifies one link's records, each RRset against the keys of the zone that signs
    /// it: an `ANY` answer at a zone apex mixes child-signed data with the parent-signed
    /// DS, so one signer zone per link would let the child vouch for its own DS.
    async fn verify_link<S: ChainSource>(
        &self,
        link: &ChainLink<'_>,
        message: &Message,
        state: &mut ValidationState<'_, S>,
    ) -> ValidationOutcome {
        let mut combined = ValidationOutcome::secure(VerdictReason::AnchorMatched);
        for rrset in group_into_rrsets(link.records().iter().copied()) {
            let rrset = SectionRrset::answer(link.owner(), rrset, message);
            let outcome = self.verify(&Subject::Rrset(rrset), message, state).await;
            combined = weakest(combined, outcome);
            if combined.verdict == ValidationVerdict::Bogus {
                break;
            }
        }
        combined
    }

    /// Verifies every non-RRSIG RRset of the authority section, which a `Secure` response
    /// needs (RFC 4035 §3.2.3), up to the first that is not itself `Secure`.
    async fn verify_authorities<S: ChainSource>(
        &self,
        message: &Message,
        state: &mut ValidationState<'_, S>,
    ) -> Option<ValidationOutcome> {
        let data = message
            .authorities
            .iter()
            .filter(|record| !matches!(record.rdata, RData::Rrsig(_)));
        for rrset in group_into_rrsets(data) {
            let rrset = SectionRrset::authority(rrset, message);
            let outcome = self.verify(&Subject::Rrset(rrset), message, state).await;
            if outcome.verdict != ValidationVerdict::Secure {
                return Some(outcome);
            }
        }
        None
    }

    /// Verifies `subject` in the zone the response names as its signer when that yields
    /// `Secure`, else in the one the full descent finds.
    ///
    /// The response chose that name, so no other verdict may rest on it: an Insecure or an
    /// Indeterminate accepted here would let a parent's signature hide a signed child.
    async fn verify<S: ChainSource>(
        &self,
        subject: &Subject<'_>,
        message: &Message,
        state: &mut ValidationState<'_, S>,
    ) -> ValidationOutcome {
        let search = subject.search_name();
        let mut refused = None;
        if let Some(claimed) = subject.claimed_zone(message, &self.anchors) {
            let attempt = self
                .verify_enclosing(&claimed, subject, message, state)
                .await;
            if attempt.outcome.verdict == ValidationVerdict::Secure {
                return attempt.outcome;
            }
            tracing::debug!(
                %claimed,
                %search,
                verdict = ?attempt.outcome.verdict,
                reason = ?attempt.outcome.reason,
                "claimed signer discarded, trying the full DNSSEC chain descent"
            );
            refused = Some(attempt);
        }
        let zone = match self.descend(&search, state).await {
            Ok(zone) => zone,
            Err(outcome) => return outcome,
        };
        match refused {
            Some(attempt) if attempt.zone.as_ref() == Some(&zone.zone) => {
                tracing::debug!(
                    zone = %zone.zone,
                    %search,
                    reason = ?attempt.outcome.reason,
                    "full DNSSEC chain descent ended in the refused zone, keeping its outcome"
                );
                attempt.outcome
            }
            _ => self.verify_in(&zone, subject, message, state),
        }
    }

    /// Verifies `subject` against the keys of the zone enclosing `name`.
    async fn verify_enclosing<S: ChainSource>(
        &self,
        name: &Name,
        subject: &Subject<'_>,
        message: &Message,
        state: &mut ValidationState<'_, S>,
    ) -> Attempt {
        match self.descend(name, state).await {
            Ok(zone) => Attempt {
                outcome: self.verify_in(&zone, subject, message, state),
                zone: Some(zone.zone),
            },
            Err(outcome) => Attempt {
                outcome,
                zone: None,
            },
        }
    }

    fn verify_in<S>(
        &self,
        secure: &SecureZone,
        subject: &Subject<'_>,
        message: &Message,
        state: &mut ValidationState<'_, S>,
    ) -> ValidationOutcome {
        match subject {
            Subject::Rrset(rrset) => self.verify_rrset_in(secure, rrset, message, state),
            Subject::Absence { target, qtype } => verify_denial_proofs(
                &self.authenticator,
                secure,
                target,
                *qtype,
                message,
                &mut state.denial_proofs,
                &mut state.budget,
            ),
        }
    }

    fn verify_rrset_in<S>(
        &self,
        secure: &SecureZone,
        rrset: &SectionRrset<'_>,
        message: &Message,
        state: &mut ValidationState<'_, S>,
    ) -> ValidationOutcome {
        if rrset.is_authority && state.denial_proofs.hold(&secure.zone, &rrset.rrset) {
            return ValidationOutcome::secure(VerdictReason::AnchorMatched);
        }
        let claims = match self.authenticator.authenticate_rrsets(
            rrset.rrset.records().iter().copied(),
            rrset.signatures(),
            &secure.keys,
            &mut state.budget,
        ) {
            Ok(claims) => claims,
            Err(reason) => return ValidationOutcome::bogus(reason),
        };
        if !claims.is_empty() && rrset.is_authority {
            return ValidationOutcome::bogus(VerdictReason::NoValidRrsig);
        }
        match self.verify_wildcard_claims(secure, &claims, message, state) {
            Ok(DenialStrength::Proven) => ValidationOutcome::secure(VerdictReason::AnchorMatched),
            Ok(DenialStrength::OptOut) => denial_outcome(DenialStrength::OptOut),
            Err(outcome) => outcome,
        }
    }

    /// The authenticated zone and keys enclosing `name`, memoised per validation.
    async fn descend<S: ChainSource>(
        &self,
        name: &Name,
        state: &mut ValidationState<'_, S>,
    ) -> Result<SecureZone, ValidationOutcome> {
        walk_chain_descent(
            &self.authenticator,
            name,
            state.chain_source,
            &self.anchors,
            &mut state.budget,
            &mut state.zone_cache,
        )
        .await
    }

    fn verify_wildcard_claims<S>(
        &self,
        secure: &SecureZone,
        claims: &[WildcardClaim],
        message: &Message,
        state: &mut ValidationState<'_, S>,
    ) -> Result<DenialStrength, ValidationOutcome> {
        if claims.is_empty() {
            return Ok(DenialStrength::Proven);
        }
        let proof = state.denial_proofs.authenticated(
            &self.authenticator,
            secure,
            message,
            &mut state.budget,
        )?;
        let cap = self.authenticator.policy().nsec3_max_iterations;
        let mut strength = DenialStrength::Proven;
        for claim in claims {
            let claimed = proof
                .verify_wildcard_expansion(&secure.zone, &claim.owner, claim.signature_labels, cap)
                .map_err(ValidationOutcome::from)?;
            if claimed == DenialStrength::OptOut {
                strength = DenialStrength::OptOut;
            }
        }
        Ok(strength)
    }
}

/// Per-validation mutable state threaded through chain descent and verification.
struct ValidationState<'a, S> {
    chain_source: &'a S,
    budget: VerificationBudget,
    zone_cache: DescentCache,
    denial_proofs: DenialProofs,
}

/// What one zone made of a subject; `zone` is `None` when the descent did not reach it.
struct Attempt {
    outcome: ValidationOutcome,
    zone: Option<Name>,
}

/// Whether the unsigned parts of `message` agree with its answer chain: every authority
/// record in the question's class, and data at the end of the chain only under NOERROR,
/// since an attacker can rewrite the RCODE freely.
fn is_consistent(message: &Message, question: &Question, chain: &AnswerChain<'_>) -> bool {
    let same_class = message
        .authorities
        .iter()
        .all(|record| record.rclass == question.qclass);
    let rcode_matches =
        *chain.end() != ChainEnd::Terminal || message.header.rcode == ResponseCode::NOERROR;
    same_class && rcode_matches
}

/// The weaker of two outcomes: Bogus, then Indeterminate, then Insecure, then Secure.
/// A chain is only as strong as its weakest link. On a tie the later outcome wins, so a
/// response that is nothing but a proven denial reports that proof as its reason.
fn weakest(left: ValidationOutcome, right: ValidationOutcome) -> ValidationOutcome {
    const fn rank(verdict: ValidationVerdict) -> u8 {
        match verdict {
            ValidationVerdict::Secure => 0,
            ValidationVerdict::Insecure => 1,
            ValidationVerdict::Indeterminate => 2,
            ValidationVerdict::Bogus => 3,
        }
    }
    if rank(right.verdict) >= rank(left.verdict) {
        right
    } else {
        left
    }
}
