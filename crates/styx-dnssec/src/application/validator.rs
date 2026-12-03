//! DNSSEC validator walking chains of trust from anchors to responses.

use styx_core::Clock;
use styx_proto::{Message, Name, Question, RData, RecordType, ResourceRecord, ResponseCode};
use tracing::Instrument;

use crate::application::authenticator::{
    group_into_rrsets, Authenticator, VerificationBudget, WildcardClaim,
};
use crate::application::claimed_signer::claimed_signer;
use crate::application::denial_verifier::{
    authenticated_denial_proof, denial_outcome, verify_denial_proofs,
};
use crate::application::descent::{
    signer_search_name, walk_chain_descent, DescentCache, SecureZone,
};
use crate::domain::answer_chain::{AnswerChain, ChainEnd, ChainLink};
use crate::domain::denial::DenialStrength;
use crate::domain::node_types::OwnerTypes;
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
    /// Runs on every upstream answer and its events name what the client asked, so all of
    /// them are at `debug`; a caller that wants a warning raises its own, throttled.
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

        let mut budget = VerificationBudget::from_policy(self.authenticator.policy());
        let mut zone_cache = DescentCache::default();
        let mut combined = ValidationOutcome::secure(VerdictReason::AnchorMatched);
        // Secure is the identity of `weakest`, so the first real outcome replaces it.
        for link in chain.links() {
            let outcome = self
                .verify_link(link, message, chain_source, &mut budget, &mut zone_cache)
                .await;
            combined = weakest(combined, outcome);
            if combined.verdict == ValidationVerdict::Bogus {
                return combined;
            }
        }
        if let ChainEnd::Dangling(target) = chain.end() {
            let outcome = self
                .verify_absence(
                    target,
                    question.qtype,
                    message,
                    chain_source,
                    &mut budget,
                    &mut zone_cache,
                )
                .await;
            combined = weakest(combined, outcome);
        }
        if combined.verdict == ValidationVerdict::Secure {
            if let Err(outcome) = self
                .validate_authorities(message, chain_source, &mut budget, &mut zone_cache)
                .await
            {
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
        chain_source: &S,
        budget: &mut VerificationBudget,
        zone_cache: &mut DescentCache,
    ) -> ValidationOutcome {
        let mut combined = ValidationOutcome::secure(VerdictReason::AnchorMatched);
        for rrset in group_into_rrsets(link.records().iter().copied()) {
            let outcome = self
                .verify_rrset(
                    link.owner(),
                    &rrset,
                    message,
                    chain_source,
                    budget,
                    zone_cache,
                )
                .await;
            combined = weakest(combined, outcome);
            if combined.verdict == ValidationVerdict::Bogus {
                break;
            }
        }
        combined
    }

    /// Verifies one answer RRset against the keys of the zone that signs it: the one its
    /// RRSIG names when that verifies, else the one found by the full descent.
    async fn verify_rrset<S: ChainSource>(
        &self,
        owner: &Name,
        rrset: &[&ResourceRecord],
        message: &Message,
        chain_source: &S,
        budget: &mut VerificationBudget,
        zone_cache: &mut DescentCache,
    ) -> ValidationOutcome {
        let rtype = rrset.first().map_or(RecordType::ANY, |record| record.rtype);
        let search = signer_search_name(owner, rtype);
        let claimed = claimed_signer(&message.answers, &search, |signed, covered| {
            signed == owner && covered == rtype
        });
        let mut outcome = ValidationOutcome::bogus(VerdictReason::NoValidRrsig);
        for zone in claimed.into_iter().chain([search]) {
            outcome = self
                .verify_rrset_within(&zone, rrset, message, chain_source, budget, zone_cache)
                .await;
            if outcome.verdict != ValidationVerdict::Bogus {
                break;
            }
        }
        outcome
    }

    /// Verifies one answer RRset against the keys of the zone enclosing `search`.
    async fn verify_rrset_within<S: ChainSource>(
        &self,
        search: &Name,
        rrset: &[&ResourceRecord],
        message: &Message,
        chain_source: &S,
        budget: &mut VerificationBudget,
        zone_cache: &mut DescentCache,
    ) -> ValidationOutcome {
        let secure = match self.descend(search, chain_source, budget, zone_cache).await {
            Ok(secure) => secure,
            Err(outcome) => return outcome,
        };
        let signatures = message
            .answers
            .iter()
            .filter(|record| matches!(record.rdata, RData::Rrsig(_)));
        let claims = match self.authenticator.authenticate_rrsets(
            rrset.iter().copied(),
            signatures,
            &secure.keys,
            budget,
        ) {
            Ok(claims) => claims,
            Err(reason) => return ValidationOutcome::bogus(reason),
        };
        match self.verify_wildcard_claims(&secure.zone, &claims, message, &secure.keys, budget) {
            Ok(DenialStrength::Proven) => ValidationOutcome::secure(VerdictReason::AnchorMatched),
            Ok(DenialStrength::OptOut) => denial_outcome(DenialStrength::OptOut),
            Err(outcome) => outcome,
        }
    }

    /// Verifies that `target` holds no `qtype` data: the denial the response carries,
    /// checked in the zone its RRSIGs name when that proves it, else in the zone the full
    /// descent finds. A parent's NSEC or NSEC3 proves nothing below a delegation
    /// (RFC 6840 §4.1), so stopping at the parent cannot deny a child's names.
    async fn verify_absence<S: ChainSource>(
        &self,
        target: &Name,
        qtype: RecordType,
        message: &Message,
        chain_source: &S,
        budget: &mut VerificationBudget,
        zone_cache: &mut DescentCache,
    ) -> ValidationOutcome {
        let search = signer_search_name(target, qtype);
        let claimed = claimed_signer(&message.authorities, &search, |_, covered| {
            matches!(covered, RecordType::NSEC | RecordType::NSEC3)
        });
        let mut outcome = ValidationOutcome::bogus(VerdictReason::DenialProofIncomplete);
        for zone in claimed.into_iter().chain([search]) {
            outcome = match self.descend(&zone, chain_source, budget, zone_cache).await {
                Ok(secure) => verify_denial_proofs(
                    &self.authenticator,
                    &secure.zone,
                    target,
                    qtype,
                    message,
                    &secure.keys,
                    budget,
                ),
                Err(outcome) => outcome,
            };
            if outcome.verdict != ValidationVerdict::Bogus {
                break;
            }
        }
        outcome
    }

    /// Authenticates every non-RRSIG RRset in `message.authorities` before returning
    /// `Secure` (RFC 4035 §3.2.3).
    async fn validate_authorities<S: ChainSource>(
        &self,
        message: &Message,
        chain_source: &S,
        budget: &mut VerificationBudget,
        zone_cache: &mut DescentCache,
    ) -> Result<(), ValidationOutcome> {
        let data = message
            .authorities
            .iter()
            .filter(|record| !matches!(record.rdata, RData::Rrsig(_)));
        let rrsets = group_into_rrsets(data);
        if rrsets.is_empty() {
            return Ok(());
        }
        let signatures: Vec<&ResourceRecord> = message
            .authorities
            .iter()
            .filter(|record| matches!(record.rdata, RData::Rrsig(_)))
            .collect();
        for rrset in rrsets {
            let Some(search) = authority_signer_search_name(&rrset) else {
                continue;
            };
            self.verify_authority(
                &rrset,
                search,
                &signatures,
                chain_source,
                budget,
                zone_cache,
            )
            .await?;
        }
        Ok(())
    }

    /// Verifies one authority RRset, in the zone its RRSIG names or in the one enclosing
    /// `search`, as [`Self::verify_rrset`] does for an answer.
    async fn verify_authority<S: ChainSource>(
        &self,
        rrset: &[&ResourceRecord],
        search: Name,
        signatures: &[&ResourceRecord],
        chain_source: &S,
        budget: &mut VerificationBudget,
        zone_cache: &mut DescentCache,
    ) -> Result<(), ValidationOutcome> {
        let claimed = claimed_signer(signatures.iter().copied(), &search, |signed, covered| {
            rrset
                .first()
                .is_some_and(|first| *signed == first.owner && covered == first.rtype)
        });
        let mut verified = Ok(());
        for zone in claimed.into_iter().chain([search]) {
            verified = match self.descend(&zone, chain_source, budget, zone_cache).await {
                Ok(secure) => self
                    .authenticator
                    .authenticate_unexpanded(
                        rrset.iter().copied(),
                        signatures.iter().copied(),
                        &secure.keys,
                        budget,
                    )
                    .map_err(ValidationOutcome::bogus),
                Err(outcome) => Err(outcome),
            };
            if !matches!(&verified, Err(outcome) if outcome.verdict == ValidationVerdict::Bogus) {
                break;
            }
        }
        verified
    }

    /// The authenticated zone and keys enclosing `name`, memoised per validation.
    async fn descend<S: ChainSource>(
        &self,
        name: &Name,
        chain_source: &S,
        budget: &mut VerificationBudget,
        zone_cache: &mut DescentCache,
    ) -> Result<SecureZone, ValidationOutcome> {
        walk_chain_descent(
            &self.authenticator,
            name,
            chain_source,
            &self.anchors,
            budget,
            zone_cache,
        )
        .await
    }

    fn verify_wildcard_claims(
        &self,
        zone: &Name,
        claims: &[WildcardClaim],
        message: &Message,
        dnskeys: &[ResourceRecord],
        budget: &mut VerificationBudget,
    ) -> Result<DenialStrength, ValidationOutcome> {
        if claims.is_empty() {
            return Ok(DenialStrength::Proven);
        }
        let proof =
            authenticated_denial_proof(&self.authenticator, zone, message, dnskeys, budget)?;
        let cap = self.authenticator.policy().nsec3_max_iterations;
        let mut strength = DenialStrength::Proven;
        for claim in claims {
            let claimed = proof
                .verify_wildcard_expansion(zone, &claim.owner, claim.signature_labels, cap)
                .map_err(ValidationOutcome::from)?;
            if claimed == DenialStrength::OptOut {
                strength = DenialStrength::OptOut;
            }
        }
        Ok(strength)
    }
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

/// Returns the name whose zone signs an authority RRset: NSEC3 records belong to their
/// parent zone (RFC 5155 §3), and NSEC records at a delegation point (NS without SOA)
/// are parent-side (RFC 4035 §2.3).
fn authority_signer_search_name(rrset: &[&ResourceRecord]) -> Option<Name> {
    let first = rrset.first()?;
    if first.rtype == RecordType::NSEC3 {
        return Some(first.owner.parent().unwrap_or_else(|| first.owner.clone()));
    }
    if first.rtype == RecordType::NSEC {
        let is_delegation = rrset.iter().any(|record| {
            matches!(
                record.rdata,
                RData::Nsec(ref nsec) if OwnerTypes::new(&record.owner, nsec.types()).is_delegation()
            )
        });
        if is_delegation {
            return Some(first.owner.parent().unwrap_or_else(|| first.owner.clone()));
        }
    }
    Some(signer_search_name(&first.owner, first.rtype))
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
