//! One denial proof can serve many links and the authority pass of a validation. These tests
//! pin that it is verified once, and that being verified vouches for nothing else.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use styx_dnssec::{
    InMemoryChainSource, TrustAnchors, ValidationOutcome, ValidationPolicy, ValidationVerdict,
    Validator, VerdictReason,
};
use styx_proto::{Message, Name, RData, RecordType, ResourceRecord};
use support::{a_record, clock, mark_non_cuts, name, nsec, query, record, ZoneKey};

/// The root and `example.` signed under it, which holds every `x.w1.example.` to
/// `x.w8.example.`.
struct Signed {
    root: ZoneKey,
    example: ZoneKey,
    source: InMemoryChainSource,
}

impl Signed {
    fn new() -> Self {
        let root = ZoneKey::generate(&Name::root());
        let example = ZoneKey::generate(&name("example."));
        let source = InMemoryChainSource::new();
        source.insert_cut(root.apex_cut());
        source.insert_cut(example.signed_cut(&root));
        for link in 1..=8 {
            let host = name(&format!("x.w{link}.example."));
            mark_non_cuts(&source, &host, &example.zone);
        }
        Self {
            root,
            example,
            source,
        }
    }

    async fn validate_under(
        &self,
        policy: ValidationPolicy,
        message: &Message,
    ) -> ValidationOutcome {
        Validator::new(clock(), policy, TrustAnchors::new(self.root.anchor()))
            .validate(message, &self.source)
            .await
    }

    async fn validate(&self, message: &Message) -> ValidationOutcome {
        self.validate_under(ValidationPolicy::default(), message)
            .await
    }

    /// Adds `denial` to the authority section, signed.
    fn push_denial(&self, message: &mut Message, denial: ResourceRecord) {
        let signature = self.example.sign(std::slice::from_ref(&denial));
        message.authorities.extend([signature, denial]);
    }

    /// Adds the CNAME of `x.w{link}.example.` to `target`, expanded from
    /// `*.w{link}.example.`, and the NSEC that proves nothing closer exists.
    fn push_wildcard_alias(&self, message: &mut Message, link: u8, target: &Name) {
        let owner = name(&format!("x.w{link}.example."));
        let alias = record(&owner, RecordType::CNAME, RData::Cname(target.clone()));
        let signature = self.example.sign_wildcard(std::slice::from_ref(&alias), 2);
        message.answers.extend([signature, alias]);
        let denial = nsec(
            &name(&format!("w{link}.example.")),
            &name(&format!("z.w{link}.example.")),
            &[RecordType::TXT, RecordType::NSEC],
        );
        self.push_denial(message, denial);
    }
}

/// Seven wildcard aliases, each with an NSEC of its own, are 18 signatures: three down to the
/// zone's keys, seven aliases, seven NSECs and the address. Verifying the whole proof again
/// for each alias took 67, past the default budget, and ended a legitimate answer Bogus.
#[tokio::test]
async fn a_chain_of_wildcard_aliases_verifies_each_denial_once() {
    let zones = Signed::new();
    let mut message = query(&name("x.w1.example."), RecordType::A);
    for link in 1..=7u8 {
        let target = name(&format!("x.w{}.example.", link + 1));
        zones.push_wildcard_alias(&mut message, link, &target);
    }
    let address = a_record(&name("x.w8.example."), 1);
    let signature = zones.example.sign(std::slice::from_ref(&address));
    message.answers.extend([signature, address]);
    let budget_of = |max_signature_verifications: u16| ValidationPolicy {
        max_signature_verifications,
        ..ValidationPolicy::default()
    };

    assert_eq!(
        zones.validate_under(budget_of(18), &message).await,
        ValidationOutcome::secure(VerdictReason::AnchorMatched)
    );
    assert_eq!(
        zones.validate_under(budget_of(17), &message).await,
        ValidationOutcome::bogus(VerdictReason::SignatureBudgetExceeded)
    );
}

/// The authority section's verified NSEC has the owner and type of the answer, not its data.
#[tokio::test]
async fn a_verified_denial_does_not_vouch_for_an_answer_of_its_owner_and_type() {
    let zones = Signed::new();
    let target = name("w1.example.");
    let mut message = query(&name("x.w1.example."), RecordType::NSEC);
    zones.push_wildcard_alias(&mut message, 1, &target);
    message.answers.push(nsec(
        &target,
        &name("forged.example."),
        &[RecordType::A, RecordType::NSEC],
    ));

    let outcome = zones.validate(&message).await;

    assert_eq!(
        outcome,
        ValidationOutcome::bogus(VerdictReason::NoValidRrsig)
    );
}

/// Nor for another RRset beside it: that one still has to verify by itself.
#[tokio::test]
async fn a_verified_denial_does_not_vouch_for_the_rest_of_the_authority_section() {
    let zones = Signed::new();
    let address = a_record(&name("example."), 1);
    let mut message = query(&name("x.w1.example."), RecordType::A);
    zones.push_wildcard_alias(&mut message, 1, &name("example."));
    let signature = zones.example.sign(std::slice::from_ref(&address));
    message.answers.extend([signature, address]);
    assert_eq!(
        zones.validate(&message).await.verdict,
        ValidationVerdict::Secure
    );

    message.authorities.push(record(
        &name("w1.example."),
        RecordType::NS,
        RData::Ns(name("ns.forged.example.")),
    ));

    assert_eq!(
        zones.validate(&message).await,
        ValidationOutcome::bogus(VerdictReason::NoValidRrsig)
    );
}
