//! The descent stops at the zone a response's RRSIGs name, and falls back to the full one
//! unless that ends Secure. These tests pin what the shortcut saves and what it must not let
//! through.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Mutex;

use styx_dnssec::{
    ChainSource, ChainSourceError, InMemoryChainSource, TrustAnchors, ValidationOutcome,
    ValidationPolicy, ValidationVerdict, Validator, VerdictReason, ZoneCutMaterial,
};
use styx_proto::{CharacterString, Message, Name, RData, RecordType, ResponseCode, TxtRdata};
use support::{
    a_record, clock, mark_non_cuts, name, nsec, nsec3_chain, query, record, unsigned_cut, ZoneKey,
};

/// Records every name the validator asked about.
struct RecordingSource {
    inner: InMemoryChainSource,
    asked: Mutex<Vec<Name>>,
}

impl ChainSource for RecordingSource {
    async fn material_for(&self, zone: &Name) -> Result<ZoneCutMaterial, ChainSourceError> {
        self.asked.lock().expect("asked lock").push(zone.clone());
        self.inner.material_for(zone).await
    }
}

/// The root and `example.` signed under it.
struct Signed {
    root: ZoneKey,
    example: ZoneKey,
    source: RecordingSource,
}

impl Signed {
    fn new() -> Self {
        let root = ZoneKey::generate(&Name::root());
        let example = ZoneKey::generate(&name("example."));
        let inner = InMemoryChainSource::new();
        inner.insert_cut(root.apex_cut());
        inner.insert_cut(example.signed_cut(&root));
        Self {
            root,
            example,
            source: RecordingSource {
                inner,
                asked: Mutex::new(Vec::new()),
            },
        }
    }

    async fn validate(&self, message: &Message) -> ValidationOutcome {
        self.validate_under(ValidationPolicy::default(), message)
            .await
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

    fn asked(&self) -> Vec<Name> {
        self.source.asked.lock().expect("asked lock").clone()
    }
}

/// The Opt-Out NSEC3 chain `zone` had when nothing but its apex existed.
fn push_opt_out_chain(message: &mut Message, zone: &ZoneKey) {
    let nodes = nsec3_chain::opt_out(vec![nsec3_chain::node(
        &zone.zone.to_string(),
        nsec3_chain::APEX_TYPES,
    )]);
    for denial in nsec3_chain::chain(&zone.zone, &nodes) {
        message
            .authorities
            .push(zone.sign(std::slice::from_ref(&denial)));
        message.authorities.push(denial);
    }
}

/// A client can make up a name as deep as it likes; what it costs is the chain to the
/// signer, not one question per label.
#[tokio::test]
async fn a_deep_signed_name_costs_the_chain_to_its_signer_only() {
    let zones = Signed::new();
    let deep = name("a.b.c.d.e.f.example.");
    let answer = a_record(&deep, 1);
    let mut message = query(&deep, RecordType::A);
    message
        .answers
        .push(zones.example.sign(std::slice::from_ref(&answer)));
    message.answers.push(answer);

    let outcome = zones.validate(&message).await;

    assert_eq!(outcome.verdict, ValidationVerdict::Secure);
    assert_eq!(zones.asked(), vec![Name::root(), name("example.")]);
}

#[tokio::test]
async fn a_deep_denied_name_costs_the_chain_to_its_signer_only() {
    let zones = Signed::new();
    let denial = nsec(
        &name("example."),
        &name("example."),
        &[RecordType::NS, RecordType::SOA, RecordType::NSEC],
    );
    let mut message = query(&name("a.b.c.d.e.f.example."), RecordType::A);
    message.header.rcode = ResponseCode::NXDOMAIN;
    message
        .authorities
        .push(zones.example.sign(std::slice::from_ref(&denial)));
    message.authorities.push(denial);

    let outcome = zones.validate(&message).await;

    assert_eq!(
        outcome,
        ValidationOutcome::secure(VerdictReason::ProvenDenialOfExistence)
    );
    assert_eq!(zones.asked(), vec![Name::root(), name("example.")]);
}

/// `example.`'s NSEC at the delegation to `sub.example.` sorts before every name below it,
/// so it covers them, but it proves nothing there (RFC 6840 §4.1): replayed with the parent
/// as the signer, it must not deny a name of the signed child.
#[tokio::test]
async fn a_parents_delegation_nsec_does_not_deny_a_name_in_the_signed_child() {
    let zones = Signed::new();
    let sub = ZoneKey::generate(&name("sub.example."));
    zones
        .source
        .inner
        .insert_cut(sub.signed_cut(&zones.example));
    let target = name("www.sub.example.");
    zones.source.inner.record_not_a_cut(target.clone());
    let at_delegation = nsec(
        &name("sub.example."),
        &name("example."),
        &[RecordType::NS, RecordType::DS, RecordType::NSEC],
    );
    let at_apex = nsec(
        &name("example."),
        &name("sub.example."),
        &[RecordType::NS, RecordType::SOA, RecordType::NSEC],
    );
    for rcode in [ResponseCode::NXDOMAIN, ResponseCode::NOERROR] {
        let mut message = query(&target, RecordType::A);
        message.header.rcode = rcode;
        for denial in [&at_delegation, &at_apex] {
            message
                .authorities
                .push(zones.example.sign(std::slice::from_ref(denial)));
            message.authorities.push(denial.clone());
        }

        let outcome = zones.validate(&message).await;

        assert_eq!(outcome.verdict, ValidationVerdict::Bogus, "{rcode:?}");
    }
}

/// A zone moved out from under its parent's signatures may still publish them. The claim
/// fails, and the full descent then finds the unsigned delegation: Insecure, not Bogus.
#[tokio::test]
async fn a_claim_that_fails_falls_back_to_the_unsigned_delegation_below_it() {
    let zones = Signed::new();
    let unsigned = name("unsigned.example.");
    zones
        .source
        .inner
        .insert_cut(unsigned_cut(&zones.example, &unsigned));
    let host = name("www.unsigned.example.");
    let signature_over_old_data = zones.example.sign(&[a_record(&host, 1)]);
    let mut message = query(&host, RecordType::A);
    message.answers.push(signature_over_old_data);
    message.answers.push(a_record(&host, 2));

    let outcome = zones.validate(&message).await;

    assert_eq!(
        outcome,
        ValidationOutcome::insecure(VerdictReason::ProvenUnsignedDelegation)
    );
}

/// A forged answer naming an ancestor as its signer gains nothing by it.
#[tokio::test]
async fn a_forged_answer_claiming_an_ancestor_signer_is_bogus() {
    let zones = Signed::new();
    let host = name("www.example.");
    mark_non_cuts(&zones.source.inner, &host, &name("example."));
    let forger = ZoneKey::generate(&Name::root());
    let answer = a_record(&host, 9);
    let mut message = query(&host, RecordType::A);
    message
        .answers
        .push(forger.sign(std::slice::from_ref(&answer)));
    message.answers.push(answer);

    let outcome = zones.validate(&message).await;

    assert_eq!(outcome.verdict, ValidationVerdict::Bogus);
}

/// An authority RRset can also stop the descent at the signer its RRSIG names.
#[tokio::test]
async fn an_authority_rrset_is_accepted_through_its_claimed_signer() {
    let zones = Signed::new();
    let answer = a_record(&name("www.example."), 1);
    let authority = record(
        &name("ns.a.b.c.example."),
        RecordType::NS,
        RData::Ns(name("ns1.example.")),
    );
    let mut message = query(&name("www.example."), RecordType::A);
    message
        .answers
        .push(zones.example.sign(std::slice::from_ref(&answer)));
    message.answers.push(answer);
    message
        .authorities
        .push(zones.example.sign(std::slice::from_ref(&authority)));
    message.authorities.push(authority);

    let outcome = zones.validate(&message).await;

    assert_eq!(outcome.verdict, ValidationVerdict::Secure);
    assert_eq!(zones.asked(), vec![Name::root(), name("example.")]);
}

/// When an authority RRset's claimed signer fails to verify, the full descent takes over.
#[tokio::test]
async fn an_authority_rrset_whose_claim_fails_falls_back_to_the_full_descent() {
    let zones = Signed::new();
    let unsigned = name("unsigned.example.");
    zones
        .source
        .inner
        .insert_cut(unsigned_cut(&zones.example, &unsigned));
    let answer = a_record(&name("www.example."), 1);
    let authority = record(
        &name("ns.unsigned.example."),
        RecordType::NS,
        RData::Ns(name("ns1.unsigned.example.")),
    );
    let stale_authority = record(
        &name("ns.unsigned.example."),
        RecordType::NS,
        RData::Ns(name("ns2.unsigned.example.")),
    );
    let mut message = query(&name("www.example."), RecordType::A);
    message
        .answers
        .push(zones.example.sign(std::slice::from_ref(&answer)));
    message.answers.push(answer);
    message
        .authorities
        .push(zones.example.sign(std::slice::from_ref(&stale_authority)));
    message.authorities.push(authority);

    let outcome = zones.validate(&message).await;

    assert_eq!(
        outcome,
        ValidationOutcome::insecure(VerdictReason::ProvenUnsignedDelegation)
    );
    assert!(zones.asked().contains(&unsigned));
}

/// When a denial's claimed signer fails to verify, the full descent finds the real zone.
#[tokio::test]
async fn a_denial_whose_claim_fails_falls_back_to_the_full_descent() {
    let zones = Signed::new();
    let unsigned = name("unsigned.example.");
    zones
        .source
        .inner
        .insert_cut(unsigned_cut(&zones.example, &unsigned));
    let forger = ZoneKey::generate(&name("example."));
    let denial = nsec(
        &name("example."),
        &name("example."),
        &[RecordType::NS, RecordType::SOA, RecordType::NSEC],
    );
    let mut message = query(&name("www.unsigned.example."), RecordType::A);
    message.header.rcode = ResponseCode::NXDOMAIN;
    message
        .authorities
        .push(forger.sign(std::slice::from_ref(&denial)));
    message.authorities.push(denial);

    let outcome = zones.validate(&message).await;

    assert_eq!(
        outcome,
        ValidationOutcome::insecure(VerdictReason::ProvenUnsignedDelegation)
    );
    assert!(zones.asked().contains(&unsigned));
}

/// ADR 0031 deliberately accepts parent-signed data below a real signed cut, while a
/// parent claim whose signature does not verify falls through to the child and ends Bogus.
#[tokio::test]
async fn a_parent_signed_answer_below_a_signed_cut_is_secure_and_bogus_if_unverified() {
    let zones = Signed::new();
    let sub = ZoneKey::generate(&name("sub.example."));
    zones
        .source
        .inner
        .insert_cut(sub.signed_cut(&zones.example));
    let host = name("www.sub.example.");
    zones.source.inner.record_not_a_cut(host.clone());
    let answer = a_record(&host, 7);

    let mut parent_signed = query(&host, RecordType::A);
    parent_signed
        .answers
        .push(zones.example.sign(std::slice::from_ref(&answer)));
    parent_signed.answers.push(answer.clone());
    let accepted = zones.validate(&parent_signed).await;
    assert_eq!(accepted.verdict, ValidationVerdict::Secure);
    assert_eq!(zones.asked(), vec![Name::root(), name("example.")]);

    let forger = ZoneKey::generate(&name("example."));
    let mut forged_parent = query(&host, RecordType::A);
    forged_parent
        .answers
        .push(forger.sign(std::slice::from_ref(&answer)));
    forged_parent.answers.push(answer);
    let rejected = zones.validate(&forged_parent).await;
    assert_eq!(rejected.verdict, ValidationVerdict::Bogus);
    assert!(zones.asked().contains(&name("sub.example.")));
}

/// A parent NSEC signed before the parent delegated the child, and spanning it, verifies
/// until it expires: the replay window ADR 0031 accepts for denials.
#[tokio::test]
async fn a_pre_delegation_nsec_spanning_a_signed_child_denies_its_names() {
    let zones = Signed::new();
    let sub = ZoneKey::generate(&name("sub.example."));
    zones
        .source
        .inner
        .insert_cut(sub.signed_cut(&zones.example));
    let spanning = nsec(
        &name("example."),
        &name("zzz.example."),
        &[RecordType::NS, RecordType::SOA, RecordType::NSEC],
    );
    let mut message = query(&name("www.sub.example."), RecordType::A);
    message.header.rcode = ResponseCode::NXDOMAIN;
    message
        .authorities
        .push(zones.example.sign(std::slice::from_ref(&spanning)));
    message.authorities.push(spanning);

    let outcome = zones.validate(&message).await;

    assert_eq!(
        outcome,
        ValidationOutcome::secure(VerdictReason::ProvenDenialOfExistence)
    );
    assert_eq!(zones.asked(), vec![Name::root(), name("example.")]);
}

/// The same replay with an Opt-Out NSEC3 proves only Insecure in the parent, which is not
/// enough to stop there: the full descent finds the signed child, and nothing it signed.
#[tokio::test]
async fn a_pre_delegation_opt_out_nsec3_does_not_make_a_signed_child_insecure() {
    let zones = Signed::new();
    let sub = ZoneKey::generate(&name("sub.example."));
    zones
        .source
        .inner
        .insert_cut(sub.signed_cut(&zones.example));
    let target = name("www.sub.example.");
    zones.source.inner.record_not_a_cut(target.clone());
    let mut message = query(&target, RecordType::A);
    message.header.rcode = ResponseCode::NXDOMAIN;
    push_opt_out_chain(&mut message, &zones.example);

    let outcome = zones.validate(&message).await;

    assert_eq!(outcome.verdict, ValidationVerdict::Bogus);
    assert!(zones.asked().contains(&sub.zone));
}

/// The answer counterpart: a wildcard the parent signed before it delegated the child, with
/// the Opt-Out chain of that time, is Insecure in the parent. Were that accepted, a signed
/// child's name would be served under `HardFail` with data the child never signed.
#[tokio::test]
async fn a_pre_delegation_opt_out_wildcard_does_not_make_a_signed_childs_answer_insecure() {
    let zones = Signed::new();
    let sub = ZoneKey::generate(&name("sub.example."));
    zones
        .source
        .inner
        .insert_cut(sub.signed_cut(&zones.example));
    let host = name("www.sub.example.");
    zones.source.inner.record_not_a_cut(host.clone());
    let answer = a_record(&host, 7);
    let mut message = query(&host, RecordType::A);
    message.answers.push(
        zones
            .example
            .sign_wildcard(std::slice::from_ref(&answer), 1),
    );
    message.answers.push(answer);
    push_opt_out_chain(&mut message, &zones.example);

    let outcome = zones.validate(&message).await;

    assert_eq!(outcome.verdict, ValidationVerdict::Bogus);
    assert!(zones.asked().contains(&sub.zone));
}

/// The full descent often ends in the very zone the claim named. The bad signature is not
/// verified there a second time: that would spend two failures of the budget on one record.
#[tokio::test]
async fn a_claim_refused_in_the_zone_the_full_descent_finds_is_not_verified_twice() {
    let zones = Signed::new();
    let host = name("www.example.");
    mark_non_cuts(&zones.source.inner, &host, &name("example."));
    let signature_over_other_data = zones.example.sign(&[a_record(&host, 1)]);
    let mut message = query(&host, RecordType::A);
    message.answers.push(signature_over_other_data);
    message.answers.push(a_record(&host, 2));
    let one_failure = ValidationPolicy {
        max_signature_failures: 1,
        ..ValidationPolicy::default()
    };

    let outcome = zones.validate_under(one_failure, &message).await;

    assert_eq!(
        outcome,
        ValidationOutcome::bogus(VerdictReason::NoValidRrsig)
    );
    assert!(zones.asked().contains(&host));
}

/// Nothing is known about the zone the response names, so nothing is accepted through it. The
/// full descent meets the same gap, and does not ask the source about it again.
#[tokio::test]
async fn a_claimed_signer_without_material_leaves_the_answer_indeterminate() {
    let root = ZoneKey::generate(&Name::root());
    let inner = InMemoryChainSource::new();
    inner.insert_cut(root.apex_cut());
    let zones = Signed {
        root,
        example: ZoneKey::generate(&name("example.")),
        source: RecordingSource {
            inner,
            asked: Mutex::new(Vec::new()),
        },
    };
    let host = name("www.example.");
    let answer = a_record(&host, 1);
    let mut message = query(&host, RecordType::A);
    message
        .answers
        .push(zones.example.sign(std::slice::from_ref(&answer)));
    message.answers.push(answer);

    let outcome = zones.validate(&message).await;

    assert_eq!(
        outcome,
        ValidationOutcome::indeterminate(VerdictReason::ChainMaterialUnavailable)
    );
    assert_eq!(zones.asked(), vec![Name::root(), name("example.")]);
}

/// The claim and the full descent draw on one budget. A response that names a signer to burn
/// it on must not be given a second one for the zone below.
#[tokio::test]
async fn a_claim_that_exhausts_the_budget_leaves_none_for_the_full_descent() {
    const CHAIN_TO_EXAMPLE: u16 = 3;
    let zones = Signed::new();
    let sub = ZoneKey::generate(&name("sub.example."));
    zones
        .source
        .inner
        .insert_cut(sub.signed_cut(&zones.example));
    let host = name("www.sub.example.");
    zones.source.inner.record_not_a_cut(host.clone());
    let mut message = query(&host, RecordType::A);
    for other_data in [1, 2] {
        let signature = zones.example.sign(&[a_record(&host, other_data)]);
        message.answers.push(signature);
    }
    message.answers.push(a_record(&host, 3));
    let one_beyond_the_chain = ValidationPolicy {
        max_signature_verifications: CHAIN_TO_EXAMPLE + 1,
        ..ValidationPolicy::default()
    };

    let outcome = zones.validate_under(one_beyond_the_chain, &message).await;

    assert_eq!(
        outcome,
        ValidationOutcome::bogus(VerdictReason::SignatureBudgetExceeded)
    );
    assert!(zones.asked().contains(&sub.zone));
}

/// A wildcard proves what it expands to in an answer, never in the authority section: there a
/// server puts data at its own owner. The NSEC beside it is the one that would let an answer
/// through.
#[tokio::test]
async fn a_wildcard_expansion_in_the_authority_section_is_bogus() {
    let zones = Signed::new();
    let answer = a_record(&name("www.example."), 1);
    let expanded_owner = name("x.example.");
    zones.source.inner.record_not_a_cut(expanded_owner.clone());
    let expanded = record(
        &expanded_owner,
        RecordType::TXT,
        RData::Txt(TxtRdata::new(vec![CharacterString::new(b"moved".to_vec())])),
    );
    let covering = nsec(
        &name("example."),
        &name("z.example."),
        &[RecordType::NS, RecordType::SOA, RecordType::NSEC],
    );
    let mut message = query(&name("www.example."), RecordType::A);
    message
        .answers
        .push(zones.example.sign(std::slice::from_ref(&answer)));
    message.answers.push(answer);
    message.authorities.push(
        zones
            .example
            .sign_wildcard(std::slice::from_ref(&expanded), 1),
    );
    message.authorities.push(expanded);
    message
        .authorities
        .push(zones.example.sign(std::slice::from_ref(&covering)));
    message.authorities.push(covering);

    let outcome = zones.validate(&message).await;

    assert_eq!(
        outcome,
        ValidationOutcome::bogus(VerdictReason::NoValidRrsig)
    );
}
