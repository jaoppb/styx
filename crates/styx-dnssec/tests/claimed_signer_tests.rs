//! The descent stops at the zone a response's RRSIGs name, and falls back to the full one
//! unless that ends Secure. These tests pin what the shortcut saves and what it must not let
//! through.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Mutex;

use styx_core::test_util::TestClock;
use styx_dnssec::domain::denial::DenialProof;
use styx_dnssec::{
    ChainSource, ChainSourceError, Delegation, FailureMode, InMemoryChainSource, TrustAnchors,
    ValidationOutcome, ValidationPolicy, ValidationVerdict, Validator, VerdictReason,
    ZoneCutMaterial,
};
use styx_proto::{Message, Name, RData, RecordType, ResponseCode};
use support::{a_record, clock, mark_non_cuts, name, nsec, nsec3_chain, query, record, ZoneKey};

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
        Validator::new(
            clock(),
            ValidationPolicy::default(),
            TrustAnchors::new(self.root.anchor()),
        )
        .validate(message, &self.source)
        .await
    }

    fn asked(&self) -> Vec<Name> {
        self.source.asked.lock().expect("asked lock").clone()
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

fn unsigned_cut(parent: &ZoneKey, child: &Name) -> ZoneCutMaterial {
    let no_ds = nsec(child, &parent.zone, &[RecordType::NS, RecordType::NSEC]);
    ZoneCutMaterial::new(
        child.clone(),
        Delegation::Unsigned {
            ds_denial: DenialProof::from_records(&[&no_ds]).unwrap(),
            signatures: vec![parent.sign(std::slice::from_ref(&no_ds))],
        },
    )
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

/// Forging an RRSIG naming a signer above an island trust anchor must not short-circuit
/// to `NoPathToAnchor` and bypass `HardFail`: all three paths fall through to the anchor.
#[tokio::test]
async fn a_forged_signer_above_an_island_anchor_is_bogus_under_hard_fail() {
    let corp = ZoneKey::generate(&name("corp.example."));
    let source = InMemoryChainSource::new();
    source.insert_cut(corp.apex_cut());
    let host = name("www.corp.example.");
    let ns_owner = name("ns.corp.example.");
    source.record_not_a_cut(host.clone());
    source.record_not_a_cut(ns_owner.clone());
    let validator = Validator::new(
        clock(),
        ValidationPolicy {
            failure_mode: FailureMode::HardFail,
            ..ValidationPolicy::default()
        },
        TrustAnchors::new(corp.anchor()),
    );
    let forged_parent = ZoneKey::generate(&name("example."));

    // Answer RRset claiming signer above island anchor.
    let answer = a_record(&host, 9);
    let mut forged_answer = query(&host, RecordType::A);
    forged_answer
        .answers
        .push(forged_parent.sign(std::slice::from_ref(&answer)));
    forged_answer.answers.push(answer.clone());
    let answer_outcome = validator.validate(&forged_answer, &source).await;
    assert_eq!(answer_outcome.verdict, ValidationVerdict::Bogus);
    assert!(answer_outcome.refuses_under(FailureMode::HardFail));
    answer_outcome.apply_to_message(&mut forged_answer, FailureMode::HardFail);
    assert_eq!(forged_answer.header.rcode, ResponseCode::SERVFAIL);

    // Denial claiming signer above island anchor.
    let denial = nsec(
        &name("example."),
        &name("example."),
        &[RecordType::NS, RecordType::SOA, RecordType::NSEC],
    );
    let mut forged_denial = query(&host, RecordType::A);
    forged_denial.header.rcode = ResponseCode::NXDOMAIN;
    forged_denial
        .authorities
        .push(forged_parent.sign(std::slice::from_ref(&denial)));
    forged_denial.authorities.push(denial);
    let denial_outcome = validator.validate(&forged_denial, &source).await;
    assert_eq!(denial_outcome.verdict, ValidationVerdict::Bogus);
    assert!(denial_outcome.refuses_under(FailureMode::HardFail));

    // Authority RRset claiming signer above island anchor.
    let authority = record(
        &ns_owner,
        RecordType::NS,
        RData::Ns(name("ns1.corp.example.")),
    );
    let mut forged_authority = query(&host, RecordType::A);
    forged_authority
        .answers
        .push(corp.sign(std::slice::from_ref(&answer)));
    forged_authority.answers.push(answer);
    forged_authority
        .authorities
        .push(forged_parent.sign(std::slice::from_ref(&authority)));
    forged_authority.authorities.push(authority);
    let authority_outcome = validator.validate(&forged_authority, &source).await;
    assert_eq!(authority_outcome.verdict, ValidationVerdict::Bogus);
    assert!(authority_outcome.refuses_under(FailureMode::HardFail));
}

/// The root and an island anchor at `corp.example.`, with nothing below either.
struct Island {
    root: ZoneKey,
    corp: ZoneKey,
    source: InMemoryChainSource,
}

const ISLAND_HOST: &str = "www.corp.example.";
const ISLAND_NS_OWNER: &str = "ns.corp.example.";

impl Island {
    fn new() -> Self {
        let root = ZoneKey::generate(&Name::root());
        let corp = ZoneKey::generate(&name("corp.example."));
        let source = InMemoryChainSource::new();
        source.insert_cut(root.apex_cut());
        source.insert_cut(corp.apex_cut());
        source.record_not_a_cut(name(ISLAND_HOST));
        source.record_not_a_cut(name(ISLAND_NS_OWNER));
        Self { root, corp, source }
    }

    /// Validates the three places a response can claim a signer, each claiming `parent`: a
    /// denial of the island's host, a wildcard answer for it, and an authority RRset beside
    /// an answer the island did sign.
    async fn assert_rejects_claims_of(&self, parent: &ZoneKey) {
        let host = name(ISLAND_HOST);
        let denial = nsec(
            &name("example."),
            &name("zzz.example."),
            &[RecordType::NS, RecordType::SOA, RecordType::NSEC],
        );
        let mut absent = query(&host, RecordType::A);
        absent.header.rcode = ResponseCode::NXDOMAIN;
        absent
            .authorities
            .push(parent.sign(std::slice::from_ref(&denial)));
        absent.authorities.push(denial.clone());

        let answer = a_record(&host, 9);
        let mut expanded = query(&host, RecordType::A);
        expanded
            .answers
            .push(parent.sign_wildcard(std::slice::from_ref(&answer), 1));
        expanded.answers.push(answer.clone());
        expanded
            .authorities
            .push(parent.sign(std::slice::from_ref(&denial)));
        expanded.authorities.push(denial);

        let authority = record(
            &name(ISLAND_NS_OWNER),
            RecordType::NS,
            RData::Ns(name("ns1.corp.example.")),
        );
        let mut beside = query(&host, RecordType::A);
        beside
            .answers
            .push(self.corp.sign(std::slice::from_ref(&answer)));
        beside.answers.push(answer);
        beside
            .authorities
            .push(parent.sign(std::slice::from_ref(&authority)));
        beside.authorities.push(authority);

        let cases = [
            ("denial", absent),
            ("wildcard answer", expanded),
            ("authority RRset", beside),
        ];
        let mut accepted = Vec::new();
        for (case, message) in cases {
            let outcome = self.validator().validate(&message, &self.source).await;
            if outcome.verdict != ValidationVerdict::Bogus
                || !outcome.refuses_under(FailureMode::HardFail)
            {
                accepted.push((case, outcome));
            }
        }
        assert_eq!(accepted, Vec::new());
    }

    fn validator(&self) -> Validator<TestClock> {
        let anchors = TrustAnchors::from_vec(vec![self.root.anchor(), self.corp.anchor()]).unwrap();
        Validator::new(
            clock(),
            ValidationPolicy {
                failure_mode: FailureMode::HardFail,
                ..ValidationPolicy::default()
            },
            anchors,
        )
    }
}

/// With both a root anchor and an island anchor whose parent is provably unsigned,
/// claiming the unsigned parent must not downgrade the island to `Insecure`.
#[tokio::test]
async fn a_forged_signer_at_an_unsigned_parent_above_an_island_anchor_is_bogus() {
    let island = Island::new();
    let example = name("example.");
    island
        .source
        .insert_cut(unsigned_cut(&island.root, &example));

    island
        .assert_rejects_claims_of(&ZoneKey::generate(&example))
        .await;
}

/// A signed public parent with no delegation to the island goes on signing records that
/// deny the island's names or cover them with a wildcard. They verify under the parent's
/// keys, so nothing but the island's own anchor says they are no answer for it.
#[tokio::test]
async fn a_signed_parents_genuine_records_are_not_replayed_over_an_island_anchor() {
    let island = Island::new();
    let example = ZoneKey::generate(&name("example."));
    island.source.insert_cut(example.signed_cut(&island.root));

    island.assert_rejects_claims_of(&example).await;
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
    let before_delegation =
        nsec3_chain::opt_out(vec![nsec3_chain::node("example.", nsec3_chain::APEX_TYPES)]);
    let mut message = query(&target, RecordType::A);
    message.header.rcode = ResponseCode::NXDOMAIN;
    for denial in nsec3_chain::chain(&zones.example.zone, &before_delegation) {
        message
            .authorities
            .push(zones.example.sign(std::slice::from_ref(&denial)));
        message.authorities.push(denial);
    }

    let outcome = zones.validate(&message).await;

    assert_eq!(outcome.verdict, ValidationVerdict::Bogus);
    assert!(zones.asked().contains(&sub.zone));
}
