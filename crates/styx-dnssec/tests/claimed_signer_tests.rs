//! The descent stops at the zone a response's RRSIGs name, and falls back to the full one
//! when that ends Bogus. These tests pin what the shortcut saves and what it must not let
//! through.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Mutex;

use styx_dnssec::domain::denial::DenialProof;
use styx_dnssec::{
    ChainSource, ChainSourceError, Delegation, InMemoryChainSource, TrustAnchors,
    ValidationOutcome, ValidationPolicy, ValidationVerdict, Validator, VerdictReason,
    ZoneCutMaterial,
};
use styx_proto::{Message, Name, RecordType, ResponseCode};
use support::{a_record, clock, mark_non_cuts, name, nsec, query, ZoneKey};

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
    let no_ds = nsec(
        &unsigned,
        &name("example."),
        &[RecordType::NS, RecordType::NSEC],
    );
    zones.source.inner.insert_cut(ZoneCutMaterial::new(
        unsigned,
        Delegation::Unsigned {
            ds_denial: DenialProof::from_records(&[&no_ds]).unwrap(),
            signatures: vec![zones.example.sign(std::slice::from_ref(&no_ds))],
        },
    ));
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
