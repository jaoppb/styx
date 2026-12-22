//! An island trust anchor speaks for its own zone. These tests pin that no signer claimed
//! above it, forged or genuine, answers for the island instead.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use styx_core::test_util::TestClock;
use styx_dnssec::{
    FailureMode, InMemoryChainSource, TrustAnchors, ValidationPolicy, ValidationVerdict, Validator,
};
use styx_proto::{Name, RData, RecordType, ResponseCode};
use support::{a_record, clock, name, nsec, query, record, unsigned_cut, ZoneKey};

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
