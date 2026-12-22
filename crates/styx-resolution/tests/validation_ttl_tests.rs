//! How long an answer lives under a DNSSEC verdict (Phase 06, 6d.6): no longer than its
//! signatures, its signed TTLs or the limit the validator set.

// The helpers below sit outside `#[test]` functions, where clippy's expect allowance stops.
#![allow(clippy::expect_used)]

mod harness;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use harness::validation::{
    name, rrsig, script_of, signed_answer, Fixture, ScriptedValidator, BOGUS_WARNED,
    INDETERMINATE_WARNED, QNAME, RECORD_TTL, SECURE, SHORT,
};
use styx_proto::{
    Message, NsecRdata, RData, RecordClass, RecordType, ResourceRecord, ResponseCode, SoaRdata,
    Ttl, TypeBitmap,
};
use styx_resolution::{AnswerCache, TtlPolicy};
use styx_testkit::ZoneScript;

const WIRE_TTL: u32 = 86_400;

fn answer_ttls(message: &Message) -> Vec<u32> {
    message
        .answers
        .iter()
        .map(|record| record.ttl.seconds())
        .collect()
}

/// A verdict that vouches for nothing is served without AD and for a short time only, live
/// and from the cache, so the name recovers its AD as soon as validation does.
#[tokio::test]
async fn a_warned_verdict_is_served_and_cached_briefly_without_ad() {
    for verdict in [BOGUS_WARNED, INDETERMINATE_WARNED] {
        let validator = ScriptedValidator::new(verdict);
        let fixture = Fixture::boot(Arc::clone(&validator), 3600).await;

        let live = fixture.ask(false).await;
        let cached = fixture.ask(false).await;
        fixture.clock.advance(Duration::from_secs(u64::from(SHORT)));
        validator.set(SECURE);
        let recovered = fixture.ask(false).await;

        assert_eq!(live.header.rcode, ResponseCode::NOERROR);
        assert!(!live.header.authentic_data);
        assert_eq!(answer_ttls(&live), vec![SHORT, SHORT]);
        assert_eq!(fixture.cache.stats().hits, 1);
        assert!(!cached.header.authentic_data);
        assert_eq!(answer_ttls(&cached), vec![SHORT, SHORT]);
        assert!(recovered.header.authentic_data);
        assert_eq!(answer_ttls(&recovered), vec![RECORD_TTL, RECORD_TTL]);
        assert_eq!(fixture.upstream_queries(), 2);
        fixture.shutdown().await;
    }
}

/// Admission raises a TTL below its floor, so a floor above the validator's limit would keep
/// the answer past it.
#[tokio::test]
async fn a_warned_verdict_is_not_cached_under_a_ttl_floor_above_its_limit() {
    let seconds = Ttl::from_secs;
    for (floor, hits) in [(SHORT, 1), (6, 0)] {
        let ttl = TtlPolicy::new(seconds(floor), seconds(3600), seconds(3600)).expect("policy");
        let script = script_of(signed_answer(3600));
        let validator = ScriptedValidator::new(INDETERMINATE_WARNED);
        let fixture = Fixture::boot_with(validator, script, ttl).await;

        let first = fixture.ask(false).await;
        fixture.ask(false).await;

        assert_eq!(answer_ttls(&first), vec![SHORT, SHORT]);
        assert_eq!(fixture.cache.stats().hits, hits, "floor {floor}");
        fixture.shutdown().await;
    }
}

/// RFC 4035 §5.3.3: no signature covers the TTL on the wire, so a raised one is cut back to
/// the Original TTL the zone signed.
#[tokio::test]
async fn a_secure_answer_ttl_is_capped_at_its_signed_original_ttl() {
    let mut answer = signed_answer(1_000_000);
    for record in &mut answer {
        record.ttl = Ttl::from_secs(86_400);
    }
    let validator = ScriptedValidator::new(SECURE);
    let fixture = Fixture::boot_with(validator, script_of(answer), TtlPolicy::default()).await;

    let live = fixture.ask(false).await;
    let cached = fixture.ask(false).await;

    assert_eq!(answer_ttls(&live), vec![RECORD_TTL, RECORD_TTL]);
    assert_eq!(fixture.cache.stats().hits, 1);
    assert!(cached.header.authentic_data);
    assert_eq!(answer_ttls(&cached), vec![RECORD_TTL, RECORD_TTL]);
    fixture.shutdown().await;
}

/// RFC 4035 §5.3.3: a Secure answer lives no longer than its earliest signature.
#[tokio::test]
async fn a_secure_answer_ttl_is_capped_at_its_signature_expiration() {
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 120).await;

    let live = fixture.ask(false).await;

    assert_eq!(answer_ttls(&live), vec![120, 120]);
    fixture.shutdown().await;
}

/// 6d.6: once the signature has expired the entry is gone, so the answer is fetched and
/// validated again instead of being served from the cache with AD.
#[tokio::test]
async fn an_entry_whose_signature_expired_is_never_served_with_ad() {
    let validator = ScriptedValidator::new(SECURE);
    let fixture = Fixture::boot(Arc::clone(&validator), 120).await;
    assert!(fixture.ask(false).await.header.authentic_data);

    fixture.clock.advance(Duration::from_secs(121));
    validator.set(BOGUS_WARNED);
    let after_expiry = fixture.ask(false).await;

    assert!(!after_expiry.header.authentic_data);
    assert_eq!(fixture.cache.stats().hits, 0);
    assert_eq!(fixture.upstream_queries(), 2);
    assert_eq!(validator.calls.load(Ordering::SeqCst), 2);
    fixture.shutdown().await;
}

/// The cache's TTL floor (5 s by default) would keep an entry past a signature that has
/// less than that left, so such an answer is served but not cached.
#[tokio::test]
async fn an_answer_signed_for_less_than_the_ttl_floor_is_not_cached() {
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 3).await;

    let first = fixture.ask(false).await;
    let second = fixture.ask(false).await;

    assert!(first.header.authentic_data);
    assert!(second.header.authentic_data);
    assert_eq!(fixture.cache.stats().hits, 0);
    assert_eq!(fixture.upstream_queries(), 2);
    fixture.shutdown().await;
}

/// The floor may stretch an entry past the TTL its zone signed, while the signature is still
/// valid: only the expiration keeps an answer out of the cache.
#[tokio::test]
async fn an_answer_signed_with_a_ttl_under_the_floor_is_cached() {
    let ttl = TtlPolicy::default();
    let under_the_floor = ttl.floor().seconds() - 1;
    let mut answer = signed_answer(3600);
    answer.truncate(1);
    let signature = rrsig(RecordType::A, under_the_floor, 3600);
    answer.push(ResourceRecord::new(
        name(QNAME),
        RecordType::RRSIG,
        RecordClass::In,
        Ttl::from_secs(RECORD_TTL),
        RData::Rrsig(signature),
    ));
    let validator = ScriptedValidator::new(SECURE);
    let fixture = Fixture::boot_with(validator, script_of(answer), ttl).await;

    let live = fixture.ask(false).await;
    let cached = fixture.ask(false).await;

    assert_eq!(answer_ttls(&live), vec![under_the_floor; 2]);
    assert!(cached.header.authentic_data);
    assert_eq!(fixture.cache.stats().hits, 1);
    fixture.shutdown().await;
}

/// A NODATA whose SOA, NSEC and signatures all expire `signed_for` seconds after [`NOW`],
/// received with TTLs far above both that and the validator's short limit.
fn signed_denial(signed_for: u32) -> ZoneScript {
    let zone = name("example.com.");
    let soa = SoaRdata::new(zone.clone(), zone.clone(), 1, 2, 3, 4, WIRE_TTL);
    let nsec = NsecRdata::new(zone.clone(), TypeBitmap::new(vec![0, 1, 0x20]));
    let records = [(zone, RData::Soa(soa)), (name(QNAME), RData::Nsec(nsec))]
        .into_iter()
        .flat_map(|(owner, rdata)| {
            let signature = rrsig(rdata.rtype(), WIRE_TTL, signed_for);
            [rdata, RData::Rrsig(signature)].map(|rdata| {
                ResourceRecord::new(
                    owner.clone(),
                    rdata.rtype(),
                    RecordClass::In,
                    Ttl::from_secs(WIRE_TTL),
                    rdata,
                )
            })
        });
    ZoneScript::new().denial(QNAME, RecordType::A, records.collect())
}

fn authority_ttls(message: &Message) -> Vec<u32> {
    message
        .authorities
        .iter()
        .map(|record| record.ttl.seconds())
        .collect()
}

/// A denial has no answer record to cap: its life is that of the SOA and NSEC in authority,
/// bounded by their signatures or, under a verdict that vouches for nothing, by the
/// validator's limit.
#[tokio::test]
async fn a_signed_denial_lives_no_longer_than_its_signatures_or_the_validators_limit() {
    for (verdict, signed_for, life) in [(SECURE, 120, 120), (BOGUS_WARNED, 3600, SHORT)] {
        let validator = ScriptedValidator::new(verdict);
        let script = signed_denial(signed_for);
        let fixture = Fixture::boot_with(validator, script, TtlPolicy::default()).await;

        let live = fixture.ask(false).await;
        fixture
            .clock
            .advance(Duration::from_secs(u64::from(life - 1)));
        let cached = fixture.ask(false).await;
        assert_eq!(fixture.upstream_queries(), 1, "{verdict:?}");
        fixture.clock.advance(Duration::from_secs(1));
        fixture.ask(false).await;

        assert_eq!(live.header.rcode, ResponseCode::NOERROR);
        assert!(live.answers.is_empty());
        assert_eq!(authority_ttls(&live), vec![life; 4], "{verdict:?}");
        assert_eq!(authority_ttls(&cached), vec![1], "{verdict:?}");
        assert_eq!(fixture.upstream_queries(), 2, "{verdict:?}");
        fixture.shutdown().await;
    }
}
