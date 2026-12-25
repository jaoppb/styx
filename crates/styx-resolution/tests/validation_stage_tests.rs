//! How the cache stage turns a DNSSEC verdict into a reply (Phase 06, 6d.5): AD, SERVFAIL,
//! CD and which answers are validated at all. How long a verdict lets an answer live is in
//! `validation_ttl_tests.rs`.

// The helpers below sit outside `#[test]` functions, where clippy's expect allowance stops.
#![allow(clippy::expect_used)]

mod harness;

use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use harness::validation::{
    name, query, script_of, signed_answer, Asked, Fixture, ScriptedValidator, BOGUS_REFUSED,
    BOGUS_WARNED, INSECURE, QUERY_TIMEOUT, RECORD_TTL, SECURE, VALIDATING,
};
use harness::{single_forwarder_pool, DnsClient, TestClock, TestServer};
use styx_proto::{RData, RecordClass, RecordType, ResourceRecord, ResponseCode, Ttl};
use styx_resolution::{
    AllowAllFilter, AnswerCache, CacheConfig, CacheStage, ConditionalRoute, ConditionalRoutes,
    DiscardObserver, NoLocalRecords, ResolutionOutcome, ShardedAnswerCache, TerminalHandler,
    TtlPolicy, Validation,
};
use styx_testkit::{FakeNameServer, FakeRole, ZoneScript};

#[tokio::test]
async fn a_secure_answer_carries_ad_live_and_from_the_cache() {
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 3600).await;

    let live = fixture.ask(false).await;
    let cached = fixture.ask(false).await;

    assert!(live.header.authentic_data);
    assert!(cached.header.authentic_data);
    assert_eq!(fixture.cache.stats().hits, 1);
    assert_eq!(fixture.upstream_queries(), 1);
    fixture.shutdown().await;
}

/// RFC 4035 §4.6: the upstream's AD means nothing to styx; only its own Secure verdict sets
/// AD. An Insecure one proves that the zone is unsigned, so there is nothing to vouch for.
#[tokio::test]
async fn an_upstreams_ad_never_reaches_a_client() {
    for verdict in [Validation::UNVALIDATED, INSECURE, BOGUS_WARNED] {
        let script = script_of(signed_answer(3600)).authentic_data();
        let validator = ScriptedValidator::new(verdict);
        let fixture = Fixture::boot_with(validator, script, TtlPolicy::default()).await;

        let live = fixture.ask(false).await;
        let cached = fixture.ask(false).await;

        assert_eq!(live.header.rcode, ResponseCode::NOERROR);
        assert!(!live.header.authentic_data, "{verdict:?}");
        assert_eq!(fixture.cache.stats().hits, 1);
        assert!(!cached.header.authentic_data, "{verdict:?}");
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn a_refused_verdict_is_servfail_and_is_not_cached() {
    let validator = ScriptedValidator::new(BOGUS_REFUSED);
    let fixture = Fixture::boot(Arc::clone(&validator), 3600).await;

    let first = fixture.ask(false).await;
    let second = fixture.ask(false).await;

    assert_eq!(first.header.rcode, ResponseCode::SERVFAIL);
    assert!(first.answers.is_empty());
    assert_eq!(second.header.rcode, ResponseCode::SERVFAIL);
    assert_eq!(fixture.upstream_queries(), 2);
    assert_eq!(validator.calls.load(Ordering::SeqCst), 2);
    fixture.shutdown().await;
}

/// RFC 4035 §3.2.2: a CD=1 client gets the data a CD=0 client would be refused, without
/// AD; it is still not cached, so a CD=0 client asking next is refused again.
#[tokio::test]
async fn a_cd1_client_gets_a_refused_answer_without_ad_and_it_is_not_cached() {
    let fixture = Fixture::boot(ScriptedValidator::new(BOGUS_REFUSED), 3600).await;

    let checking_disabled = fixture.ask(true).await;
    let checking_enabled = fixture.ask(false).await;

    assert_eq!(checking_disabled.header.rcode, ResponseCode::NOERROR);
    assert_eq!(checking_disabled.answers.len(), 2);
    assert!(!checking_disabled.header.authentic_data);
    assert!(checking_disabled.header.checking_disabled);
    assert_eq!(checking_enabled.header.rcode, ResponseCode::SERVFAIL);
    assert_eq!(fixture.upstream_queries(), 2);
    fixture.shutdown().await;
}

/// Issue #122: a cache hit shows the stored verdict's AD only to a client that set DO or AD
/// (RFC 6840 §5.8); a client with neither gets AD=0 from the same entry.
#[tokio::test]
async fn a_secure_hit_shows_ad_only_to_a_client_that_set_do_or_ad() {
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 3600).await;
    assert!(fixture.ask(false).await.header.authentic_data);

    let plain = fixture
        .ask_as(Asked {
            dnssec_ok: false,
            ..VALIDATING
        })
        .await;
    let ad_only = fixture
        .ask_as(Asked {
            dnssec_ok: false,
            authentic_data: true,
            checking_disabled: false,
        })
        .await;
    let dnssec_ok = fixture.ask_as(VALIDATING).await;

    assert_eq!(fixture.cache.stats().hits, 3);
    assert!(!plain.header.authentic_data);
    assert!(ad_only.header.authentic_data);
    assert!(dnssec_ok.header.authentic_data);
    fixture.shutdown().await;
}

/// Issue #122, CD=1: styx validates whatever CD says, so an entry admitted for a CD=0
/// client carries the same verdict to a CD=1 one; CD only lifts enforcement.
#[tokio::test]
async fn a_cd1_client_gets_the_same_verdict_from_an_entry_a_cd0_query_filled() {
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 3600).await;
    assert!(fixture.ask(false).await.header.authentic_data);

    let checking_disabled = fixture.ask(true).await;

    assert_eq!(fixture.cache.stats().hits, 1);
    assert!(checking_disabled.header.checking_disabled);
    assert!(checking_disabled.header.authentic_data);
    fixture.shutdown().await;
}

/// An uncacheable question skips the cache, not the verdict.
#[tokio::test]
async fn a_refused_answer_to_an_uncacheable_question_is_servfail() {
    let validator = ScriptedValidator::new(BOGUS_REFUSED);
    let fixture = Fixture::boot(Arc::clone(&validator), 3600).await;

    let reply = fixture.ask_uncacheable().await;

    assert_eq!(reply.header.rcode, ResponseCode::SERVFAIL);
    assert!(reply.answers.is_empty());
    assert_eq!(validator.calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.cache.stats().admitted, 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn a_secure_answer_to_an_uncacheable_question_carries_ad_and_is_not_admitted() {
    let validator = ScriptedValidator::new(SECURE);
    let fixture = Fixture::boot(Arc::clone(&validator), 3600).await;

    let first = fixture.ask_uncacheable().await;
    let second = fixture.ask_uncacheable().await;

    assert_eq!(first.header.rcode, ResponseCode::NOERROR);
    assert!(first.header.authentic_data);
    assert!(second.header.authentic_data);
    assert_eq!(validator.calls.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.upstream_queries(), 2);
    assert_eq!(fixture.cache.stats().admitted, 0);
    fixture.shutdown().await;
}

/// Validation shares the request's deadline: it gets what is left since the request arrived,
/// not a fresh timeout of its own.
#[tokio::test]
async fn the_validator_is_given_the_requests_own_deadline() {
    let validator = ScriptedValidator::new(SECURE);
    let fixture = Fixture::boot(Arc::clone(&validator), 3600).await;
    let request = fixture.request(query(VALIDATING));
    fixture.clock.advance(Duration::from_millis(700));

    fixture
        .stage
        .handle_terminal(&request)
        .await
        .expect("answer");

    let deadline = *validator.deadline.lock().expect("deadline lock");
    assert_eq!(deadline, request.received_at.checked_add(QUERY_TIMEOUT));
    fixture.shutdown().await;
}

/// The outcome is what the query log sees, so it must not call an answer cacheable that the
/// stage kept out of the cache.
#[tokio::test]
async fn the_outcome_says_whether_the_answer_may_be_cached() {
    let floor = Ttl::from_secs(6);
    let ttl = TtlPolicy::new(floor, Ttl::from_secs(3600), Ttl::from_secs(3600)).expect("policy");
    for (verdict, checking_disabled, expected) in [
        (SECURE, false, true),
        (BOGUS_REFUSED, true, false),
        (BOGUS_WARNED, false, false),
    ] {
        let validator = ScriptedValidator::new(verdict);
        let script = script_of(signed_answer(3600));
        let fixture = Fixture::boot_with(validator, script, ttl).await;
        let request = fixture.request(query(Asked {
            checking_disabled,
            ..VALIDATING
        }));

        let response = fixture.stage.handle_terminal(&request).await;

        let outcome = response.expect("answer").into_parts().outcome;
        assert!(
            matches!(outcome, ResolutionOutcome::Resolved { cacheable, .. } if cacheable == expected),
            "{verdict:?}: {outcome:?}"
        );
        assert_eq!(fixture.cache.stats().admitted, u64::from(expected));
        fixture.shutdown().await;
    }
}

const LOCAL: &str = "nas.lan.";

/// A LAN server that answers [`LOCAL`] with AD set.
fn router_script() -> ZoneScript {
    let address = ResourceRecord::new(
        name(LOCAL),
        RecordType::A,
        RecordClass::In,
        Ttl::from_secs(RECORD_TTL),
        RData::A(Ipv4Addr::new(192, 168, 1, 10)),
    );
    ZoneScript::new()
        .answer(LOCAL, RecordType::A, vec![address])
        .authentic_data()
}

/// A conditional route sends a local domain to a LAN server; validating its answer would
/// ask the main pool about that domain, so it is served and cached unvalidated: no AD, never
/// refused, and the validator is not consulted.
#[tokio::test]
async fn an_answer_from_a_conditional_route_is_not_validated() {
    let router = FakeNameServer::start(FakeRole::Authoritative, router_script())
        .await
        .expect("router");
    let main = FakeNameServer::start(FakeRole::Authoritative, ZoneScript::new())
        .await
        .expect("main upstream");
    let clock = Arc::new(TestClock::new());
    let validator = ScriptedValidator::new(BOGUS_REFUSED);
    let stage = Arc::new(
        CacheStage::from_config(
            Arc::new(ShardedAnswerCache::with_defaults(Arc::clone(&clock))),
            single_forwarder_pool(main.udp_addr(), &clock),
            &CacheConfig::default(),
            Arc::clone(&clock),
            Duration::from_secs(2),
        )
        .with_validator(Arc::clone(&validator))
        .with_conditional(ConditionalRoutes::new(vec![ConditionalRoute {
            domains: vec![name("lan.")],
            target: single_forwarder_pool(router.udp_addr(), &clock),
        }])),
    );
    let mut server = TestServer::boot_with_terminal_and_clock(
        Arc::new(NoLocalRecords::new()),
        Arc::new(AllowAllFilter::new()),
        Arc::new(DiscardObserver::new()),
        stage,
        clock,
    )
    .await
    .expect("boot server");
    let mut asked = query(VALIDATING);
    if let Some(question) = asked.questions.first_mut() {
        question.qname = name(LOCAL);
    }

    for _ in ["live", "cached"] {
        let reply = DnsClient::new()
            .query_udp(server.udp_addr(), &asked)
            .await
            .expect("reply");

        assert_eq!(reply.header.rcode, ResponseCode::NOERROR);
        assert!(!reply.header.authentic_data);
    }

    assert_eq!(router.received().len(), 1);
    assert_eq!(validator.calls.load(Ordering::SeqCst), 0);
    assert!(main.received().is_empty());
    server.shutdown().await.expect("shutdown");
    router.shutdown();
    main.shutdown();
}
