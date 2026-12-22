//! Issue #133's acceptance, over real sockets: a client asks a bound server whose cache
//! stage validates with `styx-dnssec` through the pool chain source, and a fake validating
//! forwarder serves a signed zone, `com.` under a test root anchor.
//!
//! A signed answer reaches the client with AD=1; a bogus one (signed by a key `com.` never
//! published) is SERVFAIL under `HardFail` and served with AD clear under `WarnOnly`; and a
//! forwarder that strips DNSSEC yields no AD and, under `HardFail`, SERVFAIL — never a reply
//! that passes for an unsigned zone. The forwarder sets AD on every reply, so an AD=0 reply is
//! styx's own verdict.

use std::sync::Arc;
use std::time::Duration;

use styx_core::test_util::TestClock;
use styx_core::SystemSleeper;
use styx_dnssec::{FailureMode, ValidationPolicy};
use styx_proto::{Header, Message, Opcode, Opt, Question, RecordClass, RecordType, ResponseCode};
use styx_resolution::{
    AllowAllFilter, CacheStage, DiscardObserver, Do53Forwarder, NoLocalRecords, OrderedFailover,
    Pipeline, Server, ServerConfig, ShardedAnswerCache,
};
use styx_testkit::{DnsClient, FakeNameServer, FakeRole};

use super::test_support::{pool_to, signed_world, BOGUS, SIGNED};
use super::test_zone::{clock, name, ZoneKey};
use super::{test_log, DnssecValidator, PoolChainSource, PushedReferrals};

type Stage = CacheStage<
    ShardedAnswerCache<TestClock>,
    OrderedFailover,
    Do53Forwarder<TestClock>,
    TestClock,
    DnssecValidator<OrderedFailover, Do53Forwarder<TestClock>, TestClock>,
>;
type TestServer = Server<NoLocalRecords, AllowAllFilter, DiscardObserver, TestClock, Stage>;

struct Fixture {
    upstream: FakeNameServer,
    server: TestServer,
}

impl Fixture {
    async fn boot(mode: FailureMode, stripped: bool) -> Self {
        test_log::install();
        let root = ZoneKey::generate(".");
        let com = ZoneKey::generate("com.");
        let script = signed_world(&root, &com, stripped).authentic_data();
        let upstream = FakeNameServer::start(FakeRole::Authoritative, script)
            .await
            .unwrap();
        let clock = Arc::new(clock());
        let pool = pool_to(&upstream, &clock);
        let anchors = root.anchors();
        let policy = ValidationPolicy {
            failure_mode: mode,
            ..ValidationPolicy::default()
        };
        let source = PoolChainSource::new(
            Arc::clone(&pool),
            Arc::new(PushedReferrals::new(Arc::clone(&clock))),
            Arc::clone(&clock),
            Duration::from_secs(1),
            &anchors,
            policy.nsec3_max_iterations,
        );
        let validator = DnssecValidator::new(Arc::clone(&clock), policy, anchors, source);
        let cache = Arc::new(ShardedAnswerCache::with_defaults(Arc::clone(&clock)));
        let stage = CacheStage::new(cache, pool, Arc::clone(&clock), Duration::from_secs(2))
            .with_validator(Arc::new(validator));
        let pipeline = Pipeline::new(
            Arc::new(NoLocalRecords::new()),
            Arc::new(AllowAllFilter::new()),
            Arc::new(DiscardObserver::new()),
            Arc::clone(&clock),
        )
        .with_terminal(Arc::new(stage));
        let config = ServerConfig::from_toml_str("listen_addrs = [\"127.0.0.1:0\"]").unwrap();
        let server = Server::bind(
            config,
            Arc::new(pipeline),
            clock,
            Arc::new(SystemSleeper::new()),
        )
        .await
        .unwrap();
        Self { upstream, server }
    }

    async fn ask(&self, qname: &str) -> Message {
        let mut query = Message::new(Header::new_query(0x5150, Opcode::Query, true));
        query
            .questions
            .push(Question::new(name(qname), RecordType::A, RecordClass::In));
        query.opt = Some(Opt::new(1232, 0, true, Vec::new()));
        let server = *self.server.local_addrs().first().unwrap();
        DnsClient::new().query_udp(server, &query).await.unwrap()
    }

    async fn shutdown(mut self) {
        self.server.shutdown().await.unwrap();
        self.upstream.shutdown();
    }
}

#[tokio::test]
async fn a_signed_answer_reaches_the_client_with_ad_set() {
    let fixture = Fixture::boot(FailureMode::HardFail, false).await;

    let reply = fixture.ask(SIGNED).await;

    assert_eq!(reply.header.rcode, ResponseCode::NOERROR);
    assert!(reply.header.authentic_data);
    assert!(reply
        .answers
        .iter()
        .any(|record| record.rtype == RecordType::RRSIG));
    fixture.shutdown().await;
}

#[tokio::test]
async fn a_bogus_answer_is_servfail_under_hard_fail() {
    let fixture = Fixture::boot(FailureMode::HardFail, false).await;

    let reply = fixture.ask(BOGUS).await;

    assert_eq!(reply.header.rcode, ResponseCode::SERVFAIL);
    assert!(reply.answers.is_empty());
    assert!(!reply.header.authentic_data);
    fixture.shutdown().await;
}

#[tokio::test]
async fn a_bogus_answer_is_served_with_ad_clear_under_warn_only() {
    let fixture = Fixture::boot(FailureMode::WarnOnly, false).await;

    let reply = fixture.ask(BOGUS).await;

    assert_eq!(reply.header.rcode, ResponseCode::NOERROR);
    assert!(!reply.header.authentic_data);
    assert!(reply
        .answers
        .iter()
        .any(|record| record.rtype == RecordType::A));
    fixture.shutdown().await;
}

/// 6d.3: a forwarder that strips DNSSEC is ChainMaterialUnavailable, Indeterminate, which
/// HardFail refuses; were it taken for an unsigned zone the answer would pass as Insecure.
#[tokio::test]
async fn a_dnssec_stripping_forwarder_never_passes_for_an_unsigned_zone() {
    let fixture = Fixture::boot(FailureMode::HardFail, true).await;

    let reply = fixture.ask(SIGNED).await;

    assert_eq!(reply.header.rcode, ResponseCode::SERVFAIL);
    assert!(!reply.header.authentic_data);
    fixture.shutdown().await;
}
