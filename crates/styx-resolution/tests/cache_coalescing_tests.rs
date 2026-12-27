//! Concurrent cache-miss coalescing tests (issue #84).

#![allow(clippy::expect_used)]

mod harness;

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use harness::validation::{
    name, query as validating_query, script_of, signed_answer, Asked, Fixture as ValidationFixture,
    ScriptedValidator, BOGUS_REFUSED, SECURE, VALIDATING,
};
use harness::{DnsClient, ForwardingFixture, TestClock, UpstreamBehavior};
use styx_core::{Clock, Upstream, UpstreamError, UpstreamId, UpstreamKind, UpstreamResponse};
use styx_proto::{
    Header, Message, Name, Opcode, Question, RData, RecordClass, RecordType, ResourceRecord,
    ResponseCode, Ttl,
};
use styx_resolution::{
    AllowAllFilter, AnswerCache, CacheConfig, CacheStage, CanaryConfig, CircuitConfig, ClientId,
    DiscardObserver, MaxResponseSize, NoLocalRecords, OrderedFailover, Pipeline, PoolMember,
    ProbeConfig, ProbePolicy, RequestContext, ShardedAnswerCache, TerminalHandler, Transport,
    UpstreamPool, Weight,
};
use tokio::sync::Notify;
use tokio::task::JoinSet;

const CONCURRENT_CALLERS: usize = 50;

/// Produces distinct 0x20 mixed casings of `www.example.com.` for each caller index.
fn mixed_case_name(index: usize) -> Name {
    let base = "www.example.com.";
    let mut bit = 0u32;
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphabetic() {
            let mask = 1usize.checked_shl(bit).unwrap_or(0);
            bit = bit.saturating_add(1);
            if index & mask != 0 {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch);
            }
        } else {
            out.push(ch);
        }
    }
    Name::from_ascii(&out).expect("valid mixed-case name")
}

fn query_with(id: u16, qname: Name) -> Message {
    let mut msg = Message::new(Header::new_query(id, Opcode::Query, true));
    msg.questions
        .push(Question::new(qname, RecordType::A, RecordClass::In));
    msg
}

fn context_for(query: Message, clock: &TestClock) -> RequestContext {
    RequestContext::new(
        query,
        ClientId::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Transport::Udp,
        MaxResponseSize::classic(),
        MaxResponseSize::classic(),
        clock.now_monotonic(),
    )
}

#[derive(Clone)]
struct ControlledUpstream {
    calls: Arc<AtomicUsize>,
    started: Arc<Notify>,
    has_started: Arc<std::sync::atomic::AtomicBool>,
    release: Arc<Notify>,
    released: Arc<std::sync::atomic::AtomicBool>,
    delay: Duration,
    panic_first: bool,
    ttl: Ttl,
}

impl ControlledUpstream {
    fn new(delay: Duration, ttl: Ttl) -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            started: Arc::new(Notify::new()),
            has_started: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            release: Arc::new(Notify::new()),
            released: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            delay,
            panic_first: false,
            ttl,
        }
    }

    async fn wait_started(&self) {
        wait_for_gate(&self.started, &self.has_started).await;
    }

    fn open_gate(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.release.notify_waiters();
    }

    fn close_gate(&self) {
        self.released.store(false, Ordering::SeqCst);
    }

    fn panicking_first() -> Self {
        Self {
            panic_first: true,
            ..Self::new(Duration::ZERO, Ttl::from_secs(60))
        }
    }
}

async fn wait_for_gate(release: &Notify, released: &std::sync::atomic::AtomicBool) {
    if released.load(Ordering::SeqCst) {
        return;
    }
    let notified = release.notified();
    if !released.load(Ordering::SeqCst) {
        notified.await;
    }
}

#[allow(clippy::panic)]
fn maybe_panic(panic_first: bool, call_index: usize) {
    if panic_first && call_index == 0 {
        panic!("simulated upstream panic");
    }
}

impl Upstream for ControlledUpstream {
    fn id(&self) -> UpstreamId {
        UpstreamId::new("controlled")
    }

    fn kind(&self) -> UpstreamKind {
        UpstreamKind::Forwarder
    }

    fn resolve(
        &self,
        query: &Question,
        _deadline: Instant,
    ) -> impl Future<Output = Result<UpstreamResponse, UpstreamError>> + Send {
        let calls = Arc::clone(&self.calls);
        let started = Arc::clone(&self.started);
        let has_started = Arc::clone(&self.has_started);
        let release = Arc::clone(&self.release);
        let released = Arc::clone(&self.released);
        let delay = self.delay;
        let panic_first = self.panic_first;
        let ttl = self.ttl;
        let question = query.clone();
        async move {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            has_started.store(true, Ordering::SeqCst);
            started.notify_waiters();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            wait_for_gate(&release, &released).await;
            maybe_panic(panic_first, n);
            let mut message = Message::response_to(0x1000, question.clone());
            message.answers.push(ResourceRecord::new(
                question.qname,
                RecordType::A,
                RecordClass::In,
                ttl,
                RData::A(Ipv4Addr::new(192, 0, 2, 10)),
            ));
            Ok(UpstreamResponse {
                message,
                answered_by: UpstreamId::new("controlled"),
                kind: UpstreamKind::Forwarder,
                elapsed: Duration::ZERO,
                via_tcp: false,
                raced_count: 1,
            })
        }
    }
}

type TestStage =
    CacheStage<ShardedAnswerCache<TestClock>, OrderedFailover, ControlledUpstream, TestClock>;
type TestPipeline = Pipeline<NoLocalRecords, AllowAllFilter, DiscardObserver, TestClock, TestStage>;

struct TestHarness {
    upstream: ControlledUpstream,
    cache: Arc<ShardedAnswerCache<TestClock>>,
    clock: Arc<TestClock>,
    pipeline: Arc<TestPipeline>,
}

impl TestHarness {
    fn new(upstream: ControlledUpstream) -> Self {
        Self::with_timeout(upstream, Duration::from_secs(2))
    }

    fn with_timeout(upstream: ControlledUpstream, query_timeout: Duration) -> Self {
        let clock = Arc::new(TestClock::new());
        let cache = Arc::new(ShardedAnswerCache::with_defaults(Arc::clone(&clock)));
        let pool = Arc::new(UpstreamPool::new(
            vec![PoolMember::new(
                UpstreamId::new("controlled"),
                upstream.clone(),
                Weight::new(1),
                CanaryConfig {
                    qname: name("canary.test."),
                    qtype: RecordType::A,
                    timeout: Duration::from_secs(1),
                },
            )],
            OrderedFailover::new(),
            Arc::clone(&clock),
            CircuitConfig {
                failure_threshold: 3,
                open_cooldown: Duration::from_secs(30),
                half_open_successes: 1,
            },
            ProbePolicy::new(ProbeConfig::default()),
        ));
        let stage = Arc::new(CacheStage::from_config(
            Arc::clone(&cache),
            pool,
            &CacheConfig::default(),
            Arc::clone(&clock),
            query_timeout,
        ));
        let pipeline = Arc::new(
            Pipeline::new(
                Arc::new(NoLocalRecords::new()),
                Arc::new(AllowAllFilter::new()),
                Arc::new(DiscardObserver::new()),
                Arc::clone(&clock),
            )
            .with_terminal(stage),
        );
        Self {
            upstream,
            cache,
            clock,
            pipeline,
        }
    }
}

async fn fire_fifty_through_pipeline(
    pipeline: &Arc<TestPipeline>,
    clock: &TestClock,
    upstream: &ControlledUpstream,
) {
    let mut tasks = JoinSet::new();
    for idx in 0..CONCURRENT_CALLERS {
        let id = u16::try_from(idx.saturating_add(1)).expect("id fits u16");
        let qname = mixed_case_name(idx);
        let ctx = context_for(query_with(id, qname.clone()), clock);
        let pipeline = Arc::clone(pipeline);
        tasks.spawn(async move {
            let reply = pipeline.handle(&ctx).await.expect("resolved");
            (id, qname, reply)
        });
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    upstream.open_gate();

    let mut seen = 0usize;
    while let Some(joined) = tasks.join_next().await {
        let (id, qname, reply) = joined.expect("task ok");
        assert_eq!(reply.header.id, id);
        let echoed = &reply.questions.first().expect("question").qname;
        assert_eq!(echoed, &qname);
        seen = seen.saturating_add(1);
    }
    assert_eq!(seen, CONCURRENT_CALLERS);
}

#[tokio::test]
async fn fifty_concurrent_cold_misses_send_one_upstream_query_with_own_id_and_casing() {
    let mut fixture = ForwardingFixture::boot("").await.expect("boot fixture");
    fixture
        .upstream
        .set_behavior(UpstreamBehavior::Delay(Duration::from_millis(100)));
    let addr = *fixture.server.local_addrs().first().expect("udp addr");

    let mut tasks = JoinSet::new();
    for idx in 0..CONCURRENT_CALLERS {
        let id = u16::try_from(idx.saturating_add(0x2000)).expect("id fits u16");
        let qname = mixed_case_name(idx);
        let query = query_with(id, qname.clone());
        tasks.spawn(async move {
            let reply = DnsClient::new().query_udp(addr, &query).await.expect("udp");
            (id, qname, reply)
        });
    }

    let mut seen = 0usize;
    while let Some(joined) = tasks.join_next().await {
        let (id, qname, reply) = joined.expect("task ok");
        assert_eq!(reply.header.rcode, ResponseCode::NOERROR);
        assert_eq!(reply.header.id, id);
        let echoed = &reply.questions.first().expect("question").qname;
        assert_eq!(echoed, &qname);
        seen = seen.saturating_add(1);
    }

    assert_eq!(seen, CONCURRENT_CALLERS);
    assert_eq!(fixture.upstream.query_count(), 1);
    fixture.server.shutdown().await.expect("shutdown");
    fixture.upstream.shutdown();
}

#[tokio::test]
async fn leader_cancelled_by_timeout_with_commandable_upstream_leaves_no_stuck_entry() {
    let mut fixture = ForwardingFixture::boot("").await.expect("boot fixture");
    fixture.upstream.set_behavior(UpstreamBehavior::Timeout);
    let addr = *fixture.server.local_addrs().first().expect("udp addr");

    let first = DnsClient::new()
        .query_udp(addr, &query_with(0x1111, mixed_case_name(0)))
        .await
        .expect("servfail reply");
    assert_eq!(first.header.rcode, ResponseCode::SERVFAIL);
    assert_eq!(fixture.cache.stats().admitted, 0);

    fixture.upstream.set_behavior(UpstreamBehavior::Normal);
    let second = DnsClient::new()
        .query_udp(addr, &query_with(0x2222, mixed_case_name(1)))
        .await
        .expect("recovered reply");
    assert_eq!(second.header.rcode, ResponseCode::NOERROR);
    assert_eq!(second.header.id, 0x2222);
    assert_eq!(
        &second.questions.first().expect("question").qname,
        &mixed_case_name(1)
    );
    assert_eq!(fixture.cache.stats().admitted, 1);
    assert!(fixture.upstream.query_count() >= 2);

    fixture.server.shutdown().await.expect("shutdown");
    fixture.upstream.shutdown();
}

#[tokio::test]
async fn leader_deadline_expiry_clears_entry_for_subsequent_query() {
    // Keep the upstream blocked past the stage's own query_timeout so the detached
    // flight terminates via tokio::time::timeout rather than normal completion.
    let harness = TestHarness::with_timeout(
        ControlledUpstream::new(Duration::ZERO, Ttl::from_secs(60)),
        Duration::from_millis(50),
    );
    let leader_ctx = context_for(query_with(1, mixed_case_name(0)), &harness.clock);
    let timed_out = harness.pipeline.handle(&leader_ctx).await;
    assert!(timed_out.is_err(), "expected detached flight timeout");
    assert_eq!(harness.upstream.calls.load(Ordering::SeqCst), 1);
    assert_eq!(harness.cache.stats().admitted, 0);

    // Wait briefly so the detached task finishes dropping EntryGuard, then open the gate.
    tokio::time::sleep(Duration::from_millis(20)).await;
    harness.upstream.open_gate();

    let retry_ctx = context_for(query_with(2, mixed_case_name(1)), &harness.clock);
    let reply = harness
        .pipeline
        .handle(&retry_ctx)
        .await
        .expect("subsequent query succeeds");
    assert_eq!(reply.header.rcode, ResponseCode::NOERROR);
    assert_eq!(reply.header.id, 2);
    assert_eq!(
        &reply.questions.first().expect("question").qname,
        &mixed_case_name(1)
    );
    assert_eq!(harness.upstream.calls.load(Ordering::SeqCst), 2);
    assert_eq!(harness.cache.stats().admitted, 1);
}

#[tokio::test]
async fn fifty_concurrent_expired_queries_send_one_upstream_query() {
    let harness = TestHarness::new(ControlledUpstream::new(Duration::ZERO, Ttl::from_secs(60)));
    let warm_ctx = context_for(query_with(1, mixed_case_name(0)), &harness.clock);
    let warm = tokio::spawn({
        let pipeline = Arc::clone(&harness.pipeline);
        async move { pipeline.handle(&warm_ctx).await }
    });
    harness.upstream.wait_started().await;
    harness.upstream.open_gate();
    assert!(warm.await.expect("join").is_ok());
    assert_eq!(harness.upstream.calls.load(Ordering::SeqCst), 1);

    harness.upstream.close_gate();
    harness.clock.advance(Duration::from_secs(120));
    fire_fifty_through_pipeline(&harness.pipeline, &harness.clock, &harness.upstream).await;

    assert_eq!(harness.upstream.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn follower_deadline_does_not_cancel_leader() {
    let harness = TestHarness::new(ControlledUpstream::new(Duration::ZERO, Ttl::from_secs(60)));
    let leader_ctx = context_for(query_with(10, mixed_case_name(0)), &harness.clock);
    let follower_ctx = context_for(query_with(11, mixed_case_name(1)), &harness.clock);

    let leader_pipeline = Arc::clone(&harness.pipeline);
    let leader = tokio::spawn(async move {
        leader_pipeline
            .handle_within(&leader_ctx, Duration::from_secs(2))
            .await
    });
    harness.upstream.wait_started().await;

    let follower = harness
        .pipeline
        .handle_within(&follower_ctx, Duration::from_millis(30))
        .await;
    assert!(follower.is_err(), "expected follower timeout");

    harness.upstream.open_gate();
    let led = leader.await.expect("join").expect("leader succeeds");
    assert_eq!(led.header.rcode, ResponseCode::NOERROR);
    assert_eq!(led.header.id, 10);
    assert_eq!(harness.upstream.calls.load(Ordering::SeqCst), 1);
    assert_eq!(harness.cache.stats().admitted, 1);
}

#[tokio::test]
async fn concurrent_cd0_and_cd1_share_one_flight_without_bypass() {
    for cd_leader_first in [true, false] {
        let validator = ScriptedValidator::new(BOGUS_REFUSED);
        let fixture = ValidationFixture::boot_with(
            Arc::clone(&validator),
            script_of(signed_answer(3600)),
            Default::default(),
        )
        .await;
        let cd_query = |checking_disabled| {
            validating_query(Asked {
                checking_disabled,
                ..VALIDATING
            })
        };
        let first_ctx = fixture.request(cd_query(cd_leader_first));
        let second_ctx = fixture.request(cd_query(!cd_leader_first));
        let first_stage = Arc::clone(&fixture.stage);
        let second_stage = Arc::clone(&fixture.stage);

        let (first, second) = tokio::join!(
            first_stage.handle_terminal(&first_ctx),
            second_stage.handle_terminal(&second_ctx),
        );
        let (cd1_res, cd0_res) = if cd_leader_first {
            (first, second)
        } else {
            (second, first)
        };

        let cd1 = cd1_res.expect("CD=1 receives refused data");
        assert_eq!(cd1.message().header.rcode, ResponseCode::NOERROR);
        assert!(!cd1.message().header.authentic_data);
        assert!(cd0_res.is_err(), "CD=0 must receive SERVFAIL");
        assert_eq!(fixture.upstream_queries(), 1);
        assert_eq!(validator.calls.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.cache.stats().admitted, 0);
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn concurrent_do1_and_do0_share_one_flight_with_per_caller_stripping() {
    let validator = ScriptedValidator::new(SECURE);
    let fixture = ValidationFixture::boot_with(
        Arc::clone(&validator),
        script_of(signed_answer(3600)),
        Default::default(),
    )
    .await;
    let pipeline = Pipeline::new(
        Arc::new(NoLocalRecords::new()),
        Arc::new(AllowAllFilter::new()),
        Arc::new(DiscardObserver::new()),
        Arc::clone(&fixture.clock),
    )
    .with_terminal(Arc::clone(&fixture.stage));
    let do1_ctx = fixture.request(validating_query(VALIDATING));
    let do0_ctx = fixture.request(validating_query(Asked {
        dnssec_ok: false,
        ..VALIDATING
    }));

    let (do1_res, do0_res) = tokio::join!(pipeline.handle(&do1_ctx), pipeline.handle(&do0_ctx));
    let do1 = do1_res.expect("DO=1 ok");
    let do0 = do0_res.expect("DO=0 ok");

    assert!(do1.header.authentic_data);
    assert!(do1.answers.iter().any(|rr| rr.rtype == RecordType::RRSIG));
    assert!(!do0.header.authentic_data);
    assert!(!do0.answers.iter().any(|rr| rr.rtype == RecordType::RRSIG));
    assert_eq!(fixture.upstream_queries(), 1);
    assert_eq!(validator.calls.load(Ordering::SeqCst), 1);
    fixture.shutdown().await;
}

#[tokio::test]
async fn panicking_upstream_interrupts_waiters_and_clears_entry() {
    let harness = TestHarness::new(ControlledUpstream::panicking_first());
    let leader_ctx = context_for(query_with(1, mixed_case_name(0)), &harness.clock);
    let follower_ctx = context_for(query_with(2, mixed_case_name(1)), &harness.clock);

    let leader_pipeline = Arc::clone(&harness.pipeline);
    let leader = tokio::spawn(async move { leader_pipeline.handle(&leader_ctx).await });
    harness.upstream.wait_started().await;

    let follower_pipeline = Arc::clone(&harness.pipeline);
    let follower = tokio::spawn(async move { follower_pipeline.handle(&follower_ctx).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    harness.upstream.open_gate();

    assert!(
        leader.await.expect("join").is_err(),
        "leader must receive SERVFAIL on panic"
    );
    assert!(
        follower.await.expect("join").is_err(),
        "follower must receive SERVFAIL on panic"
    );
    assert_eq!(harness.upstream.calls.load(Ordering::SeqCst), 1);
    assert_eq!(harness.cache.stats().admitted, 0);

    let retry_ctx = context_for(query_with(3, mixed_case_name(0)), &harness.clock);
    let ok = harness
        .pipeline
        .handle(&retry_ctx)
        .await
        .expect("recovery succeeds");
    assert_eq!(ok.header.rcode, ResponseCode::NOERROR);
    assert_eq!(harness.upstream.calls.load(Ordering::SeqCst), 2);
}
