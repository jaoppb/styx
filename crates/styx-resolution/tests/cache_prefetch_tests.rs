//! Background cache prefetch tests (issue #91).

#![allow(clippy::expect_used)]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use styx_core::{
    Clock, TestClock, Upstream, UpstreamError, UpstreamId, UpstreamKind, UpstreamResponse,
};
use styx_proto::{
    Header, Message, Name, Opcode, Question, RData, RecordClass, RecordType, ResourceRecord,
    ResponseCode, SoaRdata, Ttl,
};
use styx_resolution::{
    AnswerCache, CacheConfig, CacheStage, CanaryConfig, CircuitConfig, ClientId, ConditionalRoute,
    ConditionalRoutes, ConfiguredStrategy, MaxResponseSize, OrderedFailover, PoolMember,
    ProbeConfig, ProbePolicy, RequestContext, ResolutionOutcome, ResolvedSource,
    ShardedAnswerCache, StrategyName, TerminalHandler, Transport, UpstreamPool, Weight,
};
use tokio::sync::Notify;

const REAL_TIME_BUDGET: Duration = Duration::from_secs(2);
const SETTLE_DELAY: Duration = Duration::from_millis(30);

#[derive(Default)]
struct Gate {
    open: AtomicBool,
    notify: Notify,
}

impl Gate {
    fn open(&self) {
        self.open.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn close(&self) {
        self.open.store(false, Ordering::SeqCst);
    }

    async fn wait(&self) {
        if self.open.load(Ordering::SeqCst) {
            return;
        }
        let notified = self.notify.notified();
        if !self.open.load(Ordering::SeqCst) {
            notified.await;
        }
    }
}

#[derive(Clone)]
struct ControlledUpstream {
    id: UpstreamId,
    ttl: Ttl,
    denial: bool,
    cname_target: Option<(Name, Ttl)>,
    calls: Arc<AtomicUsize>,
    in_flight: Arc<AtomicUsize>,
    max_in_flight: Arc<AtomicUsize>,
    started: Arc<Notify>,
    release: Arc<Gate>,
}

impl ControlledUpstream {
    fn open(id: &str, ttl_secs: u32, denial: bool) -> Self {
        let release = Arc::new(Gate::default());
        release.open();
        Self {
            id: UpstreamId::new(id),
            ttl: Ttl::from_secs(ttl_secs),
            denial,
            cname_target: None,
            calls: Arc::new(AtomicUsize::new(0)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_in_flight: Arc::new(AtomicUsize::new(0)),
            started: Arc::new(Notify::new()),
            release,
        }
    }

    fn cname_chain(id: &str, cname_ttl_secs: u32, target: &str, target_ttl_secs: u32) -> Self {
        let mut upstream = Self::open(id, cname_ttl_secs, false);
        upstream.cname_target = Some((
            Name::from_ascii(target).expect("target name"),
            Ttl::from_secs(target_ttl_secs),
        ));
        upstream
    }

    fn build_message(&self, query: &Question) -> Message {
        let mut msg = Message::response_to(0x4242, query.clone());
        if self.denial {
            msg.header.rcode = ResponseCode::NXDOMAIN;
            msg.authorities.push(ResourceRecord::new(
                Name::from_ascii("example.").expect("zone"),
                RecordType::SOA,
                RecordClass::In,
                self.ttl,
                RData::Soa(SoaRdata::new(
                    Name::from_ascii("ns.example.").expect("mname"),
                    Name::from_ascii("hostmaster.example.").expect("rname"),
                    1,
                    2,
                    3,
                    4,
                    self.ttl.seconds(),
                )),
            ));
            return msg;
        }
        if let Some((target, target_ttl)) = &self.cname_target {
            msg.answers.push(ResourceRecord::new(
                query.qname.clone(),
                RecordType::CNAME,
                RecordClass::In,
                self.ttl,
                RData::Cname(target.clone()),
            ));
            msg.answers.push(ResourceRecord::new(
                target.clone(),
                RecordType::A,
                RecordClass::In,
                *target_ttl,
                RData::A(Ipv4Addr::new(192, 0, 2, 92)),
            ));
            return msg;
        }
        msg.answers.push(ResourceRecord::new(
            query.qname.clone(),
            RecordType::A,
            RecordClass::In,
            self.ttl,
            RData::A(Ipv4Addr::new(192, 0, 2, 91)),
        ));
        msg
    }
}

impl Upstream for ControlledUpstream {
    fn id(&self) -> UpstreamId {
        self.id.clone()
    }

    fn kind(&self) -> UpstreamKind {
        UpstreamKind::Forwarder
    }

    fn resolve(
        &self,
        query: &Question,
        _deadline: Instant,
    ) -> impl Future<Output = Result<UpstreamResponse, UpstreamError>> + Send {
        let id = self.id.clone();
        let message = self.build_message(query);
        let calls = Arc::clone(&self.calls);
        let in_flight = Arc::clone(&self.in_flight);
        let max_in_flight = Arc::clone(&self.max_in_flight);
        let started = Arc::clone(&self.started);
        let release = Arc::clone(&self.release);
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let active = in_flight.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            max_in_flight.fetch_max(active, Ordering::SeqCst);
            started.notify_waiters();
            release.wait().await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(UpstreamResponse {
                message,
                answered_by: id,
                kind: UpstreamKind::Forwarder,
                elapsed: Duration::ZERO,
                via_tcp: false,
                raced_count: 1,
            })
        }
    }
}

struct TestPoolArgs<S> {
    strategy: S,
    members: Vec<ControlledUpstream>,
}

fn make_pool<S>(
    clock: &Arc<TestClock>,
    args: TestPoolArgs<S>,
) -> Arc<UpstreamPool<S, ControlledUpstream, TestClock>>
where
    S: styx_resolution::SelectionStrategy,
{
    let members = args
        .members
        .into_iter()
        .map(|upstream| {
            let id = upstream.id();
            PoolMember::new(
                id,
                upstream,
                Weight::new(1),
                CanaryConfig {
                    qname: Name::from_ascii("canary.test.").expect("canary"),
                    qtype: RecordType::A,
                    timeout: Duration::from_secs(1),
                },
            )
        })
        .collect();
    Arc::new(UpstreamPool::new(
        members,
        args.strategy,
        Arc::clone(clock),
        CircuitConfig {
            failure_threshold: 3,
            open_cooldown: Duration::from_secs(30),
            half_open_successes: 1,
        },
        ProbePolicy::new(ProbeConfig::default()),
    ))
}

struct Fixture<S = OrderedFailover> {
    stage: Arc<CacheStage<ShardedAnswerCache<TestClock>, S, ControlledUpstream, TestClock>>,
    cache: Arc<ShardedAnswerCache<TestClock>>,
    clock: Arc<TestClock>,
    upstream: ControlledUpstream,
}

fn build_fixture(toml_config: &str, upstream: ControlledUpstream) -> Fixture<OrderedFailover> {
    let config = CacheConfig::from_toml_str(toml_config).expect("valid [cache]");
    let clock = Arc::new(TestClock::new());
    let cache = Arc::new(
        ShardedAnswerCache::new(Arc::clone(&clock), config.capacity, config.shards)
            .expect("sized cache"),
    );
    let pool = make_pool(
        &clock,
        TestPoolArgs {
            strategy: OrderedFailover::new(),
            members: vec![upstream.clone()],
        },
    );
    let stage = Arc::new(CacheStage::from_config(
        Arc::clone(&cache),
        pool,
        &config,
        Arc::clone(&clock),
        Duration::from_secs(5),
    ));
    Fixture {
        stage,
        cache,
        clock,
        upstream,
    }
}

fn query_context(qname: &str, clock: &TestClock) -> RequestContext {
    let mut query = Message::new(Header::new_query(0x9100, Opcode::Query, true));
    query.questions.push(Question::new(
        Name::from_ascii(qname).expect("valid name"),
        RecordType::A,
        RecordClass::In,
    ));
    RequestContext::new(
        query,
        ClientId::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Transport::Udp,
        MaxResponseSize::classic(),
        MaxResponseSize::classic(),
        clock.now_monotonic(),
    )
}

fn is_cache_hit(outcome: &ResolutionOutcome) -> bool {
    matches!(
        outcome,
        ResolutionOutcome::Resolved {
            source: ResolvedSource::CacheHit,
            ..
        }
    )
}

async fn wait_for_admitted(cache: &ShardedAnswerCache<TestClock>, target: u64) {
    tokio::time::timeout(REAL_TIME_BUDGET, async {
        while cache.stats().admitted < target {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("cache admission reached target");
}

async fn wait_for_in_flight(upstream: &ControlledUpstream, target: usize) {
    tokio::time::timeout(REAL_TIME_BUDGET, async {
        while upstream.in_flight.load(Ordering::SeqCst) < target {
            upstream.started.notified().await;
        }
    })
    .await
    .expect("upstream in-flight reached target");
}

#[tokio::test]
async fn repeated_queries_across_ttl_boundary_never_miss() {
    let fixture = build_fixture("[cache]\n", ControlledUpstream::open("u1", 60, false));
    let name = "hot.example.";

    // t = 0: initial cold miss (admitted deadline = 60s).
    let first = fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("miss");
    assert!(!is_cache_hit(first.outcome()));

    // t = 10: hit #1 (outside final 10%).
    fixture.clock.advance(Duration::from_secs(10));
    let hit1 = fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("hit 1");
    assert!(is_cache_hit(hit1.outcome()));
    assert_eq!(fixture.upstream.calls.load(Ordering::SeqCst), 1);

    // t = 55: hit #2 (remaining 5s <= 6s) triggers prefetch #1 (new deadline = 115s).
    fixture.clock.advance(Duration::from_secs(45));
    let hit2 = fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("hit 2");
    assert!(is_cache_hit(hit2.outcome()));
    wait_for_admitted(&fixture.cache, 2).await;

    // t = 61: past original expiry (60s), still a cache hit.
    fixture.clock.advance(Duration::from_secs(6));
    let after_first = fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("post-boundary hit");
    assert!(is_cache_hit(after_first.outcome()));
    assert_eq!(fixture.cache.stats().misses, 1);

    // t = 110: second hit on refreshed entry (remaining 5s <= 6s) triggers prefetch #2.
    fixture.clock.advance(Duration::from_secs(49));
    let cycle2 = fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("cycle 2 prefetch trigger");
    assert!(is_cache_hit(cycle2.outcome()));
    wait_for_admitted(&fixture.cache, 3).await;

    // t = 121: past second expiry (115s), still a cache hit.
    fixture.clock.advance(Duration::from_secs(11));
    let after_second = fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("second post-boundary hit");
    assert!(is_cache_hit(after_second.outcome()));
    assert_eq!(fixture.cache.stats().misses, 1);
    assert_eq!(fixture.upstream.calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn single_hit_never_prefetches() {
    let fixture = build_fixture("[cache]\n", ControlledUpstream::open("u1", 60, false));
    let name = "once.example.";

    fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("miss");
    fixture.clock.advance(Duration::from_secs(55));
    let hit = fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("single hit");
    assert!(is_cache_hit(hit.outcome()));

    tokio::time::sleep(SETTLE_DELAY).await;
    assert_eq!(fixture.upstream.calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.cache.stats().admitted, 1);

    // Verify custom threshold N = 3: 2nd hit does not prefetch, 3rd hit does.
    let custom = build_fixture(
        "[cache]\nprefetch_min_hits = 3\n",
        ControlledUpstream::open("u1", 60, false),
    );
    custom
        .stage
        .handle_terminal(&query_context("three.example.", &custom.clock))
        .await
        .expect("miss");
    custom.clock.advance(Duration::from_secs(55));
    custom
        .stage
        .handle_terminal(&query_context("three.example.", &custom.clock))
        .await
        .expect("hit 1");
    custom
        .stage
        .handle_terminal(&query_context("three.example.", &custom.clock))
        .await
        .expect("hit 2");
    tokio::time::sleep(SETTLE_DELAY).await;
    assert_eq!(custom.upstream.calls.load(Ordering::SeqCst), 1);

    custom
        .stage
        .handle_terminal(&query_context("three.example.", &custom.clock))
        .await
        .expect("hit 3");
    wait_for_admitted(&custom.cache, 2).await;
    assert_eq!(custom.upstream.calls.load(Ordering::SeqCst), 2);
}

async fn wait_for_admitted_within(
    cache: &ShardedAnswerCache<TestClock>,
    target: u64,
    budget: Duration,
) -> bool {
    tokio::time::timeout(budget, async {
        while cache.stats().admitted < target {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .is_ok()
}

async fn try_trigger_another_prefetch(fixture: &Fixture, names: &[&str], target: u64) -> bool {
    for name in names {
        fixture
            .stage
            .handle_terminal(&query_context(name, &fixture.clock))
            .await
            .expect("retry hit");
        if wait_for_admitted_within(&fixture.cache, target, Duration::from_millis(50)).await {
            return true;
        }
    }
    false
}

#[tokio::test]
async fn concurrent_prefetches_respect_configured_bound() {
    let fixture = build_fixture(
        "[cache]\nprefetch_max_concurrent = 2\n",
        ControlledUpstream::open("u1", 60, false),
    );
    let names = [
        "p0.example.",
        "p1.example.",
        "p2.example.",
        "p3.example.",
        "p4.example.",
        "p5.example.",
    ];

    // Warm all 6 names (admitted = 6).
    for name in names {
        fixture
            .stage
            .handle_terminal(&query_context(name, &fixture.clock))
            .await
            .expect("miss");
    }
    fixture.clock.advance(Duration::from_secs(10));
    for name in names {
        fixture
            .stage
            .handle_terminal(&query_context(name, &fixture.clock))
            .await
            .expect("hit 1");
    }

    // Hold upstream replies so triggered prefetches overlap.
    fixture.upstream.max_in_flight.store(0, Ordering::SeqCst);
    fixture.upstream.release.close();
    fixture.clock.advance(Duration::from_secs(45));
    for name in names {
        let hit = fixture
            .stage
            .handle_terminal(&query_context(name, &fixture.clock))
            .await
            .expect("hit 2");
        assert!(is_cache_hit(hit.outcome()));
    }

    wait_for_in_flight(&fixture.upstream, 2).await;
    tokio::time::sleep(SETTLE_DELAY).await;
    assert_eq!(fixture.upstream.max_in_flight.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.upstream.in_flight.load(Ordering::SeqCst), 2);

    // Release gate: permits are returned and another waiting name can prefetch.
    fixture.upstream.release.open();
    wait_for_admitted(&fixture.cache, 8).await;

    let triggered = try_trigger_another_prefetch(&fixture, &names, 9).await;
    assert!(triggered, "released permits must allow subsequent prefetch");
}

async fn warm_and_hit_in_window<S>(
    stage: &CacheStage<ShardedAnswerCache<TestClock>, S, ControlledUpstream, TestClock>,
    clock: &TestClock,
    names: [&str; 2],
) where
    S: styx_resolution::SelectionStrategy + 'static,
{
    for name in names {
        stage
            .handle_terminal(&query_context(name, clock))
            .await
            .expect("miss");
    }
    clock.advance(Duration::from_secs(10));
    for name in names {
        stage
            .handle_terminal(&query_context(name, clock))
            .await
            .expect("hit 1");
    }
    clock.advance(Duration::from_secs(45));
    for name in names {
        stage
            .handle_terminal(&query_context(name, clock))
            .await
            .expect("hit 2");
    }
}

#[tokio::test]
async fn ordered_main_with_race_conditional_prefetches_only_main() {
    let config = CacheConfig::from_toml_str("[cache]\n").expect("valid [cache]");
    let clock = Arc::new(TestClock::new());
    let cache = Arc::new(
        ShardedAnswerCache::new(Arc::clone(&clock), config.capacity, config.shards)
            .expect("sized cache"),
    );
    let main_ordered = ControlledUpstream::open("main-ordered", 60, false);
    let cond_race = ControlledUpstream::open("cond-race", 60, false);
    let stage = CacheStage::from_config(
        Arc::clone(&cache),
        make_pool(
            &clock,
            TestPoolArgs {
                strategy: ConfiguredStrategy::from_name(StrategyName::OrderedFailover),
                members: vec![main_ordered.clone()],
            },
        ),
        &config,
        Arc::clone(&clock),
        Duration::from_secs(5),
    )
    .with_conditional(ConditionalRoutes::new(vec![ConditionalRoute {
        domains: vec![Name::from_ascii("lan.").expect("lan")],
        target: make_pool(
            &clock,
            TestPoolArgs {
                strategy: ConfiguredStrategy::from_name(StrategyName::Race),
                members: vec![cond_race.clone()],
            },
        ),
    }]));

    warm_and_hit_in_window(&stage, &clock, ["main.example.", "router.lan."]).await;
    wait_for_admitted(&cache, 3).await;
    tokio::time::sleep(SETTLE_DELAY).await;
    assert_eq!(main_ordered.calls.load(Ordering::SeqCst), 2);
    assert_eq!(cond_race.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn race_main_with_ordered_conditional_prefetches_only_conditional() {
    let config = CacheConfig::from_toml_str("[cache]\n").expect("valid [cache]");
    let clock = Arc::new(TestClock::new());
    let cache = Arc::new(
        ShardedAnswerCache::new(Arc::clone(&clock), config.capacity, config.shards)
            .expect("sized cache"),
    );
    let main_race_a = ControlledUpstream::open("race-a", 60, false);
    let main_race_b = ControlledUpstream::open("race-b", 60, false);
    let cond_ordered = ControlledUpstream::open("cond-ordered", 60, false);
    let stage = CacheStage::from_config(
        Arc::clone(&cache),
        make_pool(
            &clock,
            TestPoolArgs {
                strategy: ConfiguredStrategy::from_name(StrategyName::Race),
                members: vec![main_race_a.clone(), main_race_b.clone()],
            },
        ),
        &config,
        Arc::clone(&clock),
        Duration::from_secs(5),
    )
    .with_conditional(ConditionalRoutes::new(vec![ConditionalRoute {
        domains: vec![Name::from_ascii("lan.").expect("lan")],
        target: make_pool(
            &clock,
            TestPoolArgs {
                strategy: ConfiguredStrategy::from_name(StrategyName::OrderedFailover),
                members: vec![cond_ordered.clone()],
            },
        ),
    }]));

    warm_and_hit_in_window(&stage, &clock, ["main.example.", "router.lan."]).await;
    wait_for_admitted(&cache, 3).await;
    tokio::time::sleep(SETTLE_DELAY).await;
    assert_eq!(main_race_a.calls.load(Ordering::SeqCst), 1);
    assert_eq!(main_race_b.calls.load(Ordering::SeqCst), 1);
    assert_eq!(cond_ordered.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn prefetch_coalesces_with_in_flight_miss() {
    let fixture = build_fixture("[cache]\n", ControlledUpstream::open("u1", 60, false));
    let name = "coalesce.example.";

    fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("miss");
    fixture.clock.advance(Duration::from_secs(10));
    fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("hit 1");

    // Gate upstream so the background prefetch stays in flight past TTL expiry.
    fixture.upstream.release.close();
    fixture.clock.advance(Duration::from_secs(45));
    fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("hit 2 triggers prefetch");
    wait_for_in_flight(&fixture.upstream, 1).await;

    // Cross expiry boundary and issue a live client query; it must join the prefetch flight.
    fixture.clock.advance(Duration::from_secs(6));
    let live_stage = Arc::clone(&fixture.stage);
    let live_ctx = query_context(name, &fixture.clock);
    let live = tokio::spawn(async move { live_stage.handle_terminal(&live_ctx).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    fixture.upstream.release.open();

    let live_res = live.await.expect("live join").expect("live ok");
    assert_eq!(live_res.message().header.rcode, ResponseCode::NOERROR);
    assert!(!is_cache_hit(live_res.outcome()));
    wait_for_admitted(&fixture.cache, 2).await;
    assert_eq!(fixture.upstream.calls.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.upstream.in_flight.load(Ordering::SeqCst), 0);

    // After the refreshed entry expires, no stale flight remains registered.
    fixture.clock.advance(Duration::from_secs(61));
    let later = fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("post-expiry miss");
    assert!(!is_cache_hit(later.outcome()));
    assert_eq!(fixture.upstream.calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn prefetch_handles_composite_cname_chain_using_earliest_deadline() {
    let fixture = build_fixture(
        "[cache]\n",
        ControlledUpstream::cname_chain("u1", 120, "target.example.", 60),
    );
    let name = "alias.example.";

    fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("miss");
    fixture.clock.advance(Duration::from_secs(10));
    fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("hit 1");

    // t = 52s: 8s left on earliest deadline (60s) — inside 10% of 120s, outside 10% of 60s.
    fixture.clock.advance(Duration::from_secs(42));
    fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("hit 2");
    tokio::time::sleep(SETTLE_DELAY).await;
    assert_eq!(fixture.upstream.calls.load(Ordering::SeqCst), 1);

    // t = 55s: 5s left on earliest deadline (60s) -> triggers prefetch.
    fixture.clock.advance(Duration::from_secs(3));
    fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("hit 3");
    wait_for_admitted(&fixture.cache, 2).await;
    assert_eq!(fixture.upstream.calls.load(Ordering::SeqCst), 2);

    fixture.clock.advance(Duration::from_secs(6));
    let after = fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("post-boundary hit");
    assert!(is_cache_hit(after.outcome()));
    assert_eq!(fixture.cache.stats().misses, 1);
}

#[tokio::test]
async fn prefetch_uses_effective_clamped_ttl_and_handles_negative_entries() {
    // Upstream TTL 100s clamped to ceiling 60s -> window is last 6s (t >= 54s).
    let clamped = build_fixture(
        "[cache]\nttl_ceiling_secs = 60\n",
        ControlledUpstream::open("u1", 100, false),
    );
    let name = "clamped.example.";
    clamped
        .stage
        .handle_terminal(&query_context(name, &clamped.clock))
        .await
        .expect("miss");
    clamped.clock.advance(Duration::from_secs(10));
    clamped
        .stage
        .handle_terminal(&query_context(name, &clamped.clock))
        .await
        .expect("hit 1");
    clamped.clock.advance(Duration::from_secs(42));
    // t = 52s: 8s left (inside 10% of unclamped 100s, outside 10% of clamped 60s).
    clamped
        .stage
        .handle_terminal(&query_context(name, &clamped.clock))
        .await
        .expect("hit 2");
    tokio::time::sleep(SETTLE_DELAY).await;
    assert_eq!(clamped.upstream.calls.load(Ordering::SeqCst), 1);

    // t = 55s: 5s left (inside 10% of clamped 60s).
    clamped.clock.advance(Duration::from_secs(3));
    clamped
        .stage
        .handle_terminal(&query_context(name, &clamped.clock))
        .await
        .expect("hit 3");
    wait_for_admitted(&clamped.cache, 2).await;
    assert_eq!(clamped.upstream.calls.load(Ordering::SeqCst), 2);

    // Negative entry (NXDOMAIN, SOA TTL/MINIMUM 60s) also prefetches.
    let negative = build_fixture("[cache]\n", ControlledUpstream::open("u1", 60, true));
    let neg_name = "missing.example.";
    negative
        .stage
        .handle_terminal(&query_context(neg_name, &negative.clock))
        .await
        .expect("miss");
    negative.clock.advance(Duration::from_secs(10));
    negative
        .stage
        .handle_terminal(&query_context(neg_name, &negative.clock))
        .await
        .expect("hit 1");
    negative.clock.advance(Duration::from_secs(45));
    negative
        .stage
        .handle_terminal(&query_context(neg_name, &negative.clock))
        .await
        .expect("hit 2");
    wait_for_admitted(&negative.cache, 2).await;

    negative.clock.advance(Duration::from_secs(6));
    let post_expiry = negative
        .stage
        .handle_terminal(&query_context(neg_name, &negative.clock))
        .await
        .expect("post-expiry negative hit");
    assert!(is_cache_hit(post_expiry.outcome()));
    assert_eq!(negative.cache.stats().misses, 1);
}

#[tokio::test]
async fn prefetch_disabled_skips_background_refresh() {
    let fixture = build_fixture(
        "[cache]\nprefetch_enabled = false\n",
        ControlledUpstream::open("u1", 60, false),
    );
    let name = "disabled.example.";
    fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("miss");
    fixture.clock.advance(Duration::from_secs(10));
    fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("hit 1");
    fixture.clock.advance(Duration::from_secs(45));
    fixture
        .stage
        .handle_terminal(&query_context(name, &fixture.clock))
        .await
        .expect("hit 2");
    tokio::time::sleep(SETTLE_DELAY).await;
    assert_eq!(fixture.upstream.calls.load(Ordering::SeqCst), 1);
}
