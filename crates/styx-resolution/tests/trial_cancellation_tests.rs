//! A half-open trial that is dropped before it reports must give its slot back.
//!
//! Covers the three ways a trial is cancelled without recording an outcome: a race
//! loser aborted by the winner, the global query deadline, and a cancelled probe. Also
//! covers the opposite case, a query that reports while another one is the trial, and that
//! a trial which does report, raced or probed, is recorded with its own admission.

#![allow(clippy::expect_used)]

mod harness;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use harness::{CommandableUpstream, TestClock, UpstreamBehavior};
use styx_core::{Clock, UpstreamId};
use styx_proto::{Name, Question, RecordClass, RecordType};
use styx_resolution::{
    CanaryConfig, CircuitConfig, CircuitState, Do53Forwarder, EdnsBufferSize, OrderedFailover,
    PoolError, PoolMember, ProbeConfig, ProbePolicy, ProbeScheduler, RaceAll, SelectionStrategy,
    UpstreamPool,
};
use tokio::net::UdpSocket;

const COOLDOWN: Duration = Duration::from_secs(30);
const PAST_COOLDOWN: Duration = Duration::from_secs(35);
const TRIAL_DELAY: Duration = Duration::from_millis(250);
const CANCEL_AFTER: Duration = Duration::from_millis(50);
const REPLY_TIMEOUT: Duration = Duration::from_millis(500);
/// Only a bound on a broken run: no test waits this long.
const HELD_REPLY_TIMEOUT: Duration = Duration::from_secs(30);

fn question() -> Question {
    let name = Name::from_ascii("trial.test.").unwrap_or_else(|_| Name::root());
    Question::new(name, RecordType::A, RecordClass::In)
}

fn member(
    id: &str,
    upstream: &CommandableUpstream,
    clock: &Arc<TestClock>,
) -> PoolMember<Do53Forwarder<TestClock>> {
    member_at(id, upstream.udp_addr(), REPLY_TIMEOUT, clock)
}

fn member_at(
    id: &str,
    address: SocketAddr,
    reply_timeout: Duration,
    clock: &Arc<TestClock>,
) -> PoolMember<Do53Forwarder<TestClock>> {
    let id = UpstreamId::new(id);
    let forwarder = Do53Forwarder::new(
        id.clone(),
        address,
        EdnsBufferSize::default(),
        reply_timeout,
        reply_timeout,
        clock.clone(),
    );
    let canary = CanaryConfig {
        qname: Name::from_ascii("canary.check.").unwrap_or_else(|_| Name::root()),
        qtype: RecordType::A,
        timeout: Duration::from_millis(500),
    };
    PoolMember::new(id, forwarder, styx_resolution::Weight::new(1), canary)
}

fn trip_after_one_fault() -> CircuitConfig {
    CircuitConfig {
        failure_threshold: 1,
        open_cooldown: COOLDOWN,
        half_open_successes: 1,
    }
}

fn deadline(clock: &TestClock) -> std::time::Instant {
    let now = clock.now_monotonic();
    now.checked_add(Duration::from_secs(5)).unwrap_or(now)
}

fn available(
    pool: &UpstreamPool<
        impl styx_resolution::SelectionStrategy,
        Do53Forwarder<TestClock>,
        TestClock,
    >,
    index: usize,
) -> bool {
    let views = pool.snapshot();
    views.get(index).is_some_and(|view| view.available)
}

/// The circuit of the pool's only member.
fn circuit(
    pool: &UpstreamPool<impl SelectionStrategy, Do53Forwarder<TestClock>, TestClock>,
) -> CircuitState {
    pool.snapshot().first().expect("view").circuit
}

#[tokio::test]
async fn race_loser_aborted_half_open_is_probed_again_once_the_winner_fails() {
    let clock = Arc::new(TestClock::new());
    let fast = CommandableUpstream::start().await.expect("fast start");
    let slow = CommandableUpstream::start().await.expect("slow start");
    let pool = UpstreamPool::new(
        vec![member("fast", &fast, &clock), member("slow", &slow, &clock)],
        RaceAll::new(),
        clock.clone(),
        trip_after_one_fault(),
        ProbePolicy::new(ProbeConfig::default()),
    );

    // `slow` refuses once while `fast` is still answering: it trips Open.
    fast.set_behavior(UpstreamBehavior::Delay(Duration::from_millis(150)));
    slow.set_behavior(UpstreamBehavior::Refused);
    pool.resolve(&question(), deadline(&clock))
        .await
        .expect("fast answers");
    assert!(matches!(
        pool.snapshot()[1].circuit,
        CircuitState::Open { .. }
    ));

    // Past the cool-down `slow` is admitted as a trial, but `fast` wins and aborts it.
    clock.advance(PAST_COOLDOWN);
    fast.set_behavior(UpstreamBehavior::Normal);
    slow.set_behavior(UpstreamBehavior::Delay(TRIAL_DELAY));
    let winner = pool
        .resolve(&question(), deadline(&clock))
        .await
        .expect("fast wins");
    assert_eq!(winner.answered_by, UpstreamId::new("fast"));
    assert!(
        available(&pool, 1),
        "the aborted trial must not lock `slow` out"
    );

    // `fast` starts failing: `slow` has to be tried and answer.
    fast.set_behavior(UpstreamBehavior::Refused);
    slow.set_behavior(UpstreamBehavior::Normal);
    let answer = pool
        .resolve(&question(), deadline(&clock))
        .await
        .expect("slow answers");
    assert_eq!(answer.answered_by, UpstreamId::new("slow"));
}

#[tokio::test]
async fn deadline_cancelled_trial_frees_the_member_and_is_not_a_fault() {
    let clock = Arc::new(TestClock::new());
    let upstream = CommandableUpstream::start().await.expect("upstream start");
    let pool = UpstreamPool::new(
        vec![member("only", &upstream, &clock)],
        OrderedFailover::new(),
        clock.clone(),
        trip_after_one_fault(),
        ProbePolicy::new(ProbeConfig::default()),
    );

    upstream.set_behavior(UpstreamBehavior::Refused);
    let _ = pool.resolve(&question(), deadline(&clock)).await;
    clock.advance(PAST_COOLDOWN);
    let before = pool.members()[0].health.read().expect("health").clone();

    // The pipeline's global deadline drops the whole resolution mid-trial.
    upstream.set_behavior(UpstreamBehavior::Delay(TRIAL_DELAY));
    let cancelled =
        tokio::time::timeout(CANCEL_AFTER, pool.resolve(&question(), deadline(&clock))).await;
    assert!(
        cancelled.is_err(),
        "the trial must still be running when cancelled"
    );

    assert!(
        available(&pool, 0),
        "a cancelled trial must not lock the member out"
    );
    let after = pool.members()[0].health.read().expect("health").clone();
    assert!(!matches!(after.circuit(), CircuitState::Open { .. }));
    assert_eq!(after.consecutive_failures(), before.consecutive_failures());
    assert_eq!(after.refused_replies(), before.refused_replies());
    assert_eq!(after.srtt(), before.srtt());
}

#[tokio::test]
async fn cancelled_probe_keeps_the_cooldown_it_skipped() {
    let clock = Arc::new(TestClock::new());
    let upstream = CommandableUpstream::start().await.expect("upstream start");
    let pool = Arc::new(UpstreamPool::new(
        vec![member("only", &upstream, &clock)],
        OrderedFailover::new(),
        clock.clone(),
        trip_after_one_fault(),
        ProbePolicy::new(ProbeConfig::default()),
    ));

    upstream.set_behavior(UpstreamBehavior::Refused);
    let _ = pool.resolve(&question(), deadline(&clock)).await;
    assert!(!available(&pool, 0));

    upstream.set_behavior(UpstreamBehavior::Delay(TRIAL_DELAY));
    let scheduler = ProbeScheduler::new(pool.clone(), clock.clone(), CANCEL_AFTER);
    let cancelled =
        tokio::time::timeout(CANCEL_AFTER, scheduler.probe_once(&UpstreamId::new("only"))).await;
    assert!(
        cancelled.is_err(),
        "the probe must still be running when cancelled"
    );

    assert!(
        matches!(pool.snapshot()[0].circuit, CircuitState::Open { .. }),
        "a probe cancelled before the cool-down puts the circuit back to Open"
    );
    assert!(
        !available(&pool, 0),
        "a cancelled probe must not skip the cool-down it was owed"
    );

    clock.advance(PAST_COOLDOWN);
    assert!(
        available(&pool, 0),
        "once the cool-down elapses a cancelled probe leaves the member available"
    );
}

/// An upstream whose replies the test sends itself, in whatever order the race needs.
struct ManualUpstream {
    socket: UdpSocket,
}

struct HeldQuery {
    bytes: Vec<u8>,
    client: SocketAddr,
}

impl ManualUpstream {
    async fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        Self { socket }
    }

    async fn receive(&self) -> HeldQuery {
        let mut bytes = vec![0_u8; 512];
        let (length, client) = self.socket.recv_from(&mut bytes).await.expect("query");
        bytes.truncate(length);
        HeldQuery { bytes, client }
    }

    /// Echoes the query back as an empty response carrying `rcode`.
    async fn reply(&self, query: HeldQuery, rcode: u8) {
        let mut bytes = query.bytes;
        *bytes.get_mut(2).expect("flags") |= 0x80;
        *bytes.get_mut(3).expect("flags") = rcode;
        self.socket
            .send_to(&bytes, query.client)
            .await
            .expect("reply");
    }
}

const NOERROR: u8 = 0;
const REFUSED: u8 = 5;

/// A query admitted while the circuit was closed answers after the circuit has tripped and
/// a half-open trial has started: the trial keeps the slot, and its own answer is counted.
async fn late_reply_does_not_take_over_the_running_trial<S>(strategy: S)
where
    S: SelectionStrategy + 'static,
{
    let clock = Arc::new(TestClock::new());
    let upstream = ManualUpstream::start().await;
    let address = upstream.socket.local_addr().expect("address");
    let pool = Arc::new(UpstreamPool::new(
        vec![member_at("only", address, HELD_REPLY_TIMEOUT, &clock)],
        strategy,
        clock.clone(),
        CircuitConfig {
            half_open_successes: 2,
            ..trip_after_one_fault()
        },
        ProbePolicy::new(ProbeConfig::default()),
    ));
    let dispatch = || {
        let pool = pool.clone();
        let deadline = deadline(&clock);
        tokio::spawn(async move { pool.resolve(&question(), deadline).await })
    };

    let late = dispatch();
    let late_query = upstream.receive().await;
    let tripping = dispatch();
    upstream.reply(upstream.receive().await, REFUSED).await;
    assert!(tripping.await.expect("join").is_err());
    clock.advance(PAST_COOLDOWN);
    let trial = dispatch();
    let trial_query = upstream.receive().await;
    let running = circuit(&pool);
    assert!(matches!(running, CircuitState::HalfOpen { trial: Some(_) }));

    upstream.reply(late_query, NOERROR).await;
    late.await.expect("join").expect("the late reply is served");
    assert_eq!(circuit(&pool), running);
    assert!(
        matches!(
            pool.resolve(&question(), deadline(&clock)).await,
            Err(PoolError::AllUpstreamsDown)
        ),
        "a second query must not run next to the trial"
    );

    upstream.reply(trial_query, NOERROR).await;
    trial.await.expect("join").expect("the trial answers");
    assert_eq!(
        circuit(&pool),
        CircuitState::HalfOpen { trial: None },
        "one of the two trials the circuit needs has succeeded"
    );
    let last = dispatch();
    upstream.reply(upstream.receive().await, NOERROR).await;
    last.await.expect("join").expect("the second trial answers");
    assert_eq!(circuit(&pool), CircuitState::Closed);
}

#[tokio::test]
async fn sequential_late_reply_does_not_take_over_the_running_trial() {
    late_reply_does_not_take_over_the_running_trial(OrderedFailover::new()).await;
}

#[tokio::test]
async fn raced_late_reply_does_not_take_over_the_running_trial() {
    late_reply_does_not_take_over_the_running_trial(RaceAll::new()).await;
}

#[tokio::test]
async fn a_refused_race_trial_reopens_the_circuit() {
    let clock = Arc::new(TestClock::new());
    let upstream = CommandableUpstream::start().await.expect("upstream start");
    let pool = UpstreamPool::new(
        vec![member("only", &upstream, &clock)],
        RaceAll::new(),
        clock.clone(),
        trip_after_one_fault(),
        ProbePolicy::new(ProbeConfig::default()),
    );
    upstream.set_behavior(UpstreamBehavior::Refused);
    let _ = pool.resolve(&question(), deadline(&clock)).await;
    clock.advance(PAST_COOLDOWN);

    let trial = pool.resolve(&question(), deadline(&clock)).await;

    assert!(matches!(trial, Err(PoolError::Exhausted { .. })));
    let since = clock.now_monotonic();
    assert_eq!(circuit(&pool), CircuitState::Open { since });
}

#[tokio::test]
async fn a_successful_probe_closes_an_open_circuit() {
    let clock = Arc::new(TestClock::new());
    let upstream = CommandableUpstream::start().await.expect("upstream start");
    let pool = Arc::new(UpstreamPool::new(
        vec![member("only", &upstream, &clock)],
        OrderedFailover::new(),
        clock.clone(),
        trip_after_one_fault(),
        ProbePolicy::new(ProbeConfig::default()),
    ));
    upstream.set_behavior(UpstreamBehavior::Refused);
    let _ = pool.resolve(&question(), deadline(&clock)).await;
    assert!(matches!(circuit(&pool), CircuitState::Open { .. }));

    upstream.set_behavior(UpstreamBehavior::Normal);
    let scheduler = ProbeScheduler::new(pool.clone(), clock.clone(), CANCEL_AFTER);
    scheduler.probe_once(&UpstreamId::new("only")).await;

    assert_eq!(circuit(&pool), CircuitState::Closed);
}
