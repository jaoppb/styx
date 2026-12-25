//! The second validation of an answer that ended Bogus on a pushed DS: when a fetch still
//! holds the DS the first one dropped, and when it settles nothing.

use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use styx_core::{Upstream, UpstreamError, UpstreamId, UpstreamKind, UpstreamResponse};
use styx_proto::Ttl;
use tokio::sync::Notify;

use super::*;
use crate::dnssec::material_cache::AcceptedDs;
use crate::dnssec::test_support::{forwarder_to, pool_of};

/// Reports the first two DNSKEY queries for `com.`, and holds the second one back until it is
/// released.
#[derive(Clone)]
struct SecondDnskeyHeld<U> {
    inner: U,
    asked: Arc<AtomicUsize>,
    first_asked: Arc<Notify>,
    second_asked: Arc<Notify>,
    release: Arc<Notify>,
}

impl<U> SecondDnskeyHeld<U> {
    fn new(inner: U) -> Self {
        Self {
            inner,
            asked: Arc::default(),
            first_asked: Arc::default(),
            second_asked: Arc::default(),
            release: Arc::default(),
        }
    }
}

impl<U: Upstream> Upstream for SecondDnskeyHeld<U> {
    fn id(&self) -> UpstreamId {
        self.inner.id()
    }

    fn kind(&self) -> UpstreamKind {
        self.inner.kind()
    }

    async fn resolve(
        &self,
        query: &Question,
        deadline: Instant,
    ) -> Result<UpstreamResponse, UpstreamError> {
        if query.qtype == RecordType::DNSKEY && query.qname == name("com.") {
            match self.asked.fetch_add(1, Ordering::Relaxed) {
                0 => self.first_asked.notify_one(),
                1 => {
                    self.second_asked.notify_one();
                    self.release.notified().await;
                }
                _ => {}
            }
        }
        self.inner.resolve(query, deadline).await
    }
}

/// `script` with a TTL of 0 on every DNSKEY RRset of `com.`, so that no fetch is held for the
/// next validation.
fn with_unheld_keys(mut script: ZoneScript) -> ZoneScript {
    let keys = script
        .answers
        .iter_mut()
        .filter(|answer| answer.rtype == RecordType::DNSKEY && answer.name == "com.");
    for record in keys.flat_map(|answer| &mut answer.records) {
        record.ttl = Ttl::from_secs(0);
    }
    script
}

/// Dropping a pushed DS does not reach the copy a fetch in flight took of it. A second
/// validation that joined that fetch would be misled by the same DS, and its verdict is final.
#[tokio::test]
async fn a_retry_does_not_join_a_fetch_that_still_holds_the_pushed_ds() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let script = with_unheld_keys(signed_world(&root, &com));
    let fixture = Fixture::over(root, com, script, FailureMode::HardFail).await;
    let upstream = SecondDnskeyHeld::new(forwarder_to(&fixture.upstream, &fixture.clock));
    let validator = validator_over(
        pool_of(upstream.clone(), &fixture.clock),
        Arc::clone(&fixture.pushed),
        &fixture.clock,
        QUERY_TIMEOUT,
        TrustAnchors::new(fixture.root.anchor()),
        ValidationPolicy::default(),
    );
    fixture.push_ds(&zone_key("com."));
    let www = name(SIGNED);
    let mut response = response_to(&www);
    response.answers = fixture.com.signed(vec![a_record(&www, 7)]);

    let retried = OnceLock::new();
    let mut misled = pin!(validator.judge(&response, &retried));
    tokio::select! {
        biased;
        () = upstream.first_asked.notified() => {}
        _ = &mut misled => panic!("judged before the first fetch ended"),
    }
    // Joins the fetch `misled` waits for, which has published its result once this returns.
    let first_fetch = validator
        .source
        .material(&fixture.com.zone, AcceptedDs::PushedOrPulled);
    let first_fetched = tokio::time::timeout(QUERY_TIMEOUT, first_fetch).await;
    assert!(first_fetched.expect("the first fetch had ended").is_ok());
    let mut other = pin!(validator
        .source
        .material(&fixture.com.zone, AcceptedDs::PushedOrPulled));
    tokio::select! {
        biased;
        () = upstream.second_asked.notified() => {}
        _ = &mut other => panic!("the first fetch was held"),
    }
    // One poll takes `misled` from that result to what its second validation waits for.
    tokio::select! {
        biased;
        _ = &mut misled => panic!("the second validation asked for nothing"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(fixture.pushed.ds_for(&fixture.com.zone), None);
    upstream.release.notify_one();

    assert_eq!(misled.await.verdict, ValidationVerdict::Secure);
}

/// Never answers a DS query, and says when it got one.
#[derive(Clone)]
struct DsHeld<U> {
    inner: U,
    ds_asked: Arc<Notify>,
}

impl<U: Upstream> Upstream for DsHeld<U> {
    fn id(&self) -> UpstreamId {
        self.inner.id()
    }

    fn kind(&self) -> UpstreamKind {
        self.inner.kind()
    }

    async fn resolve(
        &self,
        query: &Question,
        deadline: Instant,
    ) -> Result<UpstreamResponse, UpstreamError> {
        if query.qtype == RecordType::DS {
            self.ds_asked.notify_one();
            std::future::pending::<()>().await;
        }
        self.inner.resolve(query, deadline).await
    }
}

/// How often the default level warned of `verdict`, and whether it ran out of time.
fn warned(verdict: &str, out_of_time: bool) -> usize {
    let logged = test_log::logged();
    let failed = logged
        .lines()
        .filter(|line| line.contains("DNSSEC validation failed"));
    failed
        .filter(|line| line.contains(&format!("verdict={verdict} ")))
        .filter(|line| line.contains(&format!("out_of_time={out_of_time} ")))
        .count()
}

/// The pool's DS decides, but one that never comes decides nothing, and then the Bogus verdict
/// is all an operator has to go by.
#[tokio::test]
async fn a_bogus_verdict_is_warned_about_when_the_retry_runs_out_of_time() {
    let fixture = Fixture::boot(FailureMode::HardFail).await;
    let upstream = DsHeld {
        inner: forwarder_to(&fixture.upstream, &fixture.clock),
        ds_asked: Arc::default(),
    };
    let validator = validator_over(
        pool_of(upstream.clone(), &fixture.clock),
        Arc::clone(&fixture.pushed),
        &fixture.clock,
        SILENT_TIMEOUT,
        TrustAnchors::new(fixture.root.anchor()),
        ValidationPolicy {
            failure_mode: FailureMode::HardFail,
            ..ValidationPolicy::default()
        },
    );
    fixture.push_ds(&zone_key("com."));
    let www = name(SIGNED);
    let mut response = response_to(&www);
    response.answers = fixture.com.signed(vec![a_record(&www, 7)]);
    let now = fixture.clock.now_monotonic();
    let deadline = now.checked_add(QUERY_TIMEOUT).unwrap();

    let mut validating = pin!(validator.validate(&response, deadline));
    tokio::select! {
        biased;
        () = upstream.ds_asked.notified() => {}
        _ = &mut validating => panic!("ended before the retry asked for the DS"),
    }
    // The deadline then passes as soon as nothing else can run, however slow the machine.
    tokio::time::pause();
    let validation = validating.await;

    assert_eq!(validation.status, SecurityStatus::Indeterminate);
    assert_eq!(warned("Bogus", false), 1, "{}", test_log::logged());
    assert_eq!(warned("Indeterminate", true), 1, "{}", test_log::logged());
}

/// The same when the pool answers, but without the records a DS needs.
#[tokio::test]
async fn a_bogus_verdict_is_warned_about_when_the_retry_gets_no_chain_material() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let mut script = signed_world(&root, &com);
    script
        .answers
        .retain(|answer| answer.rtype != RecordType::DS);
    let fixture = Fixture::over(root, com, script, FailureMode::HardFail).await;
    fixture.push_ds(&zone_key("com."));

    let validation = fixture.judge(&fixture.com, QUERY_TIMEOUT).await;

    assert_eq!(validation.status, SecurityStatus::Indeterminate);
    assert_eq!(warned("Bogus", false), 1, "{}", test_log::logged());
    assert_eq!(warned("Indeterminate", false), 1, "{}", test_log::logged());
}
