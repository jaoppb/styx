//! A second validation that starts while a fetch still holds the pushed DS the first dropped.

use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};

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

    let mut misled = pin!(validator.judge(&response));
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
