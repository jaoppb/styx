//! When a fetch gets its replies, and when it gets to run at all.

use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use styx_core::{Upstream, UpstreamError, UpstreamId, UpstreamKind, UpstreamResponse};
use styx_dnssec::SignedRrset;
use styx_proto::Question;
use tokio::sync::Notify;

use super::*;
use crate::dnssec::material_cache::DsOrigin;
use crate::dnssec::pull::ConsultedZone;
use crate::dnssec::test_support::{forwarder_to, pool_of};
use crate::dnssec::zone_flights::ZoneFlights;

/// Holds every DS query back until a DNSKEY reply has come in.
#[derive(Clone)]
struct DnskeyFirst<U> {
    inner: U,
    dnskey_answered: Arc<Notify>,
}

impl<U: Upstream> Upstream for DnskeyFirst<U> {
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
            self.dnskey_answered.notified().await;
        }
        let response = self.inner.resolve(query, deadline).await;
        if query.qtype == RecordType::DNSKEY {
            self.dnskey_answered.notify_one();
        }
        response
    }
}

/// Holds the first DNSKEY query back until it is released, and says when it was asked.
#[derive(Clone)]
struct FirstDnskeyHeld<U> {
    inner: U,
    asked: Arc<AtomicBool>,
    first_asked: Arc<Notify>,
    release: Arc<Notify>,
}

impl<U: Upstream> Upstream for FirstDnskeyHeld<U> {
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
        if query.qtype == RecordType::DNSKEY && !self.asked.swap(true, Ordering::Relaxed) {
            self.first_asked.notify_one();
            self.release.notified().await;
        }
        self.inner.resolve(query, deadline).await
    }
}

/// The source of `fixture`, asking `upstream` instead.
fn source_over<U: Upstream + Clone + 'static>(
    upstream: U,
    fixture: &Fixture,
    anchor: &ZoneKey,
) -> PoolChainSource<OrderedFailover, U, TestClock> {
    PoolChainSource::new(
        pool_of(upstream, &fixture.clock),
        Arc::clone(&fixture.pushed),
        Arc::clone(&fixture.clock),
        Duration::from_secs(1),
        &TrustAnchors::new(anchor.anchor()),
        Nsec3IterationsCap::DEFAULT,
    )
}

/// Dropping a pushed DS does not reach the copy a fetch in flight took of it. Kept, what that
/// fetch builds would replace the pool's material and end the next validation Bogus again.
#[tokio::test]
async fn a_fetch_that_outlives_its_pushed_ds_does_not_replace_the_pools_material() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    let upstream = FirstDnskeyHeld {
        inner: forwarder_to(&fixture.upstream, &fixture.clock),
        asked: Arc::default(),
        first_asked: Arc::default(),
        release: Arc::default(),
    };
    let source = source_over(upstream.clone(), &fixture, &root);
    fixture.push_ds(&root, &com, &zone_key("com."));
    let expires_at = fixture.pushed.ds_for(&com.zone).unwrap().expires_at;
    let ds_origin = DsOrigin::Pushed { expires_at };

    let mut late = pin!(source.material(&com.zone, AcceptedDs::PushedOrPulled));
    tokio::select! {
        biased;
        () = upstream.first_asked.notified() => {}
        _ = &mut late => panic!("the fetch was not held"),
    }
    source.distrust(&[ConsultedZone {
        zone: com.zone.clone(),
        ds_origin,
    }]);
    let pulled = source.material(&com.zone, AcceptedDs::PulledOnly).await;
    assert!(pulled.is_ok());
    upstream.release.notify_one();

    assert_eq!(late.await.unwrap().ds_origin, ds_origin);
    let next = source.material(&com.zone, AcceptedDs::PushedOrPulled).await;
    assert_eq!(next, pulled);
}

/// Both queries go out at once, so either reply may be first. Keys that come before the DS are
/// kept until it says whether they are needed.
#[tokio::test]
async fn a_dnskey_answered_before_the_ds_still_makes_a_secure_delegation() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    let upstream = DnskeyFirst {
        inner: forwarder_to(&fixture.upstream, &fixture.clock),
        dnskey_answered: Arc::new(Notify::new()),
    };
    let source = source_over(upstream, &fixture, &root);

    let material = source
        .material(&com.zone, AcceptedDs::PushedOrPulled)
        .await
        .unwrap()
        .material;

    let expected = Delegation::Signed {
        ds: SignedRrset::new(vec![com.ds_record()], vec![root.sign(&[com.ds_record()])]),
        dnskey: com.dnskey_rrset(),
    };
    assert_eq!(material.delegation, expected);
    let com_query = |rtype| ("com.".to_string(), rtype);
    assert_eq!(
        fixture.asked(),
        [com_query(RecordType::DNSKEY), com_query(RecordType::DS)]
    );
}

/// A refused fetch says nothing about its zone. Remembered as a failure, a burst of cold zones
/// would leave the ones it crowded out without a verdict after it had passed.
#[tokio::test]
async fn a_fetch_refused_for_want_of_a_slot_is_not_remembered_as_a_failure() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let mut fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    fixture.source.flights = ZoneFlights::with_capacity(Arc::clone(&fixture.clock), 1);
    let source = &fixture.source;
    let held = name("held.");
    let release = Arc::new(Notify::new());
    let released = Arc::clone(&release);
    let unavailable = |zone: &Name| Err(ChainSourceError::Unavailable(zone.clone()));
    let held_outcome = unavailable(&held);

    let (_, refused) = tokio::join!(
        source
            .flights
            .join_or_lead(&held, AcceptedDs::PushedOrPulled, || async move {
                released.notified().await;
                held_outcome
            }),
        async {
            let refused = source.material(&com.zone, AcceptedDs::PushedOrPulled).await;
            release.notify_one();
            refused
        },
    );
    assert_eq!(refused, unavailable(&com.zone));
    assert_eq!(fixture.asked(), []);

    assert!(source
        .material(&com.zone, AcceptedDs::PushedOrPulled)
        .await
        .is_ok());
}
