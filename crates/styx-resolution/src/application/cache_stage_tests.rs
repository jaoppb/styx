//! Unit tests for `CacheStage::resolve_coalesced` as a prefetch-ready seam (issue #84).

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use styx_core::{Clock, Upstream, UpstreamError, UpstreamId, UpstreamKind, UpstreamResponse};
use styx_proto::{
    Header, Message, Name, Opcode, Question, RData, RecordClass, RecordType, ResourceRecord, Ttl,
};
use tokio::sync::Notify;

use crate::application::cache_config::CacheConfig;
use crate::application::cache_stage::CacheStage;
use crate::application::pool::{PoolMember, UpstreamPool};
use crate::application::strategies::OrderedFailover;
use crate::application::terminal::TerminalHandler;
use crate::domain::cache::key::CacheKey;
use crate::domain::cache::port::AnswerCache;
use crate::domain::circuit::CircuitConfig;
use crate::domain::probe::{CanaryConfig, ProbeConfig, ProbePolicy};
use crate::domain::request::{ClientId, MaxResponseSize, RequestContext, Transport};
use crate::domain::weight::Weight;

struct SimpleClock(Instant);

impl Clock for SimpleClock {
    fn now_utc(&self) -> std::time::SystemTime {
        std::time::SystemTime::now()
    }

    fn now_monotonic(&self) -> Instant {
        self.0
    }
}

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
struct GatedUpstream {
    calls: Arc<AtomicUsize>,
    started: Arc<Gate>,
    release: Arc<Gate>,
}

impl Upstream for GatedUpstream {
    fn id(&self) -> UpstreamId {
        UpstreamId::new("gated")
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
        let release = Arc::clone(&self.release);
        let question = query.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            started.open();
            release.wait().await;
            let mut message = Message::response_to(0x1000, question.clone());
            message.answers.push(ResourceRecord::new(
                question.qname,
                RecordType::A,
                RecordClass::In,
                Ttl::from_secs(60),
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            ));
            Ok(UpstreamResponse {
                message,
                answered_by: UpstreamId::new("gated"),
                kind: UpstreamKind::Forwarder,
                elapsed: Duration::ZERO,
                via_tcp: false,
                raced_count: 1,
            })
        }
    }
}

struct MemoryCache(
    std::sync::Mutex<
        std::collections::HashMap<CacheKey, Arc<crate::domain::cache::entry::CacheEntry>>,
    >,
);

impl AnswerCache for MemoryCache {
    fn lookup(&self, key: &CacheKey) -> crate::domain::cache::port::Lookup {
        match self.0.lock().ok().and_then(|map| map.get(key).cloned()) {
            Some(entry) => crate::domain::cache::port::Lookup::Hit(entry),
            None => crate::domain::cache::port::Lookup::Miss,
        }
    }

    fn admit(
        &self,
        outcome: crate::domain::cache::admission_outcome::AdmissionOutcome,
    ) -> Result<crate::domain::cache::port::AdmittedCount, crate::domain::cache::error::CacheError>
    {
        let admitted = outcome.into_admitted();
        if let Some(entry) = admitted.entry {
            if let Ok(mut map) = self.0.lock() {
                map.insert(admitted.key, Arc::new(entry));
            }
            return Ok(crate::domain::cache::port::AdmittedCount::new(1));
        }
        Ok(crate::domain::cache::port::AdmittedCount::new(0))
    }

    fn purge_all(&self) -> crate::domain::cache::port::PurgedCount {
        crate::domain::cache::port::PurgedCount::new(0)
    }

    fn stats(&self) -> crate::domain::cache::stats::CacheStats {
        crate::domain::cache::stats::AtomicCacheCounters::new()
            .snapshot(0, crate::domain::cache::bytes::HeapBytes::zero())
    }
}

type TestStage = CacheStage<MemoryCache, OrderedFailover, GatedUpstream, SimpleClock>;

struct Fixture {
    stage: Arc<TestStage>,
    calls: Arc<AtomicUsize>,
    started: Arc<Gate>,
    release: Arc<Gate>,
    now: Instant,
}

fn build_fixture() -> Fixture {
    let calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(Gate::default());
    let release = Arc::new(Gate::default());
    let upstream = GatedUpstream {
        calls: Arc::clone(&calls),
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    };
    let now = Instant::now();
    let clock = Arc::new(SimpleClock(now));
    let pool = Arc::new(UpstreamPool::new(
        vec![PoolMember::new(
            UpstreamId::new("gated"),
            upstream,
            Weight::new(1),
            CanaryConfig {
                qname: Name::from_ascii("canary.test.").unwrap_or_else(|_| Name::root()),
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
    let cache = Arc::new(MemoryCache(std::sync::Mutex::new(
        std::collections::HashMap::new(),
    )));
    let stage = Arc::new(CacheStage::from_config(
        cache,
        pool,
        &CacheConfig::default(),
        clock,
        Duration::from_secs(2),
    ));
    Fixture {
        stage,
        calls,
        started,
        release,
        now,
    }
}

#[tokio::test]
async fn resolve_coalesced_shares_flight_with_handle_terminal() {
    let fixture = build_fixture();
    let question = Question::new(
        Name::from_ascii("prefetch.example.").unwrap(),
        RecordType::A,
        RecordClass::In,
    );
    let key = CacheKey::from_question(&question).unwrap();
    let deadline = fixture.now.checked_add(Duration::from_secs(2)).unwrap();
    let mut query = Message::new(Header::new_query(0x42, Opcode::Query, true));
    query.questions.push(question.clone());
    let ctx = RequestContext::new(
        query,
        ClientId::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Transport::Udp,
        MaxResponseSize::classic(),
        MaxResponseSize::classic(),
        fixture.now,
    );

    let prefetch_stage = Arc::clone(&fixture.stage);
    let prefetch = tokio::spawn(async move {
        prefetch_stage
            .resolve_coalesced(key, question, deadline)
            .await
    });
    fixture.started.wait().await;

    let live_stage = Arc::clone(&fixture.stage);
    let live = tokio::spawn(async move { live_stage.handle_terminal(&ctx).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    fixture.release.open();

    assert!(prefetch.await.unwrap().is_ok());
    assert!(live.await.unwrap().is_ok());
    assert_eq!(fixture.calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.stage.in_flight_count(), 0);
}
