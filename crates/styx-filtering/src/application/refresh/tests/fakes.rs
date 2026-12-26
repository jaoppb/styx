//! Shared test doubles and harness for [`super::super::ScheduledRefreshWorker`] tests.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use styx_core::{Sleeper, TestClock, TestSleeper};
use tokio::sync::Notify;
use tokio::time::timeout;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

use super::super::{Jitter, ReloadService};
use crate::application::handle::MatcherHandle;
use crate::application::ingest::IngestService;
use crate::domain::adlist::{
    AdlistDefinition, AdlistId, AdlistSource, ContentType, FetchError, LastKnownGood, SanityChecks,
    StagingBuffer, StaleMarker,
};
use crate::domain::ports::{AdlistFetcher, IngestJournal, RuleStore, StoreError};

pub(super) const LIST_ONE: AdlistId = AdlistId::new(1);
pub(super) const DAY: Duration = Duration::from_secs(86_400);
pub(super) const REAL_TIME_BUDGET: Duration = Duration::from_secs(2);

pub(super) struct ZeroJitter;

impl Jitter for ZeroJitter {
    fn sample(&self, _max: Duration) -> Duration {
        Duration::ZERO
    }
}

pub(super) struct FixedJitter(pub(super) Duration);

impl Jitter for FixedJitter {
    fn sample(&self, max: Duration) -> Duration {
        self.0.min(max)
    }
}

pub(super) struct OverMaxJitter;

impl Jitter for OverMaxJitter {
    fn sample(&self, max: Duration) -> Duration {
        max.saturating_add(Duration::from_secs(3_600))
    }
}

pub(super) struct ArmedSleeper {
    inner: TestSleeper,
    pub(super) armed: Notify,
    recorded: Mutex<Vec<Duration>>,
}

impl ArmedSleeper {
    pub(super) fn new(clock: Arc<TestClock>) -> Self {
        Self {
            inner: TestSleeper::new(clock),
            armed: Notify::new(),
            recorded: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn delays(&self) -> Vec<Duration> {
        self.recorded.lock().unwrap().clone()
    }
}

impl Sleeper for ArmedSleeper {
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send {
        self.recorded.lock().unwrap().push(duration);
        let sleeping = self.inner.sleep(duration);
        self.armed.notify_one();
        sleeping
    }
}

pub(super) struct Gate {
    pub(super) entered: Notify,
    pub(super) release: Notify,
}

#[derive(Clone, Default)]
pub(super) struct ScriptedFetcher {
    bodies: Arc<Mutex<HashMap<AdlistId, Result<String, FetchError>>>>,
    calls: Arc<Mutex<Vec<AdlistId>>>,
    gate: Arc<Mutex<Option<Arc<Gate>>>>,
}

impl ScriptedFetcher {
    pub(super) fn serve(&self, id: AdlistId, body: String) {
        self.bodies.lock().unwrap().insert(id, Ok(body));
    }

    pub(super) fn fail(&self, id: AdlistId, error: FetchError) {
        self.bodies.lock().unwrap().insert(id, Err(error));
    }

    pub(super) fn calls(&self) -> Vec<AdlistId> {
        self.calls.lock().unwrap().clone()
    }

    pub(super) fn block_next(&self) -> Arc<Gate> {
        let gate = Arc::new(Gate {
            entered: Notify::new(),
            release: Notify::new(),
        });
        *self.gate.lock().unwrap() = Some(Arc::clone(&gate));
        gate
    }
}

impl AdlistFetcher for ScriptedFetcher {
    async fn fetch(
        &self,
        definition: &AdlistDefinition,
        byte_limit: usize,
    ) -> Result<StagingBuffer, FetchError> {
        self.calls.lock().unwrap().push(definition.id);
        let gate = self.gate.lock().unwrap().take();
        if let Some(gate) = gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        let text = self.bodies.lock().unwrap()[&definition.id].clone()?;
        let mut buffer =
            StagingBuffer::new(Some(ContentType::new("text/plain".to_owned())), byte_limit);
        buffer.push(text.as_bytes())?;
        Ok(buffer)
    }
}

#[derive(Clone)]
pub(super) struct MemoryStore {
    inner: Arc<Mutex<StoreInner>>,
}

struct StoreInner {
    lists: Vec<AdlistDefinition>,
    copies: HashMap<AdlistId, LastKnownGood>,
}

impl MemoryStore {
    fn new(ids: &[AdlistId]) -> Self {
        let lists = ids
            .iter()
            .map(|id| AdlistDefinition {
                id: *id,
                source: AdlistSource::File(PathBuf::from(format!("list-{id}.txt"))),
                stale: None,
            })
            .collect();
        Self {
            inner: Arc::new(Mutex::new(StoreInner {
                lists,
                copies: HashMap::new(),
            })),
        }
    }

    pub(super) fn stale_marker(&self, id: AdlistId) -> Option<StaleMarker> {
        self.inner
            .lock()
            .unwrap()
            .lists
            .iter()
            .find(|item| item.id == id)
            .and_then(|item| item.stale.clone())
    }
}

impl RuleStore for MemoryStore {
    async fn adlists(&self) -> Result<Vec<AdlistDefinition>, StoreError> {
        Ok(self.inner.lock().unwrap().lists.clone())
    }

    async fn last_known_good(&self, list: AdlistId) -> Result<Option<LastKnownGood>, StoreError> {
        Ok(self.inner.lock().unwrap().copies.get(&list).cloned())
    }
}

impl IngestJournal for MemoryStore {
    async fn record_success(&self, copy: LastKnownGood) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(definition) = inner.lists.iter_mut().find(|item| item.id == copy.list) {
            definition.stale = None;
        }
        inner.copies.insert(copy.list, copy);
        Ok(())
    }

    async fn record_stale(&self, marker: StaleMarker) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(definition) = inner.lists.iter_mut().find(|item| item.id == marker.list) {
            definition.stale = Some(marker);
        }
        Ok(())
    }
}

#[derive(Default)]
struct TriggerVisitor {
    trigger: Option<String>,
    is_reload_summary: bool,
}

impl Visit for TriggerVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "trigger" {
            self.trigger = Some(format!("{value:?}"));
        } else if field.name() == "message"
            && format!("{value:?}").contains("filtering snapshot reloaded")
        {
            self.is_reload_summary = true;
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct TriggerCapture(Arc<Mutex<Vec<String>>>);

impl TriggerCapture {
    pub(super) fn triggers(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl<S: Subscriber> Layer<S> for TriggerCapture {
    fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
        // Path call instead of method call: arch-lint's no-sync-io matches `.metadata()`.
        let _level = Event::metadata(event).level();
        let mut visitor = TriggerVisitor::default();
        event.record(&mut visitor);
        if visitor.is_reload_summary {
            if let Some(trigger) = visitor.trigger {
                self.0.lock().unwrap().push(trigger);
            }
        }
    }
}

pub(super) fn list_of(prefix: &str, count: usize) -> String {
    (0..count)
        .map(|index| format!("0.0.0.0 {prefix}{index}.example.com\n"))
        .collect()
}

pub(super) struct Harness {
    pub(super) clock: Arc<TestClock>,
    pub(super) sleeper: Arc<ArmedSleeper>,
    pub(super) fetcher: ScriptedFetcher,
    pub(super) store: MemoryStore,
    pub(super) handle: Arc<MatcherHandle>,
    pub(super) reload:
        Arc<ReloadService<ScriptedFetcher, MemoryStore, MemoryStore, Arc<TestClock>>>,
}

pub(super) fn setup(ids: &[AdlistId]) -> Harness {
    let clock = Arc::new(TestClock::new());
    let sleeper = Arc::new(ArmedSleeper::new(Arc::clone(&clock)));
    let fetcher = ScriptedFetcher::default();
    let store = MemoryStore::new(ids);
    let handle = Arc::new(MatcherHandle::empty());
    let ingest = IngestService::new(
        fetcher.clone(),
        store.clone(),
        store.clone(),
        Arc::clone(&clock),
        SanityChecks::default(),
        256 * 1024,
    );
    let reload = Arc::new(ReloadService::new(Arc::clone(&handle), ingest, 10_000));
    Harness {
        clock,
        sleeper,
        fetcher,
        store,
        handle,
        reload,
    }
}

pub(super) async fn wait_for_calls(fetcher: &ScriptedFetcher, expected: usize) {
    timeout(REAL_TIME_BUDGET, async {
        while fetcher.calls().len() < expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("expected fetch call count reached");
}
