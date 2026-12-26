//! Unit tests for [`BootRecoveryWorker`] and [`next_retry_delay`].

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use styx_core::{Sleeper, TestClock, TestSleeper};
use styx_proto::Name;
use tokio::sync::Notify;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::application::handle::MatcherHandle;
use crate::application::ingest::IngestService;
use crate::domain::adlist::{
    AdlistDefinition, AdlistId, AdlistSource, ContentType, FetchError, LastKnownGood, SanityChecks,
    StagingBuffer, StaleMarker,
};
use crate::domain::matcher::{GroupId, GroupMask, Verdict};
use crate::domain::ports::{AdlistFetcher, StoreError};

const LIST_ONE: AdlistId = AdlistId::new(1);
const LIST_TWO: AdlistId = AdlistId::new(2);
const REAL_TIME_BUDGET: Duration = Duration::from_secs(2);

struct ArmedSleeper {
    inner: TestSleeper,
    armed: Notify,
    recorded: Mutex<Vec<Duration>>,
}

impl ArmedSleeper {
    fn new(clock: Arc<TestClock>) -> Self {
        Self {
            inner: TestSleeper::new(clock),
            armed: Notify::new(),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn delays(&self) -> Vec<Duration> {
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

#[derive(Clone, Default)]
struct ScriptedFetcher {
    bodies: Arc<Mutex<HashMap<AdlistId, Result<String, FetchError>>>>,
    calls: Arc<Mutex<Vec<AdlistId>>>,
}

impl ScriptedFetcher {
    fn serve(&self, id: AdlistId, body: String) {
        self.bodies.lock().unwrap().insert(id, Ok(body));
    }

    fn fail(&self, id: AdlistId, error: FetchError) {
        self.bodies.lock().unwrap().insert(id, Err(error));
    }

    fn calls(&self) -> Vec<AdlistId> {
        self.calls.lock().unwrap().clone()
    }
}

impl AdlistFetcher for ScriptedFetcher {
    async fn fetch(
        &self,
        definition: &AdlistDefinition,
        byte_limit: usize,
    ) -> Result<StagingBuffer, FetchError> {
        self.calls.lock().unwrap().push(definition.id);
        let text = self.bodies.lock().unwrap()[&definition.id].clone()?;
        let mut buffer =
            StagingBuffer::new(Some(ContentType::new("text/plain".to_owned())), byte_limit);
        buffer.push(text.as_bytes())?;
        Ok(buffer)
    }
}

#[derive(Clone)]
struct MemoryStore {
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

fn list_of(prefix: &str, count: usize) -> String {
    (0..count)
        .map(|index| format!("0.0.0.0 {prefix}{index}.example.com\n"))
        .collect()
}

struct Harness {
    clock: Arc<TestClock>,
    sleeper: Arc<ArmedSleeper>,
    fetcher: ScriptedFetcher,
    handle: Arc<MatcherHandle>,
    worker:
        BootRecoveryWorker<ScriptedFetcher, MemoryStore, MemoryStore, Arc<TestClock>, ArmedSleeper>,
}

fn setup(ids: &[AdlistId]) -> Harness {
    let clock = Arc::new(TestClock::new());
    let sleeper = Arc::new(ArmedSleeper::new(Arc::clone(&clock)));
    let fetcher = ScriptedFetcher::default();
    let store = MemoryStore::new(ids);
    let handle = Arc::new(MatcherHandle::empty());
    let ingest = IngestService::new(
        fetcher.clone(),
        store.clone(),
        store,
        Arc::clone(&clock),
        SanityChecks::default(),
        256 * 1024,
    );
    let reload = Arc::new(ReloadService::new(Arc::clone(&handle), ingest, 10_000));
    let worker = BootRecoveryWorker::new(reload, Arc::clone(&sleeper));
    Harness {
        clock,
        sleeper,
        fetcher,
        handle,
        worker,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retries_double_from_30s_up_to_1800s_ceiling_and_stop_on_recovery() {
    let Harness {
        clock,
        sleeper,
        fetcher,
        handle,
        worker,
    } = setup(&[LIST_ONE]);
    fetcher.fail(LIST_ONE, FetchError::TimedOut);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(worker.run(shutdown));

    let expected = [30, 60, 120, 240, 480, 960, 1800, 1800];
    for (attempt, secs) in expected.iter().enumerate() {
        timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
            .await
            .expect("retry sleep armed");
        assert_eq!(
            sleeper.delays().last().copied(),
            Some(Duration::from_secs(*secs))
        );
        if attempt == expected.len() - 1 {
            fetcher.serve(LIST_ONE, list_of("ads", 60));
        }
        clock.advance(Duration::from_secs(*secs));
    }

    timeout(REAL_TIME_BUDGET, task)
        .await
        .expect("worker stopped after recovery")
        .expect("join");
    assert_eq!(
        sleeper.delays(),
        expected
            .into_iter()
            .map(Duration::from_secs)
            .collect::<Vec<_>>()
    );
    assert!(matches!(
        handle.load().evaluate(
            &Name::from_ascii("ads0.example.com").unwrap(),
            GroupMask::from_group(GroupId::IMPLICIT)
        ),
        Verdict::Blocked { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_failure_retries_only_the_missing_list() {
    let Harness {
        clock,
        sleeper,
        fetcher,
        handle,
        worker,
    } = setup(&[LIST_ONE, LIST_TWO]);
    fetcher.serve(LIST_ONE, list_of("good", 60));
    fetcher.fail(LIST_TWO, FetchError::TimedOut);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(worker.run(shutdown));

    timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
        .await
        .expect("retry sleep armed");
    assert_eq!(fetcher.calls(), vec![LIST_ONE, LIST_TWO]);

    fetcher.serve(LIST_TWO, list_of("late", 60));
    clock.advance(INITIAL_RETRY_DELAY);

    timeout(REAL_TIME_BUDGET, task)
        .await
        .expect("worker stopped after missing list recovered")
        .expect("join");
    assert_eq!(fetcher.calls(), vec![LIST_ONE, LIST_TWO, LIST_TWO]);
    assert!(matches!(
        handle.load().evaluate(
            &Name::from_ascii("late0.example.com").unwrap(),
            GroupMask::from_group(GroupId::IMPLICIT)
        ),
        Verdict::Blocked { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_during_sleep_exits_promptly() {
    let Harness {
        sleeper,
        fetcher,
        worker,
        ..
    } = setup(&[LIST_ONE]);
    fetcher.fail(LIST_ONE, FetchError::TimedOut);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(worker.run(shutdown.clone()));

    timeout(REAL_TIME_BUDGET, sleeper.armed.notified())
        .await
        .expect("retry sleep armed");
    shutdown.cancel();
    timeout(REAL_TIME_BUDGET, task)
        .await
        .expect("worker exited on cancellation")
        .expect("join");
}

#[test]
fn next_retry_delay_doubles_and_caps() {
    assert_eq!(
        next_retry_delay(Duration::from_secs(30)),
        Duration::from_secs(60)
    );
    assert_eq!(next_retry_delay(Duration::from_secs(1000)), MAX_RETRY_DELAY);
    assert_eq!(next_retry_delay(MAX_RETRY_DELAY), MAX_RETRY_DELAY);
}
