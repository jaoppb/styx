//! Tests for [`ReloadService`]: limit enforcement, blocking-thread execution, and ADR 0033 logs.

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::{mpsc, Arc, Mutex};

use styx_core::TestClock;
use styx_proto::Name;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

use super::*;
use crate::domain::adlist::{
    AdlistDefinition, AdlistId, AdlistSource, ContentType, FetchError, LastKnownGood, RejectReason,
    SanityChecks, StagingBuffer, StaleMarker,
};
use crate::domain::matcher::Verdict;
use crate::domain::ports::AdlistFetcher;

const LIST_ONE: AdlistId = AdlistId::new(1);
const LIST_TWO: AdlistId = AdlistId::new(2);
const BYTE_LIMIT: usize = 256 * 1024;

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
    manual: ManualRules,
}

impl MemoryStore {
    fn new(ids: &[AdlistId], manual: ManualRules) -> Self {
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
                manual,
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

    async fn manual_rules(&self) -> Result<ManualRules, StoreError> {
        Ok(self.inner.lock().unwrap().manual.clone())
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

struct LoggedEvent {
    level: Level,
    fields: HashMap<&'static str, String>,
}

impl Visit for LoggedEvent {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.fields.insert(field.name(), format!("{value:?}"));
    }
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<LoggedEvent>>>);

impl<S: Subscriber> Layer<S> for Capture {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut logged = LoggedEvent {
            // Path call instead of method call: arch-lint's no-sync-io matches `.metadata()`.
            level: *Event::metadata(event).level(),
            fields: HashMap::new(),
        };
        event.record(&mut logged);
        self.0.lock().unwrap().push(logged);
    }
}

impl Capture {
    fn install(&self) -> tracing::subscriber::DefaultGuard {
        tracing::subscriber::set_default(tracing_subscriber::registry().with(self.clone()))
    }

    fn at_level(&self, level: Level) -> Vec<HashMap<&'static str, String>> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.level == level)
            .map(|event| event.fields.clone())
            .collect()
    }
}

fn list_of(prefix: &str, count: usize) -> String {
    (0..count)
        .map(|index| format!("0.0.0.0 {prefix}{index}.example.com\n"))
        .collect()
}

struct Harness {
    service: ReloadService<ScriptedFetcher, MemoryStore, MemoryStore, Arc<TestClock>>,
    fetcher: ScriptedFetcher,
    handle: Arc<MatcherHandle>,
}

fn build_service(ids: &[AdlistId], manual: ManualRules, max_total_domains: usize) -> Harness {
    let fetcher = ScriptedFetcher::default();
    let store = MemoryStore::new(ids, manual);
    let clock = Arc::new(TestClock::new());
    let handle = Arc::new(MatcherHandle::empty());
    let ingest = IngestService::new(
        fetcher.clone(),
        store.clone(),
        store,
        clock,
        SanityChecks::default(),
        BYTE_LIMIT,
    );
    let service = ReloadService::new(Arc::clone(&handle), ingest, max_total_domains);
    Harness {
        service,
        fetcher,
        handle,
    }
}

#[tokio::test]
async fn exceeding_max_total_domains_keeps_previous_snapshot_and_does_not_persist() {
    let manual_block = Name::from_ascii("manual.example.com").unwrap();
    let manual = ManualRules::new(vec![manual_block.clone()], vec![]).unwrap();
    let Harness {
        service,
        fetcher,
        handle,
    } = build_service(&[LIST_ONE], manual, 50);

    service.publish_initial().await.unwrap();
    let groups = GroupMask::from_group(GroupId::IMPLICIT);
    assert!(matches!(
        handle.load().evaluate(&manual_block, groups),
        Verdict::Blocked { .. }
    ));

    let capture = Capture::default();
    let _guard = capture.install();
    fetcher.serve(LIST_ONE, list_of("ads", 60));
    let report = service.reload(ReloadTrigger::Manual).await.unwrap();
    assert_eq!(report.lists_with_good_copy, 0);
    assert_eq!(report.stale_lists.len(), 1);
    assert_eq!(
        report.stale_lists[0].marker.reason,
        RejectReason::TooManyTotalDomains {
            total: 61,
            limit: 50
        }
    );
    assert!(service
        .ingest
        .store()
        .last_known_good(LIST_ONE)
        .await
        .unwrap()
        .is_none());

    assert!(matches!(
        handle.load().evaluate(&manual_block, groups),
        Verdict::Blocked { .. }
    ));
    assert!(matches!(
        handle
            .load()
            .evaluate(&Name::from_ascii("ads0.example.com").unwrap(), groups),
        Verdict::Allowed { .. }
    ));
    assert!(!capture.at_level(Level::ERROR).is_empty());
}

#[tokio::test]
async fn retry_missing_over_budget_does_not_persist_and_keeps_list_missing() {
    let Harness {
        service,
        fetcher,
        handle,
    } = build_service(&[LIST_ONE, LIST_TWO], ManualRules::default(), 100);
    fetcher.serve(LIST_ONE, list_of("first", 60));
    fetcher.fail(LIST_TWO, FetchError::TimedOut);

    let boot = service.reload(ReloadTrigger::Boot).await.unwrap();
    assert_eq!(boot.lists_with_good_copy, 1);

    // Second list would push combined total to 120 > 100.
    fetcher.serve(LIST_TWO, list_of("second", 60));
    let retry = service.retry_missing().await.unwrap().unwrap();
    assert_eq!(retry.lists_with_good_copy, 1);
    assert_eq!(retry.stale_lists.len(), 1);
    assert_eq!(retry.stale_lists[0].id, LIST_TWO);
    assert_eq!(
        retry.stale_lists[0].marker.reason,
        RejectReason::TooManyTotalDomains {
            total: 120,
            limit: 100
        }
    );
    assert!(service
        .ingest
        .store()
        .last_known_good(LIST_TWO)
        .await
        .unwrap()
        .is_none());

    let groups = GroupMask::from_group(GroupId::IMPLICIT);
    assert!(matches!(
        handle
            .load()
            .evaluate(&Name::from_ascii("first0.example.com").unwrap(), groups),
        Verdict::Blocked { .. }
    ));
    assert!(matches!(
        handle
            .load()
            .evaluate(&Name::from_ascii("second0.example.com").unwrap(), groups),
        Verdict::Allowed { .. }
    ));

    // Because LIST_TWO was never persisted, retry_missing still treats it as missing.
    let calls_before = fetcher.calls().len();
    let again = service.retry_missing().await.unwrap().unwrap();
    assert_eq!(again.lists_with_good_copy, 1);
    assert_eq!(fetcher.calls().len(), calls_before + 1);
}

#[test]
fn matcher_build_and_old_snapshot_drop_run_on_blocking_thread() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let (release, held) = mpsc::channel::<()>();
    runtime.spawn_blocking(move || held.recv());

    // Use publish_initial() (no ingest) so waiting proves snapshot compilation itself
    // runs on the blocking pool rather than relying on ingest's own blocking call.
    let manual = ManualRules::new(
        vec![Name::from_ascii("manual.example.com").unwrap()],
        vec![],
    )
    .unwrap();
    let Harness {
        service, handle, ..
    } = build_service(&[], manual, 1000);

    runtime.block_on(async {
        let mut publish = pin!(service.publish_initial());
        tokio::select! {
            biased;
            _ = &mut publish => panic!("snapshot build ran on the runtime worker thread"),
            () = std::future::ready(()) => {}
        }
        drop(release);
        let report = publish.await.unwrap();
        assert_eq!(report.domain_rules, 1);
    });
    assert!(matches!(
        handle.load().evaluate(
            &Name::from_ascii("manual.example.com").unwrap(),
            GroupMask::from_group(GroupId::IMPLICIT)
        ),
        Verdict::Blocked { .. }
    ));

    // Verify drop_in_background defers dropping until a blocking thread is free.
    struct DropFlag(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (release_drop, held_drop) = mpsc::channel::<()>();
    runtime.spawn_blocking(move || held_drop.recv());
    runtime.block_on(async {
        let task = drop_in_background(DropFlag(Arc::clone(&dropped)));
        tokio::task::yield_now().await;
        assert!(
            !dropped.load(std::sync::atomic::Ordering::SeqCst),
            "value dropped on the runtime worker thread"
        );
        drop(release_drop);
        task.await.unwrap();
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    });
}

#[tokio::test]
async fn post_reload_logs_error_when_matcher_is_empty() {
    let capture = Capture::default();
    let _guard = capture.install();
    let Harness { service, .. } = build_service(&[], ManualRules::default(), 1000);
    let report = service.reload(ReloadTrigger::Boot).await.unwrap();
    assert!(report.matcher_is_empty);
    assert!(!capture.at_level(Level::ERROR).is_empty());
}

#[tokio::test]
async fn post_reload_logs_error_when_all_lists_fail_even_with_manual_block() {
    let capture = Capture::default();
    let _guard = capture.install();
    let manual = ManualRules::new(
        vec![Name::from_ascii("manual.example.com").unwrap()],
        vec![],
    )
    .unwrap();
    let Harness {
        service, fetcher, ..
    } = build_service(&[LIST_ONE], manual, 1000);
    fetcher.fail(LIST_ONE, FetchError::TimedOut);

    let report = service.reload(ReloadTrigger::Boot).await.unwrap();
    assert!(!report.matcher_is_empty);
    assert_eq!(report.lists_with_good_copy, 0);

    let errors = capture.at_level(Level::ERROR);
    assert_eq!(errors.len(), 1);
    assert!(
        errors[0]["failed_lists"].contains("list-1.txt"),
        "{:?}",
        errors[0]
    );
}

#[tokio::test]
async fn post_reload_logs_warn_and_no_error_when_one_list_is_stale_and_another_succeeds() {
    let capture = Capture::default();
    let _guard = capture.install();
    let Harness {
        service, fetcher, ..
    } = build_service(&[LIST_ONE, LIST_TWO], ManualRules::default(), 1000);
    fetcher.serve(LIST_ONE, list_of("ads", 60));
    fetcher.fail(LIST_TWO, FetchError::TimedOut);

    let report = service.reload(ReloadTrigger::Boot).await.unwrap();
    assert_eq!(report.lists_with_good_copy, 1);
    assert_eq!(report.stale_lists.len(), 1);

    assert!(capture.at_level(Level::ERROR).is_empty());
    let summary_warn = capture
        .at_level(Level::WARN)
        .into_iter()
        .find(|fields| fields.contains_key("stale_lists"))
        .expect("summary warn mentioning stale_lists");
    assert!(
        summary_warn["stale_lists"].contains("list-2.txt"),
        "{summary_warn:?}"
    );
}

#[tokio::test]
async fn retry_missing_fetches_only_lists_without_a_good_copy() {
    let Harness {
        service, fetcher, ..
    } = build_service(&[LIST_ONE, LIST_TWO], ManualRules::default(), 1000);
    fetcher.serve(LIST_ONE, list_of("ads", 60));
    fetcher.fail(LIST_TWO, FetchError::TimedOut);
    service.reload(ReloadTrigger::Boot).await.unwrap();
    assert_eq!(fetcher.calls(), vec![LIST_ONE, LIST_TWO]);

    fetcher.serve(LIST_TWO, list_of("track", 60));
    let report = service.retry_missing().await.unwrap().unwrap();
    assert_eq!(report.lists_with_good_copy, 2);
    assert_eq!(report.domain_rules, 120);
    assert_eq!(fetcher.calls(), vec![LIST_ONE, LIST_TWO, LIST_TWO]);
}
