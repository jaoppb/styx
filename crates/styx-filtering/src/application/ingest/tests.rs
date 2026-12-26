//! Ingestion against scripted bodies and a store in memory.

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use styx_core::TestClock;
use styx_proto::Name;

use super::*;
use crate::domain::adlist::{AdlistFormat, AdlistSource, ContentType, FetchError, StagingBuffer};

mod events;

const BYTE_LIMIT: usize = 64 * 1024;
const HOUR: Duration = Duration::from_secs(3600);

/// Answers each list with the body the test last set for it.
#[derive(Default)]
struct ScriptedFetcher {
    bodies: Mutex<HashMap<AdlistId, Result<Body, FetchError>>>,
}

#[derive(Clone)]
struct Body {
    content_type: &'static str,
    text: String,
}

impl ScriptedFetcher {
    fn serve(&self, list: AdlistId, text: String) {
        self.serve_as(list, "text/plain", text);
    }

    fn serve_as(&self, list: AdlistId, content_type: &'static str, text: String) {
        self.set(list, Ok(Body { content_type, text }));
    }

    fn fail(&self, list: AdlistId, error: FetchError) {
        self.set(list, Err(error));
    }

    fn set(&self, list: AdlistId, answer: Result<Body, FetchError>) {
        self.bodies.lock().unwrap().insert(list, answer);
    }
}

impl AdlistFetcher for &ScriptedFetcher {
    async fn fetch(
        &self,
        definition: &AdlistDefinition,
        byte_limit: usize,
    ) -> Result<StagingBuffer, FetchError> {
        let body = self.bodies.lock().unwrap()[&definition.id].clone()?;
        let content_type = ContentType::new(body.content_type.to_owned());
        let mut staging = StagingBuffer::new(Some(content_type), byte_limit);
        staging.push(body.text.as_bytes())?;
        Ok(staging)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoreOperation {
    ReadLists,
    ReadCopy,
    RecordSuccess,
    RecordStale,
}

/// Keeps the state of each list the way the ports promise, until one operation is broken.
struct MemoryStore {
    broken: Mutex<Option<StoreOperation>>,
    lists: Mutex<Vec<AdlistDefinition>>,
    copies: Mutex<HashMap<AdlistId, LastKnownGood>>,
}

impl MemoryStore {
    fn new(lists: &[AdlistId]) -> Self {
        let lists = lists
            .iter()
            .map(|id| AdlistDefinition {
                id: *id,
                source: AdlistSource::File(PathBuf::from(format!("list-{id}"))),
                stale: None,
            })
            .collect();
        Self {
            broken: Mutex::default(),
            lists: Mutex::new(lists),
            copies: Mutex::default(),
        }
    }

    fn break_operation(&self, operation: StoreOperation) {
        *self.broken.lock().unwrap() = Some(operation);
    }

    fn check(&self, operation: StoreOperation) -> Result<(), StoreError> {
        if *self.broken.lock().unwrap() == Some(operation) {
            return Err(outage());
        }
        Ok(())
    }

    fn set_stale(&self, list: AdlistId, stale: Option<StaleMarker>) {
        let mut lists = self.lists.lock().unwrap();
        lists
            .iter_mut()
            .find(|entry| entry.id == list)
            .unwrap()
            .stale = stale;
    }

    fn stale(&self, list: AdlistId) -> Option<StaleMarker> {
        let lists = self.lists.lock().unwrap();
        lists
            .iter()
            .find(|entry| entry.id == list)
            .unwrap()
            .stale
            .clone()
    }

    fn stored_count(&self, list: AdlistId) -> Option<usize> {
        self.copies
            .lock()
            .unwrap()
            .get(&list)
            .map(LastKnownGood::count)
    }
}

impl RuleStore for &MemoryStore {
    async fn adlists(&self) -> Result<Vec<AdlistDefinition>, StoreError> {
        self.check(StoreOperation::ReadLists)?;
        Ok(self.lists.lock().unwrap().clone())
    }

    async fn last_known_good(&self, list: AdlistId) -> Result<Option<LastKnownGood>, StoreError> {
        self.check(StoreOperation::ReadCopy)?;
        Ok(self.copies.lock().unwrap().get(&list).cloned())
    }
}

impl IngestJournal for &MemoryStore {
    async fn record_success(&self, copy: LastKnownGood) -> Result<(), StoreError> {
        self.check(StoreOperation::RecordSuccess)?;
        self.set_stale(copy.list, None);
        self.copies.lock().unwrap().insert(copy.list, copy);
        Ok(())
    }

    async fn record_stale(&self, marker: StaleMarker) -> Result<(), StoreError> {
        self.check(StoreOperation::RecordStale)?;
        self.set_stale(marker.list, Some(marker.clone()));
        Ok(())
    }
}

fn outage() -> StoreError {
    StoreError::Unavailable {
        reason: "broken by the test".to_owned(),
    }
}

/// Every test captures its events, not only the ones that read them. `tracing` caches whether
/// an event is wanted by asking the first thread that reaches it, so a test with no subscriber
/// would turn the event off for the others.
struct Harness {
    fetcher: ScriptedFetcher,
    store: MemoryStore,
    clock: Arc<TestClock>,
    events: events::Capture,
    _capturing: tracing::subscriber::DefaultGuard,
}

impl Harness {
    fn new(lists: &[AdlistId]) -> Self {
        let events = events::Capture::default();
        Self {
            fetcher: ScriptedFetcher::default(),
            store: MemoryStore::new(lists),
            clock: Arc::new(TestClock::new()),
            _capturing: events.install(),
            events,
        }
    }

    async fn ingest(&self) -> Vec<IngestedList> {
        self.try_ingest().await.unwrap()
    }

    async fn try_ingest(&self) -> Result<Vec<IngestedList>, StoreError> {
        IngestService::new(
            &self.fetcher,
            &self.store,
            &self.store,
            Arc::clone(&self.clock),
            SanityChecks::default(),
            BYTE_LIMIT,
        )
        .ingest_all()
        .await
    }
}

fn list_of(prefix: &str, count: usize) -> String {
    (0..count)
        .map(|index| format!("0.0.0.0 {prefix}{index}.example.com\n"))
        .collect()
}

fn rejection(ingested: &IngestedList) -> &RejectReason {
    match &ingested.outcome {
        IngestOutcome::Rejected { marker, .. } => &marker.reason,
        IngestOutcome::Accepted { .. } => panic!("list {} was accepted", ingested.list),
    }
}

const FIRST: AdlistId = AdlistId::new(1);
const SECOND: AdlistId = AdlistId::new(2);

#[tokio::test]
async fn a_collapsed_refresh_keeps_the_previous_rules_in_force() {
    let harness = Harness::new(&[FIRST]);
    harness.fetcher.serve(FIRST, list_of("old", 1000));
    let before = harness.ingest().await.remove(0);
    assert_eq!(before.in_force().map(LastKnownGood::count), Some(1000));

    harness.fetcher.serve(FIRST, list_of("new", 499));
    let after = harness.ingest().await.remove(0);
    assert_eq!(
        rejection(&after),
        &RejectReason::CountCollapsed {
            found: 499,
            previous: 1000,
            format: AdlistFormat::HostsOrDomains,
        }
    );
    assert_eq!(after.in_force(), before.in_force());
    assert_eq!(harness.store.stored_count(FIRST), Some(1000));
}

#[tokio::test]
async fn a_list_whose_blocks_turn_into_allows_keeps_the_previous_rules_in_force() {
    let harness = Harness::new(&[FIRST]);
    harness.fetcher.serve(FIRST, list_of("old", 1000));
    let before = harness.ingest().await.remove(0);

    let allows = (0..500).map(|index| format!("@@||cdn{index}.example.com^\n"));
    harness.fetcher.serve(FIRST, allows.collect());
    let after = harness.ingest().await.remove(0);
    let reason = RejectReason::BlockedCollapsed {
        found: 0,
        previous: 1000,
        format: AdlistFormat::Adblock,
    };
    assert_eq!(rejection(&after), &reason);
    assert_eq!(after.in_force(), before.in_force());
    assert_eq!(harness.store.stored_count(FIRST), Some(1000));
    assert_eq!(
        harness.store.stale(FIRST).map(|marker| marker.reason),
        Some(reason)
    );
}

#[tokio::test]
async fn a_first_ingest_has_nothing_to_collapse_from() {
    let harness = Harness::new(&[FIRST]);
    harness.fetcher.serve(FIRST, list_of("ads", 50));
    let ingested = harness.ingest().await.remove(0);
    assert_eq!(ingested.in_force().map(LastKnownGood::count), Some(50));
    assert_eq!(harness.store.stored_count(FIRST), Some(50));
}

#[tokio::test]
async fn an_accepted_list_reports_the_lines_it_skipped() {
    let harness = Harness::new(&[FIRST]);
    let body = list_of("ads", 50) + "# comment\n\n||ads.example.com^\nnot a domain\n";
    harness.fetcher.serve(FIRST, body);
    let ingested = harness.ingest().await.remove(0);
    assert!(
        matches!(
            ingested.outcome,
            IngestOutcome::Accepted {
                skipped_lines: 2,
                ..
            }
        ),
        "{ingested:?}"
    );
}

#[tokio::test]
async fn the_domains_a_list_allows_are_kept_apart_from_the_ones_it_blocks() {
    let harness = Harness::new(&[FIRST]);
    let blocks: String = (0..50)
        .map(|index| format!("||ads{index}.example.com^\n"))
        .collect();
    let body =
        format!("{blocks}@@||cdn.example.com^\n@@|img.example.com^|\nexample.com##.banner\n");
    harness.fetcher.serve(FIRST, body);
    let ingested = harness.ingest().await.remove(0);
    let IngestOutcome::Accepted {
        copy,
        skipped_lines: 2,
        skipped_exceptions: 1,
    } = ingested.outcome
    else {
        panic!("two skipped lines, one an exception, expected: {ingested:?}");
    };
    let cdn = Name::from_ascii("cdn.example.com").unwrap();
    assert_eq!(copy.domains.blocked().len(), 50);
    assert!(!copy.domains.blocked().contains(&cdn));
    assert_eq!(copy.domains.allowed(), [cdn]);
    assert_eq!(harness.store.stored_count(FIRST), Some(51));
}

#[tokio::test]
async fn a_captive_portal_page_changes_nothing_and_stops_no_other_list() {
    let harness = Harness::new(&[FIRST, SECOND]);
    harness.fetcher.serve(FIRST, list_of("ads", 60));
    harness.fetcher.serve(SECOND, list_of("spy", 60));
    harness.ingest().await;

    let page = "<!DOCTYPE html><title>Sign in</title>".to_owned();
    harness.fetcher.serve_as(FIRST, "text/html", page);
    harness.fetcher.serve(SECOND, list_of("spy", 70));
    let ingested = harness.ingest().await;
    let [first, second] = ingested.as_slice() else {
        panic!("two lists expected");
    };
    assert!(matches!(rejection(first), RejectReason::HtmlContentType(_)));
    assert_eq!(first.in_force().map(LastKnownGood::count), Some(60));
    assert_eq!(second.in_force().map(LastKnownGood::count), Some(70));
}

#[tokio::test]
async fn a_list_that_never_had_a_good_copy_has_no_rules_in_force() {
    let harness = Harness::new(&[FIRST]);
    harness.fetcher.fail(FIRST, FetchError::TimedOut);
    let ingested = harness.ingest().await.remove(0);
    assert_eq!(rejection(&ingested), &FetchError::TimedOut.into());
    assert_eq!(ingested.in_force(), None);
}

#[tokio::test]
async fn an_oversized_body_is_rejected() {
    let harness = Harness::new(&[FIRST]);
    harness.fetcher.serve(FIRST, "#".repeat(BYTE_LIMIT + 1));
    let ingested = harness.ingest().await.remove(0);
    assert_eq!(
        rejection(&ingested),
        &FetchError::BodyTooLarge { limit: BYTE_LIMIT }.into()
    );
}

#[tokio::test]
async fn a_stale_list_ages_from_its_first_rejection_until_it_recovers() {
    let harness = Harness::new(&[FIRST]);
    harness.fetcher.serve(FIRST, list_of("ads", 60));
    let accepted_at = harness.clock.now_utc();
    harness.ingest().await;

    harness.clock.advance(HOUR);
    let failed_at = harness.clock.now_utc();
    harness.fetcher.fail(FIRST, FetchError::TimedOut);
    harness.ingest().await;
    harness.clock.advance(HOUR);
    harness.fetcher.serve(FIRST, list_of("ads", 3));
    harness.ingest().await;

    let marker = harness.store.stale(FIRST).unwrap();
    assert_eq!(
        marker,
        StaleMarker {
            list: FIRST,
            reason: RejectReason::TooFewValidDomains {
                found: 3,
                required: 50,
                skipped_lines: 0,
                format: AdlistFormat::HostsOrDomains,
            },
            since: failed_at,
            last_good_at: Some(accepted_at),
            last_good_count: Some(60),
        }
    );
    assert_eq!(marker.age(harness.clock.now_utc()), HOUR);

    harness.fetcher.serve(FIRST, list_of("ads", 61));
    harness.ingest().await;
    assert_eq!(harness.store.stale(FIRST), None);
}

/// Read as "no previous copy", an outage would skip the collapse check and leave the list
/// with no rules.
#[tokio::test]
async fn a_store_outage_fails_the_ingest_and_is_never_a_first_ingest() {
    for (operation, domains) in [
        (StoreOperation::ReadLists, 60),
        (StoreOperation::ReadCopy, 60),
        (StoreOperation::RecordSuccess, 60),
        (StoreOperation::RecordStale, 3),
    ] {
        let harness = Harness::new(&[FIRST]);
        harness.fetcher.serve(FIRST, list_of("ads", domains));
        harness.store.break_operation(operation);
        assert_eq!(harness.try_ingest().await, Err(outage()), "{operation:?}");
    }
}

#[test]
fn a_body_is_checked_off_the_thread_that_polls_the_ingest() {
    let hosts = list_of("ads", 60);
    let adblock = hosts.replace("0.0.0.0 ", "||").replace(".com", ".com^");
    for body in [hosts, adblock] {
        assert_checked_off_the_polling_thread(body);
    }
}

/// The only blocking thread is taken, so checks that run on one have to wait for it, and
/// checks that run on the runtime's own thread would finish on the first poll.
fn assert_checked_off_the_polling_thread(body: String) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    let (release, held) = mpsc::channel::<()>();
    runtime.spawn_blocking(move || held.recv());

    let harness = Harness::new(&[FIRST]);
    harness.fetcher.serve(FIRST, body);
    runtime.block_on(async {
        let mut ingest = pin!(harness.ingest());
        tokio::select! {
            biased;
            _ = &mut ingest => panic!("the body was checked on the runtime's thread"),
            () = std::future::ready(()) => {}
        }
        drop(release);
        assert_eq!(ingest.await.len(), 1);
    });
    assert_eq!(harness.store.stored_count(FIRST), Some(60));
}

#[tokio::test]
async fn checks_that_panic_reject_the_list_and_spare_the_caller() {
    let verdict = on_blocking_thread(|| panic!("broken by the test")).await;
    assert!(
        matches!(&verdict, Err(RejectReason::ChecksFailed { reason }) if reason.contains("broken by the test")),
        "{verdict:?}"
    );
}
