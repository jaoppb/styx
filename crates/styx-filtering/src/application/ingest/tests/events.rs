//! What the operator reads in the log when a list is accepted, or when it or the store fails.

use std::fmt;

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

use super::*;

struct Logged {
    level: Level,
    fields: HashMap<&'static str, String>,
}

impl Visit for Logged {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.fields.insert(field.name(), format!("{value:?}"));
    }
}

#[derive(Clone, Default)]
pub(super) struct Capture(Arc<Mutex<Vec<Logged>>>);

impl<S: Subscriber> Layer<S> for Capture {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut logged = Logged {
            // Called as a path, not a method: arch-lint's no-sync-io matches a bare
            // `.metadata()` call as if it were `std::fs::metadata`.
            level: *Event::metadata(event).level(),
            fields: HashMap::new(),
        };
        event.record(&mut logged);
        self.0.lock().unwrap().push(logged);
    }
}

impl Capture {
    pub(super) fn install(&self) -> tracing::subscriber::DefaultGuard {
        tracing::subscriber::set_default(tracing_subscriber::registry().with(self.clone()))
    }

    /// The fields of the latest event at `level`.
    fn latest(&self, level: Level) -> HashMap<&'static str, String> {
        let logged = self.0.lock().unwrap();
        let event = logged.iter().rev().find(|event| event.level == level);
        event.unwrap().fields.clone()
    }
}

#[tokio::test]
async fn an_accepted_list_is_logged_with_what_it_blocks_allows_and_skips() {
    let harness = Harness::new(&[FIRST]);
    let blocks: String = (0..60)
        .map(|index| format!("||ads{index}.example.com^\n"))
        .collect();
    let body = blocks + "@@||cdn.example.com^\n@@|img.example.com^|\nexample.com##.banner\n";
    harness.fetcher.serve(FIRST, body);
    harness.ingest().await;

    let acceptance = harness.events.latest(Level::INFO);
    assert_eq!(acceptance["blocked"], "60");
    assert_eq!(acceptance["allowed"], "1");
    assert_eq!(acceptance["skipped_lines"], "2");
    assert_eq!(acceptance["skipped_exceptions"], "1");
    assert_eq!(acceptance["format"], "adblock");
}

#[tokio::test]
async fn a_rejection_names_the_format_only_of_a_list_whose_domains_were_counted() {
    let harness = Harness::new(&[FIRST]);
    harness.fetcher.serve(FIRST, list_of("ads", 1000));
    harness.ingest().await;
    let adblock_rules = |count: usize| "||ads.example.com^\n".repeat(count);
    for (body, format) in [
        (list_of("ads", 3), Some("hosts or domains")),
        (list_of("ads", 60), Some("hosts or domains")),
        (adblock_rules(3), Some("adblock")),
        ("<html>".to_owned(), None),
    ] {
        harness.fetcher.serve(FIRST, body);
        harness.ingest().await;
        let rejection = harness.events.latest(Level::WARN);
        assert_eq!(rejection.get("format").map(String::as_str), format);
    }
}

#[tokio::test]
async fn a_rejection_is_logged_with_its_reason_even_when_the_store_cannot_record_it() {
    let harness = Harness::new(&[FIRST]);
    harness.fetcher.fail(FIRST, FetchError::TimedOut);
    harness.store.break_operation(StoreOperation::RecordStale);

    assert_eq!(harness.try_ingest().await, Err(outage()));

    let rejection = harness.events.latest(Level::WARN);
    assert_eq!(rejection["reason"], FetchError::TimedOut.to_string());
    let failure = harness.events.latest(Level::ERROR);
    assert_eq!(failure["list"], FIRST.to_string());
    assert_eq!(failure["error"], outage().to_string());
}

#[tokio::test]
async fn a_rejection_tells_how_long_the_list_was_stale_and_which_rules_stay_in_force() {
    let harness = Harness::new(&[FIRST]);
    let body = list_of("ads", 60)
        .replace("0.0.0.0 ", "||")
        .replace(".com", ".com^");
    harness
        .fetcher
        .serve(FIRST, body + "@@||cdn.example.com^\n");
    harness.ingest().await;
    harness.clock.advance(HOUR);
    harness.fetcher.fail(FIRST, FetchError::TimedOut);
    harness.ingest().await;
    harness.clock.advance(HOUR);
    harness.ingest().await;

    let rejection = harness.events.latest(Level::WARN);
    assert_eq!(rejection["stale_for_secs"], "3600");
    assert_eq!(rejection["copy_age_secs"], "7200");
    assert_eq!(rejection["blocked_in_force"], "60");
    assert_eq!(rejection["allowed_in_force"], "1");
}
