//! What the cache stage logs about a validated answer: a refusal, an answer kept out of the
//! cache and a validation cut short each name the question and the upstream, at `debug`.

// The helpers below sit outside `#[test]` functions, where clippy's expect allowance stops.
#![allow(clippy::expect_used)]

mod harness;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use harness::validation::{
    name, query, rrsig, script_of, signed_answer, Fixture, ScriptedValidator, BOGUS_REFUSED,
    BOGUS_WARNED, QNAME, QUERY_TIMEOUT, RECORD_TTL, SECURE, VALIDATING,
};
use styx_proto::{
    Message, NsecRdata, RData, RecordClass, RecordType, ResourceRecord, ResponseCode, Ttl,
    TypeBitmap,
};
use styx_resolution::{
    AnswerCache, CacheConfig, CacheStage, ResponseValidator, TerminalHandler, TtlPolicy, Validation,
};
use tracing::subscriber::DefaultGuard;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::layer::{Layer, SubscriberExt};

/// The question and the upstream of every answer here, as an event names them.
const ANSWER: &str = "qname=www.example.com. qtype=A upstream=single";

/// What this test's own thread logged, one event a line.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, octets: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(octets);
        Ok(octets.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn install(&self) -> DefaultGuard {
        let log = self.clone();
        let at_debug = fmt::layer()
            .with_ansi(false)
            .with_writer(move || log.clone())
            .with_filter(LevelFilter::DEBUG);
        tracing::subscriber::set_default(tracing_subscriber::registry().with(at_debug))
    }

    fn lines_with(&self, text: &str) -> Vec<String> {
        String::from_utf8_lossy(&self.0.lock().expect("log"))
            .lines()
            .filter(|line| line.contains(text))
            .map(str::to_owned)
            .collect()
    }

    /// The one event that contains `text`.
    fn only(&self, text: &str) -> String {
        let mut lines = self.lines_with(text);
        assert_eq!(lines.len(), 1, "{text}: {lines:?}");
        lines.remove(0)
    }
}

/// The default level must not show what clients ask, so only `debug` names the question.
#[tokio::test]
async fn a_refused_answer_names_its_question_upstream_and_status_at_debug() {
    let log = Log::default();
    let _guard = log.install();
    let fixture = Fixture::boot(ScriptedValidator::new(BOGUS_REFUSED), 3600).await;

    let reply = fixture.ask(false).await;

    assert_eq!(reply.header.rcode, ResponseCode::SERVFAIL);
    let event = log.only("refused an answer");
    assert!(event.contains(ANSWER), "{event}");
    assert!(event.contains("status=Bogus"), "{event}");
    for line in log.lines_with(QNAME) {
        assert!(line.contains(" DEBUG "), "{line}");
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn an_answer_the_cache_will_not_keep_says_why() {
    let seconds = Ttl::from_secs;
    let ttl = TtlPolicy::new(seconds(6), seconds(3600), seconds(3600)).expect("policy");
    let unsigned = signed_answer(3600).into_iter().take(1).collect();
    for (verdict, answer, checking_disabled, reason) in [
        (BOGUS_REFUSED, signed_answer(3600), true, "RefusedVerdict"),
        (
            BOGUS_WARNED,
            signed_answer(3600),
            false,
            "LimitUnderTtlFloor",
        ),
        (SECURE, signed_answer(3), false, "SignatureUnderTtlFloor"),
        (SECURE, unsigned, false, "SecureWithoutSignature"),
    ] {
        let log = Log::default();
        let _guard = log.install();
        let validator = ScriptedValidator::new(verdict);
        let fixture = Fixture::boot_with(validator, script_of(answer), ttl).await;

        let reply = fixture.ask(checking_disabled).await;

        assert_eq!(reply.header.rcode, ResponseCode::NOERROR);
        let event = log.only("served an answer the cache will not keep");
        let detail = format!("{ANSWER} status={:?} reason={reason}", verdict.status);
        assert!(event.contains(&detail), "{event}");
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn an_answer_that_is_cached_logs_no_verdict_and_no_unfinished_validation() {
    let log = Log::default();
    let _guard = log.install();
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 3600).await;

    fixture.ask(false).await;

    assert_eq!(fixture.cache.stats().admitted, 1);
    assert_eq!(log.lines_with(ANSWER), Vec::<String>::new());
    fixture.shutdown().await;
}

/// Never returns a verdict.
#[derive(Default)]
struct StalledValidator;

impl ResponseValidator for StalledValidator {
    async fn validate(&self, _response: &Message, _deadline: Instant) -> Validation {
        std::future::pending().await
    }
}

/// The detached flight drops the validation at its deadline, which on its own does not tell
/// a slow validation from a slow upstream.
#[tokio::test]
async fn a_validation_cut_short_is_named_when_its_flight_times_out() {
    let log = Log::default();
    let _guard = log.install();
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 3600).await;
    let stage = CacheStage::from_config(
        Arc::clone(&fixture.cache),
        Arc::clone(fixture.stage.pool()),
        &CacheConfig::default(),
        Arc::clone(&fixture.clock),
        std::time::Duration::from_millis(50),
    )
    .with_validator(Arc::new(StalledValidator));
    let request = fixture.request(query(VALIDATING));

    let answered = stage.handle_terminal(&request).await;
    assert!(answered.is_err(), "expected timeout, got {answered:?}");

    let deadline = Instant::now()
        .checked_add(QUERY_TIMEOUT)
        .unwrap_or_else(Instant::now);
    while log
        .lines_with("dropped while its answer was being validated")
        .is_empty()
        && Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    let event = log.only("dropped while its answer was being validated");
    assert!(event.contains(ANSWER), "{event}");
    fixture.shutdown().await;
}

/// The upstream decides how many proofs an answer carries, so they share one event.
#[tokio::test]
async fn the_proofs_dropped_from_an_answer_share_one_event_and_count_no_forgery() {
    let log = Log::default();
    let _guard = log.install();
    let proofs = ["0.example.com.", "1.example.com."].map(|owner| {
        let nsec = NsecRdata::new(name("example.com."), TypeBitmap::new(vec![0, 1, 0x40]));
        let signature = rrsig(RecordType::NSEC, RECORD_TTL, 3600);
        [RData::Nsec(nsec), RData::Rrsig(signature)].map(|rdata| {
            ResourceRecord::new(
                name(owner),
                rdata.rtype(),
                RecordClass::In,
                Ttl::from_secs(RECORD_TTL),
                rdata,
            )
        })
    });
    let script = script_of(signed_answer(3600)).authority(QNAME, proofs.concat());
    let validator = ScriptedValidator::new(SECURE);
    let fixture = Fixture::boot_with(validator, script, TtlPolicy::default()).await;

    fixture.ask(false).await;

    let event = log.only("dropped the proofs");
    assert!(event.contains("records=4"), "{event}");
    assert!(event.contains("www.example.com."), "{event}");
    let stats = fixture.cache.stats();
    assert_eq!(stats.admitted, 1);
    assert_eq!(stats.rejected_out_of_bailiwick, 0);
    fixture.shutdown().await;
}
