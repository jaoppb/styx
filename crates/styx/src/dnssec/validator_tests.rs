//! The validator adapter over a real pool: the second try after a bad pushed DS, the
//! request's deadline, and what the default log level may show.

use std::sync::Arc;
use std::time::{Duration, Instant};

use styx_core::test_util::TestClock;
use styx_core::Clock;
use styx_dnssec::{
    FailureMode, TrustAnchors, ValidationOutcome, ValidationPolicy, ValidationVerdict,
    VerdictReason,
};
use styx_proto::{Header, Message, Name, Opcode, Question, RecordClass, RecordType, ResponseCode};
use styx_resolution::{
    Disposition, Do53Forwarder, OrderedFailover, ResponseValidator, SecurityStatus, Validation,
};
use styx_testkit::{FakeNameServer, FakeRole, ZoneScript};

use super::{DnssecValidator, UNSETTLED_TTL};
use crate::dnssec::test_support::{
    pool_with_timeout, push_referral, referral, signed_world, SIGNED,
};
use crate::dnssec::test_zone::{a_record, clock, lone_opt_out_nsec3, name, zone_key, ZoneKey};
use crate::dnssec::{test_log, validator_over, PushedReferrals};

const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

/// Far more than any test waits, so that only the request's deadline can end a validation
/// the upstream leaves without a reply.
const SILENT_TIMEOUT: Duration = Duration::from_secs(10);

struct Fixture {
    root: ZoneKey,
    com: ZoneKey,
    clock: Arc<TestClock>,
    upstream: FakeNameServer,
    pushed: Arc<PushedReferrals<TestClock>>,
    validator: DnssecValidator<OrderedFailover, Do53Forwarder<TestClock>, TestClock>,
}

impl Fixture {
    /// Over an upstream that answers for the signed world.
    async fn boot(failure_mode: FailureMode) -> Self {
        let root = zone_key(".");
        let com = zone_key("com.");
        let script = signed_world(&root, &com);
        Self::over(root, com, script, failure_mode).await
    }

    /// Over an upstream that swallows every query.
    async fn boot_silent(failure_mode: FailureMode) -> Self {
        let root = zone_key(".");
        let com = zone_key("com.");
        Self::over(root, com, ZoneScript::new().silent(), failure_mode).await
    }

    async fn over(
        root: ZoneKey,
        com: ZoneKey,
        script: ZoneScript,
        failure_mode: FailureMode,
    ) -> Self {
        test_log::install();
        let upstream = FakeNameServer::start(FakeRole::Authoritative, script)
            .await
            .unwrap();
        let clock = Arc::new(clock());
        let pushed = Arc::new(PushedReferrals::new(Arc::clone(&clock)));
        let policy = ValidationPolicy {
            failure_mode,
            ..ValidationPolicy::default()
        };
        Self {
            validator: validator_over(
                pool_with_timeout(&upstream, &clock, SILENT_TIMEOUT),
                Arc::clone(&pushed),
                &clock,
                SILENT_TIMEOUT,
                TrustAnchors::new(root.anchor()),
                policy,
            ),
            root,
            com,
            clock,
            upstream,
            pushed,
        }
    }

    /// Judges `www.com. A` signed by `signer`, with `remaining` left of the request.
    async fn judge(&self, signer: &ZoneKey, remaining: Duration) -> Validation {
        let www = name(SIGNED);
        let mut response = response_to(&www);
        response.answers = signer.signed(vec![a_record(&www, 7)]);
        self.validate(&response, remaining).await
    }

    async fn validate(&self, response: &Message, remaining: Duration) -> Validation {
        let deadline = self.clock.now_monotonic().checked_add(remaining).unwrap();
        self.validator.validate(response, deadline).await
    }

    fn push_ds(&self, ds: &ZoneKey) {
        push_referral(&self.pushed, referral(&self.root, &self.com, ds));
    }
}

/// `script` with `com.`'s DS replaced by the one of `com`, whose keys it does not publish.
fn script_with_ds_of(mut script: ZoneScript, root: &ZoneKey, com: &ZoneKey) -> ZoneScript {
    script
        .answers
        .retain(|answer| answer.rtype != RecordType::DS);
    script.answer("com.", RecordType::DS, root.signed(vec![com.ds_record()]))
}

fn response_to(qname: &Name) -> Message {
    let mut response = Message::new(Header::new_query(1, Opcode::Query, true));
    response
        .questions
        .push(Question::new(qname.clone(), RecordType::A, RecordClass::In));
    response
}

/// A stale or forged DS pushed by a recursor must not keep its zone Bogus: the pool's DS
/// decides, in the same request.
#[tokio::test]
async fn a_pushed_ds_that_ends_bogus_is_retried_with_the_pools() {
    let fixture = Fixture::boot(FailureMode::HardFail).await;
    fixture.push_ds(&zone_key("com."));

    let validation = fixture.judge(&fixture.com, QUERY_TIMEOUT).await;

    assert_eq!(validation.status, SecurityStatus::Secure);
    assert_eq!(fixture.pushed.ds_for(&fixture.com.zone), None);
    let logged = test_log::logged();
    assert!(!logged.contains("DNSSEC validation failed"), "{logged}");
}

/// A browser asks for A, AAAA and HTTPS at once. Whichever validation drops the DS they share,
/// all of them were misled by it.
#[tokio::test]
async fn every_validation_a_pushed_ds_misled_is_retried_with_the_pools() {
    let fixture = Fixture::boot(FailureMode::HardFail).await;
    fixture.push_ds(&zone_key("com."));

    let (first, second, third) = tokio::join!(
        fixture.judge(&fixture.com, QUERY_TIMEOUT),
        fixture.judge(&fixture.com, QUERY_TIMEOUT),
        fixture.judge(&fixture.com, QUERY_TIMEOUT),
    );

    let statuses = [first, second, third].map(|validation| validation.status);
    assert_eq!(statuses, [SecurityStatus::Secure; 3]);
}

/// The pool's DS is a second opinion on the pushed one, not a pardon for the answer.
#[tokio::test]
async fn an_answer_bogus_under_the_pools_ds_too_stays_bogus_and_drops_the_pushed_one() {
    let fixture = Fixture::boot(FailureMode::HardFail).await;
    fixture.push_ds(&zone_key("com."));

    let validation = fixture.judge(&zone_key("com."), QUERY_TIMEOUT).await;

    assert_eq!(validation.status, SecurityStatus::Bogus);
    assert_eq!(fixture.pushed.ds_for(&fixture.com.zone), None);
    let received = fixture.upstream.received();
    let asked_the_pool = received.iter().any(|query| {
        query.question.qtype == RecordType::DS && query.question.qname == fixture.com.zone
    });
    assert!(asked_the_pool, "{received:?}");
}

/// A genuinely bogus answer costs its chain once, then nothing while that is remembered:
/// a minute, not the 300 s of its records, so a zone that mends its keys recovers soon.
#[tokio::test]
async fn a_bogus_answer_does_not_fetch_the_chain_again_for_every_query() {
    let fixture = Fixture::boot(FailureMode::HardFail).await;
    let forger = zone_key("com.");
    let key_queries = || {
        let received = fixture.upstream.received();
        let for_com = received.iter().filter(|query| {
            query.question.qtype == RecordType::DNSKEY && query.question.qname == fixture.com.zone
        });
        for_com.count()
    };

    let first = fixture.judge(&forger, QUERY_TIMEOUT).await;
    let queries = fixture.upstream.received().len();
    let second = fixture.judge(&forger, QUERY_TIMEOUT).await;

    assert_eq!(first.status, SecurityStatus::Bogus);
    assert_eq!(second.status, SecurityStatus::Bogus);
    assert_eq!(fixture.upstream.received().len(), queries);
    assert_eq!(key_queries(), 1);

    fixture.clock.advance(Duration::from_secs(60));
    fixture.judge(&forger, QUERY_TIMEOUT).await;
    assert_eq!(key_queries(), 2);
}

/// An upstream that swallows the chain queries costs the request what it had left, not the
/// timeout of a query. Whoever reads the log must be able to tell that from a dead upstream,
/// with the one directive ADR 0031 gives.
#[tokio::test]
async fn validation_ends_indeterminate_at_the_requests_deadline() {
    let fixture = Fixture::boot_silent(FailureMode::HardFail).await;
    let started = Instant::now();

    let validation = fixture.judge(&fixture.com, Duration::from_millis(50)).await;

    assert!(started.elapsed() < Duration::from_millis(1500));
    assert_eq!(validation.status, SecurityStatus::Indeterminate);
    assert_eq!(validation.disposition, Disposition::Refuse);
    let logged = test_log::logged_at_debug();
    let event = logged
        .lines()
        .find(|line| line.contains("DNSSEC validation ran out of time"))
        .unwrap_or_else(|| panic!("no deadline event in {logged}"));
    assert!(event.contains(" styx_dnssec: "), "{event}");
    assert!(event.contains("qname=www.com. qtype="), "{event}");
    assert!(
        test_log::logged().contains("out_of_time=true"),
        "{}",
        test_log::logged()
    );
}

/// Under `WarnOnly` the answer is served whatever the verdict, so it must not wait for one
/// until the client gives up.
#[tokio::test]
async fn an_answer_that_is_served_anyway_waits_for_half_of_what_is_left() {
    let fixture = Fixture::boot_silent(FailureMode::WarnOnly).await;
    let started = Instant::now();

    let validation = fixture.judge(&fixture.com, Duration::from_secs(2)).await;

    let waited = started.elapsed();
    assert_eq!(validation.status, SecurityStatus::Indeterminate);
    assert!(waited >= Duration::from_millis(990), "{waited:?}");
    assert!(waited < Duration::from_millis(1900), "{waited:?}");
}

/// Under `HardFail` a cut-off validation is a SERVFAIL, so a slow chain gets all the time
/// there is.
#[tokio::test]
async fn an_answer_that_may_be_refused_waits_for_all_that_is_left() {
    let fixture = Fixture::boot_silent(FailureMode::HardFail).await;
    let started = Instant::now();

    let validation = fixture.judge(&fixture.com, Duration::from_secs(1)).await;

    let waited = started.elapsed();
    assert_eq!(validation.disposition, Disposition::Refuse);
    assert!(waited >= Duration::from_millis(990), "{waited:?}");
}

/// A name that does not exist under a parent whose NSEC3 records opt out, as `com.`: the
/// denial is Insecure rather than Secure or Bogus, and one DS query settles it.
#[tokio::test]
async fn an_nxdomain_in_an_opt_out_span_is_insecure_after_one_ds_query() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let denial = com.signed(vec![lone_opt_out_nsec3(&com.zone)]);
    let script = signed_world(&root, &com).denial("nx.com.", RecordType::DS, denial.clone());
    let fixture = Fixture::over(root, com, script, FailureMode::HardFail).await;
    let mut response = response_to(&name("a.b.c.nx.com."));
    response.header.rcode = ResponseCode::NXDOMAIN;
    response.authorities = denial;

    let validation = fixture.validate(&response, QUERY_TIMEOUT).await;

    assert_eq!(validation.status, SecurityStatus::Insecure);
    assert_eq!(
        validation.disposition,
        Disposition::Admit { ttl_limit: None }
    );
    let ds_below_com: Vec<String> = fixture
        .upstream
        .received()
        .into_iter()
        .filter(|query| query.question.qtype == RecordType::DS)
        .map(|query| query.question.qname.to_string())
        .filter(|qname| qname != "com.")
        .collect();
    assert_eq!(ds_below_com, ["nx.com."]);
}

/// Under `WarnOnly` an answer nothing vouches for is served, but for as long as it takes to
/// try again, not for its whole TTL; one that is Secure has no such limit.
#[tokio::test]
async fn an_unsettled_verdict_limits_the_ttl_under_warn_only() {
    let limited = Disposition::Admit {
        ttl_limit: Some(UNSETTLED_TTL),
    };
    let unlimited = Disposition::Admit { ttl_limit: None };
    let silent = Fixture::boot_silent(FailureMode::WarnOnly).await;
    let answering = Fixture::boot(FailureMode::WarnOnly).await;
    let forger = zone_key("com.");

    let indeterminate = silent.judge(&silent.com, Duration::from_millis(50)).await;
    let bogus = answering.judge(&forger, QUERY_TIMEOUT).await;
    let secure = answering.judge(&answering.com, QUERY_TIMEOUT).await;

    assert_eq!(indeterminate.status, SecurityStatus::Indeterminate);
    assert_eq!(indeterminate.disposition, limited);
    assert_eq!(bogus.status, SecurityStatus::Bogus);
    assert_eq!(bogus.disposition, limited);
    assert_eq!(secure.status, SecurityStatus::Secure);
    assert_eq!(secure.disposition, unlimited);
}

/// The default level must not be a log of what every client asks, nor repeat a warning per
/// query.
#[tokio::test]
async fn the_default_level_names_no_client_question_and_warns_once_per_interval() {
    let fixture = Fixture::boot(FailureMode::HardFail).await;
    let forger = zone_key("com.");

    fixture.judge(&fixture.com, QUERY_TIMEOUT).await;
    for _ in 0..5 {
        fixture.judge(&forger, QUERY_TIMEOUT).await;
    }

    let logged = test_log::logged();
    assert_eq!(
        logged.matches("DNSSEC validation failed").count(),
        1,
        "{logged}"
    );
    assert!(logged.contains("verdict=Bogus"), "{logged}");
    assert!(!logged.contains("www.com"), "{logged}");
}

/// When no later verdict arrives, the count of what was held back must still be logged.
#[tokio::test]
async fn the_warnings_held_back_are_counted_when_the_interval_closes() {
    let fixture = Fixture::boot(FailureMode::HardFail).await;
    let bogus = ValidationOutcome::bogus;
    let warning = &fixture.validator.warning;
    let held_back = || {
        let logged = test_log::logged();
        let mut lines = logged.lines();
        let line = lines.find(|line| line.contains("more DNSSEC validations failed"));
        line.map(str::to_owned)
    };

    warning.record(&bogus(VerdictReason::MalformedResponse), false);
    warning.record(&bogus(VerdictReason::SignatureExpired), true);
    warning.record(&bogus(VerdictReason::MalformedResponse), false);
    assert_eq!(held_back(), None);
    for _ in 0..100 {
        if held_back().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let line = held_back().expect("a line for the warnings held back");
    assert!(line.contains("verdict=Bogus"), "{line}");
    assert!(line.contains("suppressed=2"), "{line}");
    assert!(
        line.contains("first_reason=SignatureExpired first_out_of_time=true"),
        "{line}"
    );
}

/// The verdict names only the question; the zone whose keys failed is what an operator needs.
#[tokio::test]
async fn a_broken_zone_cut_is_named_at_debug() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let script = signed_world(&root, &zone_key("com."));
    let script = script_with_ds_of(script, &root, &com);
    let fixture = Fixture::over(root, com, script, FailureMode::HardFail).await;

    let validation = fixture.judge(&fixture.com, QUERY_TIMEOUT).await;

    assert_eq!(validation.status, SecurityStatus::Bogus);
    let logged = test_log::logged_at_debug();
    let event = logged
        .lines()
        .find(|line| line.contains("DNSSEC chain broken at zone cut"))
        .unwrap_or_else(|| panic!("no broken cut in {logged}"));
    assert!(event.contains("zone=com."), "{event}");
}

/// Behind an upstream that strips DNSSEC every answer is Indeterminate. That must not hide
/// the one that is Bogus.
#[tokio::test]
async fn a_run_of_indeterminate_verdicts_does_not_hide_a_bogus_one() {
    let silent = Fixture::boot_silent(FailureMode::HardFail).await;
    for _ in 0..3 {
        silent.judge(&silent.com, Duration::from_millis(5)).await;
    }
    let bogus = ValidationOutcome::bogus(VerdictReason::MalformedResponse);

    silent.validator.warning.record(&bogus, false);

    let logged = test_log::logged();
    let warned = |verdict: &str| logged.matches(&format!("verdict={verdict}")).count();
    assert_eq!(warned("Indeterminate"), 1, "{logged}");
    assert_eq!(warned("Bogus"), 1, "{logged}");
}

#[path = "validator_retry_tests.rs"]
mod retry;
