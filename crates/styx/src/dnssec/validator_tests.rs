//! The validator adapter over a real pool: the second try after a bad pushed DS, the
//! request's deadline, and what the default log level may show.

use std::sync::Arc;
use std::time::{Duration, Instant};

use styx_core::test_util::TestClock;
use styx_core::Clock;
use styx_dnssec::{FailureMode, ValidationPolicy};
use styx_proto::{Header, Message, Name, Opcode, Question, RecordClass, RecordType};
use styx_recursion::domain::chain_material::{ChainMaterial, SignedReferral};
use styx_recursion::domain::ports::ChainMaterialSink;
use styx_resolution::{
    Disposition, Do53Forwarder, OrderedFailover, ResponseValidator, SecurityStatus, Validation,
};
use styx_testkit::{FakeNameServer, FakeRole, ZoneScript};

use super::{DnssecValidator, UNSETTLED_TTL};
use crate::dnssec::test_support::{pool_to, signed_world, SIGNED};
use crate::dnssec::test_zone::{a_record, clock, name, ZoneKey};
use crate::dnssec::{test_log, PoolChainSource, PushedReferrals};

const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

struct Fixture {
    root: ZoneKey,
    com: ZoneKey,
    clock: Arc<TestClock>,
    upstream: FakeNameServer,
    pushed: Arc<PushedReferrals<TestClock>>,
    validator: DnssecValidator<OrderedFailover, Do53Forwarder<TestClock>, TestClock>,
}

impl Fixture {
    async fn boot(silent: bool) -> Self {
        Self::boot_with_mode(silent, FailureMode::HardFail).await
    }

    async fn boot_with_mode(silent: bool, failure_mode: FailureMode) -> Self {
        test_log::install();
        let root = ZoneKey::generate(".");
        let com = ZoneKey::generate("com.");
        let script = if silent {
            ZoneScript::new().silent()
        } else {
            signed_world(&root, &com, false)
        };
        let upstream = FakeNameServer::start(FakeRole::Authoritative, script)
            .await
            .unwrap();
        let clock = Arc::new(clock());
        let pushed = Arc::new(PushedReferrals::new(Arc::clone(&clock)));
        let anchors = root.anchors();
        let policy = ValidationPolicy {
            failure_mode,
            ..ValidationPolicy::default()
        };
        let source = PoolChainSource::new(
            pool_to(&upstream, &clock),
            Arc::clone(&pushed),
            Arc::clone(&clock),
            QUERY_TIMEOUT,
            &anchors,
            policy.nsec3_max_iterations,
        );
        Self {
            validator: DnssecValidator::new(Arc::clone(&clock), policy, anchors, source),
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
        let mut response = Message::new(Header::new_query(1, Opcode::Query, true));
        response
            .questions
            .push(Question::new(www.clone(), RecordType::A, RecordClass::In));
        response.answers = signer.signed(vec![a_record(&www)]);
        let deadline = self.clock.now_monotonic().checked_add(remaining).unwrap();
        self.validator.validate(&response, deadline).await
    }

    fn push_ds(&self, ds: &ZoneKey) {
        let mut material = ChainMaterial::default();
        material.push_referral(SignedReferral {
            parent_zone: Name::root(),
            child_zone: self.com.zone().clone(),
            ds_records: self.root.signed(vec![ds.ds_record()]),
        });
        self.pushed.push(material);
    }
}

/// A stale or forged DS pushed by a recursor must not keep its zone Bogus: the pool's DS
/// decides, in the same request.
#[tokio::test]
async fn a_pushed_ds_that_ends_bogus_is_retried_with_the_pools() {
    let fixture = Fixture::boot(false).await;
    fixture.push_ds(&ZoneKey::generate("com."));

    let validation = fixture.judge(&fixture.com, QUERY_TIMEOUT).await;

    assert_eq!(validation.status, SecurityStatus::Secure);
    assert_eq!(fixture.pushed.ds_for(fixture.com.zone()), None);
}

/// A genuinely bogus answer costs its chain once, then nothing while that is remembered.
#[tokio::test]
async fn a_bogus_answer_does_not_fetch_the_chain_again_for_every_query() {
    let fixture = Fixture::boot(false).await;
    let forger = ZoneKey::generate("com.");

    let first = fixture.judge(&forger, QUERY_TIMEOUT).await;
    let queries = fixture.upstream.received().len();
    let second = fixture.judge(&forger, QUERY_TIMEOUT).await;

    assert_eq!(first.status, SecurityStatus::Bogus);
    assert_eq!(second.status, SecurityStatus::Bogus);
    assert_eq!(fixture.upstream.received().len(), queries);
}

/// An upstream that swallows the chain queries costs the request what it had left, not a
/// fresh timeout per zone cut.
#[tokio::test]
async fn validation_ends_indeterminate_at_the_requests_deadline() {
    let fixture = Fixture::boot(true).await;
    let started = Instant::now();

    let validation = fixture.judge(&fixture.com, Duration::from_millis(50)).await;

    assert_eq!(validation.status, SecurityStatus::Indeterminate);
    assert_eq!(validation.disposition, Disposition::Refuse);
    assert!(started.elapsed() < Duration::from_millis(1500));
}

/// Under `WarnOnly` an answer nothing vouches for is served, but for as long as it takes to
/// try again, not for its whole TTL; one that is Secure has no such limit.
#[tokio::test]
async fn an_unsettled_verdict_limits_the_ttl_under_warn_only() {
    let limited = Disposition::Admit {
        ttl_limit: Some(UNSETTLED_TTL),
    };
    let unlimited = Disposition::Admit { ttl_limit: None };
    let silent = Fixture::boot_with_mode(true, FailureMode::WarnOnly).await;
    let answering = Fixture::boot_with_mode(false, FailureMode::WarnOnly).await;
    let forger = ZoneKey::generate("com.");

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
    let fixture = Fixture::boot(false).await;
    let forger = ZoneKey::generate("com.");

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
    assert!(!logged.contains("www.com"), "{logged}");
}
