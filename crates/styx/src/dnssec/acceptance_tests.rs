//! Issue #133's acceptance, over real sockets: a client asks a bound server whose cache
//! stage validates with `styx-dnssec` through the pool chain source, and a fake validating
//! forwarder serves a signed zone, `com.` under a test root anchor.
//!
//! A signed answer reaches the client with AD=1; a bogus one (signed by a key `com.` never
//! published) is SERVFAIL under `HardFail` and served with AD clear under `WarnOnly`; and a
//! forwarder that strips DNSSEC yields no AD and, under `HardFail`, SERVFAIL — never a reply
//! that passes for an unsigned zone. The forwarder sets AD on every reply, so an AD=0 reply is
//! styx's own verdict.

use std::sync::Arc;

use styx_core::test_util::TestClock;
use styx_dnssec::FailureMode;
use styx_proto::{Message, RecordType, ResponseCode};
use styx_resolution::Do53Forwarder;
use styx_testkit::{FakeNameServer, FakeRole, ZoneScript};

use super::test_support::{ask, pool_to, serve, signed_world, stripped, TestServer, BOGUS, SIGNED};
use super::test_zone::{clock, ZoneKey};
use super::{test_log, PushedReferrals};

struct Fixture {
    upstream: FakeNameServer,
    server: TestServer<Do53Forwarder<TestClock>>,
}

impl Fixture {
    /// Behind a forwarder that passes the signed world on as `forward` leaves it.
    async fn boot(mode: FailureMode, forward: impl Fn(ZoneScript) -> ZoneScript) -> Self {
        let root = ZoneKey::generate(".");
        let com = ZoneKey::generate("com.");
        let script = forward(signed_world(&root, &com)).authentic_data();
        let upstream = FakeNameServer::start(FakeRole::Authoritative, script)
            .await
            .unwrap();
        let clock = Arc::new(clock());
        let pushed = Arc::new(PushedReferrals::new(Arc::clone(&clock)));
        let server = serve(pool_to(&upstream, &clock), pushed, &root, &clock, mode).await;
        Self { upstream, server }
    }

    async fn ask(&self, qname: &str) -> Message {
        ask(&self.server, qname).await
    }

    async fn shutdown(mut self) {
        self.server.shutdown().await.unwrap();
        self.upstream.shutdown();
    }
}

#[tokio::test]
async fn a_signed_answer_reaches_the_client_with_ad_set() {
    let fixture = Fixture::boot(FailureMode::HardFail, std::convert::identity).await;

    let reply = fixture.ask(SIGNED).await;

    assert_eq!(reply.header.rcode, ResponseCode::NOERROR);
    assert!(reply.header.authentic_data);
    assert!(reply
        .answers
        .iter()
        .any(|record| record.rtype == RecordType::RRSIG));
    fixture.shutdown().await;
}

#[tokio::test]
async fn a_bogus_answer_is_servfail_under_hard_fail() {
    let fixture = Fixture::boot(FailureMode::HardFail, std::convert::identity).await;

    let reply = fixture.ask(BOGUS).await;

    assert_eq!(reply.header.rcode, ResponseCode::SERVFAIL);
    assert!(reply.answers.is_empty());
    assert!(!reply.header.authentic_data);
    fixture.shutdown().await;
}

#[tokio::test]
async fn a_bogus_answer_is_served_with_ad_clear_under_warn_only() {
    let fixture = Fixture::boot(FailureMode::WarnOnly, std::convert::identity).await;

    let reply = fixture.ask(BOGUS).await;

    assert_eq!(reply.header.rcode, ResponseCode::NOERROR);
    assert!(!reply.header.authentic_data);
    assert!(reply
        .answers
        .iter()
        .any(|record| record.rtype == RecordType::A));
    fixture.shutdown().await;
}

/// 6d.3: a forwarder that strips DNSSEC is ChainMaterialUnavailable, Indeterminate, which
/// HardFail refuses; were it taken for an unsigned zone the answer would pass as Insecure.
#[tokio::test]
async fn a_dnssec_stripping_forwarder_never_passes_for_an_unsigned_zone() {
    let fixture = Fixture::boot(FailureMode::HardFail, stripped).await;

    let reply = fixture.ask(SIGNED).await;

    assert_eq!(reply.header.rcode, ResponseCode::SERVFAIL);
    assert!(!reply.header.authentic_data);
    let logged = test_log::logged_at_debug();
    let verdict = "verdict=Indeterminate reason=ChainMaterialUnavailable out_of_time=false";
    assert!(logged.contains(verdict), "{logged}");
    fixture.shutdown().await;
}
