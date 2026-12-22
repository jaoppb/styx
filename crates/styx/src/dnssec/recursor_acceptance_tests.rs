//! From styx's own recursor to its validator, over real sockets: a signed root, `com.` and
//! `org.` on loopback addresses of their own, resolved iteratively.
//!
//! A recursor builds one answer from the replies of several servers. Every RRSIG and denial
//! record the validator needs has to survive that, or a correctly signed name is not Secure.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use styx_core::test_util::TestClock;
use styx_core::UpstreamId;
use styx_dnssec::FailureMode;
use styx_net::Do53Client;
use styx_proto::{Message, Name, RData, RecordType, ResourceRecord, ResponseCode, SoaRdata};
use styx_recursion::application::recursor::{Recursor, RecursorPorts, RecursorSettings};
use styx_recursion::domain::budget::DescentLimits;
use styx_recursion::domain::root_hints::RootHints;
use styx_recursion::infrastructure::do53_transport::Do53Transport;
use styx_recursion::infrastructure::infra_cache::MemoryInfraCache;
use styx_recursion::infrastructure::sinks::DiagnosticsStore;
use styx_testkit::{FakeNameServer, FakeRole, ZoneScript};

use super::test_support::{ask, pool_of, serve, TestServer};
use super::test_zone::{a_record, clock, lone_nsec3, name, nsec, record, ZoneKey};
use super::{PushedReferrals, ReferralSink};

const ROOT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const COM: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
const ORG: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);

type TestRecursor = Recursor<
    TestClock,
    Do53Transport<TestClock>,
    DiagnosticsStore,
    ReferralSink<TestClock>,
    MemoryInfraCache,
>;

struct Internet {
    root: FakeNameServer,
    /// Kept so that they answer.
    _zones: [FakeNameServer; 2],
    server: TestServer<Arc<TestRecursor>>,
}

impl Internet {
    /// The internet `com` belongs to, and a server that recurses through it and refuses what
    /// is Bogus.
    async fn boot(com: &ZoneKey, com_script: ZoneScript) -> Self {
        let root = ZoneKey::generate(".");
        let org = ZoneKey::generate("org.");
        let host = name("host.org.");
        let org_script = ZoneScript::new()
            .answer("org.", RecordType::DNSKEY, org.dnskey_rrset())
            .answer(
                "host.org.",
                RecordType::A,
                org.signed(vec![a_record(&host)]),
            );
        let start = |address: Ipv4Addr, port: u16, script| {
            let address = SocketAddr::from((address, port));
            FakeNameServer::start_on(address, FakeRole::Authoritative, script)
        };
        let root_server = start(ROOT, 0, root_script(&root, com, &org)).await.unwrap();
        // A referral carries only an address, so every server listens on one port.
        let port = root_server.udp_addr().port();
        let com_script = com_script.answer("com.", RecordType::DNSKEY, com.dnskey_rrset());
        let zones = [
            start(COM, port, com_script).await.unwrap(),
            start(ORG, port, org_script).await.unwrap(),
        ];
        let clock = Arc::new(clock());
        let pushed = Arc::new(PushedReferrals::new(Arc::clone(&clock)));
        let pool = pool_of(Arc::new(recursor(port, &clock, &pushed)), &clock);
        Self {
            root: root_server,
            _zones: zones,
            server: serve(pool, pushed, &root, &clock, FailureMode::HardFail).await,
        }
    }

    async fn ask(&self, qname: &str) -> Message {
        ask(&self.server, qname).await
    }
}

fn root_script(root: &ZoneKey, com: &ZoneKey, org: &ZoneKey) -> ZoneScript {
    let ns = record(&Name::root(), RData::Ns(name("ns.root.")));
    let com_ds = root.signed(vec![com.ds_record()]);
    let org_ds = root.signed(vec![org.ds_record()]);
    ZoneScript::new()
        .answer(".", RecordType::NS, vec![ns])
        .extra_glue("ns.root.", ROOT)
        .answer(".", RecordType::DNSKEY, root.dnskey_rrset())
        .refer("com.", "ns.com.", COM)
        .authority("com.", com_ds)
        .refer("org.", "ns.org.", ORG)
        .authority("org.", org_ds)
}

fn recursor(
    port: u16,
    clock: &Arc<TestClock>,
    pushed: &Arc<PushedReferrals<TestClock>>,
) -> TestRecursor {
    let hints = format!(". 518400 NS ns.root.\nns.root. 518400 A {ROOT}\n");
    let timeout = Duration::from_millis(500);
    let client = Do53Client::new(timeout, timeout, Arc::clone(clock));
    Recursor::new(
        UpstreamId::new("recursor"),
        RecursorSettings {
            limits: DescentLimits::default(),
            use_ipv6: false,
        },
        &RootHints::parse(&hints).unwrap(),
        RecursorPorts {
            clock: Arc::clone(clock),
            transport: Arc::new(Do53Transport::new(client, port)),
            diagnostics: Arc::new(DiagnosticsStore::new()),
            chain_material: Arc::new(ReferralSink::Kept(Arc::clone(pushed))),
            infra: Arc::new(MemoryInfraCache::default()),
        },
    )
}

fn assert_secure(reply: &Message) {
    let logged = super::test_log::logged_at_debug();
    assert_eq!(reply.header.rcode, ResponseCode::NOERROR, "{logged}");
    assert!(reply.header.authentic_data, "{logged}");
}

/// Two zones each sign their link of the chain, and two descents fetch them.
#[tokio::test]
async fn a_signed_alias_into_another_zone_is_secure() {
    let com = ZoneKey::generate("com.");
    let alias = record(&name("www.com."), RData::Cname(name("host.org.")));
    let script = ZoneScript::new().answer("www.com.", RecordType::CNAME, com.signed(vec![alias]));
    let internet = Internet::boot(&com, script).await;

    let reply = internet.ask("www.com.").await;

    assert_secure(&reply);
    let types: Vec<RecordType> = reply.answers.iter().map(|record| record.rtype).collect();
    let rrsig = RecordType::RRSIG;
    assert_eq!(types, [RecordType::CNAME, rrsig, RecordType::A, rrsig]);
    let ds_asked = internet
        .root
        .received()
        .iter()
        .any(|query| query.question.qtype == RecordType::DS);
    assert!(!ds_asked, "the referrals carried every DS RRset");
}

/// `any.wild.com.` expanded from a wildcard, beside `nothing_closer` as the proof.
fn wildcard_script(com: &ZoneKey, nothing_closer: ResourceRecord) -> ZoneScript {
    let expanded = a_record(&name("any.wild.com."));
    let rrsig = com.sign_expanded(std::slice::from_ref(&expanded), &name("wild.com."));
    ZoneScript::new()
        .answer("any.wild.com.", RecordType::A, vec![expanded, rrsig])
        .authority("any.wild.com.", com.signed(vec![nothing_closer]))
}

/// The signature covers `*.wild.com.`. The NSEC record beside it, in the authority section,
/// shows that the name asked for has no records of its own.
#[tokio::test]
async fn a_wildcard_expanded_answer_is_secure() {
    let com = ZoneKey::generate("com.");
    let nothing_closer = nsec(
        &name("*.wild.com."),
        &name("zzz.com."),
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    );
    let internet = Internet::boot(&com, wildcard_script(&com, nothing_closer)).await;

    let reply = internet.ask("any.wild.com.").await;

    assert_secure(&reply);
}

/// Most large zones prove it with NSEC3 instead.
#[tokio::test]
async fn a_wildcard_expanded_answer_proved_by_nsec3_is_secure() {
    let com = ZoneKey::generate("com.");
    let script = wildcard_script(&com, lone_nsec3(com.zone()));
    let internet = Internet::boot(&com, script).await;

    let reply = internet.ask("any.wild.com.").await;

    assert_secure(&reply);
}

#[tokio::test]
async fn an_nxdomain_proved_by_nsec3_carries_ad_and_its_proof() {
    let com = ZoneKey::generate("com.");
    let apex = com.zone();
    let soa = SoaRdata::new(name("ns.com."), name("hostmaster.com."), 1, 2, 3, 4, 300);
    let mut denial = com.signed(vec![record(apex, RData::Soa(soa))]);
    denial.extend(com.signed(vec![lone_nsec3(apex)]));
    let script = ZoneScript::new()
        .rcode("nx.com.", None, ResponseCode::NXDOMAIN)
        .denial("nx.com.", RecordType::A, denial);
    let internet = Internet::boot(&com, script).await;

    let reply = internet.ask("nx.com.").await;

    let logged = super::test_log::logged_at_debug();
    assert_eq!(reply.header.rcode, ResponseCode::NXDOMAIN, "{logged}");
    assert!(reply.header.authentic_data, "{logged}");
    let mut authorities = reply.authorities.iter();
    assert!(authorities.any(|record| record.rtype == RecordType::NSEC3));
}

/// The alias's own proof belongs to a link the recursor has left behind when it builds the
/// answer.
#[tokio::test]
async fn a_wildcard_expanded_alias_is_secure() {
    let com = ZoneKey::generate("com.");
    let alias = record(&name("any.alias.com."), RData::Cname(name("host.org.")));
    let rrsig = com.sign_expanded(std::slice::from_ref(&alias), &name("alias.com."));
    let nothing_closer = nsec(
        &name("*.alias.com."),
        &name("zzz.com."),
        &[RecordType::CNAME, RecordType::RRSIG, RecordType::NSEC],
    );
    let script = ZoneScript::new()
        .answer("any.alias.com.", RecordType::CNAME, vec![alias, rrsig])
        .authority("any.alias.com.", com.signed(vec![nothing_closer]));
    let internet = Internet::boot(&com, script).await;

    let reply = internet.ask("any.alias.com.").await;

    assert_secure(&reply);
}
