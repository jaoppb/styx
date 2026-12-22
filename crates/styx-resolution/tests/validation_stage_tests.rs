//! How the cache stage turns a DNSSEC verdict into a reply (Phase 06, 6d.5 and 6d.6).
//!
//! The validator is a test double returning a scripted verdict, so these tests pin the
//! stage's half of the contract — AD, SERVFAIL, CD, caching and the signature bound — over
//! real sockets, apart from whether any signature verifies.

// The helpers below sit outside `#[test]` functions, where clippy's expect allowance stops.
#![allow(clippy::expect_used)]

mod harness;

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use harness::{single_forwarder_pool, DnsClient, TestClock, TestServer};
use styx_core::Clock;
use styx_proto::{
    Header, Message, Name, NsecRdata, Opcode, Opt, Question, RData, RecordClass, RecordType,
    ResourceRecord, ResponseCode, RrsigRdata, SoaRdata, Ttl, TypeBitmap,
};
use styx_resolution::{
    Admission, AllowAllFilter, AnswerCache, CacheStage, ClientId, ConditionalRoute,
    ConditionalRoutes, DiscardObserver, Disposition, Do53Forwarder, MaxResponseSize,
    NoLocalRecords, OrderedFailover, RequestContext, ResponseValidator, SecurityStatus,
    ShardedAnswerCache, TerminalHandler, Transport, TtlPolicy, Validation,
};
use styx_testkit::{FakeNameServer, FakeRole, ZoneScript};

const QNAME: &str = "www.example.com.";
const NOW: u64 = 1_700_000_000;
const RECORD_TTL: u32 = 300;
const WIRE_TTL: u32 = 86_400;
const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

fn name(text: &str) -> Name {
    Name::from_ascii(text).unwrap_or_else(|_| Name::root())
}

/// An RRSIG over `covered` that expires `signed_for` seconds after [`NOW`].
fn rrsig(covered: RecordType, original_ttl: u32, signed_for: u32) -> RrsigRdata {
    let now = u32::try_from(NOW).expect("fits");
    RrsigRdata::new(
        covered,
        15,
        3,
        original_ttl,
        now.checked_add(signed_for).expect("fits"),
        now.checked_sub(100).expect("fits"),
        4242,
        name("example.com."),
        vec![7; 64],
    )
}

/// An A record and an RRSIG over it that expires `signed_for` seconds after [`NOW`].
fn signed_answer(signed_for: u32) -> Vec<ResourceRecord> {
    let owner = name(QNAME);
    let rrsig = rrsig(RecordType::A, RECORD_TTL, signed_for);
    let record = |rtype, rdata| {
        ResourceRecord::new(
            owner.clone(),
            rtype,
            RecordClass::In,
            Ttl::from_secs(RECORD_TTL),
            rdata,
        )
    };
    vec![
        record(RecordType::A, RData::A(Ipv4Addr::new(192, 0, 2, 1))),
        record(RecordType::RRSIG, RData::Rrsig(rrsig)),
    ]
}

fn script_of(answer: Vec<ResourceRecord>) -> ZoneScript {
    ZoneScript::new()
        .answer(QNAME, RecordType::A, answer.clone())
        .answer(QNAME, RecordType::ANY, answer)
}

/// The bits a client sets on its query.
#[derive(Clone, Copy)]
struct Asked {
    dnssec_ok: bool,
    authentic_data: bool,
    checking_disabled: bool,
}

/// A client that validates for itself: DO=1, the usual way to ask for AD.
const VALIDATING: Asked = Asked {
    dnssec_ok: true,
    authentic_data: false,
    checking_disabled: false,
};

fn query(asked: Asked) -> Message {
    let mut message = Message::new(Header::new_query(0x1357, Opcode::Query, true));
    message.header.authentic_data = asked.authentic_data;
    message.header.checking_disabled = asked.checking_disabled;
    message
        .questions
        .push(Question::new(name(QNAME), RecordType::A, RecordClass::In));
    message.opt = Some(Opt::new(1232, 0, asked.dnssec_ok, Vec::new()));
    message
}

/// Returns whatever verdict the test set, and counts the answers it was asked about.
struct ScriptedValidator {
    verdict: Mutex<Validation>,
    calls: AtomicUsize,
    deadline: Mutex<Option<Instant>>,
}

impl ScriptedValidator {
    fn new(verdict: Validation) -> Arc<Self> {
        Arc::new(Self {
            verdict: Mutex::new(verdict),
            calls: AtomicUsize::new(0),
            deadline: Mutex::new(None),
        })
    }

    fn set(&self, verdict: Validation) {
        *self.verdict.lock().expect("verdict lock") = verdict;
    }
}

impl ResponseValidator for ScriptedValidator {
    async fn validate(&self, _response: &Message, deadline: Instant) -> Validation {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.deadline.lock().expect("deadline lock") = Some(deadline);
        *self.verdict.lock().expect("verdict lock")
    }
}

/// The TTL limit the binary's validator sets on a verdict it cannot vouch for.
const SHORT: u32 = 5;

const SECURE: Validation = Validation {
    status: SecurityStatus::Secure,
    disposition: Disposition::Admit { ttl_limit: None },
};
const BOGUS_REFUSED: Validation = Validation {
    status: SecurityStatus::Bogus,
    disposition: Disposition::Refuse,
};
const BOGUS_WARNED: Validation = Validation {
    status: SecurityStatus::Bogus,
    disposition: Disposition::Admit {
        ttl_limit: Some(Ttl::from_secs(SHORT)),
    },
};
const INDETERMINATE_WARNED: Validation = Validation {
    status: SecurityStatus::Indeterminate,
    disposition: Disposition::Admit {
        ttl_limit: Some(Ttl::from_secs(SHORT)),
    },
};

type Stage = CacheStage<
    ShardedAnswerCache<TestClock>,
    OrderedFailover,
    Do53Forwarder<TestClock>,
    TestClock,
    ScriptedValidator,
>;

struct Fixture {
    upstream: FakeNameServer,
    clock: Arc<TestClock>,
    cache: Arc<ShardedAnswerCache<TestClock>>,
    stage: Arc<Stage>,
    server: TestServer<NoLocalRecords, AllowAllFilter, DiscardObserver, TestClock, Stage>,
}

impl Fixture {
    async fn boot(validator: Arc<ScriptedValidator>, signed_for: u32) -> Self {
        let script = script_of(signed_answer(signed_for));
        Self::boot_with(validator, script, TtlPolicy::default()).await
    }

    async fn boot_with(
        validator: Arc<ScriptedValidator>,
        script: ZoneScript,
        ttl: TtlPolicy,
    ) -> Self {
        let upstream = FakeNameServer::start(FakeRole::Authoritative, script)
            .await
            .expect("fake upstream");
        let clock = Arc::new(TestClock::new());
        clock.set_utc(
            UNIX_EPOCH
                .checked_add(Duration::from_secs(NOW))
                .expect("fits"),
        );
        let pool = single_forwarder_pool(upstream.udp_addr(), &clock);
        let cache = Arc::new(ShardedAnswerCache::with_defaults(Arc::clone(&clock)));
        let stage = Arc::new(
            CacheStage::with_admission(
                Arc::clone(&cache),
                pool,
                Admission::new(ttl),
                Arc::clone(&clock),
                QUERY_TIMEOUT,
            )
            .with_validator(validator),
        );
        let server = TestServer::boot_with_terminal_and_clock(
            Arc::new(NoLocalRecords::new()),
            Arc::new(AllowAllFilter::new()),
            Arc::new(DiscardObserver::new()),
            Arc::clone(&stage),
            Arc::clone(&clock),
        )
        .await
        .expect("boot server");
        Self {
            upstream,
            clock,
            cache,
            stage,
            server,
        }
    }

    async fn ask(&self, checking_disabled: bool) -> Message {
        self.ask_as(Asked {
            checking_disabled,
            ..VALIDATING
        })
        .await
    }

    async fn ask_as(&self, asked: Asked) -> Message {
        DnsClient::new()
            .query_udp(self.server.udp_addr(), &query(asked))
            .await
            .expect("reply")
    }

    /// Asks for `ANY`, a question the cache has no key for.
    async fn ask_uncacheable(&self) -> Message {
        let mut asked = query(VALIDATING);
        if let Some(question) = asked.questions.first_mut() {
            question.qtype = RecordType::ANY;
        }
        DnsClient::new()
            .query_udp(self.server.udp_addr(), &asked)
            .await
            .expect("reply")
    }

    fn upstream_queries(&self) -> usize {
        self.upstream.received().len()
    }

    async fn shutdown(mut self) {
        self.server.shutdown().await.expect("shutdown");
        self.upstream.shutdown();
    }
}

fn answer_ttls(message: &Message) -> Vec<u32> {
    message
        .answers
        .iter()
        .map(|record| record.ttl.seconds())
        .collect()
}

#[tokio::test]
async fn a_secure_answer_carries_ad_live_and_from_the_cache() {
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 3600).await;

    let live = fixture.ask(false).await;
    let cached = fixture.ask(false).await;

    assert!(live.header.authentic_data);
    assert!(cached.header.authentic_data);
    assert_eq!(fixture.cache.stats().hits, 1);
    assert_eq!(fixture.upstream_queries(), 1);
    fixture.shutdown().await;
}

/// RFC 4035 §4.6: the upstream's AD means nothing to styx; only its own verdict sets AD.
#[tokio::test]
async fn an_upstreams_ad_never_reaches_a_client() {
    for verdict in [Validation::UNVALIDATED, BOGUS_WARNED] {
        let script = script_of(signed_answer(3600)).authentic_data();
        let validator = ScriptedValidator::new(verdict);
        let fixture = Fixture::boot_with(validator, script, TtlPolicy::default()).await;

        let live = fixture.ask(false).await;
        let cached = fixture.ask(false).await;

        assert_eq!(live.header.rcode, ResponseCode::NOERROR);
        assert!(!live.header.authentic_data, "{verdict:?}");
        assert_eq!(fixture.cache.stats().hits, 1);
        assert!(!cached.header.authentic_data, "{verdict:?}");
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn a_refused_verdict_is_servfail_and_is_not_cached() {
    let validator = ScriptedValidator::new(BOGUS_REFUSED);
    let fixture = Fixture::boot(Arc::clone(&validator), 3600).await;

    let first = fixture.ask(false).await;
    let second = fixture.ask(false).await;

    assert_eq!(first.header.rcode, ResponseCode::SERVFAIL);
    assert!(first.answers.is_empty());
    assert_eq!(second.header.rcode, ResponseCode::SERVFAIL);
    assert_eq!(fixture.upstream_queries(), 2);
    assert_eq!(validator.calls.load(Ordering::SeqCst), 2);
    fixture.shutdown().await;
}

/// RFC 4035 §3.2.2: a CD=1 client gets the data a CD=0 client would be refused, without
/// AD; it is still not cached, so a CD=0 client asking next is refused again.
#[tokio::test]
async fn a_cd1_client_gets_a_refused_answer_without_ad_and_it_is_not_cached() {
    let fixture = Fixture::boot(ScriptedValidator::new(BOGUS_REFUSED), 3600).await;

    let checking_disabled = fixture.ask(true).await;
    let checking_enabled = fixture.ask(false).await;

    assert_eq!(checking_disabled.header.rcode, ResponseCode::NOERROR);
    assert_eq!(checking_disabled.answers.len(), 2);
    assert!(!checking_disabled.header.authentic_data);
    assert!(checking_disabled.header.checking_disabled);
    assert_eq!(checking_enabled.header.rcode, ResponseCode::SERVFAIL);
    assert_eq!(fixture.upstream_queries(), 2);
    fixture.shutdown().await;
}

/// A verdict that vouches for nothing is served without AD and for a short time only, live
/// and from the cache, so the name recovers its AD as soon as validation does.
#[tokio::test]
async fn a_warned_verdict_is_served_and_cached_briefly_without_ad() {
    for verdict in [BOGUS_WARNED, INDETERMINATE_WARNED] {
        let validator = ScriptedValidator::new(verdict);
        let fixture = Fixture::boot(Arc::clone(&validator), 3600).await;

        let live = fixture.ask(false).await;
        let cached = fixture.ask(false).await;
        fixture.clock.advance(Duration::from_secs(u64::from(SHORT)));
        validator.set(SECURE);
        let recovered = fixture.ask(false).await;

        assert_eq!(live.header.rcode, ResponseCode::NOERROR);
        assert!(!live.header.authentic_data);
        assert_eq!(answer_ttls(&live), vec![SHORT, SHORT]);
        assert_eq!(fixture.cache.stats().hits, 1);
        assert!(!cached.header.authentic_data);
        assert_eq!(answer_ttls(&cached), vec![SHORT, SHORT]);
        assert!(recovered.header.authentic_data);
        assert_eq!(answer_ttls(&recovered), vec![RECORD_TTL, RECORD_TTL]);
        assert_eq!(fixture.upstream_queries(), 2);
        fixture.shutdown().await;
    }
}

/// Admission raises a TTL below its floor, so a floor above the validator's limit would keep
/// the answer past it.
#[tokio::test]
async fn a_warned_verdict_is_not_cached_under_a_ttl_floor_above_its_limit() {
    let seconds = Ttl::from_secs;
    for (floor, hits) in [(SHORT, 1), (6, 0)] {
        let ttl = TtlPolicy::new(seconds(floor), seconds(3600), seconds(3600)).expect("policy");
        let script = script_of(signed_answer(3600));
        let validator = ScriptedValidator::new(INDETERMINATE_WARNED);
        let fixture = Fixture::boot_with(validator, script, ttl).await;

        let first = fixture.ask(false).await;
        fixture.ask(false).await;

        assert_eq!(answer_ttls(&first), vec![SHORT, SHORT]);
        assert_eq!(fixture.cache.stats().hits, hits, "floor {floor}");
        fixture.shutdown().await;
    }
}

/// RFC 4035 §5.3.3: no signature covers the TTL on the wire, so a raised one is cut back to
/// the Original TTL the zone signed.
#[tokio::test]
async fn a_secure_answer_ttl_is_capped_at_its_signed_original_ttl() {
    let mut answer = signed_answer(1_000_000);
    for record in &mut answer {
        record.ttl = Ttl::from_secs(86_400);
    }
    let validator = ScriptedValidator::new(SECURE);
    let fixture = Fixture::boot_with(validator, script_of(answer), TtlPolicy::default()).await;

    let live = fixture.ask(false).await;
    let cached = fixture.ask(false).await;

    assert_eq!(answer_ttls(&live), vec![RECORD_TTL, RECORD_TTL]);
    assert_eq!(fixture.cache.stats().hits, 1);
    assert!(cached.header.authentic_data);
    assert_eq!(answer_ttls(&cached), vec![RECORD_TTL, RECORD_TTL]);
    fixture.shutdown().await;
}

/// RFC 4035 §5.3.3: a Secure answer lives no longer than its earliest signature.
#[tokio::test]
async fn a_secure_answer_ttl_is_capped_at_its_signature_expiration() {
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 120).await;

    let live = fixture.ask(false).await;

    assert_eq!(answer_ttls(&live), vec![120, 120]);
    fixture.shutdown().await;
}

/// 6d.6: once the signature has expired the entry is gone, so the answer is fetched and
/// validated again instead of being served from the cache with AD.
#[tokio::test]
async fn an_entry_whose_signature_expired_is_never_served_with_ad() {
    let validator = ScriptedValidator::new(SECURE);
    let fixture = Fixture::boot(Arc::clone(&validator), 120).await;
    assert!(fixture.ask(false).await.header.authentic_data);

    fixture.clock.advance(Duration::from_secs(121));
    validator.set(BOGUS_WARNED);
    let after_expiry = fixture.ask(false).await;

    assert!(!after_expiry.header.authentic_data);
    assert_eq!(fixture.cache.stats().hits, 0);
    assert_eq!(fixture.upstream_queries(), 2);
    assert_eq!(validator.calls.load(Ordering::SeqCst), 2);
    fixture.shutdown().await;
}

/// The cache's TTL floor (5 s by default) would keep an entry past a signature that has
/// less than that left, so such an answer is served but not cached.
#[tokio::test]
async fn an_answer_signed_for_less_than_the_ttl_floor_is_not_cached() {
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 3).await;

    let first = fixture.ask(false).await;
    let second = fixture.ask(false).await;

    assert!(first.header.authentic_data);
    assert!(second.header.authentic_data);
    assert_eq!(fixture.cache.stats().hits, 0);
    assert_eq!(fixture.upstream_queries(), 2);
    fixture.shutdown().await;
}

/// A NODATA whose SOA, NSEC and signatures all expire `signed_for` seconds after [`NOW`],
/// received with TTLs far above both that and the validator's short limit.
fn signed_denial(signed_for: u32) -> ZoneScript {
    let zone = name("example.com.");
    let soa = SoaRdata::new(zone.clone(), zone.clone(), 1, 2, 3, 4, WIRE_TTL);
    let nsec = NsecRdata::new(zone.clone(), TypeBitmap::new(vec![0, 1, 0x20]));
    let records = [(zone, RData::Soa(soa)), (name(QNAME), RData::Nsec(nsec))]
        .into_iter()
        .flat_map(|(owner, rdata)| {
            let signature = rrsig(rdata.rtype(), WIRE_TTL, signed_for);
            [rdata, RData::Rrsig(signature)].map(|rdata| {
                ResourceRecord::new(
                    owner.clone(),
                    rdata.rtype(),
                    RecordClass::In,
                    Ttl::from_secs(WIRE_TTL),
                    rdata,
                )
            })
        });
    ZoneScript::new().denial(QNAME, RecordType::A, records.collect())
}

fn authority_ttls(message: &Message) -> Vec<u32> {
    message
        .authorities
        .iter()
        .map(|record| record.ttl.seconds())
        .collect()
}

/// A denial has no answer record to cap: its life is that of the SOA and NSEC in authority,
/// bounded by their signatures or, under a verdict that vouches for nothing, by the
/// validator's limit.
#[tokio::test]
async fn a_signed_denial_lives_no_longer_than_its_signatures_or_the_validators_limit() {
    for (verdict, signed_for, life) in [(SECURE, 120, 120), (BOGUS_WARNED, 3600, SHORT)] {
        let validator = ScriptedValidator::new(verdict);
        let script = signed_denial(signed_for);
        let fixture = Fixture::boot_with(validator, script, TtlPolicy::default()).await;

        let live = fixture.ask(false).await;
        fixture
            .clock
            .advance(Duration::from_secs(u64::from(life - 1)));
        let cached = fixture.ask(false).await;
        assert_eq!(fixture.upstream_queries(), 1, "{verdict:?}");
        fixture.clock.advance(Duration::from_secs(1));
        fixture.ask(false).await;

        assert_eq!(live.header.rcode, ResponseCode::NOERROR);
        assert!(live.answers.is_empty());
        assert_eq!(authority_ttls(&live), vec![life; 4], "{verdict:?}");
        assert!(authority_ttls(&cached).iter().all(|&ttl| ttl <= 1));
        assert_eq!(fixture.upstream_queries(), 2, "{verdict:?}");
        fixture.shutdown().await;
    }
}

/// Issue #122: a cache hit shows the stored verdict's AD only to a client that set DO or AD
/// (RFC 6840 §5.8); a client with neither gets AD=0 from the same entry.
#[tokio::test]
async fn a_secure_hit_shows_ad_only_to_a_client_that_set_do_or_ad() {
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 3600).await;
    assert!(fixture.ask(false).await.header.authentic_data);

    let plain = fixture
        .ask_as(Asked {
            dnssec_ok: false,
            ..VALIDATING
        })
        .await;
    let ad_only = fixture
        .ask_as(Asked {
            dnssec_ok: false,
            authentic_data: true,
            checking_disabled: false,
        })
        .await;
    let dnssec_ok = fixture.ask_as(VALIDATING).await;

    assert_eq!(fixture.cache.stats().hits, 3);
    assert!(!plain.header.authentic_data);
    assert!(ad_only.header.authentic_data);
    assert!(dnssec_ok.header.authentic_data);
    fixture.shutdown().await;
}

/// Issue #122, CD=1: styx validates whatever CD says, so an entry admitted for a CD=0
/// client carries the same verdict to a CD=1 one; CD only lifts enforcement.
#[tokio::test]
async fn a_cd1_client_gets_the_same_verdict_from_an_entry_a_cd0_query_filled() {
    let fixture = Fixture::boot(ScriptedValidator::new(SECURE), 3600).await;
    assert!(fixture.ask(false).await.header.authentic_data);

    let checking_disabled = fixture.ask(true).await;

    assert_eq!(fixture.cache.stats().hits, 1);
    assert!(checking_disabled.header.checking_disabled);
    assert!(checking_disabled.header.authentic_data);
    fixture.shutdown().await;
}

/// An uncacheable question skips the cache, not the verdict.
#[tokio::test]
async fn a_refused_answer_to_an_uncacheable_question_is_servfail() {
    let validator = ScriptedValidator::new(BOGUS_REFUSED);
    let fixture = Fixture::boot(Arc::clone(&validator), 3600).await;

    let reply = fixture.ask_uncacheable().await;

    assert_eq!(reply.header.rcode, ResponseCode::SERVFAIL);
    assert!(reply.answers.is_empty());
    assert_eq!(validator.calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.cache.stats().admitted, 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn a_secure_answer_to_an_uncacheable_question_carries_ad_and_is_not_admitted() {
    let validator = ScriptedValidator::new(SECURE);
    let fixture = Fixture::boot(Arc::clone(&validator), 3600).await;

    let first = fixture.ask_uncacheable().await;
    let second = fixture.ask_uncacheable().await;

    assert_eq!(first.header.rcode, ResponseCode::NOERROR);
    assert!(first.header.authentic_data);
    assert!(second.header.authentic_data);
    assert_eq!(validator.calls.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.upstream_queries(), 2);
    assert_eq!(fixture.cache.stats().admitted, 0);
    fixture.shutdown().await;
}

/// Validation shares the request's deadline: it gets what is left since the request arrived,
/// not a fresh timeout of its own.
#[tokio::test]
async fn the_validator_is_given_the_requests_own_deadline() {
    let validator = ScriptedValidator::new(SECURE);
    let fixture = Fixture::boot(Arc::clone(&validator), 3600).await;
    let received_at = fixture.clock.now_monotonic();
    let request = RequestContext::new(
        query(VALIDATING),
        ClientId::from_socket_addr(fixture.server.udp_addr()),
        Transport::Udp,
        MaxResponseSize::classic(),
        MaxResponseSize::classic(),
        received_at,
    );
    fixture.clock.advance(Duration::from_millis(700));

    fixture
        .stage
        .handle_terminal(&request)
        .await
        .expect("answer");

    let deadline = *validator.deadline.lock().expect("deadline lock");
    assert_eq!(deadline, received_at.checked_add(QUERY_TIMEOUT));
    fixture.shutdown().await;
}

const LOCAL: &str = "nas.lan.";

/// A LAN server that answers [`LOCAL`] with AD set.
fn router_script() -> ZoneScript {
    let address = ResourceRecord::new(
        name(LOCAL),
        RecordType::A,
        RecordClass::In,
        Ttl::from_secs(RECORD_TTL),
        RData::A(Ipv4Addr::new(192, 168, 1, 10)),
    );
    ZoneScript::new()
        .answer(LOCAL, RecordType::A, vec![address])
        .authentic_data()
}

/// A conditional route sends a local domain to a LAN server; validating its answer would
/// ask the main pool about that domain, so it is served and cached unvalidated: no AD, never
/// refused, and the validator is not consulted.
#[tokio::test]
async fn an_answer_from_a_conditional_route_is_not_validated() {
    let router = FakeNameServer::start(FakeRole::Authoritative, router_script())
        .await
        .expect("router");
    let main = FakeNameServer::start(FakeRole::Authoritative, ZoneScript::new())
        .await
        .expect("main upstream");
    let clock = Arc::new(TestClock::new());
    let validator = ScriptedValidator::new(BOGUS_REFUSED);
    let stage = Arc::new(
        CacheStage::new(
            Arc::new(ShardedAnswerCache::with_defaults(Arc::clone(&clock))),
            single_forwarder_pool(main.udp_addr(), &clock),
            Arc::clone(&clock),
            Duration::from_secs(2),
        )
        .with_validator(Arc::clone(&validator))
        .with_conditional(ConditionalRoutes::new(vec![ConditionalRoute {
            domains: vec![name("lan.")],
            target: single_forwarder_pool(router.udp_addr(), &clock),
        }])),
    );
    let mut server = TestServer::boot_with_terminal_and_clock(
        Arc::new(NoLocalRecords::new()),
        Arc::new(AllowAllFilter::new()),
        Arc::new(DiscardObserver::new()),
        stage,
        clock,
    )
    .await
    .expect("boot server");
    let mut asked = query(VALIDATING);
    if let Some(question) = asked.questions.first_mut() {
        question.qname = name(LOCAL);
    }

    for _ in ["live", "cached"] {
        let reply = DnsClient::new()
            .query_udp(server.udp_addr(), &asked)
            .await
            .expect("reply");

        assert_eq!(reply.header.rcode, ResponseCode::NOERROR);
        assert!(!reply.header.authentic_data);
    }

    assert_eq!(router.received().len(), 1);
    assert_eq!(validator.calls.load(Ordering::SeqCst), 0);
    assert!(main.received().is_empty());
    server.shutdown().await.expect("shutdown");
    router.shutdown();
    main.shutdown();
}
