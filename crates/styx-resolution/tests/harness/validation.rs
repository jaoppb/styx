//! A cache stage behind real sockets whose validator returns a scripted verdict, so that a
//! test pins what the stage makes of a verdict apart from whether any signature verifies.

// These helpers sit outside `#[test]` functions, where clippy's expect allowance stops.
#![allow(clippy::expect_used)]

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use styx_core::Clock;
use styx_proto::{
    Header, Message, Name, Opcode, Opt, Question, RData, RecordClass, RecordType, ResourceRecord,
    RrsigRdata, Ttl,
};
use styx_resolution::{
    Admission, AllowAllFilter, AnswerCache, CacheStage, ClientId, DiscardObserver, Disposition,
    Do53Forwarder, MaxResponseSize, NoLocalRecords, OrderedFailover, RequestContext,
    ResponseValidator, SecurityStatus, ShardedAnswerCache, Transport, TtlPolicy, Validation,
};
use styx_testkit::{FakeNameServer, FakeRole, TestClock, ZoneScript};

use super::{single_forwarder_pool, DnsClient, TestServer};

pub const QNAME: &str = "www.example.com.";
pub const NOW: u64 = 1_700_000_000;
pub const RECORD_TTL: u32 = 300;
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

pub fn name(text: &str) -> Name {
    Name::from_ascii(text).unwrap_or_else(|_| Name::root())
}

/// An RRSIG over `covered` that expires `signed_for` seconds after [`NOW`].
pub fn rrsig(covered: RecordType, original_ttl: u32, signed_for: u32) -> RrsigRdata {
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
pub fn signed_answer(signed_for: u32) -> Vec<ResourceRecord> {
    signed_answer_of(RECORD_TTL, signed_for)
}

/// [`signed_answer`] whose zone signed its A record with `original_ttl`.
pub fn signed_answer_of(original_ttl: u32, signed_for: u32) -> Vec<ResourceRecord> {
    let owner = name(QNAME);
    let rrsig = rrsig(RecordType::A, original_ttl, signed_for);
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

pub fn script_of(answer: Vec<ResourceRecord>) -> ZoneScript {
    ZoneScript::new()
        .answer(QNAME, RecordType::A, answer.clone())
        .answer(QNAME, RecordType::IXFR, answer)
}

/// The bits a client sets on its query.
#[derive(Clone, Copy)]
pub struct Asked {
    pub dnssec_ok: bool,
    pub authentic_data: bool,
    pub checking_disabled: bool,
}

/// A client that validates for itself: DO=1, the usual way to ask for AD.
pub const VALIDATING: Asked = Asked {
    dnssec_ok: true,
    authentic_data: false,
    checking_disabled: false,
};

pub fn query(asked: Asked) -> Message {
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
pub struct ScriptedValidator {
    pub verdict: Mutex<Validation>,
    pub calls: AtomicUsize,
    pub deadline: Mutex<Option<Instant>>,
}

impl ScriptedValidator {
    pub fn new(verdict: Validation) -> Arc<Self> {
        Arc::new(Self {
            verdict: Mutex::new(verdict),
            calls: AtomicUsize::new(0),
            deadline: Mutex::new(None),
        })
    }

    pub fn set(&self, verdict: Validation) {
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
pub const SHORT: u32 = 5;

pub const SECURE: Validation = Validation {
    status: SecurityStatus::Secure,
    disposition: Disposition::Admit { ttl_limit: None },
};
pub const INSECURE: Validation = Validation {
    status: SecurityStatus::Insecure,
    disposition: Disposition::Admit { ttl_limit: None },
};
pub const BOGUS_REFUSED: Validation = Validation {
    status: SecurityStatus::Bogus,
    disposition: Disposition::Refuse,
};
pub const BOGUS_WARNED: Validation = Validation {
    status: SecurityStatus::Bogus,
    disposition: Disposition::Admit {
        ttl_limit: Some(Ttl::from_secs(SHORT)),
    },
};
pub const INDETERMINATE_WARNED: Validation = Validation {
    status: SecurityStatus::Indeterminate,
    disposition: Disposition::Admit {
        ttl_limit: Some(Ttl::from_secs(SHORT)),
    },
};

pub type Stage = CacheStage<
    ShardedAnswerCache<TestClock>,
    OrderedFailover,
    Do53Forwarder<TestClock>,
    TestClock,
    ScriptedValidator,
>;

pub struct Fixture {
    pub upstream: FakeNameServer,
    pub clock: Arc<TestClock>,
    pub cache: Arc<ShardedAnswerCache<TestClock>>,
    pub stage: Arc<Stage>,
    pub server: TestServer<NoLocalRecords, AllowAllFilter, DiscardObserver, TestClock, Stage>,
}

impl Fixture {
    pub async fn boot(validator: Arc<ScriptedValidator>, signed_for: u32) -> Self {
        let script = script_of(signed_answer(signed_for));
        Self::boot_with(validator, script, TtlPolicy::default()).await
    }

    pub async fn boot_with(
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

    pub async fn ask(&self, checking_disabled: bool) -> Message {
        self.ask_as(Asked {
            checking_disabled,
            ..VALIDATING
        })
        .await
    }

    pub async fn ask_as(&self, asked: Asked) -> Message {
        self.send(&query(asked)).await
    }

    pub async fn send(&self, asked: &Message) -> Message {
        DnsClient::new()
            .query_udp(self.server.udp_addr(), asked)
            .await
            .expect("reply")
    }

    /// Asks for `IXFR`, an uncacheable meta-type question that still reaches the cache stage
    /// (`ANY` is answered locally per RFC 8482 before reaching it).
    pub async fn ask_uncacheable(&self) -> Message {
        let mut asked = query(VALIDATING);
        if let Some(question) = asked.questions.first_mut() {
            question.qtype = RecordType::IXFR;
        }
        self.send(&asked).await
    }

    /// The request `asked` as the stage receives it, arriving now.
    pub fn request(&self, asked: Message) -> RequestContext {
        RequestContext::new(
            asked,
            ClientId::from_socket_addr(self.server.udp_addr()),
            Transport::Udp,
            MaxResponseSize::classic(),
            MaxResponseSize::classic(),
            self.clock.now_monotonic(),
        )
    }

    pub fn upstream_queries(&self) -> usize {
        self.upstream.received().len()
    }

    pub async fn shutdown(mut self) {
        self.server.shutdown().await.expect("shutdown");
        self.upstream.shutdown();
    }
}
