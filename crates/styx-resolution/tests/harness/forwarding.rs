//! A server whose pipeline forwards to one fake upstream, wired from a parsed
//! [`ServerConfig`].

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use styx_core::{SystemClock, SystemSleeper, UpstreamId};
use styx_proto::{Header, Message, Name, Opcode, Question, RecordClass, RecordType};
use styx_resolution::{
    AllowAllFilter, CacheConfig, CacheStage, CanaryConfig, ClientId, ConfiguredStrategy,
    Do53Forwarder, FilterPolicy, LocalRecords, NoLocalRecords, Pipeline, PoolMember, ProbePolicy,
    QueryDetail, QueryObserver, ResolutionOutcome, Server, ServerConfig, ShardedAnswerCache,
    UpstreamPool,
};
use styx_testkit::{CommandableUpstream, DnsClient};

/// Keeps every outcome the pipeline records.
#[derive(Default)]
pub struct RecordingObserver {
    outcomes: Mutex<Vec<ResolutionOutcome>>,
}

impl RecordingObserver {
    /// The most recent outcome.
    #[must_use]
    pub fn last(&self) -> Option<ResolutionOutcome> {
        self.outcomes.lock().ok()?.last().cloned()
    }
}

impl QueryObserver for RecordingObserver {
    fn record_outcome(&self, _: &ClientId, _: &Question, outcome: &ResolutionOutcome) {
        if let Ok(mut outcomes) = self.outcomes.lock() {
            outcomes.push(outcome.clone());
        }
    }

    fn offer_detail(&self, _: QueryDetail) {}

    fn dropped_detail(&self) -> u64 {
        0
    }
}

type TestCache = ShardedAnswerCache<SystemClock>;
type TestPool = UpstreamPool<ConfiguredStrategy, Do53Forwarder<SystemClock>, SystemClock>;
type TestStage = CacheStage<TestCache, ConfiguredStrategy, Do53Forwarder<SystemClock>, SystemClock>;

/// The running server and the collaborators a test inspects.
pub struct ForwardingFixture<L = NoLocalRecords, F = AllowAllFilter> {
    /// The pool's only member.
    pub upstream: CommandableUpstream,
    /// The answer cache behind the pipeline.
    pub cache: Arc<TestCache>,
    /// The pipeline's observer.
    pub observer: Arc<RecordingObserver>,
    /// The server under test.
    pub server: Server<L, F, RecordingObserver, SystemClock, TestStage>,
}

fn server_config(top_level: &str, upstream: SocketAddr) -> Option<ServerConfig> {
    ServerConfig::from_toml_str(&format!(
        r#"
listen_addrs = ["127.0.0.1:0"]
{top_level}

[upstream]
strategy = "ordered_failover"

[[upstream.members]]
name = "fake-upstream"
kind = "forwarder"
addr = "{upstream}"
# The fake answers every question with an A record, so an AAAA that reaches it waits
# out this timeout instead of the 2 s default.
udp_timeout_ms = 200
"#
    ))
    .ok()
}

fn single_member_pool(config: &ServerConfig, clock: &Arc<SystemClock>) -> Option<Arc<TestPool>> {
    let pool_config = config.upstream.as_ref()?;
    let member_cfg = pool_config.members.first()?;
    let id = UpstreamId::new(member_cfg.name.as_str());
    let forwarder = Do53Forwarder::new(
        id.clone(),
        member_cfg.addr,
        member_cfg.edns_buffer,
        member_cfg.timeouts.udp,
        member_cfg.timeouts.tcp,
        Arc::clone(clock),
    );
    let canary = CanaryConfig::for_kind(member_cfg.kind);
    Some(Arc::new(UpstreamPool::new(
        vec![PoolMember::new(id, forwarder, member_cfg.weight, canary)],
        ConfiguredStrategy::from_name(pool_config.strategy),
        Arc::clone(clock),
        pool_config.circuit.clone(),
        ProbePolicy::new(pool_config.probe.clone()),
    )))
}

impl ForwardingFixture<NoLocalRecords, AllowAllFilter> {
    /// Boots with no local records and nothing blocked. `top_level` holds extra
    /// top-level configuration lines.
    pub async fn boot(top_level: &str) -> Option<Self> {
        Self::boot_with(top_level, NoLocalRecords::new(), AllowAllFilter::new()).await
    }
}

impl<L, F> ForwardingFixture<L, F>
where
    L: LocalRecords + Send + Sync + 'static,
    F: FilterPolicy + Send + Sync + 'static,
{
    /// Boots with the given local records and filter.
    pub async fn boot_with(top_level: &str, local: L, filter: F) -> Option<Self> {
        let upstream = CommandableUpstream::start().await.ok()?;
        let config = server_config(top_level, upstream.udp_addr())?;
        let clock = Arc::new(SystemClock::new());
        let pool = single_member_pool(&config, &clock)?;
        let cache = Arc::new(ShardedAnswerCache::with_defaults(clock.clone()));
        let stage = CacheStage::from_config(
            cache.clone(),
            pool,
            &CacheConfig::default(),
            clock.clone(),
            config.query_timeout,
        );
        let observer = Arc::new(RecordingObserver::default());
        let pipeline = Pipeline::new(
            Arc::new(local),
            Arc::new(filter),
            observer.clone(),
            clock.clone(),
        )
        .with_locally_served(config.locally_served())
        .with_filter_aaaa(config.filter_aaaa)
        .with_any_response_ttl(config.any_response_ttl)
        .with_terminal(Arc::new(stage));
        let sleeper = Arc::new(SystemSleeper::new());
        let server = Server::bind(config, Arc::new(pipeline), clock, sleeper)
            .await
            .ok()?;
        Some(Self {
            upstream,
            cache,
            observer,
            server,
        })
    }

    /// Asks the server one question over UDP.
    pub async fn ask(&self, qname: &str, qtype: RecordType) -> Option<Message> {
        let mut header = Header::new_query(0x9400, Opcode::Query, true);
        header.recursion_desired = true;
        let mut query = Message::new(header);
        query.questions.push(question(qname, qtype));
        let udp = *self.server.local_addrs().first()?;
        DnsClient::new().query_udp(udp, &query).await.ok()
    }
}

/// An `IN` question for `qname`.
#[must_use]
pub fn question(qname: &str, qtype: RecordType) -> Question {
    let qname = Name::from_ascii(qname).unwrap_or_else(|_| Name::root());
    Question::new(qname, qtype, RecordClass::In)
}
