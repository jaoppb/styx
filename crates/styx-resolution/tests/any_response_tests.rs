//! RFC 8482 §4.2: `ANY` questions are answered locally with a synthesized
//! `HINFO "RFC8482" ""` record, with `AD=0`, never cached, and never forwarded upstream
//! (issue #90).

mod harness;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use harness::{question, ForwardingFixture};
use styx_core::{Clock, SystemClock, UpstreamId};
use styx_proto::{
    CharacterString, Header, HinfoRdata, Message, Name, Opcode, Opt, Question, RData, RecordClass,
    RecordType, ResourceRecord, ResponseCode, Ttl,
};
use styx_resolution::{
    AllowAllFilter, AnswerCache, AnswerSource, CacheConfig, CacheStage, CanaryConfig, ClientId,
    ConditionalRoute, ConditionalRoutes, ConfiguredStrategy, DiscardObserver, Do53Forwarder,
    FilterPolicy, FilterVerdict, LocalRecords, MaxResponseSize, NoLocalRecords, Pipeline,
    PoolConfig, PoolMember, ProbePolicy, RequestContext, ServerConfig, ShardedAnswerCache,
    StrategyName, Transport, UpstreamConfig, UpstreamPool,
};
use styx_testkit::{CommandableUpstream, DnsClient, FakeNameServer, FakeRole, ZoneScript};

const QNAME: &str = "example.com.";

struct LocalAnyRecord;

impl LocalRecords for LocalAnyRecord {
    fn lookup(&self, question: &Question) -> Option<Vec<ResourceRecord>> {
        if question.qtype == RecordType::ANY {
            Some(vec![ResourceRecord::new(
                question.qname.clone(),
                RecordType::A,
                RecordClass::In,
                Ttl::from_secs(60),
                RData::A(Ipv4Addr::new(192, 0, 2, 10)),
            )])
        } else {
            None
        }
    }
}

struct BlockAllFilter;

impl FilterPolicy for BlockAllFilter {
    fn evaluate(&self, _: &ClientId, _: &Question) -> FilterVerdict {
        FilterVerdict::Block
    }
}

fn rfc8482_rdata() -> RData {
    RData::Hinfo(HinfoRdata::new(
        CharacterString::new(b"RFC8482".to_vec()),
        CharacterString::new(Vec::new()),
    ))
}

fn assert_rfc8482_reply(response: &Message, qname: &str, expected_ttl: u32) {
    assert_eq!(response.header.rcode, ResponseCode::NOERROR);
    assert!(!response.header.authentic_data, "forged reply has AD=0");
    assert!(!response.header.authoritative, "resolver clears AA");
    assert!(response.header.recursion_available, "resolver sets RA");
    assert_eq!(response.questions, vec![question(qname, RecordType::ANY)]);
    let [record] = response.answers.as_slice() else {
        assert_eq!(response.answers.len(), 1, "expected exactly one HINFO");
        return;
    };
    assert_eq!(Name::from_ascii(qname).ok().as_ref(), Some(&record.owner));
    assert_eq!(record.rtype, RecordType::HINFO);
    assert_eq!(record.rclass, RecordClass::In);
    assert_eq!(record.ttl, Ttl::from_secs(expected_ttl));
    assert_eq!(record.rdata, rfc8482_rdata());
    assert!(response.authorities.is_empty());
}

#[tokio::test]
async fn test_any_returns_rfc8482_hinfo_and_never_reaches_upstream_or_cache() {
    let mut fixture = ForwardingFixture::boot("").await.expect("boot");

    let response = fixture.ask(QNAME, RecordType::ANY).await.expect("answer");

    assert_rfc8482_reply(&response, QNAME, 3600);
    assert_eq!(fixture.upstream.query_count(), 0, "no ANY leaves styx");
    assert_eq!(fixture.cache.stats().entries, 0, "nothing was cached");

    let outcome = fixture.observer.last().expect("outcome recorded");
    assert_eq!(outcome.source(), AnswerSource::Rfc8482);
    assert!(outcome.is_forged());
    assert!(!outcome.is_cacheable());
    assert!(!outcome.authentic_data());

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_any_with_do_and_ad_still_returns_ad_zero_and_preserves_question_case() {
    let mut fixture = ForwardingFixture::boot("").await.expect("boot");
    let mixed = "ExAmPlE.CoM.";
    let mut header = Header::new_query(0x8482, Opcode::Query, true);
    header.authentic_data = true;
    let mut query = Message::new(header);
    query.questions.push(question(mixed, RecordType::ANY));
    query.opt = Some(Opt::new(1232, 0, true, Vec::new()));

    let udp = *fixture.server.local_addrs().first().expect("udp addr");
    let response = DnsClient::new()
        .query_udp(udp, &query)
        .await
        .expect("answer");

    assert_rfc8482_reply(&response, mixed, 3600);
    assert_eq!(
        response.questions.first().map(|q| q.qname.to_string()),
        Some(mixed.to_owned())
    );
    assert_eq!(fixture.upstream.query_count(), 0);
    assert_eq!(fixture.cache.stats().entries, 0);

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_any_uses_configured_ttl_and_allows_zero() {
    for configured in [600u32, 0u32] {
        let mut fixture = ForwardingFixture::boot(&format!("any_response_ttl_secs = {configured}"))
            .await
            .expect("boot");

        let response = fixture.ask(QNAME, RecordType::ANY).await.expect("answer");

        assert_rfc8482_reply(&response, QNAME, configured);
        assert_eq!(fixture.upstream.query_count(), 0);

        fixture.server.shutdown().await.expect("shutdown");
    }
}

#[tokio::test]
async fn test_axfr_and_ixfr_still_reach_the_upstream() {
    let mut fixture = ForwardingFixture::boot("").await.expect("boot");

    for (index, qtype) in [RecordType::AXFR, RecordType::IXFR].into_iter().enumerate() {
        let _ = fixture.ask(QNAME, qtype).await;
        assert_eq!(
            fixture.upstream.query_count(),
            index.saturating_add(1),
            "{qtype} must still reach upstream"
        );
    }

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_local_record_wins_over_rfc8482_for_any() {
    let mut fixture = ForwardingFixture::boot_with("", LocalAnyRecord, BlockAllFilter)
        .await
        .expect("boot");

    let response = fixture.ask(QNAME, RecordType::ANY).await.expect("answer");

    assert_eq!(response.header.rcode, ResponseCode::NOERROR);
    assert_eq!(
        response.answers.first().map(|rr| &rr.rdata),
        Some(&RData::A(Ipv4Addr::new(192, 0, 2, 10)))
    );
    assert_eq!(fixture.upstream.query_count(), 0);
    let outcome = fixture.observer.last().expect("outcome recorded");
    assert_eq!(outcome.source(), AnswerSource::LocalRecord);

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_locally_served_names_win_over_rfc8482_for_any() {
    let mut fixture = ForwardingFixture::boot("").await.expect("boot");

    for (name, expected_rcode) in [
        ("localhost.", ResponseCode::NOERROR),
        ("example.invalid.", ResponseCode::NXDOMAIN),
        ("use-application-dns.net.", ResponseCode::NXDOMAIN),
    ] {
        let response = fixture.ask(name, RecordType::ANY).await.expect("answer");
        assert_eq!(response.header.rcode, expected_rcode, "{name}");
        assert!(response.answers.is_empty(), "{name}");
        assert_eq!(
            fixture.observer.last().expect("outcome").source(),
            AnswerSource::LocallyServed,
            "{name}"
        );
    }
    assert_eq!(fixture.upstream.query_count(), 0);

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_blocked_name_keeps_nxdomain_and_blocked_source_for_any() {
    let mut fixture = ForwardingFixture::boot_with("", NoLocalRecords::new(), BlockAllFilter)
        .await
        .expect("boot");

    let response = fixture.ask(QNAME, RecordType::ANY).await.expect("answer");

    assert_eq!(response.header.rcode, ResponseCode::NXDOMAIN);
    assert!(response.answers.is_empty());
    assert!(!response.header.authentic_data);
    assert_eq!(fixture.upstream.query_count(), 0);
    assert_eq!(
        fixture.observer.last().expect("outcome").source(),
        AnswerSource::Blocked
    );

    fixture.server.shutdown().await.expect("shutdown");
}

type TestStage = CacheStage<
    ShardedAnswerCache<SystemClock>,
    ConfiguredStrategy,
    Do53Forwarder<SystemClock>,
    SystemClock,
>;

fn build_forwarder_pool(
    pool_config: &PoolConfig,
    members: &[UpstreamConfig],
    strategy: StrategyName,
    clock: &Arc<SystemClock>,
) -> Arc<UpstreamPool<ConfiguredStrategy, Do53Forwarder<SystemClock>, SystemClock>> {
    let members = members
        .iter()
        .map(|member| {
            let id = UpstreamId::new(member.name.as_str());
            let forwarder = Do53Forwarder::new(
                id.clone(),
                member.addr,
                member.edns_buffer,
                member.timeouts.udp,
                member.timeouts.tcp,
                Arc::clone(clock),
            );
            PoolMember::new(
                id,
                forwarder,
                member.weight,
                CanaryConfig::for_kind(member.kind),
            )
        })
        .collect();
    Arc::new(UpstreamPool::new(
        members,
        ConfiguredStrategy::from_name(strategy),
        Arc::clone(clock),
        pool_config.circuit.clone(),
        ProbePolicy::new(pool_config.probe.clone()),
    ))
}

fn build_conditional_stage(
    config: &ServerConfig,
    pool_config: &PoolConfig,
    cache: Arc<ShardedAnswerCache<SystemClock>>,
    clock: &Arc<SystemClock>,
) -> TestStage {
    let main_pool = build_forwarder_pool(
        pool_config,
        &pool_config.members,
        pool_config.strategy,
        clock,
    );
    let routes = pool_config
        .conditional
        .iter()
        .map(|entry| ConditionalRoute {
            domains: entry.domains.clone(),
            target: build_forwarder_pool(
                pool_config,
                &entry.members,
                StrategyName::OrderedFailover,
                clock,
            ),
        })
        .collect();
    CacheStage::from_config(
        cache,
        main_pool,
        &CacheConfig::default(),
        Arc::clone(clock),
        config.query_timeout,
    )
    .with_conditional(ConditionalRoutes::new(routes))
}

fn conditional_config(main: SocketAddr, router: SocketAddr) -> String {
    format!(
        r#"
listen_addrs = ["127.0.0.1:0"]

[upstream]
strategy = "ordered_failover"

[[upstream.members]]
name = "main"
kind = "forwarder"
addr = "{main}"

[[upstream.conditional]]
domains = ["lan"]

[[upstream.conditional.members]]
name = "router"
kind = "forwarder"
addr = "{router}"
"#
    )
}

#[tokio::test]
async fn test_conditional_domain_any_is_answered_locally_without_forwarding() {
    let main = CommandableUpstream::start().await.expect("main upstream");
    let router = FakeNameServer::start(
        FakeRole::Authoritative,
        ZoneScript::new().origin("lan.", 60),
    )
    .await
    .expect("lan router");
    let config =
        ServerConfig::from_toml_str(&conditional_config(main.udp_addr(), router.udp_addr()))
            .expect("valid config");
    let pool_config = config.upstream.as_ref().expect("upstream config");
    let clock = Arc::new(SystemClock::new());
    let cache = Arc::new(ShardedAnswerCache::with_defaults(clock.clone()));
    let stage = build_conditional_stage(&config, pool_config, cache.clone(), &clock);
    let pipeline = Pipeline::new(
        Arc::new(NoLocalRecords::new()),
        Arc::new(AllowAllFilter::new()),
        Arc::new(DiscardObserver::new()),
        clock.clone(),
    )
    .with_locally_served(config.locally_served())
    .with_any_response_ttl(config.any_response_ttl)
    .with_terminal(Arc::new(stage));

    let mut message = Message::new(Header::new_query(0x7777, Opcode::Query, true));
    message
        .questions
        .push(question("nas.lan.", RecordType::ANY));
    let ctx = RequestContext::new(
        message,
        ClientId::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Transport::Udp,
        MaxResponseSize::classic(),
        MaxResponseSize::classic(),
        clock.now_monotonic(),
    );

    let response = pipeline.handle(&ctx).await.expect("answered locally");
    assert_rfc8482_reply(&response, "nas.lan.", 3600);
    assert!(router.received_queries().is_empty(), "router saw no ANY");
    assert_eq!(main.query_count(), 0, "main upstream saw no ANY");
    assert_eq!(cache.stats().entries, 0, "nothing was cached");
}

#[test]
fn test_any_response_ttl_secs_parses_with_default_3600() {
    let parse = |line: &str| ServerConfig::from_toml_str(line).map(|cfg| cfg.any_response_ttl);
    assert_eq!(parse("").ok(), Some(Ttl::from_secs(3600)));
    assert_eq!(
        parse("any_response_ttl_secs = 600").ok(),
        Some(Ttl::from_secs(600))
    );
    assert_eq!(
        parse("any_response_ttl_secs = 0").ok(),
        Some(Ttl::from_secs(0))
    );
    assert!(parse("any_response_ttl_secs = -1").is_err());
    assert!(parse("any_response_ttl_secs = \"3600\"").is_err());
}
