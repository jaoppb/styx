//! The composition root's own wiring of `[[upstream.conditional]]`: the routes reach the
//! cache stage, conditional domains are deferred by the locally served stage, and every
//! conditional pool is probed. The resolution crate's tests build their own stages, so only
//! these notice if `main.rs` or `pools.rs` stops wiring any of them.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use styx_core::{Clock, SystemClock};
use styx_proto::{Header, Message, Name, Opcode, Question, RecordClass, RecordType, ResponseCode};
use styx_recursion::application::config::RecursionSection;
use styx_resolution::{
    CacheConfig, ClientId, MaxResponseSize, PipelineError, RequestContext, ServerConfig, Transport,
};
use styx_testkit::{CommandableUpstream, FakeNameServer, FakeRole, ZoneScript};

use super::{build_cache, build_pipeline, Pools, RecursionWiring, StyxFilterPolicy};

fn config(main: SocketAddr, router: SocketAddr) -> ServerConfig {
    ServerConfig::from_toml_str(&format!(
        r#"
listen_addrs = ["127.0.0.1:0"]

[upstream]
strategy = "ordered_failover"

[[upstream.members]]
name = "main"
kind = "forwarder"
addr = "{main}"

[[upstream.conditional]]
domains = ["lan", "1.168.192.in-addr.arpa", "1.0.10.in-addr.arpa"]

[[upstream.conditional.members]]
name = "router"
kind = "forwarder"
addr = "{router}"

[[upstream.conditional]]
domains = ["iot.lan"]

[[upstream.conditional.members]]
name = "hub"
kind = "forwarder"
addr = "{router}"
"#
    ))
    .expect("valid conditional configuration")
}

/// The wiring of a pool with no recursor member: nothing to validate or load.
async fn no_recursors(config: &ServerConfig) -> RecursionWiring {
    let pool_config = config.upstream.as_ref().expect("an [upstream] section");
    RecursionWiring::load(
        RecursionSection::default(),
        pool_config,
        config.query_timeout,
        &Arc::new(SystemClock::new()),
    )
    .await
    .expect("a forwarder-only pool needs no recursion wiring")
}

fn query(qname: &str, clock: &SystemClock) -> RequestContext {
    let mut message = Message::new(Header::new_query(0x1234, Opcode::Query, true));
    message.questions.push(Question::new(
        Name::from_ascii(qname).expect("valid name"),
        RecordType::A,
        RecordClass::In,
    ));
    RequestContext::new(
        message,
        ClientId::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Transport::Udp,
        MaxResponseSize::classic(),
        MaxResponseSize::classic(),
        clock.now_monotonic(),
    )
}

#[tokio::test]
async fn the_built_pipeline_sends_a_conditional_name_to_its_forwarder_only() {
    let main = CommandableUpstream::start().await.expect("main upstream");
    let router = CommandableUpstream::start().await.expect("router upstream");
    let config = config(main.udp_addr(), router.udp_addr());

    ask_built_pipeline(&config, "nas.lan.")
        .await
        .expect("an answer");

    assert_eq!(router.query_count(), 1, "nas.lan reached the router");
    assert_eq!(
        main.query_count(),
        0,
        "nas.lan did not leak to the main pool"
    );
}

/// CD=1 takes away the SERVFAIL of an upstream that validates. Styx may only ask for that
/// where it judges the answer itself, which it does not on a conditional route.
#[tokio::test]
async fn only_the_main_pool_is_asked_with_checking_disabled() {
    let start = || FakeNameServer::start(FakeRole::Authoritative, ZoneScript::new());
    let main = start().await.expect("main upstream");
    let router = start().await.expect("router upstream");
    let config = config(main.udp_addr(), router.udp_addr());
    let pool_config = config.upstream.as_ref().expect("an [upstream] section");
    let clock = Arc::new(SystemClock::new());
    let recursion = no_recursors(&config).await;
    let pools = Pools::build(pool_config, &recursion, &clock).expect("pools");
    let local = Name::from_ascii("nas.lan.").expect("valid name");
    let route = pools.conditional.route(&local).expect("the lan route");
    let question = Question::new(local, RecordType::A, RecordClass::In);
    let deadline = clock
        .now_monotonic()
        .checked_add(Duration::from_secs(2))
        .expect("deadline");

    for pool in [&pools.main, route] {
        pool.resolve(&question, deadline).await.expect("a reply");
    }

    let checking_disabled = |server: &FakeNameServer| -> Vec<bool> {
        let received = server.received();
        received
            .iter()
            .map(|query| query.checking_disabled)
            .collect()
    };
    assert_eq!(checking_disabled(&main), [true]);
    assert_eq!(checking_disabled(&router), [false]);
}

#[tokio::test]
async fn every_conditional_pool_gets_its_own_probe_scheduler() {
    let main = CommandableUpstream::start().await.expect("main upstream");
    let router = CommandableUpstream::start().await.expect("router upstream");
    let config = config(main.udp_addr(), router.udp_addr());
    let pool_config = config.upstream.as_ref().expect("an [upstream] section");
    let clock = Arc::new(SystemClock::new());
    let recursion = no_recursors(&config).await;
    let pools = Pools::build(pool_config, &recursion, &clock).expect("pools");

    let schedulers = pools.probe_schedulers(&clock, Duration::from_secs(1));

    assert_eq!(
        schedulers.len(),
        3,
        "the main pool and both conditional pools"
    );
}

/// Asks for an A record: the fake upstream answers every question with one, and a
/// locally served zone answers by name whatever the type.
async fn ask_built_pipeline(config: &ServerConfig, qname: &str) -> Result<Message, PipelineError> {
    let pool_config = config.upstream.as_ref().expect("an [upstream] section");
    let clock = Arc::new(SystemClock::new());
    let cache_config = CacheConfig::from_toml_str("").expect("default [cache]");
    let recursion = no_recursors(config).await;
    let pools = Pools::build(pool_config, &recursion, &clock).expect("pools");
    let cache = build_cache(Arc::clone(&clock), &cache_config).expect("cache");
    let pipeline = build_pipeline(
        pools,
        Arc::clone(&clock),
        config,
        cache,
        &cache_config,
        recursion.chain_material(),
        StyxFilterPolicy::disabled(),
    );
    pipeline.handle(&query(qname, &clock)).await
}

#[tokio::test]
async fn a_private_reverse_lookup_is_answered_nxdomain_without_asking_anyone() {
    let main = CommandableUpstream::start().await.expect("main upstream");
    let router = CommandableUpstream::start().await.expect("router upstream");
    let config = config(main.udp_addr(), router.udp_addr());

    let response = ask_built_pipeline(&config, "10.2.168.192.in-addr.arpa.")
        .await
        .expect("an answer");

    assert_eq!(response.header.rcode, ResponseCode::NXDOMAIN);
    assert_eq!(main.query_count(), 0, "192.168.2.10 did not leak upstream");
    assert_eq!(
        router.query_count(),
        0,
        "192.168.2.10 is outside the router's zone"
    );
}

#[tokio::test]
async fn a_conditional_reverse_zone_wins_over_the_locally_served_default() {
    let main = CommandableUpstream::start().await.expect("main upstream");
    let router = CommandableUpstream::start().await.expect("router upstream");
    let config = config(main.udp_addr(), router.udp_addr());

    ask_built_pipeline(&config, "10.1.168.192.in-addr.arpa.")
        .await
        .expect("an answer");

    assert_eq!(router.query_count(), 1, "192.168.1.10 reached the router");
    assert_eq!(main.query_count(), 0, "and not the main pool");
}

#[tokio::test]
async fn the_parent_of_a_conditional_reverse_zone_is_nodata_without_asking_anyone() {
    let main = CommandableUpstream::start().await.expect("main upstream");
    let router = CommandableUpstream::start().await.expect("router upstream");
    let config = config(main.udp_addr(), router.udp_addr());

    let parent = ask_built_pipeline(&config, "0.10.in-addr.arpa.")
        .await
        .expect("an answer");

    assert_eq!(parent.header.rcode, ResponseCode::NOERROR);
    assert!(parent.answers.is_empty(), "NODATA carries no answer");
    assert_eq!(router.query_count(), 0, "the parent is not the router's");
    assert_eq!(main.query_count(), 0, "and did not leak upstream");

    ask_built_pipeline(&config, "5.1.0.10.in-addr.arpa.")
        .await
        .expect("an answer");

    assert_eq!(router.query_count(), 1, "10.0.1.5 reached the router");
    assert_eq!(main.query_count(), 0, "and not the main pool");
}

async fn build_filtered_pipeline(
    config: &ServerConfig,
    clock: &Arc<SystemClock>,
    policy: StyxFilterPolicy,
) -> Arc<super::ConcretePipeline> {
    let pool_config = config.upstream.as_ref().expect("an [upstream] section");
    let cache_config = CacheConfig::from_toml_str("").expect("default [cache]");
    let recursion = no_recursors(config).await;
    let pools = Pools::build(pool_config, &recursion, clock).expect("pools");
    let cache = build_cache(Arc::clone(clock), &cache_config).expect("cache");
    build_pipeline(
        pools,
        Arc::clone(clock),
        config,
        cache,
        &cache_config,
        recursion.chain_material(),
        policy,
    )
}

#[tokio::test]
async fn filtering_runs_before_cache_and_clears_ad() {
    use styx_filtering::{
        DomainRule, GroupId, GroupMask, MatcherHandle, MatcherSnapshot, RuleAction,
    };
    use styx_proto::{RData, ResourceRecord, Ttl};
    use styx_testkit::ZoneScript;

    let domain = "cached.example.com.";
    let main = FakeNameServer::start(
        FakeRole::Authoritative,
        ZoneScript::new().answer(
            domain,
            RecordType::A,
            vec![ResourceRecord::new(
                Name::from_ascii(domain).expect("valid name"),
                RecordType::A,
                RecordClass::In,
                Ttl::from_secs(300),
                RData::A(Ipv4Addr::new(198, 51, 100, 77)),
            )],
        ),
    )
    .await
    .expect("main upstream");
    let router = FakeNameServer::start(FakeRole::Authoritative, ZoneScript::new())
        .await
        .expect("router upstream");
    let config = config(main.udp_addr(), router.udp_addr());
    let clock = Arc::new(SystemClock::new());
    let handle = Arc::new(MatcherHandle::empty());
    let pipeline =
        build_filtered_pipeline(&config, &clock, StyxFilterPolicy::new(Arc::clone(&handle))).await;

    let first = pipeline
        .handle(&query(domain, &clock))
        .await
        .expect("first answer");
    assert_eq!(first.header.rcode, ResponseCode::NOERROR);
    let target = Name::from_ascii(domain).expect("valid name");
    let a_count = |server: &FakeNameServer| {
        server
            .received()
            .iter()
            .filter(|q| q.question.qname == target && q.question.qtype == RecordType::A)
            .count()
    };
    assert_eq!(a_count(&main), 1);
    let before_block_count = main.received().len();

    let rule = DomainRule::new(
        &target,
        RuleAction::Block,
        GroupMask::from_group(GroupId::IMPLICIT),
    )
    .expect("rule");
    drop(handle.publish(Arc::new(MatcherSnapshot::from_rules([rule]))));

    let second = pipeline
        .handle(&query(domain, &clock))
        .await
        .expect("blocked answer");
    assert_eq!(second.header.rcode, ResponseCode::NXDOMAIN);
    assert!(!second.header.authentic_data, "AD must be cleared on block");
    assert!(second.answers.is_empty());
    assert_eq!(main.received().len(), before_block_count);
}
