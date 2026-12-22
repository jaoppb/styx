//! The composition root's own wiring of `[[upstream.conditional]]`: the routes reach the
//! cache stage, and every conditional pool is probed. The resolution crate's tests build
//! their own stage, so only these notice if `main.rs` stops wiring either.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use styx_core::{Clock, SystemClock};
use styx_proto::{Header, Message, Name, Opcode, Question, RecordClass, RecordType};
use styx_recursion::application::config::RecursionSection;
use styx_resolution::{
    CacheConfig, ClientId, MaxResponseSize, RequestContext, ServerConfig, Transport,
};
use styx_testkit::{CommandableUpstream, FakeNameServer, FakeRole, ZoneScript};

use super::{build_cache, build_pipeline, Pools, RecursionWiring};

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
domains = ["lan"]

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
    let pool_config = config.upstream.as_ref().expect("an [upstream] section");
    let clock = Arc::new(SystemClock::new());
    let cache_config = CacheConfig::from_toml_str("").expect("default [cache]");
    let recursion = no_recursors(&config).await;
    let pools = Pools::build(pool_config, &recursion, &clock).expect("pools");
    let cache = build_cache(Arc::clone(&clock), &cache_config).expect("cache");
    let validator = crate::dnssec::production_validator(
        Arc::clone(&pools.main),
        Arc::clone(&recursion.chain_material),
        &clock,
        config.query_timeout,
    );
    let pipeline = build_pipeline(
        pools,
        Arc::clone(&clock),
        &config,
        cache,
        &cache_config,
        validator,
    );

    pipeline
        .handle(&query("nas.lan.", &clock))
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
