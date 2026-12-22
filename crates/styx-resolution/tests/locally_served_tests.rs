//! Locally served names are answered by styx over the wire, never reach the cache or an
//! upstream, and the DoH canary follows `doh_canary` (issue #97).

// The helper below sits outside `#[test]` functions, where clippy's expect allowance stops.
#![allow(clippy::expect_used)]

mod harness;

use std::net::{Ipv4Addr, Ipv6Addr};

use harness::{question, ForwardingFixture};
use styx_proto::{Message, Name, RData, RecordType, ResponseCode};
use styx_resolution::{AnswerCache, AnswerSource, CacheKey, Lookup, ServerConfig};

/// Asserts the reply was forged by the locally served stage and left nothing behind.
fn assert_locally_served(
    fixture: &ForwardingFixture,
    response: &Message,
    qname: &str,
    qtype: RecordType,
) {
    assert!(!response.header.authentic_data, "a forged reply has AD=0");
    assert_eq!(fixture.upstream.query_count(), 0, "{qname} never left styx");
    let outcome = fixture.observer.last().expect("outcome recorded");
    assert_eq!(outcome.source(), AnswerSource::LocallyServed);
    assert!(outcome.is_forged() && !outcome.is_cacheable());
    let key = CacheKey::from_question(&question(qname, qtype)).expect("cache key");
    assert_eq!(
        fixture.cache.lookup(&key),
        Lookup::Miss,
        "nothing was cached"
    );
}

#[tokio::test]
async fn test_a_private_reverse_name_is_nxdomain_with_the_empty_zone_soa() {
    let mut fixture = ForwardingFixture::boot("").await.expect("boot");
    let qname = "10.1.168.192.in-addr.arpa.";

    let response = fixture.ask(qname, RecordType::PTR).await.expect("answer");

    assert_eq!(response.header.rcode, ResponseCode::NXDOMAIN);
    assert!(response.answers.is_empty());
    let soa = response.authorities.first().expect("an SOA in authority");
    assert_eq!(soa.rtype, RecordType::SOA);
    assert_eq!(
        soa.owner,
        Name::from_ascii("168.192.in-addr.arpa.").expect("zone")
    );
    assert_locally_served(&fixture, &response, qname, RecordType::PTR);

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_localhost_answers_the_loopback_address() {
    let mut fixture = ForwardingFixture::boot("").await.expect("boot");

    let response = fixture
        .ask("localhost.", RecordType::A)
        .await
        .expect("answer");

    assert_eq!(response.header.rcode, ResponseCode::NOERROR);
    assert_eq!(
        response.answers.first().map(|record| &record.rdata),
        Some(&RData::A(Ipv4Addr::LOCALHOST))
    );
    assert_locally_served(&fixture, &response, "localhost.", RecordType::A);

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_localhost_answers_the_ipv6_loopback_with_filter_aaaa_on() {
    let mut fixture = ForwardingFixture::boot("filter_aaaa = true")
        .await
        .expect("boot");

    let response = fixture
        .ask("localhost.", RecordType::AAAA)
        .await
        .expect("answer");

    assert_eq!(response.header.rcode, ResponseCode::NOERROR);
    assert_eq!(
        response.answers.first().map(|record| &record.rdata),
        Some(&RData::Aaaa(Ipv6Addr::LOCALHOST))
    );
    assert_locally_served(&fixture, &response, "localhost.", RecordType::AAAA);

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_an_invalid_name_and_the_doh_canary_are_nxdomain() {
    let mut fixture = ForwardingFixture::boot("").await.expect("boot");

    for qname in ["foo.invalid.", "use-application-dns.net."] {
        let response = fixture.ask(qname, RecordType::A).await.expect("answer");
        assert_eq!(response.header.rcode, ResponseCode::NXDOMAIN, "{qname}");
        assert!(response.answers.is_empty(), "{qname}");
        assert_locally_served(&fixture, &response, qname, RecordType::A);
    }

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_the_doh_canary_reaches_the_upstream_with_the_switch_off() {
    let mut fixture = ForwardingFixture::boot("doh_canary = false")
        .await
        .expect("boot");

    let response = fixture
        .ask("use-application-dns.net.", RecordType::A)
        .await
        .expect("answer");

    assert_eq!(response.header.rcode, ResponseCode::NOERROR);
    assert_eq!(fixture.upstream.query_count(), 1);
    let outcome = fixture.observer.last().expect("outcome recorded");
    assert_eq!(outcome.source(), AnswerSource::Upstream);

    fixture.server.shutdown().await.expect("shutdown");
}

#[test]
fn test_doh_canary_parses_to_bool_and_defaults_to_true() {
    let parse = |line: &str| ServerConfig::from_toml_str(line).map(|config| config.doh_canary);
    assert_eq!(parse("doh_canary = false").ok(), Some(false));
    assert_eq!(parse("doh_canary = true").ok(), Some(true));
    assert_eq!(parse("").ok(), Some(true));
    assert!(parse("doh_canary = \"no\"").is_err());
}

fn is_served(config: &ServerConfig, qname: &str) -> bool {
    config
        .locally_served()
        .answer(&question(qname, RecordType::PTR))
        .is_some()
}

#[test]
fn test_locally_served_defers_the_domains_of_every_conditional_entry() {
    let config = ServerConfig::from_toml_str(
        r#"
[upstream]
strategy = "ordered_failover"

[[upstream.members]]
name = "main"
kind = "forwarder"
addr = "127.0.0.1:5301"

[[upstream.conditional]]
domains = ["lan", "1.168.192.in-addr.arpa"]

[[upstream.conditional.members]]
name = "router"
kind = "forwarder"
addr = "127.0.0.1:5302"

[[upstream.conditional]]
domains = ["16.172.in-addr.arpa"]

[[upstream.conditional.members]]
name = "hub"
kind = "forwarder"
addr = "127.0.0.1:5303"
"#,
    )
    .expect("valid conditional configuration");

    assert!(
        !is_served(&config, "10.1.168.192.in-addr.arpa."),
        "first entry"
    );
    assert!(
        !is_served(&config, "1.16.172.in-addr.arpa."),
        "second entry"
    );
    assert!(is_served(&config, "10.2.168.192.in-addr.arpa."));
    assert!(is_served(&config, "1.17.172.in-addr.arpa."));
}

#[test]
fn test_locally_served_without_an_upstream_section_defers_nothing() {
    let config = ServerConfig::from_toml_str("doh_canary = false").expect("valid configuration");
    assert!(config.upstream.is_none());

    assert!(is_served(&config, "10.1.168.192.in-addr.arpa."));
    assert!(is_served(&config, "localhost."));
    assert!(
        !is_served(&config, "use-application-dns.net."),
        "the canary follows doh_canary"
    );
}
