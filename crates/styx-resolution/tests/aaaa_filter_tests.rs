//! `filter_aaaa`: AAAA questions are answered NODATA without reaching the cache or an
//! upstream (issue #94).

mod harness;

use std::net::Ipv6Addr;

use harness::{question, ForwardingFixture};
use styx_proto::{Question, RData, RecordClass, RecordType, ResourceRecord, ResponseCode, Ttl};
use styx_resolution::{
    AnswerCache, AnswerSource, CacheKey, ClientId, FilterPolicy, FilterVerdict, LocalRecords,
    Lookup, NoLocalRecords, ServerConfig,
};

const QNAME: &str = "example.com.";

struct LocalAaaa;

impl LocalRecords for LocalAaaa {
    fn lookup(&self, question: &Question) -> Option<Vec<ResourceRecord>> {
        if question.qtype == RecordType::AAAA {
            Some(vec![ResourceRecord::new(
                question.qname.clone(),
                RecordType::AAAA,
                RecordClass::In,
                Ttl::from_secs(60),
                RData::Aaaa(Ipv6Addr::LOCALHOST),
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

#[tokio::test]
async fn test_filtered_aaaa_is_nodata_and_never_reaches_the_upstream() {
    let mut fixture = ForwardingFixture::boot("filter_aaaa = true")
        .await
        .expect("boot");

    let response = fixture.ask(QNAME, RecordType::AAAA).await.expect("answer");

    assert_eq!(response.header.rcode, ResponseCode::NOERROR);
    assert!(response.answers.is_empty(), "NODATA carries no answer");
    assert!(!response.header.authentic_data, "a forged reply has AD=0");
    assert_eq!(response.questions, vec![question(QNAME, RecordType::AAAA)]);
    assert_eq!(fixture.upstream.query_count(), 0, "no AAAA leaves styx");

    let outcome = fixture.observer.last().expect("outcome recorded");
    assert_eq!(outcome.source(), AnswerSource::AaaaFiltered);
    assert!(outcome.is_forged());
    assert!(!outcome.is_cacheable());
    let key = CacheKey::from_question(&question(QNAME, RecordType::AAAA)).expect("cache key");
    assert_eq!(
        fixture.cache.lookup(&key),
        Lookup::Miss,
        "nothing was cached"
    );

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_a_questions_still_resolve_with_the_filter_on() {
    let mut fixture = ForwardingFixture::boot("filter_aaaa = true")
        .await
        .expect("boot");

    let response = fixture.ask(QNAME, RecordType::A).await.expect("answer");

    assert_eq!(response.header.rcode, ResponseCode::NOERROR);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(fixture.upstream.query_count(), 1);
    let outcome = fixture.observer.last().expect("outcome recorded");
    assert_eq!(outcome.source(), AnswerSource::Upstream);

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_aaaa_reaches_the_upstream_when_the_key_is_absent() {
    let mut fixture = ForwardingFixture::boot("").await.expect("boot");

    fixture.ask(QNAME, RecordType::AAAA).await.expect("answer");

    assert_eq!(fixture.upstream.query_count(), 1);
    let outcome = fixture.observer.last().expect("outcome recorded");
    assert_ne!(outcome.source(), AnswerSource::AaaaFiltered);

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_any_questions_return_rfc8482_hinfo_with_filter_aaaa_on() {
    let mut fixture = ForwardingFixture::boot("filter_aaaa = true")
        .await
        .expect("boot");

    let response = fixture.ask(QNAME, RecordType::ANY).await.expect("answer");

    assert_eq!(response.header.rcode, ResponseCode::NOERROR);
    assert!(!response.header.authentic_data, "a forged reply has AD=0");
    assert_eq!(response.answers.len(), 1);
    assert_eq!(
        response.answers.first().map(|rr| rr.rtype),
        Some(RecordType::HINFO)
    );
    assert_eq!(fixture.upstream.query_count(), 0, "no ANY leaves styx");
    let outcome = fixture.observer.last().expect("outcome recorded");
    assert_eq!(outcome.source(), AnswerSource::Rfc8482);

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_local_aaaa_record_answers_when_filter_aaaa_is_true() {
    let mut fixture = ForwardingFixture::boot_with("filter_aaaa = true", LocalAaaa, BlockAllFilter)
        .await
        .expect("boot");

    let response = fixture.ask(QNAME, RecordType::AAAA).await.expect("answer");

    assert_eq!(response.header.rcode, ResponseCode::NOERROR);
    assert!(!response.header.authentic_data);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(
        response.answers.first().map(|rr| &rr.rdata),
        Some(&RData::Aaaa(Ipv6Addr::LOCALHOST))
    );
    assert_eq!(fixture.upstream.query_count(), 0);
    let outcome = fixture.observer.last().expect("outcome recorded");
    assert_eq!(outcome.source(), AnswerSource::LocalRecord);

    fixture.server.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn test_blocked_aaaa_keeps_nxdomain_and_blocked_source_when_filter_aaaa_is_true() {
    let mut fixture =
        ForwardingFixture::boot_with("filter_aaaa = true", NoLocalRecords::new(), BlockAllFilter)
            .await
            .expect("boot");

    let response = fixture.ask(QNAME, RecordType::AAAA).await.expect("answer");

    assert_eq!(response.header.rcode, ResponseCode::NXDOMAIN);
    assert!(response.answers.is_empty());
    assert!(!response.header.authentic_data);
    assert_eq!(fixture.upstream.query_count(), 0);
    let outcome = fixture.observer.last().expect("outcome recorded");
    assert_eq!(outcome.source(), AnswerSource::Blocked);

    fixture.server.shutdown().await.expect("shutdown");
}

#[test]
fn test_filter_aaaa_parses_to_bool_and_defaults_to_false() {
    let parse = |line: &str| ServerConfig::from_toml_str(line).map(|config| config.filter_aaaa);
    assert_eq!(parse("filter_aaaa = true").ok(), Some(true));
    assert_eq!(parse("filter_aaaa = false").ok(), Some(false));
    assert_eq!(parse("").ok(), Some(false));
    assert!(parse("filter_aaaa = \"yes\"").is_err());
}
