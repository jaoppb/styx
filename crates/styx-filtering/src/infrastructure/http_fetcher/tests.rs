#[cfg(target_os = "linux")]
mod dead_addresses;
mod http_fetcher_tls;
#[cfg(target_os = "linux")]
mod local_network;
mod redirects;

use std::future::pending;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use styx_proto::Name;
use tokio::net::TcpListener;

use super::*;
use crate::domain::adlist::ContentType;
use crate::domain::ports::HostResolutionError;
use test_server::{Answer, FixedResolver, TestServer, HOST};

const TIME_LIMIT: Duration = Duration::from_secs(30);
const BYTE_LIMIT: usize = 1024;
const BODY: &str = "0.0.0.0 ads.example.com\n";

fn close(response: &str) -> Answer {
    Answer::Close(response.as_bytes().to_vec())
}

fn ok(headers: &str, body: &str) -> Answer {
    let length = body.len();
    close(&format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n{headers}\r\n{body}"
    ))
}

fn fetcher(time_limit: Duration) -> HttpAdlistFetcher<FixedResolver> {
    HttpAdlistFetcher::new(FixedResolver::loopback(), time_limit).unwrap()
}

async fn fetch_within(
    time_limit: Duration,
    url: &str,
    byte_limit: usize,
) -> Result<StagingBuffer, FetchError> {
    fetcher(time_limit)
        .fetch(&AdlistUrl::parse(url).unwrap(), byte_limit)
        .await
}

async fn fetch(url: &str) -> Result<StagingBuffer, FetchError> {
    fetch_within(TIME_LIMIT, url, BYTE_LIMIT).await
}

async fn fetch_answer(answer: Answer) -> Result<StagingBuffer, FetchError> {
    let server = TestServer::start(move |_| answer.clone()).await;
    fetch(&server.url("http", "/list")).await
}

fn assert_failed_with(fetched: Result<StagingBuffer, FetchError>, reason: &str) {
    let error = fetched.unwrap_err();
    assert!(matches!(error, FetchError::Failed { .. }), "{error}");
    assert!(error.to_string().contains(reason), "{error}");
}

#[tokio::test]
async fn a_200_is_staged_with_its_content_type() {
    let server =
        TestServer::start(|_| ok("Content-Type: text/plain; charset=utf-8\r\n", BODY)).await;
    let staged = fetch(&server.url("http", "/hosts?format=plain"))
        .await
        .unwrap();
    assert_eq!(staged.bytes(), BODY.as_bytes());
    assert_eq!(
        staged.content_type().map(ContentType::essence),
        Some("text/plain")
    );

    let requests = server.requests();
    let request = requests.first().unwrap().to_lowercase();
    assert!(
        request.starts_with("get /hosts?format=plain http/1.1\r\n"),
        "{request}"
    );
    let host = format!("\r\nhost: {HOST}:{}\r\n", server.address().port());
    assert!(request.contains(&host), "{request}");
    assert!(
        request.contains("\r\naccept-encoding: identity\r\n"),
        "{request}"
    );
}

#[tokio::test]
async fn a_url_without_a_path_asks_for_the_root() {
    let server = TestServer::start(|path| match path {
        "/?format=hosts" => ok("", BODY),
        _ => close("HTTP/1.1 404 Not Found\r\n\r\n"),
    })
    .await;
    let staged = fetch(&server.url("http", "?format=hosts")).await.unwrap();
    assert_eq!(staged.bytes(), BODY.as_bytes());
}

#[tokio::test]
async fn an_ipv6_address_in_the_url_is_asked_directly() {
    let listener = match TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await {
        Ok(listener) => listener,
        Err(error) => {
            println!("skipped, this host has no IPv6: {error}");
            return;
        }
    };
    let server = TestServer::start_on(listener, |_| ok("", BODY));
    let port = server.address().port();
    let staged = fetch(&format!("http://[0:0::1]:{port}/list")).await;
    assert_eq!(staged.unwrap().bytes(), BODY.as_bytes());
    let requests = server.requests();
    let request = requests.first().unwrap().to_lowercase();
    assert!(
        request.contains(&format!("\r\nhost: [::1]:{port}\r\n")),
        "{request}"
    );
}

#[tokio::test]
async fn an_address_in_the_url_is_not_resolved() {
    let server = TestServer::start(|_| ok("", BODY)).await;
    let url = AdlistUrl::parse(&format!("http://{}/list", server.address())).unwrap();
    let nothing_resolves = HttpAdlistFetcher::new(FixedResolver(Vec::new()), TIME_LIMIT).unwrap();
    let staged = nothing_resolves.fetch(&url, BYTE_LIMIT).await.unwrap();
    assert_eq!(staged.bytes(), BODY.as_bytes());
    assert_eq!(staged.content_type(), None);
}

#[tokio::test]
async fn a_host_that_does_not_resolve_fails() {
    assert_failed_with(
        fetch("http://other.example.com/list").await,
        "the host could not be resolved: no such name",
    );
    let nothing_resolves = HttpAdlistFetcher::new(FixedResolver(Vec::new()), TIME_LIMIT).unwrap();
    let url = AdlistUrl::parse(&format!("http://{HOST}/list")).unwrap();
    assert_failed_with(
        nothing_resolves.fetch(&url, BYTE_LIMIT).await,
        "the host has no address",
    );
}

/// The servers of a public list are often reachable over one address family alone.
#[tokio::test]
async fn an_address_that_refuses_is_passed_over_for_the_next() {
    let server = TestServer::start(|_| ok("", BODY)).await;
    let refuses = IpAddr::from([127, 0, 0, 2]);
    let resolver = FixedResolver(vec![refuses, Ipv4Addr::LOCALHOST.into()]);
    let url = AdlistUrl::parse(&server.url("http", "/list")).unwrap();
    let staged = HttpAdlistFetcher::new(resolver, TIME_LIMIT)
        .unwrap()
        .fetch(&url, BYTE_LIMIT)
        .await;
    assert_eq!(staged.unwrap().bytes(), BODY.as_bytes());
}

#[tokio::test]
async fn any_other_status_fails_and_is_named() {
    for status in [
        "204 No Content",
        "206 Partial Content",
        "300 Multiple Choices",
        "304 Not Modified",
        "404 Not Found",
    ] {
        let answer = close(&format!("HTTP/1.1 {status}\r\n\r\n"));
        let reason = format!("the server answered {status}");
        assert_failed_with(fetch_answer(answer).await, &reason);
    }
}

#[tokio::test]
async fn a_connection_closed_without_an_answer_fails_saying_so() {
    let reason = "connection closed before message completed";
    assert_failed_with(fetch_answer(close("")).await, reason);
}

#[tokio::test]
async fn a_body_one_byte_over_the_limit_is_too_large() {
    let body = "a".repeat(BYTE_LIMIT + 1);
    let announced = ok("", &body);
    let unannounced = close(&format!("HTTP/1.1 200 OK\r\n\r\n{body}"));
    for answer in [announced, unannounced] {
        assert_eq!(
            fetch_answer(answer).await.unwrap_err(),
            FetchError::BodyTooLarge { limit: BYTE_LIMIT }
        );
    }
    let staged = fetch_answer(ok("", &body[1..])).await.unwrap();
    assert_eq!(staged.bytes().len(), BYTE_LIMIT);
}

/// Only the announced length can refuse this body, since none of it ever arrives.
#[tokio::test]
async fn a_body_announced_over_the_limit_is_refused_before_it_arrives() {
    let length = BYTE_LIMIT + 1;
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
    assert_eq!(
        fetch_answer(Answer::Stall(head.into_bytes()))
            .await
            .unwrap_err(),
        FetchError::BodyTooLarge { limit: BYTE_LIMIT }
    );
}

#[tokio::test]
async fn a_chunked_body_that_never_ends_stops_at_the_limit() {
    let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let answer = Answer::Endless(head, b"4\r\nads\n\r\n".to_vec());
    assert_eq!(
        fetch_answer(answer).await.unwrap_err(),
        FetchError::BodyTooLarge { limit: BYTE_LIMIT }
    );
}

#[tokio::test]
async fn a_body_cut_short_is_not_staged() {
    let answer = close("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0.0.0.0 ads.example.com\n");
    assert_failed_with(
        fetch_answer(answer).await,
        "error reading a body from connection: end of file before message length reached",
    );

    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let without_last_chunk = close(&format!("{head}{:x}\r\n{BODY}\r\n", BODY.len()));
    assert_failed_with(
        fetch_answer(without_last_chunk).await,
        "error reading a body from connection",
    );
}

#[tokio::test]
async fn a_server_that_stops_answering_times_out() {
    for sent in [
        "",
        "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0.0.0.0 ads",
    ] {
        let server = TestServer::start(|_| Answer::Stall(sent.as_bytes().to_vec())).await;
        let url = server.url("http", "/list");
        let fetched = fetch_within(Duration::from_millis(200), &url, BYTE_LIMIT).await;
        assert_eq!(fetched.unwrap_err(), FetchError::TimedOut, "after {sent:?}");
    }
}

struct SilentResolver;

impl HostResolver for SilentResolver {
    async fn resolve(&self, _host: &Name) -> Result<Vec<IpAddr>, HostResolutionError> {
        pending().await
    }
}

#[tokio::test]
async fn the_time_limit_covers_the_resolution_and_the_tls_handshake() {
    let time_limit = Duration::from_millis(200);
    let url = AdlistUrl::parse(&format!("http://{HOST}/list")).unwrap();
    let fetched = HttpAdlistFetcher::new(SilentResolver, time_limit)
        .unwrap()
        .fetch(&url, BYTE_LIMIT)
        .await;
    assert_eq!(fetched.unwrap_err(), FetchError::TimedOut);

    let waits_for_a_request = TestServer::start(|_| ok("", BODY)).await;
    let url = waits_for_a_request.url("https", "/list");
    let fetched = fetch_within(time_limit, &url, BYTE_LIMIT).await;
    assert_eq!(fetched.unwrap_err(), FetchError::TimedOut);
}

/// Read as text, a compressed list would be rejected as one without domains, which says
/// nothing about the cause.
#[tokio::test]
async fn a_compressed_body_is_refused() {
    for headers in [
        "Content-Encoding: gzip\r\n",
        "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
    ] {
        assert_failed_with(fetch_answer(ok(headers, BODY)).await, "encoded as gzip");
    }
    let transfer_coded =
        close("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n");
    assert_failed_with(fetch_answer(transfer_coded).await, "encoded as gzip");
}

#[tokio::test]
async fn a_coding_that_changes_nothing_is_accepted() {
    for coding in ["identity", "Identity", "identity, identity", ""] {
        let answer = ok(&format!("Content-Encoding: {coding}\r\n"), BODY);
        let staged = fetch_answer(answer).await;
        assert_eq!(staged.unwrap().bytes(), BODY.as_bytes(), "{coding:?}");
    }
}

/// The room for a reason depends on how much of a URL is shown and on how many addresses are
/// tried, and each of the three limits is set in a different place.
#[test]
fn the_longest_reason_keeps_the_cause_of_the_last_address() {
    let label = "a".repeat(63);
    let host = format!("{label}.{label}.{label}.{}.", "a".repeat(61));
    let path = "a".repeat(60_000);
    let url = AdlistUrl::parse(&format!("https://{host}:65535/{path}?token=1")).unwrap();
    let attempt = format!(
        "2001:0db8:1111:2222:3333:4444:5555:6666: {}",
        "c".repeat(83)
    );
    let attempts = vec![attempt; connection::MAX_ADDRESSES].join("; ");

    let error = failed(&url, &attempts).to_string();
    assert!(error.ends_with(&attempts), "{}", error.len());
}

/// `hyper` accepts any byte above 0x7f in a header, hence a control character in UTF-8.
#[tokio::test]
async fn a_header_in_a_reason_is_cut_and_keeps_no_control_character() {
    let long = format!("Content-Encoding: \u{9b}{}\r\n", "b".repeat(5000));
    let error = fetch_answer(ok(&long, BODY)).await.unwrap_err().to_string();
    assert!(error.contains("encoded as ?bbb"), "{error}");
    assert!(error.len() < 2700, "{}", error.len());
}

/// The reason ends up in a log, where a line of its own could pass for another entry.
#[test]
fn a_reason_stays_on_one_line() {
    let url = AdlistUrl::parse("http://h/").unwrap();
    let error = failed(&url, "a\nb\u{7f}c d").to_string();
    assert!(error.ends_with("http://h/: a?b?c d"), "{error}");
}

/// A login page arrives as a 200 with a body, and rejecting it is up to the sanity checks.
#[tokio::test]
async fn a_web_page_is_staged_without_being_judged() {
    let page = "<!doctype html><title>Log in</title>";
    for content_type in ["text/html\t;charset=utf-8", "text/html; title=é"] {
        let answer = ok(&format!("Content-Type: {content_type}\r\n"), page);
        let staged = fetch_answer(answer).await.unwrap();
        assert_eq!(staged.bytes(), page.as_bytes());
        assert!(staged.content_type().is_some_and(ContentType::is_html));
    }
}
