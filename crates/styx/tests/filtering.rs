//! End-to-end socket and log tests for `[filtering]` wired into the `styx` binary.

#![allow(clippy::unwrap_used, clippy::panic)]

#[allow(dead_code)]
mod common;

use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};

use common::{scratch, RunningStyx};
use styx_proto::{
    Header, Message, Name, Opcode, Question, RData, RecordClass, RecordType, ResourceRecord,
    ResponseCode, Ttl,
};
use styx_testkit::{DnsClient, FakeNameServer, FakeRole, ZoneScript};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const LISTENER_ACTIVE: &str = "DNS listener active";
const RELOAD_DONE: &str = "filtering snapshot reloaded";

struct TestHttpServer {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

async fn serve_http_connection(mut stream: tokio::net::TcpStream, response: String) {
    let mut request = [0_u8; 2048];
    let _ = stream.read(&mut request).await;
    let _ = stream.write_all(response.as_bytes()).await;
}

impl TestHttpServer {
    async fn start(content_type: &'static str, body: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve_http_connection(stream, response.clone()));
            }
        });
        Self { addr, task }
    }

    async fn start_stalled() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        Self { addr, task }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }
}

impl Drop for TestHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn closed_loopback_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

fn list_of(prefix: &str, count: usize) -> String {
    (0..count)
        .map(|index| format!("0.0.0.0 {prefix}{index}.example.com\n"))
        .collect()
}

fn listener_address(log: &str) -> SocketAddr {
    let (_, rest) = log.split_once(LISTENER_ACTIVE).unwrap();
    let (_, port) = rest.split_once("127.0.0.1:").unwrap();
    let digits: String = port.chars().take_while(char::is_ascii_digit).collect();
    SocketAddr::from(([127, 0, 0, 1], digits.parse().unwrap()))
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            let _ = chars.find(char::is_ascii_alphabetic);
            continue;
        }
        out.push(ch);
    }
    out
}

async fn write_config(dir: &Path, upstream: SocketAddr, filtering_toml: &str) -> PathBuf {
    tokio::fs::create_dir_all(dir).await.unwrap();
    let path = dir.join("styx.toml");
    let content = format!(
        "listen_addrs = [\"127.0.0.1:0\"]\n\n\
         [upstream]\nstrategy = \"ordered_failover\"\n\n\
         [[upstream.members]]\nname = \"fake\"\nkind = \"forwarder\"\naddr = \"{upstream}\"\n\n\
         {filtering_toml}"
    );
    tokio::fs::write(&path, content).await.unwrap();
    path
}

async fn start_upstream_with(records: &[(&str, Ipv4Addr)]) -> FakeNameServer {
    let mut script = ZoneScript::new();
    for (name, ip) in records {
        let record = ResourceRecord::new(
            Name::from_ascii(name).unwrap(),
            RecordType::A,
            RecordClass::In,
            Ttl::from_secs(60),
            RData::A(*ip),
        );
        script = script.answer(name, RecordType::A, vec![record]);
    }
    FakeNameServer::start(FakeRole::Authoritative, script)
        .await
        .unwrap()
}

async fn query_a(addr: SocketAddr, qname: &str) -> Message {
    let mut message = Message::new(Header::new_query(0x4242, Opcode::Query, true));
    message.questions.push(Question::new(
        Name::from_ascii(qname).unwrap(),
        RecordType::A,
        RecordClass::In,
    ));
    DnsClient::new().query_udp(addr, &message).await.unwrap()
}

async fn start_styx(config: PathBuf, marker: &'static str) -> RunningStyx {
    tokio::task::spawn_blocking(move || RunningStyx::start_until_logged(&config, marker))
        .await
        .unwrap()
}

fn a_queries_for(server: &FakeNameServer, qname: &str) -> usize {
    let target = Name::from_ascii(qname).unwrap();
    server
        .received()
        .iter()
        .filter(|q| q.question.qname == target && q.question.qtype == RecordType::A)
        .count()
}

#[tokio::test]
async fn filtering_blocks_listed_domain_and_forwards_unblocked_domain() {
    let upstream = start_upstream_with(&[
        ("ads0.example.com.", Ipv4Addr::new(198, 51, 100, 1)),
        ("ok.example.com.", Ipv4Addr::new(198, 51, 100, 2)),
    ])
    .await;
    let http = TestHttpServer::start("text/plain", list_of("ads", 60)).await;
    let list_url = http.url("/ads.txt");
    let cfg = write_config(
        &scratch().await,
        upstream.udp_addr(),
        &format!("[filtering]\nlists = [\"{list_url}\"]\n"),
    )
    .await;

    let resolver = start_styx(cfg, RELOAD_DONE).await;
    let addr = listener_address(resolver.log());

    let blocked = query_a(addr, "ads0.example.com.").await;
    assert_eq!(blocked.header.rcode, ResponseCode::NXDOMAIN);
    assert!(
        !blocked.header.authentic_data,
        "AD must be cleared on block"
    );
    assert_eq!(upstream.received().len(), 0);

    let allowed = query_a(addr, "ok.example.com.").await;
    assert_eq!(allowed.header.rcode, ResponseCode::NOERROR);
    assert_eq!(allowed.answers.len(), 1);
    assert_eq!(a_queries_for(&upstream, "ok.example.com."), 1);
}

#[tokio::test]
async fn filtering_allow_overrides_adlist_block() {
    let upstream =
        start_upstream_with(&[("ads0.example.com.", Ipv4Addr::new(198, 51, 100, 10))]).await;
    let http = TestHttpServer::start("text/plain", list_of("ads", 60)).await;
    let list_url = http.url("/ads.txt");
    let cfg = write_config(
        &scratch().await,
        upstream.udp_addr(),
        &format!("[filtering]\nlists = [\"{list_url}\"]\nallow = [\"ads0.example.com\"]\n"),
    )
    .await;

    let resolver = start_styx(cfg, RELOAD_DONE).await;
    let addr = listener_address(resolver.log());

    let reply = query_a(addr, "ads0.example.com.").await;
    assert_eq!(reply.header.rcode, ResponseCode::NOERROR);
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(a_queries_for(&upstream, "ads0.example.com."), 1);
}

#[tokio::test]
async fn filtering_boot_failure_starts_logs_error_and_keeps_manual_block() {
    let dead_port = closed_loopback_port();
    let dead_url = format!("http://127.0.0.1:{dead_port}/missing.txt");

    // Case 1: no manual rules (empty matcher).
    let upstream_one =
        start_upstream_with(&[("ok.example.com.", Ipv4Addr::new(198, 51, 100, 20))]).await;
    let cfg_one = write_config(
        &scratch().await,
        upstream_one.udp_addr(),
        &format!("[filtering]\nlists = [\"{dead_url}\"]\n"),
    )
    .await;
    let resolver_one = start_styx(cfg_one, RELOAD_DONE).await;
    let log_one = strip_ansi(resolver_one.log());
    assert!(log_one.contains("ERROR"), "expected ERROR in:\n{log_one}");
    assert!(log_one.contains(&dead_url), "expected URL in:\n{log_one}");
    let addr_one = listener_address(resolver_one.log());
    let ok = query_a(addr_one, "ok.example.com.").await;
    assert_eq!(ok.header.rcode, ResponseCode::NOERROR);

    // Case 2: manual block active even with no network list available; still logs ERROR.
    let upstream_two = start_upstream_with(&[
        ("manual.example.com.", Ipv4Addr::new(198, 51, 100, 21)),
        ("ok.example.com.", Ipv4Addr::new(198, 51, 100, 22)),
    ])
    .await;
    let cfg_two = write_config(
        &scratch().await,
        upstream_two.udp_addr(),
        &format!("[filtering]\nlists = [\"{dead_url}\"]\nblock = [\"manual.example.com\"]\n"),
    )
    .await;
    let resolver_two = start_styx(cfg_two, RELOAD_DONE).await;
    let log_two = strip_ansi(resolver_two.log());
    assert!(log_two.contains("ERROR"), "expected ERROR in:\n{log_two}");
    assert!(log_two.contains(&dead_url), "expected URL in:\n{log_two}");

    let addr_two = listener_address(resolver_two.log());
    let blocked = query_a(addr_two, "manual.example.com.").await;
    assert_eq!(blocked.header.rcode, ResponseCode::NXDOMAIN);
    assert!(!blocked.header.authentic_data);
    assert_eq!(upstream_two.received().len(), 0);

    let ok = query_a(addr_two, "ok.example.com.").await;
    assert_eq!(ok.header.rcode, ResponseCode::NOERROR);
    assert_eq!(a_queries_for(&upstream_two, "ok.example.com."), 1);
}

#[tokio::test]
async fn filtering_partial_stale_blocks_healthy_list_warns_and_logs_no_error() {
    let upstream = start_upstream_with(&[
        ("good0.example.com.", Ipv4Addr::new(198, 51, 100, 30)),
        ("ok.example.com.", Ipv4Addr::new(198, 51, 100, 31)),
    ])
    .await;
    let healthy = TestHttpServer::start("text/plain", list_of("good", 60)).await;
    let bad_html = TestHttpServer::start(
        "text/html",
        "<!doctype html><html><body>portal</body></html>".into(),
    )
    .await;
    let healthy_url = healthy.url("/good.txt");
    let bad_url = bad_html.url("/portal.txt");

    let cfg = write_config(
        &scratch().await,
        upstream.udp_addr(),
        &format!("[filtering]\nlists = [\"{healthy_url}\", \"{bad_url}\"]\n"),
    )
    .await;

    let resolver = start_styx(cfg, RELOAD_DONE).await;
    let log = strip_ansi(resolver.log());

    assert!(!log.contains("ERROR"), "unexpected ERROR in:\n{log}");
    assert!(log.contains("WARN"), "expected WARN in:\n{log}");
    assert!(log.contains(&bad_url), "expected stale URL in:\n{log}");

    // Ensure the summary warning appeared only after the healthy list was accepted.
    let accepted_pos = log.find("adlist accepted").expect("healthy list accepted");
    let summary_warn_pos = log
        .find("filtering reloaded with stale adlist(s)")
        .expect("summary warn after boot ingest");
    assert!(
        summary_warn_pos > accepted_pos,
        "warn came before ingest finished:\n{log}"
    );

    let addr = listener_address(resolver.log());
    let blocked = query_a(addr, "good0.example.com.").await;
    assert_eq!(blocked.header.rcode, ResponseCode::NXDOMAIN);
    assert!(!blocked.header.authentic_data);
    assert_eq!(upstream.received().len(), 0);
}

#[tokio::test]
async fn filtering_manual_block_active_while_list_fetch_stalls() {
    let upstream = start_upstream_with(&[
        ("manual.example.com.", Ipv4Addr::new(198, 51, 100, 40)),
        ("ok.example.com.", Ipv4Addr::new(198, 51, 100, 41)),
    ])
    .await;
    let stalled = TestHttpServer::start_stalled().await;
    let stalled_url = stalled.url("/hang.txt");
    let cfg = write_config(
        &scratch().await,
        upstream.udp_addr(),
        &format!(
            "[filtering]\nlists = [\"{stalled_url}\"]\nblock = [\"manual.example.com\"]\nfetch_timeout_secs = 15\n"
        ),
    )
    .await;

    // Wait only for LISTENER_ACTIVE: the stalled list fetch is still in flight.
    let resolver = start_styx(cfg, LISTENER_ACTIVE).await;
    let addr = listener_address(resolver.log());

    let blocked = query_a(addr, "manual.example.com.").await;
    assert_eq!(blocked.header.rcode, ResponseCode::NXDOMAIN);
    assert!(!blocked.header.authentic_data);
    assert_eq!(upstream.received().len(), 0);

    let ok = query_a(addr, "ok.example.com.").await;
    assert_eq!(ok.header.rcode, ResponseCode::NOERROR);
    assert_eq!(a_queries_for(&upstream, "ok.example.com."), 1);
}
