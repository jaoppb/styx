//! The span of a fetch. It has a binary of its own because `tracing` caches whether a span is
//! enabled for the whole process, so a fetch in another test could switch this one off.

#![allow(clippy::unwrap_used)]

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use styx_filtering::{
    AdlistDefinition, AdlistFetcher, AdlistId, AdlistSource, AdlistUrl, FileAdlistFetcher,
    HostResolutionError, HostResolver, HttpAdlistFetcher, SourceAdlistFetcher,
};
use styx_proto::Name;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing_subscriber::fmt::format::FmtSpan;

static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct LogWriter(MutexGuard<'static, Vec<u8>>);

impl io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Loopback;

impl HostResolver for Loopback {
    async fn resolve(&self, _host: &Name) -> Result<Vec<IpAddr>, HostResolutionError> {
        Ok(vec![Ipv4Addr::LOCALHOST.into()])
    }
}

/// Answers one request after the other with `responses`.
async fn serve(listener: TcpListener, responses: [&'static str; 3]) {
    for response in responses {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_buf(&mut request).await.unwrap();
        }
        stream.write_all(response.as_bytes()).await.unwrap();
    }
}

fn definition(source: AdlistSource) -> AdlistDefinition {
    AdlistDefinition {
        id: AdlistId::new(7),
        source,
        stale: None,
    }
}

#[tokio::test]
async fn a_fetch_is_one_span_with_the_source_and_the_outcome_and_no_query() {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_span_events(FmtSpan::CLOSE)
        .with_writer(|| LogWriter(LOG.lock().unwrap()))
        .init();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve(
        listener,
        [
            "HTTP/1.1 302 Found\r\nLocation: /moved?token=hunter3\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nads",
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
        ],
    ));

    let time_limit = Duration::from_secs(30);
    let fetcher = SourceAdlistFetcher::new(
        FileAdlistFetcher::new(time_limit),
        HttpAdlistFetcher::new(Loopback, time_limit).unwrap(),
    );
    let shown = format!("http://lists.example.com:{port}/list?<hidden>");
    let url = AdlistUrl::parse(&shown.replace("<hidden>", "token=hunter2")).unwrap();
    let list = definition(AdlistSource::Url(url));
    fetcher.fetch(&list, 1024).await.unwrap();
    fetcher.fetch(&list, 1024).await.unwrap_err();
    let missing = definition(AdlistSource::File(PathBuf::from("/nonexistent/list")));
    fetcher.fetch(&missing, 1024).await.unwrap_err();

    let log = String::from_utf8(LOG.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    let span = format!("fetch_adlist{{list=7 source={shown}");
    let redirected = format!("next=http://lists.example.com:{port}/moved?<hidden>");
    let expected = [
        (&*span, "connecting address=127.0.0.1"),
        (&span, "connected address=127.0.0.1"),
        (&span, "answered status=302 Found"),
        (&span, &redirected),
        (&span, "connecting"),
        (&span, "connected"),
        (&span, "answered status=200 OK"),
        (&span, "outcome=\"staged\""),
        (&span, "connecting"),
        (&span, "connected"),
        (&span, "answered status=503"),
        (&span, "the server answered 503 Service Unavailable"),
        (
            "fetch_adlist{list=7 source=/nonexistent/list",
            "/nonexistent/list: No such file",
        ),
    ];
    assert_eq!(lines.len(), expected.len(), "{log}");
    for (line, (span, text)) in lines.iter().zip(expected) {
        assert!(line.contains(span) && line.contains(text), "{line}");
    }
    assert!(!log.contains("hunter"), "{log}");
}
