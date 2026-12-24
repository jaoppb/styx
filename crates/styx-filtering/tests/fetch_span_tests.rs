//! The span of a fetch. It has a binary of its own because `tracing` caches whether a span is
//! enabled for the whole process, so a fetch in another test could switch this one off.

#![allow(clippy::unwrap_used)]

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use styx_filtering::{AdlistUrl, HostResolutionError, HostResolver, HttpAdlistFetcher};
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

#[tokio::test]
async fn a_fetch_is_one_span_with_the_url_and_the_outcome_and_no_query() {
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

    let fetcher = HttpAdlistFetcher::new(Loopback, Duration::from_secs(30)).unwrap();
    let shown = format!("http://lists.example.com:{port}/list?<hidden>");
    let url = AdlistUrl::parse(&shown.replace("<hidden>", "token=hunter2")).unwrap();
    fetcher.fetch(&url, 1024).await.unwrap();
    fetcher.fetch(&url, 1024).await.unwrap_err();

    let log = String::from_utf8(LOG.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 3, "{log}");
    let redirected = format!("next=http://lists.example.com:{port}/moved?<hidden>");
    assert!(
        lines[0].contains(&format!("fetch_adlist{{url={shown}}}")),
        "{log}"
    );
    assert!(lines[0].contains(&redirected), "{log}");
    let staged = format!("fetch_adlist{{url={shown} outcome=\"staged\"}}");
    assert!(lines[1].contains(&staged), "{log}");
    assert!(
        lines[2].contains("the server answered 503 Service Unavailable"),
        "{log}"
    );
    assert!(!log.contains("hunter"), "{log}");
}
