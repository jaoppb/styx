use std::env::current_exe;
use std::io::Write;
use std::process::Command;
use std::sync::Mutex;

use tokio::net::TcpSocket;
use tracing::subscriber::set_default;

use super::redirects::found;
use super::*;
use crate::domain::adlist::{AdlistDefinition, AdlistId, AdlistSource};
use crate::domain::ports::AdlistFetcher;
use crate::infrastructure::file_fetcher::FileAdlistFetcher;
use crate::infrastructure::source_fetcher::SourceAdlistFetcher;

/// Stands for a public address, since a test cannot start a server on a real one.
const PUBLIC: Ipv4Addr = Ipv4Addr::new(127, 0, 3, 1);
/// Linux connects from here to any address in `127.0.0.0/8`. It stands for a public one too.
const OWN: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// Other tests need the ports of `127.0.0.2` to be free.
const PRIVATE: Ipv4Addr = Ipv4Addr::new(127, 0, 2, 1);
/// Stands for an address that may be anywhere, such as a 6to4 one.
const SPECIAL: Ipv4Addr = Ipv4Addr::new(127, 0, 4, 1);

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn fetcher_resolving_to(addresses: &[Ipv4Addr]) -> HttpAdlistFetcher<FixedResolver> {
    let addresses = addresses.iter().copied().map(IpAddr::from).collect();
    let mut fetcher = HttpAdlistFetcher::new(FixedResolver(addresses), TIME_LIMIT).unwrap();
    fetcher.place_of = |address| match address {
        IpAddr::V4(PUBLIC | OWN) => Place::Internet,
        IpAddr::V4(SPECIAL) => Place::Special,
        _ => Place::Local,
    };
    fetcher
}

async fn start_on(
    address: Ipv4Addr,
    port: u16,
    answer: impl Fn(&str) -> Answer + Send + Sync + 'static,
) -> TestServer {
    TestServer::start_on(TcpListener::bind((address, port)).await.unwrap(), answer)
}

fn url_at(server: &TestServer) -> String {
    format!("http://{}/list", server.address())
}

/// The request alone does the harm: a router may act on it, whoever reads the answer.
#[tokio::test]
async fn a_server_elsewhere_cannot_redirect_into_the_local_network() {
    let router = start_on(PRIVATE, 0, |_| ok("", BODY)).await;
    let by_address = url_at(&router);
    let by_name = router.url("http", "/list");
    for (from, location) in [
        (PUBLIC, by_address.clone()),
        (PUBLIC, by_name),
        (SPECIAL, by_address),
    ] {
        let outside = start_on(from, 0, move |_| found(&location)).await;
        let url = AdlistUrl::parse(&url_at(&outside)).unwrap();
        let fetched = fetcher_resolving_to(&[PRIVATE])
            .fetch(&url, BYTE_LIMIT)
            .await;
        assert_failed_with(
            fetched,
            "127.0.2.1: a redirect from outside the local network may not lead here",
        );
    }
    assert!(router.requests().is_empty());
}

/// It might be one of the home, such as a device reached through a tunnel.
#[tokio::test]
async fn a_redirect_from_outside_cannot_lead_to_an_address_that_may_be_anywhere() {
    let special = start_on(SPECIAL, 0, |_| ok("", BODY)).await;
    let location = url_at(&special);
    let public = start_on(PUBLIC, 0, move |_| found(&location)).await;
    let url = AdlistUrl::parse(&url_at(&public)).unwrap();
    let fetched = fetcher_resolving_to(&[]).fetch(&url, BYTE_LIMIT).await;
    assert_failed_with(fetched, "may not lead here");
    assert!(special.requests().is_empty());
}

#[tokio::test]
async fn a_redirect_to_a_host_with_both_kinds_of_address_uses_the_public_one() {
    let public = start_on(PUBLIC, 0, |path| match path {
        "/moved" => ok("", BODY),
        _ => found(&format!("http://{HOST}:{}/moved", path.trim_matches('/'))),
    })
    .await;
    let port = public.address().port();
    let same_port = Ipv4Addr::new(127, 0, 2, 2);
    let private = start_on(same_port, port, |_| ok("", "private")).await;
    let url = AdlistUrl::parse(&format!("http://{PUBLIC}:{port}/{port}")).unwrap();
    let staged = fetcher_resolving_to(&[same_port, PUBLIC])
        .fetch(&url, BYTE_LIMIT)
        .await;
    assert_eq!(staged.unwrap().bytes(), BODY.as_bytes());
    assert!(private.requests().is_empty());
}

#[tokio::test]
async fn a_refused_address_is_named_and_counts_as_one_of_the_sixteen() {
    let refusing = TcpSocket::new_v4().unwrap();
    refusing.bind((PUBLIC, 0).into()).unwrap();
    let port = refusing.local_addr().unwrap().port();
    let moved = format!("http://{HOST}:{port}/list");
    let public = start_on(PUBLIC, 0, move |_| found(&moved)).await;
    let url = AdlistUrl::parse(&url_at(&public)).unwrap();

    let fetcher = fetcher_resolving_to(&[PRIVATE, PUBLIC]);
    let reason = fetcher.fetch(&url, BYTE_LIMIT).await.unwrap_err();
    let reason = reason.to_string();
    let refused = "127.0.2.1: a redirect from outside the local network may not lead here; ";
    assert!(
        reason.contains(&format!("{refused}127.0.3.1: ")),
        "{reason}"
    );

    let mut addresses = vec![PRIVATE; 16];
    addresses.push(PUBLIC);
    let fetcher = fetcher_resolving_to(&addresses);
    let reason = fetcher.fetch(&url, BYTE_LIMIT).await.unwrap_err();
    let reason = reason.to_string();
    assert_eq!(reason.matches("127.0.2.1: ").count(), 16, "{reason}");
    assert!(!reason.contains("127.0.3.1: "), "{reason}");
}

#[tokio::test]
async fn a_list_of_the_local_network_may_redirect_anywhere_until_it_leaves() {
    let last = start_on(PRIVATE, 0, |_| ok("", BODY)).await;
    let within = url_at(&last);
    let to_last = within.clone();
    let private = start_on(PRIVATE, 0, move |_| found(&to_last)).await;
    let fetcher = fetcher_resolving_to(&[]);
    let url = AdlistUrl::parse(&url_at(&private)).unwrap();
    let staged = fetcher.fetch(&url, BYTE_LIMIT).await;
    assert_eq!(staged.unwrap().bytes(), BODY.as_bytes());

    let public = start_on(PUBLIC, 0, move |_| found(&within)).await;
    let outside = url_at(&public);
    let leaving = start_on(PRIVATE, 0, move |_| found(&outside)).await;
    let url = AdlistUrl::parse(&url_at(&leaving)).unwrap();
    let fetched = fetcher.fetch(&url, BYTE_LIMIT).await;
    assert_failed_with(fetched, "may not lead here");
    assert_eq!(public.requests().len(), 1);
    assert_eq!(last.requests().len(), 1);
}

/// A device of the own network may have a public address.
#[tokio::test]
async fn a_public_address_of_the_own_network_is_local() {
    let own = start_on(OWN, 0, |_| ok("", BODY)).await;
    let to_own = url_at(&own);
    let public = start_on(PUBLIC, 0, move |_| found(&to_own)).await;
    let fetcher = fetcher_resolving_to(&[]);
    let url = AdlistUrl::parse(&url_at(&public)).unwrap();
    let fetched = fetcher.fetch(&url, BYTE_LIMIT).await;
    assert_failed_with(
        fetched,
        "127.0.0.1: a redirect from outside the local network may not lead here",
    );
    assert!(own.requests().is_empty());

    let private = start_on(PRIVATE, 0, |_| ok("", BODY)).await;
    let to_private = url_at(&private);
    let own = start_on(OWN, 0, move |_| found(&to_private)).await;
    let url = AdlistUrl::parse(&url_at(&own)).unwrap();
    let staged = fetcher.fetch(&url, BYTE_LIMIT).await;
    assert_eq!(staged.unwrap().bytes(), BODY.as_bytes());
}

/// `tracing` caches whether an event is enabled for the whole process, so a fetch in another
/// test could switch one off.
#[test]
fn each_refused_address_is_logged_once_within_the_span_of_its_fetch() {
    let (_, module) = module_path!().split_once("::").unwrap();
    let output = Command::new(current_exe().unwrap())
        .args(["--ignored", "--exact"])
        .arg(format!("{module}::refusals_logged_by_a_process_of_its_own"))
        .output()
        .unwrap();
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(output.contains("1 passed"), "{output}");
}

/// One address is refused before a connection and the other only after it.
#[tokio::test]
#[ignore = "run by the test above"]
async fn refusals_logged_by_a_process_of_its_own() {
    let own = start_on(OWN, 0, |_| ok("", BODY)).await;
    let moved = own.url("http", "/list");
    let public = start_on(PUBLIC, 0, move |_| found(&moved)).await;
    let url = AdlistUrl::parse(&url_at(&public)).unwrap();
    let definition = AdlistDefinition {
        id: AdlistId::new(7),
        source: AdlistSource::Url(url),
        stale: None,
    };
    let fetcher = SourceAdlistFetcher::new(
        FileAdlistFetcher::new(TIME_LIMIT),
        fetcher_resolving_to(&[PRIVATE, OWN]),
    );

    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = set_default(subscriber);
    let fetched = fetcher.fetch(&definition, BYTE_LIMIT).await;

    assert_failed_with(fetched, "may not lead here");
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let refusals: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("out of reach") || line.contains("may not lead here"))
        .collect();
    assert_eq!(refusals.len(), 2, "{text}");
    let span = format!("fetch_adlist{{list=7 source={}", definition.source);
    for (line, address) in refusals.iter().zip([PRIVATE, OWN]) {
        assert!(line.contains(&span), "{line}");
        assert!(line.contains(&address.to_string()), "{line}");
    }
}

/// The other tests of this file replace the check that `new` sets. `0.0.0.0` is neither local
/// nor public, and Linux connects it to this host.
#[tokio::test]
async fn a_new_fetcher_tells_real_addresses_apart() {
    let router = start_on(PRIVATE, 0, |_| ok("", BODY)).await;
    let to_router = url_at(&router);
    let to_router_from_home = to_router.clone();
    let outside = start_on(OWN, 0, move |_| found(&to_router)).await;
    let port = outside.address().port();
    let fetched = fetch(&format!("http://0.0.0.0:{port}/list")).await;
    assert_failed_with(fetched, "may not lead here");
    assert_eq!(outside.requests().len(), 1);
    assert!(router.requests().is_empty());

    let home = start_on(PRIVATE, 0, move |_| found(&to_router_from_home)).await;
    let staged = fetch(&url_at(&home)).await;
    assert_eq!(staged.unwrap().bytes(), BODY.as_bytes());
}
