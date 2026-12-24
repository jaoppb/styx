use super::redirects::found;
use super::*;

/// Stands for a public address, since a test cannot start a server on a real one.
const PUBLIC: Ipv4Addr = Ipv4Addr::new(127, 0, 3, 1);
/// Linux connects from here to any address in `127.0.0.0/8`. It stands for a public one too.
const OWN: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// Other tests need the ports of `127.0.0.2` to be free.
const PRIVATE: Ipv4Addr = Ipv4Addr::new(127, 0, 2, 1);

fn fetcher_resolving_to(addresses: &[Ipv4Addr]) -> HttpAdlistFetcher<FixedResolver> {
    let addresses = addresses.iter().copied().map(IpAddr::from).collect();
    let mut fetcher = HttpAdlistFetcher::new(FixedResolver(addresses), TIME_LIMIT).unwrap();
    fetcher.is_public = |address| address == PUBLIC || address == OWN;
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
async fn a_public_server_cannot_redirect_into_the_local_network() {
    let router = start_on(PRIVATE, 0, |_| ok("", BODY)).await;
    for location in [url_at(&router), router.url("http", "/list")] {
        let public = start_on(PUBLIC, 0, move |_| found(&location)).await;
        let url = AdlistUrl::parse(&url_at(&public)).unwrap();
        let fetched = fetcher_resolving_to(&[PRIVATE])
            .fetch(&url, BYTE_LIMIT)
            .await;
        assert_failed_with(
            fetched,
            "127.0.2.1: a redirect may not lead to the local network",
        );
    }
    assert!(router.requests().is_empty());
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
    assert_failed_with(fetched, "may not lead to the local network");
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
        "127.0.0.1: a redirect may not lead to the local network",
    );
    assert!(own.requests().is_empty());

    let private = start_on(PRIVATE, 0, |_| ok("", BODY)).await;
    let to_private = url_at(&private);
    let own = start_on(OWN, 0, move |_| found(&to_private)).await;
    let url = AdlistUrl::parse(&url_at(&own)).unwrap();
    let staged = fetcher.fetch(&url, BYTE_LIMIT).await;
    assert_eq!(staged.unwrap().bytes(), BODY.as_bytes());
}

/// The other tests of this file replace the check that `new` sets.
#[tokio::test]
async fn a_new_fetcher_takes_a_real_local_address_for_one() {
    let server = TestServer::start(|_| ok("", BODY)).await;
    let url = AdlistUrl::parse(&url_at(&server)).unwrap();
    let fetcher = fetcher(TIME_LIMIT);
    assert!(fetcher.connect(&url, Reach::Anywhere).await.is_ok());
    let Err(error) = fetcher.connect(&url, Reach::Internet).await else {
        panic!("a loopback address was contacted");
    };
    assert_failed_with(Err(error), "may not lead to the local network");
}
