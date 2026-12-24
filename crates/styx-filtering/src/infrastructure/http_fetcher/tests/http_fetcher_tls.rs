use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, DnValue, IsCa,
    KeyPair,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

use super::*;

type Authority = CertifiedIssuer<'static, KeyPair>;

fn authority() -> Authority {
    authority_named(CertificateParams::default().distinguished_name)
}

fn authority_named(name: DistinguishedName) -> Authority {
    let mut params = CertificateParams::default();
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

fn acceptor(authority: &Authority, hosts: &[&str]) -> TlsAcceptor {
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(
        hosts
            .iter()
            .map(|host| (*host).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap()
    .signed_by(&key, authority)
    .unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.der().clone()], key)
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

async fn fetch_trusting(authority: &Authority, url: &str) -> Result<StagingBuffer, FetchError> {
    let mut roots = RootCertStore::empty();
    roots.add(authority.der().clone()).unwrap();
    HttpAdlistFetcher::with_roots(FixedResolver::loopback(), TIME_LIMIT, roots)
        .unwrap()
        .fetch(&AdlistUrl::parse(url).unwrap(), BYTE_LIMIT)
        .await
}

#[tokio::test]
async fn a_list_is_fetched_from_a_server_with_a_trusted_certificate() {
    let authority = authority();
    let server = TestServer::start_tls(acceptor(&authority, &[HOST]), |_| ok("", BODY)).await;
    let staged = fetch_trusting(&authority, &server.url("https", "/list")).await;
    assert_eq!(staged.unwrap().bytes(), BODY.as_bytes());

    let by_address = acceptor(&authority, &["127.0.0.1"]);
    let server = TestServer::start_tls(by_address, |_| ok("", BODY)).await;
    let staged = fetch_trusting(&authority, &format!("https://{}/list", server.address())).await;
    assert_eq!(staged.unwrap().bytes(), BODY.as_bytes());
}

/// Without a length, only the end of the TLS session tells a whole body from one cut on the
/// way.
#[tokio::test]
async fn a_body_without_a_length_needs_the_end_of_the_tls_session() {
    let authority = authority();
    let response = format!("HTTP/1.1 200 OK\r\n\r\n{BODY}").into_bytes();
    let server = TestServer::start_tls(acceptor(&authority, &[HOST]), move |path| match path {
        "/whole" => Answer::Close(response.clone()),
        _ => Answer::Cut(response.clone()),
    })
    .await;
    let staged = fetch_trusting(&authority, &server.url("https", "/whole")).await;
    assert_eq!(staged.unwrap().bytes(), BODY.as_bytes());
    let fetched = fetch_trusting(&authority, &server.url("https", "/cut")).await;
    assert_failed_with(fetched, "error reading a body from connection");
}

#[tokio::test]
async fn an_untrusted_certificate_is_refused_before_anything_is_asked() {
    let authority = authority();
    let server = TestServer::start_tls(acceptor(&authority, &[HOST]), |_| ok("", BODY)).await;
    let fetched = fetch(&server.url("https", "/list")).await;
    assert_failed_with(fetched, "invalid peer certificate: UnknownIssuer");
    assert!(server.requests().is_empty());
}

/// The certificate only claims to come from a Mozilla root. Its signature is looked at once a
/// root of that name is found, and without one the issuer would be unknown.
#[tokio::test]
async fn the_mozilla_roots_are_the_default() {
    let mut name = DistinguishedName::new();
    for (part, value) in [
        (DnType::CountryName, "US"),
        (DnType::OrganizationName, "Internet Security Research Group"),
        (DnType::CommonName, "ISRG Root X1"),
    ] {
        name.push(part, DnValue::PrintableString(value.try_into().unwrap()));
    }
    let impostor = acceptor(&authority_named(name), &[HOST]);
    let server = TestServer::start_tls(impostor, |_| ok("", BODY)).await;
    let fetched = fetch(&server.url("https", "/list")).await;
    assert_failed_with(
        fetched,
        "invalid peer certificate: UnsupportedSignatureAlgorithm",
    );
}

#[tokio::test]
async fn a_host_that_no_certificate_can_name_is_refused() {
    let server = TestServer::start(|_| ok("", BODY)).await;
    let stream = TcpStream::connect(server.address()).await.unwrap();
    let url = AdlistUrl::parse("https://lists.example.123/list").unwrap();
    let error = fetcher(TIME_LIMIT).secure(stream, &url).await.unwrap_err();
    assert_eq!(error, failed(&url, "no certificate can name this host"));
}

#[tokio::test]
async fn a_certificate_for_another_host_is_refused() {
    let authority = authority();
    let other = acceptor(&authority, &["other.example.com"]);
    let server = TestServer::start_tls(other, |_| ok("", BODY)).await;
    let fetched = fetch_trusting(&authority, &server.url("https", "/list")).await;
    assert_failed_with(fetched, "invalid peer certificate");
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn a_redirect_may_add_tls_and_never_remove_it() {
    let authority = authority();
    let plain = TestServer::start(|_| ok("", BODY)).await;
    let to_plain = plain.url("http", "/list?token=hunter2");
    let secure = TestServer::start_tls(acceptor(&authority, &[HOST]), move |path| match path {
        "/list" => ok("", BODY),
        _ => close(&format!(
            "HTTP/1.1 301 Moved\r\nLocation: {to_plain}\r\n\r\n"
        )),
    })
    .await;

    let fetched = fetch_trusting(&authority, &secure.url("https", "/downgrade")).await;
    let error = fetched.unwrap_err();
    assert!(!error.to_string().contains("hunter2"), "{error}");
    assert_failed_with(Err(error), "without TLS");
    assert!(plain.requests().is_empty());

    let to_secure = secure.url("https", "/list");
    let upgrading = TestServer::start(move |_| {
        close(&format!(
            "HTTP/1.1 301 Moved\r\nLocation: {to_secure}\r\n\r\n"
        ))
    })
    .await;
    let staged = fetch_trusting(&authority, &upgrading.url("http", "/list")).await;
    assert_eq!(staged.unwrap().bytes(), BODY.as_bytes());
}

/// The first hop has no TLS, so only the hop that takes it away can be compared to the next.
#[tokio::test]
async fn tls_added_by_a_redirect_is_not_removed_by_the_next() {
    let authority = authority();
    let plain = TestServer::start(|_| ok("", BODY)).await;
    let to_plain = plain.url("http", "/list");
    let secure = TestServer::start_tls(acceptor(&authority, &[HOST]), move |_| {
        redirects::found(&to_plain)
    })
    .await;
    let to_secure = secure.url("https", "/list");
    let reason = format!(
        "{to_secure}: redirected to {}, without TLS",
        plain.url("http", "/list")
    );
    let first = TestServer::start(move |_| redirects::found(&to_secure)).await;

    let fetched = fetch_trusting(&authority, &first.url("http", "/list")).await;
    assert_failed_with(fetched, &reason);
    assert_eq!(secure.requests().len(), 1);
    assert!(plain.requests().is_empty());
}

/// The error lists every name of the certificate.
#[tokio::test]
async fn a_certificate_cannot_flood_the_reason() {
    let authority = authority();
    let names: Vec<String> = (0..200).map(|n| format!("host-{n}.example.net")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let server = TestServer::start_tls(acceptor(&authority, &names), |_| ok("", BODY)).await;
    let fetched = fetch_trusting(&authority, &server.url("https", "/list")).await;
    let error = fetched.unwrap_err().to_string();
    assert!(error.contains("invalid peer certificate"), "{error}");
    assert!(error.len() < 2700, "{}", error.len());
}
