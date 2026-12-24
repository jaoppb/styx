use std::io::ErrorKind;
use std::net::TcpListener as StdTcpListener;

use tokio::net::{TcpSocket, TcpStream};

use super::*;

/// Linux queues one connection more than the backlog of 1 asked for below.
const FULL_BACKLOG: usize = 2;

/// An address where a connection is neither accepted nor refused: Linux ignores a request to
/// connect to a listener whose backlog is full.
struct DeadAddress {
    address: IpAddr,
    _backlog: Vec<TcpStream>,
    _socket: TcpListener,
}

impl DeadAddress {
    async fn new(last_octet: u8, port: u16) -> Self {
        let address = IpAddr::from([127, 0, 0, last_octet]);
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind((address, port).into()).unwrap();
        let listener = socket.listen(1).unwrap();
        let mut backlog = Vec::new();
        for _ in 0..FULL_BACKLOG {
            backlog.push(TcpStream::connect((address, port)).await.unwrap());
        }
        Self {
            address,
            _backlog: backlog,
            _socket: listener,
        }
    }
}

/// A network with broken IPv6 has such addresses on every hop, ahead of the ones that work.
#[tokio::test]
async fn dead_addresses_leave_time_for_every_redirect() {
    let server = TestServer::start(|path| match path {
        "/2" => ok("", BODY),
        "/1" => redirects::found("/2"),
        _ => redirects::found("/1"),
    })
    .await;
    let port = server.address().port();
    let dead = [
        DeadAddress::new(2, port).await,
        DeadAddress::new(3, port).await,
    ];
    let mut addresses: Vec<IpAddr> = dead.iter().map(|dead| dead.address).collect();
    addresses.push(Ipv4Addr::LOCALHOST.into());
    let url = AdlistUrl::parse(&server.url("http", "/0")).unwrap();
    let fetched = HttpAdlistFetcher::new(FixedResolver(addresses), Duration::from_secs(6))
        .unwrap()
        .fetch(&url, BYTE_LIMIT)
        .await;
    assert_eq!(fetched.unwrap().bytes(), BODY.as_bytes());
}

async fn fetch_from(
    addresses: Vec<IpAddr>,
    server: &TestServer,
) -> Result<StagingBuffer, FetchError> {
    HttpAdlistFetcher::new(FixedResolver(addresses), TIME_LIMIT)
        .unwrap()
        .fetch(
            &AdlistUrl::parse(&server.url("http", "/list")).unwrap(),
            BYTE_LIMIT,
        )
        .await
}

/// Whoever controls the DNS answer chooses how many addresses there are.
#[tokio::test]
async fn an_address_beyond_the_sixteenth_is_never_contacted() {
    let server = TestServer::start(|_| ok("", BODY)).await;
    let behind = |refusing: u8| {
        let mut addresses: Vec<IpAddr> = (0..refusing)
            .map(|n| IpAddr::from([127, 0, 1, n]))
            .collect();
        addresses.push(Ipv4Addr::LOCALHOST.into());
        addresses
    };
    assert_failed_with(fetch_from(behind(16), &server).await, "refused");
    assert!(server.requests().is_empty());
    assert!(fetch_from(behind(15), &server).await.is_ok());
}

#[tokio::test]
async fn a_second_address_is_left_alone_when_the_first_one_accepts() {
    let server = TestServer::start(|_| ok("", BODY)).await;
    let second = IpAddr::from([127, 0, 0, 2]);
    let bystander = StdTcpListener::bind((second, server.address().port())).unwrap();
    bystander.set_nonblocking(true).unwrap();

    let addresses = vec![Ipv4Addr::LOCALHOST.into(), second];
    assert!(fetch_from(addresses, &server).await.is_ok());
    assert_eq!(
        bystander.accept().unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

/// A slow address is not a dead one. Load on the machine only makes the wait longer.
#[tokio::test]
async fn a_silent_address_has_a_quarter_of_a_second_before_the_next_is_tried() {
    let server = TestServer::start(|_| ok("", BODY)).await;
    let dead = DeadAddress::new(2, server.address().port()).await;
    let started = std::time::Instant::now();
    let fetched = fetch_from(vec![dead.address, Ipv4Addr::LOCALHOST.into()], &server).await;
    assert!(fetched.is_ok());
    assert!(started.elapsed() >= Duration::from_millis(250));
}

/// The address tried first fails last here: its listener goes away while the second one has
/// already refused.
#[tokio::test]
async fn a_failure_names_every_address_in_the_order_tried() {
    let server = TestServer::start(|_| ok("", BODY)).await;
    let dead = DeadAddress::new(2, server.address().port()).await;
    let addresses = vec![dead.address, IpAddr::from([127, 0, 0, 3])];
    let (fetched, ()) = tokio::join!(fetch_from(addresses, &server), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        drop(dead);
    });
    let error = fetched.unwrap_err().to_string();
    let first = error.find("127.0.0.2: Connection refused");
    let second = error.find("127.0.0.3: Connection refused");
    assert!(first.is_some() && first < second, "{error}");
}

/// Linux refuses to connect to a multicast address, or to any IPv6 one on a host without it,
/// so the IPv6 half fails at once wherever this runs.
#[tokio::test]
async fn a_failure_keeps_the_cause_of_the_last_of_sixteen_long_addresses() {
    let server = TestServer::start(|_| ok("", BODY)).await;
    let ipv6 = |n: u16| {
        let group = Ipv6Addr::new(0xff0e, 0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, n);
        IpAddr::from(group)
    };
    let mut addresses: Vec<IpAddr> = (0x7770..0x7778).map(ipv6).collect();
    addresses.extend((100..108).map(|n| IpAddr::from([127, 100, 100, n])));
    let path = "a".repeat(300);
    let url = AdlistUrl::parse(&server.url("http", &format!("/{path}?token=1"))).unwrap();
    let fetched = HttpAdlistFetcher::new(FixedResolver(addresses.clone()), TIME_LIMIT)
        .unwrap()
        .fetch(&url, BYTE_LIMIT)
        .await;

    let error = fetched.unwrap_err().to_string();
    let found: Vec<Option<usize>> = addresses
        .iter()
        .map(|address| error.find(&format!("{address}: ")))
        .collect();
    assert!(found.iter().all(Option::is_some), "{error}");
    assert!(found.is_sorted(), "{error}");
    assert!(
        error.contains("127.100.100.107: Connection refused"),
        "{error}"
    );
}
