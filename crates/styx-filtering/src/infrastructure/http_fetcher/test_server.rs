//! A web server that answers each path with bytes written by the test, and a resolver that
//! sends one name to it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use styx_proto::Name;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::domain::ports::{HostResolutionError, HostResolver};

pub const HOST: &str = "lists.example.com";

/// What the server does after it reads a request.
#[derive(Clone)]
pub enum Answer {
    /// Sends these bytes and closes, which over TLS is announced first.
    Close(Vec<u8>),
    /// Sends these bytes and drops the connection.
    Cut(Vec<u8>),
    /// Sends these bytes, then nothing more, and keeps the connection open.
    Stall(Vec<u8>),
    /// Sends the first bytes once, then the second ones for ever.
    Endless(Vec<u8>, Vec<u8>),
}

/// Runs until it is dropped, and remembers every request.
pub struct TestServer {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    _tasks: JoinSet<()>,
}

impl TestServer {
    pub async fn start(answer: impl Fn(&str) -> Answer + Send + Sync + 'static) -> Self {
        Self::start_with(listen().await, None, answer)
    }

    pub async fn start_tls(
        acceptor: TlsAcceptor,
        answer: impl Fn(&str) -> Answer + Send + Sync + 'static,
    ) -> Self {
        Self::start_with(listen().await, Some(acceptor), answer)
    }

    pub fn start_on(
        listener: TcpListener,
        answer: impl Fn(&str) -> Answer + Send + Sync + 'static,
    ) -> Self {
        Self::start_with(listener, None, answer)
    }

    fn start_with(
        listener: TcpListener,
        acceptor: Option<TlsAcceptor>,
        answer: impl Fn(&str) -> Answer + Send + Sync + 'static,
    ) -> Self {
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                handle(stream, acceptor.as_ref(), &answer, &log).await;
            }
        });
        Self {
            address,
            requests,
            _tasks: tasks,
        }
    }

    /// The URL of `path` under the name that [`FixedResolver`] resolves to this server.
    pub fn url(&self, scheme: &str, path: &str) -> String {
        format!("{scheme}://{HOST}:{}{path}", self.address.port())
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

async fn listen() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
}

async fn handle(
    stream: TcpStream,
    acceptor: Option<&TlsAcceptor>,
    answer: &impl Fn(&str) -> Answer,
    log: &Mutex<Vec<String>>,
) {
    let Some(acceptor) = acceptor else {
        return serve(stream, answer, log).await;
    };
    if let Ok(stream) = acceptor.accept(stream).await {
        serve(stream, answer, log).await;
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    answer: &impl Fn(&str) -> Answer,
    log: &Mutex<Vec<String>>,
) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        if stream.read_buf(&mut request).await.unwrap_or(0) == 0 {
            return;
        }
    }
    let request = String::from_utf8(request).unwrap();
    let path = request.split(' ').nth(1).unwrap().to_owned();
    log.lock().unwrap().push(request);
    match answer(&path) {
        Answer::Close(bytes) => {
            let _ = stream.write_all(&bytes).await;
            let _ = stream.shutdown().await;
        }
        Answer::Cut(bytes) => {
            stream.write_all(&bytes).await.unwrap();
            stream.flush().await.unwrap();
        }
        Answer::Stall(bytes) => {
            stream.write_all(&bytes).await.unwrap();
            let _ = stream.read_u8().await;
        }
        Answer::Endless(head, chunk) => {
            stream.write_all(&head).await.unwrap();
            while stream.write_all(&chunk).await.is_ok() {}
        }
    }
}

/// Resolves [`HOST`] to fixed addresses and refuses any other name.
#[derive(Debug, Clone)]
pub struct FixedResolver(pub Vec<IpAddr>);

impl FixedResolver {
    pub fn loopback() -> Self {
        Self(vec![Ipv4Addr::LOCALHOST.into()])
    }
}

impl HostResolver for FixedResolver {
    async fn resolve(&self, host: &Name) -> Result<Vec<IpAddr>, HostResolutionError> {
        if *host == Name::from_ascii(HOST).unwrap() {
            return Ok(self.0.clone());
        }
        Err(HostResolutionError::Failed {
            reason: "no such name".into(),
        })
    }
}
