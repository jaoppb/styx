//! Opens the connection a request runs over.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;

use super::place::{is_on_own_network, Place};
use super::{failed, HttpAdlistFetcher};
use crate::domain::adlist::{AdlistHost, AdlistUrl, FetchError};
use crate::domain::ports::HostResolver;

/// How long an address may stay silent before the next one is tried beside it, as RFC 8305 §5
/// recommends. An address that never answers then costs this much on each hop and not a share
/// of the time limit, which the redirects of a list would use up.
const NEXT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// How many addresses of a host are tried. The DNS answer sets their number, and each silent
/// one holds a socket. Large networks publish up to eight addresses per family, and the ones
/// that work may all come last.
pub(super) const MAX_ADDRESSES: usize = 16;

/// Where a hop may lead.
///
/// A list served without TLS can be answered by anyone on the way, and a redirect into the
/// local network would make styx send a request there on their behalf. The configured URL may
/// lead anywhere, and so may a server on a local address, since a list may be kept at home.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reach {
    /// Any address.
    Anywhere,
    /// Public addresses of other networks, once a server elsewhere has answered.
    Internet,
}

impl Reach {
    fn includes(self, place: Place) -> bool {
        self == Self::Anywhere || place == Place::Internet
    }

    /// Returns where the next hop may lead once a server in `place` has answered. A reach is
    /// never widened again.
    fn after(self, place: Place) -> Self {
        match place {
            Place::Local => self,
            Place::Internet | Place::Special => Self::Internet,
        }
    }
}

pub(super) struct Connection {
    pub(super) stream: TcpStream,
    /// Where a redirect from this server may lead.
    pub(super) next_reach: Reach,
}

struct SuccessfulAttempt {
    address: IpAddr,
    connection: Connection,
}

struct FailedAttempt {
    order: usize,
    error: String,
}

impl<R: HostResolver> HttpAdlistFetcher<R> {
    /// Connects to the first address of the host that accepts, and drops the other attempts.
    /// If none does, the error names each address in the order given: the useful cause may be
    /// any of them.
    ///
    /// An address out of `reach` fails, and is sent no request. The addresses are checked and
    /// not the URL, because a public name may resolve to a private address. One on the network
    /// of this host is known only once connected, by the address that this end was given.
    pub(super) async fn connect(
        &self,
        url: &AdlistUrl,
        reach: Reach,
    ) -> Result<Connection, FetchError> {
        let addresses = self.addresses(url).await?;
        let (within_reach, refused): (Vec<_>, Vec<_>) = addresses
            .into_iter()
            .take(MAX_ADDRESSES)
            .enumerate()
            .partition(|(_, address)| reach.includes((self.place_of)(*address)));
        let mut errors: BTreeMap<usize, String> = refused
            .into_iter()
            .map(|(order, address)| {
                tracing::debug!(%address, "out of reach for a redirect");
                (order, refusal(address))
            })
            .collect();
        let mut waiting = within_reach.into_iter();
        let mut attempts = JoinSet::new();
        loop {
            if let Some((order, address)) = waiting.next() {
                tracing::debug!(%address, "connecting");
                attempts.spawn(attempt(order, address, url.port(), reach, self.place_of));
            }
            let Ok(finished) = timeout(NEXT_ATTEMPT_DELAY, attempts.join_next()).await else {
                continue;
            };
            match finished {
                Some(Ok(Ok(attempt))) => {
                    tracing::debug!(address = %attempt.address, "connected");
                    return Ok(attempt.connection);
                }
                Some(Ok(Err(attempt))) => {
                    tracing::debug!(error = attempt.error, "an address failed");
                    errors.insert(attempt.order, attempt.error)
                }
                Some(Err(error)) => return Err(failed(url, error)),
                None if errors.is_empty() => return Err(failed(url, "the host has no address")),
                None => {
                    let errors: Vec<String> = errors.into_values().collect();
                    return Err(failed(url, errors.join("; ")));
                }
            };
        }
    }

    async fn addresses(&self, url: &AdlistUrl) -> Result<Vec<IpAddr>, FetchError> {
        match url.host() {
            AdlistHost::Address(address) => Ok(vec![*address]),
            AdlistHost::Name(name) => self
                .resolver
                .resolve(name)
                .await
                .map_err(|error| failed(url, error)),
        }
    }

    /// Completes a TLS handshake that proves the server is the host of `url`.
    pub(super) async fn secure(
        &self,
        stream: TcpStream,
        url: &AdlistUrl,
    ) -> Result<TlsStream<TcpStream>, FetchError> {
        let server_name = match url.host() {
            AdlistHost::Address(address) => ServerName::from(*address),
            AdlistHost::Name(_) => url
                .uri()
                .host()
                .and_then(|host| ServerName::try_from(host.to_owned()).ok())
                .ok_or_else(|| failed(url, "no certificate can name this host"))?,
        };
        let stream = self
            .tls
            .connect(server_name, stream)
            .await
            .map_err(|error| failed(url, error))?;
        tracing::debug!("the server proved to be the host");
        Ok(stream)
    }
}

fn refusal(address: IpAddr) -> String {
    format!("{address}: a redirect from outside the local network may not lead here")
}

async fn attempt(
    order: usize,
    address: IpAddr,
    port: u16,
    reach: Reach,
    place_of: fn(IpAddr) -> Place,
) -> Result<SuccessfulAttempt, FailedAttempt> {
    let failed = |error: io::Error| FailedAttempt {
        order,
        error: format!("{address}: {error}"),
    };
    let stream = TcpStream::connect((address, port)).await.map_err(failed)?;
    let own = stream.local_addr().map_err(failed)?.ip();
    let place = if is_on_own_network(own, address) {
        Place::Local
    } else {
        place_of(address)
    };
    if !reach.includes(place) {
        let error = refusal(address);
        return Err(FailedAttempt { order, error });
    }
    let connection = Connection {
        stream,
        next_reach: reach.after(place),
    };
    Ok(SuccessfulAttempt {
        address,
        connection,
    })
}
