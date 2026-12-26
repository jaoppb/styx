//! Fetches an adlist over HTTP or HTTPS.
//!
//! Each request opens its own connection, to an address that comes from the
//! [`HostResolver`] port or from the URL itself. One time limit covers the whole fetch,
//! redirects included, and the body is bounded in bytes while it arrives. A redirect from the
//! internet does not lead into the local network.

mod connection;
mod exchange;
mod location;
mod place;

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::ring::default_provider;
use rustls::{ClientConfig, RootCertStore};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::domain::adlist::{AdlistUrl, FetchError, StagingBuffer};
use crate::domain::ports::HostResolver;
use connection::Reach;
use exchange::Reply;
use place::Place;

const MAX_REDIRECTS: usize = 5;

/// How much of a reason is kept: a URL, and each address that a failure to connect names.
const REASON_LEN: usize =
    AdlistUrl::SHOWN_LEN + ": ".len() + connection::MAX_ADDRESSES * FAILED_ADDRESS_LEN;

/// At most 43 characters for an address and its separators, and the rest for its cause.
const FAILED_ADDRESS_LEN: usize = 126;

/// The HTTP fetcher could not be created.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum HttpFetcherError {
    /// The TLS library refused the client configuration.
    #[error("the TLS client configuration was refused: {0}")]
    Tls(#[from] rustls::Error),
}

/// Fetches an adlist whose source is a URL.
///
/// It says whether a body arrived, never whether it is a list: a captive portal answers 200
/// too.
pub struct HttpAdlistFetcher<R> {
    resolver: R,
    tls: TlsConnector,
    time_limit: Duration,
    /// A field because every server a test can start is on the local network.
    place_of: fn(IpAddr) -> Place,
}

impl<R: HostResolver> HttpAdlistFetcher<R> {
    /// Creates a fetcher that trusts the compiled-in Mozilla roots and gives up on a list
    /// after `time_limit`.
    ///
    /// # Errors
    ///
    /// Returns [`HttpFetcherError`] if the TLS client cannot be configured.
    pub fn new(resolver: R, time_limit: Duration) -> Result<Self, HttpFetcherError> {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self::with_roots(resolver, time_limit, roots)
    }

    /// Creates a fetcher that trusts `roots` and no other certificate authority.
    fn with_roots(
        resolver: R,
        time_limit: Duration,
        roots: RootCertStore,
    ) -> Result<Self, HttpFetcherError> {
        let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            resolver,
            tls: TlsConnector::from(Arc::new(config)),
            time_limit,
            place_of: place::place_of,
        })
    }

    /// Fetches the body at `url`, stopping once it passes `byte_limit`.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError`] when the whole body did not arrive within the bounds.
    pub async fn fetch(
        &self,
        url: &AdlistUrl,
        byte_limit: usize,
    ) -> Result<StagingBuffer, FetchError> {
        timeout(self.time_limit, self.follow_redirects(url, byte_limit))
            .await
            .unwrap_or(Err(FetchError::TimedOut))
    }

    async fn follow_redirects(
        &self,
        url: &AdlistUrl,
        byte_limit: usize,
    ) -> Result<StagingBuffer, FetchError> {
        let mut current = url.clone();
        let mut reach = Reach::Anywhere;
        for _ in 0..=MAX_REDIRECTS {
            let connection = self.connect(&current, reach).await?;
            let is_local =
                connection.is_on_own_network || (self.place_of)(connection.address) == Place::Local;
            if !is_local {
                reach = Reach::Internet;
            }
            let reply = self.request(connection.stream, &current, byte_limit);
            let next = match reply.await? {
                Reply::Staged(staging) => return Ok(staging),
                Reply::Redirect(next) => next,
            };
            if current.is_https() && !next.is_https() {
                return Err(failed(
                    &current,
                    format_args!("redirected to {next}, without TLS"),
                ));
            }
            current = next;
        }
        Err(failed(
            url,
            format_args!("more than {MAX_REDIRECTS} redirects"),
        ))
    }

    async fn request(
        &self,
        stream: TcpStream,
        url: &AdlistUrl,
        byte_limit: usize,
    ) -> Result<Reply, FetchError> {
        if !url.is_https() {
            return exchange::request(stream, url, byte_limit).await;
        }
        let stream = self.secure(stream, url).await?;
        exchange::request(stream, url, byte_limit).await
    }
}

impl<R: fmt::Debug> fmt::Debug for HttpAdlistFetcher<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpAdlistFetcher")
            .field("resolver", &self.resolver)
            .field("time_limit", &self.time_limit)
            .finish_non_exhaustive()
    }
}

/// The server chooses much of a reason: an error about its certificate lists every name in it.
/// Only the start is kept, with `?` for anything but printable ASCII, since a control
/// character could rewrite the terminal that shows the log.
fn failed(url: &AdlistUrl, reason: impl fmt::Display) -> FetchError {
    let reason = format!("{url}: {reason}")
        .chars()
        .take(REASON_LEN)
        .map(|character| match character {
            ' '..='~' => character,
            _ => '?',
        })
        .collect();
    FetchError::Failed { reason }
}

#[cfg(test)]
pub(super) mod test_server;
#[cfg(test)]
mod tests;
