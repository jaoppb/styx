//! One GET over an open connection.

use std::convert::Infallible;
use std::error::Error;
use std::future::{pending, Future};

use http_body_util::{BodyExt, Empty};
use hyper::body::{Body, Bytes, Incoming};
use hyper::client::conn::http1::handshake;
use hyper::header::{
    ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, HOST, LOCATION, TRANSFER_ENCODING, USER_AGENT,
};
use hyper::{HeaderMap, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{failed, location};
use crate::domain::adlist::{AdlistUrl, ContentType, FetchError, StagingBuffer};

/// What a server answered.
pub(super) enum Reply {
    /// The whole body.
    Staged(StagingBuffer),
    /// Another URL to ask.
    Redirect(AdlistUrl),
}

/// Asks for `url` over `stream` and reads the reply.
pub(super) async fn request<S>(
    stream: S,
    url: &AdlistUrl,
    byte_limit: usize,
) -> Result<Reply, FetchError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = get(url)?;
    let (mut sender, connection) = handshake(TokioIo::new(stream))
        .await
        .map_err(|error| transport_failed(url, &error))?;
    let exchange = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| transport_failed(url, &error))?;
        read_reply(response, url, byte_limit).await
    };
    tokio::select! {
        reply = exchange => reply,
        never = drive(connection) => match never {},
    }
}

/// Polls the connection, without which the exchange makes no progress. The exchange learns of
/// its errors, and may still have received data to read when it ends.
async fn drive(connection: impl Future<Output = hyper::Result<()>>) -> Infallible {
    let _ = connection.await;
    pending().await
}

fn get(url: &AdlistUrl) -> Result<Request<Empty<Bytes>>, FetchError> {
    let uri = url.uri();
    let target = uri.path_and_query().map_or("/", |target| target.as_str());
    let authority = uri.authority().map_or("", |authority| authority.as_str());
    Request::get(target)
        .header(HOST, authority)
        .header(USER_AGENT, "styx")
        .header(ACCEPT_ENCODING, "identity")
        .body(Empty::new())
        .map_err(|error| failed(url, error))
}

async fn read_reply(
    response: Response<Incoming>,
    url: &AdlistUrl,
    byte_limit: usize,
) -> Result<Reply, FetchError> {
    tracing::debug!(status = %response.status(), "answered");
    match response.status() {
        StatusCode::OK => stage(response, url, byte_limit).await.map(Reply::Staged),
        StatusCode::MOVED_PERMANENTLY
        | StatusCode::FOUND
        | StatusCode::SEE_OTHER
        | StatusCode::TEMPORARY_REDIRECT
        | StatusCode::PERMANENT_REDIRECT => redirect(response.headers(), url),
        status => Err(failed(url, format_args!("the server answered {status}"))),
    }
}

fn redirect(headers: &HeaderMap, url: &AdlistUrl) -> Result<Reply, FetchError> {
    let next = headers
        .get(LOCATION)
        .and_then(|location| location.to_str().ok())
        .ok_or_else(|| failed(url, "redirected without a usable location"))?;
    let next = location::resolve(url, next)
        .map_err(|error| failed(url, format_args!("redirected, but {error}")))?;
    tracing::debug!(%next, "following a redirect");
    Ok(Reply::Redirect(next))
}

async fn stage(
    response: Response<Incoming>,
    url: &AdlistUrl,
    byte_limit: usize,
) -> Result<StagingBuffer, FetchError> {
    if let Some(coding) = coding(response.headers()) {
        return Err(failed(url, format_args!("the body is encoded as {coding}")));
    }
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .map(|value| ContentType::new(String::from_utf8_lossy(value.as_bytes()).into_owned()));
    let mut body = response.into_body();
    let announced = usize::try_from(body.size_hint().lower()).unwrap_or(usize::MAX);
    if announced > byte_limit {
        return Err(FetchError::BodyTooLarge { limit: byte_limit });
    }
    let mut staging = StagingBuffer::new(content_type, byte_limit);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| transport_failed(url, &error))?;
        if let Some(chunk) = frame.data_ref() {
            staging.push(chunk)?;
        }
    }
    Ok(staging)
}

/// Returns a coding that would have to be undone to read the body, which a server may apply
/// although the request did not accept it.
fn coding(headers: &HeaderMap) -> Option<String> {
    [CONTENT_ENCODING, TRANSFER_ENCODING]
        .iter()
        .flat_map(|name| headers.get_all(name))
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .map(|coding| String::from_utf8_lossy(coding.trim_ascii()).into_owned())
        .find(|coding| {
            !["", "identity", "chunked"]
                .iter()
                .any(|plain| coding.eq_ignore_ascii_case(plain))
        })
}

/// `hyper` says what it was doing, and the source of its error says what went wrong.
fn transport_failed(url: &AdlistUrl, error: &hyper::Error) -> FetchError {
    match error.source() {
        Some(source) => failed(url, format_args!("{error}: {source}")),
        None => failed(url, error),
    }
}
