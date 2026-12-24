//! Sends each adlist to the fetcher of its source.

use crate::domain::adlist::{AdlistDefinition, AdlistSource, FetchError, StagingBuffer};
use crate::domain::ports::{AdlistFetcher, HostResolver};
use crate::infrastructure::file_fetcher::FileAdlistFetcher;
use crate::infrastructure::http_fetcher::HttpAdlistFetcher;

/// Fetches an adlist from whatever source it has.
///
/// Only this type implements [`AdlistFetcher`], since each of the two it holds can fetch one
/// kind of source alone.
#[derive(Debug)]
pub struct SourceAdlistFetcher<R> {
    file: FileAdlistFetcher,
    http: HttpAdlistFetcher<R>,
}

impl<R> SourceAdlistFetcher<R> {
    /// Creates a fetcher from one for files and one for URLs.
    #[must_use]
    pub const fn new(file: FileAdlistFetcher, http: HttpAdlistFetcher<R>) -> Self {
        Self { file, http }
    }
}

impl<R: HostResolver> AdlistFetcher for SourceAdlistFetcher<R> {
    async fn fetch(
        &self,
        definition: &AdlistDefinition,
        byte_limit: usize,
    ) -> Result<StagingBuffer, FetchError> {
        match &definition.source {
            AdlistSource::File(path) => self.file.fetch(path, byte_limit).await,
            AdlistSource::Url(url) => self.http.fetch(url, byte_limit).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::time::Duration;

    use styx_proto::Name;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::domain::adlist::{AdlistId, AdlistUrl};
    use crate::domain::ports::HostResolutionError;

    struct NothingResolves;

    impl HostResolver for NothingResolves {
        async fn resolve(&self, _host: &Name) -> Result<Vec<IpAddr>, HostResolutionError> {
            Ok(Vec::new())
        }
    }

    async fn answer_once(listener: TcpListener) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_buf(&mut request).await.unwrap();
        }
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nads";
        stream.write_all(response).await.unwrap();
    }

    #[tokio::test]
    async fn each_source_is_read_by_its_own_fetcher_within_the_byte_limit() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let url = format!("http://{}/list", listener.local_addr().unwrap());
        tokio::spawn(answer_once(listener));
        let time_limit = Duration::from_secs(30);
        let fetcher = SourceAdlistFetcher::new(
            FileAdlistFetcher::new(time_limit),
            HttpAdlistFetcher::new(NothingResolves, time_limit).unwrap(),
        );
        for source in [
            AdlistSource::File(PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/Cargo.toml"
            ))),
            AdlistSource::Url(AdlistUrl::parse(&url).unwrap()),
        ] {
            let definition = AdlistDefinition {
                id: AdlistId::new(1),
                source,
                stale: None,
            };
            let error = fetcher.fetch(&definition, 1).await.unwrap_err();
            assert_eq!(error, FetchError::BodyTooLarge { limit: 1 });
        }
    }
}
