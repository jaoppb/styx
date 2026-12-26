//! Sends each adlist to the fetcher of its source.

use tracing::field::{display, Empty};
use tracing::Instrument;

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
        let span = tracing::info_span!(
            "fetch_adlist",
            list = %definition.id,
            source = %definition.source,
            outcome = Empty
        );
        let fetched = async {
            match &definition.source {
                AdlistSource::File(path) => self.file.fetch(path, byte_limit).await,
                AdlistSource::Url(url) => self.http.fetch(url, byte_limit).await,
            }
        }
        .instrument(span.clone())
        .await;
        match &fetched {
            Ok(_) => span.record("outcome", "staged"),
            Err(error) => span.record("outcome", display(error)),
        };
        fetched
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;
    use crate::domain::adlist::{AdlistId, AdlistUrl};
    use crate::infrastructure::http_fetcher::test_server::{Answer, FixedResolver, TestServer};

    #[tokio::test]
    async fn each_source_is_read_by_its_own_fetcher_within_the_byte_limit() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nads";
        let server = TestServer::start(|_| Answer::Close(response.to_vec())).await;
        let time_limit = Duration::from_secs(30);
        let fetcher = SourceAdlistFetcher::new(
            FileAdlistFetcher::new(time_limit),
            HttpAdlistFetcher::new(FixedResolver::loopback(), time_limit).unwrap(),
        );
        for source in [
            AdlistSource::File(PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/Cargo.toml"
            ))),
            AdlistSource::Url(AdlistUrl::parse(&server.url("http", "/list")).unwrap()),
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
