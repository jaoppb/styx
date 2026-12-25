//! Reads an adlist from a file on this host.

use std::io;
use std::path::Path;
use std::time::Duration;

use tokio::fs::{self, File};
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

use crate::domain::adlist::{AdlistDefinition, AdlistSource, FetchError, StagingBuffer};
use crate::domain::ports::AdlistFetcher;

const CHUNK_LEN: usize = 64 * 1024;

/// Reads an adlist whose source is a path, within a time limit: a path on a stalled network
/// mount never answers.
#[derive(Debug, Clone, Copy)]
pub struct FileAdlistFetcher {
    time_limit: Duration,
}

impl FileAdlistFetcher {
    /// Creates a fetcher that gives up on a file after `time_limit`.
    #[must_use]
    pub const fn new(time_limit: Duration) -> Self {
        Self { time_limit }
    }
}

impl AdlistFetcher for FileAdlistFetcher {
    async fn fetch(
        &self,
        definition: &AdlistDefinition,
        byte_limit: usize,
    ) -> Result<StagingBuffer, FetchError> {
        let AdlistSource::File(path) = &definition.source;
        timeout(self.time_limit, read_staged(path, byte_limit))
            .await
            .map_err(|_| FetchError::TimedOut)?
    }
}

async fn read_staged(path: &Path, byte_limit: usize) -> Result<StagingBuffer, FetchError> {
    let mut file = open_regular(path)
        .await
        .map_err(|error| failed(path, &error))?;
    let mut staging = StagingBuffer::new(None, byte_limit);
    let mut chunk = Vec::with_capacity(CHUNK_LEN);
    loop {
        let read = file
            .read_buf(&mut chunk)
            .await
            .map_err(|error| failed(path, &error))?;
        if read == 0 {
            return Ok(staging);
        }
        staging.push(&chunk)?;
        chunk.clear();
    }
}

/// Refuses anything but a regular file before opening it. Opening a named pipe waits for a
/// writer, and the time limit frees the caller but not the thread that waits.
async fn open_regular(path: &Path) -> io::Result<File> {
    if !fs::metadata(path).await?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    File::open(path).await
}

fn failed(path: &Path, error: &io::Error) -> FetchError {
    FetchError::Failed {
        reason: format!("{}: {error}", path.display()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;
    use crate::domain::adlist::AdlistId;

    const TIME_LIMIT: Duration = Duration::from_secs(30);

    fn definition(path: &Path) -> AdlistDefinition {
        AdlistDefinition {
            id: AdlistId::new(1),
            source: AdlistSource::File(path.to_path_buf()),
            stale: None,
        }
    }

    async fn fetch(path: &Path, byte_limit: usize) -> Result<StagingBuffer, FetchError> {
        FileAdlistFetcher::new(TIME_LIMIT)
            .fetch(&definition(path), byte_limit)
            .await
    }

    async fn fetch_body(
        name: &str,
        body: &[u8],
        byte_limit: usize,
    ) -> Result<StagingBuffer, FetchError> {
        let path = std::env::temp_dir().join(format!("styx-adlist-{name}-{}", std::process::id()));
        fs::write(&path, body).await.unwrap();
        let fetched = fetch(&path, byte_limit).await;
        fs::remove_file(&path).await.unwrap();
        fetched
    }

    #[tokio::test]
    async fn a_file_larger_than_one_chunk_is_staged_whole() {
        let body = b"0.0.0.0 ads.example.com\n".repeat(4096);
        assert!(body.len() > CHUNK_LEN);
        let staged = fetch_body("whole", &body, body.len()).await.unwrap();
        assert_eq!(staged.bytes(), body);
        assert_eq!(staged.content_type(), None);
    }

    #[tokio::test]
    async fn a_file_one_byte_over_the_limit_is_refused() {
        assert_eq!(
            fetch_body("over", b"12345", 4).await.unwrap_err(),
            FetchError::BodyTooLarge { limit: 4 }
        );
    }

    #[tokio::test]
    async fn a_missing_file_fails_naming_the_path() {
        let path = std::env::temp_dir().join("styx-no-such-adlist");
        let error = fetch(&path, 4).await.unwrap_err();
        assert!(matches!(error, FetchError::Failed { .. }), "{error}");
        assert!(error.to_string().contains(&*path.to_string_lossy()));
    }

    #[tokio::test]
    async fn anything_but_a_regular_file_is_refused_before_it_is_opened() {
        let error = fetch(&std::env::temp_dir(), 4).await.unwrap_err();
        assert!(error.to_string().ends_with("not a regular file"), "{error}");
    }

    /// File operations run on the runtime's blocking threads. The only one is taken, so the
    /// read stalls for as long as the test wants, like one on a dead network mount.
    #[test]
    fn a_file_that_takes_too_long_is_given_up() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let (release, held) = mpsc::channel::<()>();
        runtime.spawn_blocking(move || held.recv());

        let definition = definition(&std::env::temp_dir());
        let fetcher = FileAdlistFetcher::new(Duration::from_millis(1));
        let fetched = runtime.block_on(fetcher.fetch(&definition, 4));
        drop(release);
        assert_eq!(fetched.unwrap_err(), FetchError::TimedOut);
    }
}
