//! Ports of adlist ingestion: where a body comes from, and where its result is kept.

use std::future::Future;

use thiserror::Error;

use crate::domain::adlist::{
    AdlistDefinition, AdlistId, FetchError, LastKnownGood, StagingBuffer, StaleMarker,
};

/// Brings the body of an adlist into a bounded buffer.
///
/// It never judges the body: a captive portal answers 200 too, so only
/// [`SanityChecks`](crate::domain::adlist::SanityChecks) decide what is a list.
pub trait AdlistFetcher: Send + Sync {
    /// Fetches the body of `definition`, stopping once it passes `byte_limit`. An
    /// implementation bounds its own time as well, because the lists behind this one wait.
    ///
    /// # Errors
    ///
    /// Returns [`FetchError`] when the whole body did not arrive within the bounds.
    fn fetch(
        &self,
        definition: &AdlistDefinition,
        byte_limit: usize,
    ) -> impl Future<Output = Result<StagingBuffer, FetchError>> + Send;
}

/// Supplies the configured adlists and their last good copies.
pub trait RuleStore: Send + Sync {
    /// Returns the adlists to ingest.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot be read.
    fn adlists(&self) -> impl Future<Output = Result<Vec<AdlistDefinition>, StoreError>> + Send;

    /// Returns the last accepted copy of `list`, or `None` if it never had one.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot be read, which is not the same as having
    /// no copy.
    fn last_known_good(
        &self,
        list: AdlistId,
    ) -> impl Future<Output = Result<Option<LastKnownGood>, StoreError>> + Send;
}

/// Records what became of each ingest.
pub trait IngestJournal: Send + Sync {
    /// Makes `copy` the last good copy of its list and clears the list's stale marker.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot be written.
    fn record_success(
        &self,
        copy: LastKnownGood,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Marks a list stale. Its last good copy stays as it is.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot be written.
    fn record_stale(
        &self,
        marker: StaleMarker,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// The store behind [`RuleStore`] and [`IngestJournal`] could not be used.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StoreError {
    /// The store did not answer, or refused the operation.
    #[error("the filtering store is unavailable: {reason}")]
    Unavailable {
        /// What the store reported.
        reason: String,
    },
}
