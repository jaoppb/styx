//! Ports of adlist ingestion: where a body comes from, and where its result is kept.

use std::future::Future;
use std::net::IpAddr;

use styx_proto::Name;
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

/// Resolves the host of an adlist URL.
///
/// The system resolver never stands behind this port: on the network styx serves, it is
/// often styx itself, which may not be listening yet or may block the host of the list.
pub trait HostResolver: Send + Sync {
    /// Returns the addresses of `host`, in the order to try them. The caller bounds the time.
    ///
    /// # Errors
    ///
    /// Returns [`HostResolutionError`] when no answer came, or none with an address.
    fn resolve(
        &self,
        host: &Name,
    ) -> impl Future<Output = Result<Vec<IpAddr>, HostResolutionError>> + Send;
}

/// The host of an adlist could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostResolutionError {
    /// No address was obtained.
    #[error("the host could not be resolved: {reason}")]
    Failed {
        /// What the resolver reported.
        reason: String,
    },
}

/// Hand-written allow and block domains supplied directly by policy configuration.
///
/// Unlike adlists, these never pass through HTTP fetching or sanity checks and are
/// validated against the root domain at construction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManualRules {
    blocked: Vec<Name>,
    allowed: Vec<Name>,
}

impl ManualRules {
    /// Creates validated manual rules.
    ///
    /// # Errors
    ///
    /// Returns [`RuleError::RootDomain`](crate::domain::matcher::RuleError::RootDomain)
    /// if any domain is the root.
    pub fn new(
        blocked: Vec<Name>,
        allowed: Vec<Name>,
    ) -> Result<Self, crate::domain::matcher::RuleError> {
        if blocked.iter().chain(&allowed).any(Name::is_root) {
            return Err(crate::domain::matcher::RuleError::RootDomain);
        }
        Ok(Self { blocked, allowed })
    }

    /// Returns the manually blocked domains.
    #[must_use]
    pub fn blocked(&self) -> &[Name] {
        &self.blocked
    }

    /// Returns the manually allowed domains.
    #[must_use]
    pub fn allowed(&self) -> &[Name] {
        &self.allowed
    }

    /// Returns how many manual rules exist, blocked and allowed together.
    #[must_use]
    pub fn count(&self) -> usize {
        self.blocked.len().saturating_add(self.allowed.len())
    }
}

/// Supplies the configured adlists, their last good copies, and hand-written rules.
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

    /// Returns the hand-written allow and block domains.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot be read.
    fn manual_rules(&self) -> impl Future<Output = Result<ManualRules, StoreError>> + Send {
        std::future::ready(Ok(ManualRules::default()))
    }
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
