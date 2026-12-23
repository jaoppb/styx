//! Cache entry enum and security validation status.

use std::time::Instant;

use styx_proto::Message;

use crate::domain::cache::bytes::HeapBytes;
use crate::domain::cache::error::CacheError;
use crate::domain::cache::negative_entry::NegativeEntry;
use crate::domain::cache::positive_entry::PositiveEntry;
use crate::domain::cache::ttl::Deadline;
use crate::domain::client_reply::RequestedDnssec;

pub use crate::domain::cache::dnssec::SecurityStatus;

/// A stored entry in the answer cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheEntry {
    /// A positive response (either a single RRset or a composite message).
    Positive(PositiveEntry),
    /// An RFC 2308 negative response (NXDOMAIN or NODATA).
    Negative(NegativeEntry),
}

impl CacheEntry {
    /// Returns the absolute deadline when this entry stops being fresh.
    #[must_use]
    pub fn deadline(&self) -> Deadline {
        match self {
            Self::Positive(entry) => entry.deadline(),
            Self::Negative(entry) => entry.deadline(),
        }
    }

    /// Returns `true` if the entry has not reached its deadline relative to `now`.
    #[must_use]
    pub fn is_fresh(&self, now: Instant) -> bool {
        !self.deadline().has_expired(now)
    }

    /// Returns the estimated heap size consumed by this cache entry.
    #[must_use]
    pub fn heap_size(&self) -> HeapBytes {
        match self {
            Self::Positive(entry) => entry.heap_size(),
            Self::Negative(entry) => entry.heap_size(),
        }
    }

    /// Synthesizes an outgoing DNS response [`Message`] from this cached entry, without the
    /// DNSSEC records the client did not request.
    ///
    /// # Errors
    /// Returns [`CacheError`] if TTL recomputation or message assembly fails.
    pub fn to_response(
        &self,
        now: Instant,
        requested: RequestedDnssec,
    ) -> Result<Message, CacheError> {
        match self {
            Self::Positive(entry) => entry.to_response(now, requested),
            Self::Negative(entry) => entry.to_response(now),
        }
    }
}
