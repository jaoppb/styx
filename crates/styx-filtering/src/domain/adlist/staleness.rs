//! What stays in force when a list is rejected, and the record of why it is stale.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::domain::adlist::{AdlistDomains, AdlistId, RejectReason};

/// The last accepted copy of an adlist, in force until another one is accepted.
///
/// The domains are shared, so a copy in the store and one handed to the matcher's builder
/// do not hold a large list twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastKnownGood {
    /// The list this copy belongs to.
    pub list: AdlistId,
    /// The domains the list blocks and allows.
    pub domains: Arc<AdlistDomains>,
    /// When this copy was accepted.
    pub fetched_at: SystemTime,
}

impl LastKnownGood {
    /// Returns how many domains the copy holds, blocked and allowed together, which the next
    /// ingest is compared to.
    #[must_use]
    pub fn count(&self) -> usize {
        self.domains.count()
    }

    /// Returns how long ago the copy was accepted, or zero if the clock stepped back.
    #[must_use]
    pub fn age(&self, now: SystemTime) -> Duration {
        now.duration_since(self.fetched_at).unwrap_or_default()
    }
}

/// The record that a list's last ingest was rejected.
///
/// A dead list keeps its last good copy in force forever, so the operator has to be able to
/// see that it is dead. That needs the reason and the age as data, not as a log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleMarker {
    /// The list that is stale.
    pub list: AdlistId,
    /// Why its latest ingest was rejected.
    pub reason: RejectReason,
    /// When the first of the consecutive rejections happened.
    pub since: SystemTime,
    /// When the copy still in force was accepted, if there is one.
    pub last_good_at: Option<SystemTime>,
    /// How many domains the copy still in force holds, if there is one.
    pub last_good_count: Option<usize>,
}

impl StaleMarker {
    /// Returns how long the list has been stale, or zero if the clock stepped back.
    #[must_use]
    pub fn age(&self, now: SystemTime) -> Duration {
        now.duration_since(self.since).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::adlist::FetchError;

    #[test]
    fn a_clock_that_stepped_back_gives_an_age_of_zero() {
        let marker = StaleMarker {
            list: AdlistId::new(1),
            reason: FetchError::TimedOut.into(),
            since: SystemTime::UNIX_EPOCH + Duration::from_secs(60),
            last_good_at: None,
            last_good_count: None,
        };
        assert_eq!(marker.age(SystemTime::UNIX_EPOCH), Duration::ZERO);
    }
}
