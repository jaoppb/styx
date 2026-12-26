//! Lock-free handle to the currently published [`MatcherSnapshot`].
//!
//! Hot-path queries load a guard without locking or allocating. Reloads publish a new
//! snapshot atomically; in-flight queries keep seeing the snapshot they loaded until
//! their guard drops.

use std::sync::Arc;

use arc_swap::{ArcSwap, Guard};

use crate::domain::matcher::MatcherSnapshot;

/// Shared, atomically replaceable reference to the active [`MatcherSnapshot`].
#[derive(Debug)]
pub struct MatcherHandle {
    current: ArcSwap<MatcherSnapshot>,
}

impl MatcherHandle {
    /// Creates a handle initialized with an empty snapshot that allows every query.
    #[must_use]
    pub fn empty() -> Self {
        Self::new(Arc::new(MatcherSnapshot::empty()))
    }

    /// Creates a handle initialized with `initial`.
    #[must_use]
    pub fn new(initial: Arc<MatcherSnapshot>) -> Self {
        Self {
            current: ArcSwap::new(initial),
        }
    }

    /// Loads the currently active snapshot without blocking or allocating.
    ///
    /// A guard loaded before [`Self::publish`] continues to reference the previous snapshot
    /// until dropped.
    #[must_use]
    pub fn load(&self) -> Guard<Arc<MatcherSnapshot>> {
        self.current.load()
    }

    /// Atomically replaces the active snapshot with `next` and returns the previous one.
    ///
    /// Callers holding a large previous snapshot should drop it off the Tokio worker thread
    /// (for example via `tokio::task::spawn_blocking`).
    #[must_use]
    pub fn publish(&self, next: Arc<MatcherSnapshot>) -> Arc<MatcherSnapshot> {
        self.current.swap(next)
    }
}

impl Default for MatcherHandle {
    fn default() -> Self {
        Self::empty()
    }
}

#[cfg(test)]
mod tests {
    use styx_proto::Name;

    use super::*;
    use crate::domain::matcher::{DomainRule, GroupId, GroupMask, RuleAction, Verdict};

    fn snapshot_blocking(domain: &str) -> Arc<MatcherSnapshot> {
        let name = Name::from_ascii(domain).unwrap();
        let groups = GroupMask::from_group(GroupId::IMPLICIT);
        let rule = DomainRule::new(&name, RuleAction::Block, groups).unwrap();
        Arc::new(MatcherSnapshot::from_rules([rule]))
    }

    #[test]
    fn handle_swap_keeps_in_flight_guard_on_previous_snapshot() {
        let groups = GroupMask::from_group(GroupId::IMPLICIT);
        let old_domain = Name::from_ascii("old.example.com").unwrap();
        let new_domain = Name::from_ascii("new.example.com").unwrap();

        let first = snapshot_blocking("old.example.com");
        let handle = MatcherHandle::new(Arc::clone(&first));

        let in_flight = handle.load();
        assert!(matches!(
            in_flight.evaluate(&old_domain, groups),
            Verdict::Blocked { .. }
        ));
        assert!(matches!(
            in_flight.evaluate(&new_domain, groups),
            Verdict::Allowed { .. }
        ));

        let second = snapshot_blocking("new.example.com");
        let previous = handle.publish(second);
        assert!(Arc::ptr_eq(&previous, &first));

        // The guard loaded before publish keeps seeing the old snapshot.
        assert!(matches!(
            in_flight.evaluate(&old_domain, groups),
            Verdict::Blocked { .. }
        ));
        assert!(matches!(
            in_flight.evaluate(&new_domain, groups),
            Verdict::Allowed { .. }
        ));

        // New loads immediately see the new snapshot.
        let current = handle.load();
        assert!(matches!(
            current.evaluate(&old_domain, groups),
            Verdict::Allowed { .. }
        ));
        assert!(matches!(
            current.evaluate(&new_domain, groups),
            Verdict::Blocked { .. }
        ));

        // Dropping both the returned Arc and the in-flight guard releases the old snapshot.
        let weak_first = Arc::downgrade(&first);
        drop(first);
        assert!(weak_first.upgrade().is_some());
        drop(previous);
        assert!(weak_first.upgrade().is_some());
        drop(in_flight);
        assert!(weak_first.upgrade().is_none());
    }

    #[test]
    fn handle_empty_allows_every_query() {
        let handle = MatcherHandle::empty();
        let domain = Name::from_ascii("ads.example.com").unwrap();
        let groups = GroupMask::from_group(GroupId::IMPLICIT);
        let snapshot = handle.load();
        assert!(snapshot.is_empty());
        assert!(matches!(
            snapshot.evaluate(&domain, groups),
            Verdict::Allowed { .. }
        ));
    }
}
