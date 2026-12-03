//! One fetch per zone, shared by every validation waiting for that zone's material.
//!
//! The fetch belongs to a detached task, not to the validation that started it: a client
//! that gives up neither strands the others nor wastes what was fetched. Each waiter gives
//! up under its own request's deadline, which bounds its whole validation.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};

use styx_dnssec::{ChainSourceError, ZoneCutMaterial};
use styx_proto::Name;
use tokio::sync::{watch, Semaphore};

/// How many fetches run at once. A client that resets its stream frees its query slot while
/// the fetch it started goes on, so the query budget does not bound them.
const MAX_FLIGHTS: usize = 512;

/// What fetching one zone's material ended with.
pub type Fetched = Result<ZoneCutMaterial, ChainSourceError>;

type Pending = Mutex<HashMap<Name, watch::Receiver<Option<Fetched>>>>;

/// The fetches in flight, by zone.
#[derive(Debug)]
pub struct ZoneFlights {
    pending: Arc<Pending>,
    slots: Arc<Semaphore>,
}

impl Default for ZoneFlights {
    fn default() -> Self {
        Self::with_capacity(MAX_FLIGHTS)
    }
}

impl ZoneFlights {
    /// No fetch in flight, and at most `capacity` at once.
    fn with_capacity(capacity: usize) -> Self {
        Self {
            pending: Arc::default(),
            slots: Arc::new(Semaphore::new(capacity)),
        }
    }

    /// Joins the fetch in flight for `zone`, or hands `fetch()` to a task and awaits that.
    ///
    /// The entry goes before the result is published, so `fetch` must have stored the
    /// result wherever a later caller looks first. With every slot taken, a zone not in
    /// flight is unavailable at once, and nothing remembers it as failed.
    pub async fn join_or_lead<F, Fut>(&self, zone: &Name, fetch: F) -> Fetched
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Fetched> + Send + 'static,
    {
        let Some(mut receiver) = self.receiver(zone, fetch) else {
            return Err(ChainSourceError::Unavailable(zone.clone()));
        };
        let published = receiver.wait_for(Option::is_some).await;
        match published.as_deref() {
            Ok(Some(fetched)) => fetched.clone(),
            Ok(None) | Err(_) => Err(ChainSourceError::Unavailable(zone.clone())),
        }
    }

    fn receiver<F, Fut>(&self, zone: &Name, fetch: F) -> Option<watch::Receiver<Option<Fetched>>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Fetched> + Send + 'static,
    {
        let mut pending = lock(&self.pending);
        if let Some(receiver) = pending.get(zone) {
            return Some(receiver.clone());
        }
        let slot = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        let (result, receiver) = watch::channel(None);
        pending.insert(zone.clone(), receiver.clone());
        drop(pending);

        let entry = PendingEntry {
            pending: Arc::clone(&self.pending),
            zone: zone.clone(),
        };
        let fetching = fetch();
        tokio::spawn(async move {
            let fetched = fetching.await;
            drop(entry);
            drop(slot);
            result.send_replace(Some(fetched));
        });
        Some(receiver)
    }
}

/// Removes a fetch's entry when dropped, so it goes even if the task panics.
struct PendingEntry {
    pending: Arc<Pending>,
    zone: Name,
}

impl Drop for PendingEntry {
    fn drop(&mut self) {
        lock(&self.pending).remove(&self.zone);
    }
}

fn lock(pending: &Pending) -> MutexGuard<'_, HashMap<Name, watch::Receiver<Option<Fetched>>>> {
    match pending.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use styx_dnssec::Delegation;
    use tokio::sync::Notify;

    use super::*;
    use crate::dnssec::test_zone::name;

    fn not_a_cut(zone: &Name) -> Fetched {
        Ok(ZoneCutMaterial::new(zone.clone(), Delegation::NotACut))
    }

    /// Counts itself, then ends once released.
    async fn slow_fetch(zone: Name, fetches: Arc<AtomicUsize>, release: Arc<Notify>) -> Fetched {
        fetches.fetch_add(1, Ordering::SeqCst);
        release.notified().await;
        not_a_cut(&zone)
    }

    #[tokio::test]
    async fn a_waiter_that_gives_up_does_not_stop_the_fetch_the_others_share() {
        let flights = ZoneFlights::default();
        let zone = name("com.");
        let fetches = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let fetch = || slow_fetch(zone.clone(), Arc::clone(&fetches), Arc::clone(&release));

        let impatient = flights.join_or_lead(&zone, fetch);
        assert!(tokio::time::timeout(Duration::from_millis(20), impatient)
            .await
            .is_err());
        release.notify_one();
        let patient =
            tokio::time::timeout(Duration::from_secs(5), flights.join_or_lead(&zone, fetch)).await;

        assert_eq!(patient, Ok(not_a_cut(&zone)));
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert!(lock(&flights.pending).is_empty());
    }

    #[tokio::test]
    async fn a_fetch_that_panics_leaves_the_zone_unavailable_and_free_to_retry() {
        let flights = ZoneFlights::default();
        let zone = name("com.");

        let panicked = flights
            .join_or_lead(&zone, || async { panic!("fetch bug") })
            .await;
        let retried = flights
            .join_or_lead(&zone, || std::future::ready(not_a_cut(&name("com."))))
            .await;

        assert_eq!(panicked, Err(ChainSourceError::Unavailable(name("com."))));
        assert_eq!(retried, not_a_cut(&zone));
    }

    /// Clients that come and go must not pile up detached fetches.
    #[tokio::test]
    async fn fetches_past_the_bound_are_refused_until_a_slot_is_free() {
        let flights = ZoneFlights::with_capacity(1);
        let (com, org) = (name("com."), name("org."));
        let fetches = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let abandoned = flights.join_or_lead(&com, || {
            slow_fetch(com.clone(), Arc::clone(&fetches), Arc::clone(&release))
        });
        assert!(tokio::time::timeout(Duration::from_millis(20), abandoned)
            .await
            .is_err());

        let refused = flights
            .join_or_lead(&org, || std::future::ready(not_a_cut(&name("org."))))
            .await;
        release.notify_one();
        let joined = flights
            .join_or_lead(&com, || std::future::ready(not_a_cut(&name("com."))))
            .await;
        let admitted = flights
            .join_or_lead(&org, || std::future::ready(not_a_cut(&name("org."))))
            .await;

        assert_eq!(refused, Err(ChainSourceError::Unavailable(org.clone())));
        assert_eq!(joined, not_a_cut(&com));
        assert_eq!(admitted, not_a_cut(&org));
    }
}
