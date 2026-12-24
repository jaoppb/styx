//! One fetch per zone, shared by every validation waiting for that zone's material that takes
//! DS RRsets of the same origins.
//!
//! Built on [`styx_core::SingleFlight`] with a concurrency cap: a client that gives up
//! neither strands other waiters nor wastes what was fetched, and detached fetches cannot
//! grow unbounded.

use std::future::Future;
use std::sync::Arc;

use styx_core::{Clock, FlightError, SingleFlight};
use styx_dnssec::ChainSourceError;
use styx_proto::Name;

use crate::dnssec::material_cache::{AcceptedDs, Fetched};
use crate::dnssec::throttled_warning::ThrottledWarning;

/// How many fetches run at once. A client that resets its stream frees its query slot while
/// the fetch it started goes on, so the query budget does not bound them.
const MAX_FLIGHTS: usize = 512;

/// What tells one fetch from another. A validation that takes no pushed DS must not be handed
/// the result of a fetch that may have used one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlightKey {
    zone: Name,
    accepted: AcceptedDs,
}

/// The fetches in flight, by zone and accepted DS RRsets.
#[derive(Debug)]
pub struct ZoneFlights<C> {
    flights: SingleFlight<FlightKey, Fetched>,
    capacity: usize,
    saturated: Arc<ThrottledWarning<C>>,
}

impl<C: Clock> ZoneFlights<C> {
    /// No fetch in flight. `clock` spaces the warning about refused ones.
    #[must_use]
    pub fn new(clock: Arc<C>) -> Self {
        Self::with_capacity(clock, MAX_FLIGHTS)
    }

    /// [`new`](Self::new), with at most `capacity` fetches at once.
    pub(super) fn with_capacity(clock: Arc<C>, capacity: usize) -> Self {
        Self {
            flights: SingleFlight::with_capacity(capacity),
            capacity,
            saturated: ThrottledWarning::new(clock),
        }
    }

    /// Joins the fetch in flight for `zone` that takes the same `accepted` DS RRsets, or hands
    /// `fetch()` to a task and awaits that.
    ///
    /// The entry goes before the result is published, so `fetch` must have stored the
    /// result wherever a later caller looks first. With every slot taken, a zone not in
    /// flight is unavailable at once, and nothing remembers it as failed.
    pub async fn join_or_lead<F, Fut>(&self, zone: &Name, accepted: AcceptedDs, fetch: F) -> Fetched
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Fetched> + Send + 'static,
    {
        let key = FlightKey {
            zone: zone.clone(),
            accepted,
        };
        match self.flights.join_or_lead(key, fetch).await {
            Ok(outcome) => return outcome.value,
            Err(FlightError::Saturated) => self.warn_saturated(),
            Err(FlightError::Interrupted { .. } | FlightError::TimedOut { .. }) => {
                tracing::error!("a chain material fetch ended without a result");
            }
        }
        Err(ChainSourceError::Unavailable(zone.clone()))
    }

    fn warn_saturated(&self) {
        let capacity = self.capacity;
        self.saturated.record(
            |suppressed| {
                tracing::warn!(
                    capacity,
                    suppressed,
                    "chain material fetch refused: too many in flight"
                );
            },
            move |suppressed| {
                tracing::warn!(
                    capacity,
                    suppressed,
                    "more chain material fetches refused: too many in flight"
                );
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use styx_core::test_util::TestClock;
    use styx_dnssec::Delegation;

    use super::*;
    use crate::dnssec::material_cache::SourcedMaterial;
    use crate::dnssec::test_log;
    use crate::dnssec::test_zone::{clock, name};

    fn flights(capacity: usize) -> ZoneFlights<TestClock> {
        test_log::install();
        ZoneFlights::with_capacity(Arc::new(clock()), capacity)
    }

    fn not_a_cut(zone: &Name) -> Fetched {
        Ok(SourcedMaterial::pulled(zone, Delegation::NotACut))
    }

    #[tokio::test]
    async fn a_fetch_that_panics_leaves_the_zone_unavailable_and_an_error_logged() {
        let flights = flights(1);
        let zone = name("panics.example.");

        let panicked = flights
            .join_or_lead(&zone, AcceptedDs::PushedOrPulled, || async {
                panic!("fetch bug")
            })
            .await;
        let retried = flights
            .join_or_lead(&zone, AcceptedDs::PushedOrPulled, || {
                std::future::ready(not_a_cut(&zone))
            })
            .await;

        assert_eq!(panicked, Err(ChainSourceError::Unavailable(zone.clone())));
        assert_eq!(retried, not_a_cut(&zone));
        let logged = test_log::logged();
        assert!(
            logged.contains("ERROR") && logged.contains("ended without a result"),
            "{logged}"
        );
        assert!(!logged.contains("panics.example"), "{logged}");
    }

    /// The zones refused follow from what clients ask: they are counted, not named.
    #[tokio::test]
    async fn refused_fetches_are_unavailable_and_warned_about_once_per_interval() {
        let flights = flights(1);
        let held = name("held.example.");
        let abandoned =
            flights.join_or_lead(&held, AcceptedDs::PushedOrPulled, std::future::pending);
        assert!(tokio::time::timeout(Duration::from_millis(20), abandoned)
            .await
            .is_err());

        let fetch = || std::future::ready(not_a_cut(&name(".")));
        for index in 0..5 {
            let zone = name(&format!("n{index}.refused.example."));
            let refused = flights
                .join_or_lead(&zone, AcceptedDs::PushedOrPulled, fetch)
                .await;
            assert_eq!(refused, Err(ChainSourceError::Unavailable(zone)));
        }

        let logged = test_log::logged();
        assert_eq!(logged.matches("too many in flight").count(), 1, "{logged}");
        assert!(logged.contains("capacity=1"), "{logged}");
        assert!(!logged.contains("refused.example"), "{logged}");
    }
}
