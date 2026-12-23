//! Sharing one outbound exchange among concurrent descents that would send the
//! identical question to the identical server.
//!
//! Built on [`styx_core::SingleFlight`]: the leader hands the exchange to a detached task
//! so a cancelled caller neither strands followers nor leaks an entry, and each caller
//! waits under its own deadline.

use std::future::Future;
use std::io::ErrorKind;
use std::time::Instant;

use styx_core::{FlightError, FlightOutcome, SingleFlight};
use styx_proto::Question;

pub use styx_core::FlightRole;

use crate::domain::ports::{TransportError, TransportFailure, TransportReply};
use crate::domain::topology::NameserverAddr;

/// One exchange's identity: the server and the question exactly as sent.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OutboundKey {
    /// The nameserver asked.
    pub server: NameserverAddr,
    /// The question as it went on the wire, minimised or full.
    pub as_sent: Question,
}

/// How one exchange ended.
pub type Outcome = Result<TransportReply, TransportFailure>;

/// The map of outbound exchanges in flight.
#[derive(Debug, Default)]
pub struct InFlight {
    flights: SingleFlight<OutboundKey, Outcome>,
}

impl InFlight {
    /// An empty map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `send` for `key`, or awaits the identical exchange already in flight,
    /// for at most until `deadline`; past it the outcome is this caller's own timeout.
    ///
    /// `send` runs only for the leader, and its future must not borrow from the
    /// caller: it outlives the caller if the caller is cancelled.
    pub async fn exchange<F, Fut>(
        &self,
        key: OutboundKey,
        deadline: Instant,
        send: F,
    ) -> FlightOutcome<Outcome>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Outcome> + Send + 'static,
    {
        let (error, role) = match self.flights.join_or_lead_until(key, deadline, send).await {
            Ok(shared) => return shared,
            Err(FlightError::TimedOut { role }) => (TransportError::Timeout, role),
            Err(FlightError::Interrupted { role }) => {
                (TransportError::Unreachable(ErrorKind::Interrupted), role)
            }
            // Unreachable: `flights` is built without a capacity.
            Err(FlightError::Saturated) => (
                TransportError::Unreachable(ErrorKind::Interrupted),
                FlightRole::Leader,
            ),
        };
        FlightOutcome {
            value: Err(failure(error)),
            role,
        }
    }

    /// Exchanges currently in flight.
    #[must_use]
    pub fn len(&self) -> usize {
        self.flights.len()
    }

    /// Whether nothing is in flight.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.flights.is_empty()
    }
}

/// A failure that cost the caller one exchange: it was charged for the send.
const fn failure(error: TransportError) -> TransportFailure {
    TransportFailure {
        error,
        wire_exchanges: 1,
    }
}

#[cfg(test)]
#[path = "single_flight_tests.rs"]
mod tests;
