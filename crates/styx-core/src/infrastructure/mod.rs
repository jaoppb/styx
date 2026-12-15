//! Infrastructure layer: adapters implementing domain ports.

pub mod clock;
pub mod single_flight;
pub mod sleeper;

pub use clock::SystemClock;
pub use single_flight::{FlightError, FlightOutcome, FlightRole, SingleFlight};
pub use sleeper::SystemSleeper;
