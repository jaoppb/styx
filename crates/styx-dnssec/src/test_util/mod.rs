//! Signed-zone fixtures for tests, behind the `test-support` feature.
//!
//! Every key is a fresh Ed25519 key, and every signature uses one fixed validity window, so a
//! test moves an injected clock rather than waiting on the calendar.

pub mod nsec3_chain;
mod records;
mod zone_key;

use std::fmt::Debug;

pub use records::{
    a_record, bitmap, clock, clock_at, name, nsec, record, EXPIRATION, INCEPTION, NOW,
};
pub use zone_key::ZoneKey;

/// The fixture `result` holds. A test that asks for an impossible one must stop there.
#[allow(
    clippy::expect_used,
    reason = "test code, but outside `#[test]`, where clippy's allowance for tests stops"
)]
fn valid<T, E: Debug>(result: Result<T, E>) -> T {
    result.expect("a valid fixture")
}
