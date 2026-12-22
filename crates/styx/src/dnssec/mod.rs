//! DNSSEC validation on the resolution path: the composition root is the one place that
//! names `styx-dnssec`, `styx-recursion` and `styx-resolution` together.
//!
//! The recursor pushes the DS RRsets its referrals carried into [`PushedReferrals`]; the
//! cache stage hands every answer from the main pool to [`DnssecValidator`], whose chain
//! source asks that pool for whatever was not pushed.

#[cfg(test)]
mod acceptance_tests;
mod expiring_map;
mod lifetime;
mod material_cache;
mod material_size;
mod pull;
mod pushed;
#[cfg(test)]
mod recursor_acceptance_tests;
mod signed_rrset;
#[cfg(test)]
pub mod test_log;
#[cfg(test)]
mod test_support;
#[cfg(test)]
pub mod test_zone;
mod throttled_warning;
mod validator;
mod verdict_warning;
mod zone_flights;

use std::sync::Arc;
use std::time::Duration;

use styx_core::{Clock, SystemClock, Upstream};
use styx_dnssec::{PinnedRootAnchor, TrustAnchorSource, TrustAnchors, ValidationPolicy};
use styx_resolution::{ConfiguredStrategy, SelectionStrategy, UpstreamPool};

pub use pull::PoolChainSource;
pub use pushed::{PushedReferrals, ReferralSink};
pub use validator::DnssecValidator;

use crate::pools::ConcretePool;
use crate::upstream::PoolUpstream;

/// The validator as wired in production.
pub type ProductionValidator = DnssecValidator<ConfiguredStrategy, PoolUpstream, SystemClock>;

/// Builds the validator over the pinned IANA root anchors and the default policy, whose
/// failure mode stays `WarnOnly` until the differential run against `unbound` has been read
/// (Phase 06, 6d.8 and 6d.9). Chain material comes from `pushed` first, then from `pool`.
pub fn production_validator(
    pool: Arc<ConcretePool>,
    pushed: Arc<PushedReferrals<SystemClock>>,
    clock: &Arc<SystemClock>,
    query_timeout: Duration,
) -> ProductionValidator {
    let anchors = PinnedRootAnchor::new().anchors();
    let policy = ValidationPolicy::default();
    tracing::info!(failure_mode = ?policy.failure_mode, "DNSSEC validation enabled");
    validator_over(pool, pushed, clock, query_timeout, anchors, policy)
}

/// The validator that judges under `policy` against `anchors`, with chain material from
/// `pushed` first and then from `pool`, each query to which gets `query_timeout`.
pub fn validator_over<S, U, C>(
    pool: Arc<UpstreamPool<S, U, C>>,
    pushed: Arc<PushedReferrals<C>>,
    clock: &Arc<C>,
    query_timeout: Duration,
    anchors: TrustAnchors,
    policy: ValidationPolicy,
) -> DnssecValidator<S, U, C>
where
    S: SelectionStrategy + 'static,
    U: Upstream + Clone + 'static,
    C: Clock,
{
    let source = PoolChainSource::new(
        pool,
        pushed,
        Arc::clone(clock),
        query_timeout,
        &anchors,
        policy.nsec3_max_iterations,
    );
    DnssecValidator::new(Arc::clone(clock), policy, anchors, source)
}
