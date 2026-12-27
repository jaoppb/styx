//! Sharded single-flight deduplication for concurrent cache misses.
//!
//! Built on [`styx_core::SingleFlight`], keeping the same per-shard `RandomState` hashing
//! shape as the answer cache without reaching into `infrastructure`.

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hash};
use std::num::NonZeroU64;
use std::time::Duration;

use styx_core::{FlightError, FlightOutcome, SingleFlight, UpstreamId};
use styx_proto::{Message, Question};
use tracing::instrument::WithSubscriber;

use crate::application::verdict::{Caching, NotCached};
use crate::domain::answer::{ResolutionOutcome, ResolutionResponse, ResolvedSource};
use crate::domain::error::PipelineError;
use crate::domain::security_status::SecurityStatus;

/// Outcome of a coalesced upstream resolution, before any caller's `CD` bit is applied.
pub(crate) type SharedResult = Result<SharedAnswer, PipelineError>;

/// An upstream answer shared across all callers coalesced onto one cache key.
///
/// Validation has already run inside the detached task. `Refuse` verdicts keep the
/// un-mutated upstream message so each caller enforces its own `checking_disabled` bit
/// (RFC 4035 §3.2.2) without leaking a refused answer to a `CD=0` caller.
#[derive(Debug, Clone)]
pub(crate) struct SharedAnswer {
    pub(crate) answered_by: UpstreamId,
    pub(crate) source: ResolvedSource,
    pub(crate) status: SecurityStatus,
    pub(crate) outcome: SharedOutcome,
}

/// Whether the validator admitted or refused the shared answer.
#[derive(Debug, Clone)]
pub(crate) enum SharedOutcome {
    /// Validator refused the answer; nothing was admitted to cache.
    Refused { message: Message },
    /// Validator admitted the answer; cache admission already ran when `Allowed`.
    Admitted { message: Message, caching: Caching },
}

impl SharedOutcome {
    /// Turns the shared outcome into one caller's validated parts, enforcing `checking_disabled`.
    pub(crate) fn into_validated(
        self,
        source: ResolvedSource,
        status: SecurityStatus,
        checking_disabled: bool,
    ) -> Result<(Message, ResolvedSource, Caching), PipelineError> {
        match self {
            Self::Admitted { message, caching } => Ok((message, source, caching)),
            Self::Refused { .. } if !checking_disabled => {
                Err(PipelineError::ValidationFailed(status))
            }
            Self::Refused { mut message } => {
                message.header.authentic_data = false;
                Ok((
                    message,
                    source,
                    Caching::Forbidden(NotCached::RefusedVerdict),
                ))
            }
        }
    }
}

impl SharedAnswer {
    /// Builds a [`ResolutionResponse`] from the caller's validated parts.
    pub(crate) fn response(
        message: Message,
        source: ResolvedSource,
        caching: Caching,
    ) -> ResolutionResponse {
        let outcome = ResolutionOutcome::Resolved {
            source,
            rcode: message.header.rcode,
            cacheable: caching == Caching::Allowed,
            authentic_data: message.header.authentic_data,
        };
        ResolutionResponse::new(message, outcome)
    }
}

/// Sharded map of in-flight [`SingleFlight`] tasks, avoiding a single global lock.
pub(crate) struct ShardedFlights<K, V, H = RandomState> {
    shards: Vec<SingleFlight<K, V>>,
    hasher: H,
}

impl<K, V> ShardedFlights<K, V> {
    /// Builds `shard_count` empty shards (at least one) with a per-instance random hasher.
    pub(crate) fn new(shard_count: usize) -> Self {
        let count = shard_count.max(1);
        let shards = (0..count).map(|_| SingleFlight::new()).collect();
        Self {
            shards,
            hasher: RandomState::new(),
        }
    }
}

/// Failure joining or awaiting a sharded in-flight task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum JoinError {
    #[error("query deadline exceeded")]
    TimedOut,
    #[error("in-flight resolution interrupted")]
    Interrupted,
    #[error("in-flight capacity reached")]
    Saturated,
}

impl From<FlightError> for JoinError {
    fn from(error: FlightError) -> Self {
        match error {
            FlightError::TimedOut { .. } => Self::TimedOut,
            FlightError::Interrupted { .. } => Self::Interrupted,
            FlightError::Saturated => Self::Saturated,
        }
    }
}

impl<K, V, H> ShardedFlights<K, V, H>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
    H: BuildHasher,
{
    /// Joins an in-flight task for `key` or spawns `work` in a detached task bounded by
    /// `timeout`. The caller stops waiting once `timeout` elapses, without cancelling the
    /// detached task for other waiters.
    ///
    /// Uses relative `Duration` timeouts (not `Instant::from_std`) so deadlines derived
    /// from an injected `TestClock` expire on schedule even when that clock is advanced.
    pub(crate) async fn join_or_lead_for<F, Fut>(
        &self,
        key: K,
        timeout: Duration,
        work: F,
    ) -> Result<FlightOutcome<V>, JoinError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = V> + Send + 'static,
    {
        let Some(shard) = self.shard(&key) else {
            return Err(JoinError::Interrupted);
        };
        let task = move || work().with_current_subscriber();
        match tokio::time::timeout(timeout, shard.join_or_lead(key, task)).await {
            Ok(result) => result.map_err(JoinError::from),
            Err(_) => Err(JoinError::TimedOut),
        }
    }

    fn shard(&self, key: &K) -> Option<&SingleFlight<K, V>> {
        let hash = self.hasher.hash_one(key);
        let len_u64 = u64::try_from(self.shards.len()).ok()?;
        let non_zero = NonZeroU64::new(len_u64)?;
        let rem = hash.checked_rem(non_zero.get()).unwrap_or(0);
        let idx = usize::try_from(rem).unwrap_or(0);
        self.shards.get(idx)
    }

    /// Total flights currently in progress across all shards.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .fold(0usize, |acc, shard| acc.saturating_add(shard.len()))
    }
}

/// Maps a [`JoinError`] onto a pipeline error (`SERVFAIL`).
pub(crate) fn map_flight_error(error: JoinError) -> PipelineError {
    PipelineError::Internal(error.to_string())
}

/// Context passed into one detached resolution task, independent of any caller's query.
pub(crate) struct FlightContext<A, S, U, C, V> {
    pub(crate) cache: std::sync::Arc<A>,
    pub(crate) pool: std::sync::Arc<crate::application::pool::UpstreamPool<S, U, C>>,
    pub(crate) conditional: std::sync::Arc<
        crate::domain::conditional::ConditionalRoutes<
            std::sync::Arc<crate::application::pool::UpstreamPool<S, U, C>>,
        >,
    >,
    pub(crate) admission: crate::domain::cache::admission::Admission,
    pub(crate) validator: std::sync::Arc<V>,
    pub(crate) clock: std::sync::Arc<C>,
    pub(crate) prefetch: Option<std::sync::Arc<crate::application::prefetch::PrefetchTracker>>,
    pub(crate) question: Question,
    pub(crate) deadline: std::time::Instant,
}
