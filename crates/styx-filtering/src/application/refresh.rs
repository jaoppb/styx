//! Scheduled background adlist refresh with subtractive jitter.

use std::sync::Arc;
use std::time::Duration;

use styx_core::{Clock, Sleeper};
use tokio_util::sync::CancellationToken;

use crate::application::reload::{ReloadService, ReloadTrigger};
use crate::domain::ports::{AdlistFetcher, IngestJournal, RuleStore};

/// Upper bound on subtractive jitter applied to a scheduled refresh interval (15 minutes).
pub const MAX_REFRESH_JITTER: Duration = Duration::from_secs(900);

/// Divisor yielding 5% of an interval (`1 / 20`).
const JITTER_DIVISOR: u32 = 20;

/// Source of subtractive jitter for [`ScheduledRefreshWorker`].
pub trait Jitter: Send + Sync {
    /// Returns a jitter duration in `0..=max`.
    fn sample(&self, max: Duration) -> Duration;
}

/// Random jitter backed by [`rand::random_range`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RandomJitter;

impl Jitter for RandomJitter {
    fn sample(&self, max: Duration) -> Duration {
        let max_nanos = u64::try_from(max.as_nanos()).unwrap_or(u64::MAX);
        if max_nanos == 0 {
            return Duration::ZERO;
        }
        Duration::from_nanos(rand::random_range(0..=max_nanos))
    }
}

/// Returns the maximum subtractive jitter for `interval`: 5% capped at [`MAX_REFRESH_JITTER`].
#[must_use]
pub fn max_jitter(interval: Duration) -> Duration {
    interval
        .checked_div(JITTER_DIVISOR)
        .unwrap_or(Duration::ZERO)
        .min(MAX_REFRESH_JITTER)
}

/// Returns `interval` minus a jitter sample bounded by [`max_jitter`].
///
/// The result always lies in `[interval - max_jitter(interval), interval]`.
#[must_use]
pub fn jittered_interval<J: Jitter>(interval: Duration, jitter: &J) -> Duration {
    let cap = max_jitter(interval);
    let offset = jitter.sample(cap).min(cap);
    interval.saturating_sub(offset)
}

/// Periodically triggers [`ReloadService::try_reload`] with [`ReloadTrigger::Scheduled`].
///
/// Each cycle sleeps for [`jittered_interval`] via the injected [`Sleeper`], then attempts a
/// non-overlapping reload. If another reload is already in flight, the tick is skipped.
pub struct ScheduledRefreshWorker<F, S, J, C, Sl, Jit = RandomJitter> {
    reload: Arc<ReloadService<F, S, J, C>>,
    sleeper: Arc<Sl>,
    interval: Duration,
    jitter: Jit,
}

impl<F, S, J, C, Sl, Jit> ScheduledRefreshWorker<F, S, J, C, Sl, Jit>
where
    F: AdlistFetcher,
    S: RuleStore,
    J: IngestJournal,
    C: Clock,
    Sl: Sleeper,
    Jit: Jitter,
{
    /// Creates a worker driving `reload` at `interval` using `sleeper` and `jitter`.
    #[must_use]
    pub const fn new(
        reload: Arc<ReloadService<F, S, J, C>>,
        sleeper: Arc<Sl>,
        interval: Duration,
        jitter: Jit,
    ) -> Self {
        Self {
            reload,
            sleeper,
            interval,
            jitter,
        }
    }

    /// Runs scheduled refreshes until `shutdown` is cancelled.
    ///
    /// Returns immediately when `interval` is zero so callers can never spin in a hot loop.
    pub async fn run(self, shutdown: CancellationToken) {
        if self.interval.is_zero() {
            return;
        }
        loop {
            let delay = jittered_interval(self.interval, &self.jitter);
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = self.sleeper.sleep(delay) => {}
            }
            let result = tokio::select! {
                () = shutdown.cancelled() => return,
                result = self.reload.try_reload(ReloadTrigger::Scheduled) => result,
            };
            if let Err(error) = result {
                tracing::error!(%error, "scheduled filtering refresh failed");
            }
        }
    }
}

#[cfg(test)]
mod tests;
