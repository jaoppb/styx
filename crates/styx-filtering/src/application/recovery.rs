//! Boot ingest and exponential-backoff recovery for lists with no good copy yet.

use std::sync::Arc;
use std::time::Duration;

use styx_core::{Clock, Sleeper};
use tokio_util::sync::CancellationToken;

use crate::application::reload::{ReloadService, ReloadTrigger};
use crate::domain::ports::{AdlistFetcher, IngestJournal, RuleStore};

/// First retry delay after a list fails to obtain a good copy at boot.
pub const INITIAL_RETRY_DELAY: Duration = Duration::from_secs(30);

/// Upper bound on the retry delay between boot recovery attempts.
pub const MAX_RETRY_DELAY: Duration = Duration::from_secs(1800);

/// Doubles `current`, capped at [`MAX_RETRY_DELAY`].
#[must_use]
pub fn next_retry_delay(current: Duration) -> Duration {
    current.saturating_mul(2).min(MAX_RETRY_DELAY)
}

/// Runs the boot ingest and then retries only lists left without a good copy, backing off
/// exponentially from [`INITIAL_RETRY_DELAY`] up to [`MAX_RETRY_DELAY`].
pub struct BootRecoveryWorker<F, S, J, C, Sl> {
    reload: Arc<ReloadService<F, S, J, C>>,
    sleeper: Arc<Sl>,
}

impl<F, S, J, C, Sl> BootRecoveryWorker<F, S, J, C, Sl>
where
    F: AdlistFetcher,
    S: RuleStore,
    J: IngestJournal,
    C: Clock,
    Sl: Sleeper,
{
    /// Creates a worker driving `reload` with delays measured by `sleeper`.
    #[must_use]
    pub const fn new(reload: Arc<ReloadService<F, S, J, C>>, sleeper: Arc<Sl>) -> Self {
        Self { reload, sleeper }
    }

    /// Runs the boot reload and retries missing lists until every list has a good copy or
    /// `shutdown` is cancelled.
    pub async fn run(self, shutdown: CancellationToken) {
        let needs_recovery = match tokio::select! {
            () = shutdown.cancelled() => return,
            result = self.reload.reload(ReloadTrigger::Boot) => result,
        } {
            Ok(report) => report.lists_with_good_copy < report.configured_lists,
            Err(error) => {
                tracing::error!(%error, "boot filtering reload failed; scheduling recovery retries");
                true
            }
        };

        if !needs_recovery {
            return;
        }

        let mut delay = INITIAL_RETRY_DELAY;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = self.sleeper.sleep(delay) => {}
            }
            let retry = tokio::select! {
                () = shutdown.cancelled() => return,
                result = self.reload.retry_missing() => result,
            };
            match retry {
                Ok(None) => return,
                Ok(Some(report)) if report.lists_with_good_copy >= report.configured_lists => {
                    return;
                }
                Ok(Some(_)) => {}
                Err(error) => {
                    tracing::error!(%error, "filtering recovery retry failed");
                }
            }
            delay = next_retry_delay(delay);
        }
    }
}

#[cfg(test)]
mod tests;
