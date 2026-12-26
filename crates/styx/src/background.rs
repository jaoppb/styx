//! Long-running background tasks sharing one cancellation token.

use anyhow::Context;
use styx_core::{SystemClock, SystemSleeper};
use styx_resolution::{CacheStatsLogger, ConfiguredStrategy, ProbeScheduler, ShardedAnswerCache};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::filtering::FilteringWorker;
use crate::upstream::PoolUpstream;

type ConcreteCache = ShardedAnswerCache<SystemClock>;

/// The tasks that run beside the listeners, sharing one shutdown token.
pub struct BackgroundTasks {
    shutdown: CancellationToken,
    probe_schedulers: Vec<JoinHandle<()>>,
    cache_stats: JoinHandle<()>,
    filtering_recovery: Option<JoinHandle<()>>,
}

impl BackgroundTasks {
    /// Starts one probe scheduler per pool, the cache stats logger, and (when filtering is
    /// configured) the boot recovery worker.
    pub fn spawn(
        schedulers: Vec<ProbeScheduler<ConfiguredStrategy, PoolUpstream, SystemClock>>,
        stats_logger: CacheStatsLogger<ConcreteCache, SystemSleeper>,
        filtering_worker: Option<FilteringWorker>,
    ) -> Self {
        let shutdown = CancellationToken::new();
        Self {
            probe_schedulers: schedulers
                .into_iter()
                .map(|scheduler| tokio::spawn(scheduler.run(shutdown.clone())))
                .collect(),
            cache_stats: tokio::spawn(stats_logger.run(shutdown.clone())),
            filtering_recovery: filtering_worker
                .map(|worker| tokio::spawn(worker.run(shutdown.clone()))),
            shutdown,
        }
    }

    /// Cancels every task and waits for all of them, even when one of them failed.
    pub async fn stop(self) -> anyhow::Result<()> {
        self.shutdown.cancel();
        let mut probe_schedulers = Vec::with_capacity(self.probe_schedulers.len());
        for probe_scheduler in self.probe_schedulers {
            probe_schedulers.push(probe_scheduler.await);
        }
        let cache_stats = self.cache_stats.await;
        let filtering_recovery = match self.filtering_recovery {
            Some(task) => Some(task.await),
            None => None,
        };
        for probe_scheduler in probe_schedulers {
            probe_scheduler.context("probe scheduler task failed")?;
        }
        cache_stats.context("cache stats logger task failed")?;
        if let Some(result) = filtering_recovery {
            result.context("filtering boot recovery task failed")?;
        }
        Ok(())
    }
}
