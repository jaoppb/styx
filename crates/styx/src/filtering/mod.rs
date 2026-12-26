//! Filtering wiring in the composition root: connects `[filtering]` config, the in-memory
//! store, pool-backed host resolution, reload service, boot recovery worker, and pipeline
//! policy adapter.

pub mod policy;
pub mod resolver;
pub mod store;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use styx_core::{SystemClock, SystemSleeper};
use styx_filtering::{
    BootRecoveryWorker, FileAdlistFetcher, FilteringConfig, HttpAdlistFetcher, IngestService,
    MatcherHandle, RandomJitter, ReloadService, ScheduledRefreshWorker, SourceAdlistFetcher,
};

use crate::pools::Pools;

pub use policy::StyxFilterPolicy;
pub use resolver::PoolHostResolver;
pub use store::InMemoryFilteringStore;

/// Concrete boot recovery worker wired in the `styx` binary.
pub type FilteringWorker = BootRecoveryWorker<
    SourceAdlistFetcher<PoolHostResolver>,
    InMemoryFilteringStore,
    InMemoryFilteringStore,
    Arc<SystemClock>,
    SystemSleeper,
>;

/// Concrete scheduled refresh worker wired in the `styx` binary.
pub type FilteringRefreshWorker = ScheduledRefreshWorker<
    SourceAdlistFetcher<PoolHostResolver>,
    InMemoryFilteringStore,
    InMemoryFilteringStore,
    Arc<SystemClock>,
    SystemSleeper,
    RandomJitter,
>;

/// Background filtering tasks spawned after startup.
pub struct FilteringWorkers {
    /// Boot ingest and exponential-backoff recovery worker.
    pub recovery: FilteringWorker,
    /// Periodic refresh worker, present when lists are configured and `adlist_refresh_hours > 0`.
    pub refresh: Option<FilteringRefreshWorker>,
}

/// Output of [`prepare`]: the policy ready for the pipeline and the background filtering
/// workers.
pub struct PreparedFiltering {
    /// Policy adapter evaluating queries against the active matcher snapshot.
    pub policy: StyxFilterPolicy,
    /// Boot recovery and optional scheduled refresh workers.
    pub workers: FilteringWorkers,
}

/// Wires `[filtering]` and publishes manual rules immediately with no network I/O
/// (ADR 0033 Boot Phase 1).
pub async fn prepare(
    config: &FilteringConfig,
    pools: Pools,
    clock: Arc<SystemClock>,
    sleeper: Arc<SystemSleeper>,
    query_timeout: Duration,
) -> anyhow::Result<PreparedFiltering> {
    let store = InMemoryFilteringStore::from_config(config);
    let handle = Arc::new(MatcherHandle::empty());
    let host_resolver = PoolHostResolver::new(pools, Arc::clone(&clock), query_timeout);
    let http_fetcher = HttpAdlistFetcher::new(host_resolver, config.fetch_timeout())
        .context("failed to initialize filtering HTTP client")?;
    let file_fetcher = FileAdlistFetcher::new(config.fetch_timeout());
    let fetcher = SourceAdlistFetcher::new(file_fetcher, http_fetcher);
    let ingest = IngestService::new(
        fetcher,
        store.clone(),
        store,
        clock,
        config.sanity_checks(),
        config.max_list_bytes(),
    );
    let reload = Arc::new(ReloadService::new(
        Arc::clone(&handle),
        ingest,
        config.max_total_domains(),
    ));
    reload
        .publish_initial()
        .await
        .context("failed to publish initial filtering rules")?;

    let refresh = scheduled_refresh_interval(config).map(|interval| {
        ScheduledRefreshWorker::new(
            Arc::clone(&reload),
            Arc::clone(&sleeper),
            interval,
            RandomJitter,
        )
    });
    let recovery = BootRecoveryWorker::new(reload, sleeper);
    Ok(PreparedFiltering {
        policy: StyxFilterPolicy::new(handle),
        workers: FilteringWorkers { recovery, refresh },
    })
}

fn scheduled_refresh_interval(config: &FilteringConfig) -> Option<Duration> {
    if config.lists().is_empty() {
        return None;
    }
    config.refresh_interval()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_refresh_interval_when_lists_are_empty() {
        let config = FilteringConfig::from_toml_str(
            "[filtering]\nadlist_refresh_hours = 24\nallow = [\"example.com\"]",
        )
        .expect("valid filtering config")
        .expect("filtering section present");
        assert_eq!(scheduled_refresh_interval(&config), None);
    }

    #[test]
    fn refresh_interval_enabled_when_lists_are_configured() {
        let config = FilteringConfig::from_toml_str(
            "[filtering]\nlists = [\"https://example.com/list.txt\"]\nadlist_refresh_hours = 12",
        )
        .expect("valid filtering config")
        .expect("filtering section present");
        assert_eq!(
            scheduled_refresh_interval(&config),
            Some(Duration::from_secs(43_200))
        );
    }

    #[test]
    fn no_refresh_interval_when_refresh_hours_is_zero() {
        let config = FilteringConfig::from_toml_str(
            "[filtering]\nlists = [\"https://example.com/list.txt\"]\nadlist_refresh_hours = 0",
        )
        .expect("valid filtering config")
        .expect("filtering section present");
        assert_eq!(scheduled_refresh_interval(&config), None);
    }
}
