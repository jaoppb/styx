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
    MatcherHandle, ReloadService, SourceAdlistFetcher,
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

/// Output of [`prepare`]: the policy ready for the pipeline and the background boot
/// recovery worker.
pub struct PreparedFiltering {
    /// Policy adapter evaluating queries against the active matcher snapshot.
    pub policy: StyxFilterPolicy,
    /// Boot ingest and exponential-backoff recovery worker.
    pub worker: FilteringWorker,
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

    let worker = BootRecoveryWorker::new(reload, sleeper);
    Ok(PreparedFiltering {
        policy: StyxFilterPolicy::new(handle),
        worker,
    })
}
