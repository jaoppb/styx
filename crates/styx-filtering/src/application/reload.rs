//! Compiles adlist copies and manual rules into a [`MatcherSnapshot`] and swaps it in.
//!
//! Snapshot compilation runs on Tokio's blocking pool so DNS worker threads stay responsive.
//! `arc-swap` promotes any in-flight `Guard` to an owned `Arc` during `swap`, so
//! deallocation of the previous snapshot runs on the blocking pool when uncontended; if a
//! query holds a `Guard` across the swap, that query's thread frees the snapshot when the
//! `Guard` drops.

mod report;

use std::sync::Arc;
use std::time::Instant;

use styx_core::Clock;
use thiserror::Error;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::application::handle::MatcherHandle;
use crate::application::ingest::{IngestOutcome, IngestService};
use crate::domain::adlist::{AdlistDefinition, AdlistDomains, AdlistId};
use crate::domain::matcher::{DomainRule, GroupId, GroupMask, MatcherSnapshot, RuleAction};
use crate::domain::ports::{AdlistFetcher, IngestJournal, ManualRules, RuleStore, StoreError};

use report::log_reload_status;
pub use report::{ReloadReport, ReloadTrigger, StaleListSummary};

/// Failure while building or publishing a matcher snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReloadError {
    /// The backing store could not be read or written.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The combined domain count exceeded the configured process ceiling.
    #[error("total domains ({total}) exceeds max_total_domains ({limit})")]
    TooManyTotalDomains {
        /// Combined count of list and manual rules.
        total: usize,
        /// Configured ceiling.
        limit: usize,
    },
    /// Compiling the snapshot on a blocking thread failed or panicked.
    #[error("failed to build filtering matcher snapshot: {reason}")]
    BuildFailed {
        /// Failure description.
        reason: String,
    },
}

struct CollectedInputs {
    configured_lists: usize,
    lists_with_good_copy: usize,
    stale_lists: Vec<StaleListSummary>,
    copies: Vec<Arc<AdlistDomains>>,
    manual: ManualRules,
}

/// Serializes adlist ingestion, snapshot compilation, and atomic publication.
pub struct ReloadService<F, S, J, C> {
    handle: Arc<MatcherHandle>,
    ingest: IngestService<F, S, J, C>,
    max_total_domains: usize,
    rebuild_lock: Mutex<()>,
}

impl<F, S, J, C> ReloadService<F, S, J, C>
where
    F: AdlistFetcher,
    S: RuleStore,
    J: IngestJournal,
    C: Clock,
{
    /// Creates a reload service publishing into `handle` with a combined `max_total_domains`
    /// ceiling.
    #[must_use]
    pub fn new(
        handle: Arc<MatcherHandle>,
        ingest: IngestService<F, S, J, C>,
        max_total_domains: usize,
    ) -> Self {
        Self {
            handle,
            ingest,
            max_total_domains,
            rebuild_lock: Mutex::new(()),
        }
    }

    /// Publishes any manual rules and existing good copies already in the store without
    /// touching the network (ADR 0033 Boot Phase 1).
    ///
    /// Emits no post-boot `error` or `warn` summary logs; those belong to the first reload.
    ///
    /// # Errors
    ///
    /// Returns [`ReloadError`] if the store fails, `max_total_domains` is exceeded, or the
    /// blocking build fails.
    pub async fn publish_initial(&self) -> Result<ReloadReport, ReloadError> {
        let _guard = self.rebuild_lock.lock().await;
        let started = self.ingest.clock().now_monotonic();
        let inputs = self.collect_inputs().await?;
        let domain_rules = self.build_and_publish(inputs.copies, inputs.manual).await?;
        Ok(self.build_report(
            ReloadTrigger::Boot,
            started,
            inputs.configured_lists,
            inputs.lists_with_good_copy,
            inputs.stale_lists,
            domain_rules,
        ))
    }

    /// Returns the active [`MatcherHandle`].
    #[must_use]
    pub const fn handle(&self) -> &Arc<MatcherHandle> {
        &self.handle
    }

    /// Ingests every configured adlist within `max_total_domains`, compiles the new snapshot
    /// off the worker thread, publishes it atomically, and logs the post-reload status.
    ///
    /// Any list whose acceptance would push the combined total past `max_total_domains` is
    /// rejected and marked stale *before* persisting, so the store and active snapshot stay
    /// aligned.
    ///
    /// # Errors
    ///
    /// Returns [`ReloadError`] if the store fails, pre-existing store state already exceeds
    /// `max_total_domains`, or the blocking build fails.
    pub async fn reload(&self, trigger: ReloadTrigger) -> Result<ReloadReport, ReloadError> {
        let _guard = self.rebuild_lock.lock().await;
        self.reload_locked(trigger).await
    }

    /// Runs [`Self::reload`] if no other reload currently holds the lock.
    ///
    /// # Errors
    ///
    /// Propagates errors from the reload attempt when the lock was acquired.
    pub async fn try_reload(
        &self,
        trigger: ReloadTrigger,
    ) -> Result<Option<ReloadReport>, ReloadError> {
        let Ok(_guard) = self.rebuild_lock.try_lock() else {
            tracing::debug!(%trigger, "filtering reload already in progress; skipping");
            return Ok(None);
        };
        self.reload_locked(trigger).await.map(Some)
    }

    /// Retries only the configured adlists that currently have no good copy, respecting
    /// `max_total_domains` before persisting any accepted copy.
    ///
    /// Returns `Ok(None)` when every configured list already has a good copy. Rebuilds and
    /// publishes the snapshot only if at least one missing list recovered, and logs the
    /// post-attempt status either way.
    ///
    /// # Errors
    ///
    /// Returns [`ReloadError`] if the store fails, pre-existing store state exceeds
    /// `max_total_domains`, or the blocking build fails.
    pub async fn retry_missing(&self) -> Result<Option<ReloadReport>, ReloadError> {
        let _guard = self.rebuild_lock.lock().await;
        let started = self.ingest.clock().now_monotonic();
        let missing = self.find_missing_lists().await?;
        if missing.is_empty() {
            return Ok(None);
        }

        let ingested = self
            .ingest
            .ingest_selected_within(&missing, self.max_total_domains)
            .await?;
        let recovered = ingested
            .iter()
            .any(|item| matches!(item.outcome, IngestOutcome::Accepted { .. }));

        let inputs = self.collect_inputs().await?;
        let domain_rules = if recovered {
            self.build_and_publish(inputs.copies, inputs.manual).await?
        } else {
            self.handle.load().rule_count()
        };

        let report = self.build_report(
            ReloadTrigger::Boot,
            started,
            inputs.configured_lists,
            inputs.lists_with_good_copy,
            inputs.stale_lists,
            domain_rules,
        );
        log_reload_status(&report);
        Ok(Some(report))
    }

    async fn reload_locked(&self, trigger: ReloadTrigger) -> Result<ReloadReport, ReloadError> {
        let started = self.ingest.clock().now_monotonic();
        self.ingest
            .ingest_all_within(self.max_total_domains)
            .await?;

        let inputs = self.collect_inputs().await?;
        let domain_rules = self.build_and_publish(inputs.copies, inputs.manual).await?;
        let report = self.build_report(
            trigger,
            started,
            inputs.configured_lists,
            inputs.lists_with_good_copy,
            inputs.stale_lists,
            domain_rules,
        );
        log_reload_status(&report);
        Ok(report)
    }

    async fn find_missing_lists(&self) -> Result<Vec<AdlistId>, ReloadError> {
        let definitions: Vec<AdlistDefinition> = self.ingest.store().adlists().await?;
        let mut missing = Vec::new();
        for definition in definitions {
            if self
                .ingest
                .store()
                .last_known_good(definition.id)
                .await?
                .is_none()
            {
                missing.push(definition.id);
            }
        }
        Ok(missing)
    }

    async fn collect_inputs(&self) -> Result<CollectedInputs, ReloadError> {
        let definitions = self.ingest.store().adlists().await?;
        let manual = self.ingest.store().manual_rules().await?;
        let configured_lists = definitions.len();
        let mut lists_with_good_copy: usize = 0;
        let mut stale_lists = Vec::new();
        let mut copies = Vec::with_capacity(configured_lists);
        let mut total_domains = manual.count();

        for definition in definitions {
            if let Some(copy) = self.ingest.store().last_known_good(definition.id).await? {
                lists_with_good_copy = lists_with_good_copy.saturating_add(1);
                total_domains = total_domains.checked_add(copy.domains.count()).ok_or(
                    ReloadError::TooManyTotalDomains {
                        total: usize::MAX,
                        limit: self.max_total_domains,
                    },
                )?;
                copies.push(copy.domains);
            }
            if let Some(marker) = definition.stale {
                stale_lists.push(StaleListSummary {
                    id: definition.id,
                    source: definition.source,
                    marker,
                });
            }
        }

        if total_domains > self.max_total_domains {
            return Err(ReloadError::TooManyTotalDomains {
                total: total_domains,
                limit: self.max_total_domains,
            });
        }

        Ok(CollectedInputs {
            configured_lists,
            lists_with_good_copy,
            stale_lists,
            copies,
            manual,
        })
    }

    async fn build_and_publish(
        &self,
        copies: Vec<Arc<AdlistDomains>>,
        manual: ManualRules,
    ) -> Result<usize, ReloadError> {
        let snapshot = build_snapshot_off_worker(copies, manual).await?;
        let rule_count = snapshot.rule_count();
        let previous = self.handle.publish(Arc::new(snapshot));
        drop(drop_in_background(previous));
        Ok(rule_count)
    }

    fn build_report(
        &self,
        trigger: ReloadTrigger,
        started: Instant,
        configured_lists: usize,
        lists_with_good_copy: usize,
        stale_lists: Vec<StaleListSummary>,
        domain_rules: usize,
    ) -> ReloadReport {
        ReloadReport {
            trigger,
            configured_lists,
            lists_with_good_copy,
            stale_lists,
            domain_rules,
            matcher_is_empty: domain_rules == 0,
            duration: self
                .ingest
                .clock()
                .now_monotonic()
                .saturating_duration_since(started),
        }
    }
}

async fn build_snapshot_off_worker(
    copies: Vec<Arc<AdlistDomains>>,
    manual: ManualRules,
) -> Result<MatcherSnapshot, ReloadError> {
    tokio::task::spawn_blocking(move || compile_snapshot(copies, manual))
        .await
        .map_err(|error| ReloadError::BuildFailed {
            reason: error.to_string(),
        })?
}

fn compile_snapshot(
    copies: Vec<Arc<AdlistDomains>>,
    manual: ManualRules,
) -> Result<MatcherSnapshot, ReloadError> {
    let groups = GroupMask::from_group(GroupId::IMPLICIT);
    let mut rules = Vec::new();
    for copy in &copies {
        push_rules(&mut rules, copy.blocked(), RuleAction::Block, groups)?;
        push_rules(&mut rules, copy.allowed(), RuleAction::Allow, groups)?;
    }
    push_rules(&mut rules, manual.blocked(), RuleAction::Block, groups)?;
    push_rules(&mut rules, manual.allowed(), RuleAction::Allow, groups)?;
    let snapshot = MatcherSnapshot::from_rules(rules);
    drop(manual);
    drop(copies);
    Ok(snapshot)
}

fn push_rules<'list>(
    target: &mut Vec<DomainRule<'list>>,
    domains: &'list [styx_proto::Name],
    action: RuleAction,
    groups: GroupMask,
) -> Result<(), ReloadError> {
    target.reserve(domains.len());
    for domain in domains {
        let rule =
            DomainRule::new(domain, action, groups).map_err(|error| ReloadError::BuildFailed {
                reason: error.to_string(),
            })?;
        target.push(rule);
    }
    Ok(())
}

/// Drops a potentially large value on Tokio's blocking pool so worker threads are not
/// stalled by deallocation when this handle owns the final reference.
pub(crate) fn drop_in_background<T: Send + 'static>(value: T) -> JoinHandle<()> {
    tokio::task::spawn_blocking(move || drop(value))
}

#[cfg(test)]
mod tests;
