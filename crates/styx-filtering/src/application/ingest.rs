//! Runs every configured adlist through fetch, sanity checks and last-known-good.

use styx_core::Clock;

use crate::domain::adlist::{
    AdlistDefinition, AdlistId, LastKnownGood, ParsedAdlist, RejectReason, SanityChecks,
    StaleMarker,
};
use crate::domain::ports::{AdlistFetcher, IngestJournal, RuleStore, StoreError};

/// What one adlist contributes after an ingest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestedList {
    /// The list.
    pub list: AdlistId,
    /// Whether its new body was accepted.
    pub outcome: IngestOutcome,
}

impl IngestedList {
    /// Returns the copy to build the matcher from: the new one if it was accepted, otherwise
    /// the previous one. `None` when the list never had a good copy, so it blocks nothing.
    #[must_use]
    pub const fn in_force(&self) -> Option<&LastKnownGood> {
        match &self.outcome {
            IngestOutcome::Accepted { copy, .. } => Some(copy),
            IngestOutcome::Rejected { previous, .. } => previous.as_ref(),
        }
    }
}

/// The result of ingesting one adlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestOutcome {
    /// The new body replaced the previous copy.
    Accepted {
        /// The new copy.
        copy: LastKnownGood,
        /// Lines of the body that gave no domain to block or allow. Blank lines, comments and
        /// the header of an adblock list are not counted.
        skipped_lines: usize,
    },
    /// The new body was rejected.
    Rejected {
        /// Why, and since when.
        marker: StaleMarker,
        /// The last good copy, which stays in force.
        previous: Option<LastKnownGood>,
    },
}

/// Ingests the configured adlists, one after the other.
#[derive(Debug)]
pub struct IngestService<F, S, J, C> {
    fetcher: F,
    store: S,
    journal: J,
    clock: C,
    checks: SanityChecks,
    byte_limit: usize,
}

impl<F, S, J, C> IngestService<F, S, J, C>
where
    F: AdlistFetcher,
    S: RuleStore,
    J: IngestJournal,
    C: Clock,
{
    /// Creates the service. `byte_limit` bounds the body of each list.
    #[must_use]
    pub const fn new(
        fetcher: F,
        store: S,
        journal: J,
        clock: C,
        checks: SanityChecks,
        byte_limit: usize,
    ) -> Self {
        Self {
            fetcher,
            store,
            journal,
            clock,
            checks,
            byte_limit,
        }
    }

    /// Ingests every adlist. A rejected list keeps its previous copy and never stops the
    /// others.
    ///
    /// The lists run in sequence so that at most one body is staged at a time: a reload
    /// already holds the old and the new matcher in memory.
    ///
    /// Each body is parsed on a blocking thread, so a large list holds up no other task of
    /// the runtime. This must be called from within a Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot be read or written. Without the previous
    /// copy there is nothing to compare a new body to or to fall back on.
    pub async fn ingest_all(&self) -> Result<Vec<IngestedList>, StoreError> {
        let definitions = self.store.adlists().await?;
        self.ingest_definitions(definitions, None).await
    }

    /// Ingests only the lists whose [`AdlistId`] is in `ids`, in store order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot be read or written.
    pub async fn ingest_selected(&self, ids: &[AdlistId]) -> Result<Vec<IngestedList>, StoreError> {
        let definitions = self
            .store
            .adlists()
            .await?
            .into_iter()
            .filter(|definition| ids.contains(&definition.id))
            .collect();
        self.ingest_definitions(definitions, None).await
    }

    pub(crate) async fn ingest_all_within(
        &self,
        total_limit: usize,
    ) -> Result<Vec<IngestedList>, StoreError> {
        let definitions = self.store.adlists().await?;
        let mut budget = self.total_budget(&definitions, total_limit).await?;
        self.ingest_definitions(definitions, Some(&mut budget))
            .await
    }

    pub(crate) async fn ingest_selected_within(
        &self,
        ids: &[AdlistId],
        total_limit: usize,
    ) -> Result<Vec<IngestedList>, StoreError> {
        let all = self.store.adlists().await?;
        let mut budget = self.total_budget(&all, total_limit).await?;
        let selected = all
            .into_iter()
            .filter(|definition| ids.contains(&definition.id))
            .collect();
        self.ingest_definitions(selected, Some(&mut budget)).await
    }

    /// Returns the shared store.
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Returns the shared clock.
    #[must_use]
    pub const fn clock(&self) -> &C {
        &self.clock
    }

    async fn total_budget(
        &self,
        definitions: &[AdlistDefinition],
        limit: usize,
    ) -> Result<TotalBudget, StoreError> {
        let mut current = self.store.manual_rules().await?.count();
        for definition in definitions {
            if let Some(copy) = self.store.last_known_good(definition.id).await? {
                current = current.saturating_add(copy.count());
            }
        }
        Ok(TotalBudget { current, limit })
    }

    async fn ingest_definitions(
        &self,
        definitions: Vec<AdlistDefinition>,
        mut budget: Option<&mut TotalBudget>,
    ) -> Result<Vec<IngestedList>, StoreError> {
        let mut ingested = Vec::with_capacity(definitions.len());
        for definition in definitions {
            let list = definition.id;
            let result = self.ingest(definition, budget.as_deref_mut()).await;
            if let Err(error) = &result {
                tracing::error!(%list, %error, "adlist ingest stopped before the lists after this one");
            }
            ingested.push(result?);
        }
        Ok(ingested)
    }

    async fn ingest(
        &self,
        definition: AdlistDefinition,
        budget: Option<&mut TotalBudget>,
    ) -> Result<IngestedList, StoreError> {
        let previous = self.store.last_known_good(definition.id).await?;
        let previous_count = previous.as_ref().map(LastKnownGood::count);
        match self.fetch_checked(&definition, previous_count).await {
            Ok(parsed) => {
                self.accept_within_budget(definition, parsed, previous, previous_count, budget)
                    .await
            }
            Err(reason) => self.reject(definition, reason, previous).await,
        }
    }

    async fn accept_within_budget(
        &self,
        definition: AdlistDefinition,
        parsed: ParsedAdlist,
        previous: Option<LastKnownGood>,
        previous_count: Option<usize>,
        budget: Option<&mut TotalBudget>,
    ) -> Result<IngestedList, StoreError> {
        let Some(budget) = budget else {
            // Release this Arc clone off the worker thread so the journal swap doesn't
            // leave the final drop on a Tokio worker.
            drop_previous_off_worker(previous);
            return self.accept(&definition, parsed).await;
        };

        let prospective = budget.prospective(previous_count.unwrap_or(0), parsed.domains().count());
        if prospective > budget.limit {
            let reason = RejectReason::TooManyTotalDomains {
                total: prospective,
                limit: budget.limit,
            };
            return self.reject(definition, reason, previous).await;
        }

        drop_previous_off_worker(previous);
        let outcome = self.accept(&definition, parsed).await?;
        budget.current = prospective;
        Ok(outcome)
    }

    async fn fetch_checked(
        &self,
        definition: &AdlistDefinition,
        previous_count: Option<usize>,
    ) -> Result<ParsedAdlist, RejectReason> {
        let staged = self.fetcher.fetch(definition, self.byte_limit).await?;
        let checks = self.checks;
        on_blocking_thread(move || checks.evaluate(staged, previous_count)).await
    }

    async fn accept(
        &self,
        definition: &AdlistDefinition,
        parsed: ParsedAdlist,
    ) -> Result<IngestedList, StoreError> {
        let skipped_lines = parsed.skipped_lines();
        let copy = parsed.into_last_known_good(definition.id, self.clock.now_utc());
        self.journal.record_success(copy.clone()).await?;
        tracing::info!(
            list = %definition.id,
            source = %definition.source,
            blocked = copy.domains.blocked().len(),
            allowed = copy.domains.allowed().len(),
            skipped_lines,
            "adlist accepted"
        );
        Ok(IngestedList {
            list: definition.id,
            outcome: IngestOutcome::Accepted {
                copy,
                skipped_lines,
            },
        })
    }

    async fn reject(
        &self,
        definition: AdlistDefinition,
        reason: RejectReason,
        previous: Option<LastKnownGood>,
    ) -> Result<IngestedList, StoreError> {
        let now = self.clock.now_utc();
        let marker = StaleMarker {
            list: definition.id,
            reason,
            since: definition.stale.map_or(now, |earlier| earlier.since),
            last_good_at: previous.as_ref().map(|copy| copy.fetched_at),
            last_good_count: previous.as_ref().map(LastKnownGood::count),
        };
        tracing::warn!(
            list = %definition.id,
            source = %definition.source,
            reason = %marker.reason,
            stale_for_secs = marker.age(now).as_secs(),
            domains_in_force = marker.last_good_count.unwrap_or_default(),
            copy_age_secs = previous.as_ref().map(|copy| copy.age(now).as_secs()),
            "adlist rejected"
        );
        self.journal.record_stale(marker.clone()).await?;
        Ok(IngestedList {
            list: definition.id,
            outcome: IngestOutcome::Rejected { marker, previous },
        })
    }
}

struct TotalBudget {
    current: usize,
    limit: usize,
}

impl TotalBudget {
    fn prospective(&self, replaced_count: usize, added_count: usize) -> usize {
        self.current
            .saturating_sub(replaced_count)
            .saturating_add(added_count)
    }
}

fn drop_previous_off_worker(previous: Option<LastKnownGood>) {
    if let Some(old_copy) = previous {
        drop(tokio::task::spawn_blocking(move || drop(old_copy)));
    }
}

/// Runs the checks of one list away from the workers that also answer DNS queries. Checks that
/// panic reject their list and leave the others alone.
async fn on_blocking_thread(
    checks: impl FnOnce() -> Result<ParsedAdlist, RejectReason> + Send + 'static,
) -> Result<ParsedAdlist, RejectReason> {
    tokio::task::spawn_blocking(checks)
        .await
        .unwrap_or_else(|error| {
            Err(RejectReason::ChecksFailed {
                reason: error.to_string(),
            })
        })
}

#[cfg(test)]
mod tests;
