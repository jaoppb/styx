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
    /// The copy to build the matcher from: the new one if it was accepted, otherwise the
    /// previous one. `None` when the list never had a good copy, so it blocks nothing.
    pub in_force: Option<LastKnownGood>,
}

/// The result of ingesting one adlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestOutcome {
    /// The new body replaced the previous copy.
    Accepted {
        /// Lines of the body that held no domain and no comment.
        skipped_lines: usize,
    },
    /// The new body was rejected.
    Rejected(StaleMarker),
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
    /// # Errors
    ///
    /// Returns [`StoreError`] if the store cannot be read or written. Without the previous
    /// copy there is nothing to compare a new body to or to fall back on.
    pub async fn ingest_all(&self) -> Result<Vec<IngestedList>, StoreError> {
        let mut ingested = Vec::new();
        for definition in self.store.adlists().await? {
            ingested.push(self.ingest(definition).await?);
        }
        Ok(ingested)
    }

    async fn ingest(&self, definition: AdlistDefinition) -> Result<IngestedList, StoreError> {
        let previous = self.store.last_known_good(definition.id).await?;
        let previous_count = previous.as_ref().map(LastKnownGood::count);
        match self.fetch_checked(&definition, previous_count).await {
            Ok(parsed) => self.accept(&definition, parsed).await,
            Err(reason) => self.reject(definition, reason, previous).await,
        }
    }

    async fn fetch_checked(
        &self,
        definition: &AdlistDefinition,
        previous_count: Option<usize>,
    ) -> Result<ParsedAdlist, RejectReason> {
        let staged = self.fetcher.fetch(definition, self.byte_limit).await?;
        self.checks.evaluate(staged, previous_count)
    }

    async fn accept(
        &self,
        definition: &AdlistDefinition,
        parsed: ParsedAdlist,
    ) -> Result<IngestedList, StoreError> {
        let skipped_lines = parsed.skipped_lines();
        let copy = LastKnownGood {
            list: definition.id,
            domains: parsed.into_domains().into(),
            fetched_at: self.clock.now_utc(),
        };
        self.journal.record_success(copy.clone()).await?;
        tracing::info!(
            list = %definition.id,
            source = %definition.source,
            domains = copy.count(),
            skipped_lines,
            "adlist accepted"
        );
        Ok(IngestedList {
            list: definition.id,
            outcome: IngestOutcome::Accepted { skipped_lines },
            in_force: Some(copy),
        })
    }

    async fn reject(
        &self,
        definition: AdlistDefinition,
        reason: RejectReason,
        previous: Option<LastKnownGood>,
    ) -> Result<IngestedList, StoreError> {
        let marker = StaleMarker {
            list: definition.id,
            reason,
            since: definition
                .stale
                .map_or_else(|| self.clock.now_utc(), |earlier| earlier.since),
            last_good_at: previous.as_ref().map(|copy| copy.fetched_at),
            last_good_count: previous.as_ref().map(LastKnownGood::count),
        };
        self.journal.record_stale(marker.clone()).await?;
        tracing::warn!(
            list = %definition.id,
            source = %definition.source,
            reason = %marker.reason,
            domains_in_force = marker.last_good_count.unwrap_or_default(),
            "adlist rejected"
        );
        Ok(IngestedList {
            list: definition.id,
            outcome: IngestOutcome::Rejected(marker),
            in_force: previous,
        })
    }
}

#[cfg(test)]
mod tests;
