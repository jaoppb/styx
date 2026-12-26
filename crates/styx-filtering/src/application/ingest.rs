//! Runs every configured adlist through fetch, sanity checks and last-known-good.

use std::sync::Arc;

use styx_core::Clock;

use crate::domain::adlist::{
    AdlistDefinition, AdlistId, DomainCounts, LastKnownGood, ParsedAdlist, RejectReason,
    SanityChecks, StaleMarker,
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
        /// How many of those lines are exceptions of an adblock list, `@@` rules that gave no
        /// domain to allow.
        skipped_exceptions: usize,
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
        let mut ingested = Vec::new();
        for definition in self.store.adlists().await? {
            let list = definition.id;
            let result = self.ingest(definition).await;
            if let Err(error) = &result {
                tracing::error!(%list, %error, "adlist ingest stopped before the lists after this one");
            }
            ingested.push(result?);
        }
        Ok(ingested)
    }

    async fn ingest(&self, definition: AdlistDefinition) -> Result<IngestedList, StoreError> {
        let previous = self.store.last_known_good(definition.id).await?;
        let previous_counts = previous.as_ref().map(|copy| copy.domains.counts());
        match self.fetch_checked(&definition, previous_counts).await {
            Ok(parsed) => self.accept(&definition, parsed).await,
            Err(reason) => self.reject(definition, reason, previous).await,
        }
    }

    async fn fetch_checked(
        &self,
        definition: &AdlistDefinition,
        previous: Option<DomainCounts>,
    ) -> Result<ParsedAdlist, RejectReason> {
        let staged = self.fetcher.fetch(definition, self.byte_limit).await?;
        let checks = self.checks;
        on_blocking_thread(move || checks.evaluate(staged, previous)).await
    }

    async fn accept(
        &self,
        definition: &AdlistDefinition,
        parsed: ParsedAdlist,
    ) -> Result<IngestedList, StoreError> {
        let format = parsed.format();
        let skipped_lines = parsed.skipped_lines();
        let skipped_exceptions = parsed.skipped_exceptions();
        let copy = LastKnownGood {
            list: definition.id,
            domains: Arc::new(parsed.into_domains()),
            fetched_at: self.clock.now_utc(),
        };
        self.journal.record_success(copy.clone()).await?;
        tracing::info!(
            list = %definition.id,
            source = %definition.source,
            format = %format,
            blocked = copy.domains.blocked().len(),
            allowed = copy.domains.allowed().len(),
            skipped_lines,
            skipped_exceptions,
            "adlist accepted"
        );
        Ok(IngestedList {
            list: definition.id,
            outcome: IngestOutcome::Accepted {
                copy,
                skipped_lines,
                skipped_exceptions,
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
        let in_force = previous
            .as_ref()
            .map(|copy| copy.domains.counts())
            .unwrap_or_default();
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
            format = marker.reason.format().map(tracing::field::display),
            stale_for_secs = marker.age(now).as_secs(),
            blocked_in_force = in_force.blocked,
            allowed_in_force = in_force.allowed,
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
