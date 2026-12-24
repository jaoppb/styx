//! styx filtering: per-client blocking policy and the adlist matcher.
//!
//! A **feature crate**, same three-module shape as `styx-resolution`. Today it turns an
//! adlist into a checked set of domains to block or allow; the matcher that answers queries
//! from them is not here yet.

pub mod application;
pub mod domain;
pub mod infrastructure;

pub use application::ingest::{IngestOutcome, IngestService, IngestedList};
pub use domain::adlist::{
    AdlistDefinition, AdlistDomains, AdlistId, AdlistSource, CollapseRatio, CollapseRatioError,
    ContentType, FetchError, LastKnownGood, ParsedAdlist, RejectReason, SanityChecks,
    StagingBuffer, StaleMarker,
};
pub use domain::ports::{AdlistFetcher, IngestJournal, RuleStore, StoreError};
pub use infrastructure::file_fetcher::FileAdlistFetcher;
