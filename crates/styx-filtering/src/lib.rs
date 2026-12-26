//! styx filtering: per-client blocking policy and the adlist matcher.
//!
//! A **feature crate**, same three-module shape as `styx-resolution`. Today it turns an
//! adlist into a checked set of domains to block or allow, and [`domain::matcher`] answers
//! which rule covers a name; nothing feeds one into the other, or asks the matcher, yet.

pub mod application;
pub mod domain;
pub mod infrastructure;

pub use application::ingest::{IngestOutcome, IngestService, IngestedList};
pub use domain::adlist::{
    AdlistDefinition, AdlistDomains, AdlistFormat, AdlistHost, AdlistId, AdlistSource, AdlistUrl,
    AdlistUrlError, CollapseRatio, CollapseRatioError, ContentType, DomainCounts, FetchError,
    LastKnownGood, ParsedAdlist, RejectReason, SanityChecks, StagingBuffer, StaleMarker,
};
pub use domain::matcher::{
    DomainRule, GroupId, GroupMask, MatchedRule, MatcherSnapshot, OverriddenBlock, RuleAction,
    RuleError, Verdict,
};
pub use domain::ports::{
    AdlistFetcher, HostResolutionError, HostResolver, IngestJournal, RuleStore, StoreError,
};
pub use infrastructure::file_fetcher::FileAdlistFetcher;
pub use infrastructure::http_fetcher::{HttpAdlistFetcher, HttpFetcherError};
pub use infrastructure::source_fetcher::SourceAdlistFetcher;
