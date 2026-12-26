//! styx filtering: per-client blocking policy and the adlist matcher.
//!
//! A **feature crate**, same three-module shape as `styx-resolution`. Today it turns an
//! adlist into a checked set of domains to block or allow, and [`domain::matcher`] answers
//! which rule covers a name; nothing feeds one into the other, or asks the matcher, yet.

pub mod application;
pub mod domain;
pub mod infrastructure;

pub use application::config::{
    FilteringConfig, FilteringConfigError, DEFAULT_ADLIST_REFRESH_HOURS, MAX_ADLIST_REFRESH_HOURS,
};
pub use application::handle::MatcherHandle;
pub use application::ingest::{IngestOutcome, IngestService, IngestedList};
pub use application::recovery::{
    next_retry_delay, BootRecoveryWorker, INITIAL_RETRY_DELAY, MAX_RETRY_DELAY,
};
pub use application::refresh::{
    jittered_interval, max_jitter, Jitter, RandomJitter, ScheduledRefreshWorker, MAX_REFRESH_JITTER,
};
pub use application::reload::{
    ReloadError, ReloadReport, ReloadService, ReloadTrigger, StaleListSummary,
};
pub use domain::adlist::{
    AdlistDefinition, AdlistDomains, AdlistHost, AdlistId, AdlistSource, AdlistUrl, AdlistUrlError,
    CollapseRatio, CollapseRatioError, ContentType, FetchError, LastKnownGood, ParsedAdlist,
    RejectReason, SanityChecks, StagingBuffer, StaleMarker,
};
pub use domain::matcher::{
    DomainRule, GroupId, GroupMask, MatchedRule, MatcherSnapshot, OverriddenBlock, RuleAction,
    RuleError, Verdict,
};
pub use domain::ports::{
    AdlistFetcher, HostResolutionError, HostResolver, IngestJournal, ManualRules, RuleStore,
    StoreError,
};
pub use infrastructure::file_fetcher::FileAdlistFetcher;
pub use infrastructure::http_fetcher::{HttpAdlistFetcher, HttpFetcherError};
pub use infrastructure::source_fetcher::SourceAdlistFetcher;
