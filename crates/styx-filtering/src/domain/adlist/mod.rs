//! Adlists: what a list is, how its body is read, and when a new body may replace the old.
//!
//! Ingestion is staged. A fetched body lands in a [`StagingBuffer`] and replaces nothing
//! until [`SanityChecks`] accept it whole. The dangerous failure is not a 404 but a captive
//! portal or an error page served as HTTP 200: read as a blocklist, it would block real
//! traffic or silently empty the list. A rejected list keeps its [`LastKnownGood`] copy and
//! carries a [`StaleMarker`] that says why and since when.

mod definition;
mod domains;
mod error;
mod parser;
mod sanity;
mod staging;
mod staleness;
mod url;

pub use definition::{AdlistDefinition, AdlistId, AdlistSource};
pub use domains::{AdlistDomains, DomainCounts};
pub use error::{AdlistUrlError, CollapseRatioError, FetchError, RejectReason};
pub use parser::{AdlistFormat, ParsedAdlist};
pub use sanity::{CollapseRatio, SanityChecks};
pub use staging::{ContentType, StagingBuffer};
pub use staleness::{LastKnownGood, StaleMarker};
pub use url::{AdlistHost, AdlistUrl};
