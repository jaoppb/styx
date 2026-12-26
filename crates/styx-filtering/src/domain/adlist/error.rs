//! Why a fetch failed, why a list was rejected, and what a collapse ratio or a URL refuses.

use thiserror::Error;

/// Why the body of an adlist never arrived whole.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FetchError {
    /// The source could not be read, or answered with a failure.
    #[error("the list could not be fetched: {reason}")]
    Failed {
        /// What the source or the transport reported.
        reason: String,
    },
    /// The body passed the byte limit, so the rest of it was not read.
    #[error("the list is larger than the limit of {limit} bytes")]
    BodyTooLarge {
        /// The limit, in bytes.
        limit: usize,
    },
    /// The body did not arrive within the time allowed.
    #[error("the list did not arrive within the time allowed")]
    TimedOut,
}

/// Why an adlist was rejected. The message is meant for the operator.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RejectReason {
    /// The body never arrived whole.
    #[error(transparent)]
    Fetch(#[from] FetchError),
    /// The source declared an HTML page, with this media type.
    #[error("the source returned an HTML page (content type `{0}`), not a list")]
    HtmlContentType(String),
    /// The body starts like an HTML or XML document, whatever type was declared.
    #[error("the source returned an HTML page, not a list")]
    HtmlBodySniffed,
    /// The body names more domains than a list may have, so the rest of it was not parsed.
    #[error("the list has more than {limit} domains")]
    TooManyDomains {
        /// The limit, in domains.
        limit: usize,
    },
    /// Accepting this list would push combined rules past the process ceiling.
    #[error("combined domains ({total}) exceed the limit of {limit}")]
    TooManyTotalDomains {
        /// Combined count including manual rules and all in-force lists.
        total: usize,
        /// Configured process ceiling.
        limit: usize,
    },
    /// Too few lines of the body hold a domain.
    #[error(
        "the list has {found} valid domains and {skipped_lines} lines without one, \
         and at least {required} domains are required"
    )]
    TooFewValidDomains {
        /// Domains found in the body.
        found: usize,
        /// The minimum a list must have.
        required: usize,
        /// Lines that gave no domain. Many of them mean a format this parser does not read,
        /// or rules it refuses, such as `||zip^`.
        skipped_lines: usize,
    },
    /// The list lost too many domains since the last good copy.
    #[error("the list fell from {previous} to {found} valid domains")]
    CountCollapsed {
        /// Domains found in the body.
        found: usize,
        /// Domains in the last good copy.
        previous: usize,
    },
    /// The checks stopped before they reached a verdict.
    #[error("the list could not be checked: {reason}")]
    ChecksFailed {
        /// What stopped them.
        reason: String,
    },
}

impl RejectReason {
    /// Returns the sentence shown to the operator.
    #[must_use]
    pub fn describe(&self) -> String {
        self.to_string()
    }
}

/// A collapse ratio outside `(0.0, 1.0]`.
#[derive(Debug, Clone, Copy, PartialEq, Error)]
#[error("a collapse ratio must be above 0 and at most 1, not {0}")]
pub struct CollapseRatioError(pub f64);

/// Why a text is not the URL of an adlist. The message leaves the text out, because it may
/// hold a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AdlistUrlError {
    /// The text is not a URL, or its host or port is not valid.
    #[error("the URL is not valid")]
    Invalid,
    /// The URL has no scheme, or one other than the two supported.
    #[error("the URL must start with http:// or https://")]
    UnsupportedScheme,
    /// The URL carries a user name or a password.
    #[error("the URL must not carry a user name or a password")]
    Credentials,
}
