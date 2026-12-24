//! The configured adlist: its identity, where its body comes from and its staleness.

use std::fmt;
use std::path::PathBuf;

use crate::domain::adlist::{AdlistUrl, StaleMarker};

/// Identifies one configured adlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AdlistId(i64);

impl AdlistId {
    /// Creates an identifier from the store's own key.
    #[must_use]
    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    /// Returns the store's key.
    #[must_use]
    pub const fn value(self) -> i64 {
        self.0
    }
}

impl fmt::Display for AdlistId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Where the body of an adlist is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdlistSource {
    /// A file on this host.
    File(PathBuf),
    /// An `http://` or `https://` URL.
    Url(AdlistUrl),
}

impl fmt::Display for AdlistSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(path) => path.display().fmt(f),
            Self::Url(url) => url.fmt(f),
        }
    }
}

/// One adlist to ingest, as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdlistDefinition {
    /// The list's identity.
    pub id: AdlistId,
    /// Where its body is read from.
    pub source: AdlistSource,
    /// Set while the last ingest of this list was rejected.
    pub stale: Option<StaleMarker>,
}
