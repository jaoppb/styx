//! The `[filtering]` section of the TOML file.
//!
//! Temporary file-backed replacement for Phase 9 storage (ADR 0033): policy keys (`lists`,
//! `allow`, `block`, `adlist_refresh_hours`) and infrastructure bounds
//! (`fetch_timeout_secs`, `max_list_bytes`, `max_domains`, `max_total_domains`).

use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;
use styx_proto::Name;
use thiserror::Error;

use crate::domain::adlist::{
    AdlistDefinition, AdlistId, AdlistSource, AdlistUrl, AdlistUrlError, SanityChecks,
};
use crate::domain::ports::ManualRules;

/// Default interval between scheduled adlist refreshes, in hours.
pub const DEFAULT_ADLIST_REFRESH_HOURS: u64 = 24;
/// Maximum allowed interval between scheduled adlist refreshes, in hours (one year).
pub const MAX_ADLIST_REFRESH_HOURS: u64 = 8_760;
const SECONDS_PER_HOUR: u64 = 3_600;
/// Default per-list fetch timeout, in seconds.
pub const DEFAULT_FETCH_TIMEOUT_SECS: u64 = 30;
/// Minimum allowed per-list fetch timeout, in seconds.
pub const MIN_FETCH_TIMEOUT_SECS: u64 = 1;
/// Maximum allowed per-list fetch timeout, in seconds.
pub const MAX_FETCH_TIMEOUT_SECS: u64 = 3600;
/// Default maximum fetched body size per list, in bytes (32 MiB).
pub const DEFAULT_MAX_LIST_BYTES: usize = 33_554_432;
/// Default maximum number of domains allowed in a single list.
pub const DEFAULT_MAX_DOMAINS: usize = 2_000_000;
/// Default maximum number of domains compiled into a single matcher snapshot.
pub const DEFAULT_MAX_TOTAL_DOMAINS: usize = 4_000_000;

/// Error returned while parsing or validating `[filtering]`.
#[derive(Debug, Error)]
pub enum FilteringConfigError {
    /// Malformed TOML syntax or an unknown field in `[filtering]`.
    #[error("failed to parse TOML: {0}")]
    Toml(#[from] toml::de::Error),
    /// A list entry was empty or whitespace-only.
    #[error("[filtering]: lists[{index}] must not be empty")]
    EmptyListSource {
        /// Zero-based index inside `[filtering].lists`.
        index: usize,
    },
    /// A list URL failed validation.
    #[error("[filtering]: lists[{index}] is not a valid URL: {source}")]
    InvalidListUrl {
        /// Zero-based index inside `[filtering].lists`.
        index: usize,
        /// Why the URL was rejected (never echoes credentials).
        #[source]
        source: AdlistUrlError,
    },
    /// More lists were configured than [`AdlistId`] can represent.
    #[error("[filtering]: too many adlists configured")]
    TooManyLists,
    /// A domain in `allow` or `block` was empty or not a valid DNS name.
    #[error("[filtering]: {field}[{index}] is not a valid domain ({reason})")]
    InvalidDomain {
        /// Config key name (`allow` or `block`).
        field: &'static str,
        /// Zero-based index inside the field array.
        index: usize,
        /// Why the domain was rejected.
        reason: String,
    },
    /// The root domain (`.`) appeared in `allow` or `block`.
    #[error("[filtering]: {field}[{index}] must not contain the root domain '.'")]
    RootDomain {
        /// Config key name (`allow` or `block`).
        field: &'static str,
        /// Zero-based index inside the field array.
        index: usize,
    },
    /// A numeric bound fell outside its accepted range.
    #[error("[filtering]: {key} ({value}) must be in {min}..={max}")]
    OutOfRange {
        /// Config key name.
        key: &'static str,
        /// Rejected value.
        value: u64,
        /// Minimum allowed value (inclusive).
        min: u64,
        /// Maximum allowed value (inclusive).
        max: u64,
    },
    /// A size limit was set to zero.
    #[error("[filtering]: {key} must be at least 1")]
    ZeroLimit {
        /// Config key name.
        key: &'static str,
    },
}

/// Validated settings parsed from `[filtering]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilteringConfig {
    lists: Vec<AdlistDefinition>,
    manual_rules: ManualRules,
    refresh_interval: Option<Duration>,
    fetch_timeout: Duration,
    max_list_bytes: usize,
    max_domains: usize,
    max_total_domains: usize,
}

#[derive(Debug, Deserialize)]
struct RawFile {
    filtering: Option<RawFiltering>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFiltering {
    lists: Option<Vec<String>>,
    allow: Option<Vec<String>>,
    block: Option<Vec<String>>,
    adlist_refresh_hours: Option<u64>,
    fetch_timeout_secs: Option<u64>,
    max_list_bytes: Option<usize>,
    max_domains: Option<usize>,
    max_total_domains: Option<usize>,
}

impl FilteringConfig {
    /// Parses `[filtering]` from a complete `styx.toml` document.
    ///
    /// Returns `Ok(None)` when the `[filtering]` table is absent.
    ///
    /// # Errors
    ///
    /// Returns [`FilteringConfigError`] for malformed TOML, unknown keys, invalid list
    /// sources or domains, or out-of-range bounds.
    pub fn from_toml_str(content: &str) -> Result<Option<Self>, FilteringConfigError> {
        let file: RawFile = toml::from_str(content)?;
        let Some(raw) = file.filtering else {
            return Ok(None);
        };
        Self::from_raw(raw).map(Some)
    }

    fn from_raw(raw: RawFiltering) -> Result<Self, FilteringConfigError> {
        let lists = parse_lists(raw.lists.unwrap_or_default())?;
        let allowed = parse_domains("allow", raw.allow.unwrap_or_default())?;
        let blocked = parse_domains("block", raw.block.unwrap_or_default())?;
        let manual_rules = ManualRules::new(blocked, allowed).map_err(|error| {
            FilteringConfigError::InvalidDomain {
                field: "allow/block",
                index: 0,
                reason: error.to_string(),
            }
        })?;

        let refresh_interval = parse_refresh_interval(raw.adlist_refresh_hours)?;

        let fetch_timeout_secs = raw.fetch_timeout_secs.unwrap_or(DEFAULT_FETCH_TIMEOUT_SECS);
        if !(MIN_FETCH_TIMEOUT_SECS..=MAX_FETCH_TIMEOUT_SECS).contains(&fetch_timeout_secs) {
            return Err(FilteringConfigError::OutOfRange {
                key: "fetch_timeout_secs",
                value: fetch_timeout_secs,
                min: MIN_FETCH_TIMEOUT_SECS,
                max: MAX_FETCH_TIMEOUT_SECS,
            });
        }

        let max_list_bytes =
            positive_limit("max_list_bytes", raw.max_list_bytes, DEFAULT_MAX_LIST_BYTES)?;
        let max_domains = positive_limit("max_domains", raw.max_domains, DEFAULT_MAX_DOMAINS)?;
        let max_total_domains = positive_limit(
            "max_total_domains",
            raw.max_total_domains,
            DEFAULT_MAX_TOTAL_DOMAINS,
        )?;

        Ok(Self {
            lists,
            manual_rules,
            refresh_interval,
            fetch_timeout: Duration::from_secs(fetch_timeout_secs),
            max_list_bytes,
            max_domains,
            max_total_domains,
        })
    }

    /// Configured adlists with deterministic 1-based [`AdlistId`]s in config order.
    #[must_use]
    pub fn lists(&self) -> &[AdlistDefinition] {
        &self.lists
    }

    /// Hand-written `allow` and `block` domains.
    #[must_use]
    pub const fn manual_rules(&self) -> &ManualRules {
        &self.manual_rules
    }

    /// Interval between scheduled adlist refreshes, or `None` when disabled (`0`).
    #[must_use]
    pub const fn refresh_interval(&self) -> Option<Duration> {
        self.refresh_interval
    }

    /// Per-list fetch timeout.
    #[must_use]
    pub const fn fetch_timeout(&self) -> Duration {
        self.fetch_timeout
    }

    /// Maximum fetched body size per list, in bytes.
    #[must_use]
    pub const fn max_list_bytes(&self) -> usize {
        self.max_list_bytes
    }

    /// Maximum number of domains allowed in a single list.
    #[must_use]
    pub const fn max_domains(&self) -> usize {
        self.max_domains
    }

    /// Maximum total number of domains compiled into a matcher snapshot.
    #[must_use]
    pub const fn max_total_domains(&self) -> usize {
        self.max_total_domains
    }

    /// Returns [`SanityChecks`] configured with [`Self::max_domains`].
    #[must_use]
    pub fn sanity_checks(&self) -> SanityChecks {
        SanityChecks {
            max_domains: self.max_domains,
            ..SanityChecks::default()
        }
    }
}

fn parse_refresh_interval(hours: Option<u64>) -> Result<Option<Duration>, FilteringConfigError> {
    let hours = hours.unwrap_or(DEFAULT_ADLIST_REFRESH_HOURS);
    if hours == 0 {
        return Ok(None);
    }
    if hours > MAX_ADLIST_REFRESH_HOURS {
        return Err(FilteringConfigError::OutOfRange {
            key: "adlist_refresh_hours",
            value: hours,
            min: 0,
            max: MAX_ADLIST_REFRESH_HOURS,
        });
    }
    let secs = hours
        .checked_mul(SECONDS_PER_HOUR)
        .ok_or(FilteringConfigError::OutOfRange {
            key: "adlist_refresh_hours",
            value: hours,
            min: 0,
            max: MAX_ADLIST_REFRESH_HOURS,
        })?;
    Ok(Some(Duration::from_secs(secs)))
}

fn positive_limit(
    key: &'static str,
    value: Option<usize>,
    default: usize,
) -> Result<usize, FilteringConfigError> {
    let limit = value.unwrap_or(default);
    if limit == 0 {
        return Err(FilteringConfigError::ZeroLimit { key });
    }
    Ok(limit)
}

fn parse_lists(entries: Vec<String>) -> Result<Vec<AdlistDefinition>, FilteringConfigError> {
    let mut lists = Vec::with_capacity(entries.len());
    let mut next_id: i64 = 1;
    for (index, entry) in entries.into_iter().enumerate() {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return Err(FilteringConfigError::EmptyListSource { index });
        }
        let source = if trimmed.contains("://") {
            let url = AdlistUrl::parse(trimmed)
                .map_err(|source| FilteringConfigError::InvalidListUrl { index, source })?;
            AdlistSource::Url(url)
        } else {
            AdlistSource::File(PathBuf::from(trimmed))
        };
        lists.push(AdlistDefinition {
            id: AdlistId::new(next_id),
            source,
            stale: None,
        });
        next_id = next_id
            .checked_add(1)
            .ok_or(FilteringConfigError::TooManyLists)?;
    }
    Ok(lists)
}

fn parse_domains(
    field: &'static str,
    entries: Vec<String>,
) -> Result<Vec<Name>, FilteringConfigError> {
    let mut names = Vec::with_capacity(entries.len());
    for (index, entry) in entries.into_iter().enumerate() {
        if entry.trim().is_empty() {
            return Err(FilteringConfigError::InvalidDomain {
                field,
                index,
                reason: "domain must not be empty".to_owned(),
            });
        }
        let name =
            Name::from_ascii(&entry).map_err(|error| FilteringConfigError::InvalidDomain {
                field,
                index,
                reason: error.to_string(),
            })?;
        if name.is_root() {
            return Err(FilteringConfigError::RootDomain { field, index });
        }
        names.push(name);
    }
    Ok(names)
}

#[cfg(test)]
mod schema_keys;

#[cfg(test)]
mod tests;
