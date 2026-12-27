//! The `[cache]` section of the TOML file.
//!
//! The answer cache is sized at startup: the bounds cover the whole cache, and the budget
//! is split across the shards once. The TTL bounds are fixed at startup too. Changing
//! either means editing the file and restarting.

use serde::Deserialize;
use styx_proto::Ttl;

use crate::application::prefetch::PrefetchConfig;
use crate::domain::cache::bytes::HeapBytes;
use crate::domain::cache::capacity::{CacheCapacity, DEFAULT_SHARDS};
use crate::domain::cache::error::CacheError;
use crate::domain::cache::ttl::TtlPolicy;
use crate::domain::error::ConfigError;

/// The answer cache's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    /// Entry and byte bounds for the cache as a whole.
    pub capacity: CacheCapacity,
    /// How many shards the bounds are split across.
    pub shards: usize,
    /// The clamps applied to the TTL of every admitted answer.
    pub ttl: TtlPolicy,
    /// Background refresh settings for popular entries nearing expiry.
    pub prefetch: PrefetchConfig,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            capacity: CacheCapacity::default(),
            shards: DEFAULT_SHARDS,
            ttl: TtlPolicy::default(),
            prefetch: PrefetchConfig::default(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawFile {
    cache: Option<RawCache>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCache {
    max_entries: Option<usize>,
    max_bytes: Option<usize>,
    shards: Option<usize>,
    ttl_floor_secs: Option<u32>,
    ttl_ceiling_secs: Option<u32>,
    negative_ttl_ceiling_secs: Option<u32>,
    prefetch_enabled: Option<bool>,
    prefetch_min_hits: Option<u64>,
    prefetch_max_concurrent: Option<usize>,
}

impl CacheConfig {
    /// Reads the `[cache]` section of a whole styx TOML file. A file without the section
    /// gets the defaults.
    ///
    /// # Errors
    /// Returns [`ConfigError::Toml`] for malformed TOML or an unknown key, and
    /// [`ConfigError::Invalid`] when the bounds cannot be split across the shards (no
    /// shards, fewer entries than shards, or a byte share too small for one answer), when
    /// the TTL floor exceeds the TTL ceiling, or when prefetch settings are invalid.
    pub fn from_toml_str(content: &str) -> Result<Self, ConfigError> {
        let file: RawFile = toml::from_str(content)?;
        let defaults = Self::default();
        let Some(raw) = file.cache else {
            return Ok(defaults);
        };
        let config = Self {
            capacity: CacheCapacity::new(
                raw.max_entries.unwrap_or(defaults.capacity.max_entries()),
                raw.max_bytes
                    .map_or(defaults.capacity.max_bytes(), HeapBytes::new),
            ),
            shards: raw.shards.unwrap_or(defaults.shards),
            ttl: ttl_policy(&raw, &defaults.ttl)?,
            prefetch: prefetch_config(&raw, &defaults.prefetch)?,
        };
        config
            .capacity
            .partition(config.shards)
            .map_err(|error| ConfigError::Invalid(format!("[cache]: {error}")))?;
        Ok(config)
    }
}

fn prefetch_config(
    raw: &RawCache,
    defaults: &PrefetchConfig,
) -> Result<PrefetchConfig, ConfigError> {
    let enabled = raw.prefetch_enabled.unwrap_or(defaults.enabled());
    let min_hits = raw.prefetch_min_hits.unwrap_or(defaults.min_hits());
    let max_concurrent = raw
        .prefetch_max_concurrent
        .unwrap_or(defaults.max_concurrent());
    PrefetchConfig::new(enabled, min_hits, max_concurrent)
        .map_err(|error| ConfigError::Invalid(format!("[cache]: {error}")))
}

fn ttl_policy(raw: &RawCache, defaults: &TtlPolicy) -> Result<TtlPolicy, ConfigError> {
    let floor = raw.ttl_floor_secs.map_or(defaults.floor(), Ttl::from_secs);
    let ceiling = raw
        .ttl_ceiling_secs
        .map_or(defaults.ceiling(), Ttl::from_secs);
    let negative_ceiling = raw
        .negative_ttl_ceiling_secs
        .map_or(defaults.negative_ceiling(), Ttl::from_secs);
    TtlPolicy::new(floor, ceiling, negative_ceiling).map_err(|error| match error {
        CacheError::InvalidTtlBounds { floor, ceiling } => ConfigError::Invalid(format!(
            "[cache]: ttl_floor_secs ({floor}) exceeds ttl_ceiling_secs ({ceiling})"
        )),
        other => ConfigError::Invalid(format!("[cache]: {other}")),
    })
}

#[cfg(test)]
mod schema_keys;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::cache::capacity::MIN_SHARD_BYTES;

    #[test]
    fn a_file_without_the_section_gets_the_defaults() {
        assert_eq!(
            CacheConfig::from_toml_str("listen_addrs = []").expect("parses"),
            CacheConfig::default()
        );
    }

    #[test]
    fn keys_override_the_defaults_one_by_one() {
        let config =
            CacheConfig::from_toml_str("[cache]\nmax_entries = 500\nshards = 4").expect("parses");
        assert_eq!(config.capacity.max_entries(), 500);
        assert_eq!(
            config.capacity.max_bytes(),
            CacheConfig::default().capacity.max_bytes()
        );
        assert_eq!(config.shards, 4);
    }

    #[test]
    fn a_byte_budget_below_the_floor_is_refused_with_the_minimum_named() {
        let content = format!(
            "[cache]\nmax_bytes = {}\nshards = 4",
            4 * MIN_SHARD_BYTES - 1
        );
        let error = CacheConfig::from_toml_str(&content).expect_err("below the floor");
        let message = error.to_string();
        assert!(matches!(error, ConfigError::Invalid(_)), "{message}");
        assert!(
            message.contains(&(4 * MIN_SHARD_BYTES).to_string()),
            "{message}"
        );
    }

    #[test]
    fn zero_shards_and_fewer_entries_than_shards_are_refused() {
        assert!(CacheConfig::from_toml_str("[cache]\nshards = 0").is_err());
        assert!(CacheConfig::from_toml_str("[cache]\nmax_entries = 31").is_err());
    }

    #[test]
    fn a_file_without_the_section_keeps_the_default_ttl_policy() {
        let config = CacheConfig::from_toml_str("listen_addrs = []").expect("parses");
        assert_eq!(config.ttl, TtlPolicy::default());
    }

    #[test]
    fn ttl_keys_override_the_defaults_one_by_one() {
        let config =
            CacheConfig::from_toml_str("[cache]\nttl_ceiling_secs = 3600").expect("parses");
        assert_eq!(config.ttl.ceiling(), Ttl::from_secs(3600));
        assert_eq!(config.ttl.floor(), TtlPolicy::default().floor());
        assert_eq!(
            config.ttl.negative_ceiling(),
            TtlPolicy::default().negative_ceiling()
        );

        let config = CacheConfig::from_toml_str(
            "[cache]\nttl_floor_secs = 30\nnegative_ttl_ceiling_secs = 60",
        )
        .expect("parses");
        assert_eq!(config.ttl.floor(), Ttl::from_secs(30));
        assert_eq!(config.ttl.negative_ceiling(), Ttl::from_secs(60));
    }

    #[test]
    fn a_floor_above_the_ceiling_is_refused_with_both_keys_named() {
        let error =
            CacheConfig::from_toml_str("[cache]\nttl_floor_secs = 500\nttl_ceiling_secs = 100")
                .expect_err("inverted bounds");
        let message = error.to_string();
        assert!(matches!(error, ConfigError::Invalid(_)), "{message}");
        assert!(
            message.contains("ttl_floor_secs") && message.contains("ttl_ceiling_secs"),
            "{message}"
        );
    }

    #[test]
    fn a_floor_above_the_default_ceiling_is_refused_too() {
        let content = format!(
            "[cache]\nttl_floor_secs = {}",
            TtlPolicy::default().ceiling().seconds() + 1
        );
        assert!(CacheConfig::from_toml_str(&content).is_err());
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let error = CacheConfig::from_toml_str("[cache]\nmax_entry = 5").expect_err("typo");
        assert!(matches!(error, ConfigError::Toml(_)));
    }

    #[test]
    fn prefetch_keys_override_defaults_and_validate_when_enabled() {
        let config = CacheConfig::from_toml_str(
            "[cache]\nprefetch_enabled = true\nprefetch_min_hits = 4\nprefetch_max_concurrent = 8",
        )
        .expect("parses");
        assert!(config.prefetch.enabled());
        assert_eq!(config.prefetch.min_hits(), 4);
        assert_eq!(config.prefetch.max_concurrent(), 8);

        let disabled = CacheConfig::from_toml_str(
            "[cache]\nprefetch_enabled = false\nprefetch_min_hits = 0\nprefetch_max_concurrent = 0",
        )
        .expect("disabled skips bounds");
        assert!(!disabled.prefetch.enabled());

        let low_hits = CacheConfig::from_toml_str("[cache]\nprefetch_min_hits = 1")
            .expect_err("min hits below 2");
        assert!(low_hits.to_string().contains("prefetch_min_hits"));

        let zero_conc = CacheConfig::from_toml_str("[cache]\nprefetch_max_concurrent = 0")
            .expect_err("zero concurrency");
        assert!(zero_conc.to_string().contains("prefetch_max_concurrent"));
    }
}
