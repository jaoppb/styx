//! The `[filtering]` keys, tracked against the raw struct that parses them.
//!
//! `filtering_fields` destructures `RawFiltering` with no `..`, so a field added to the
//! struct stops this module compiling until it is listed here too. The `SCHEMA` manifest
//! is then checked against `config/styx.example.toml`, which must mention every key, and
//! the example's commented bounds must equal the built-in defaults.

use std::time::Duration;

use styx_testkit::{ExampleDocument, SchemaTable};

use super::{
    FilteringConfig, RawFiltering, DEFAULT_ADLIST_REFRESH_HOURS, DEFAULT_FETCH_TIMEOUT_SECS,
    DEFAULT_MAX_DOMAINS, DEFAULT_MAX_LIST_BYTES, DEFAULT_MAX_TOTAL_DOMAINS,
};
use crate::domain::adlist::SanityChecks;

const EXAMPLE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../config/styx.example.toml"
));

const SCHEMA: &[SchemaTable] = &[SchemaTable {
    header: "[filtering]",
    keys: &[
        "lists",
        "allow",
        "block",
        "adlist_refresh_hours",
        "fetch_timeout_secs",
        "max_list_bytes",
        "max_domains",
        "max_total_domains",
    ],
}];

fn filtering_fields(raw: &RawFiltering) {
    let RawFiltering {
        lists: _,
        allow: _,
        block: _,
        adlist_refresh_hours: _,
        fetch_timeout_secs: _,
        max_list_bytes: _,
        max_domains: _,
        max_total_domains: _,
    } = raw;
}

const _: fn(&RawFiltering) = filtering_fields;

#[test]
fn filtering_schema_keys_match_the_example() {
    let mismatches: Vec<String> = ExampleDocument::parse(EXAMPLE)
        .check(SCHEMA)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

#[test]
fn default_example_keeps_filtering_absent() {
    assert_eq!(FilteringConfig::from_toml_str(EXAMPLE).ok(), Some(None));
}

#[test]
fn commented_filtering_bounds_equal_the_defaults_once_enabled() {
    let enabled = ExampleDocument::parse(EXAMPLE).enabled();
    let config = FilteringConfig::from_toml_str(&enabled)
        .expect("switched-on [filtering] parses")
        .expect("present");
    assert_eq!(
        config.refresh_interval(),
        Some(Duration::from_secs(
            DEFAULT_ADLIST_REFRESH_HOURS.saturating_mul(3_600)
        ))
    );
    assert_eq!(
        config.fetch_timeout(),
        Duration::from_secs(DEFAULT_FETCH_TIMEOUT_SECS)
    );
    assert_eq!(config.max_list_bytes(), DEFAULT_MAX_LIST_BYTES);
    assert_eq!(config.max_domains(), DEFAULT_MAX_DOMAINS);
    assert_eq!(config.max_domains(), SanityChecks::default().max_domains);
    assert_eq!(config.max_total_domains(), DEFAULT_MAX_TOTAL_DOMAINS);
}
