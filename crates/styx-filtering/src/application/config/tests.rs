//! Unit tests for [`FilteringConfig`].

use std::path::PathBuf;
use std::time::Duration;

use styx_proto::Name;

use super::*;
use crate::domain::adlist::AdlistSource;

#[test]
fn absent_section_returns_none() {
    assert_eq!(
        FilteringConfig::from_toml_str("listen_addrs = []").unwrap(),
        None
    );
}

#[test]
fn empty_section_uses_documented_defaults() {
    let config = FilteringConfig::from_toml_str("[filtering]\n")
        .unwrap()
        .unwrap();
    assert!(config.lists().is_empty());
    assert!(config.manual_rules().blocked().is_empty());
    assert!(config.manual_rules().allowed().is_empty());
    assert_eq!(config.refresh_interval(), Some(Duration::from_secs(86_400)));
    assert_eq!(config.fetch_timeout(), Duration::from_secs(30));
    assert_eq!(config.max_list_bytes(), 33_554_432);
    assert_eq!(config.max_domains(), SanityChecks::default().max_domains);
    assert_eq!(config.max_total_domains(), 4_000_000);
}

#[test]
fn parses_urls_files_and_assigns_deterministic_one_based_ids() {
    let config = FilteringConfig::from_toml_str(
        r#"
[filtering]
lists = [
    "https://lists.example.com/ads.txt",
    "/etc/styx/local.hosts",
    "http://192.0.2.10:8080/list.txt",
]
allow = ["cdn.example.com", "safe.example.org."]
block = ["ads.example.com"]
adlist_refresh_hours = 12
fetch_timeout_secs = 15
max_list_bytes = 1024
max_domains = 500
max_total_domains = 900
"#,
    )
    .unwrap()
    .unwrap();

    let lists = config.lists();
    assert_eq!(lists.len(), 3);
    assert_eq!(lists[0].id, AdlistId::new(1));
    assert!(matches!(lists[0].source, AdlistSource::Url(_)));
    assert_eq!(lists[1].id, AdlistId::new(2));
    assert_eq!(
        lists[1].source,
        AdlistSource::File(PathBuf::from("/etc/styx/local.hosts"))
    );
    assert_eq!(lists[2].id, AdlistId::new(3));
    assert!(matches!(lists[2].source, AdlistSource::Url(_)));

    assert_eq!(
        config.manual_rules().allowed(),
        &[
            Name::from_ascii("cdn.example.com").unwrap(),
            Name::from_ascii("safe.example.org.").unwrap(),
        ]
    );
    assert_eq!(
        config.manual_rules().blocked(),
        &[Name::from_ascii("ads.example.com").unwrap()]
    );
    assert_eq!(config.refresh_interval(), Some(Duration::from_secs(43_200)));
    assert_eq!(config.fetch_timeout(), Duration::from_secs(15));
    assert_eq!(config.max_list_bytes(), 1024);
    assert_eq!(config.max_domains(), 500);
    assert_eq!(config.max_total_domains(), 900);
}

#[test]
fn rejects_invalid_sources_domains_bounds_and_unknown_keys() {
    for content in [
        "[filtering]\nlists = [\"\"]",
        "[filtering]\nlists = [\"   \"]",
        "[filtering]\nlists = [\"ftp://example.com/list.txt\"]",
        "[filtering]\nlists = [\"https://user:secret@example.com/list.txt\"]",
        "[filtering]\nlists = [\"https://\"]",
        "[filtering]\nallow = [\"\"]",
        "[filtering]\nallow = [\".\"]",
        "[filtering]\nblock = [\".\"]",
        "[filtering]\nblock = [\"bad..domain\"]",
        "[filtering]\nfetch_timeout_secs = 0",
        "[filtering]\nfetch_timeout_secs = 3601",
        "[filtering]\nmax_list_bytes = 0",
        "[filtering]\nmax_domains = 0",
        "[filtering]\nmax_total_domains = 0",
        "[filtering]\nunknown_key = true",
    ] {
        assert!(
            FilteringConfig::from_toml_str(content).is_err(),
            "expected error for: {content}"
        );
    }
}

#[test]
fn url_with_credentials_does_not_leak_secret_in_error_message() {
    let error = FilteringConfig::from_toml_str(
        "[filtering]\nlists = [\"https://admin:hunter2@example.com/list.txt\"]",
    )
    .unwrap_err();
    let rendered = error.to_string();
    assert!(!rendered.contains("hunter2"), "leaked secret: {rendered}");
}

#[test]
fn refresh_interval_zero_disables_scheduled_refresh() {
    let config = FilteringConfig::from_toml_str("[filtering]\nadlist_refresh_hours = 0")
        .unwrap()
        .unwrap();
    assert_eq!(config.refresh_interval(), None);
}

#[test]
fn rejects_out_of_range_and_overflowing_refresh_hours() {
    for content in [
        "[filtering]\nadlist_refresh_hours = 8761",
        "[filtering]\nadlist_refresh_hours = 18446744073709551615",
    ] {
        let error = FilteringConfig::from_toml_str(content).unwrap_err();
        let rendered = error.to_string();
        assert!(
            rendered.contains("adlist_refresh_hours"),
            "missing key name in error for {content}: {rendered}"
        );
    }
}
