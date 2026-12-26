//! The example configuration is one file read by three crates' parsers: `styx-resolution`
//! takes the server, supervisor, upstream, `[cache]` and `[tls]` tables, `styx-recursion`
//! takes `[recursion]`, and `styx-filtering` takes `[filtering]`. Only the composition
//! root may name all three, so only it can prove the whole file parses.

use styx_filtering::FilteringConfig;
use styx_recursion::application::config::RecursionSection;
use styx_resolution::{ServerConfig, TlsConfig};
use styx_testkit::ExampleDocument;

const EXAMPLE_CONFIG: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../config/styx.example.toml"
));

struct Parsed {
    server: ServerConfig,
    recursion: RecursionSection,
    tls_enabled: bool,
    filtering_enabled: bool,
}

fn parse_through_all(text: &str) -> Result<Parsed, String> {
    Ok(Parsed {
        server: ServerConfig::from_toml_str(text).map_err(|error| error.to_string())?,
        recursion: RecursionSection::from_toml_str(text).map_err(|error| error.to_string())?,
        tls_enabled: TlsConfig::from_toml_str(text)
            .map_err(|error| error.to_string())?
            .is_some(),
        filtering_enabled: FilteringConfig::from_toml_str(text)
            .map_err(|error| error.to_string())?
            .is_some(),
    })
}

/// What is wrong with `text` as a whole config file, or `None` when every parser accepts
/// it and it still configures a recursor member whose merged recursion settings are valid.
fn problem_with(text: &str, expect_filtering_disabled: bool) -> Option<String> {
    let parsed = match parse_through_all(text) {
        Ok(parsed) => parsed,
        Err(problem) => return Some(problem),
    };
    let Some(pool) = parsed.server.upstream else {
        return Some("the example configures no pool".to_owned());
    };
    let recursors = pool.recursor_names();
    if recursors.is_empty() {
        return Some("the example keeps no recursor member".to_owned());
    }
    if parsed.tls_enabled {
        return Some("the example turns encrypted inbound on by default".to_owned());
    }
    if expect_filtering_disabled && parsed.filtering_enabled {
        return Some("the example turns filtering on by default".to_owned());
    }
    parsed
        .recursion
        .validate(&recursors, parsed.server.query_timeout)
        .err()
        .map(|error| error.to_string())
}

#[test]
fn example_parses_through_all_section_parsers() {
    assert_eq!(problem_with(EXAMPLE_CONFIG, true), None);
}

#[test]
fn example_with_every_commented_key_switched_on_parses_through_all() {
    assert_eq!(
        problem_with(&ExampleDocument::parse(EXAMPLE_CONFIG).enabled(), false),
        None
    );
}

#[test]
fn a_file_without_a_pool_is_reported() {
    assert_eq!(
        problem_with("query_timeout_secs = 5\n", true).as_deref(),
        Some("the example configures no pool")
    );
}

#[test]
fn a_pool_without_a_recursor_member_is_reported() {
    let forwarders_only = r#"
[upstream]
strategy = "ordered_failover"

[[upstream.members]]
name = "quad9"
kind = "forwarder"
addr = "9.9.9.9:53"
"#;
    assert_eq!(
        problem_with(forwarders_only, true).as_deref(),
        Some("the example keeps no recursor member")
    );
}
