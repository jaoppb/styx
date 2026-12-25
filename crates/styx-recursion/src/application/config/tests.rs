use crate::domain::budget::{
    DEFAULT_MAX_CNAME_CHAIN, DEFAULT_MAX_DEPTH, DEFAULT_MAX_OUTBOUND_QUERIES, DEFAULT_WALL_CLOCK,
};
use crate::domain::error::MemberConfigError;

use super::*;

const TWO_RECURSORS: &str = r#"
[recursion]
root_hints = "/etc/named.root"
wall_clock_ms = 3000
udp_timeout_ms = 700

[recursion.members.recursor-v4]
use_ipv6 = false
max_outbound_queries = 32

[recursion.members.recursor-far]
root_hints = "/srv/other.root"
wall_clock_ms = 4500
tcp_timeout_ms = 2500
max_servers = 50
"#;

/// A whole-query deadline every timeout in these fixtures fits inside.
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

fn section(text: &str) -> RecursionSection {
    RecursionSection::from_toml_str(text).unwrap()
}

#[test]
fn each_member_merges_its_overrides_over_the_shared_section_and_the_defaults() {
    let section = section(TWO_RECURSORS);

    let v4 = section.for_member("recursor-v4").unwrap();
    assert_eq!(v4.root_hints, PathBuf::from("/etc/named.root"));
    assert_eq!(
        v4.settings(),
        RecursorSettings {
            limits: DescentLimits::new(
                DEFAULT_MAX_DEPTH,
                32,
                DEFAULT_MAX_CNAME_CHAIN,
                Duration::from_millis(3000),
            )
            .unwrap(),
            use_ipv6: false,
        }
    );
    assert_eq!(v4.udp_timeout, Duration::from_millis(700));
    assert_eq!(v4.tcp_timeout, DEFAULT_TCP_TIMEOUT);
    assert_eq!(v4.capacity, InfraCapacity::default());

    let far = section.for_member("recursor-far").unwrap();
    assert_eq!(far.root_hints, PathBuf::from("/srv/other.root"));
    assert_eq!(
        far.settings(),
        RecursorSettings {
            limits: DescentLimits::new(
                DEFAULT_MAX_DEPTH,
                DEFAULT_MAX_OUTBOUND_QUERIES,
                DEFAULT_MAX_CNAME_CHAIN,
                Duration::from_millis(4500),
            )
            .unwrap(),
            use_ipv6: true,
        }
    );
    assert_eq!(far.udp_timeout, Duration::from_millis(700));
    assert_eq!(far.tcp_timeout, Duration::from_millis(2500));
    assert_eq!(far.capacity.max_servers, 50);
    assert_eq!(far.capacity.max_delegations, DEFAULT_MAX_DELEGATIONS);
}

#[test]
fn a_member_without_overrides_takes_the_shared_section() {
    let section = section("[recursion]\nroot_hints = \"/etc/named.root\"\n");
    let config = section.for_member("recursor").unwrap();
    assert_eq!(config.limits, DescentLimits::default());
    assert!(config.use_ipv6);
}

#[test]
fn a_member_naming_its_own_root_hints_needs_no_shared_section() {
    let section = section("[recursion.members.solo]\nroot_hints = \"/etc/named.root\"\n");
    assert!(section.for_member("solo").is_ok());
    assert_eq!(
        section.for_member("other"),
        Err(ConfigError::member(
            "other",
            MemberConfigError::MissingRootHints
        ))
    );
}

#[test]
fn without_any_recursion_section_a_recursor_has_no_root_hints() {
    let section = section("listen_addrs = []");
    assert_eq!(section, RecursionSection::default());
    assert_eq!(
        section.for_member("recursor"),
        Err(ConfigError::member(
            "recursor",
            MemberConfigError::MissingRootHints
        ))
    );
}

#[test]
fn an_unknown_key_in_a_member_override_names_the_member() {
    let typo =
        "[recursion]\nroot_hints = \"x\"\n[recursion.members.recursor-v4]\nuse_ip6 = false\n";
    let error = RecursionSection::from_toml_str(typo).unwrap_err();
    assert!(
        matches!(&error, ConfigError::Member { member, reason }
            if member == "recursor-v4" && matches!(reason, MemberConfigError::Toml(_))),
        "{error:?}"
    );
    let message = error.to_string();
    assert!(
        message.contains("recursor-v4") && message.contains("use_ip6"),
        "{message}"
    );
}

#[test]
fn a_zero_limit_in_a_member_override_names_the_member() {
    let zero = "[recursion]\nroot_hints = \"x\"\n[recursion.members.recursor-v4]\nmax_depth = 0\n";
    assert_eq!(
        section(zero).for_member("recursor-v4"),
        Err(ConfigError::member(
            "recursor-v4",
            MemberConfigError::ZeroLimit("max_depth")
        ))
    );
}

#[test]
fn zero_limits_and_unknown_keys_in_the_shared_section_are_rejected() {
    let zero = "[recursion]\nroot_hints = \"x\"\nmax_depth = 0\n";
    assert_eq!(
        RecursionSection::from_toml_str(zero),
        Err(ConfigError::ZeroLimit("max_depth"))
    );
    let typo = "[recursion]\nroot_hints = \"x\"\nmax_dept = 3\n";
    assert!(matches!(
        RecursionSection::from_toml_str(typo),
        Err(ConfigError::Toml(_))
    ));
    let bad_members = "[recursion]\nroot_hints = \"x\"\nmembers = \"recursor\"\n";
    assert!(matches!(
        RecursionSection::from_toml_str(bad_members),
        Err(ConfigError::Toml(_))
    ));
}

#[test]
fn a_zero_shared_limit_is_rejected_even_when_every_member_overrides_it() {
    let zero_shared = "[recursion]\nroot_hints = \"x\"\nmax_depth = 0\n\
                       [recursion.members.recursor-v4]\nmax_depth = 8\n\
                       [recursion.members.recursor-far]\nmax_depth = 12\n";
    assert_eq!(
        RecursionSection::from_toml_str(zero_shared),
        Err(ConfigError::ZeroLimit("max_depth"))
    );
}

#[test]
fn an_override_for_a_name_that_is_not_a_recursor_is_rejected() {
    let section = section(TWO_RECURSORS);
    assert_eq!(
        section.check_overrides(&["recursor-v4", "recursor-far", "quad9"]),
        Ok(())
    );
    assert_eq!(
        section.check_overrides(&["recursor-v4"]),
        Err(ConfigError::UnknownMember("recursor-far".to_owned()))
    );
}

#[test]
fn validate_checks_overrides_and_resolves_every_recursor() {
    let section = section(TWO_RECURSORS);
    let resolved = section
        .validate(&["recursor-v4", "recursor-far"], QUERY_TIMEOUT)
        .expect("both recursors validate");
    assert_eq!(resolved.len(), 2);
    assert!(!resolved["recursor-v4"].use_ipv6);
    assert_eq!(resolved["recursor-far"].capacity.max_servers, 50);

    assert_eq!(
        section.validate(&["recursor-v4"], QUERY_TIMEOUT),
        Err(ConfigError::UnknownMember("recursor-far".to_owned()))
    );
}

#[test]
fn a_member_can_enable_ipv6_over_a_disabled_global_default() {
    let section = section(
        "[recursion]\nroot_hints = \"x\"\nuse_ipv6 = false\n\
         [recursion.members.v6]\nuse_ipv6 = true\n",
    );
    assert!(section.for_member("v6").unwrap().use_ipv6);
    assert!(!section.for_member("plain").unwrap().use_ipv6);
}

#[test]
fn a_wrong_typed_member_value_fails_naming_the_member() {
    let bad_type =
        "[recursion]\nroot_hints = \"x\"\n[recursion.members.recursor-v4]\nmax_depth = \"deep\"\n";
    let error = RecursionSection::from_toml_str(bad_type).unwrap_err();
    assert!(
        matches!(&error, ConfigError::Member { member, reason }
            if member == "recursor-v4" && matches!(reason, MemberConfigError::Toml(_))),
        "{error:?}"
    );
    assert!(error.to_string().contains("recursor-v4"), "{error}");
}

#[test]
fn zero_wall_clock_or_outbound_queries_in_a_member_names_the_member() {
    for (field, key) in [
        ("wall_clock", "wall_clock_ms"),
        ("max_outbound_queries", "max_outbound_queries"),
    ] {
        let toml = format!(
            "[recursion]\nroot_hints = \"x\"\n[recursion.members.recursor-v4]\n{key} = 0\n"
        );
        assert_eq!(
            section(&toml).for_member("recursor-v4"),
            Err(ConfigError::member(
                "recursor-v4",
                MemberConfigError::ZeroLimit(field)
            ))
        );
    }
}

#[test]
fn a_stray_member_override_without_defaults_is_rejected_by_validate() {
    let section = section("[recursion.members.stray]\nroot_hints = \"x\"\n");
    assert_eq!(
        section.validate(&[], QUERY_TIMEOUT),
        Err(ConfigError::UnknownMember("stray".to_owned()))
    );
}

#[test]
fn validate_rejects_a_per_exchange_timeout_that_reaches_the_query_deadline() {
    let section = section(
        "[recursion]\nroot_hints = \"x\"\nwall_clock_ms = 1000\n\
         [recursion.members.recursor-far]\ntcp_timeout_ms = 2500\n",
    );
    let recursors = ["recursor-v4", "recursor-far"];

    assert!(section
        .validate(&recursors, Duration::from_millis(2501))
        .is_ok());
    assert_eq!(
        section.validate(&recursors, Duration::from_millis(2500)),
        Err(ConfigError::ExchangeTimeoutOutlastsDeadline {
            member: "recursor-far".to_owned(),
            timeout: Duration::from_millis(2500),
            query_timeout: Duration::from_millis(2500),
        })
    );
}

#[test]
fn a_shared_timeout_past_the_deadline_names_the_member_that_inherits_it() {
    let section = section(
        "[recursion]\nroot_hints = \"x\"\nwall_clock_ms = 1000\nudp_timeout_ms = 2500\n\
         [recursion.members.fast]\nudp_timeout_ms = 500\n",
    );
    let error = section
        .validate(&["fast", "slow.v4"], Duration::from_secs(2))
        .unwrap_err();

    assert_eq!(
        error,
        ConfigError::ExchangeTimeoutOutlastsDeadline {
            member: "slow.v4".to_owned(),
            timeout: Duration::from_millis(2500),
            query_timeout: Duration::from_secs(2),
        }
    );
    let message = error.to_string();
    assert!(
        message.contains(r#"[recursion.members."slow.v4"]"#),
        "{message}"
    );
}

#[test]
fn validate_judges_the_built_in_wall_clock_when_none_is_set() {
    let section = section("[recursion]\nroot_hints = \"x\"\n");

    assert!(section
        .validate(&["rec.v4"], DEFAULT_WALL_CLOCK + Duration::from_millis(1))
        .is_ok());
    let error = section
        .validate(&["rec.v4"], DEFAULT_WALL_CLOCK)
        .unwrap_err();
    assert_eq!(
        error,
        ConfigError::WallClockOutlastsDeadline {
            member: "rec.v4".to_owned(),
            wall_clock: DEFAULT_WALL_CLOCK,
            query_timeout: DEFAULT_WALL_CLOCK,
        }
    );
    let message = error.to_string();
    assert!(
        message.contains(r#"[recursion.members."rec.v4"]"#),
        "{message}"
    );
}
