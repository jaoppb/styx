//! Pool and upstream configuration types, TOML parsing, and validation.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use serde::Deserialize;
use styx_proto::{Name, RecordType};

use styx_core::UpstreamKind;

use crate::domain::circuit::CircuitConfig;
use crate::domain::edns::EdnsBufferSize;
use crate::domain::error::ConfigError;
use crate::domain::probe::{CanaryConfig, ProbeConfig};
use crate::domain::selection::StrategyName;
use crate::domain::weight::Weight;

mod conditional;

pub use conditional::ConditionalConfig;

/// Timeout budgets for an upstream provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// UDP query timeout.
    pub udp: Duration,
    /// TCP connection and query timeout.
    pub tcp: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            udp: Duration::from_secs(2),
            tcp: Duration::from_secs(3),
        }
    }
}

/// Description of a single upstream provider in configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamConfig {
    /// Human-readable provider name.
    pub name: String,
    /// Upstream kind (forwarder or recursor).
    pub kind: UpstreamKind,
    /// Remote socket address.
    pub addr: SocketAddr,
    /// Relative selection weight.
    pub weight: Weight,
    /// Optional custom canary override.
    pub canary: Option<CanaryConfig>,
    /// Configured query timeouts.
    pub timeouts: Timeouts,
    /// Advertised EDNS buffer size.
    pub edns_buffer: EdnsBufferSize,
}

/// Top-level configuration for an upstream pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolConfig {
    /// Selection strategy across pool members.
    pub strategy: StrategyName,
    /// List of upstream member configurations.
    pub members: Vec<UpstreamConfig>,
    /// Probing configuration.
    pub probe: ProbeConfig,
    /// Circuit breaker policy configuration.
    pub circuit: CircuitConfig,
    /// Zones forwarded to their own pool instead of `members`.
    pub conditional: Vec<ConditionalConfig>,
}

impl PoolConfig {
    /// Parses and validates a `PoolConfig` from a TOML string.
    ///
    /// # Errors
    /// Returns [`ConfigError`] on invalid syntax, empty pool, EDNS buffer size below floor,
    /// recursor canary that does not require descent, a member name listed more than once
    /// in the pool or in one `[[conditional]]` entry, or an invalid `[[conditional]]`
    /// entry: no domains or no members, the root or a `*` label as a domain, a domain
    /// listed more than once, or a member that is a recursor or sets `weight`.
    pub fn from_toml_str(content: &str) -> Result<Self, ConfigError> {
        let raw: RawPoolConfig = toml::from_str(content)?;
        Self::from_raw(raw)
    }

    /// Parses and validates a `PoolConfig` from a TOML value.
    ///
    /// # Errors
    /// Returns [`ConfigError`] on invalid syntax, empty pool, EDNS buffer size below floor,
    /// recursor canary that does not require descent, a member name listed more than once
    /// in the pool or in one `[[conditional]]` entry, or an invalid `[[conditional]]`
    /// entry: no domains or no members, the root or a `*` label as a domain, a domain
    /// listed more than once, or a member that is a recursor or sets `weight`.
    pub fn from_toml_value(val: toml::Value) -> Result<Self, ConfigError> {
        let raw: RawPoolConfig = val.try_into().map_err(ConfigError::from)?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawPoolConfig) -> Result<Self, ConfigError> {
        if raw.members.is_empty() {
            return Err(ConfigError::EmptyPool);
        }

        if raw.strategy == StrategyName::Race {
            tracing::warn!(
                "race selection configured; privacy hazard: every query is broadcast to all providers simultaneously"
            );
        }

        let mut members = Vec::with_capacity(raw.members.len());
        for member in raw.members {
            members.push(parse_member(member)?);
        }
        reject_repeated_names(&members)?;

        Ok(Self {
            strategy: raw.strategy,
            members,
            probe: resolve_probe(raw.probe),
            circuit: resolve_circuit(raw.circuit),
            conditional: conditional::parse_conditionals(raw.conditional)?,
        })
    }

    /// Names of every pool member configured as a recursor, in pool order.
    #[must_use]
    pub fn recursor_names(&self) -> Vec<&str> {
        self.members
            .iter()
            .filter(|member| member.kind == UpstreamKind::Recursor)
            .map(|member| member.name.as_str())
            .collect()
    }
}

fn resolve_probe(raw: RawProbeConfig) -> ProbeConfig {
    let defaults = ProbeConfig::default();
    ProbeConfig {
        idle_window: raw
            .idle_window_secs
            .map_or(defaults.idle_window, Duration::from_secs),
        down_retry_interval: raw
            .down_retry_secs
            .map_or(defaults.down_retry_interval, Duration::from_secs),
        tick: raw.tick_secs.map_or(defaults.tick, Duration::from_secs),
    }
}

fn resolve_circuit(raw: RawCircuitConfig) -> CircuitConfig {
    let defaults = CircuitConfig::default();
    CircuitConfig {
        failure_threshold: raw.failure_threshold.unwrap_or(defaults.failure_threshold),
        open_cooldown: raw
            .open_cooldown_secs
            .map_or(defaults.open_cooldown, Duration::from_secs),
        half_open_successes: raw
            .half_open_successes
            .unwrap_or(defaults.half_open_successes),
    }
}

const fn upstream_kind(raw: RawUpstreamKind) -> UpstreamKind {
    match raw {
        RawUpstreamKind::Forwarder => UpstreamKind::Forwarder,
        RawUpstreamKind::Recursor => UpstreamKind::Recursor,
    }
}

fn parse_canary(kind: UpstreamKind, raw: RawCanaryConfig) -> Result<CanaryConfig, ConfigError> {
    let qname = Name::from_ascii(&raw.qname)
        .map_err(|e| ConfigError::Invalid(format!("invalid canary name: {e}")))?;
    let qtype = match raw.qtype.to_uppercase().as_str() {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        "NS" => RecordType::NS,
        "TXT" => RecordType::TXT,
        other => {
            return Err(ConfigError::Invalid(format!(
                "unsupported canary qtype: {other}"
            )))
        }
    };
    let timeout = raw.timeout_ms.map_or_else(
        || CanaryConfig::for_kind(kind).timeout,
        Duration::from_millis,
    );
    let canary = CanaryConfig {
        qname,
        qtype,
        timeout,
    };

    if matches!(kind, UpstreamKind::Recursor)
        && (canary.qname == Name::root() || canary.qname.labels().len() < 2)
    {
        return Err(ConfigError::CanaryNotDescending);
    }

    Ok(canary)
}

fn reject_recursor_transport_keys(member: &RawUpstreamConfig) -> Result<(), ConfigError> {
    let set_keys = [
        ("edns_buffer", member.edns_buffer.is_some()),
        ("udp_timeout_ms", member.udp_timeout_ms.is_some()),
        ("tcp_timeout_ms", member.tcp_timeout_ms.is_some()),
    ];
    let keys: Vec<_> = set_keys
        .into_iter()
        .filter_map(|(key, set)| set.then_some(key))
        .collect();
    if keys.is_empty() {
        return Ok(());
    }
    Err(ConfigError::RecursorMemberKeys {
        member: member.name.clone(),
        keys,
    })
}

/// A pool finds a member, and so its health, by name. Pools do not share that state, so
/// the same name in two of them is fine.
fn reject_repeated_names(members: &[UpstreamConfig]) -> Result<(), ConfigError> {
    let mut seen = HashSet::new();
    match members
        .iter()
        .find(|member| !seen.insert(member.name.as_str()))
    {
        Some(member) => Err(ConfigError::Invalid(format!(
            "upstream member `{}` is listed more than once in the same pool",
            member.name
        ))),
        None => Ok(()),
    }
}

fn parse_member(member: RawUpstreamConfig) -> Result<UpstreamConfig, ConfigError> {
    let kind = upstream_kind(member.kind);
    if kind == UpstreamKind::Recursor {
        reject_recursor_transport_keys(&member)?;
    }
    let edns_buffer = match member.edns_buffer {
        Some(octets) => EdnsBufferSize::new(octets)?,
        None => EdnsBufferSize::default(),
    };

    let canary = member
        .canary
        .map(|raw_canary| parse_canary(kind, raw_canary))
        .transpose()?;

    let default_timeouts = Timeouts::default();
    let timeouts = Timeouts {
        udp: member
            .udp_timeout_ms
            .map_or(default_timeouts.udp, Duration::from_millis),
        tcp: member
            .tcp_timeout_ms
            .map_or(default_timeouts.tcp, Duration::from_millis),
    };

    Ok(UpstreamConfig {
        name: member.name,
        kind,
        addr: member.addr,
        weight: member.weight.map_or_else(Weight::default, Weight::new),
        canary,
        timeouts,
        edns_buffer,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPoolConfig {
    strategy: StrategyName,
    #[serde(default)]
    members: Vec<RawUpstreamConfig>,
    #[serde(default)]
    probe: RawProbeConfig,
    #[serde(default)]
    circuit: RawCircuitConfig,
    #[serde(default)]
    conditional: Vec<conditional::RawConditionalConfig>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RawUpstreamKind {
    Forwarder,
    Recursor,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpstreamConfig {
    name: String,
    kind: RawUpstreamKind,
    addr: SocketAddr,
    weight: Option<u32>,
    canary: Option<RawCanaryConfig>,
    edns_buffer: Option<u16>,
    udp_timeout_ms: Option<u64>,
    tcp_timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCanaryConfig {
    qname: String,
    qtype: String,
    timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProbeConfig {
    idle_window_secs: Option<u64>,
    down_retry_secs: Option<u64>,
    tick_secs: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCircuitConfig {
    failure_threshold: Option<u32>,
    open_cooldown_secs: Option<u64>,
    half_open_successes: Option<u32>,
}

#[cfg(test)]
mod schema_keys;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_pool_config_empty_fails() {
        let toml = r#"
            strategy = "ordered_failover"
            members = []
        "#;
        assert!(matches!(
            PoolConfig::from_toml_str(toml),
            Err(ConfigError::EmptyPool)
        ));
    }

    #[test]
    fn test_parse_pool_config_edns_floor() {
        let toml = r#"
            strategy = "round_robin"
            [[members]]
            name = "cf"
            kind = "forwarder"
            addr = "1.1.1.1:53"
            edns_buffer = 500
        "#;
        assert!(matches!(
            PoolConfig::from_toml_str(toml),
            Err(ConfigError::EdnsBufferTooSmall(500))
        ));
    }

    #[test]
    fn test_recursor_member_rejects_keys_it_would_ignore() {
        for key_line in [
            "udp_timeout_ms = 300",
            "tcp_timeout_ms = 300",
            "edns_buffer = 1232",
        ] {
            let toml = format!(
                "strategy = \"ordered_failover\"\n[[members]]\nname = \"rec\"\n\
                 kind = \"recursor\"\naddr = \"0.0.0.0:0\"\n{key_line}\n"
            );
            let expected_key = key_line.split(' ').next().unwrap_or_default();
            let error = PoolConfig::from_toml_str(&toml).expect_err("key must be rejected");
            assert!(
                matches!(
                    error,
                    ConfigError::RecursorMemberKeys { ref member, ref keys }
                        if member == "rec" && keys == &[expected_key]
                ),
                "{key_line} on a recursor member must be rejected: {error:?}"
            );
            let message = error.to_string();
            if expected_key == "edns_buffer" {
                assert!(
                    message.contains("no recursor equivalent")
                        && !message.contains("[recursion.members."),
                    "{message}"
                );
            } else {
                assert!(message.contains("[recursion.members.rec]"), "{message}");
            }
        }
    }

    #[test]
    fn test_recursor_member_reports_every_ignored_key_at_once() {
        let toml = "strategy = \"ordered_failover\"\n[[members]]\nname = \"rec\"\n\
                    kind = \"recursor\"\naddr = \"0.0.0.0:0\"\nedns_buffer = 1232\n\
                    udp_timeout_ms = 300\ntcp_timeout_ms = 300\n";
        let error = PoolConfig::from_toml_str(toml).expect_err("keys must be rejected");
        assert!(
            matches!(
                error,
                ConfigError::RecursorMemberKeys { ref keys, .. }
                    if keys == &["edns_buffer", "udp_timeout_ms", "tcp_timeout_ms"]
            ),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(
            message
                .contains("set `udp_timeout_ms`, `tcp_timeout_ms` under [recursion.members.rec]")
                && message.contains("edns_buffer has no recursor equivalent"),
            "{message}"
        );
    }

    #[test]
    fn test_parse_pool_config_valid() {
        let toml = r#"
            strategy = "weighted"
            [[members]]
            name = "cf"
            kind = "forwarder"
            addr = "1.1.1.1:53"
            weight = 10
            edns_buffer = 1232

            [[members]]
            name = "quad9"
            kind = "forwarder"
            addr = "9.9.9.9:53"
            weight = 20
        "#;
        let pool = PoolConfig::from_toml_str(toml).expect("valid config");
        assert_eq!(pool.strategy, StrategyName::Weighted);
        assert_eq!(pool.members.len(), 2);
        assert_eq!(pool.members[0].weight.value(), 10);
        assert_eq!(pool.members[1].weight.value(), 20);
    }

    fn pool_with_member_names(names: [&str; 2]) -> Result<PoolConfig, ConfigError> {
        let [first, second] = names;
        PoolConfig::from_toml_str(&format!(
            r#"
            strategy = "ordered_failover"
            [[members]]
            name = "{first}"
            kind = "recursor"
            addr = "0.0.0.0:0"
            [[members]]
            name = "{second}"
            kind = "forwarder"
            addr = "9.9.9.9:53"
            "#
        ))
    }

    #[test]
    fn a_member_name_repeated_in_the_pool_is_rejected_by_name() {
        let error = pool_with_member_names(["twin", "twin"]).expect_err("repeated name");
        assert!(
            matches!(&error, ConfigError::Invalid(text)
                if text.contains("`twin`") && text.contains("listed more than once")),
            "{error:?}"
        );
    }

    #[test]
    fn member_names_that_differ_only_in_case_are_distinct_like_their_ids() {
        assert!(pool_with_member_names(["twin", "Twin"]).is_ok());
    }
}
