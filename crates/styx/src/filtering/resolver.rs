//! Resolves adlist URL hosts through styx's own upstream pools (ADR 0033).
//!
//! Routes conditional domains to their conditional pool so LAN hostnames never leak to the
//! main pool, queries `A` and `AAAA` concurrently, and skips DNSSEC validation because
//! HTTPS lists are authenticated by TLS certificates.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use styx_core::{Clock, SystemClock};
use styx_filtering::{HostResolutionError, HostResolver};
use styx_proto::{Name, Question, RData, RecordClass, RecordType, ResourceRecord, ResponseCode};

use crate::pools::Pools;

/// Maximum number of CNAME hops followed within one answer section.
const MAX_CNAME_STEPS: usize = 8;

/// Grace window to wait for the second address family once the first has already produced
/// usable IP addresses, avoiding a full `query_timeout` stall on broken single-stack paths.
const SECOND_FAMILY_GRACE: Duration = Duration::from_millis(250);

/// Adapter implementing [`HostResolver`] over [`Pools`].
#[derive(Clone)]
pub struct PoolHostResolver {
    pools: Pools,
    clock: Arc<SystemClock>,
    query_timeout: Duration,
}

impl PoolHostResolver {
    /// Creates a resolver routing hosts via `pools` with a per-query `query_timeout`.
    #[must_use]
    pub const fn new(pools: Pools, clock: Arc<SystemClock>, query_timeout: Duration) -> Self {
        Self {
            pools,
            clock,
            query_timeout,
        }
    }
}

impl HostResolver for PoolHostResolver {
    async fn resolve(&self, host: &Name) -> Result<Vec<IpAddr>, HostResolutionError> {
        let pool = self
            .pools
            .conditional
            .route(host)
            .unwrap_or(&self.pools.main);
        let now = self.clock.now_monotonic();
        let deadline = now.checked_add(self.query_timeout).unwrap_or(now);

        let q_a = Question::new(host.clone(), RecordType::A, RecordClass::In);
        let q_aaaa = Question::new(host.clone(), RecordType::AAAA, RecordClass::In);
        let fut_a = pool.resolve(&q_a, deadline);
        let fut_aaaa = pool.resolve(&q_aaaa, deadline);
        tokio::pin!(fut_a, fut_aaaa);

        let mut addresses = Vec::new();
        let mut last_error = None;

        let first_is_a = tokio::select! {
            res = &mut fut_a => {
                collect_outcome(host, res, &mut addresses, &mut last_error);
                true
            }
            res = &mut fut_aaaa => {
                collect_outcome(host, res, &mut addresses, &mut last_error);
                false
            }
        };

        let second = if first_is_a {
            await_second(&mut fut_aaaa, !addresses.is_empty()).await
        } else {
            await_second(&mut fut_a, !addresses.is_empty()).await
        };
        if let Some(res) = second {
            collect_outcome(host, res, &mut addresses, &mut last_error);
        }

        if addresses.is_empty() {
            let reason = last_error.unwrap_or_else(|| "no A or AAAA records returned".to_owned());
            return Err(HostResolutionError::Failed { reason });
        }
        Ok(addresses)
    }
}

async fn await_second<F, T>(future: &mut std::pin::Pin<&mut F>, have_address: bool) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    if !have_address {
        return Some(future.await);
    }
    tokio::time::timeout(SECOND_FAMILY_GRACE, future).await.ok()
}

fn collect_outcome(
    host: &Name,
    result: Result<styx_core::UpstreamResponse, styx_resolution::PoolError>,
    addresses: &mut Vec<IpAddr>,
    last_error: &mut Option<String>,
) {
    match result {
        Ok(response) => {
            let before = addresses.len();
            extract_addresses(host, &response.message.answers, addresses);
            let rcode = response.message.header.rcode;
            if addresses.len() == before && rcode != ResponseCode::NOERROR {
                *last_error = Some(format!("upstream returned {rcode}"));
            }
        }
        Err(error) => *last_error = Some(error.to_string()),
    }
}

fn extract_addresses(host: &Name, answers: &[ResourceRecord], out: &mut Vec<IpAddr>) {
    let mut current = host.clone();
    let mut visited = Vec::with_capacity(MAX_CNAME_STEPS.saturating_add(1));
    for _ in 0..=MAX_CNAME_STEPS {
        if visited.iter().any(|seen: &Name| seen == &current) {
            return;
        }
        let mut next_cname = None;
        for record in answers {
            if record.owner != current {
                continue;
            }
            match &record.rdata {
                RData::A(address) => push_unique(out, IpAddr::V4(*address)),
                RData::Aaaa(address) => push_unique(out, IpAddr::V6(*address)),
                RData::Cname(target) if next_cname.is_none() => {
                    next_cname = Some(target.clone());
                }
                _ => {}
            }
        }
        visited.push(current);
        let Some(target) = next_cname else {
            return;
        };
        current = target;
    }
}

fn push_unique(out: &mut Vec<IpAddr>, address: IpAddr) {
    if !out.contains(&address) {
        out.push(address);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use styx_proto::Ttl;
    use styx_recursion::application::config::RecursionSection;
    use styx_resolution::ServerConfig;
    use styx_testkit::{FakeNameServer, FakeRole, ZoneScript};

    use super::*;
    use crate::recursion_wiring::RecursionWiring;

    fn a_record(name: &str, ip: Ipv4Addr) -> ResourceRecord {
        ResourceRecord::new(
            Name::from_ascii(name).unwrap(),
            RecordType::A,
            RecordClass::In,
            Ttl::from_secs(60),
            RData::A(ip),
        )
    }

    fn aaaa_record(name: &str, ip: Ipv6Addr) -> ResourceRecord {
        ResourceRecord::new(
            Name::from_ascii(name).unwrap(),
            RecordType::AAAA,
            RecordClass::In,
            Ttl::from_secs(60),
            RData::Aaaa(ip),
        )
    }

    async fn build_pools(main: SocketAddr, router: SocketAddr) -> (Pools, Arc<SystemClock>) {
        let config = ServerConfig::from_toml_str(&format!(
            r#"
listen_addrs = ["127.0.0.1:0"]

[upstream]
strategy = "ordered_failover"

[[upstream.members]]
name = "main"
kind = "forwarder"
addr = "{main}"

[[upstream.conditional]]
domains = ["lan"]

[[upstream.conditional.members]]
name = "router"
kind = "forwarder"
addr = "{router}"
"#
        ))
        .unwrap();
        let pool_config = config.upstream.as_ref().unwrap();
        let clock = Arc::new(SystemClock::new());
        let recursion = RecursionWiring::load(
            RecursionSection::default(),
            pool_config,
            config.query_timeout,
            &clock,
        )
        .await
        .unwrap();
        let pools = Pools::build(pool_config, &recursion, &clock).unwrap();
        (pools, clock)
    }

    #[tokio::test]
    async fn conditional_host_routes_only_to_conditional_pool() {
        let main = FakeNameServer::start(FakeRole::Authoritative, ZoneScript::new())
            .await
            .unwrap();
        let router = FakeNameServer::start(
            FakeRole::Authoritative,
            ZoneScript::new().answer(
                "lists.lan.",
                RecordType::A,
                vec![a_record("lists.lan.", Ipv4Addr::new(192, 168, 1, 50))],
            ),
        )
        .await
        .unwrap();
        let (pools, clock) = build_pools(main.udp_addr(), router.udp_addr()).await;
        let resolver = PoolHostResolver::new(pools, clock, Duration::from_secs(2));

        let addrs = resolver
            .resolve(&Name::from_ascii("lists.lan.").unwrap())
            .await
            .unwrap();
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))]);
        assert_eq!(main.received().len(), 0);
        assert_eq!(router.received().len(), 2);
    }

    #[tokio::test]
    async fn public_host_routes_to_main_pool() {
        let main = FakeNameServer::start(
            FakeRole::Authoritative,
            ZoneScript::new()
                .answer(
                    "lists.example.com.",
                    RecordType::A,
                    vec![a_record(
                        "lists.example.com.",
                        Ipv4Addr::new(198, 51, 100, 1),
                    )],
                )
                .answer(
                    "lists.example.com.",
                    RecordType::AAAA,
                    vec![aaaa_record(
                        "lists.example.com.",
                        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                    )],
                ),
        )
        .await
        .unwrap();
        let router = FakeNameServer::start(FakeRole::Authoritative, ZoneScript::new())
            .await
            .unwrap();
        let (pools, clock) = build_pools(main.udp_addr(), router.udp_addr()).await;
        let resolver = PoolHostResolver::new(pools, clock, Duration::from_secs(2));

        let addrs = resolver
            .resolve(&Name::from_ascii("lists.example.com.").unwrap())
            .await
            .unwrap();
        assert!(addrs.contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
        assert!(addrs.contains(&IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))));
        assert_eq!(main.received().len(), 2);
        assert_eq!(router.received().len(), 0);
    }

    fn cname_record(owner: &str, target: &str) -> ResourceRecord {
        ResourceRecord::new(
            Name::from_ascii(owner).unwrap(),
            RecordType::CNAME,
            RecordClass::In,
            Ttl::from_secs(60),
            RData::Cname(Name::from_ascii(target).unwrap()),
        )
    }

    #[test]
    fn extract_addresses_follows_cname_chain_and_stops_on_cycles() {
        let alias = Name::from_ascii("lists.example.com.").unwrap();
        let v4 = Ipv4Addr::new(203, 0, 113, 9);
        let v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 9);
        let answers = vec![
            a_record("edge.example.com.", v4),
            cname_record("lists.example.com.", "cdn.example.com."),
            cname_record("cdn.example.com.", "edge.example.com."),
            aaaa_record("edge.example.com.", v6),
            a_record("edge.example.com.", v4),
        ];

        let mut out = Vec::new();
        extract_addresses(&alias, &answers, &mut out);
        assert_eq!(out, vec![IpAddr::V4(v4), IpAddr::V6(v6)]);

        let cycle = vec![
            cname_record("a.example.com.", "b.example.com."),
            cname_record("b.example.com.", "a.example.com."),
        ];
        let mut cycle_out = Vec::new();
        extract_addresses(
            &Name::from_ascii("a.example.com.").unwrap(),
            &cycle,
            &mut cycle_out,
        );
        assert!(cycle_out.is_empty());
    }

    #[tokio::test]
    async fn one_family_timeout_returns_promptly_with_other_family_address() {
        let pending = std::future::pending::<()>();
        tokio::pin!(pending);
        let started = std::time::Instant::now();
        let outcome = await_second(&mut pending, true).await;
        assert!(outcome.is_none());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}, expected grace timeout",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn failure_rcode_is_preserved_in_error_reason() {
        let main = FakeNameServer::start(
            FakeRole::Authoritative,
            ZoneScript::new().rcode("missing.example.com.", None, ResponseCode::NXDOMAIN),
        )
        .await
        .unwrap();
        let router = FakeNameServer::start(FakeRole::Authoritative, ZoneScript::new())
            .await
            .unwrap();
        let (pools, clock) = build_pools(main.udp_addr(), router.udp_addr()).await;
        let resolver = PoolHostResolver::new(pools, clock, Duration::from_secs(2));

        let error = resolver
            .resolve(&Name::from_ascii("missing.example.com.").unwrap())
            .await
            .unwrap_err();
        let rendered = error.to_string();
        assert!(
            rendered.contains("NXDOMAIN"),
            "expected NXDOMAIN in {rendered}"
        );
    }
}
