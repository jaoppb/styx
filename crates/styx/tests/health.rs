//! `styx health` (issue #100), the container healthcheck: it exits 0 when a styx listener
//! answers, and non-zero when nothing does, without depending on the upstreams.

// The helpers below sit outside `#[test]` functions, where clippy's allowances stop.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Output;

use common::{run_to_exit, scratch, text, RunningStyx};

/// A config whose only upstream is `silent`, a socket that never answers: a check that went
/// through an upstream would wait out the query timeout instead of passing.
async fn write_config(dir: &Path, silent: SocketAddr) -> PathBuf {
    tokio::fs::create_dir_all(dir).await.unwrap();
    let path = dir.join("styx.toml");
    tokio::fs::write(
        &path,
        format!(
            "listen_addrs = [\"127.0.0.1:0\"]\n\n\
             [upstream]\nstrategy = \"ordered_failover\"\n\n\
             [[upstream.members]]\nname = \"silent\"\nkind = \"forwarder\"\naddr = \"{silent}\"\n"
        ),
    )
    .await
    .unwrap();
    path
}

const LISTENER_ACTIVE: &str = "DNS listener active";

/// The address of the listener a `DNS listener active` log line names. The line may carry
/// ANSI colour codes around the field name, so the address is read after its host.
fn listener_address(log: &str) -> Option<SocketAddr> {
    let (_, rest) = log.split_once(LISTENER_ACTIVE)?;
    let (_, port) = rest.split_once("127.0.0.1:")?;
    let digits: String = port.chars().take_while(char::is_ascii_digit).collect();
    Some(SocketAddr::from(([127, 0, 0, 1], digits.parse().ok()?)))
}

fn health(args: &[&str]) -> Output {
    let args: Vec<String> = std::iter::once("health")
        .chain(args.iter().copied())
        .map(str::to_owned)
        .collect();
    run_to_exit(&args)
}

#[tokio::test]
async fn health_passes_against_a_running_resolver_whose_upstream_never_answers() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let config = write_config(&scratch(), silent.local_addr().unwrap()).await;
    let resolver = RunningStyx::start_until_logged(&config, LISTENER_ACTIVE);
    let address = listener_address(resolver.log()).unwrap();

    let output = health(&[&address.to_string()]);

    // A check routed to the silent upstream would get no answer within its own timeout,
    // which is shorter than the resolver's query timeout.
    assert!(output.status.success(), "{}", text(&output.stderr));
}

#[test]
fn health_fails_when_a_bound_socket_never_answers() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = silent.local_addr().unwrap();

    let output = health(&[&address.to_string()]);

    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(stderr.contains(&address.to_string()), "{stderr}");
    assert!(stderr.contains("timed out"), "{stderr}");
}

#[test]
fn health_fails_naming_the_address_when_nothing_answers() {
    let free = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = free.local_addr().unwrap();
    drop(free);

    let output = health(&[&address.to_string()]);

    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(stderr.contains(&address.to_string()), "{stderr}");
}

#[test]
fn health_rejects_a_host_name_showing_what_an_address_looks_like() {
    let output = health(&["localhost"]);

    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    for expected in ["localhost", "127.0.0.1:53", "[::1]:53"] {
        assert!(stderr.contains(expected), "{stderr}");
    }
}

#[test]
fn health_refuses_surplus_arguments_with_its_usage() {
    let output = health(&["127.0.0.1:53", "surplus"]);

    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(stderr.contains("usage: styx health [address]"), "{stderr}");
}

#[test]
fn health_help_prints_its_usage() {
    for flag in ["-h", "--help"] {
        let output = health(&[flag]);

        assert!(output.status.success(), "{flag}: {}", text(&output.stderr));
        assert_eq!(
            text(&output.stdout),
            "usage: styx health [address]\n",
            "{flag}"
        );
    }
}
