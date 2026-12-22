//! `packaging/styx.toml` (issue #100) is the config the container image starts with when
//! none is mounted, so it must load as-is, listen where the image exposes, and find its
//! root hints where the Dockerfile puts them. The image and the systemd unit must also start
//! styx with that config and stop it with the signal it drains on.

use std::net::SocketAddr;
use std::path::Path;

use styx_recursion::application::config::RecursionSection;
use styx_resolution::ServerConfig;

const PACKAGED_CONFIG: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/styx.toml"
));

const DOCKERFILE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/docker/Dockerfile"
));

const UNIT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../packaging/systemd/styx.service"
));

/// Whether the Dockerfile has exactly this instruction, as opposed to a comment naming it.
fn has_instruction(instruction: &str) -> bool {
    DOCKERFILE.lines().any(|line| line.trim() == instruction)
}

/// Whether the unit has exactly this directive, as opposed to a comment naming it.
fn has_directive(directive: &str) -> bool {
    UNIT.lines().any(|line| line.trim() == directive)
}

#[test]
fn the_packaged_config_listens_on_every_address_on_the_exposed_port() {
    let server = ServerConfig::from_toml_str(PACKAGED_CONFIG).unwrap();

    assert_eq!(
        server.listen_addrs,
        vec!["0.0.0.0:53".parse::<SocketAddr>().unwrap()]
    );
    assert!(has_instruction("EXPOSE 53/udp 53/tcp"));
}

#[test]
fn the_packaged_config_resolves_through_the_recursor_alone() {
    let server = ServerConfig::from_toml_str(PACKAGED_CONFIG).unwrap();
    let pool = server.upstream.unwrap();

    let recursors = pool.recursor_names();
    assert_eq!(recursors, vec!["recursor"]);
    assert_eq!(pool.members.len(), 1, "no third-party forwarder");
    assert!(pool.conditional.is_empty());

    let recursion = RecursionSection::from_toml_str(PACKAGED_CONFIG).unwrap();
    recursion
        .validate(&recursors, server.query_timeout)
        .unwrap();
}

#[test]
fn the_packaged_root_hints_are_where_the_image_copies_them() {
    let recursion = RecursionSection::from_toml_str(PACKAGED_CONFIG).unwrap();
    let root_hints = recursion.for_member("recursor").unwrap().root_hints;

    assert_eq!(root_hints, Path::new("/etc/styx/named.root"));
    assert!(has_instruction("COPY named.root /etc/styx/named.root"));
    assert!(has_instruction("COPY styx.toml /etc/styx/styx.toml"));
}

#[test]
fn the_image_runs_styx_with_the_packaged_config() {
    assert!(has_instruction(r#"ENTRYPOINT ["/styx"]"#));
    assert!(has_instruction(r#"CMD ["/etc/styx/styx.toml"]"#));
}

#[test]
fn the_unit_runs_styx_with_the_installed_config() {
    assert!(has_directive(
        "ExecStart=/usr/local/bin/styx /etc/styx/styx.toml"
    ));
}

#[test]
fn the_image_and_the_unit_run_styx_unprivileged() {
    assert!(has_instruction("USER 65532:65532"));
    assert!(has_directive("DynamicUser=yes"));
    assert!(has_directive("AmbientCapabilities=CAP_NET_BIND_SERVICE"));
}

#[test]
fn the_image_and_the_unit_stop_with_the_signal_styx_drains_on() {
    assert!(has_instruction("STOPSIGNAL SIGINT"));
    assert!(has_directive("KillSignal=SIGINT"));
}

#[test]
fn the_image_healthcheck_runs_styx_health() {
    let healthcheck = DOCKERFILE
        .lines()
        .find(|line| line.starts_with("HEALTHCHECK "))
        .unwrap();

    assert!(
        healthcheck.ends_with(r#"CMD ["/styx", "health"]"#),
        "{healthcheck}"
    );
}
