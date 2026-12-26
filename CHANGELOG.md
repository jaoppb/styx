# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- DNSSEC validation on every answer from the main pool, forwarded or recursed, against the
  pinned IANA root anchors. A Secure answer carries AD for a client that set DO or AD,
  except an NXDOMAIN or NODATA for the name asked itself (not one reached through an alias)
  served from the cache, which loses it for now (#175); AD from an upstream is never passed
  on. The failure mode is `WarnOnly` for now and is not configurable: a Bogus or
  Indeterminate verdict raises a throttled `warn` (with per-answer detail at `debug`) and
  the answer is served without AD and cached for 5 s at most, until the differential run
  against unbound has been read. Once it is `HardFail`, a Bogus verdict is SERVFAIL, and so
  is an Indeterminate one unless no trust anchor covers the name (`NoPathToAnchor`); a
  client that set CD gets the answer without AD instead. A Secure answer is never cached
  past its signatures' expiration, and its TTL is cut to the original TTL they sign
  (`ttl_floor_secs` still applies). Answers from a conditional route are not validated. See
  ADR 0031.
- DNS over TLS and DNS over HTTPS (HTTP/2, `GET` and `POST`) listeners, configured in a new
  `[tls]` section and off by default. They answer through the same pipeline as UDP and TCP.
  An operator certificate is named with `cert_path` and `key_path`; without them styx
  generates a self-signed certificate once, keeps it in `self_signed_dir`, and logs its SPKI
  pin on that first boot. `styx pin [config]` prints the pin again. Connection, handshake,
  idle, stream, per-connection query and request-body bounds are `[tls]` keys.
  `allow_networks` and `deny_networks` apply to both, closing a refused client's
  connection before the TLS handshake. See `docs/operator/encrypted-inbound.md`.
- `[cache]` takes `ttl_floor_secs`, `ttl_ceiling_secs` and `negative_ttl_ceiling_secs`,
  defaulting to 5, 86400 and 300 seconds. A floor above the ceiling is a startup error.
  An answer whose TTL is 0 after the clamp is served but not stored, so
  `negative_ttl_ceiling_secs = 0` turns negative caching off.
- The answer cache's counters are logged at `debug` every 60 seconds.
- `filter_aaaa = true` at the top of `styx.toml` answers every AAAA question NOERROR with
  no records, without asking an upstream and without caching the reply, so clients fall
  back to IPv4. Local records, locally served names such as `localhost` and blocked names
  keep their own answers. Off by default. HTTPS and SVCB answers may still carry an
  `ipv6hint`.
- Recursion settings can be overridden per recursor member: a
  `[recursion.members.<name>]` table sets any `[recursion]` key for that member alone,
  and unset keys fall back to `[recursion]`, then to the built-in defaults. A member that
  sets its own `root_hints` needs no `[recursion]` section. An override table that names no
  recursor member of the pool is a startup error. Recursion diagnostics are kept per
  member name, so recursors with distinct names no longer overwrite each other's
  snapshot.
- `allow_networks` and `deny_networks` at the top of `styx.toml` decide which client
  addresses are answered. A source outside the allowed networks, or inside a denied one,
  gets no UDP reply and has its TCP connection closed. The default allows loopback, the
  RFC 1918 and RFC 4193 private ranges and link-local; allowing public addresses (a `/0`,
  or the same space in pieces) on a non-loopback address logs a warning at startup. A
  network written in IPv4-mapped form (`::ffff:10.0.0.0/104`) matches as its IPv4 network.
- `[[upstream.conditional]]` entries send the names under their `domains` (such as `lan` or
  `1.168.192.in-addr.arpa`) to their own forwarders, usually the router, instead of the
  main pool. The longest matching domain wins, answers are cached as usual, and a name
  whose forwarders all fail gets SERVFAIL rather than leaking to the main pool.
- styx answers locally served names itself, without caching the reply. They used to be
  forwarded to the upstream like any other name: names below the RFC 6303 reverse zones
  (private, loopback, link-local and documentation addresses) now get NXDOMAIN,
  `localhost` and the names below it get `127.0.0.1` and `::1`, and `*.invalid` gets
  NXDOMAIN. The zones themselves answer SOA and NS, and NODATA for other types. A reverse
  zone covered by an `[[upstream.conditional]]` entry still goes to that entry's
  forwarders, and a name between it and the RFC 6303 zone above gets NODATA. That per-zone
  entry is the only way to opt out, as there is no switch that turns the RFC 6303 zones
  off.
- `use-application-dns.net` is answered NXDOMAIN, so Firefox keeps its default DNS over
  HTTPS off and keeps resolving through styx. `doh_canary = false` at the top of
  `styx.toml` forwards the name instead.
- An OCI image, `ghcr.io/jaoppb/styx`, published for `linux/amd64` and `linux/arm64` on
  every `v*` tag, and a systemd unit in `packaging/systemd/styx.service`. Both run styx as
  an unprivileged user on port 53 and stop it with SIGINT, so in-flight queries finish.
  The image starts with nothing mounted, from `packaging/styx.toml`: the iterative
  recursor alone, on `0.0.0.0:53`. See "Running as a service" in the README.
- `styx health [address]` exits 0 when a resolver answers at the address, `127.0.0.1:53`
  by default, and non-zero otherwise. It does not depend on the upstreams: the query is
  answered by styx itself. The image uses it as its healthcheck. A config file named
  `health` is now passed as `./health`.
- The release tarballs also hold `packaging/styx.toml`, `config/named.root`,
  `config/styx.example.toml` and `packaging/systemd/styx.service`, so the systemd install
  needs no clone.

### Changed

- **Breaking:** two `[[upstream.members]]` with the same `name`, or two members with the
  same `name` inside one `[[upstream.conditional]]` entry, are now a startup error naming
  the repeated name. Only the first of the two was ever queried or probed, so the second
  gave no failover. Once renamed, the second joins the pool and starts receiving queries
  as the strategy allows, so check that you still want it. Different pools can still use
  the same name.
- **Breaking:** `CacheStage::new` is gone from `styx-resolution`. It ignored the `[cache]`
  TTL bounds; build the stage with `CacheStage::from_config`, passing
  `&CacheConfig::default()` for the defaults `new` used.
- A reply carries AD only when the query set DO or AD (RFC 6840 §5.8), cache hits
  included.
- Forwarders now ask every upstream query with DO=1, whatever the client sent, so
  answers from a signed zone carry their RRSIG, NSEC and NSEC3 records. Those of the main
  pool also set CD=1: an upstream that validates no longer answers SERVFAIL for data it
  judges bogus, and until styx's own failure mode is `HardFail` that data reaches clients,
  without AD. Those of a conditional route send CD=0 and keep the refusal. A client that
  sent DO=0 gets them stripped from the reply, live or cached, except the type it asked
  for, and every reply's OPT carries the client's own DO bit.
- **Breaking:** `ServerConfig` gains the public field `doh_canary`, so a struct literal of
  it stops compiling, and `AnswerSource` and `ForgedSource` gain a `LocallyServed`
  variant, so an exhaustive `match` on either fails to compile until it handles it.
- **Breaking:** styx no longer answers public source addresses by default. That includes
  IPv6 clients on your own LAN that use a global address (the usual case with an IPv6
  prefix from the ISP) and CGNAT or Tailscale peers in `100.64.0.0/10`: they now time
  out until your delegated prefix or those networks are in `allow_networks`.
- **Breaking:** `udp_timeout_ms`, `tcp_timeout_ms` and `edns_buffer` on an
  `[[upstream.members]]` entry with `kind = "recursor"` are now a startup error naming
  every such key the member sets. The recursor never read them; set timeouts under `[recursion]` or
  `[recursion.members.<name>]`, and remove `edns_buffer` (which has no recursor
  equivalent). `query_timeout_secs` is now checked against each recursor member's merged
  `udp_timeout_ms` and `tcp_timeout_ms` rather than the unused pool-member defaults.
- **Breaking:** the default `query_timeout_secs` is now 5 (it was 2). A dead upstream can
  take up to 5 seconds to answer SERVFAIL, and graceful shutdown can wait up to 5
  seconds. The deadline still has to exceed every pool member's own timeout.
- **Breaking:** a recursor member whose merged `wall_clock_ms` (its override, then
  `[recursion]`, then the built-in 4000) is not below `query_timeout_secs` is now a startup
  error naming the member. One descent could use the whole query deadline and leave no
  time to try another member. A config with a recursor and a `query_timeout_secs` of 4 or
  less must raise it to 5 or set a lower `wall_clock_ms`.
- **Breaking:** a misspelled key is now a startup error instead of being ignored. The
  server, `[supervisor]`, `[upstream]`, member, canary, probe and circuit tables reject
  unknown keys, and so does the top level of the file, except for tables, which belong to
  other features' parsers (`[recursion]`).
- A recursor canary table that omits `timeout_ms` now uses 5 seconds (it was 2), the same
  default as a recursor with no canary table. A forwarder canary keeps 2 seconds.
- **Breaking:** `HealthState::observe` and `UpstreamPool::record` take the
  `CircuitAdmission` of the query that finished, which `TrialGuard::admission` returns.
- A pool member's default weight is one, as documented. The weight type's derived
  default was zero, but nothing used it.

### Fixed

- A recovering upstream is tested by one query at a time. A slow query sent before the
  upstream was taken out of rotation could answer while the recovery trial was still running
  and end it early: a second trial then ran beside it, or the upstream was put back in, or
  taken out of, rotation on the old query's evidence. While a trial runs, only it decides.
