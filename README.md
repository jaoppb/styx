<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/header/graph.svg?title=styx&subtitle=A+filtering+DNS+resolver+written+from+scratch+in+Rust&align=left&font=geist-mono&mode=dark&logo=rust" /><img alt="styx" src="https://shieldcn.dev/header/graph.svg?title=styx&subtitle=A+filtering+DNS+resolver+written+from+scratch+in+Rust&align=left&font=geist-mono&mode=light&logo=rust" /></picture>
</p>

<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/stars/jaoppb/styx.svg?variant=secondary&size=sm&mode=dark" /><img alt="GitHub Stars" src="https://shieldcn.dev/github/stars/jaoppb/styx.svg?variant=secondary&size=sm&mode=light" /></picture>
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/forks/jaoppb/styx.svg?variant=secondary&size=sm&mode=dark" /><img alt="GitHub Forks" src="https://shieldcn.dev/github/forks/jaoppb/styx.svg?variant=secondary&size=sm&mode=light" /></picture>
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/watchers/jaoppb/styx.svg?variant=secondary&size=sm&mode=dark" /><img alt="Watchers" src="https://shieldcn.dev/github/watchers/jaoppb/styx.svg?variant=secondary&size=sm&mode=light" /></picture>
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/contributors/jaoppb/styx.svg?theme=emerald&size=sm&mode=dark" /><img alt="Contributors" src="https://shieldcn.dev/github/contributors/jaoppb/styx.svg?theme=emerald&size=sm&mode=light" /></picture>
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/license/jaoppb/styx.svg?variant=ghost&size=sm&mode=dark" /><img alt="License" src="https://shieldcn.dev/github/license/jaoppb/styx.svg?variant=ghost&size=sm&mode=light" /></picture>
</p>

<p align="center">
  <img alt="Rust" src="https://shieldcn.dev/badge/Language-Rust-000000.svg?logo=rust&variant=branded&size=sm" />
  <img alt="Tokio" src="https://shieldcn.dev/badge/Runtime-Tokio-000000.svg?logo=tokio&variant=branded&size=sm" />
  <img alt="TOML" src="https://shieldcn.dev/badge/Config-TOML-9C4121.svg?logo=toml&variant=branded&size=sm" />
  <img alt="Just" src="https://shieldcn.dev/badge/Tool-Just-000000.svg?logo=just&variant=branded&size=sm" />
  <img alt="GitHub Actions" src="https://shieldcn.dev/badge/CI-GitHub_Actions-2088FF.svg?logo=githubactions&variant=branded&size=sm" />
</p>

## 📖 About

styx is a filtering DNS resolver written from scratch in Rust, built to take over
Pi-hole's role on a home network: recursive and forwarding resolution, per-client blocking
policy and a web admin UI, all in a single binary on top of Tokio.

The project is in early development. v1 is planned as 12 phases in the
[ROADMAP](ROADMAP.md), and the tree currently covers the first ones: the `styx-proto`
DNS wire codec (fuzzed, bounds-checked), the UDP/TCP server loop with its socket-level
test harness, the upstream pool with the Do53 forwarder, health tracking and circuit
breaker, the sharded answer cache, the iterative recursor, encrypted inbound (DoT and DoH)
listeners, and DNSSEC validation of every answer from the main pool, which for now only
warns about the answers it would refuse. Enforcing that verdict, filtering, storage and the
admin UI are still ahead, so styx is not yet ready to replace a running resolver.

Correctness is enforced mechanically: each feature is its own crate with
`domain`/`application`/`infrastructure` layers, and `just gate` checks formatting,
markdown, a strict clippy lint set (no panics, no unchecked indexing or arithmetic),
layering through arch-lint and the link graph, module size, the test suite and the headless
build. See [AGENTS.md](AGENTS.md) for the engineering guidelines and
[docs/adr](docs/adr) for the architecture decisions.

## 📋 Motivation

A complete Pi-hole alternative in Rust, with an interface and a recursive DNS that doesn't
cause problems, and that lets you disable IPv6.

## 💻 Getting Started

### Requirements

- [Rust](https://www.rust-lang.org/tools/install) 1.96.0

### Installation

1. Clone the repository:

   ```sh
   git clone https://github.com/jaoppb/styx.git
   ```

2. Enter the project directory:

   ```sh
   cd styx
   ```

3. Copy the example configuration. It sets up the iterative recursor with Quad9 as a
   standby and listens on `127.0.0.1:5300`, so it needs no elevated rights:

   ```sh
   cp config/styx.example.toml styx.toml
   ```

4. Build and start the server. Without arguments it reads `styx.toml` from the current
   directory; a different config file can be passed as the first argument:

   ```sh
   cargo run --release --package styx
   ```

   styx has no built-in fallback: with no `styx.toml` and no argument it exits at startup
   with "no configuration file found". A config that sets no `listen_addrs` listens on
   `127.0.0.1:53`, which needs elevated rights on most systems. The whole-query deadline,
   `query_timeout_secs`, defaults to 5 seconds and must exceed every upstream member's own
   timeout and every recursor's `wall_clock_ms` (4000 by default). A misspelled key is a
   startup error, not a silently ignored line.
   `config/styx.example.toml` lists every key the server, supervisor, upstream, recursion,
   cache and tls sections accept, with its built-in default. Its `root_hints` path is relative
   to the directory styx is started from, so run styx from the repository root or change
   the path to an absolute one.
   DoT and DoH are off until `[tls]` enables them; the
   [encrypted inbound guide](docs/operator/encrypted-inbound.md) covers the certificate,
   the limits and `styx pin [config]`, which prints the certificate's SPKI pin.

### Running as a service

Both packagings read `/etc/styx/styx.toml`, and both start from
[`packaging/styx.toml`](packaging/styx.toml): only the iterative recursor, so no
third-party resolver is chosen for you, listening on `0.0.0.0:53`, with its root hints at
`/etc/styx/named.root`. A recursor needs outbound port 53 to the internet's nameservers;
on a network that intercepts it, add a forwarder member (see
[`config/styx.example.toml`][example-config]).

**Container.** Each `v*` release publishes `ghcr.io/jaoppb/styx` for `linux/amd64` and
`linux/arm64`. The image holds the static binary, that default config and `named.root`,
and runs as an unprivileged user, so it starts with nothing mounted. Publish it on the
host's LAN address, here `192.168.1.2`; the image tag has no leading `v` (`:0.4.0`, not
`:v0.4.0`):

```sh
docker run -d --name styx --restart unless-stopped \
  -p 192.168.1.2:53:53/udp -p 192.168.1.2:53:53/tcp \
  ghcr.io/jaoppb/styx:<version>
```

**Do not publish a bare `-p 53:53` on a host reachable from the internet.** It opens the port
on every host address, IPv6 included, and Docker's proxy can hand styx such a query with the
bridge gateway (`172.17.0.1`) as its client. That is a private address, so the default
`allow_networks` lets it through and styx becomes an open resolver. A bare `-p 53:53` also
fails with "Address already in use" where systemd-resolved holds `127.0.0.53:53`.

To change anything, mount your own file over the default:
`-v "$PWD/styx.toml:/etc/styx/styx.toml:ro"`.

`docker stop` sends SIGINT, on which styx stops accepting queries and finishes the ones in
flight. The image's healthcheck runs `/styx health` with no argument, exiting 0 when a
resolver answers at `127.0.0.1:53`; `styx health [address]` probes another target such as
`[::1]:53`, so override the healthcheck when `listen_addrs` uses another port or does not
cover the loopback. The image has no shell, which `docker run --health-cmd` needs, so
override it in a form that runs the binary itself, as in Compose:

```yaml
healthcheck:
  test: ["CMD", "/styx", "health", "[::1]:53"]
```

If you set `allow_networks` or `deny_networks`, keep the address the healthcheck queries
from admitted, `127.0.0.1`, or `::1` with the override above: styx drops a refused client's
query, so the check fails on a working resolver.

DoT and DoH listen on the container's own loopback by default, where no client reaches them.
When you enable `[tls]`, set `dot_listen_addrs = ["0.0.0.0:853"]` and
`doh_listen_addrs = ["0.0.0.0:443"]`, and publish both ports on the LAN address too:
`-p 192.168.1.2:853:853/tcp -p 192.168.1.2:443:443/tcp`. A self-signed `[tls]` certificate
is written to `/var/lib/styx/tls`, so before enabling it mount a volume there that the
container's user (`65532`) owns and that group and others cannot write to. A private key you
mount for `key_path` must be readable by that user too, or styx stops at startup: mount a
copy that `65532` owns, with mode `0600`.

`health` and `pin` are subcommands, so a config file with either name is passed as
`./health` or `./pin`.

**systemd.** The release tarball holds the static binary, the default config, the root hints
and [`packaging/systemd/styx.service`](packaging/systemd/styx.service). From the directory it
extracts to, install them (`cp -n` keeps a config you already have):

```sh
sudo install -m 0755 styx /usr/local/bin/styx
sudo install -d /etc/styx
sudo cp -n packaging/styx.toml config/named.root /etc/styx/
sudo install -m 0644 packaging/systemd/styx.service /etc/systemd/system/
```

On a host running systemd-resolved, which holds `127.0.0.53:53`, the default
`0.0.0.0:53` fails with "Address already in use": before starting styx, set `listen_addrs`
in `/etc/styx/styx.toml` to the host's LAN address, such as `"192.168.1.2:53"`.

Then start it, now and at every boot:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now styx
```

The unit runs styx as a transient unprivileged user that holds only the capability to bind
port 53, restarts it on failure, and keeps `/var/lib/styx` as its only persistent writable
path. Its sandbox hides `/home` and `/root`, so keep certificates and other files the config
names elsewhere, such as `/etc/styx`.

That user must be able to read those files, and a private key that only root can read stops
styx at startup. Do not make the key world-readable: leave it `root:root 0600` and let
systemd hand the service a copy, with a drop-in (`sudo systemctl edit styx`):

```ini
[Service]
LoadCredential=privkey.pem:/etc/styx/tls/privkey.pem
```

Then add a `[tls]` section that points at the copy, which only root and the service can read.
The certificate is public, so `cert_path` can name a world-readable file:

```toml
[tls]
enabled = true
cert_path = "/etc/styx/tls/fullchain.pem"
key_path = "/run/credentials/styx.service/privkey.pem"
```

DoT and DoH listen on `127.0.0.1:853` and `127.0.0.1:443` until you set `dot_listen_addrs`
and `doh_listen_addrs`. styx stops at startup if either port is taken, by a web server on 443
for example: choose another address, or `[]` to turn that listener off. The
[encrypted inbound guide](docs/operator/encrypted-inbound.md) covers every `[tls]` key.

Restart the service so that both changes take effect:

```sh
sudo systemctl restart styx
```

## 🤝 Contributors

<a href="https://github.com/jaoppb/styx/graphs/contributors">
  <picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/contributors/jaoppb/styx.svg?title=false&preset=transparent&border=false&mode=dark" /><img alt="Contributors" src="https://shieldcn.dev/contributors/jaoppb/styx.svg?title=false&preset=transparent&border=false&mode=light" /></picture>
</a>

## 📄 License

Distributed under the [AGPL-3.0-or-later](LICENSE) license.

[example-config]: https://github.com/jaoppb/styx/blob/main/config/styx.example.toml
