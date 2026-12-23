# ADR 0033 — A file-configured slice of filtering lands before storage

- **Status**: accepted
- **Date**: 2026-12-02
- **Phase**: 8 — Filtering
- **Extends**: [ADR 0010](0010-pipeline-ordering-and-dnssec-honesty.md),
  [ADR 0011](0011-hot-path-ports-and-noop-adapters.md),
  [ADR 0029](0029-conditional-forwarding-routes-cache-misses.md)

## Context

styx resolves real traffic and blocks nothing: the pipeline calls the `FilterPolicy` port,
and the binary wires the no-op `AllowAllFilter` into it. The Phase 8 canvas makes adlists,
rules, groups and the blocking mode database-owned, so as written nothing can be blocked
until Phase 9 delivers storage. The ROADMAP orders phases by dependency and warns against
taking them out of order. The milestone `MVP: basic ad blocking` asks for a smaller first
step (#159 to #162, and the refresh of #101), and issue #158 asks four questions that
decide whether that step may exist.

## Decision

**1. May the slice land before DNSSEC is wired and before encrypted inbound? Yes.** The
encrypted listeners (#9) are merged. Only wiring the validator (#133) is open, and the
slice does not depend on it. A block verdict short-circuits at the `filter` stage, before
`cache` (ADR 0010), so a forged answer reaches neither the cache nor a validator placed
behind it, and already clears AD. The slice and #133 may merge in either order.

**2. May the Phase 8 storage ports be implemented from `styx.toml` until Phase 9? Yes, as
a replacement for the database and never beside it.** `RuleStore` and `IngestJournal` stay
ports in `styx-filtering`. The binary implements them in memory from a `[filtering]`
section holding the lists, the extra allow and block domains, the fetch bounds and the
refresh interval of #101. The two kinds of key part ways in Phase 9:

- **Policy, leaves the file**: the lists, the allow domains, the block domains and the
  refresh interval.
- **Infrastructure, stays in the file**: the fetch bounds, in bytes and in time. They
  protect the memory and time of the process, as the bounds in `[tls]` do.

The change that brings the storage adapters removes the policy keys from the file. The two
stores therefore never hold the same key, which is the rule the Phase 9 canvas protects.
The UI that edits the database only arrives in Phase 11, so that same change must also
either import the old keys into the database or ship another supported way to set the same
policy; which one is for #11 (Phase 9 storage) to decide. An operator who blocks with the
slice can then keep blocking after the upgrade. An import runs once: afterwards the
database alone holds the policy. In both cases, Phase 9 must fail loudly or warn on policy
keys still in the file and never silently ignore them.

**3. Is every client in one implicit group until Phase 9? Yes.** The adapter passes a mask
with one bit set. The terminals keep the full `u64` allow and block pair from the first
version, so Phase 9 adds the lookup from client to groups without touching the matcher.

**4. Which HTTP client fetches the lists, and how are their hosts resolved?** Is a new HTTP
client crate needed? No. Does the system resolver resolve the list hosts? No.

- `styx-filtering`'s `infrastructure` layer implements `AdlistFetcher` (taking on `hyper`,
  `tokio-rustls` and `webpki-roots`), using `hyper`'s HTTP/1 client connection over a
  stream it opens itself, with `tokio-rustls` for `https`. Both `hyper` and `tokio-rustls`
  are already workspace dependencies; `hyper` gains its `client` feature outside tests.
- Trust roots come from `webpki-roots`, compiled in. The container image planned in #100
  is built `FROM scratch` and has no system certificate store to read.
- Names are resolved through a port declared in `styx-filtering` and implemented in the
  binary over the pools styx already has. It asks the conditional route of the name when
  one matches and the main pool otherwise, so a list on a LAN host does not leak its name.
  No new DNS socket is opened: the pools already go through `Do53Client`.
- The fetcher follows at most five redirects and refuses one from `https` to `http`.

The system resolver is refused because on the target network it is often styx itself. At
boot it would wait for a listener that is not bound yet, and later the blocklist could
block the host that serves it.

## Evidence

Measured with throwaway prototypes on a shared Xeon E5-2680 v4 host (rustc 1.96.0,
x86_64 glibc, release build, one pinned core, load average about 6). Each figure is the
median of 10 runs after one discarded. Corpora are real public lists: "home" is OISD big
plus StevenBlack, and "1 M" is a random million names drawn from those and four HaGeZi
lists. Memory is bytes requested from the allocator, not resident set.

| Structure | Corpus | Live | Build peak | Build | Blocked lookup | Allowed lookup |
|---|---|---|---|---|---|---|
| Trie, `u64` masks | home, 274 451 | 15.1 MB | 27.8 MB | 72 ms | 274 ns | 106 ns |
| Trie, `u64` masks | 1 M | 56.2 MB | 94.4 MB | 374 ms | 430 ns | 39 ns |
| Trie, `u8` masks | 1 M | 42.2 MB | 79.7 MB | 343 ms | 403 ns | 38 ns |
| Suffix hash set, `u64` masks | 1 M | 86.7 MB | 119.9 MB | 354 ms | 293 ns | 84 ns |

- The trie with full masks fits the canvas budget of 45 to 75 MB per million domains, and
  looks up in under a microsecond with no allocation. The hash set answers a blocked name
  faster and exceeds the budget.
- Keeping `u64` masks instead of one byte costs 14 MB per million domains. That is the
  price of adding groups without reshaping the matcher.
- A reload holds the old snapshot while it builds the new one: about 43 MB for the home
  corpus and 151 MB for a million domains. These figures leave out the last good copies of
  the lists, which also stay in memory.

Three clients fetched the same 2.4 MB list over HTTPS, each from an address given by the
caller. New packages are counted in `Cargo.lock` against this repository's:

| Client | New packages | Stripped binary |
|---|---|---|
| `hyper` connection, `tokio-rustls`, `webpki-roots` | 1 | 2.60 MB |
| `hyper-util` legacy client, `hyper-rustls` | 3 | 2.80 MB |
| `reqwest` 0.13 | 21 | 3.84 MB |

Blocky has the same concern: its `bootstrapDns` resolves list hosts as well as upstreams.

## Consequences

- #159 and #160 can start, then #161, then #162. #101 no longer waits for #11: its
  interval is a `[filtering]` key until Phase 9 moves it.
- Because #133 is not yet merged, #162 must include an acceptance check proving that the
  `filter` stage runs before `cache` and clears `AD`.
- `ROADMAP.md` and the Phase 8 and Phase 9 canvases cite this ADR for the out-of-order
  exception.
- Changing a list, an allow or a block needs a restart until Phase 9. If #11 chooses the
  import alone, policy then stays as imported until the UI of Phase 11 can edit it.
- The last good copy lives in memory. It survives a failed refresh and not a restart: a
  boot with no network ends with the `block` domains of the file in force, but no list
  entry until a fetch succeeds. The first ingest after each boot skips the collapse check.
  The HTML check and the minimum count still apply.
- The `block` and `allow` domains of the file do not wait for the network: at boot they are
  published before the first fetch starts, and the lists join them when the ingest ends.
  Otherwise one slow list would leave hand-written rules off for as long as the fetch
  bounds allow.
- A list left without a good copy at boot, because its fetch failed or its content was
  rejected, is retried with a growing delay, up to a fixed ceiling, until it has one.
  Recovery waits neither for the refresh interval nor for a restart. #162 must implement
  this and set the delays.
- The accept-the-shrink override needs the UI. Until then, a restart is the override.
- A list that cannot be resolved or fetched is stale, never fatal: resolution does not
  wait for the fetcher.
- Failing open must stay visible without the UI. When filtering is configured, once the
  boot ingest has ended, styx logs at `error` while the matcher is empty, and also while
  lists are configured and none has a good copy, even if the `block` domains of the file
  are in force. That `error` names the lists that failed. Otherwise styx logs at `warn`
  while any list is stale, naming the stale ones. With no `[filtering]` section, styx
  behaves and logs as before.
- The pools answer the fetcher without DNSSEC validation. An `https` list is authenticated
  by its certificate. An `http` list is not authenticated at all.
- Trust roots age with the binary, so a release refreshes `webpki-roots`. A list served
  under a private CA cannot be fetched over `https` in the slice.
- Regex rules, groups, the other blocking modes and the million-domain exit criterion stay
  with #10 (Phase 8 filtering). The figures above come from a prototype on a server. #10
  still has to measure the real matcher, resident set included, on the target device.

## Alternatives rejected

- **Keep the ROADMAP order.** Blocking would wait for the whole storage phase, although
  the ports exist so that filtering does not need to know where policy is stored.
- **Keep the policy keys of `[filtering]` beside the database after Phase 9.** Every key
  would need a precedence rule, which the file and database boundary exists to avoid.
- **One-byte masks until groups arrive.** It saves 14 MB per million domains, the budget
  already holds without it, and the terminals would have to widen in Phase 9.
- **`reqwest`.** It brings 21 packages for a bounded GET, beside a stack that can already
  do it.
- **The operating system's certificate store.** It would accept a private CA, but it is
  absent from the `FROM scratch` image.
- **A separate bootstrap resolver key.** It is one more address to configure for something
  the pools already answer.
