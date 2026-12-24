# ADR 0031 — DNSSEC validation on the resolution path

- **Status**: accepted
- **Date**: 2026-11-27
- **Phase**: 6 — DNSSEC validation (group 6d)
- **Extends**: [ADR 0012](0012-unified-upstream-port.md),
  [ADR 0029](0029-conditional-forwarding-routes-cache-misses.md)
- **Supersedes in part**: [ADR 0011](0011-hot-path-ports-and-noop-adapters.md), one thing.
  Its rule that the default no-op adapters live in `infrastructure/`: `NoValidation` lives in
  `application`. ADR 0011 carries only a superseded-by link; read it with this record.

## Context

Groups 6a to 6c delivered `styx-dnssec`: a validator that walks the chain of trust from a
pinned anchor and proves denial of existence over NSEC and NSEC3. Nothing called it.
Wiring it in raised questions the crate could not answer on its own. How do DNSSEC records
reach it when the forwarder asked with DO=0? Where does the verdict meet the reply, when
`styx-resolution` may not name `styx-dnssec`? What does a client's CD bit mean? How long
may a validated answer stay in the cache? And how does the validator get chain material
without widening the `Upstream` port (ADR 0012)?

## Decision

**Upstream queries always ask for DNSSEC records, whatever the client set.** Every
forwarder sends DO=1 (RFC 4035 §3.2.1 makes it a MUST of the resolver side). One in the
main pool also sends CD=1 (RFC 6840 §5.9), so an upstream that validates hands over the
data it judges bogus instead of a SERVFAIL: the verdict is styx's to reach. One on a
conditional route sends CD=0, because styx reaches no verdict there: the refusal of an
upstream that validates is the only one the client gets. Which of the two a forwarder does
is fixed when it is built, not per query. The `Upstream` port carries no request flags for
this, so issue #86's proposal to add them is not taken. The pipeline exit then shapes the
reply for the client. A DO=0 client loses the RRSIG, NSEC and NSEC3 records it did not ask
for, live or cached. The reply's DO bit is the query's (RFC 6840 §5.6). AD survives only
when the query set DO or AD (RFC 6840 §5.8).

**The verdict meets the reply in the cache stage, through a port.** `styx-resolution`
declares `ResponseValidator` in its domain; the binary implements it over `styx-dnssec`.
Every answer from the main pool passes it before it is admitted or served. Forged answers
leave the pipeline earlier and never reach it (ADR 0010). AD reflects only styx's verdict:
RFC 4035 §4.6 has a resolver disregard the AD of a reply it did not get over a secure
channel. A verdict the failure mode refuses is SERVFAIL.
`ValidationOutcome::refuses_under` states which verdicts those are, once. The port returns
a verdict and a disposition: refuse the answer, or admit it, with a TTL limit when its
verdict is provisional. The no-op `NoValidation` is the stage's default type parameter and
sits in `application`, like `RefusedTerminal`, because that layer may not name
`infrastructure`, where ADR 0011 keeps the other no-op adapters.

**Validation always runs; CD only lifts enforcement.** A CD=1 client gets the data a CD=0
client would be refused, without AD (RFC 4035 §3.2.2), and that answer is not cached.
Every cached answer from the main pool was validated the same way, so one cache serves
both kinds of client.

**A validated entry never outlives its signatures.** Of the two options 6d.6 allowed —
recompute the verdict on every hit, or bound the entry — styx bounds it. A Secure answer's
TTLs are capped at the least of its RRSIGs' TTLs, their original TTLs and the time to the
earliest expiration (RFC 4035 §5.3.3). No signature covers the TTL on the wire, so without
the original TTL whoever is on the path could keep a genuine record in the cache for a
day. An answer signed for less time than the cache's TTL floor is served but not cached,
since the floor would otherwise stretch the entry past its signatures. The floor may still
stretch an entry past the two TTL bounds (to 5 s by default): that is the operator's
choice, and the signature is still valid. So an expired signature is never served with AD,
without a second validation on the hit path. A Secure answer that carries no RRSIG has no
expiration to be bound by, so it is served without AD and not cached. Only the RRSIGs of
the answer itself count: an entry may outlive a DS or DNSKEY signature of the chain above
it, until its own TTL ends.

RRSIG times are serial numbers (RFC 4034 §3.1.5), and two of them exactly 2^31 s apart
have no order. A signature whose inception or expiration is that far from now is not
valid, and neither is any signature while the clock is set before 1970.

**An answer validation did not settle is kept for 5 s at most.** Under `WarnOnly` a
Bogus or Indeterminate answer reaches the client, whatever the reason for its verdict.
Keeping it for its whole TTL would keep AD off a name that is Secure again as soon as its
chain is fetched. Not caching it would turn the cache off behind an upstream that strips
DNSSEC, where every answer is Indeterminate. Its TTLs are capped at 5 s instead, as long
as a failed fetch is remembered, and a TTL floor above that keeps it out of the cache.

**Conditional routes are not validated.** A conditional route keeps a local domain off the
public upstreams (ADR 0029). Building its chain would ask those upstreams for the DS and
DNSKEY of that very domain, and a private zone under a signed parent could only end Bogus
or Indeterminate. Its answers are served unvalidated: no AD, never refused. To the client
that looks like the `domain-insecure` list a validating resolver keeps beside its forward
zones, but the status recorded is Indeterminate, not Insecure: nothing was proven. A CD=1
client gets the same reply as a CD=0 one there, a SERVFAIL of the route's server included.

**Chain material: pushed when the recursor has it, pulled otherwise.** Recursors send the
DS RRsets their DO=1 referrals carried to a store in the binary, which keeps one only for
a child strictly below the zone that gave it, and only DS records owned by that child
under RRSIGs that parent made. The validator's chain source takes a pushed DS first. It
asks the main pool for everything else: the DNSKEY RRsets, and a DS that was not pushed. A
DS NODATA is an unsigned delegation or "not a cut", decided from the parent's signed NSEC
or NSEC3 records. The validator then authenticates them and checks the proof again. A
reply missing the RRSIGs or denial records DNSSEC requires is a `ChainSourceError`, so
`Indeterminate/ChainMaterialUnavailable`, never `Insecure`.

Recursors push only when all of them start from the same root hints. The validator has one
root of trust, and nothing says which of several roots is the public one; a DS from
another root would turn the public zone of that name Bogus.

**Material is kept before it is authenticated, and trusted less once it fails.** Only the
validator can authenticate it, so the chain source bounds it instead. Pushed and fetched
material lives for the least of its TTLs, its RRSIGs' original TTLs, the time to its
earliest signature expiration (RFC 4035 §5.3.3) and one hour. A pushed DS is timed from
the push, and material built on it ends when that DS does. Fetched material whose
signature has already expired is kept for its TTL or 60 s, whichever is less, so a broken
zone is not fetched for every query. When a validation ends Bogus, everything that
validation consulted lives 60 s more at most, as unbound's `BOGUS_KEY_TTL` (with `NotACut`
entries shortened to 5 s so a poisoned non-cut recovers quickly without per-query leaf
refetches); and if one of its DS RRsets had been pushed, that DS is dropped and the answer
is validated once more, with every DS from the pool. A failed fetch is remembered for 5 s
(RFC 9520 §3.2 asks for 1 s to 5 min), and "not a cut" for 60 s. A pushed DS with no
DNSKEY RRset to match it is dropped at once, and the pool is asked for the DS. When the
DNSKEY query gets no usable reply (none at all, or only a SERVFAIL, REFUSED or malformed
one), the pushed DS is kept and the zone counts as a failed fetch: that says nothing
against the DS.

**The stores are bounded in octets as well as in zones.** They evict the zone used least
recently. Whoever runs a signed zone chooses how large its DS and DNSKEY RRsets are, and a
valid chain is never distrusted, so a bound on zones alone would let one client fill
hundreds of megabytes. The stores hold 14 MiB together, and material over 16 KiB for one
zone is a failed fetch. Non-cuts and failures have a store of their own, so that names a
client makes up cannot push out the root and the TLDs. So have unsigned delegations: a
parent whose NSEC3 records opt out proves one at every name that does not exist.

**Concurrent validations share one fetch per zone, and each ends at its request's
deadline.** The fetch belongs to a detached task that keeps its own result. A second
validation takes no pushed DS, so it shares a fetch only with others like it: one already
in flight may hold the DS just dropped. At most 512 fetches run at once, since a fetch
outlives a client that gives up; past that a zone is unavailable. The DS and DNSKEY RRsets
of a zone are asked for at the same time. A validation that runs out of time is
`Indeterminate/ChainMaterialUnavailable`. Under `WarnOnly` it gets half of what is left
until the deadline, because the verdict decides only AD and what is logged, and the answer
is already there.

**The descent stops at the signer the response names.** The validator used to probe every
label down to the owner, up to 127 DS queries for a name the client chooses. It now walks
to the zone the covering RRSIG names as its signer, as unbound does, and accepts that
result only when it is Secure; any non-Secure outcome (Bogus, Insecure, or Indeterminate)
falls through to the full descent, so within one signature budget an answer that was not
Bogus before is not Bogus now. A signer above the closest trust anchor is ignored. The
operator anchored that zone apart from the public tree, whose servers still sign denials
and wildcards that cover it, and those need no forging to be replayed. The price: data
signed by a zone above a real cut is accepted for a name below the cut, where RFC 4035
§5.3.1 wants the signer to be the zone that contains the RRset. Only a key holder of the
parent can make such a signature, and at or below the closest anchor that key already
controls the child's DS. What remains is the replay of a signature the parent made before
it delegated the name, until that signature expires. That replay window covers denials
too: a replayed pre-delegation parent NSEC, or NSEC3 without Opt-Out, that covers the
child verifies under the parent's keys until its signature expires. An NSEC or NSEC3 at
the delegation itself is still rejected (RFC 6840 §4.1), and a replayed Opt-Out NSEC3 ends
Insecure and falls through to the full descent.

A response can opt out of the shortcut: an RRSIG that names a signer and does not verify
sends the validator down the full descent. The cap on probes counts one descent, not one
message, so each authority RRset with a deep owner of its own may cost up to 127 more. The
request's deadline and the signature budget bound them all. Whoever sends such a response
can hold the request that long, and gets nothing accepted by it.

**A denial over NSEC3 with more than 100 iterations is Bogus.** RFC 9276 §3.2 lets a
validator treat such a denial as Insecure or refuse it. Styx refuses: it does not compute
the hashes, so nothing shows that the name is absent or the delegation unsigned. The price
falls on zones that ignore RFC 9276. A name that does not exist in one, and an unsigned
delegation below one, are Bogus, and SERVFAIL under `HardFail`, where resolvers that chose
Insecure answer without AD. The corpus holds a live case.

**Validation names no client question at the default log level.** Each validation's span
and outcome, and every detail that names a zone, are at `debug`. A Bogus or Indeterminate
verdict also raises a `warn` that gives the reason, and whether the validation ran out of
time. There is one per second at most for each of the two verdicts, with a count of the
rest and the reason of the first of them, through the gate that throttles malformed
queries. A fetch refused because too many are in flight raises a `warn` of the same kind.

**The failure mode stays `WarnOnly`.** The flip to `HardFail` (6d.9) waits for the
differential run against unbound (6d.8) to be run and read. Its corpus, with the expected
outcome of every name, is in `crates/styx-dnssec/differential/corpus.txt`.

## Consequences

- CD=1 gives up the refusal of an upstream that validates. Under `WarnOnly`, data such an
  upstream would have answered with SERVFAIL now reaches every client of the main pool,
  without AD, until the flip to `HardFail` (6d.9). Conditional routes keep that refusal.
- Upstream answers are larger: they carry RRSIGs and denial records, and the cache stores
  the RRSIG RRsets of positive answers.
- A recursor's answer has to carry what the validator reads. It keeps the RRSIGs of the
  aliases it followed, and the NSEC and NSEC3 records that show no closer name exists when
  an address or an alias was expanded from a wildcard. It keeps one version of each RRset
  with its signatures, told apart by owner and type: the first, unless only a later reply
  signs it. The NSEC a parent holds at a delegation and the one its child holds at the
  apex share both, so an alias chain that needs the two keeps only the first signed one,
  and a correctly signed answer ends Bogus. That fails closed and takes an unusual zone: a
  wildcard alias in the parent whose target does not exist in the child.
- What a recursor keeps of that is bounded, because the server that sends it chooses how
  much there is. It keeps at most 32 proof records of one reply, signatures and a denial's
  SOA included, and 64 for the aliases of a chain, beside those of its final reply; and at
  most 8 signatures over one alias. In octets, the proof of one reply takes 16 KiB at
  most, and the aliases of a chain 32 KiB together with their signatures and their proof.
  The proof of a reply or of an alias, or the signatures over an alias, are dropped whole
  when they pass a bound, and an answer that needed them ends Bogus too. The recursor
  fails a query whose answer still does not fit in one TCP message.
- A validated cache miss costs extra round trips to the pool for the DS and DNSKEY RRsets
  not already held, one zone cut at a time. An unsigned delegation, and every name
  probed that is not a zone cut, costs a DNSKEY query whose reply is not used.
- An opt-out denial proves nothing Secure, so it goes through the full descent after the
  signer it names was tried: one more DS query, and the DNSKEY query beside it, for the
  first name under the span. If that query fails, a denial already proven Insecure ends
  Indeterminate.
- The signatures of the chain are verified again for every validated answer. Only what was
  fetched is kept, not what was verified.
- A zone that stays Bogus has its zone cuts, from the root down, fetched again about once
  a minute while it is being asked for, and any non-cut labels its descent crosses every 5
  s.
- Reading a verdict per name needs `RUST_LOG=info,styx_dnssec=debug`. The binary logs a
  validation that ran out of time under that target too. What the chain source did needs
  `styx::dnssec=debug` as well, and what a verdict did to an answer (refused it, kept it
  out of the cache, or came too late for its query), with the upstream that gave it, needs
  `styx_resolution=debug`. The leading `info` matters: the default level applies only
  when `RUST_LOG` is unset, so without it every other target goes silent, the throttled
  Bogus and Indeterminate warnings included.
- Public surface: `PipelineError` gains `ValidationFailed` and becomes
  `#[non_exhaustive]`, so a match on it outside `styx-resolution` needs a catch-all arm.
  `ResponseValidator`, `Validation` and `Disposition` are new. `styx-core` exports
  `SingleFlight` for shared detached tasks. `infrastructure::warn_gate` and
  `WARN_INTERVAL` become public, and `Arc<C>` is a `Clock` when `C` is. `styx-proto`
  exports `SerialTime`, the one place RRSIG times are compared. Two additions
  break a caller that matches or builds the type: `RejectReason` gains `UnstoredProof`,
  and `styx_recursion::domain::classify::AliasLink` gains the public field `proof`.
- A negative cache entry keeps the SOA and not the NSEC or NSEC3 proof, so a cached denial
  of the name asked for carries no proof and no AD for a DO=1 client, while the live one
  does. A denial reached through an alias is cached with the alias, as a positive entry:
  it keeps AD but not its proof. A cached answer expanded from a wildcard keeps its RRSIGs
  and AD but not its NSEC or NSEC3 proof either. A DO=1 client that validates for itself
  can accept the live reply and reject the cached one.
- A wall clock set back after admission can keep an entry past its signatures by as much
  as the clock moved: the TTL cap reads the wall clock, the entry's deadline the monotonic
  one.
