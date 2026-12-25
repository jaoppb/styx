# ADR 0034 — A running trial is judged by its own outcome only

- **Status**: accepted
- **Date**: 2026-12-24
- **Phase**: 3 — Upstream pool and Do53 forwarder
- **Supersedes in part**: [ADR 0026](0026-cancelled-half-open-trial-releases-its-slot.md), one
  thing. Its claim that "every outcome clears the slot itself", whichever query it came from.
  ADR 0026 carries only a superseded-by link; read it with this record.

## Context

ADR 0026 gave each half-open trial an identity, but only `HealthState::release_trial`
checked it. `HealthState::observe` took an outcome without knowing which query produced it.

A closed circuit admits any number of queries, and each holds a `CircuitAdmission::Regular`.
One of them can still be in flight when others trip the circuit `Open`, the cool-down passes
and a trial `T` is admitted: `HalfOpen { trial: Some(T) }`. When the old query then reported,
its outcome was taken for the trial's (issue #124):

- **A success** cleared the slot and counted towards `half_open_successes`, or closed the
  circuit outright.
- **An answer fault** cleared the slot.
- **An upstream fault or a refused reply** reopened the circuit and reset the success count.

A cleared slot admits a second trial beside `T`, which is what the slot exists to prevent.
Every one of them also dropped the cool-down owed by a probe that had skipped it
(`probe_reopens_to`), so cancelling that probe no longer restored `Open`.

## Decision

**An outcome is recorded with the admission of the query that produced it.**
`HealthState::observe` and `UpstreamPool::record` take the `CircuitAdmission`, which
`TrialGuard::admission` exposes. In a fan-out the admission, a `Copy` value, travels with
each task's result; the guards stay with the collector, as ADR 0026 decided.

**While `HalfOpen { trial: Some(T) }`, only the outcome of `T` moves the circuit.** An
outcome recorded with any other admission is late. It does not change the circuit, does not
touch `half_open_successes`, and does not clear `probe_reopens_to`. This holds for a success,
an answer fault, an upstream fault and a refused reply alike.

**A late outcome is still an observation of the upstream.** It updates the smoothed latency,
`last_outcome_at` (and `last_probe_at` for a probe) and the refused-reply tally.

**A late outcome leaves `consecutive_failures` alone.** The count decides only when a
`Closed` circuit trips. A half-open circuit does not read it: a single fault of `T` reopens
the circuit, and a success of `T` resets the count before the circuit can close. Counting a
late fault, or resetting on a late success, would therefore change no decision, and would
report as part of the current run of failures an attempt that began before the circuit
tripped.

**Nothing changes while no trial is running.** In `Closed`, `Open` and
`HalfOpen { trial: None }` every outcome is folded as before, whatever its admission.

## Consequences

- At most one trial runs at a time, and its own outcome is the one that is judged.
- While a trial is running, a late success no longer shortens recovery, and a late fault no
  longer restarts the cool-down. The trial settles both.
- While no trial is running, a late outcome still counts, as before. In `Open`, a success
  closes the circuit and a fault restarts the cool-down. In `HalfOpen { trial: None }`,
  between two trials, a success counts towards `half_open_successes` and a fault reopens
  the circuit with a new cool-down.
- Public surface: `HealthState::observe` and `UpstreamPool::record` gain a parameter, and
  `TrialGuard::admission` is added.

## Alternatives rejected

- **Discard a late outcome entirely.** Simpler to state, but the latency and the refused
  reply are real measurements of the upstream, and the refused-reply tally would undercount.
- **Pass an `Option<TrialId>`.** `CircuitAdmission` already says the same thing with names,
  and it is what the admission methods return.
- **Record through the guard, `TrialGuard::record(outcome)`.** It would make a mismatched
  admission impossible, but the fan-out judges results by member while the guards sit
  together in the collector, and `UpstreamPool::record` is where the circuit transitions are
  logged.
- **Cancel the in-flight queries when the circuit trips.** They may still answer their
  clients, and a query is not wrong because its peers failed.
