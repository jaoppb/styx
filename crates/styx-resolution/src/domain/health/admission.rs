//! Admission of queries and probes against a member's circuit, and the half-open trial slot.

use std::time::Instant;

use crate::domain::circuit::{CircuitConfig, CircuitState, TrialId};
use crate::domain::health::HealthState;

/// What an admitted query or probe is allowed to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitAdmission {
    /// The circuit is closed: any number of queries may run and none holds a slot.
    Regular,
    /// The single half-open trial. It holds the slot until it records an outcome or
    /// is released with [`HealthState::release_trial`].
    Trial(TrialId),
}

impl HealthState {
    /// Attempts to admit a query for dispatch, taking the half-open trial slot if it is free.
    #[must_use = "an admission that takes the trial slot must be released or recorded"]
    pub fn try_admit(&mut self, now: Instant, config: &CircuitConfig) -> Option<CircuitAdmission> {
        match self.circuit {
            CircuitState::Closed => Some(CircuitAdmission::Regular),
            CircuitState::HalfOpen { trial: Some(_) } => None,
            CircuitState::HalfOpen { trial: None } => Some(self.begin_trial(None)),
            CircuitState::Open { since } => {
                let elapsed = now.checked_duration_since(since).unwrap_or_default();
                (elapsed >= config.open_cooldown).then(|| self.begin_trial(None))
            }
        }
    }

    /// Attempts to admit a background health probe, taking the trial slot even before the cool-down.
    #[must_use = "an admission that takes the trial slot must be released or recorded"]
    pub fn try_admit_probe(&mut self) -> Option<CircuitAdmission> {
        match self.circuit {
            CircuitState::Closed => Some(CircuitAdmission::Regular),
            CircuitState::HalfOpen { trial: Some(_) } => None,
            CircuitState::HalfOpen { trial: None } => Some(self.begin_trial(None)),
            CircuitState::Open { since } => Some(self.begin_trial(Some(since))),
        }
    }

    /// Gives the trial slot back without observing an outcome.
    ///
    /// For a trial that was cancelled before it reported: it says nothing about the
    /// upstream, so no failure is counted and no latency is sampled. Does nothing unless
    /// `trial` still holds the slot, so a trial that already recorded an outcome, or whose
    /// slot has since passed to a newer trial, is left alone.
    ///
    /// A probe that took the slot from `Open` puts the circuit back to that `Open`, so
    /// the cool-down it skipped is still owed rather than lost.
    pub fn release_trial(&mut self, trial: TrialId) {
        if self.circuit != (CircuitState::HalfOpen { trial: Some(trial) }) {
            return;
        }
        self.circuit = match self.probe_reopens_to.take() {
            Some(since) => CircuitState::Open { since },
            None => CircuitState::HalfOpen { trial: None },
        };
    }

    fn begin_trial(&mut self, reopens_to: Option<Instant>) -> CircuitAdmission {
        let trial = self.next_trial;
        self.next_trial = trial.next();
        self.probe_reopens_to = reopens_to;
        self.circuit = CircuitState::HalfOpen { trial: Some(trial) };
        CircuitAdmission::Trial(trial)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use styx_core::{FailureClass, ReplyFault};

    use super::*;
    use crate::domain::health::Outcome;

    fn config() -> CircuitConfig {
        CircuitConfig {
            failure_threshold: 1,
            open_cooldown: Duration::from_secs(5),
            half_open_successes: 1,
        }
    }

    fn fault() -> Outcome {
        Outcome::Failure {
            class: FailureClass::UpstreamFault,
            was_probe: false,
        }
    }

    /// An open member whose cool-down has elapsed at the returned instant.
    fn recovering() -> (HealthState, Instant) {
        let now = Instant::now();
        let mut health = HealthState::new();
        health.observe(CircuitAdmission::Regular, fault(), now, &config());
        let later = now.checked_add(Duration::from_secs(6)).expect("advance");
        (health, later)
    }

    fn trial_of(admission: Option<CircuitAdmission>) -> TrialId {
        match admission {
            Some(CircuitAdmission::Trial(trial)) => trial,
            other => panic!("expected a trial, got {other:?}"),
        }
    }

    #[test]
    fn closed_admits_regular_queries_without_a_slot() {
        let mut health = HealthState::new();
        let now = Instant::now();

        assert_eq!(
            health.try_admit(now, &config()),
            Some(CircuitAdmission::Regular)
        );
        assert_eq!(
            health.try_admit(now, &config()),
            Some(CircuitAdmission::Regular)
        );
        assert_eq!(health.try_admit_probe(), Some(CircuitAdmission::Regular));
        assert_eq!(health.circuit(), CircuitState::Closed);
    }

    #[test]
    fn open_before_cooldown_admits_nothing() {
        let (mut health, _) = recovering();
        assert_eq!(health.try_admit(Instant::now(), &config()), None);
    }

    #[test]
    fn a_second_admission_is_refused_while_a_trial_holds_the_slot() {
        let (mut health, later) = recovering();

        let trial = trial_of(health.try_admit(later, &config()));

        assert_eq!(
            health.circuit(),
            CircuitState::HalfOpen { trial: Some(trial) }
        );
        assert!(!health.is_available(later, &config()));
        assert_eq!(health.try_admit(later, &config()), None);
        assert_eq!(health.try_admit_probe(), None);
    }

    #[test]
    fn each_trial_gets_a_distinct_identity() {
        let (mut health, later) = recovering();
        let first = trial_of(health.try_admit(later, &config()));
        health.release_trial(first);

        let second = trial_of(health.try_admit(later, &config()));

        assert_ne!(first, second);
    }

    #[test]
    fn releasing_the_trial_frees_the_slot_without_counting_a_fault() {
        let (mut health, later) = recovering();
        let trial = trial_of(health.try_admit(later, &config()));
        let failures = health.consecutive_failures();
        let srtt = health.srtt();
        let refused = health.refused_replies();

        health.release_trial(trial);

        assert_eq!(health.circuit(), CircuitState::HalfOpen { trial: None });
        assert!(health.is_available(later, &config()));
        assert_eq!(health.consecutive_failures(), failures);
        assert_eq!(health.srtt(), srtt);
        assert_eq!(health.refused_replies(), refused);
    }

    #[test]
    fn a_probe_takes_the_slot_while_the_circuit_is_still_cooling_down() {
        let (mut health, _) = recovering();

        let trial = trial_of(health.try_admit_probe());

        assert_eq!(
            health.circuit(),
            CircuitState::HalfOpen { trial: Some(trial) }
        );
        assert_eq!(health.try_admit_probe(), None);
    }

    #[test]
    fn a_cancelled_probe_puts_an_open_circuit_back_to_open() {
        let (mut health, _) = recovering();
        let open = health.circuit();

        let trial = trial_of(health.try_admit_probe());
        health.release_trial(trial);

        assert_eq!(health.circuit(), open);
    }

    #[test]
    fn releasing_a_trial_that_lost_the_slot_to_a_newer_one_is_a_no_op() {
        let (mut health, later) = recovering();
        let stale = trial_of(health.try_admit(later, &config()));
        health.observe(CircuitAdmission::Trial(stale), fault(), later, &config());
        let newer_time = later.checked_add(Duration::from_secs(6)).expect("advance");
        let newer = trial_of(health.try_admit(newer_time, &config()));

        health.release_trial(stale);

        assert_eq!(
            health.circuit(),
            CircuitState::HalfOpen { trial: Some(newer) }
        );
    }

    #[test]
    fn releasing_a_trial_that_already_recorded_an_outcome_is_a_no_op() {
        let (mut health, later) = recovering();
        let trial = trial_of(health.try_admit(later, &config()));
        health.observe(CircuitAdmission::Trial(trial), fault(), later, &config());
        let reopened = health.circuit();

        health.release_trial(trial);

        assert_eq!(health.circuit(), reopened);
        assert!(matches!(reopened, CircuitState::Open { .. }));
    }

    const LATE_LATENCY: Duration = Duration::from_millis(80);

    fn success(latency: Duration) -> Outcome {
        Outcome::Success {
            latency,
            was_probe: false,
        }
    }

    fn two_successes_to_close() -> CircuitConfig {
        CircuitConfig {
            half_open_successes: 2,
            ..config()
        }
    }

    /// Observes `late` from `admission` while a trial that needs one more success to close
    /// the circuit is running, then checks that only the trial's own success closes it.
    fn observe_late_while_a_trial_runs(admission: CircuitAdmission, late: Outcome) -> HealthState {
        let (mut health, later) = recovering();
        let config = two_successes_to_close();
        let first = trial_of(health.try_admit(later, &config));
        health.observe(
            CircuitAdmission::Trial(first),
            success(Duration::ZERO),
            later,
            &config,
        );
        let running = trial_of(health.try_admit(later, &config));
        let reported = later.checked_add(Duration::from_secs(1)).expect("advance");

        health.observe(admission, late, reported, &config);

        let slot_held = CircuitState::HalfOpen {
            trial: Some(running),
        };
        assert_eq!(health.circuit(), slot_held);
        assert_eq!(health.try_admit(reported, &config), None);
        assert_eq!(health.try_admit_probe(), None);
        assert_eq!(health.consecutive_failures().value(), 0);
        assert_eq!(health.last_outcome_at(), Some(reported));

        let observed = health.clone();
        health.observe(
            CircuitAdmission::Trial(running),
            success(Duration::ZERO),
            reported,
            &config,
        );
        assert_eq!(health.circuit(), CircuitState::Closed);
        observed
    }

    #[test]
    fn a_late_success_samples_latency_but_leaves_the_running_trial_its_slot() {
        let health =
            observe_late_while_a_trial_runs(CircuitAdmission::Regular, success(LATE_LATENCY));

        assert_eq!(health.srtt(), Some(LATE_LATENCY / 8));
    }

    #[test]
    fn a_late_probe_outcome_still_updates_the_last_probe_time() {
        let late_probe = Outcome::Success {
            latency: LATE_LATENCY,
            was_probe: true,
        };

        let health = observe_late_while_a_trial_runs(CircuitAdmission::Regular, late_probe);

        assert!(health.last_probe_at().is_some());
        assert_eq!(health.last_probe_at(), health.last_outcome_at());
    }

    #[test]
    fn a_late_answer_fault_leaves_the_running_trial_its_slot() {
        let answer_fault = Outcome::Failure {
            class: FailureClass::AnswerFault,
            was_probe: false,
        };

        observe_late_while_a_trial_runs(CircuitAdmission::Regular, answer_fault);
    }

    #[test]
    fn a_late_upstream_fault_neither_reopens_the_circuit_nor_resets_the_trial_count() {
        observe_late_while_a_trial_runs(CircuitAdmission::Regular, fault());
    }

    #[test]
    fn a_late_refused_reply_is_tallied_without_reopening_the_circuit() {
        let refused = Outcome::Refused {
            reason: ReplyFault::QuestionMismatch,
            was_probe: false,
        };

        let health = observe_late_while_a_trial_runs(CircuitAdmission::Regular, refused);

        assert_eq!(
            health.refused_replies().count(ReplyFault::QuestionMismatch),
            1
        );
    }

    #[test]
    fn an_outcome_of_an_earlier_trial_does_not_speak_for_the_running_one() {
        let earlier = CircuitAdmission::Trial(TrialId::first());

        observe_late_while_a_trial_runs(earlier, fault());
    }

    #[test]
    fn between_two_trials_a_regular_outcome_still_moves_the_circuit() {
        let (mut health, later) = recovering();
        let config = two_successes_to_close();
        let first = trial_of(health.try_admit(later, &config));
        health.observe(
            CircuitAdmission::Trial(first),
            success(Duration::ZERO),
            later,
            &config,
        );
        assert_eq!(health.circuit(), CircuitState::HalfOpen { trial: None });
        let mut faulted = health.clone();
        let now = later.checked_add(Duration::from_secs(1)).expect("advance");

        health.observe(
            CircuitAdmission::Regular,
            success(LATE_LATENCY),
            now,
            &config,
        );
        faulted.observe(CircuitAdmission::Regular, fault(), now, &config);

        assert_eq!(health.circuit(), CircuitState::Closed);
        assert_eq!(faulted.circuit(), CircuitState::Open { since: now });
    }

    #[test]
    fn a_regular_outcome_still_moves_an_open_circuit() {
        let (mut health, now) = recovering();
        assert!(matches!(health.circuit(), CircuitState::Open { since } if since < now));
        let mut faulted = health.clone();

        health.observe(
            CircuitAdmission::Regular,
            success(LATE_LATENCY),
            now,
            &config(),
        );
        faulted.observe(CircuitAdmission::Regular, fault(), now, &config());

        assert_eq!(health.circuit(), CircuitState::Closed);
        assert_eq!(faulted.circuit(), CircuitState::Open { since: now });
    }

    #[test]
    fn a_late_outcome_keeps_the_cooldown_a_running_probe_skipped() {
        let (mut health, later) = recovering();
        let open = health.circuit();
        let failures = health.consecutive_failures();
        let probe = trial_of(health.try_admit_probe());

        health.observe(
            CircuitAdmission::Regular,
            success(LATE_LATENCY),
            later,
            &config(),
        );
        assert_eq!(health.consecutive_failures(), failures);
        health.release_trial(probe);

        assert_eq!(health.circuit(), open);
    }
}
