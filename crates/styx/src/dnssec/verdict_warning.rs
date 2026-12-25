//! The throttled warnings for Bogus and Indeterminate verdicts.

use std::sync::Arc;

use styx_core::Clock;
use styx_dnssec::{FailureMode, ValidationOutcome, ValidationVerdict};

use crate::dnssec::throttled_warning::ThrottledWarning;

/// At most one `warn` per interval for Bogus verdicts and one for Indeterminate ones, so
/// that neither hides the other.
///
/// Every verdict has its own `debug` event, with the name asked about. The `warn` names only
/// the reason, so the default level does not log what clients ask.
#[derive(Debug)]
pub struct VerdictWarning<C> {
    bogus: Arc<ThrottledWarning<C>>,
    indeterminate: Arc<ThrottledWarning<C>>,
    mode: FailureMode,
}

impl<C: Clock> VerdictWarning<C> {
    /// Warnings for verdicts judged under `mode`, spaced by `clock`.
    #[must_use]
    pub fn new(clock: Arc<C>, mode: FailureMode) -> Self {
        Self {
            bogus: ThrottledWarning::new(Arc::clone(&clock)),
            indeterminate: ThrottledWarning::new(clock),
            mode,
        }
    }

    /// Records one Bogus or Indeterminate `outcome`. `out_of_time` tells a validation its
    /// deadline ended from one whose chain material could not be fetched.
    pub fn record(&self, outcome: &ValidationOutcome, out_of_time: bool) {
        let warning = if outcome.verdict == ValidationVerdict::Bogus {
            &self.bogus
        } else {
            &self.indeterminate
        };
        let verdict = outcome.verdict;
        let reason = outcome.reason;
        let failure_mode = self.mode;
        warning.record(
            |suppressed| {
                tracing::warn!(
                    ?verdict,
                    ?reason,
                    out_of_time,
                    ?failure_mode,
                    suppressed,
                    "DNSSEC validation failed (per-answer detail at debug)"
                );
            },
            move |suppressed| {
                tracing::warn!(
                    ?verdict,
                    first_reason = ?reason,
                    first_out_of_time = out_of_time,
                    ?failure_mode,
                    suppressed,
                    "more DNSSEC validations failed (per-answer detail at debug)"
                );
            },
        );
    }
}
