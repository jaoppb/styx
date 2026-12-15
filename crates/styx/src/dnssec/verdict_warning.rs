//! The throttled warning for verdicts that are, or will be once enforced, a SERVFAIL.

use std::sync::Arc;

use styx_core::Clock;
use styx_dnssec::{FailureMode, ValidationOutcome};
use styx_resolution::infrastructure::warn_gate::{FlushPlan, Verdict, WarnGate};

/// At most one `warn` per interval for Bogus and Indeterminate verdicts, however many.
///
/// Every verdict has its own `debug` event, with the name asked about. The `warn` names only
/// the reason, so the default level does not log what clients ask. What an interval held
/// back is counted and reported when it closes, as for malformed queries.
#[derive(Debug)]
pub struct VerdictWarning<C> {
    gate: WarnGate,
    clock: Arc<C>,
    mode: FailureMode,
}

impl<C: Clock> VerdictWarning<C> {
    /// A warning for verdicts judged under `mode`, spaced by `clock`.
    #[must_use]
    pub fn new(clock: Arc<C>, mode: FailureMode) -> Arc<Self> {
        Arc::new(Self {
            gate: WarnGate::default(),
            clock,
            mode,
        })
    }

    /// Records one Bogus or Indeterminate `outcome`.
    pub fn record(self: &Arc<Self>, outcome: &ValidationOutcome) {
        match self.gate.record(self.clock.now_monotonic()) {
            Verdict::Emit { suppressed } => tracing::warn!(
                verdict = ?outcome.verdict,
                reason = ?outcome.reason,
                failure_mode = ?self.mode,
                suppressed,
                "DNSSEC validation failed (per-answer detail at debug)"
            ),
            Verdict::Suppressed { flush: Some(plan) } => self.spawn_flush(plan),
            Verdict::Suppressed { flush: None } => {}
        }
    }

    /// Reports the interval's count once it closes. The task sleeps for the interval at
    /// most and only logs, so shutdown does not wait for it.
    fn spawn_flush(self: &Arc<Self>, plan: FlushPlan) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(plan.after()).await;
            let closed = this.clock.now_monotonic();
            if let Some(suppressed) = this.gate.flush(plan.epoch(), closed) {
                tracing::warn!(
                    failure_mode = ?this.mode,
                    suppressed,
                    "more DNSSEC validations failed (per-answer detail at debug)"
                );
            }
        });
    }
}
