//! One warning per interval for something every client query can cause.

use std::sync::Arc;

use styx_core::Clock;
use styx_resolution::infrastructure::warn_gate::{FlushPlan, Verdict, WarnGate};

/// Spaces a warning out and counts what it held back, as for malformed queries.
#[derive(Debug)]
pub struct ThrottledWarning<C> {
    gate: WarnGate,
    clock: Arc<C>,
}

impl<C: Clock> ThrottledWarning<C> {
    /// A warning spaced by `clock`.
    #[must_use]
    pub fn new(clock: Arc<C>) -> Arc<Self> {
        Arc::new(Self {
            gate: WarnGate::default(),
            clock,
        })
    }

    /// Records one occurrence. The first of an interval calls `log` with how many were held
    /// back before it. The others are counted, and when the interval closes the
    /// `log_held_back` of the first of them gets their count.
    ///
    /// The task that waits for that only logs, so shutdown does not wait for it.
    pub fn record(
        self: &Arc<Self>,
        log: impl FnOnce(u64),
        log_held_back: impl FnOnce(u64) + Send + 'static,
    ) {
        match self.gate.record(self.clock.now_monotonic()) {
            Verdict::Emit { suppressed } => log(suppressed),
            Verdict::Suppressed { flush: Some(plan) } => {
                tokio::spawn(Arc::clone(self).flush(plan, log_held_back));
            }
            Verdict::Suppressed { flush: None } => {}
        }
    }

    async fn flush(self: Arc<Self>, plan: FlushPlan, log_held_back: impl FnOnce(u64)) {
        tokio::time::sleep(plan.after()).await;
        let closed = self.clock.now_monotonic();
        if let Some(suppressed) = self.gate.flush(plan.epoch(), closed) {
            log_held_back(suppressed);
        }
    }
}
