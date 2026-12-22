//! The resolution path's [`ResponseValidator`] port, implemented over `styx-dnssec`.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use styx_core::{Clock, Upstream};
use styx_dnssec::{
    ChainSource, ChainSourceError, FailureMode, TrustAnchors, ValidationOutcome, ValidationPolicy,
    ValidationVerdict, Validator, VerdictReason, ZoneCutMaterial,
};
use styx_proto::{Message, Name, Ttl};
use styx_resolution::{
    Disposition, ResponseValidator, SecurityStatus, SelectionStrategy, Validation,
};

use crate::dnssec::pull::PoolChainSource;
use crate::dnssec::verdict_warning::VerdictWarning;

/// The longest TTL of an answer served although validation did not settle it: as long as a
/// failed chain fetch is remembered. Caching it for its whole TTL would keep AD off a name
/// that is Secure again; not caching it would send every query upstream when the upstream
/// strips DNSSEC and no answer can be settled.
const UNSETTLED_TTL: Ttl = Ttl::from_secs(5);

/// Validates every answer from the main pool with `styx-dnssec`'s [`Validator`], fed by the pool.
pub struct DnssecValidator<S, U, C: Clock> {
    validator: Validator<Arc<C>>,
    source: PoolChainSource<S, U, C>,
    clock: Arc<C>,
    warning: VerdictWarning<C>,
    mode: FailureMode,
}

impl<S, U, C> DnssecValidator<S, U, C>
where
    S: SelectionStrategy + 'static,
    U: Upstream + Clone + 'static,
    C: Clock,
{
    /// Judges answers under `policy` against `anchors`, refusing the verdicts its failure
    /// mode refuses.
    #[must_use]
    pub fn new(
        clock: Arc<C>,
        policy: ValidationPolicy,
        anchors: TrustAnchors,
        source: PoolChainSource<S, U, C>,
    ) -> Self {
        let mode = policy.failure_mode;
        Self {
            validator: Validator::new(Arc::clone(&clock), policy, anchors),
            source,
            warning: VerdictWarning::new(Arc::clone(&clock), mode),
            clock,
            mode,
        }
    }

    /// How long a validation may take of what is left until `deadline`: all of it when the
    /// verdict decides whether the client gets the answer, and half when it decides only AD
    /// and what is logged. The fetches it started go on and fill the cache either way.
    fn time_for(&self, deadline: Instant) -> Duration {
        let remaining = deadline.saturating_duration_since(self.clock.now_monotonic());
        match self.mode {
            FailureMode::HardFail => remaining,
            FailureMode::WarnOnly => remaining.checked_div(2).unwrap_or(remaining),
        }
    }

    /// Validates `response`, and once more when it ends Bogus on a DS RRset a recursor
    /// pushed: that DS is dropped, so the second validation asks the pool for it.
    async fn judge(&self, response: &Message) -> ValidationOutcome {
        let first = self.judge_once(response).await;
        if first.may_differ {
            return self.judge_once(response).await.outcome;
        }
        first.outcome
    }

    async fn judge_once(&self, response: &Message) -> Judged {
        let consulted = ConsultedZones::new(&self.source);
        let outcome = self.validator.validate(response, &consulted).await;
        let may_differ = outcome.verdict == ValidationVerdict::Bogus
            && self.source.distrust(&consulted.into_zones());
        Judged {
            outcome,
            may_differ,
        }
    }
}

/// The verdict event of a validation that was cut off. `styx-dnssec` logs every other one, so
/// this has its target, and one `RUST_LOG` directive shows them all.
fn log_out_of_time(response: &Message) {
    let question = response.questions.first();
    tracing::debug!(
        target: "styx_dnssec",
        qname = question.map(|question| tracing::field::display(&question.qname)),
        qtype = question.map(|question| tracing::field::debug(question.qtype)),
        "DNSSEC validation ran out of time"
    );
}

struct Judged {
    outcome: ValidationOutcome,
    /// Whether a pushed DS was dropped, so that validating again may end otherwise.
    may_differ: bool,
}

impl<S, U, C> ResponseValidator for DnssecValidator<S, U, C>
where
    S: SelectionStrategy + 'static,
    U: Upstream + Clone + 'static,
    C: Clock,
{
    async fn validate(&self, response: &Message, deadline: Instant) -> Validation {
        let judged = tokio::time::timeout(self.time_for(deadline), self.judge(response)).await;
        let out_of_time = judged.is_err();
        let outcome = judged.unwrap_or_else(|_| {
            log_out_of_time(response);
            ValidationOutcome::indeterminate(VerdictReason::ChainMaterialUnavailable)
        });
        let status = match outcome.verdict {
            ValidationVerdict::Secure => SecurityStatus::Secure,
            ValidationVerdict::Insecure => SecurityStatus::Insecure,
            ValidationVerdict::Bogus => SecurityStatus::Bogus,
            ValidationVerdict::Indeterminate => SecurityStatus::Indeterminate,
        };
        let ttl_limit = match status {
            SecurityStatus::Secure | SecurityStatus::Insecure => None,
            SecurityStatus::Bogus | SecurityStatus::Indeterminate => {
                self.warning.record(&outcome, out_of_time);
                Some(UNSETTLED_TTL)
            }
        };
        let disposition = if outcome.refuses_under(self.mode) {
            Disposition::Refuse
        } else {
            Disposition::Admit { ttl_limit }
        };
        Validation {
            status,
            disposition,
        }
    }
}

/// A chain source that remembers which zones one validation asked it about, so that a Bogus
/// verdict can be held against the material it rests on.
struct ConsultedZones<'a, T> {
    source: &'a T,
    zones: Mutex<Vec<Name>>,
}

impl<'a, T> ConsultedZones<'a, T> {
    fn new(source: &'a T) -> Self {
        Self {
            source,
            zones: Mutex::new(Vec::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Name>> {
        match self.zones.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn into_zones(self) -> Vec<Name> {
        std::mem::take(&mut *self.lock())
    }
}

impl<T: ChainSource> ChainSource for ConsultedZones<'_, T> {
    async fn material_for(&self, zone: &Name) -> Result<ZoneCutMaterial, ChainSourceError> {
        self.lock().push(zone.clone());
        self.source.material_for(zone).await
    }
}

#[cfg(test)]
#[path = "validator_tests.rs"]
mod tests;
