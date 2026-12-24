//! The resolution path's [`ResponseValidator`] port, implemented over `styx-dnssec`.

use std::sync::{Arc, Mutex, OnceLock, PoisonError};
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

use crate::dnssec::material_cache::{AcceptedDs, FAILURE_TTL};
use crate::dnssec::pull::{ConsultedZone, PoolChainSource};
use crate::dnssec::verdict_warning::VerdictWarning;

/// The longest TTL of an answer served although validation did not settle it: as long as a
/// failed chain fetch is remembered. Caching it for its whole TTL would keep AD off a name
/// that is Secure again; not caching it would send every query upstream when the upstream
/// strips DNSSEC and no answer can be settled.
const UNSETTLED_TTL: Ttl = FAILURE_TTL;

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
    /// pushed: that DS is dropped, and the second validation takes every DS from the pool.
    ///
    /// The first outcome is then left in `retried`, where it outlives a second validation that
    /// is cut off.
    async fn judge(
        &self,
        response: &Message,
        retried: &OnceLock<ValidationOutcome>,
    ) -> ValidationOutcome {
        let first = self.judge_once(response, AcceptedDs::PushedOrPulled).await;
        if first.may_differ {
            retried.get_or_init(|| first.outcome);
            return self
                .judge_once(response, AcceptedDs::PulledOnly)
                .await
                .outcome;
        }
        first.outcome
    }

    async fn judge_once(&self, response: &Message, accepted: AcceptedDs) -> Judged {
        let consulted = ConsultedZones::new(&self.source, accepted);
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
    /// Whether the verdict is Bogus and rests on a pushed DS, dropped by now, so that
    /// validating again may end otherwise.
    may_differ: bool,
}

impl<S, U, C> ResponseValidator for DnssecValidator<S, U, C>
where
    S: SelectionStrategy + 'static,
    U: Upstream + Clone + 'static,
    C: Clock,
{
    async fn validate(&self, response: &Message, deadline: Instant) -> Validation {
        let retried = OnceLock::new();
        let judging = self.judge(response, &retried);
        let judged = tokio::time::timeout(self.time_for(deadline), judging).await;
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
        let unsettled = matches!(
            outcome.verdict,
            ValidationVerdict::Bogus | ValidationVerdict::Indeterminate
        );
        if unsettled {
            self.warning.record(&outcome, out_of_time);
        }
        // Not warned about before the retry: one that ends Secure shows that the pushed DS was
        // at fault, not the answer.
        if outcome.verdict == ValidationVerdict::Indeterminate {
            if let Some(bogus) = retried.get() {
                self.warning.record(bogus, false);
            }
        }
        let ttl_limit = unsettled.then_some(UNSETTLED_TTL);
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

/// The chain source of one validation, which remembers the material it gave, so that a Bogus
/// verdict can be held against what it rests on.
struct ConsultedZones<'a, S, U, C> {
    source: &'a PoolChainSource<S, U, C>,
    accepted: AcceptedDs,
    zones: Mutex<Vec<ConsultedZone>>,
}

impl<'a, S, U, C> ConsultedZones<'a, S, U, C> {
    fn new(source: &'a PoolChainSource<S, U, C>, accepted: AcceptedDs) -> Self {
        Self {
            source,
            accepted,
            zones: Mutex::new(Vec::new()),
        }
    }

    fn into_zones(self) -> Vec<ConsultedZone> {
        self.zones
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl<S, U, C> ChainSource for ConsultedZones<'_, S, U, C>
where
    S: SelectionStrategy + 'static,
    U: Upstream + Clone + 'static,
    C: Clock,
{
    async fn material_for(&self, zone: &Name) -> Result<ZoneCutMaterial, ChainSourceError> {
        let found = self.source.material(zone, self.accepted).await?;
        self.zones
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(ConsultedZone {
                zone: zone.clone(),
                ds_origin: found.ds_origin,
            });
        Ok(found.material)
    }
}

#[cfg(test)]
#[path = "validator_tests.rs"]
mod tests;
