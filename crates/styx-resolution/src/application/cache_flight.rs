//! Detached upstream flight execution, validation, and cache admission tracking.
//!
//! Shared by both live cache misses and background prefetches via [`resolve_coalesced_owned`].

use std::sync::Arc;
use std::time::Instant;

use styx_core::{Clock, Upstream, UpstreamKind};
use styx_proto::Question;

use crate::application::in_flight::{
    map_flight_error, FlightContext, ShardedFlights, SharedAnswer, SharedOutcome, SharedResult,
};
use crate::application::verdict::{apply_verdict, Caching, Terms};
use crate::application::verdict_events::{JudgedAnswer, RunningValidation};
use crate::domain::answer::{ResolutionResponse, ResolvedSource};
use crate::domain::cache::admission_request::AdmissionRequest;
use crate::domain::cache::key::CacheKey;
use crate::domain::cache::port::AnswerCache;
use crate::domain::error::PipelineError;
use crate::domain::ports::validation::{Disposition, ResponseValidator, Validation};
use crate::domain::selection::{SelectionStrategy, StrategyName};

/// Shared coalesced resolution path used by both live misses and background prefetches.
pub(crate) async fn resolve_coalesced_owned<A, S, U, C, V>(
    flights: Arc<ShardedFlights<CacheKey, SharedResult>>,
    flight: FlightContext<A, S, U, C, V>,
    key: CacheKey,
) -> SharedResult
where
    A: AnswerCache + 'static,
    S: SelectionStrategy + 'static,
    U: Upstream + Clone + 'static,
    C: Clock + 'static,
    V: ResponseValidator,
{
    let remaining = flight
        .deadline
        .saturating_duration_since(flight.clock.now_monotonic());
    if remaining.is_zero() {
        return Err(PipelineError::Internal("query deadline exceeded".into()));
    }
    let outcome = flights
        .join_or_lead_for(key, remaining, move || async move {
            match tokio::time::timeout(remaining, run_flight(flight, true)).await {
                Ok(result) => result,
                Err(_) => Err(PipelineError::Internal("query deadline exceeded".into())),
            }
        })
        .await
        .map_err(map_flight_error)?;
    outcome.value
}

/// Resolves `question` upstream, validates main-pool answers, and admits cacheable entries
/// **before returning** so `SingleFlight` clears the entry only after the cache is filled.
///
/// Conditional routes are not validated: such domains are local ones an operator sends to a
/// LAN server, and building their chain would ask the main pool — the public upstreams —
/// about the very names the route keeps off them. They are served as unvalidated, without AD
/// and never refused, the way a validating resolver's `domain-insecure` list treats them.
pub(crate) async fn run_flight<A, S, U, C, V>(
    flight: FlightContext<A, S, U, C, V>,
    admit: bool,
) -> SharedResult
where
    A: AnswerCache,
    S: SelectionStrategy,
    U: Upstream + Clone + 'static,
    C: Clock,
    V: ResponseValidator,
{
    let route = flight.conditional.route(&flight.question.qname);
    let pool = route.unwrap_or(&flight.pool);
    let upstream_resp = pool.resolve(&flight.question, flight.deadline).await?;
    let source = match upstream_resp.kind {
        UpstreamKind::Forwarder => ResolvedSource::Upstream,
        UpstreamKind::Recursor => ResolvedSource::Recursion,
    };
    let mut message = upstream_resp.message;
    let answer = JudgedAnswer {
        question: &flight.question,
        answered_by: &upstream_resp.answered_by,
    };
    let validation = match route {
        Some(_) => Validation::UNVALIDATED,
        None => validate(flight.validator.as_ref(), answer, &message, flight.deadline).await,
    };
    let outcome = match validation.disposition {
        Disposition::Refuse => SharedOutcome::Refused { message },
        Disposition::Admit { .. } => {
            let terms = Terms {
                checking_disabled: false,
                now: flight.clock.now_utc(),
                ttl: *flight.admission.ttl(),
            };
            let caching = apply_verdict(&mut message, validation, terms)?;
            if admit && caching == Caching::Allowed {
                let track_prefetch = pool.strategy_name() != StrategyName::Race;
                admit_and_track(&flight, &message, source, track_prefetch)?;
            }
            SharedOutcome::Admitted { message, caching }
        }
    };
    Ok(SharedAnswer {
        answered_by: upstream_resp.answered_by,
        source,
        status: validation.status,
        outcome,
    })
}

fn admit_and_track<A, S, U, C, V>(
    flight: &FlightContext<A, S, U, C, V>,
    message: &styx_proto::Message,
    source: ResolvedSource,
    track_prefetch: bool,
) -> Result<(), PipelineError>
where
    A: AnswerCache,
    C: Clock,
{
    let now = flight.clock.now_monotonic();
    let request = AdmissionRequest::new(&flight.question, message, source.into(), now)
        .map_err(|e| PipelineError::Internal(e.to_string()))?;
    let outcome = flight.admission.evaluate(request);
    let Some(tracker) = flight.prefetch.as_ref().filter(|_| track_prefetch) else {
        let _ = flight.cache.admit(outcome);
        return Ok(());
    };
    let Some(deadline) = outcome
        .admitted()
        .first()
        .map(|entry| entry.deadline().at())
    else {
        let _ = flight.cache.admit(outcome);
        return Ok(());
    };
    let key = outcome.key().clone();
    let admitted = flight.cache.admit(outcome);
    match admitted {
        Ok(count) if count.count() > 0 => tracker.record_admitted(&key, now, deadline),
        Ok(_) => tracker.remove(&key),
        Err(_) => {}
    }
    Ok(())
}

async fn validate<V: ResponseValidator>(
    validator: &V,
    answer: JudgedAnswer<'_>,
    message: &styx_proto::Message,
    deadline: Instant,
) -> Validation {
    let running = RunningValidation::of(answer);
    let validation = validator.validate(message, deadline).await;
    running.end();
    validation
}

pub(crate) fn apply_and_log(
    question: &Question,
    checking_disabled: bool,
    shared: SharedAnswer,
) -> Result<(styx_proto::Message, ResolvedSource, Caching), PipelineError> {
    let SharedAnswer {
        answered_by,
        source,
        status,
        outcome,
    } = shared;
    let answer = JudgedAnswer {
        question,
        answered_by: &answered_by,
    };
    let applied = outcome.into_validated(source, status, checking_disabled);
    match &applied {
        Ok((_, _, caching)) => answer.log_applied(status, &Ok(*caching)),
        Err(err) => answer.log_applied(status, &Err(err.clone())),
    }
    applied
}

pub(crate) fn finish_for_caller(
    question: &Question,
    checking_disabled: bool,
    shared: SharedAnswer,
) -> Result<ResolutionResponse, PipelineError> {
    let (message, source, caching) = apply_and_log(question, checking_disabled, shared)?;
    Ok(SharedAnswer::response(message, source, caching))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::future::Future;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use styx_core::{Clock, Upstream, UpstreamError, UpstreamId, UpstreamKind, UpstreamResponse};
    use styx_proto::{
        Message, Name, Question, RData, RecordClass, RecordType, ResourceRecord, Ttl,
    };

    use super::*;
    use crate::application::pool::{PoolMember, UpstreamPool};
    use crate::application::prefetch::{PrefetchConfig, PrefetchTracker};
    use crate::application::strategies::ConfiguredStrategy;
    use crate::application::validation::NoValidation;
    use crate::domain::cache::admission::Admission;
    use crate::domain::cache::admission_outcome::AdmissionOutcome;
    use crate::domain::cache::bytes::HeapBytes;
    use crate::domain::cache::entry::CacheEntry;
    use crate::domain::cache::error::CacheError;
    use crate::domain::cache::port::{AdmittedCount, Lookup, PurgedCount};
    use crate::domain::cache::stats::{AtomicCacheCounters, CacheStats};
    use crate::domain::cache::ttl::TtlPolicy;
    use crate::domain::circuit::CircuitConfig;
    use crate::domain::conditional::{ConditionalRoute, ConditionalRoutes};
    use crate::domain::probe::{CanaryConfig, ProbeConfig, ProbePolicy};
    use crate::domain::weight::Weight;

    struct FixedClock(Instant);
    impl Clock for FixedClock {
        fn now_utc(&self) -> std::time::SystemTime {
            std::time::SystemTime::now()
        }
        fn now_monotonic(&self) -> Instant {
            self.0
        }
    }

    #[derive(Clone)]
    struct StaticUpstream;
    impl Upstream for StaticUpstream {
        fn id(&self) -> UpstreamId {
            UpstreamId::new("static")
        }
        fn kind(&self) -> UpstreamKind {
            UpstreamKind::Forwarder
        }
        fn resolve(
            &self,
            query: &Question,
            _deadline: Instant,
        ) -> impl Future<Output = Result<UpstreamResponse, UpstreamError>> + Send {
            let mut message = Message::response_to(1, query.clone());
            message.answers.push(ResourceRecord::new(
                query.qname.clone(),
                RecordType::A,
                RecordClass::In,
                Ttl::from_secs(60),
                RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            ));
            async move {
                Ok(UpstreamResponse {
                    message,
                    answered_by: UpstreamId::new("static"),
                    kind: UpstreamKind::Forwarder,
                    elapsed: Duration::ZERO,
                    via_tcp: false,
                    raced_count: 1,
                })
            }
        }
    }

    #[derive(Default)]
    struct MapCache(Mutex<HashMap<CacheKey, Arc<CacheEntry>>>);
    impl AnswerCache for MapCache {
        fn lookup(&self, key: &CacheKey) -> Lookup {
            match self.0.lock().ok().and_then(|map| map.get(key).cloned()) {
                Some(entry) => Lookup::Hit(entry),
                None => Lookup::Miss,
            }
        }
        fn admit(&self, outcome: AdmissionOutcome) -> Result<AdmittedCount, CacheError> {
            let admitted = outcome.into_admitted();
            let Some(entry) = admitted.entry else {
                return Ok(AdmittedCount::new(0));
            };
            if let Ok(mut map) = self.0.lock() {
                map.insert(admitted.key, Arc::new(entry));
            }
            Ok(AdmittedCount::new(1))
        }
        fn purge_all(&self) -> PurgedCount {
            PurgedCount::new(0)
        }
        fn stats(&self) -> CacheStats {
            AtomicCacheCounters::new().snapshot(0, HeapBytes::zero())
        }
    }

    fn pool(
        clock: &Arc<FixedClock>,
        strategy: StrategyName,
    ) -> Arc<UpstreamPool<ConfiguredStrategy, StaticUpstream, FixedClock>> {
        Arc::new(UpstreamPool::new(
            vec![PoolMember::new(
                UpstreamId::new("static"),
                StaticUpstream,
                Weight::new(1),
                CanaryConfig {
                    qname: Name::from_ascii("canary.test.").expect("canary"),
                    qtype: RecordType::A,
                    timeout: Duration::from_secs(1),
                },
            )],
            ConfiguredStrategy::from_name(strategy),
            Arc::clone(clock),
            CircuitConfig {
                failure_threshold: 3,
                open_cooldown: Duration::from_secs(30),
                half_open_successes: 1,
            },
            ProbePolicy::new(ProbeConfig::default()),
        ))
    }

    #[tokio::test]
    async fn race_admissions_do_not_track_or_evict_non_race_entries() {
        let now = Instant::now();
        let clock = Arc::new(FixedClock(now));
        let deadline = now.checked_add(Duration::from_secs(5)).expect("deadline");
        let cache = Arc::new(MapCache::default());
        let tracker = Arc::new(
            PrefetchTracker::from_config(PrefetchConfig::default(), 1, 1).expect("enabled"),
        );
        let main_pool = pool(&clock, StrategyName::OrderedFailover);
        let conditional = Arc::new(ConditionalRoutes::new(vec![ConditionalRoute {
            domains: vec![Name::from_ascii("lan.").expect("lan")],
            target: pool(&clock, StrategyName::Race),
        }]));
        let mk_ctx = |qname: &str| FlightContext {
            cache: Arc::clone(&cache),
            pool: Arc::clone(&main_pool),
            conditional: Arc::clone(&conditional),
            admission: Admission::new(TtlPolicy::default()),
            validator: Arc::new(NoValidation),
            clock: Arc::clone(&clock),
            prefetch: Some(Arc::clone(&tracker)),
            question: Question::new(
                Name::from_ascii(qname).expect("qname"),
                RecordType::A,
                RecordClass::In,
            ),
            deadline,
        };

        let ordered_ctx = mk_ctx("hot.example.");
        let ordered_key = CacheKey::from_question(&ordered_ctx.question).expect("key");
        run_flight(ordered_ctx, true).await.expect("ordered flight");
        assert_eq!(tracker.tracked_count(), 1);

        run_flight(mk_ctx("router.lan."), true)
            .await
            .expect("race flight");
        assert_eq!(tracker.tracked_count(), 1);

        let entry_deadline = now.checked_add(Duration::from_secs(60)).expect("entry ttl");
        let late = now.checked_add(Duration::from_secs(55)).expect("late");
        assert!(tracker
            .record_hit_and_claim(&ordered_key, entry_deadline, late)
            .is_none());
        assert!(tracker
            .record_hit_and_claim(&ordered_key, entry_deadline, late)
            .is_some());
    }
}
