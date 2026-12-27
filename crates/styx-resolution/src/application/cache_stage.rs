//! Cache pipeline stage handling lookup, upstream resolution on miss, and admission.

use std::sync::Arc;
use std::time::{Duration, Instant};

use styx_core::{Clock, Upstream, UpstreamKind};
use styx_proto::Question;

use crate::application::cache_config::CacheConfig;
use crate::application::in_flight::{
    map_flight_error, FlightContext, ShardedFlights, SharedAnswer, SharedOutcome, SharedResult,
};
use crate::application::pool::UpstreamPool;
use crate::application::terminal::TerminalHandler;
use crate::application::validation::NoValidation;
use crate::application::verdict::{apply_verdict, Caching, NotCached, Terms};
use crate::application::verdict_events::{JudgedAnswer, RunningValidation};
use crate::domain::answer::{ResolutionOutcome, ResolutionResponse, ResolvedSource};
use crate::domain::cache::admission::Admission;
use crate::domain::cache::admission_request::AdmissionRequest;
use crate::domain::cache::capacity::DEFAULT_SHARDS;
use crate::domain::cache::entry::CacheEntry;
use crate::domain::cache::error::CacheError;
use crate::domain::cache::key::CacheKey;
use crate::domain::cache::port::{AnswerCache, Lookup};
use crate::domain::client_reply::RequestedDnssec;
use crate::domain::conditional::ConditionalRoutes;
use crate::domain::error::PipelineError;
use crate::domain::ports::validation::{Disposition, ResponseValidator, Validation};
use crate::domain::request::RequestContext;
use crate::domain::selection::SelectionStrategy;

/// Resolution terminal stage integrating the answer cache with the upstream pool.
///
/// Every answer of the main pool passes the validator `V` before it is admitted or served; a
/// conditional route's answer does not. Forged answers never get here: the pipeline answers
/// them before this stage (ADR 0010).
///
/// Concurrent misses (or expired lookups) for the same [`CacheKey`] coalesce onto one
/// detached resolution task through a sharded [`styx_core::SingleFlight`] map, while each
/// caller enforces its own deadline and `checking_disabled` bit.
pub struct CacheStage<A, S, U, C, V = NoValidation> {
    cache: Arc<A>,
    pool: Arc<UpstreamPool<S, U, C>>,
    conditional: Arc<ConditionalRoutes<Arc<UpstreamPool<S, U, C>>>>,
    admission: Admission,
    validator: Arc<V>,
    clock: Arc<C>,
    query_timeout: Duration,
    flights: Arc<ShardedFlights<CacheKey, SharedResult>>,
}

impl<A, S, U, C> CacheStage<A, S, U, C>
where
    A: AnswerCache,
    S: SelectionStrategy,
    U: Upstream + Clone + 'static,
    C: Clock,
{
    /// Creates the `CacheStage` the `[cache]` section describes: admission clamps every
    /// answer to `config.ttl`. `cache` must already be sized from the same `config`.
    #[must_use]
    pub fn from_config(
        cache: Arc<A>,
        pool: Arc<UpstreamPool<S, U, C>>,
        config: &CacheConfig,
        clock: Arc<C>,
        query_timeout: Duration,
    ) -> Self {
        Self::with_admission_and_shards(
            cache,
            pool,
            Admission::new(config.ttl),
            clock,
            query_timeout,
            config.shards,
        )
    }

    /// Creates a new `CacheStage` with custom admission policy.
    #[must_use]
    pub fn with_admission(
        cache: Arc<A>,
        pool: Arc<UpstreamPool<S, U, C>>,
        admission: Admission,
        clock: Arc<C>,
        query_timeout: Duration,
    ) -> Self {
        Self::with_admission_and_shards(
            cache,
            pool,
            admission,
            clock,
            query_timeout,
            DEFAULT_SHARDS,
        )
    }

    fn with_admission_and_shards(
        cache: Arc<A>,
        pool: Arc<UpstreamPool<S, U, C>>,
        admission: Admission,
        clock: Arc<C>,
        query_timeout: Duration,
        shards: usize,
    ) -> Self {
        Self {
            cache,
            pool,
            conditional: Arc::new(ConditionalRoutes::default()),
            admission,
            validator: Arc::new(NoValidation),
            clock,
            query_timeout,
            flights: Arc::new(ShardedFlights::new(shards)),
        }
    }

    /// Validates every main-pool answer with `validator` instead of leaving it unvalidated.
    #[must_use]
    pub fn with_validator<V2: ResponseValidator>(
        self,
        validator: Arc<V2>,
    ) -> CacheStage<A, S, U, C, V2> {
        CacheStage {
            cache: self.cache,
            pool: self.pool,
            conditional: self.conditional,
            admission: self.admission,
            validator,
            clock: self.clock,
            query_timeout: self.query_timeout,
            flights: self.flights,
        }
    }
}

impl<A, S, U, C, V> CacheStage<A, S, U, C, V>
where
    A: AnswerCache,
    S: SelectionStrategy,
    U: Upstream + Clone + 'static,
    C: Clock,
    V: ResponseValidator,
{
    /// Sends a question under a conditional domain to that route's pool instead of the main
    /// one. The answer is cached and admitted like any other.
    #[must_use]
    pub fn with_conditional(
        mut self,
        routes: ConditionalRoutes<Arc<UpstreamPool<S, U, C>>>,
    ) -> Self {
        self.conditional = Arc::new(routes);
        self
    }

    /// Returns a reference to the inner answer cache.
    #[must_use]
    pub fn cache(&self) -> &Arc<A> {
        &self.cache
    }

    /// Returns a reference to the upstream pool.
    #[must_use]
    pub fn pool(&self) -> &Arc<UpstreamPool<S, U, C>> {
        &self.pool
    }

    fn handle_cache_hit(
        &self,
        ctx: &RequestContext,
        entry: &CacheEntry,
    ) -> Result<ResolutionResponse, PipelineError> {
        let now = self.clock.now_monotonic();
        let message = entry
            .to_response(now, RequestedDnssec::of(&ctx.query))
            .map_err(|e| PipelineError::Internal(e.to_string()))?;

        let outcome = ResolutionOutcome::Resolved {
            source: ResolvedSource::CacheHit,
            rcode: message.header.rcode,
            cacheable: true,
            authentic_data: message.header.authentic_data,
        };

        Ok(ResolutionResponse::new(message, outcome))
    }

    /// In-flight count across all shards (test helper).
    #[cfg(test)]
    pub(crate) fn in_flight_count(&self) -> usize {
        self.flights.len()
    }
}

impl<A, S, U, C, V> CacheStage<A, S, U, C, V>
where
    A: AnswerCache + 'static,
    S: SelectionStrategy + 'static,
    U: Upstream + Clone + 'static,
    C: Clock + 'static,
    V: ResponseValidator,
{
    async fn resolve_uncacheable(
        &self,
        ctx: &RequestContext,
        question: &Question,
        deadline: Instant,
    ) -> Result<ResolutionResponse, PipelineError> {
        let shared = run_flight(self.flight_context(question.clone(), deadline), false).await?;
        let (message, source, _) =
            apply_and_log(question, ctx.query.header.checking_disabled, shared)?;
        Ok(SharedAnswer::response(
            message,
            source,
            Caching::Forbidden(NotCached::UncacheableQuestion),
        ))
    }

    /// Resolves `question` for `key` through the sharded in-flight map, admitting the
    /// answer to the cache before releasing waiters.
    ///
    /// Takes no `RequestContext` so callers without a client query (such as background
    /// prefetches) share the exact same flight as live misses. Callers with a client
    /// query apply their own `checking_disabled` bit via [`finish_for_caller`].
    pub(crate) async fn resolve_coalesced(
        &self,
        key: CacheKey,
        question: Question,
        deadline: Instant,
    ) -> SharedResult {
        let remaining = deadline.saturating_duration_since(self.clock.now_monotonic());
        if remaining.is_zero() {
            return Err(PipelineError::Internal("query deadline exceeded".into()));
        }
        let outcome = self
            .flights
            .join_or_lead_for(key, remaining, move || {
                let flight = self.flight_context(question, deadline);
                async move {
                    match tokio::time::timeout(remaining, run_flight(flight, true)).await {
                        Ok(result) => result,
                        Err(_) => Err(PipelineError::Internal("query deadline exceeded".into())),
                    }
                }
            })
            .await
            .map_err(map_flight_error)?;
        outcome.value
    }

    fn flight_context(
        &self,
        question: Question,
        deadline: Instant,
    ) -> FlightContext<A, S, U, C, V> {
        FlightContext {
            cache: Arc::clone(&self.cache),
            pool: Arc::clone(&self.pool),
            conditional: Arc::clone(&self.conditional),
            admission: self.admission.clone(),
            validator: Arc::clone(&self.validator),
            clock: Arc::clone(&self.clock),
            question,
            deadline,
        }
    }
}

/// Resolves `question` upstream, validates main-pool answers, and admits cacheable entries
/// **before returning** so `SingleFlight` clears the entry only after the cache is filled.
///
/// Conditional routes are not validated: such domains are local ones an operator sends to a
/// LAN server, and building their chain would ask the main pool — the public upstreams —
/// about the very names the route keeps off them. They are served as unvalidated, without AD
/// and never refused, the way a validating resolver's `domain-insecure` list treats them.
async fn run_flight<A, S, U, C, V>(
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
                let now = flight.clock.now_monotonic();
                let request = AdmissionRequest::new(&flight.question, &message, source.into(), now)
                    .map_err(|e| PipelineError::Internal(e.to_string()))?;
                let _ = flight.cache.admit(flight.admission.evaluate(request));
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

fn apply_and_log(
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

fn finish_for_caller(
    question: &Question,
    checking_disabled: bool,
    shared: SharedAnswer,
) -> Result<ResolutionResponse, PipelineError> {
    let (message, source, caching) = apply_and_log(question, checking_disabled, shared)?;
    Ok(SharedAnswer::response(message, source, caching))
}

impl<A, S, U, C, V> TerminalHandler for CacheStage<A, S, U, C, V>
where
    A: AnswerCache + 'static,
    S: SelectionStrategy + 'static,
    U: Upstream + Clone + 'static,
    C: Clock + 'static,
    V: ResponseValidator,
{
    async fn handle_terminal(
        &self,
        ctx: &RequestContext,
    ) -> Result<ResolutionResponse, PipelineError> {
        let question = ctx
            .query
            .questions
            .first()
            .ok_or(PipelineError::MalformedQuery)?;

        let deadline = ctx
            .received_at
            .checked_add(self.query_timeout)
            .unwrap_or(ctx.received_at);

        let key = match CacheKey::from_question(question) {
            Ok(k) => k,
            Err(CacheError::UncacheableQuestion(_)) => {
                return self.resolve_uncacheable(ctx, question, deadline).await;
            }
            Err(other) => return Err(PipelineError::Internal(other.to_string())),
        };

        match self.cache.lookup(&key) {
            Lookup::Hit(entry) => self.handle_cache_hit(ctx, &entry),
            Lookup::Miss | Lookup::Expired => {
                let shared = self
                    .resolve_coalesced(key, question.clone(), deadline)
                    .await?;
                finish_for_caller(question, ctx.query.header.checking_disabled, shared)
            }
        }
    }
}

#[cfg(test)]
#[path = "cache_stage_tests.rs"]
mod tests;
