//! Cache pipeline stage handling lookup, upstream resolution on miss, and admission.

use std::sync::Arc;
use std::time::{Duration, Instant};

use styx_core::{Clock, Upstream};
use styx_proto::Question;

use crate::application::cache_config::CacheConfig;
use crate::application::cache_flight::{
    apply_and_log, finish_for_caller, resolve_coalesced_owned, run_flight,
};
use crate::application::in_flight::{FlightContext, ShardedFlights, SharedAnswer, SharedResult};
use crate::application::pool::UpstreamPool;
use crate::application::prefetch::{spawn_prefetch, PrefetchConfig, PrefetchTracker};
use crate::application::terminal::TerminalHandler;
use crate::application::validation::NoValidation;
use crate::application::verdict::{Caching, NotCached};
use crate::domain::answer::{ResolutionOutcome, ResolutionResponse, ResolvedSource};
use crate::domain::cache::admission::Admission;
use crate::domain::cache::capacity::{DEFAULT_MAX_ENTRIES, DEFAULT_SHARDS};
use crate::domain::cache::entry::CacheEntry;
use crate::domain::cache::error::CacheError;
use crate::domain::cache::key::CacheKey;
use crate::domain::cache::port::{AnswerCache, Lookup};
use crate::domain::client_reply::RequestedDnssec;
use crate::domain::conditional::ConditionalRoutes;
use crate::domain::error::PipelineError;
use crate::domain::ports::validation::ResponseValidator;
use crate::domain::request::RequestContext;
use crate::domain::selection::{SelectionStrategy, StrategyName};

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
    prefetch: Option<Arc<PrefetchTracker>>,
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
        let prefetch = PrefetchTracker::from_config(
            config.prefetch,
            config.capacity.max_entries(),
            config.shards,
        )
        .map(Arc::new);
        Self::with_settings(
            cache,
            pool,
            Admission::new(config.ttl),
            clock,
            query_timeout,
            config.shards,
            prefetch,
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
        let prefetch = PrefetchTracker::from_config(
            PrefetchConfig::default(),
            DEFAULT_MAX_ENTRIES,
            DEFAULT_SHARDS,
        )
        .map(Arc::new);
        Self::with_settings(
            cache,
            pool,
            admission,
            clock,
            query_timeout,
            DEFAULT_SHARDS,
            prefetch,
        )
    }

    fn with_settings(
        cache: Arc<A>,
        pool: Arc<UpstreamPool<S, U, C>>,
        admission: Admission,
        clock: Arc<C>,
        query_timeout: Duration,
        shards: usize,
        prefetch: Option<Arc<PrefetchTracker>>,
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
            prefetch,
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
            prefetch: self.prefetch,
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
    fn handle_cache_hit(
        &self,
        ctx: &RequestContext,
        key: &CacheKey,
        question: &Question,
        entry: &CacheEntry,
    ) -> Result<ResolutionResponse, PipelineError> {
        let now = self.clock.now_monotonic();
        let message = entry
            .to_response(now, RequestedDnssec::of(&ctx.query))
            .map_err(|e| PipelineError::Internal(e.to_string()))?;
        self.maybe_prefetch(key, question, entry, now);
        let outcome = ResolutionOutcome::Resolved {
            source: ResolvedSource::CacheHit,
            rcode: message.header.rcode,
            cacheable: true,
            authentic_data: message.header.authentic_data,
        };
        Ok(ResolutionResponse::new(message, outcome))
    }

    fn maybe_prefetch(
        &self,
        key: &CacheKey,
        question: &Question,
        entry: &CacheEntry,
        now: Instant,
    ) {
        let Some(tracker) = &self.prefetch else {
            return;
        };
        let pool = self
            .conditional
            .route(&question.qname)
            .unwrap_or(&self.pool);
        if pool.strategy_name() == StrategyName::Race {
            return;
        }
        let Some(permit) = tracker.record_hit_and_claim(key, entry.deadline().at(), now) else {
            return;
        };
        let refresh_deadline = now.checked_add(self.query_timeout).unwrap_or(now);
        let flights = Arc::clone(&self.flights);
        let flight = self.flight_context(question.clone(), refresh_deadline);
        let prefetch_key = key.clone();
        spawn_prefetch(prefetch_key.clone(), permit, async move {
            resolve_coalesced_owned(flights, flight, prefetch_key)
                .await
                .map(|_| ())
        });
    }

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
        resolve_coalesced_owned(
            Arc::clone(&self.flights),
            self.flight_context(question, deadline),
            key,
        )
        .await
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
            prefetch: self.prefetch.clone(),
            question,
            deadline,
        }
    }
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
            Lookup::Hit(entry) => self.handle_cache_hit(ctx, &key, question, &entry),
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
