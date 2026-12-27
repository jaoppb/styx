//! Background prefetch scheduling for popular cache entries nearing expiry.
//!
//! Tracks per-entry effective lifetime (`deadline - admitted_at`) and cache hit counts in a
//! bounded sharded map inside `application`, keeping `AnswerCache`, `CacheEntry`, and
//! `infrastructure/cache` unchanged. When a hit arrives inside the final 10% of an entry's
//! effective TTL with at least `min_hits` hits, one background refresh is spawned through
//! [`resolve_coalesced_owned`](crate::application::cache_flight::resolve_coalesced_owned)
//! under a non-blocking [`tokio::sync::Semaphore`] permit.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::hash::BuildHasher;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::instrument::WithSubscriber;

use crate::domain::cache::error::CacheError;
use crate::domain::cache::key::CacheKey;

/// Prefetching is enabled by default (and skipped automatically for `StrategyName::Race`).
pub const DEFAULT_PREFETCH_ENABLED: bool = true;

/// Minimum cache hits required before prefetching by default.
pub const DEFAULT_PREFETCH_MIN_HITS: u64 = 2;

/// Lowest allowed `prefetch_min_hits` when prefetch is enabled (single hits never prefetch).
pub const MIN_ALLOWED_PREFETCH_MIN_HITS: u64 = 2;

/// Maximum concurrent background prefetches allowed by default.
pub const DEFAULT_PREFETCH_MAX_CONCURRENT: usize = 16;

/// Divisor defining the final-TTL prefetch window (`1 / 10` = last 10%).
const PREFETCH_WINDOW_DIVISOR: u128 = 10;

/// Validated settings controlling background cache prefetching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefetchConfig {
    enabled: bool,
    min_hits: u64,
    max_concurrent: usize,
}

impl Default for PrefetchConfig {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_PREFETCH_ENABLED,
            min_hits: DEFAULT_PREFETCH_MIN_HITS,
            max_concurrent: DEFAULT_PREFETCH_MAX_CONCURRENT,
        }
    }
}

impl PrefetchConfig {
    /// Creates a validated [`PrefetchConfig`].
    ///
    /// # Errors
    /// Returns [`CacheError::InvalidPrefetchMinHits`] when `enabled` and `min_hits < 2`,
    /// or [`CacheError::ZeroPrefetchConcurrency`] when `enabled` and `max_concurrent == 0`.
    pub fn new(enabled: bool, min_hits: u64, max_concurrent: usize) -> Result<Self, CacheError> {
        if enabled && min_hits < MIN_ALLOWED_PREFETCH_MIN_HITS {
            return Err(CacheError::InvalidPrefetchMinHits { min_hits });
        }
        if enabled && max_concurrent == 0 {
            return Err(CacheError::ZeroPrefetchConcurrency);
        }
        Ok(Self {
            enabled,
            min_hits,
            max_concurrent,
        })
    }

    /// Whether background prefetching is enabled.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    /// Minimum cache hits required on an entry before prefetching is allowed.
    #[must_use]
    pub const fn min_hits(&self) -> u64 {
        self.min_hits
    }

    /// Maximum number of concurrent background prefetch tasks.
    #[must_use]
    pub const fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }
}

#[derive(Debug, Clone, Copy)]
struct EntryHeat {
    deadline: Instant,
    effective_ttl: Duration,
    hits: u64,
    prefetched_for: Option<Instant>,
    generation: u64,
}

struct OrderEntry {
    key: CacheKey,
    generation: u64,
}

struct PrefetchShard {
    entries: HashMap<CacheKey, EntryHeat>,
    order: VecDeque<OrderEntry>,
    max_entries: usize,
    next_generation: u64,
}

impl PrefetchShard {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
            next_generation: 0,
        }
    }

    fn record_admitted(&mut self, key: &CacheKey, admitted_at: Instant, deadline: Instant) {
        let effective_ttl = deadline.saturating_duration_since(admitted_at);
        if effective_ttl.is_zero() {
            self.entries.remove(key);
            return;
        }
        let generation = self.next_generation.wrapping_add(1);
        self.next_generation = generation;
        let heat = EntryHeat {
            deadline,
            effective_ttl,
            hits: 0,
            prefetched_for: None,
            generation,
        };
        if !self.entries.contains_key(key) && self.entries.len() >= self.max_entries {
            self.evict_one();
        }
        self.entries.insert(key.clone(), heat);
        self.order.push_back(OrderEntry {
            key: key.clone(),
            generation,
        });
        self.maybe_compact_order();
    }

    fn remove(&mut self, key: &CacheKey) {
        self.entries.remove(key);
    }

    fn record_hit_and_claim(
        &mut self,
        key: &CacheKey,
        entry_deadline: Instant,
        now: Instant,
        min_hits: u64,
        semaphore: &Arc<Semaphore>,
    ) -> Option<OwnedSemaphorePermit> {
        let heat = self.entries.get_mut(key)?;
        if heat.deadline != entry_deadline {
            return None;
        }
        heat.hits = heat.hits.saturating_add(1);
        if heat.hits < min_hits || heat.prefetched_for == Some(entry_deadline) {
            return None;
        }
        let remaining = entry_deadline.saturating_duration_since(now);
        if !in_prefetch_window(remaining, heat.effective_ttl) {
            return None;
        }
        let permit = Arc::clone(semaphore).try_acquire_owned().ok()?;
        heat.prefetched_for = Some(entry_deadline);
        Some(permit)
    }

    fn evict_one(&mut self) {
        while let Some(oldest) = self.order.pop_front() {
            let is_live = self
                .entries
                .get(&oldest.key)
                .is_some_and(|heat| heat.generation == oldest.generation);
            if is_live {
                self.entries.remove(&oldest.key);
                return;
            }
        }
    }

    fn maybe_compact_order(&mut self) {
        if self.order.len() > self.max_entries.saturating_mul(2) {
            self.order.retain(|item| {
                self.entries
                    .get(&item.key)
                    .is_some_and(|heat| heat.generation == item.generation)
            });
        }
    }
}

/// Bounded sharded tracker for cache-entry heat and concurrency-limited prefetching.
pub(crate) struct PrefetchTracker<H = RandomState> {
    shards: Vec<Mutex<PrefetchShard>>,
    hasher: H,
    min_hits: u64,
    semaphore: Arc<Semaphore>,
}

impl PrefetchTracker {
    /// Builds a tracker sized to `max_entries` split across `shard_count` shards.
    ///
    /// Returns `None` when `config.enabled()` is `false`.
    pub(crate) fn from_config(
        config: PrefetchConfig,
        max_entries: usize,
        shard_count: usize,
    ) -> Option<Self> {
        if !config.enabled() {
            return None;
        }
        let count = shard_count.max(1);
        let base = max_entries.checked_div(count).unwrap_or(0);
        let remainder = max_entries.checked_rem(count).unwrap_or(0);
        let shards = (0..count)
            .map(|index| {
                let extra = usize::from(index < remainder);
                Mutex::new(PrefetchShard::new(base.saturating_add(extra)))
            })
            .collect();
        Some(Self {
            shards,
            hasher: RandomState::new(),
            min_hits: config.min_hits(),
            semaphore: Arc::new(Semaphore::new(config.max_concurrent())),
        })
    }
}

impl<H: BuildHasher> PrefetchTracker<H> {
    /// Records the effective lifetime of a freshly admitted cache entry.
    pub(crate) fn record_admitted(&self, key: &CacheKey, admitted_at: Instant, deadline: Instant) {
        let Some(shard) = self.shard(key) else {
            return;
        };
        if let Ok(mut guard) = shard.lock() {
            guard.record_admitted(key, admitted_at, deadline);
        }
    }

    /// Removes tracking metadata for `key` (for example after an oversized refusal).
    pub(crate) fn remove(&self, key: &CacheKey) {
        let Some(shard) = self.shard(key) else {
            return;
        };
        if let Ok(mut guard) = shard.lock() {
            guard.remove(key);
        }
    }

    /// Increments the hit count for `key` and claims one prefetch permit if eligible.
    ///
    /// Leaves `prefetched_for` unset when no permit is available so a later hit can retry.
    pub(crate) fn record_hit_and_claim(
        &self,
        key: &CacheKey,
        entry_deadline: Instant,
        now: Instant,
    ) -> Option<OwnedSemaphorePermit> {
        let shard = self.shard(key)?;
        let mut guard = shard.lock().ok()?;
        guard.record_hit_and_claim(key, entry_deadline, now, self.min_hits, &self.semaphore)
    }

    fn shard(&self, key: &CacheKey) -> Option<&Mutex<PrefetchShard>> {
        let hash = self.hasher.hash_one(key);
        let len_u64 = u64::try_from(self.shards.len()).ok()?;
        let non_zero = NonZeroU64::new(len_u64)?;
        let rem = hash.checked_rem(non_zero.get()).unwrap_or(0);
        let idx = usize::try_from(rem).unwrap_or(0);
        self.shards.get(idx)
    }

    #[cfg(test)]
    pub(crate) fn tracked_count(&self) -> usize {
        self.shards.iter().fold(0usize, |acc, shard| {
            let len = shard.lock().map_or(0, |guard| guard.entries.len());
            acc.saturating_add(len)
        })
    }

    #[cfg(test)]
    pub(crate) fn order_len(&self) -> usize {
        self.shards.iter().fold(0usize, |acc, shard| {
            let len = shard.lock().map_or(0, |guard| guard.order.len());
            acc.saturating_add(len)
        })
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }
}

/// Returns `true` when `remaining` lies inside the final 10% of `effective_ttl` (and > 0).
pub(crate) fn in_prefetch_window(remaining: Duration, effective_ttl: Duration) -> bool {
    if effective_ttl.is_zero() || remaining.is_zero() {
        return false;
    }
    let Some(threshold_nanos) = effective_ttl
        .as_nanos()
        .checked_div(PREFETCH_WINDOW_DIVISOR)
    else {
        return false;
    };
    remaining.as_nanos() <= threshold_nanos
}

/// Runs `work` in a detached task while holding `permit` until completion.
pub(crate) fn spawn_prefetch<Fut, E>(key: CacheKey, permit: OwnedSemaphorePermit, work: Fut)
where
    Fut: Future<Output = Result<(), E>> + Send + 'static,
    E: std::fmt::Display,
{
    tokio::spawn(
        async move {
            let _permit = permit;
            if let Err(error) = work.await {
                tracing::debug!(question = ?key, %error, "cache prefetch failed");
            }
        }
        .with_current_subscriber(),
    );
}

#[cfg(test)]
mod tests {
    use styx_proto::{Name, Question, RecordClass, RecordType};

    use super::*;

    fn key(name: &str) -> CacheKey {
        let q = Question::new(
            Name::from_ascii(name).expect("valid name"),
            RecordType::A,
            RecordClass::In,
        );
        CacheKey::from_question(&q).expect("cacheable key")
    }

    #[test]
    fn config_validates_bounds_only_when_enabled() {
        assert!(matches!(
            PrefetchConfig::new(true, 1, 8),
            Err(CacheError::InvalidPrefetchMinHits { min_hits: 1 })
        ));
        assert!(matches!(
            PrefetchConfig::new(true, 2, 0),
            Err(CacheError::ZeroPrefetchConcurrency)
        ));
        assert!(PrefetchConfig::new(false, 0, 0).is_ok());
        assert_eq!(PrefetchConfig::default().min_hits(), 2);
        assert_eq!(PrefetchConfig::default().max_concurrent(), 16);
        assert!(PrefetchConfig::default().enabled());
    }

    #[test]
    fn window_matches_last_ten_percent_of_effective_ttl() {
        let ttl = Duration::from_secs(60);
        assert!(!in_prefetch_window(Duration::from_secs(7), ttl));
        assert!(!in_prefetch_window(Duration::from_millis(6001), ttl));
        assert!(in_prefetch_window(Duration::from_secs(6), ttl));
        assert!(in_prefetch_window(Duration::from_secs(1), ttl));
        assert!(!in_prefetch_window(Duration::ZERO, ttl));
        assert!(!in_prefetch_window(Duration::from_secs(1), Duration::ZERO));
    }

    #[test]
    fn tracker_bounds_entries_per_shard_and_deduplicates_per_deadline() {
        let config = PrefetchConfig::new(true, 2, 1).expect("valid config");
        let tracker = PrefetchTracker::from_config(config, 2, 1).expect("enabled");
        let now = Instant::now();
        let deadline = now.checked_add(Duration::from_secs(60)).expect("deadline");
        let late = now.checked_add(Duration::from_secs(55)).expect("late");

        let k1 = key("one.example.");
        let k2 = key("two.example.");
        let k3 = key("three.example.");
        tracker.record_admitted(&k1, now, deadline);
        tracker.record_admitted(&k2, now, deadline);
        tracker.record_admitted(&k3, now, deadline);
        assert_eq!(tracker.tracked_count(), 2);
        assert!(tracker.record_hit_and_claim(&k1, deadline, late).is_none());

        assert!(tracker.record_hit_and_claim(&k2, deadline, late).is_none());
        let permit = tracker
            .record_hit_and_claim(&k2, deadline, late)
            .expect("second hit claims permit");
        assert_eq!(tracker.available_permits(), 0);
        assert!(tracker.record_hit_and_claim(&k2, deadline, late).is_none());

        // No permit left for k3, so it stays unclaimed until permit drops.
        assert!(tracker.record_hit_and_claim(&k3, deadline, late).is_none());
        assert!(tracker.record_hit_and_claim(&k3, deadline, late).is_none());
        drop(permit);
        assert_eq!(tracker.available_permits(), 1);
        assert!(tracker.record_hit_and_claim(&k3, deadline, late).is_some());
    }

    #[test]
    fn repeated_remove_and_readmit_keeps_order_bounded_and_spares_live_key() {
        let config = PrefetchConfig::new(true, 2, 2).expect("valid config");
        let tracker = PrefetchTracker::from_config(config, 2, 1).expect("enabled");
        let now = Instant::now();
        let deadline = now.checked_add(Duration::from_secs(60)).expect("deadline");
        let late = now.checked_add(Duration::from_secs(55)).expect("late");

        let k1 = key("churn.example.");
        let k2 = key("old.example.");
        let k3 = key("new.example.");

        for _ in 0..10 {
            tracker.record_admitted(&k1, now, deadline);
            tracker.remove(&k1);
        }
        assert!(tracker.order_len() <= 4);

        // k2 is admitted before k1 is refreshed, so k3 must evict k2 and spare k1.
        tracker.record_admitted(&k2, now, deadline);
        tracker.record_admitted(&k1, now, deadline);
        tracker.record_admitted(&k1, now, deadline);
        tracker.record_admitted(&k3, now, deadline);

        assert_eq!(tracker.tracked_count(), 2);
        assert!(tracker.order_len() <= 4);
        assert!(tracker.record_hit_and_claim(&k2, deadline, late).is_none());
        assert!(tracker.record_hit_and_claim(&k1, deadline, late).is_none());
        assert!(tracker.record_hit_and_claim(&k1, deadline, late).is_some());
    }

    #[test]
    fn readmitting_hot_key_moves_it_to_back_of_eviction_queue() {
        let config = PrefetchConfig::new(true, 2, 2).expect("valid config");
        let tracker = PrefetchTracker::from_config(config, 2, 1).expect("enabled");
        let now = Instant::now();
        let deadline = now.checked_add(Duration::from_secs(60)).expect("deadline");
        let late = now.checked_add(Duration::from_secs(55)).expect("late");

        let hot = key("hot.example.");
        let cold = key("cold.example.");
        let incoming = key("incoming.example.");

        tracker.record_admitted(&hot, now, deadline);
        tracker.record_admitted(&cold, now, deadline);
        tracker.record_admitted(&hot, now, deadline);
        tracker.record_admitted(&incoming, now, deadline);

        assert_eq!(tracker.tracked_count(), 2);
        assert!(tracker
            .record_hit_and_claim(&cold, deadline, late)
            .is_none());
        assert!(tracker.record_hit_and_claim(&hot, deadline, late).is_none());
        assert!(tracker.record_hit_and_claim(&hot, deadline, late).is_some());
    }
}
