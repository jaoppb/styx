//! Weighted upstream selection strategy.
//!
//! Draws an upstream candidate proportionally to its configured relative weight,
//! returning the selected winner first with the remaining available members
//! serving as sequential fallbacks.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::domain::selection::{rotate, MemberView, Selection, SelectionStrategy, StrategyName};
use crate::domain::weight::Weight;

/// Selects candidate upstreams weighted by their configured relative weight.
#[derive(Debug, Default)]
pub struct Weighted {
    rng: Mutex<Option<Box<StdRng>>>,
    rr_fallback_cursor: AtomicUsize,
}

impl Weighted {
    /// Creates a new `Weighted` strategy, lazily seeded from OS entropy on first draw.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rng: Mutex::new(None),
            rr_fallback_cursor: AtomicUsize::new(0),
        }
    }

    /// Creates a new `Weighted` strategy seeded deterministically from `seed`.
    #[must_use]
    pub fn with_seed(seed: u64) -> Self {
        Self {
            rng: Mutex::new(Some(Box::new(StdRng::seed_from_u64(seed)))),
            rr_fallback_cursor: AtomicUsize::new(0),
        }
    }

    fn draw_target(&self, total_weight: u64) -> u64 {
        let mut guard = self.rng.lock().unwrap_or_else(PoisonError::into_inner);
        let rng = guard.get_or_insert_with(|| Box::new(rand::make_rng()));
        rng.random_range(..total_weight)
    }

    fn select_round_robin(&self, available: &[&MemberView]) -> Selection {
        let total = available.len();
        if total == 0 {
            return Selection::NoneAvailable;
        }

        let idx = self.rr_fallback_cursor.fetch_add(1, Ordering::Relaxed);
        let start = idx.checked_rem(total).unwrap_or(0);
        let rotated = rotate(available, start);

        Selection::Sequential(rotated)
    }
}

impl SelectionStrategy for Weighted {
    fn name(&self) -> StrategyName {
        StrategyName::Weighted
    }

    fn select(&self, candidates: &[MemberView], _now: Instant) -> Selection {
        let available: Vec<_> = candidates.iter().filter(|m| m.available).collect();
        if available.is_empty() {
            return Selection::NoneAvailable;
        }
        if available.len() == 1 {
            if let Some(first) = available.first() {
                return Selection::Sequential(vec![first.id.clone()]);
            }
        }

        let weights: Vec<Weight> = available.iter().map(|m| m.weight).collect();
        let total_weight = Weight::checked_sum(&weights).unwrap_or_else(|| Weight::new(0));

        if total_weight.value() == 0 {
            return self.select_round_robin(&available);
        }

        let draw_target = self.draw_target(u64::from(total_weight.value()));

        let mut cumulative: u64 = 0;
        let mut winner_idx = 0;

        for (idx, member) in available.iter().enumerate() {
            cumulative = cumulative.saturating_add(u64::from(member.weight.value()));
            if cumulative > draw_target {
                winner_idx = idx;
                break;
            }
        }

        let mut ordered = Vec::with_capacity(available.len());
        if let Some(winner) = available.get(winner_idx) {
            ordered.push(winner.id.clone());
        }

        for (idx, member) in available.iter().enumerate() {
            if idx != winner_idx {
                ordered.push(member.id.clone());
            }
        }

        Selection::Sequential(ordered)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::domain::circuit::CircuitState;
    use crate::domain::refused::RefusedReplies;
    use styx_core::{UpstreamId, UpstreamKind};

    fn make_weighted_view(id: &str, weight: u32, available: bool) -> MemberView {
        MemberView {
            id: UpstreamId::new(id),
            kind: UpstreamKind::Forwarder,
            weight: Weight::new(weight),
            srtt: Some(Duration::from_millis(10)),
            circuit: CircuitState::Closed,
            refused_replies: RefusedReplies::none(),
            available,
        }
    }

    #[test]
    fn test_weighted_degenerate_zero_weight_falls_back_to_round_robin() {
        let strat = Weighted::new();
        let now = Instant::now();
        let candidates = vec![
            make_weighted_view("up1", 0, true),
            make_weighted_view("up2", 0, true),
        ];

        let sel1 = strat.select(&candidates, now);
        let sel2 = strat.select(&candidates, now);
        assert_eq!(
            sel1,
            Selection::Sequential(vec![UpstreamId::new("up1"), UpstreamId::new("up2")])
        );
        assert_eq!(
            sel2,
            Selection::Sequential(vec![UpstreamId::new("up2"), UpstreamId::new("up1")])
        );
    }

    #[test]
    fn test_weighted_proportional_distribution() {
        let strat = Weighted::with_seed(0x57_78_10_85);
        let now = Instant::now();
        let heavy_id = UpstreamId::new("heavy");
        let light_id = UpstreamId::new("light");
        let candidates = vec![
            make_weighted_view("heavy", 3, true),
            make_weighted_view("light", 1, true),
        ];

        let mut picks = Vec::with_capacity(4_000);
        for _ in 0..4_000 {
            let Selection::Sequential(ids) = strat.select(&candidates, now) else {
                panic!("expected sequential selection");
            };
            picks.push(ids[0].clone());
        }

        let heavy_count = picks.iter().filter(|id| *id == &heavy_id).count();
        let light_count = picks.iter().filter(|id| *id == &light_id).count();
        assert_eq!(heavy_count + light_count, 4_000);
        assert!(
            (2_850..=3_150).contains(&heavy_count),
            "expected heavy_count within ±5% relative of 3000 (2850..=3150), got {heavy_count}"
        );

        for period in 1..=64 {
            let repeats_with_period = picks
                .iter()
                .zip(picks.iter().skip(period))
                .all(|(a, b)| a == b);
            assert!(
                !repeats_with_period,
                "weighted sequence repeated with fixed period {period}"
            );
        }
    }

    #[test]
    fn test_weighted_same_seed_is_deterministic_and_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Weighted>();

        let now = Instant::now();
        let candidates = vec![
            make_weighted_view("a", 3, true),
            make_weighted_view("b", 1, true),
        ];
        let first = Weighted::with_seed(42);
        let second = Weighted::with_seed(42);
        for _ in 0..32 {
            assert_eq!(
                first.select(&candidates, now),
                second.select(&candidates, now)
            );
        }
    }

    #[test]
    fn test_weighted_new_lazily_seeds_and_selects_all_available() {
        let strat = Weighted::new();
        let now = Instant::now();
        let a = UpstreamId::new("a");
        let b = UpstreamId::new("b");
        let candidates = vec![
            make_weighted_view("a", 3, true),
            make_weighted_view("b", 1, true),
        ];

        for _ in 0..4 {
            let Selection::Sequential(ids) = strat.select(&candidates, now) else {
                panic!("expected sequential selection");
            };
            assert_eq!(ids.len(), 2);
            assert!(ids.contains(&a) && ids.contains(&b));
        }
    }
}
