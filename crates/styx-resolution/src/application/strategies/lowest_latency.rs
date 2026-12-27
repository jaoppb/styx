//! Lowest-latency upstream selection strategy.
//!
//! Orders available upstream members by observed smoothed round-trip time (SRTT),
//! placing unmeasured members first so they receive traffic and get measured. Once
//! every available member has a sample, one query in twenty rotates a non-best
//! member to the front so a recovered faster upstream is noticed.

use std::cmp::Ordering as CmpOrdering;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use crate::domain::selection::{MemberView, Selection, SelectionStrategy, StrategyName};

/// Number of measured queries per exploration cycle (1 query in 20 explores a non-best member).
const EXPLORATION_INTERVAL: usize = 20;

/// Selects available upstreams ordered by lowest smoothed round-trip time (SRTT).
#[derive(Debug, Default)]
pub struct LowestLatency {
    query_cursor: AtomicUsize,
    exploration_cursor: AtomicUsize,
}

impl LowestLatency {
    /// Creates a new `LowestLatency` strategy starting at cursor 0.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            query_cursor: AtomicUsize::new(0),
            exploration_cursor: AtomicUsize::new(0),
        }
    }

    fn should_explore(&self) -> bool {
        let count = self.query_cursor.fetch_add(1, Ordering::Relaxed);
        count.checked_rem(EXPLORATION_INTERVAL) == Some(EXPLORATION_INTERVAL.saturating_sub(1))
    }

    fn promote_exploration_candidate(&self, ordered: &mut [&MemberView]) {
        let non_best = ordered.len().saturating_sub(1);
        if non_best == 0 {
            return;
        }
        let offset = self.exploration_cursor.fetch_add(1, Ordering::Relaxed);
        let non_best_idx = offset.checked_rem(non_best).unwrap_or(0);
        let promote_idx = non_best_idx.saturating_add(1);
        let Some(slice) = ordered.get_mut(..=promote_idx) else {
            return;
        };
        slice.rotate_right(1);
    }
}

fn compare_srtt(left: &MemberView, right: &MemberView) -> CmpOrdering {
    match (left.srtt, right.srtt) {
        (None, None) => CmpOrdering::Equal,
        (None, Some(_)) => CmpOrdering::Less,
        (Some(_), None) => CmpOrdering::Greater,
        (Some(a), Some(b)) => a.cmp(&b),
    }
}

impl SelectionStrategy for LowestLatency {
    fn name(&self) -> StrategyName {
        StrategyName::Fastest
    }

    fn select(&self, candidates: &[MemberView], _now: Instant) -> Selection {
        let mut available: Vec<&MemberView> = candidates.iter().filter(|m| m.available).collect();
        if available.is_empty() {
            return Selection::NoneAvailable;
        }

        available.sort_by(|left, right| compare_srtt(left, right));

        let all_measured = available.iter().all(|m| m.srtt.is_some());
        if all_measured && available.len() > 1 && self.should_explore() {
            self.promote_exploration_candidate(&mut available);
        }

        Selection::Sequential(available.into_iter().map(|m| m.id.clone()).collect())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::domain::circuit::CircuitState;
    use crate::domain::refused::RefusedReplies;
    use crate::domain::weight::Weight;
    use styx_core::{UpstreamId, UpstreamKind};

    fn make_view(id: &str, srtt: Option<Duration>, available: bool) -> MemberView {
        MemberView {
            id: UpstreamId::new(id),
            kind: UpstreamKind::Forwarder,
            weight: Weight::new(1),
            srtt,
            circuit: CircuitState::Closed,
            refused_replies: RefusedReplies::none(),
            available,
        }
    }

    #[test]
    fn none_available_and_single_member() {
        let strat = LowestLatency::new();
        let now = Instant::now();

        assert_eq!(strat.select(&[], now), Selection::NoneAvailable);
        assert_eq!(
            strat.select(&[make_view("down", None, false)], now),
            Selection::NoneAvailable
        );

        let single = [make_view("only", Some(Duration::from_millis(5)), true)];
        assert_eq!(
            strat.select(&single, now),
            Selection::Sequential(vec![UpstreamId::new("only")])
        );
    }

    #[test]
    fn unmeasured_members_come_first_and_ties_preserve_configured_order() {
        let strat = LowestLatency::new();
        let now = Instant::now();
        let candidates = vec![
            make_view("slow", Some(Duration::from_millis(50)), true),
            make_view("cold1", None, true),
            make_view("fast_a", Some(Duration::from_millis(5)), true),
            make_view("cold2", None, true),
            make_view("fast_b", Some(Duration::from_millis(5)), true),
            make_view("down", None, false),
        ];

        assert_eq!(
            strat.select(&candidates, now),
            Selection::Sequential(vec![
                UpstreamId::new("cold1"),
                UpstreamId::new("cold2"),
                UpstreamId::new("fast_a"),
                UpstreamId::new("fast_b"),
                UpstreamId::new("slow"),
            ])
        );
    }

    #[test]
    fn explores_non_best_members_one_in_twenty_and_cycles_through_them() {
        let strat = LowestLatency::new();
        let now = Instant::now();
        let candidates = vec![
            make_view("slow", Some(Duration::from_millis(50)), true),
            make_view("fast", Some(Duration::from_millis(5)), true),
            make_view("mid", Some(Duration::from_millis(20)), true),
        ];

        let mut first_picks = Vec::with_capacity(60);
        for _ in 0..60 {
            let Selection::Sequential(ids) = strat.select(&candidates, now) else {
                panic!("expected sequential selection");
            };
            first_picks.push(ids[0].clone());
        }

        let fast_count = first_picks
            .iter()
            .filter(|id| *id == &UpstreamId::new("fast"))
            .count();
        assert_eq!(fast_count, 57);
        assert_eq!(first_picks[19], UpstreamId::new("mid"));
        assert_eq!(first_picks[39], UpstreamId::new("slow"));
        assert_eq!(first_picks[59], UpstreamId::new("mid"));
    }

    #[test]
    fn exploration_preserves_srtt_order_for_fallbacks() {
        let strat = LowestLatency::new();
        let now = Instant::now();
        let candidates = vec![
            make_view("fast", Some(Duration::from_millis(5)), true),
            make_view("mid", Some(Duration::from_millis(20)), true),
            make_view("slow", Some(Duration::from_millis(50)), true),
        ];

        for _ in 0..19 {
            let _ = strat.select(&candidates, now);
        }
        assert_eq!(
            strat.select(&candidates, now),
            Selection::Sequential(vec![
                UpstreamId::new("mid"),
                UpstreamId::new("fast"),
                UpstreamId::new("slow"),
            ])
        );

        for _ in 0..19 {
            let _ = strat.select(&candidates, now);
        }
        assert_eq!(
            strat.select(&candidates, now),
            Selection::Sequential(vec![
                UpstreamId::new("slow"),
                UpstreamId::new("fast"),
                UpstreamId::new("mid"),
            ])
        );
    }
}
