//! Static strategy dispatch wrapping the five concrete selection strategies.

use std::time::Instant;

use crate::application::strategies::{
    LowestLatency, OrderedFailover, RaceAll, RoundRobin, Weighted,
};
use crate::domain::selection::{MemberView, Selection, SelectionStrategy, StrategyName};

/// Selection strategy enum dispatching statically across all five strategies.
#[derive(Debug)]
pub enum ConfiguredStrategy {
    /// Try available upstreams in configured order.
    OrderedFailover(OrderedFailover),
    /// Round-robin across available upstreams.
    RoundRobin(RoundRobin),
    /// Send query concurrently to all available upstreams.
    ///
    /// # Privacy Warning
    /// Every query is broadcast to all available members simultaneously, revealing
    /// lookup traffic to every configured provider at once. Prefer `Fastest` when
    /// you want low latency without broadcasting every query.
    Race(RaceAll),
    /// Draw candidate upstream proportionally to its assigned weight.
    Weighted(Weighted),
    /// Order available upstreams by lowest smoothed round-trip time (SRTT).
    Fastest(LowestLatency),
}

impl ConfiguredStrategy {
    /// Constructs a `ConfiguredStrategy` from a [`StrategyName`].
    #[must_use]
    pub fn from_name(name: StrategyName) -> Self {
        match name {
            StrategyName::OrderedFailover => Self::OrderedFailover(OrderedFailover::new()),
            StrategyName::RoundRobin => Self::RoundRobin(RoundRobin::new()),
            StrategyName::Race => Self::Race(RaceAll::new()),
            StrategyName::Weighted => Self::Weighted(Weighted::new()),
            StrategyName::Fastest => Self::Fastest(LowestLatency::new()),
        }
    }
}

impl SelectionStrategy for ConfiguredStrategy {
    fn name(&self) -> StrategyName {
        match self {
            Self::OrderedFailover(s) => s.name(),
            Self::RoundRobin(s) => s.name(),
            Self::Race(s) => s.name(),
            Self::Weighted(s) => s.name(),
            Self::Fastest(s) => s.name(),
        }
    }

    fn select(&self, candidates: &[MemberView], now: Instant) -> Selection {
        match self {
            Self::OrderedFailover(s) => s.select(candidates, now),
            Self::RoundRobin(s) => s.select(candidates, now),
            Self::Race(s) => s.select(candidates, now),
            Self::Weighted(s) => s.select(candidates, now),
            Self::Fastest(s) => s.select(candidates, now),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_name_names() {
        assert_eq!(
            ConfiguredStrategy::from_name(StrategyName::OrderedFailover).name(),
            StrategyName::OrderedFailover
        );
        assert_eq!(
            ConfiguredStrategy::from_name(StrategyName::RoundRobin).name(),
            StrategyName::RoundRobin
        );
        assert_eq!(
            ConfiguredStrategy::from_name(StrategyName::Race).name(),
            StrategyName::Race
        );
        assert_eq!(
            ConfiguredStrategy::from_name(StrategyName::Weighted).name(),
            StrategyName::Weighted
        );
        assert_eq!(
            ConfiguredStrategy::from_name(StrategyName::Fastest).name(),
            StrategyName::Fastest
        );
    }

    #[test]
    fn test_parse_pool_config_fastest_strategy() {
        use crate::domain::config::PoolConfig;

        let toml = r#"
            strategy = "fastest"
            [[members]]
            name = "cf"
            kind = "forwarder"
            addr = "1.1.1.1:53"
        "#;
        let pool = PoolConfig::from_toml_str(toml).expect("valid fastest config");
        assert_eq!(pool.strategy, StrategyName::Fastest);
    }
}
