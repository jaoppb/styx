//! Application layer: orchestration over the ports declared in [`crate::domain`].
//!
//! May use `crate::domain` and `styx-proto`. **May not** use
//! `crate::infrastructure`, and may not name a sibling feature crate.
//!
//! Every fallible operation returns `Result<T, E>` with a crate-owned
//! `thiserror` enum. No synchronous I/O: a database outage must degrade
//! logging and admin, never resolution.

pub mod cache_config;
mod cache_flight;
pub mod cache_stage;
pub mod cache_stats_logger;
pub mod certificate;
mod in_flight;
pub mod pipeline;
pub mod pool;
pub mod prefetch;
pub mod probe_scheduler;
pub(crate) mod reply_judge;
pub mod strategies;
pub mod terminal;
pub mod tls_config;
pub mod trial_guard;
pub mod validation;
mod verdict;
mod verdict_events;

pub use cache_config::CacheConfig;
pub use cache_stage::CacheStage;
pub use cache_stats_logger::CacheStatsLogger;
pub use pipeline::Pipeline;
pub use pool::{PoolMember, UpstreamPool};
pub use prefetch::PrefetchConfig;
pub use probe_scheduler::ProbeScheduler;
pub use strategies::{ConfiguredStrategy, OrderedFailover, RaceAll, RoundRobin, Weighted};
pub use terminal::{PoolTerminal, RefusedTerminal, TerminalHandler};
pub use trial_guard::TrialGuard;
pub use validation::NoValidation;
