//! The domain matcher: which rule, if any, decides a name for a set of groups.
//!
//! Rules are compiled once into a [`MatcherSnapshot`], and every query is answered from it.

mod error;
mod mask;
mod rule;
mod snapshot;
mod trie;
mod verdict;

pub use error::RuleError;
pub use mask::{GroupId, GroupMask};
pub use rule::{DomainRule, RuleAction};
pub use snapshot::MatcherSnapshot;
pub use verdict::{MatchedRule, OverriddenBlock, Verdict};
