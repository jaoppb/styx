//! The compiled rules, and the one place that decides between allow and block.

use styx_proto::Name;

use super::trie::LabelTrie;
use super::{DomainRule, GroupMask, MatchedRule, OverriddenBlock, Verdict};

/// A compiled set of rules. It never changes: new rules need a new snapshot.
#[derive(Debug)]
pub struct MatcherSnapshot {
    trie: LabelTrie,
    rule_count: usize,
}

impl MatcherSnapshot {
    /// Returns a snapshot with no rules, which allows every query.
    #[must_use]
    pub fn empty() -> Self {
        Self::from_rules([])
    }

    /// Compiles `rules`, in any order. Rules on the same domain add up.
    #[must_use]
    pub fn from_rules<'list>(rules: impl IntoIterator<Item = DomainRule<'list>>) -> Self {
        let rules: Vec<DomainRule<'list>> = rules.into_iter().collect();
        let rule_count = rules.len();
        Self {
            trie: LabelTrie::build(rules),
            rule_count,
        }
    }

    /// Returns `true` when the snapshot holds no rules.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rule_count == 0
    }

    /// Returns how many domain rules were compiled into this snapshot.
    #[must_use]
    pub const fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Decides `query` for a client in `groups`.
    ///
    /// One allow rule beats every block rule, however specific each one is. When several
    /// rules of one action cover the name, the verdict reports the longest domain.
    ///
    /// Does no I/O, takes no lock, reads no clock and allocates nothing.
    #[must_use]
    pub fn evaluate<'query>(&self, query: &'query Name, groups: GroupMask) -> Verdict<'query> {
        let mut allow = None;
        let mut block = None;
        for covering in self.trie.covering(query) {
            let rule = MatchedRule::new(query, covering.label_count);
            if covering.policy.allows(groups) {
                allow = Some(rule);
            }
            if covering.policy.blocks(groups) {
                block = Some(rule);
            }
        }
        match (block, allow) {
            (Some(rule), None) => Verdict::Blocked { rule },
            (Some(block), Some(allow)) => Verdict::Allowed {
                overridden: Some(OverriddenBlock { allow, block }),
            },
            (None, _) => Verdict::Allowed { overridden: None },
        }
    }
}
