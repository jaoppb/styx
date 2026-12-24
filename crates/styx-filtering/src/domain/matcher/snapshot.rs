//! The compiled rules, and the one place that decides between allow and block.

use styx_proto::Name;

use super::trie::LabelTrie;
use super::{DomainRule, GroupMask, MatchedRule, OverriddenBlock, Verdict};

/// A compiled set of rules. It never changes: new rules need a new snapshot.
#[derive(Debug)]
pub struct MatcherSnapshot {
    trie: LabelTrie,
}

impl MatcherSnapshot {
    /// Compiles `rules`, in any order. Rules on the same domain add up.
    #[must_use]
    pub fn from_rules<'list>(rules: impl IntoIterator<Item = DomainRule<'list>>) -> Self {
        Self {
            trie: LabelTrie::build(rules.into_iter().collect()),
        }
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
