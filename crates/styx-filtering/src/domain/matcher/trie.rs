//! The rules indexed by label, from the rightmost one.

use std::cmp::Ordering;

use styx_proto::{LabelRef, Name};

use super::mask::MaskPair;
use super::DomainRule;

/// The policies of every ruled domain, keyed by its labels from right to left.
///
/// The nodes are kept in one vector per depth, not in one vector per parent, which would cost
/// every node the header of a vector, even without children, and every parent an allocation.
///
/// Every label of a rule can become a node, whatever its length. A hostile list of one-octet
/// labels, few of them shared, compiles to about 20 times the size of its text. Nothing here
/// limits that.
#[derive(Debug)]
pub(super) struct LabelTrie {
    /// The nodes with N labels are at index N, so the root is alone at index 0. Siblings are
    /// contiguous, in the order of [`sort_key`], and follow the order of their parents.
    levels: Vec<Vec<TrieNode>>,
    /// The octets, in lowercase, that did not fit in the [`LabelPrefix`] of their node.
    label_tails: Vec<u8>,
}

#[derive(Debug, Default)]
struct TrieNode {
    policy: MaskPair,
    label_prefix: LabelPrefix,
    /// Where the rest of its label starts in [`LabelTrie::label_tails`].
    label_tail: usize,
    /// Where its children start in the next level. They end where those of the next node start.
    first_child: usize,
}

/// The length of a label and its first octets in lowercase, ordered as [`sort_key`] orders
/// labels. It is kept in the node so that a binary search reads the tails, which are far from
/// the nodes in memory, only for a label that shares both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct LabelPrefix(u64);

impl LabelPrefix {
    /// How many octets of the label it holds, beside the length.
    const OCTETS: usize = 7;

    fn new(label: LabelRef<'_>) -> Self {
        let mut bytes = [0; 8];
        for (slot, octet) in bytes.iter_mut().zip(length_and_octets(label)) {
            *slot = octet;
        }
        Self(u64::from_be_bytes(bytes))
    }
}

/// The policy of one node on the path to a looked-up name.
#[derive(Debug, Clone, Copy)]
pub(super) struct CoveringPolicy {
    pub(super) label_count: usize,
    pub(super) policy: MaskPair,
}

impl LabelTrie {
    pub(super) fn build(mut rules: Vec<DomainRule<'_>>) -> Self {
        rules.sort_by_cached_key(|rule| sort_key(rule.domain()));
        let mut trie = Self {
            levels: vec![vec![TrieNode::default()]],
            label_tails: Vec::new(),
        };
        let root = Name::root();
        let mut previous = &root;
        for rule in rules {
            trie.insert_after(previous, &rule);
            previous = rule.domain();
        }
        trie.levels.iter_mut().for_each(Vec::shrink_to_fit);
        trie.label_tails.shrink_to_fit();
        trie
    }

    /// Adds a rule that sorts at or after `previous`, the domain added last. The nodes of
    /// `previous` are then the last of their levels, and only they can be shared. The node that
    /// takes the policy always exists: it was just added, or both domains are the same.
    fn insert_after(&mut self, previous: &Name, rule: &DomainRule<'_>) {
        let domain = rule.domain();
        let shared = previous
            .labels()
            .rev()
            .zip(domain.labels().rev())
            .take_while(|(left, right)| left == right)
            .count();
        for (label_count, label) in (1..).zip(domain.labels().rev()).skip(shared) {
            self.push_node(label_count, label);
        }
        let end = self.levels.get_mut(domain.label_count());
        if let Some(node) = end.and_then(|level| level.last_mut()) {
            node.policy = node
                .policy
                .union(MaskPair::new(rule.action(), rule.groups()));
        }
    }

    fn push_node(&mut self, label_count: usize, label: LabelRef<'_>) {
        let children = self.levels.get(label_count.saturating_add(1));
        let node = TrieNode {
            policy: MaskPair::default(),
            label_prefix: LabelPrefix::new(label),
            label_tail: self.label_tails.len(),
            first_child: children.map_or(0, Vec::len),
        };
        self.label_tails.extend(tail_octets(label));
        match self.levels.get_mut(label_count) {
            Some(level) => level.push(node),
            None => self.levels.push(vec![node]),
        }
    }

    /// The policies on the path to `name`, from the shortest domain to the longest.
    pub(super) fn covering<'walk>(
        &'walk self,
        name: &'walk Name,
    ) -> impl Iterator<Item = CoveringPolicy> + 'walk {
        let parents_and_children = self.levels.iter().zip(self.levels.iter().skip(1));
        let mut position = 0;
        (1..)
            .zip(parents_and_children.zip(name.labels().rev()))
            .map_while(move |(label_count, ((parents, children), label))| {
                position = self.find_child(parents, position, children, label)?;
                Some(CoveringPolicy {
                    label_count,
                    policy: children.get(position)?.policy,
                })
            })
    }

    /// The position in `children` of the child of `parents[position]` that has this label.
    fn find_child(
        &self,
        parents: &[TrieNode],
        position: usize,
        children: &[TrieNode],
        label: LabelRef<'_>,
    ) -> Option<usize> {
        let start = parents.get(position)?.first_child;
        let end = parents
            .get(position.checked_add(1)?)
            .map_or(children.len(), |next| next.first_child);
        let prefix = LabelPrefix::new(label);
        let found = children
            .get(start..end)?
            .binary_search_by(|child| {
                child
                    .label_prefix
                    .cmp(&prefix)
                    .then_with(|| self.compare_tail(child, label))
            })
            .ok()?;
        start.checked_add(found)
    }

    /// Orders the tail of `node` against the one of `label`, which has the same length.
    fn compare_tail(&self, node: &TrieNode, label: LabelRef<'_>) -> Ordering {
        let tail = tail_octets(label);
        let stored = self.label_tails.iter().skip(node.label_tail);
        stored.take(tail.len()).copied().cmp(tail)
    }
}

/// The labels of `domain` from right to left. Comparing two keys compares the domains label
/// by label, so the names below a domain directly follow it. Any order of the labels would
/// do, and sorting by a cached key is faster than by `styx_proto::canonical_name_cmp`, which
/// walks both names again in every comparison.
fn sort_key(domain: &Name) -> Vec<u8> {
    let mut key = Vec::with_capacity(domain.wire_len());
    key.extend(domain.labels().rev().flat_map(length_and_octets));
    key
}

/// The length of `label`, which is at most 63, and its octets in lowercase. The length comes
/// first so that no label is a prefix of another: any octet can be in a label, which leaves
/// none to separate them. The order it gives is by length, then by octets.
fn length_and_octets(label: LabelRef<'_>) -> impl Iterator<Item = u8> + '_ {
    let length = u8::try_from(label.len()).unwrap_or(u8::MAX);
    std::iter::once(length).chain(label.as_bytes().iter().map(u8::to_ascii_lowercase))
}

/// The octets of `label`, in lowercase, that its [`LabelPrefix`] leaves out.
fn tail_octets(label: LabelRef<'_>) -> impl ExactSizeIterator<Item = u8> + '_ {
    let octets = label.as_bytes().iter().skip(LabelPrefix::OCTETS);
    octets.map(u8::to_ascii_lowercase)
}
