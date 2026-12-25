//! Sets of client groups, and the allow and block sets a rule contributes.

use super::{RuleAction, RuleError};

/// One client group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GroupId(u8);

impl GroupId {
    /// The group every client belongs to until clients can be assigned to groups.
    pub const IMPLICIT: Self = Self(0);

    /// Creates a group from its index.
    ///
    /// # Errors
    ///
    /// Returns [`RuleError::GroupOutOfRange`] if `index` is not below [`GroupMask::WIDTH`].
    pub const fn new(index: u8) -> Result<Self, RuleError> {
        if index < GroupMask::WIDTH {
            Ok(Self(index))
        } else {
            Err(RuleError::GroupOutOfRange(index))
        }
    }
}

/// A set of client groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct GroupMask(u64);

impl GroupMask {
    /// How many groups a mask can tell apart.
    pub const WIDTH: u8 = 64;

    /// The set that holds only `group`.
    #[must_use]
    pub const fn from_group(group: GroupId) -> Self {
        Self(1_u64.rotate_left(group.0 as u32))
    }

    /// The groups in either set.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether the two sets share a group.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

/// The groups a domain is allowed for and the groups it is blocked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct MaskPair {
    allow: GroupMask,
    block: GroupMask,
}

impl MaskPair {
    pub(super) fn new(action: RuleAction, groups: GroupMask) -> Self {
        match action {
            RuleAction::Allow => Self {
                allow: groups,
                ..Self::default()
            },
            RuleAction::Block => Self {
                block: groups,
                ..Self::default()
            },
        }
    }

    pub(super) const fn union(self, other: Self) -> Self {
        Self {
            allow: self.allow.union(other.allow),
            block: self.block.union(other.block),
        }
    }

    pub(super) const fn allows(self, groups: GroupMask) -> bool {
        self.allow.intersects(groups)
    }

    pub(super) const fn blocks(self, groups: GroupMask) -> bool {
        self.block.intersects(groups)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_group_in_range_is_distinct() {
        let mut seen = GroupMask::default();
        for index in 0..GroupMask::WIDTH {
            let group = GroupMask::from_group(GroupId::new(index).unwrap());
            assert!(!seen.intersects(group), "group {index} repeats another");
            seen = seen.union(group);
        }
        assert_eq!(seen, GroupMask(u64::MAX));
    }

    #[test]
    fn a_group_past_the_mask_is_refused() {
        assert_eq!(GroupId::new(64), Err(RuleError::GroupOutOfRange(64)));
        assert_eq!(
            RuleError::GroupOutOfRange(64).to_string(),
            "group 64 is out of range: there are 64 groups, from 0"
        );
    }
}
