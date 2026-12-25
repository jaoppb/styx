//! One filtering rule.

use styx_proto::Name;

use super::{GroupMask, RuleError};

/// What a rule does to the names it covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    /// Never block them, whatever other rules say.
    Allow,
    /// Block them.
    Block,
}

/// Allows or blocks a domain, and every name below it, for some groups.
///
/// It borrows the domain so that a list can be compiled without copying its names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainRule<'list> {
    domain: &'list Name,
    action: RuleAction,
    groups: GroupMask,
}

impl<'list> DomainRule<'list> {
    /// Creates a rule. The case of `domain` does not matter.
    ///
    /// # Errors
    ///
    /// Returns [`RuleError::RootDomain`] if `domain` is the root.
    pub fn new(
        domain: &'list Name,
        action: RuleAction,
        groups: GroupMask,
    ) -> Result<Self, RuleError> {
        if domain.is_root() {
            return Err(RuleError::RootDomain);
        }
        Ok(Self {
            domain,
            action,
            groups,
        })
    }

    pub(super) const fn domain(&self) -> &'list Name {
        self.domain
    }

    pub(super) const fn action(&self) -> RuleAction {
        self.action
    }

    pub(super) const fn groups(&self) -> GroupMask {
        self.groups
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::matcher::GroupId;

    #[test]
    fn root_rule_is_rejected_for_both_actions() {
        let groups = GroupMask::from_group(GroupId::IMPLICIT);
        for text in [".", ""] {
            let root = Name::from_ascii(text).unwrap();
            for action in [RuleAction::Allow, RuleAction::Block] {
                assert_eq!(
                    DomainRule::new(&root, action, groups),
                    Err(RuleError::RootDomain)
                );
            }
        }
    }

    #[test]
    fn root_rule_check_accepts_a_top_level_domain() {
        let top_level = Name::from_ascii("zip").unwrap();
        let groups = GroupMask::from_group(GroupId::IMPLICIT);
        assert!(DomainRule::new(&top_level, RuleAction::Block, groups).is_ok());
    }
}
