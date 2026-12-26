//! The domains an adlist names, which are what it contributes to the matcher.

use styx_proto::Name;

use crate::domain::adlist::RejectReason;
use crate::domain::matcher::RuleAction;

/// How many domains an adlist blocks and allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DomainCounts {
    /// Domains to block.
    pub blocked: usize,
    /// Domains to allow.
    pub allowed: usize,
}

impl DomainCounts {
    /// Returns both sides together.
    #[must_use]
    pub const fn total(self) -> usize {
        self.blocked.saturating_add(self.allowed)
    }
}

/// The domains one adlist blocks and allows, lowercased. Each side is sorted and holds a
/// domain once, so a domain on both sides counts twice: it is two rules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdlistDomains {
    blocked: Vec<Name>,
    allowed: Vec<Name>,
}

impl AdlistDomains {
    /// Returns the domains to block.
    #[must_use]
    pub fn blocked(&self) -> &[Name] {
        &self.blocked
    }

    /// Returns the domains to allow.
    ///
    /// Allow always beats block within the groups the list feeds, wherever the block comes
    /// from: a list that allows a domain unblocks it for every other list, and for the
    /// operator's own blocks too.
    #[must_use]
    pub fn allowed(&self) -> &[Name] {
        &self.allowed
    }

    /// Returns how many domains the list names, blocked and allowed together.
    #[must_use]
    pub fn count(&self) -> usize {
        self.counts().total()
    }

    /// Returns how many domains the list names on each side.
    #[must_use]
    pub fn counts(&self) -> DomainCounts {
        DomainCounts {
            blocked: self.blocked.len(),
            allowed: self.allowed.len(),
        }
    }

    /// Adds a domain, or fails when there are `max_domains` already, on both sides together.
    pub(super) fn add(
        &mut self,
        action: RuleAction,
        name: Name,
        max_domains: usize,
    ) -> Result<(), RejectReason> {
        if self.count() >= max_domains {
            return Err(RejectReason::TooManyDomains { limit: max_domains });
        }
        match action {
            RuleAction::Block => self.blocked.push(name),
            RuleAction::Allow => self.allowed.push(name),
        }
        Ok(())
    }

    /// Leaves each domain once on its side, because the sanity checks count them: a body that
    /// repeats one name is as empty as a body that holds it once. Also frees the spare room
    /// left from growing, since a copy in force stays until the next one.
    pub(super) fn finish(&mut self) {
        for side in [&mut self.blocked, &mut self.allowed] {
            side.sort_unstable_by(|left, right| left.as_wire_bytes().cmp(right.as_wire_bytes()));
            side.dedup();
            side.shrink_to_fit();
        }
    }
}
