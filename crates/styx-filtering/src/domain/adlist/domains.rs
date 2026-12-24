//! The domains an adlist names, which are what it contributes to the matcher.

use styx_proto::Name;

use crate::domain::adlist::RejectReason;

/// What an adlist does with a domain it names, and with every name below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DomainAction {
    Block,
    Allow,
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
    /// Allow always beats block, whatever list either comes from: a list that allows a
    /// domain unblocks it for every other list too.
    #[must_use]
    pub fn allowed(&self) -> &[Name] {
        &self.allowed
    }

    /// Returns how many domains the list names, blocked and allowed together.
    #[must_use]
    pub fn count(&self) -> usize {
        self.blocked.len().saturating_add(self.allowed.len())
    }

    /// Adds a domain, or fails when there are `max_domains` already, on both sides together.
    pub(super) fn add(
        &mut self,
        action: DomainAction,
        name: Name,
        max_domains: usize,
    ) -> Result<(), RejectReason> {
        if self.count() >= max_domains {
            return Err(RejectReason::TooManyDomains { limit: max_domains });
        }
        match action {
            DomainAction::Block => self.blocked.push(name),
            DomainAction::Allow => self.allowed.push(name),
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
