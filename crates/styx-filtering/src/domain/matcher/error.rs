//! Why a rule cannot be built.

use thiserror::Error;

use super::GroupMask;

/// A rule, or the group it applies to, is not valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RuleError {
    /// The rule names the root, which would cover every name.
    #[error("a rule on the root `.` would cover every name")]
    RootDomain,
    /// The group does not fit in a [`GroupMask`].
    #[error("group {0} is out of range: there are {width} groups, from 0", width = GroupMask::WIDTH)]
    GroupOutOfRange(u8),
}
