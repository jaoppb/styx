//! The outcome of a lookup and the rules behind it.

use std::fmt::{self, Write};

use styx_proto::{LabelRef, Name};

/// Whether a name may be resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict<'query> {
    /// Resolve it.
    Allowed {
        /// Set when a block rule covers the name and an allow rule beat it.
        overridden: Option<OverriddenBlock<'query>>,
    },
    /// Do not resolve it.
    Blocked {
        /// The rule that blocks it.
        rule: MatchedRule<'query>,
    },
}

/// An allow rule that beat a block rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverriddenBlock<'query> {
    /// The rule that won.
    pub allow: MatchedRule<'query>,
    /// The rule that would have blocked the name.
    pub block: MatchedRule<'query>,
}

/// The domain of a rule that covers the queried name.
///
/// It is kept as a suffix of that name, so building one allocates nothing. Two are equal when
/// their domains are, whatever the names queried. [`fmt::Display`] writes the domain in
/// lowercase, not as the client spelled it.
#[derive(Debug, Clone, Copy, Eq)]
pub struct MatchedRule<'query> {
    query: &'query Name,
    label_count: usize,
}

impl<'query> MatchedRule<'query> {
    pub(super) const fn new(query: &'query Name, label_count: usize) -> Self {
        Self { query, label_count }
    }

    fn labels(&self) -> impl Iterator<Item = LabelRef<'query>> {
        let labels = self.query.labels();
        let below_rule = labels.len().saturating_sub(self.label_count);
        labels.skip(below_rule)
    }
}

impl PartialEq for MatchedRule<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.labels().eq(other.labels())
    }
}

impl fmt::Display for MatchedRule<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut lowercase = LowercaseWriter(f);
        for label in self.labels() {
            write!(lowercase, "{label}.")?;
        }
        Ok(())
    }
}

/// Lowers the case of the ASCII letters written through it.
struct LowercaseWriter<'writer, W>(&'writer mut W);

impl<W: Write> Write for LowercaseWriter<'_, W> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        text.chars()
            .try_for_each(|character| self.0.write_char(character.to_ascii_lowercase()))
    }
}
