//! What DNSSEC validation concluded about an answer.

/// The security status of an answer (RFC 4035 §4.3): the validation port's verdict, what a
/// refused answer reports, and what the cache keeps beside a record.
///
/// An answer no validator judged is [`SecurityStatus::Indeterminate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SecurityStatus {
    /// DNSSEC status cannot be determined or no validator judged the answer.
    #[default]
    Indeterminate,
    /// Authoritatively proven insecure (unsigned zone with valid NSEC/NSEC3 proof of no DS).
    Insecure,
    /// Cryptographically verified with a complete, valid chain of trust to a root anchor.
    Secure,
    /// DNSSEC validation failed (signature mismatch, expired signature, or missing proof).
    Bogus,
}
