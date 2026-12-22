//! The DNSSEC validation port the cache stage calls on every upstream answer.
//!
//! Validation is a feature of its own (`styx-dnssec`), which this crate may not name: the
//! binary implements this port over it. Forged answers — local records, blocked names, the
//! AAAA filter — leave the pipeline before the cache stage, so they never reach it (ADR 0010).

use std::future::Future;
use std::time::Instant;

use styx_proto::{Message, Ttl};

use crate::domain::cache::dnssec::SecurityStatus;

/// What validating one upstream answer concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validation {
    /// The security status of the answer: only [`SecurityStatus::Secure`] sets AD.
    pub status: SecurityStatus,
    /// What the resolver does with the answer. The validator decides it, and nothing here
    /// is derived from `status`.
    pub disposition: Disposition,
}

/// What a resolver does with a validated answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Answer SERVFAIL. A client that set CD gets the answer anyway (RFC 4035 §3.2.2), but
    /// it is never cached.
    Refuse,
    /// Serve the answer and admit it to the cache.
    Admit {
        /// The longest TTL to serve and cache it with, when the validator sets one below
        /// the cache's own policy. A cache whose TTL floor is above the limit cannot keep
        /// to it, so it does not store the answer.
        ttl_limit: Option<Ttl>,
    },
}

impl Validation {
    /// The verdict of a resolver that does not validate: nothing is secure, nothing refused.
    pub const UNVALIDATED: Self = Self {
        status: SecurityStatus::Indeterminate,
        disposition: Disposition::Admit { ttl_limit: None },
    };
}

/// Port judging an upstream answer against the DNSSEC chain of trust.
pub trait ResponseValidator: Send + Sync + 'static {
    /// Validates `response`, an upstream answer, by `deadline`: the request's own, which
    /// the upstream exchange has already spent part of.
    ///
    /// The verdict is about the question `response` itself carries, so the caller must have
    /// checked that it is the one it asked, as the upstream pool does for every reply.
    ///
    /// Never fails: a chain that cannot be built, or not in time, is a verdict
    /// ([`SecurityStatus::Indeterminate`]), not an error.
    fn validate(
        &self,
        response: &Message,
        deadline: Instant,
    ) -> impl Future<Output = Validation> + Send;
}
