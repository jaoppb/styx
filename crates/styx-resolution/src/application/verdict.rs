//! What a validation verdict does to the answer it judged: AD, refusal, TTLs and whether the
//! answer may be cached. No I/O, so every combination is a unit test.

use std::time::SystemTime;

use styx_proto::Message;

use crate::domain::cache::ttl::TtlPolicy;
use crate::domain::error::PipelineError;
use crate::domain::ports::validation::{Disposition, Validation};
use crate::domain::security_status::SecurityStatus;
use crate::domain::signature_lifetime::{cap_ttls, signature_bound};

/// Whether a judged answer may enter the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Caching {
    Allowed,
    Forbidden(NotCached),
}

/// Why an answer that is served may not be cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotCached {
    /// The cache has no key for the question.
    UncacheableQuestion,
    /// The verdict refuses the answer, and the client set CD.
    RefusedVerdict,
    /// The verdict is Secure and the answer has no RRSIG, so it is not believed.
    SecureWithoutSignature,
    /// The cache's TTL floor would keep the answer past the validator's limit.
    LimitUnderTtlFloor,
    /// The cache's TTL floor would keep the answer past its signatures.
    SignatureUnderTtlFloor,
}

/// What the request and the cache bring to the judgement of an answer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Terms {
    /// The client's CD bit.
    pub(crate) checking_disabled: bool,
    pub(crate) now: SystemTime,
    pub(crate) ttl: TtlPolicy,
}

/// Applies `validation` to `message`. AD reflects only that verdict (RFC 4035 §4.6 has a
/// resolver disregard the upstream's), its [`Disposition`] decides whether the answer is
/// SERVFAIL and how long it may live, and a Secure answer's TTLs are capped by its
/// signatures (see [`signature_lifetime`](crate::domain::signature_lifetime)).
///
/// # Errors
///
/// [`PipelineError::ValidationFailed`] for a refused answer, unless the client set CD.
pub(crate) fn apply_verdict(
    message: &mut Message,
    validation: Validation,
    terms: Terms,
) -> Result<Caching, PipelineError> {
    message.header.authentic_data = false;
    let limit = match validation.disposition {
        Disposition::Refuse if terms.checking_disabled => {
            return Ok(Caching::Forbidden(NotCached::RefusedVerdict));
        }
        Disposition::Refuse => return Err(PipelineError::ValidationFailed(validation.status)),
        Disposition::Admit { ttl_limit } => ttl_limit,
    };
    let mut caching = Caching::Allowed;
    if let Some(limit) = limit {
        cap_ttls(message, limit);
        if !terms.ttl.keeps_within(limit) {
            caching = Caching::Forbidden(NotCached::LimitUnderTtlFloor);
        }
    }
    if validation.status == SecurityStatus::Secure {
        let Some(bound) = signature_bound(message, terms.now) else {
            return Ok(Caching::Forbidden(NotCached::SecureWithoutSignature));
        };
        message.header.authentic_data = true;
        cap_ttls(message, bound.ttl_limit());
        if !terms.ttl.keeps_within(bound.remaining) {
            caching = Caching::Forbidden(NotCached::SignatureUnderTtlFloor);
        }
    }
    Ok(caching)
}

#[cfg(test)]
#[path = "verdict_tests.rs"]
mod tests;
