//! DNS resolution outcome, provenance tracking, and forged answer synthesis.

use styx_proto::{
    CharacterString, Header, HinfoRdata, Message, MessageKind, Question, RData, RecordClass,
    RecordType, ResourceRecord, ResponseCode, Ttl,
};

use crate::domain::locally_served::{LocallyServedReply, LOCALLY_SERVED_TTL};
use crate::domain::request::RequestContext;

/// Default TTL for synthesized RFC 8482 §4.2 `HINFO` answers to `ANY` queries (1 hour).
pub const DEFAULT_ANY_RESPONSE_TTL: Ttl = Ttl::from_secs(3600);

/// Provenance of a resolved or forged answer.
///
/// Records which stage in the resolution pipeline produced the answer.
/// This is the sole provenance type in `styx-resolution`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnswerSource {
    /// Matched an operator-configured local record in storage.
    LocalRecord,
    /// Synthesized via block policy (e.g. adlist filter).
    Blocked,
    /// Answered NODATA because the `filter_aaaa` switch is on.
    AaaaFiltered,
    /// Answered with a synthesized RFC 8482 `HINFO` record for an `ANY` query.
    Rfc8482,
    /// Answered by styx itself: an RFC 6303 empty zone, an RFC 6761 special-use name, or the
    /// DoH canary.
    LocallyServed,
    /// Retrieved from the in-memory answer cache.
    CacheHit,
    /// Forwarded to and answered by an upstream resolver.
    Upstream,
    /// Resolved iteratively via the recursion engine.
    Recursion,
    /// Synthesized as an error response (e.g. FORMERR, NOTIMP, REFUSED).
    Error,
}

/// Provenance of a forged answer synthesized by styx.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForgedSource {
    /// Matched an operator-configured local record in storage.
    LocalRecord,
    /// Synthesized via block policy (e.g. adlist filter).
    Blocked,
    /// Answered NODATA because the `filter_aaaa` switch is on.
    AaaaFiltered,
    /// Answered with a synthesized RFC 8482 `HINFO` record for an `ANY` query.
    Rfc8482,
    /// Answered by styx itself: an RFC 6303 empty zone, an RFC 6761 special-use name, or the
    /// DoH canary.
    LocallyServed,
}

impl ForgedSource {
    const fn as_answer_source(self) -> AnswerSource {
        match self {
            Self::LocalRecord => AnswerSource::LocalRecord,
            Self::Blocked => AnswerSource::Blocked,
            Self::AaaaFiltered => AnswerSource::AaaaFiltered,
            Self::Rfc8482 => AnswerSource::Rfc8482,
            Self::LocallyServed => AnswerSource::LocallyServed,
        }
    }
}

impl From<ForgedSource> for AnswerSource {
    fn from(source: ForgedSource) -> Self {
        source.as_answer_source()
    }
}

/// Provenance of an authentic or upstream resolved answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolvedSource {
    /// Retrieved from the in-memory answer cache.
    CacheHit,
    /// Forwarded to and answered by an upstream resolver.
    Upstream,
    /// Resolved iteratively via the recursion engine.
    Recursion,
}

impl ResolvedSource {
    const fn as_answer_source(self) -> AnswerSource {
        match self {
            Self::CacheHit => AnswerSource::CacheHit,
            Self::Upstream => AnswerSource::Upstream,
            Self::Recursion => AnswerSource::Recursion,
        }
    }
}

impl From<ResolvedSource> for AnswerSource {
    fn from(source: ResolvedSource) -> Self {
        source.as_answer_source()
    }
}

/// Metadata and audit record of a resolution decision.
///
/// Encoded as an enum to structurally forbid impossible states (such as
/// a forged or error answer being marked as cacheable or authentic).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionOutcome {
    /// Answer synthesized by styx. Never cacheable; authentic data is always false.
    Forged {
        /// Source that triggered the forged answer.
        source: ForgedSource,
        /// DNS response code.
        rcode: ResponseCode,
    },
    /// Resolved authoritative answer (from cache, upstream, or recursion).
    Resolved {
        /// Resolution path provenance.
        source: ResolvedSource,
        /// DNS response code.
        rcode: ResponseCode,
        /// Whether the answer is eligible for the global cache.
        cacheable: bool,
        /// Whether DNSSEC validation succeeded and authentic data is set.
        authentic_data: bool,
    },
    /// Synthesized protocol error response (FORMERR, NOTIMP, etc.). Never cacheable.
    Error {
        /// DNS response code.
        rcode: ResponseCode,
    },
}

impl ResolutionOutcome {
    /// Returns the DNS response code associated with this outcome.
    #[must_use]
    pub const fn rcode(&self) -> ResponseCode {
        match self {
            Self::Forged { rcode, .. } | Self::Resolved { rcode, .. } | Self::Error { rcode } => {
                *rcode
            }
        }
    }

    /// Returns `true` if the answer was synthesized/invented by styx.
    #[must_use]
    pub const fn is_forged(&self) -> bool {
        matches!(self, Self::Forged { .. })
    }

    /// Returns `true` if this answer is eligible for insertion into the answer cache.
    #[must_use]
    pub const fn is_cacheable(&self) -> bool {
        match self {
            Self::Resolved { cacheable, .. } => *cacheable,
            Self::Forged { .. } | Self::Error { .. } => false,
        }
    }

    /// Returns `true` if the authentic data (AD) flag is verified and valid.
    #[must_use]
    pub const fn authentic_data(&self) -> bool {
        match self {
            Self::Resolved { authentic_data, .. } => *authentic_data,
            Self::Forged { .. } | Self::Error { .. } => false,
        }
    }

    /// Returns the general provenance [`AnswerSource`] of this outcome.
    #[must_use]
    pub const fn source(&self) -> AnswerSource {
        match self {
            Self::Forged { source, .. } => source.as_answer_source(),
            Self::Resolved { source, .. } => source.as_answer_source(),
            Self::Error { .. } => AnswerSource::Error,
        }
    }
}

/// A synthesized DNS answer produced inside styx.
///
/// **The forged-answer honesty rule**:
/// The constructors of `ForgedAnswer` are the **only** mechanism to construct an
/// answer invented by styx. Each unconditionally clears the AD bit, attaches no RRSIG
/// or DNSKEY records, applies a short TTL, and marks the outcome uncacheable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgedAnswer {
    message: Message,
    source: ForgedSource,
}

impl ForgedAnswer {
    /// Constructs a forged answer for the given request context.
    ///
    /// # Invariants Enforced
    /// - Question section is preserved from incoming query.
    /// - Response QR bit is set to `MessageKind::Response`.
    /// - Recursion Available (RA) bit is set.
    /// - Authentic Data (AD) bit is unconditionally CLEARED (`false`).
    /// - No RRSIG or DNSKEY records are attached.
    /// - The supplied `ttl` is applied to all synthesized records.
    /// - Outcome is marked `forged: true, cacheable: false, authentic_data: false`.
    #[must_use]
    pub fn build(
        ctx: &RequestContext,
        records: Vec<ResourceRecord>,
        rcode: ResponseCode,
        ttl: Ttl,
    ) -> Self {
        Self::build_with_source(ctx, records, rcode, ttl, ForgedSource::LocalRecord)
    }

    /// Constructs a forged answer with a specific [`ForgedSource`].
    #[must_use]
    pub fn build_with_source(
        ctx: &RequestContext,
        records: Vec<ResourceRecord>,
        rcode: ResponseCode,
        ttl: Ttl,
        source: ForgedSource,
    ) -> Self {
        Self::assemble(ctx, records, Vec::new(), rcode, ttl, source)
    }

    /// Constructs the reply to a locally served name, its authority section included.
    #[must_use]
    pub fn locally_served(ctx: &RequestContext, reply: LocallyServedReply) -> Self {
        Self::assemble(
            ctx,
            reply.answers,
            reply.authority,
            reply.rcode,
            LOCALLY_SERVED_TTL,
            ForgedSource::LocallyServed,
        )
    }

    /// Constructs the RFC 8482 §4.2 synthesized `HINFO "RFC8482" ""` reply to an `ANY` query.
    #[must_use]
    pub fn rfc8482(ctx: &RequestContext, question: &Question, ttl: Ttl) -> Self {
        let rdata = RData::Hinfo(HinfoRdata::new(
            CharacterString::new(b"RFC8482".to_vec()),
            CharacterString::new(Vec::new()),
        ));
        let record = ResourceRecord::new(
            question.qname.clone(),
            RecordType::HINFO,
            RecordClass::In,
            ttl,
            rdata,
        );
        Self::build_with_source(
            ctx,
            vec![record],
            ResponseCode::NOERROR,
            ttl,
            ForgedSource::Rfc8482,
        )
    }

    fn assemble(
        ctx: &RequestContext,
        answers: Vec<ResourceRecord>,
        authority: Vec<ResourceRecord>,
        rcode: ResponseCode,
        ttl: Ttl,
        source: ForgedSource,
    ) -> Self {
        let mut header = Header::new_query(ctx.query.header.id, ctx.query.header.opcode, false);
        header.kind = MessageKind::Response;
        header.rcode = rcode;
        header.authentic_data = false;

        let mut message = Message::new(header);
        message.questions = ctx.query.questions.clone();
        message.answers = honest_section(answers, ttl);
        message.authorities = honest_section(authority, ttl);

        // Preserve EDNS OPT skeleton if the client requested EDNS
        if ctx.query.opt.is_some() {
            let opt = styx_proto::Opt::new(ctx.server_payload_size.as_u16(), 0, false, Vec::new());
            message.opt = Some(opt);
        }

        Self { message, source }
    }

    /// Constructs an empty forged answer (e.g. `NXDOMAIN` or `NODATA`) with no records.
    #[must_use]
    pub fn empty(ctx: &RequestContext, rcode: ResponseCode, source: ForgedSource) -> Self {
        Self::build_with_source(ctx, Vec::new(), rcode, Ttl::ZERO, source)
    }

    /// Returns the resolution outcome audit descriptor for this forged answer.
    #[must_use]
    pub fn outcome(&self) -> ResolutionOutcome {
        ResolutionOutcome::Forged {
            source: self.source,
            rcode: self.message.header.rcode,
        }
    }

    /// Consumes the wrapper and returns the assembled [`Message`].
    #[must_use]
    pub fn into_response(self) -> Message {
        self.message
    }
}

/// Applies the short TTL and drops any accidental DNSSEC key/sig records.
fn honest_section(records: Vec<ResourceRecord>, ttl: Ttl) -> Vec<ResourceRecord> {
    records
        .into_iter()
        .filter(|rr| rr.rtype != RecordType::RRSIG && rr.rtype != RecordType::DNSKEY)
        .map(|mut rr| {
            rr.ttl = ttl;
            rr
        })
        .collect()
}

/// Wire message and audit outcome parts decomposed from a resolution response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionResponseParts {
    /// The answered DNS wire message.
    pub message: Message,
    /// The final resolution decision outcome.
    pub outcome: ResolutionOutcome,
}

/// A completed DNS resolution response paired with its audit outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionResponse {
    message: Message,
    outcome: ResolutionOutcome,
}

impl ResolutionResponse {
    /// Creates a new `ResolutionResponse`.
    #[must_use]
    pub const fn new(message: Message, outcome: ResolutionOutcome) -> Self {
        Self { message, outcome }
    }

    /// Returns a reference to the wire message.
    #[must_use]
    pub const fn message(&self) -> &Message {
        &self.message
    }

    /// Returns a reference to the resolution outcome.
    #[must_use]
    pub const fn outcome(&self) -> &ResolutionOutcome {
        &self.outcome
    }

    /// Decomposes the response into its wire message and outcome.
    #[must_use]
    pub fn into_parts(self) -> ResolutionResponseParts {
        ResolutionResponseParts {
            message: self.message,
            outcome: self.outcome,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_response_into_parts_returns_expected_fields() {
        let msg = Message::new(Header::new_query(42, styx_proto::Opcode::Query, false));
        let outcome = ResolutionOutcome::Error {
            rcode: ResponseCode::SERVFAIL,
        };
        let response = ResolutionResponse::new(msg.clone(), outcome.clone());

        assert_eq!(*response.message(), msg);
        assert_eq!(*response.outcome(), outcome);

        let parts = response.into_parts();
        assert_eq!(parts.message, msg);
        assert_eq!(parts.outcome, outcome);
    }
}
