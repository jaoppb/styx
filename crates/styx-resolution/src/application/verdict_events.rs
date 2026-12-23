//! The events that tie what a DNSSEC verdict did to an answer to its question and upstream.
//!
//! They name what a client asked, so they stay at `debug`.

use styx_core::UpstreamId;
use styx_proto::Question;

use crate::application::verdict::Caching;
use crate::domain::error::PipelineError;
use crate::domain::security_status::SecurityStatus;

/// One upstream answer, as its events name it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JudgedAnswer<'a> {
    pub(crate) question: &'a Question,
    pub(crate) answered_by: &'a UpstreamId,
}

impl JudgedAnswer<'_> {
    /// Logs what a verdict of `status` made of the answer, unless it may simply be cached.
    pub(crate) fn log_applied(
        self,
        status: SecurityStatus,
        applied: &Result<Caching, PipelineError>,
    ) {
        match applied {
            Ok(Caching::Allowed) => {}
            Ok(Caching::Forbidden(reason)) => tracing::debug!(
                qname = %self.question.qname,
                qtype = %self.question.qtype,
                upstream = %self.answered_by,
                ?status,
                ?reason,
                "served an answer the cache will not keep"
            ),
            Err(_) => tracing::debug!(
                qname = %self.question.qname,
                qtype = %self.question.qtype,
                upstream = %self.answered_by,
                ?status,
                "refused an answer; answering SERVFAIL"
            ),
        }
    }
}

/// Logs a validation that is dropped before it ends. The pipeline drops the whole stage when
/// the request's deadline passes, so nothing after the `await` would run to say so.
pub(crate) struct RunningValidation<'a> {
    answer: JudgedAnswer<'a>,
    ended: bool,
}

impl<'a> RunningValidation<'a> {
    pub(crate) const fn of(answer: JudgedAnswer<'a>) -> Self {
        Self {
            answer,
            ended: false,
        }
    }

    pub(crate) fn end(mut self) {
        self.ended = true;
    }
}

impl Drop for RunningValidation<'_> {
    fn drop(&mut self) {
        if self.ended {
            return;
        }
        tracing::debug!(
            qname = %self.answer.question.qname,
            qtype = %self.answer.question.qtype,
            upstream = %self.answer.answered_by,
            "the query was dropped while its answer was being validated"
        );
    }
}
