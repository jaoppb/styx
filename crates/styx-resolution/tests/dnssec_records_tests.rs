//! DNSSEC records between the forwarder and the client (issue #86).
//!
//! Every upstream query asks for DNSSEC records, whatever the client set, so the RRSIGs a
//! signed zone returns reach a DO=1 client; a DO=0 client never sees them, live or from a
//! cache entry a DO=1 query filled.

mod harness;

use harness::validation::{query, Asked, Fixture, ScriptedValidator, VALIDATING};
use styx_proto::{Message, RecordType};
use styx_resolution::{AnswerCache, Validation};

/// A query with the DO bit `dnssec_ok`, or without an OPT record.
fn asking(dnssec_ok: Option<bool>) -> Message {
    let mut message = query(Asked {
        dnssec_ok: dnssec_ok == Some(true),
        ..VALIDATING
    });
    if dnssec_ok.is_none() {
        message.opt = None;
    }
    message
}

/// Serves a signed answer that nothing validates.
async fn unvalidated() -> Fixture {
    Fixture::boot(ScriptedValidator::new(Validation::UNVALIDATED), 3600).await
}

fn rrsig_count(message: &Message) -> usize {
    message
        .answers
        .iter()
        .chain(&message.authorities)
        .chain(&message.additionals)
        .filter(|record| record.rtype == RecordType::RRSIG)
        .count()
}

#[tokio::test]
async fn a_do1_query_reaches_the_upstream_with_do1_and_its_rrsigs_reach_the_client() {
    let fixture = unvalidated().await;

    let reply = fixture.send(&asking(Some(true))).await;

    let received = fixture.upstream.received();
    assert_eq!(received.len(), 1);
    assert!(received.iter().all(|asked| asked.dnssec_ok));
    assert_eq!(rrsig_count(&reply), 1);
    assert!(reply.opt.is_some_and(|opt| opt.dnssec_ok()));
    fixture.shutdown().await;
}

/// The upstream is asked with DO=1 even for a client without DO; only the reply to the
/// client loses the records it did not ask for.
#[tokio::test]
async fn a_do0_client_gets_no_rrsig_although_the_upstream_was_asked_with_do1() {
    for client_do in [None, Some(false)] {
        let fixture = unvalidated().await;

        let reply = fixture.send(&asking(client_do)).await;

        assert!(fixture
            .upstream
            .received()
            .iter()
            .all(|asked| asked.dnssec_ok));
        assert_eq!(rrsig_count(&reply), 0);
        assert_eq!(reply.answers.len(), 1);
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn a_do0_client_gets_no_rrsig_from_an_entry_a_do1_query_filled() {
    let fixture = unvalidated().await;
    assert_eq!(rrsig_count(&fixture.send(&asking(Some(true))).await), 1);

    let from_cache = fixture.send(&asking(Some(false))).await;

    assert_eq!(fixture.cache.stats().hits, 1);
    assert_eq!(fixture.upstream.received().len(), 1);
    assert_eq!(rrsig_count(&from_cache), 0);
    assert_eq!(from_cache.answers.len(), 1);
    fixture.shutdown().await;
}
