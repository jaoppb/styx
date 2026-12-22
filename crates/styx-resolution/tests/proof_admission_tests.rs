//! What admission makes of the DNSSEC records an answer carries: the denial records of its
//! own zones are dropped without being reported as forgeries, and foreign ones still are.

// The helpers below sit outside `#[test]` functions, where clippy's expect allowance stops.
#![allow(clippy::expect_used)]

use std::net::Ipv4Addr;
use std::time::Instant;

use styx_proto::{
    Header, Message, MessageKind, Name, Nsec3Rdata, NsecRdata, Opcode, Question, RData,
    RecordClass, RecordType, ResourceRecord, RrsigRdata, Ttl, TypeBitmap, UnknownRdata,
};
use styx_resolution::domain::cache::admission_outcome::AdmissionOutcome;
use styx_resolution::{Admission, AdmissionRequest, AnswerSource, RejectReason, TtlPolicy};

fn name(text: &str) -> Name {
    Name::from_ascii(text).expect("name")
}

fn record(owner: &str, rdata: RData) -> ResourceRecord {
    ResourceRecord::new(
        name(owner),
        rdata.rtype(),
        RecordClass::In,
        Ttl::from_secs(300),
        rdata,
    )
}

fn address(owner: &str) -> ResourceRecord {
    record(owner, RData::A(Ipv4Addr::new(192, 0, 2, 1)))
}

fn rrsig(owner: &str, covered: RecordType, signer: &str) -> ResourceRecord {
    let signature = RrsigRdata::new(
        covered,
        13,
        2,
        300,
        2_000_000_000,
        0,
        7,
        name(signer),
        vec![0xCD; 64],
    );
    record(owner, RData::Rrsig(signature))
}

/// The denial record of each type, with the same types listed.
fn denials() -> [RData; 2] {
    let types = TypeBitmap::new(vec![0, 1, 0x40]);
    [
        RData::Nsec(NsecRdata::new(Name::root(), types.clone())),
        RData::Nsec3(Nsec3Rdata::new(1, 0, 0, Vec::new(), vec![0xEF; 20], types)),
    ]
}

/// `denial` at `owner` with its signature by `signer`.
fn signed(denial: &RData, owner: &str, signer: &str) -> [ResourceRecord; 2] {
    [
        record(owner, denial.clone()),
        rrsig(owner, denial.rtype(), signer),
    ]
}

fn response(
    qname: &str,
    answers: Vec<ResourceRecord>,
    authorities: Vec<ResourceRecord>,
) -> Message {
    let mut header = Header::new_query(1, Opcode::Query, true);
    header.kind = MessageKind::Response;
    let mut message = Message::new(header);
    message
        .questions
        .push(Question::new(name(qname), RecordType::A, RecordClass::In));
    message.answers = answers;
    message.authorities = authorities;
    message
}

fn evaluate(message: &Message) -> AdmissionOutcome {
    let question = message.questions.first().expect("question");
    let request = AdmissionRequest::new(question, message, AnswerSource::Upstream, Instant::now())
        .expect("request");
    Admission::new(TtlPolicy::default()).evaluate(request)
}

fn rejections(outcome: &AdmissionOutcome) -> Vec<(String, RejectReason)> {
    outcome
        .rejected()
        .iter()
        .map(|rejected| (rejected.owner.to_string(), rejected.reason))
        .collect()
}

/// A forwarder's wildcard answer has no SOA or NS, so nothing but the signatures says
/// which zone the NSEC of a sibling name belongs to.
#[test]
fn the_denial_records_of_a_wildcard_answer_are_not_reported_as_forgeries() {
    for denial in denials() {
        let alias = record("a.example.com.", RData::Cname(name("b.cdn.net.")));
        let answers = vec![alias, address("b.cdn.net.")];
        let proof = [
            signed(&denial, "0.example.com.", "example.com."),
            signed(&denial, "a.cdn.net.", "cdn.net."),
        ];

        let outcome = evaluate(&response("a.example.com.", answers, proof.concat()));

        assert_eq!(outcome.admitted().len(), 1);
        let unstored = |owner: &str| (owner.to_owned(), RejectReason::UnstoredProof);
        assert_eq!(
            rejections(&outcome),
            [
                unstored("0.example.com."),
                unstored("0.example.com."),
                unstored("a.cdn.net."),
                unstored("a.cdn.net."),
            ]
        );
    }
}

#[test]
fn denial_records_without_standing_are_still_reported_as_forgeries() {
    for denial in denials() {
        let foreign_zone = signed(&denial, "www.bank.com.", "bank.com.");
        let signer_not_enclosing_the_owner = signed(&denial, "www.bank.com.", "example.com.");
        let unsigned = record("0.example.com.", denial);
        for authorities in [
            foreign_zone.to_vec(),
            signer_not_enclosing_the_owner.to_vec(),
            vec![unsigned],
        ] {
            assert_reported_as_forgeries(authorities);
        }
    }
}

fn assert_reported_as_forgeries(authorities: Vec<ResourceRecord>) {
    let sent = authorities.len();
    let answers = vec![address("a.example.com.")];

    let outcome = evaluate(&response("a.example.com.", answers, authorities));

    assert_eq!(outcome.admitted().len(), 1);
    assert_eq!(outcome.rejected().len(), sent);
    assert!(outcome
        .rejected()
        .iter()
        .all(|rejected| rejected.reason == RejectReason::OutOfBailiwick));
}

#[test]
fn a_refused_chain_labels_its_own_denial_records_as_part_of_it() {
    let [denial, _] = denials();
    let alias = record("a.example.com.", RData::Cname(name("b.cdn.net.")));
    let mut authorities = signed(&denial, "0.example.com.", "example.com.").to_vec();
    authorities.extend(signed(&denial, "www.bank.com.", "bank.com."));

    let outcome = evaluate(&response("a.example.com.", vec![alias], authorities));

    let labelled = |owner: &str, reason| (owner.to_owned(), reason);
    assert_eq!(
        rejections(&outcome),
        [
            labelled("a.example.com.", RejectReason::IncompleteChain),
            labelled("0.example.com.", RejectReason::IncompleteChain),
            labelled("0.example.com.", RejectReason::IncompleteChain),
            labelled("www.bank.com.", RejectReason::OutOfBailiwick),
            labelled("www.bank.com.", RejectReason::OutOfBailiwick),
        ]
    );
}

/// The DNAME is stored with the answer, so a DO=1 client served from the cache needs the
/// signature stored beside it.
#[test]
fn the_signature_of_a_dname_above_the_qname_is_stored_with_it() {
    let dname = RData::Unknown(UnknownRdata::new(
        RecordType::DNAME,
        name("new.example.").as_wire_bytes().to_vec(),
    ));
    let answers = vec![
        record("old.example.", dname),
        rrsig("old.example.", RecordType::DNAME, "example."),
        record("www.old.example.", RData::Cname(name("www.new.example."))),
        address("www.new.example."),
    ];

    let outcome = evaluate(&response("www.old.example.", answers, Vec::new()));

    assert_eq!(rejections(&outcome), []);
    assert_eq!(outcome.admitted().len(), 1);
}
