//! How much a hostile server can make one descent hold, merge and send.

use styx_proto::application::Encoder;
use styx_proto::{CharacterString, RrsigRdata, TxtRdata, MAX_TCP_MESSAGE_LEN};

use super::proof_tests::{nsec, rrsig, soa};
use super::*;
use crate::domain::classify::MAX_ALIAS_SIGNATURES;
use crate::domain::followed_aliases::MAX_ALIAS_PROOF;
use crate::domain::proof::{negative_proof, MAX_REPLY_PROOF, MAX_REPLY_PROOF_WIRE};

fn distinct_nsecs(count: usize) -> Vec<ResourceRecord> {
    (0..count)
        .map(|index| nsec(&format!("n{index}.example.com."), "z.example.com."))
        .collect()
}

fn signed_nsec(owner: &str) -> [ResourceRecord; 2] {
    [
        nsec(owner, "z.example.com."),
        rrsig(owner, RecordType::NSEC, "example.com."),
    ]
}

/// Answers the next question with the CNAME of `a{link}` to the next one, `signatures` beside it and
/// `proof` in the authority section, and continues in the same zone.
fn follow_alias(
    harness: &mut Harness,
    link: usize,
    signatures: Vec<ResourceRecord>,
    proof: Vec<ResourceRecord>,
) {
    let sent = harness.send(addr(3));
    let mut alias = reply(&sent, ResponseCode::NOERROR, true);
    alias.answers.push(cname(link));
    alias.answers.extend(signatures);
    alias.authorities.extend(proof);
    let target = alias_target(link);
    assert_eq!(
        harness.observe(Observation::Reply(alias)),
        DescentAction::FollowCname(target)
    );
    harness.descent.restart_at(cut("example.com.", &[3]));
}

fn cname(link: usize) -> ResourceRecord {
    let owner = format!("a{link}.example.com.");
    record(&owner, RData::Cname(alias_target(link)))
}

fn alias_target(link: usize) -> Name {
    name(&format!("a{}.example.com.", link.saturating_add(1)))
}

/// About what fits in one TCP reply. The answer keeps only the proof of the honest reply that
/// ends the chain, so neither the merge nor the response grows with what the aliases sent.
#[test]
fn oversized_authority_sections_on_every_alias_are_not_held() {
    let mut harness = Harness::new("a0.example.com.", RecordType::A, cut("example.com.", &[3]));
    let flood = distinct_nsecs(2_700);
    for link in 0..8 {
        follow_alias(&mut harness, link, Vec::new(), flood.clone());
    }
    let sent = harness.send(addr(3));
    let mut denial = reply(&sent, ResponseCode::NXDOMAIN, true);
    let proof = [&[soa("example.com.")], &signed_nsec("example.com.")[..]].concat();
    denial.authorities.extend(proof.clone());

    let DescentAction::Answer(response) = harness.observe(Observation::Reply(denial)) else {
        panic!("expected an answer");
    };

    assert_eq!(response.answers.len(), 8);
    assert_eq!(response.authorities, proof);
}

#[test]
fn a_reply_at_the_limit_keeps_its_whole_proof_and_one_past_it_keeps_none() {
    let sent = Question::new(name("a.example.com."), RecordType::A, RecordClass::In);
    let proof_of = |count: usize| {
        let mut message = reply(&sent, ResponseCode::NXDOMAIN, true);
        message.authorities.extend(distinct_nsecs(count));
        negative_proof(&name("example.com."), &message)
    };

    assert_eq!(proof_of(MAX_REPLY_PROOF), distinct_nsecs(MAX_REPLY_PROOF));
    assert!(proof_of(MAX_REPLY_PROOF + 1).is_empty());
}

/// Records of another zone are not this server's to give, and must not push the proof out.
#[test]
fn records_out_of_bailiwick_do_not_count_towards_the_limit() {
    let sent = Question::new(name("a.example.com."), RecordType::A, RecordClass::In);
    let mut message = reply(&sent, ResponseCode::NXDOMAIN, true);
    let foreign = nsec("bank.example.", "z.bank.example.");
    message
        .authorities
        .extend(vec![foreign; MAX_REPLY_PROOF + 1]);
    message.authorities.extend(signed_nsec("example.com."));

    let proof = negative_proof(&name("example.com."), &message);

    assert_eq!(proof, signed_nsec("example.com."));
}

/// Two proofs of [`MAX_REPLY_PROOF`] records fill [`MAX_ALIAS_PROOF`]. The third is left out,
/// whole, and the final reply's own is still added.
#[test]
fn a_descent_holds_the_alias_proofs_that_fit_and_the_final_one() {
    let mut harness = Harness::new("a0.example.com.", RecordType::A, cut("example.com.", &[3]));
    let proof_of = |link: usize| -> Vec<ResourceRecord> {
        (0..MAX_REPLY_PROOF)
            .map(|index| nsec(&format!("n{index}.l{link}.example.com."), "z.example.com."))
            .collect()
    };
    for link in 0..3 {
        follow_alias(&mut harness, link, Vec::new(), proof_of(link));
    }
    let sent = harness.send(addr(3));
    let mut denial = reply(&sent, ResponseCode::NXDOMAIN, true);
    denial.authorities.extend(signed_nsec("example.com."));

    let DescentAction::Answer(response) = harness.observe(Observation::Reply(denial)) else {
        panic!("expected an answer");
    };

    let expected = [
        proof_of(0),
        proof_of(1),
        signed_nsec("example.com.").to_vec(),
    ]
    .concat();
    assert_eq!(response.authorities, expected);
}

/// A proof cut short is a broken one, so the alias that does not fit is left out whole.
#[test]
fn an_alias_proof_that_does_not_fit_leaves_the_held_ones_as_they_were() {
    let zone = name("example.com.");
    let full = distinct_nsecs(MAX_ALIAS_PROOF - 1);
    let mut held = FollowedAliases::default();
    held.push(&zone, vec![cname(0)], full.clone());

    held.push(&zone, vec![cname(1)], signed_nsec("example.com.").to_vec());
    assert_eq!(held.proof(), full);

    let last = nsec("last.example.com.", "z.example.com.");
    held.push(&zone, vec![cname(2)], vec![last.clone()]);
    assert_eq!(held.proof(), [full, vec![last]].concat());
    assert_eq!(held.records(), [cname(0), cname(1), cname(2)]);
}

/// A signature of `octets`, which nothing but the message that carries it limits.
fn large_rrsig(owner: &str, covered: RecordType, octets: usize) -> ResourceRecord {
    let signer = name("example.com.");
    let rdata = RrsigRdata::new(covered, 13, 2, 300, 1000, 0, 7, signer, vec![0xCD; octets]);
    record(owner, RData::Rrsig(rdata))
}

/// Resolves a chain of eight aliases, each with what `sent_by` gives for its signatures and
/// its proof, to a TXT record of `strings_count` strings, 256 octets each.
fn resolve_eight_aliases(
    sent_by: impl Fn(usize) -> (Vec<ResourceRecord>, Vec<ResourceRecord>),
    strings_count: usize,
) -> DescentAction {
    let start = cut("example.com.", &[3]);
    let mut harness = Harness::new("a0.example.com.", RecordType::TXT, start);
    for link in 0..8 {
        let (signatures, proof) = sent_by(link);
        follow_alias(&mut harness, link, signatures, proof);
    }
    let sent = harness.send(addr(3));
    let mut last = reply(&sent, ResponseCode::NOERROR, true);
    last.answers.push(text(strings_count));
    harness.observe(Observation::Reply(last))
}

fn text(strings_count: usize) -> ResourceRecord {
    let strings = vec![CharacterString::new(vec![b'x'; 255]); strings_count];
    record("a8.example.com.", RData::Txt(TxtRdata::new(strings)))
}

fn assert_encodes(response: &Message) {
    let encoded = Encoder::new(MAX_TCP_MESSAGE_LEN).encode_message(response);
    assert!(encoded.is_ok(), "{encoded:?}");
}

/// Together these are under the octets a descent may hold, but no real RRset has so many. All
/// of a link's are left out: the validator refuses the alias, as it would with a part of them.
#[test]
fn many_small_signatures_beside_every_alias_are_not_held() {
    let flood = |link: usize| {
        let owner = format!("a{link}.example.com.");
        let signature = rrsig(&owner, RecordType::CNAME, "example.com.");
        (vec![signature; 20], Vec::new())
    };

    let DescentAction::Answer(response) = resolve_eight_aliases(flood, 1) else {
        panic!("expected an answer");
    };

    let mut expected: Vec<ResourceRecord> = (0..8).map(cname).collect();
    expected.push(text(1));
    assert_eq!(response.answers, expected);
}

/// Few signatures can still fill a reply each. Two links' fit what a descent may hold, and the
/// answer still encodes with 32 KiB of data in the final reply.
#[test]
fn oversized_signatures_on_every_alias_leave_an_answer_that_encodes() {
    let signatures = |link: usize| {
        let owner = format!("a{link}.example.com.");
        vec![large_rrsig(&owner, RecordType::CNAME, 7_000); 2]
    };
    let strings_count = 128;

    let action = resolve_eight_aliases(|link| (signatures(link), Vec::new()), strings_count);
    let DescentAction::Answer(response) = action else {
        panic!("expected an answer");
    };

    let mut expected = Vec::new();
    for link in 0..8 {
        expected.push(cname(link));
        if link < 2 {
            expected.extend(signatures(link));
        }
    }
    expected.push(text(strings_count));
    assert_eq!(response.answers, expected);
    assert_encodes(&response);
}

/// The proofs share the aliases' octets, however few records they have.
#[test]
fn oversized_proofs_on_every_alias_leave_an_answer_that_encodes() {
    let proof = |link: usize| {
        let owner = format!("n{link}.example.com.");
        vec![
            nsec(&owner, "z.example.com."),
            large_rrsig(&owner, RecordType::NSEC, 12_000),
        ]
    };
    let strings_count = 128;

    let action = resolve_eight_aliases(|link| (Vec::new(), proof(link)), strings_count);
    let DescentAction::Answer(response) = action else {
        panic!("expected an answer");
    };

    assert_eq!(response.authorities, [proof(0), proof(1)].concat());
    assert_encodes(&response);
}

/// Nothing limits the final reply but its own message, so the two together may still pass 64
/// KiB. A response that cannot be encoded would leave the client without any reply.
#[test]
fn a_final_reply_with_no_room_beside_the_aliases_fails_the_descent() {
    let signatures = |link: usize| {
        let owner = format!("a{link}.example.com.");
        vec![large_rrsig(&owner, RecordType::CNAME, 7_000); 2]
    };

    let action = resolve_eight_aliases(|link| (signatures(link), Vec::new()), 240);

    assert_eq!(action, DescentAction::Fail(RecursionError::Truncated));
}

#[test]
fn a_reply_proof_with_too_many_octets_is_left_out_whole() {
    let sent = Question::new(name("a.example.com."), RecordType::A, RecordClass::In);
    let proof_with = |octets: usize| {
        let mut message = reply(&sent, ResponseCode::NXDOMAIN, true);
        message.authorities.extend([
            nsec("example.com.", "z.example.com."),
            large_rrsig("example.com.", RecordType::NSEC, octets),
        ]);
        negative_proof(&name("example.com."), &message)
    };

    assert_eq!(proof_with(MAX_REPLY_PROOF_WIRE - 512).len(), 2);
    assert!(proof_with(MAX_REPLY_PROOF_WIRE).is_empty());
}

#[test]
fn an_alias_keeps_as_many_signatures_as_the_limit_and_none_past_it() {
    let answers_with = |count: usize| {
        let signature = rrsig("a0.example.com.", RecordType::CNAME, "example.com.");
        let signatures = vec![signature; count];
        let mut harness = Harness::new("a0.example.com.", RecordType::A, cut("example.com.", &[3]));
        follow_alias(&mut harness, 0, signatures, Vec::new());
        harness.descent.aliases.records().len()
    };

    assert_eq!(answers_with(MAX_ALIAS_SIGNATURES), MAX_ALIAS_SIGNATURES + 1);
    assert_eq!(answers_with(MAX_ALIAS_SIGNATURES + 1), 1);
}
