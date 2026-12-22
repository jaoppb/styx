//! How many proof records a hostile server can make one descent hold and merge.

use super::proof_tests::{nsec, rrsig, soa};
use super::*;
use crate::domain::proof::{hold_alias_proof, negative_proof, MAX_ALIAS_PROOF, MAX_REPLY_PROOF};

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

/// About what fits in one TCP reply. The answer keeps only the proof of the honest reply that
/// ends the chain, so neither the merge nor the response grows with what the aliases sent.
#[test]
fn oversized_authority_sections_on_every_alias_are_not_held() {
    let mut harness = Harness::new("a0.example.com.", RecordType::A, cut("example.com.", &[3]));
    let flood = distinct_nsecs(2_700);
    for link in 0..8 {
        let sent = harness.send(addr(3));
        let target = format!("a{}.example.com.", link + 1);
        let mut alias = reply(&sent, ResponseCode::NOERROR, true);
        alias
            .answers
            .push(record(&sent.qname.to_string(), RData::Cname(name(&target))));
        alias.authorities.extend(flood.clone());
        assert_eq!(
            harness.observe(Observation::Reply(alias)),
            DescentAction::FollowCname(name(&target))
        );
        harness.descent.restart_at(cut("example.com.", &[3]));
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

/// A proof cut short is a broken one, so the alias that does not fit is left out whole.
#[test]
fn an_alias_proof_that_does_not_fit_leaves_the_held_ones_as_they_were() {
    let full = distinct_nsecs(MAX_ALIAS_PROOF - 1);
    let mut held = full.clone();

    hold_alias_proof(&mut held, signed_nsec("example.com.").to_vec());
    assert_eq!(held, full);

    let last = nsec("last.example.com.", "z.example.com.");
    hold_alias_proof(&mut held, vec![last.clone()]);
    assert_eq!(held, [full, vec![last]].concat());
}
