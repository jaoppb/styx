//! What a recursor answer keeps of the DNSSEC records its servers gave.

use styx_proto::{DsRdata, Nsec3Rdata, NsecRdata, RrsigRdata, SoaRdata, TypeBitmap, UnknownRdata};

use super::*;

pub(super) fn rrsig(owner: &str, covered: RecordType, signer: &str) -> ResourceRecord {
    let signature = RrsigRdata::new(
        covered,
        13,
        2,
        300,
        1000,
        0,
        7,
        name(signer),
        vec![0xCD; 64],
    );
    record(owner, RData::Rrsig(signature))
}

pub(super) fn nsec(owner: &str, next: &str) -> ResourceRecord {
    record(
        owner,
        RData::Nsec(NsecRdata::new(
            name(next),
            TypeBitmap::new(vec![0, 6, 0x40, 0, 0, 0, 0, 0x01]),
        )),
    )
}

/// The owner is a hashed name, so it is one label below the zone.
const NSEC3_OWNER: &str = "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.com.";

fn signed_nsec3() -> [ResourceRecord; 2] {
    let types = TypeBitmap::new(vec![0, 6, 0x40, 0, 0, 0, 0, 0x02]);
    let rdata = Nsec3Rdata::new(1, 0, 0, Vec::new(), vec![0xEF; 20], types);
    [
        record(NSEC3_OWNER, RData::Nsec3(rdata)),
        rrsig(NSEC3_OWNER, RecordType::NSEC3, "example.com."),
    ]
}

pub(super) fn soa(zone: &str) -> ResourceRecord {
    let rdata = SoaRdata::new(name(zone), name(zone), 1, 2, 3, 4, 5);
    record(zone, RData::Soa(rdata))
}

/// Answers each shorter name of a minimised descent as an empty non-terminal, and returns
/// the question that asks for the target itself.
fn send_in_full(harness: &mut Harness, server: NameserverAddr) -> Question {
    for _ in 0..harness.descent.target().label_count() {
        let sent = harness.send(server);
        if sent.qname == *harness.descent.target() {
            return sent;
        }
        let empty = reply(&sent, ResponseCode::NOERROR, true);
        harness.observe(Observation::Reply(empty));
    }
    panic!("the descent never asked for its target");
}

#[test]
fn a_wildcard_answer_keeps_the_proof_that_its_name_does_not_exist() {
    let mut harness = Harness::new("a.example.com.", RecordType::A, cut("example.com.", &[3]));
    let sent = harness.send(addr(3));
    let mut answer = reply(&sent, ResponseCode::NOERROR, true);
    let expanded = [
        record("a.example.com.", RData::A(Ipv4Addr::new(203, 0, 113, 2))),
        rrsig("a.example.com.", RecordType::A, "example.com."),
    ];
    let proof = [
        nsec("example.com.", "www.example.com."),
        rrsig("example.com.", RecordType::NSEC, "example.com."),
    ];
    answer.answers.extend(expanded.clone());
    answer
        .authorities
        .push(record("example.com.", RData::Ns(name("ns3.example.com."))));
    answer
        .authorities
        .push(rrsig("example.com.", RecordType::NS, "example.com."));
    answer.authorities.push(soa("example.com."));
    answer.authorities.extend(proof.clone());
    answer
        .authorities
        .push(nsec("bank.example.", "z.bank.example."));

    let DescentAction::Answer(response) = harness.observe(Observation::Reply(answer)) else {
        panic!("expected an answer");
    };

    assert_eq!(response.answers, expanded);
    assert_eq!(response.authorities, proof);
}

#[test]
fn a_wildcard_answer_keeps_its_nsec3_proof() {
    let mut harness = Harness::new("a.example.com.", RecordType::A, cut("example.com.", &[3]));
    let sent = harness.send(addr(3));
    let mut answer = reply(&sent, ResponseCode::NOERROR, true);
    answer.answers.extend([
        record("a.example.com.", RData::A(Ipv4Addr::new(203, 0, 113, 2))),
        rrsig("a.example.com.", RecordType::A, "example.com."),
    ]);
    answer.authorities.extend(signed_nsec3());

    let DescentAction::Answer(response) = harness.observe(Observation::Reply(answer)) else {
        panic!("expected an answer");
    };

    assert_eq!(response.authorities, signed_nsec3());
}

#[test]
fn an_nxdomain_keeps_its_soa_and_its_nsec3_proof() {
    let mut harness = Harness::new("a.example.com.", RecordType::A, cut("example.com.", &[3]));
    let sent = harness.send(addr(3));
    let mut denial = reply(&sent, ResponseCode::NXDOMAIN, true);
    let mut proof = vec![
        soa("example.com."),
        rrsig("example.com.", RecordType::SOA, "example.com."),
    ];
    proof.extend(signed_nsec3());
    denial.authorities.extend(proof.clone());

    let DescentAction::Answer(response) = harness.observe(Observation::Reply(denial)) else {
        panic!("expected an answer");
    };

    assert_eq!(response.header.rcode, ResponseCode::NXDOMAIN);
    assert_eq!(response.authorities, proof);
}

#[test]
fn an_alias_chain_keeps_each_links_signature_and_proof_once() {
    let mut harness = Harness::new("a.example.com.", RecordType::A, cut("example.com.", &[3]));
    let proof = [
        nsec("example.com.", "www.example.com."),
        rrsig("example.com.", RecordType::NSEC, "example.com."),
    ];
    let link = |owner: &str, target: &str| {
        [
            record(owner, RData::Cname(name(target))),
            rrsig(owner, RecordType::CNAME, "example.com."),
        ]
    };
    let mut expected = Vec::new();
    for (owner, target) in [
        ("a.example.com.", "b.example.com."),
        ("b.example.com.", "edge.cdn.net."),
    ] {
        let sent = harness.send(addr(3));
        assert_eq!(sent.qname, name(owner));
        let mut alias = reply(&sent, ResponseCode::NOERROR, true);
        alias.answers.extend(link(owner, target));
        alias.authorities.extend(proof.clone());
        expected.extend(link(owner, target));
        assert_eq!(
            harness.observe(Observation::Reply(alias)),
            DescentAction::FollowCname(name(target))
        );
        harness.descent.restart_at(if owner.starts_with('a') {
            cut("example.com.", &[3])
        } else {
            cut("cdn.net.", &[5])
        });
    }
    let sent = harness.send(addr(5));
    let mut denial = reply(&sent, ResponseCode::NXDOMAIN, true);
    denial.authorities.push(soa("cdn.net."));

    let DescentAction::Answer(response) = harness.observe(Observation::Reply(denial)) else {
        panic!("expected an answer");
    };

    assert_eq!(response.answers, expected);
    let mut authorities = proof.to_vec();
    authorities.push(soa("cdn.net."));
    assert_eq!(response.authorities, authorities);
}

/// The authority section of the answer when an alias's reply carries `first` there, and the
/// denial of its target, from the same zone, carries `second`.
fn authorities_after(first: &[ResourceRecord], second: &[ResourceRecord]) -> Vec<ResourceRecord> {
    let mut harness = Harness::new("a.example.com.", RecordType::A, cut("example.com.", &[3]));
    let sent = harness.send(addr(3));
    let mut alias = reply(&sent, ResponseCode::NOERROR, true);
    let target = RData::Cname(name("b.example.com."));
    alias.answers.push(record("a.example.com.", target));
    alias.authorities.extend(first.iter().cloned());
    harness.observe(Observation::Reply(alias));
    harness.descent.restart_at(cut("example.com.", &[3]));
    let sent = harness.send(addr(3));
    let mut denial = reply(&sent, ResponseCode::NXDOMAIN, true);
    denial.authorities.extend(second.iter().cloned());

    let DescentAction::Answer(response) = harness.observe(Observation::Reply(denial)) else {
        panic!("expected an answer");
    };
    response.authorities
}

/// Two servers of one zone may be a serial apart. Their versions of one RRset, put together,
/// are a set that neither signature covers.
#[test]
fn two_replies_versions_of_one_proof_are_not_mixed() {
    let version = |next: &str, signature: u8| {
        let mut rrsig = rrsig("example.com.", RecordType::NSEC, "example.com.");
        rrsig.ttl = Ttl::from_secs(u32::from(signature));
        [nsec("example.com.", next), rrsig]
    };
    let first = version("www.example.com.", 1);
    let second = version("mail.example.com.", 2);
    let signed_soa = [
        soa("example.com."),
        rrsig("example.com.", RecordType::SOA, "example.com."),
    ];

    let authorities = authorities_after(&first, &[signed_soa.clone(), second].concat());

    assert_eq!(authorities, [first, signed_soa].concat());
}

/// A server that drops RRSIGs must not make a proof another server signed end Bogus. The
/// signed set is taken whole: its signature beside the first reply's NSEC would forge a pair
/// neither server sent.
#[test]
fn a_signed_proof_replaces_another_replys_unsigned_one() {
    let unsigned = [nsec("example.com.", "www.example.com.")];
    let signed = [
        nsec("example.com.", "mail.example.com."),
        rrsig("example.com.", RecordType::NSEC, "example.com."),
    ];

    assert_eq!(authorities_after(&unsigned, &signed), signed);
    assert_eq!(authorities_after(&signed, &unsigned), signed);
}

#[test]
fn a_signature_without_its_records_replaces_nothing() {
    let unsigned = [nsec("example.com.", "www.example.com.")];
    let signature = [rrsig("example.com.", RecordType::NSEC, "example.com.")];

    assert_eq!(authorities_after(&unsigned, &signature), unsigned);
}

#[test]
fn two_aliases_under_one_dname_keep_it_and_its_signature_once() {
    let mut harness = Harness::new(
        "a.old.example.com.",
        RecordType::A,
        cut("example.com.", &[3]),
    );
    let dname_target = b"\x01b\x03old\x07example\x03com\x00".to_vec();
    let dname = [
        record(
            "old.example.com.",
            RData::Unknown(UnknownRdata::new(RecordType::DNAME, dname_target)),
        ),
        rrsig("old.example.com.", RecordType::DNAME, "example.com."),
    ];
    let mut expected = dname.to_vec();
    for (owner, target) in [
        ("a.old.example.com.", "a.b.old.example.com."),
        ("a.b.old.example.com.", "a.b.b.old.example.com."),
    ] {
        let sent = send_in_full(&mut harness, addr(3));
        assert_eq!(sent.qname, name(owner));
        let synthesized = record(owner, RData::Cname(name(target)));
        let mut alias = reply(&sent, ResponseCode::NOERROR, true);
        alias.answers.extend(dname.clone());
        alias.answers.push(synthesized.clone());
        expected.push(synthesized);
        assert_eq!(
            harness.observe(Observation::Reply(alias)),
            DescentAction::FollowCname(name(target))
        );
        harness.descent.restart_at(cut("example.com.", &[3]));
    }
    let sent = send_in_full(&mut harness, addr(3));
    let denial = reply(&sent, ResponseCode::NXDOMAIN, true);

    let DescentAction::Answer(response) = harness.observe(Observation::Reply(denial)) else {
        panic!("expected an answer");
    };

    assert_eq!(response.answers, expected);
}

/// The alias's own proof must survive when a referral, not an answer, ends the chain.
#[test]
fn a_ds_answer_behind_a_wildcard_alias_keeps_the_aliass_proof() {
    let mut harness = Harness::new("a.example.com.", RecordType::DS, cut("example.com.", &[3]));
    let alias_records = [
        record("a.example.com.", RData::Cname(name("child.com."))),
        rrsig("a.example.com.", RecordType::CNAME, "example.com."),
    ];
    let proof = [
        nsec("example.com.", "www.example.com."),
        rrsig("example.com.", RecordType::NSEC, "example.com."),
    ];
    let sent = harness.send(addr(3));
    let mut alias = reply(&sent, ResponseCode::NOERROR, true);
    alias.answers.extend(alias_records.clone());
    alias.authorities.extend(proof.clone());
    assert_eq!(
        harness.observe(Observation::Reply(alias)),
        DescentAction::FollowCname(name("child.com."))
    );
    harness.descent.restart_at(cut("com.", &[2]));
    let sent = harness.send(addr(2));
    let signed_ds = [
        record(
            "child.com.",
            RData::Ds(DsRdata::new(12345, 13, 2, vec![0xAB; 32])),
        ),
        rrsig("child.com.", RecordType::DS, "com."),
    ];
    let mut message = referral(&sent, "child.com.", 4);
    message.authorities.extend(signed_ds.clone());

    let DescentAction::Answer(response) = harness.observe(Observation::Reply(message)) else {
        panic!("expected an answer");
    };

    assert_eq!(response.answers, [alias_records, signed_ds].concat());
    assert_eq!(response.authorities, proof);
}

#[test]
fn a_ds_answer_taken_from_a_referral_keeps_its_signature() {
    let mut harness = Harness::new("example.com.", RecordType::DS, cut("com.", &[2]));
    let sent = harness.send(addr(2));
    let signed = [
        record(
            "example.com.",
            RData::Ds(DsRdata::new(12345, 13, 2, vec![0xAB; 32])),
        ),
        rrsig("example.com.", RecordType::DS, "com."),
    ];
    let mut message = referral(&sent, "example.com.", 3);
    message.authorities.extend(signed.clone());

    let DescentAction::Answer(response) = harness.observe(Observation::Reply(message)) else {
        panic!("expected an answer");
    };

    assert_eq!(response.answers, signed);
}
