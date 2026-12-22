//! What a recursor answer keeps of the DNSSEC records its servers gave.

use styx_proto::{DsRdata, NsecRdata, RrsigRdata, SoaRdata, TypeBitmap};

use super::*;

fn rrsig(owner: &str, covered: RecordType, signer: &str) -> ResourceRecord {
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

fn nsec(owner: &str, next: &str) -> ResourceRecord {
    record(
        owner,
        RData::Nsec(NsecRdata::new(
            name(next),
            TypeBitmap::new(vec![0, 6, 0x40, 0, 0, 0, 0, 0x01]),
        )),
    )
}

fn soa(zone: &str) -> ResourceRecord {
    let rdata = SoaRdata::new(name(zone), name(zone), 1, 2, 3, 4, 5);
    record(zone, RData::Soa(rdata))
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

/// Two servers of one zone may be a serial apart. Their versions of one RRset, put together,
/// are a set that neither signature covers.
#[test]
fn two_replies_versions_of_one_proof_are_not_mixed() {
    let mut harness = Harness::new("a.example.com.", RecordType::A, cut("example.com.", &[3]));
    let version = |next: &str, signature: u8| {
        let mut rrsig = rrsig("example.com.", RecordType::NSEC, "example.com.");
        rrsig.ttl = Ttl::from_secs(u32::from(signature));
        [nsec("example.com.", next), rrsig]
    };
    let first = version("www.example.com.", 1);
    let sent = harness.send(addr(3));
    let mut alias = reply(&sent, ResponseCode::NOERROR, true);
    let target = RData::Cname(name("b.example.com."));
    alias.answers.push(record("a.example.com.", target));
    alias.authorities.extend(first.clone());
    harness.observe(Observation::Reply(alias));
    harness.descent.restart_at(cut("example.com.", &[3]));
    let sent = harness.send(addr(3));
    let mut denial = reply(&sent, ResponseCode::NXDOMAIN, true);
    let signed_soa = [
        soa("example.com."),
        rrsig("example.com.", RecordType::SOA, "example.com."),
    ];
    denial.authorities.extend(signed_soa.clone());
    denial.authorities.extend(version("mail.example.com.", 2));

    let DescentAction::Answer(response) = harness.observe(Observation::Reply(denial)) else {
        panic!("expected an answer");
    };

    assert_eq!(response.authorities, [first, signed_soa].concat());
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
