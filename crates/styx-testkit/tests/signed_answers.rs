//! The DNSSEC records the fake serves, read back over a real socket.
//!
//! The fake assembles their RDATA octet by octet, so a wrong layout would make a validator
//! test pass or fail for the wrong reason. Each type is decoded here by `styx-proto` and
//! compared with what was scripted.

// The helpers below sit outside `#[test]` functions, where clippy's expect allowance stops.
#![allow(clippy::expect_used)]

use std::net::Ipv4Addr;

use styx_proto::{
    DnskeyRdata, DsRdata, Header, Message, Name, Nsec3Rdata, NsecRdata, Opcode, Question, RData,
    RecordClass, RecordType, ResourceRecord, ResponseCode, RrsigRdata, Ttl, TypeBitmap,
};
use styx_testkit::{DnsClient, FakeNameServer, FakeRole, ZoneScript};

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

fn rrsig(owner: &str, covered: RecordType) -> ResourceRecord {
    let signature = RrsigRdata::new(
        covered,
        13,
        2,
        3600,
        1_700_003_600,
        1_700_000_000,
        0xBEEF,
        name("example.com."),
        vec![0xCD; 64],
    );
    record(owner, RData::Rrsig(signature))
}

fn nsec(owner: &str) -> ResourceRecord {
    let types = TypeBitmap::new(vec![0, 6, 0x40, 0, 0, 0, 0, 0x03]);
    let next = name("z.example.com.");
    record(owner, RData::Nsec(NsecRdata::new(next, types)))
}

fn nsec3(owner: &str) -> ResourceRecord {
    let types = TypeBitmap::new(vec![0, 6, 0x40, 0, 0, 0, 0, 0x02]);
    let rdata = Nsec3Rdata::new(1, 1, 0x0102, vec![0xAB, 0xCD], vec![0xEF; 20], types);
    record(owner, RData::Nsec3(rdata))
}

fn query(qname: &str, qtype: RecordType) -> Message {
    let mut message = Message::new(Header::new_query(0x4242, Opcode::Query, false));
    let question = Question::new(name(qname), qtype, RecordClass::In);
    message.questions.push(question);
    message
}

async fn reply_from(script: ZoneScript, query: &Message) -> Message {
    let server = FakeNameServer::start(FakeRole::Authoritative, script)
        .await
        .expect("start");
    let reply = DnsClient::new()
        .query_udp(server.udp_addr(), query)
        .await
        .expect("reply");
    server.shutdown();
    reply
}

#[tokio::test]
async fn every_dnssec_type_arrives_as_scripted() {
    let owner = "example.com.";
    let key = DnskeyRdata::new(257, 3, 13, vec![0x5A; 64]);
    let digest = DsRdata::new(0x1234, 13, 2, vec![0xA5; 32]);
    for scripted in [
        record(owner, RData::Dnskey(key)),
        record(owner, RData::Ds(digest)),
        rrsig(owner, RecordType::DNSKEY),
        nsec(owner),
        nsec3(owner),
    ] {
        let rtype = scripted.rtype;
        let script = ZoneScript::new().answer(owner, rtype, vec![scripted.clone()]);

        let reply = reply_from(script, &query(owner, rtype)).await;

        assert_eq!(reply.answers, [scripted]);
    }
}

#[tokio::test]
async fn a_positive_answer_carries_the_authority_records_scripted_for_its_name() {
    let owner = "a.example.com.";
    let proof = [
        nsec("example.com."),
        rrsig("example.com.", RecordType::NSEC),
    ];
    let script = ZoneScript::new()
        .answer(owner, RecordType::A, vec![address(owner)])
        .answer(
            "b.example.com.",
            RecordType::A,
            vec![address("b.example.com.")],
        )
        .authority(owner, proof.to_vec());

    let expanded = reply_from(script.clone(), &query(owner, RecordType::A)).await;
    let other = reply_from(script, &query("b.example.com.", RecordType::A)).await;

    assert_eq!(expanded.answers, [address(owner)]);
    assert_eq!(expanded.authorities, proof);
    assert!(other.authorities.is_empty());
}

#[tokio::test]
async fn a_referral_carries_the_ds_scripted_for_its_zone() {
    let zone = "example.com.";
    let ds = record(zone, RData::Ds(DsRdata::new(7, 13, 2, vec![0xA5; 32])));
    let signed_ds = [ds, rrsig(zone, RecordType::DS)];
    let script = ZoneScript::new()
        .refer(zone, "ns1.example.com.", Ipv4Addr::new(192, 0, 2, 2))
        .authority(zone, signed_ds.to_vec());

    let referral = reply_from(script, &query("www.example.com.", RecordType::A)).await;

    assert!(!referral.header.authoritative);
    let types: Vec<RecordType> = referral
        .authorities
        .iter()
        .map(|record| record.rtype)
        .collect();
    assert_eq!(types, [RecordType::NS, RecordType::DS, RecordType::RRSIG]);
    assert!(referral.authorities.ends_with(&signed_ds));
}

/// Both kinds of denial carry the SOA and the proof; only the RCODE tells them apart.
#[tokio::test]
async fn a_scripted_denial_carries_its_soa_and_proof_under_either_rcode() {
    let owner = "nx.example.com.";
    let proof = [nsec(owner), rrsig(owner, RecordType::NSEC)];
    let zone = ZoneScript::new().origin("example.com.", 120);
    for (script, rcode) in [
        (
            zone.clone()
                .name_error(owner, RecordType::A, proof.to_vec()),
            ResponseCode::NXDOMAIN,
        ),
        (
            zone.denial(owner, RecordType::A, proof.to_vec()),
            ResponseCode::NOERROR,
        ),
    ] {
        let reply = reply_from(script, &query(owner, RecordType::A)).await;

        assert_eq!(reply.header.rcode, rcode);
        assert!(reply.header.authoritative);
        assert!(reply.answers.is_empty());
        let types: Vec<RecordType> = reply
            .authorities
            .iter()
            .map(|record| record.rtype)
            .collect();
        assert_eq!(
            types,
            [RecordType::SOA, RecordType::NSEC, RecordType::RRSIG]
        );
        assert!(reply.authorities.ends_with(&proof));
    }
}

/// A scripted NXDOMAIN wins over the rest of the script, which here says the name exists.
#[tokio::test]
async fn a_name_error_is_nxdomain_even_when_the_script_has_data_below_the_name() {
    let owner = "nx.example.com.";
    let below = "a.nx.example.com.";
    let script = ZoneScript::new()
        .answer(below, RecordType::A, vec![address(below)])
        .name_error(owner, RecordType::A, vec![nsec(owner)]);

    let reply = reply_from(script, &query(owner, RecordType::A)).await;

    assert_eq!(reply.header.rcode, ResponseCode::NXDOMAIN);
    assert!(reply.answers.is_empty());
}

#[tokio::test]
async fn the_cd_bit_of_a_query_is_recorded() {
    let server = FakeNameServer::start(FakeRole::Authoritative, ZoneScript::new())
        .await
        .expect("start");
    for checking_disabled in [true, false] {
        let mut asked = query("example.com.", RecordType::A);
        asked.header.checking_disabled = checking_disabled;
        DnsClient::new()
            .query_udp(server.udp_addr(), &asked)
            .await
            .expect("reply");
    }

    let received: Vec<bool> = server
        .received()
        .iter()
        .map(|query| query.checking_disabled)
        .collect();

    assert_eq!(received, [true, false]);
    server.shutdown();
}
