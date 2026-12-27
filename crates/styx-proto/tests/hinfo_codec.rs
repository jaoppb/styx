//! Wire codec tests for `HINFO` (RFC 1035 §3.3.2, RFC 8482 §4.2).

use styx_proto::application::decoder::Decoder;
use styx_proto::application::encoder::Encoder;
use styx_proto::{
    CharacterString, DecodeError, EncodeError, HinfoRdata, Message, Name, Question, RData,
    RecordClass, RecordType, ResourceRecord, Ttl,
};

fn hinfo_record(owner: &str, cpu: &[u8], os: &[u8], ttl: u32) -> ResourceRecord {
    let owner = Name::from_ascii(owner).unwrap_or_else(|_| Name::root());
    assert!(!owner.is_root(), "test fixture owner must be valid");
    ResourceRecord::new(
        owner,
        RecordType::HINFO,
        RecordClass::In,
        Ttl::from_secs(ttl),
        RData::Hinfo(HinfoRdata::new(
            CharacterString::new(cpu.to_vec()),
            CharacterString::new(os.to_vec()),
        )),
    )
}

#[test]
fn hinfo_type_code_and_display_match_rfc1035() {
    assert_eq!(RecordType::HINFO.value(), 13);
    assert_eq!(RecordType::HINFO.to_string(), "HINFO");
    let rdata = RData::Hinfo(HinfoRdata::new(
        CharacterString::new(b"RFC8482".to_vec()),
        CharacterString::new(Vec::new()),
    ));
    assert_eq!(rdata.rtype(), RecordType::HINFO);
}

#[test]
fn rfc8482_hinfo_encodes_exact_wire_bytes_and_round_trips() {
    let rdata = RData::Hinfo(HinfoRdata::new(
        CharacterString::new(b"RFC8482".to_vec()),
        CharacterString::new(Vec::new()),
    ));
    let mut encoder = Encoder::new(512);
    encoder.encode_rdata(&rdata).expect("encode hinfo rdata");
    assert_eq!(encoder.buf, b"\x07RFC8482\x00");

    let mut message = Message::response_to(
        0x1234,
        Question::new(
            Name::from_ascii("example.com.").expect("name"),
            RecordType::ANY,
            RecordClass::In,
        ),
    );
    message
        .answers
        .push(hinfo_record("example.com.", b"RFC8482", b"", 3600));

    let mut wire = Encoder::new(512);
    wire.encode_message(&message).expect("encode message");

    let decoded = Decoder::new(&wire.buf)
        .decode_message()
        .expect("decode message");
    assert_eq!(decoded.answers, message.answers);
}

#[test]
fn hinfo_with_non_empty_cpu_and_os_round_trips() {
    let mut message = Message::response_to(
        0x2222,
        Question::new(
            Name::from_ascii("host.example.").expect("name"),
            RecordType::HINFO,
            RecordClass::In,
        ),
    );
    message
        .answers
        .push(hinfo_record("host.example.", b"x86_64", b"Linux", 120));

    let mut wire = Encoder::new(512);
    wire.encode_message(&message).expect("encode message");
    let decoded = Decoder::new(&wire.buf)
        .decode_message()
        .expect("decode message");

    assert_eq!(decoded.answers, message.answers);
}

#[test]
fn hinfo_decoder_rejects_truncated_overrun_and_trailing_rdata() {
    let encode_with_raw_rdata = |raw: &[u8], with_next_record: bool| {
        let mut msg = Message::response_to(
            0x3333,
            Question::new(
                Name::from_ascii("a.example.").expect("name"),
                RecordType::HINFO,
                RecordClass::In,
            ),
        );
        msg.answers.push(ResourceRecord::new(
            Name::from_ascii("a.example.").expect("name"),
            RecordType::HINFO,
            RecordClass::In,
            Ttl::from_secs(60),
            RData::Unknown(styx_proto::UnknownRdata::new(
                RecordType::HINFO,
                raw.to_vec(),
            )),
        ));
        if with_next_record {
            msg.answers.push(ResourceRecord::new(
                Name::from_ascii("b.example.").expect("name"),
                RecordType::A,
                RecordClass::In,
                Ttl::from_secs(60),
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            ));
        }
        let mut enc = Encoder::new(512);
        enc.encode_message(&msg).expect("encode raw");
        enc.buf
    };

    // Empty RDATA: missing CPU and OS.
    let err = Decoder::new(&encode_with_raw_rdata(b"", true))
        .decode_message()
        .expect_err("empty hinfo must fail");
    assert_eq!(err, DecodeError::RdataOverrun);

    // Missing OS string after CPU.
    let err = Decoder::new(&encode_with_raw_rdata(b"\x07RFC8482", true))
        .decode_message()
        .expect_err("missing os must fail");
    assert_eq!(err, DecodeError::RdataOverrun);

    // CPU length exceeds rdlen (1 + 9 > 9), with a following record so EOF cannot mask it.
    let err = Decoder::new(&encode_with_raw_rdata(b"\x09RFC8482\x00", true))
        .decode_message()
        .expect_err("cpu overrun must fail");
    assert_eq!(err, DecodeError::RdataOverrun);

    // OS length exceeds rdlen (8 + 1 + 1 > 9), with a following record so EOF cannot mask it.
    let err = Decoder::new(&encode_with_raw_rdata(b"\x07RFC8482\x01", true))
        .decode_message()
        .expect_err("os overrun must fail");
    assert_eq!(err, DecodeError::RdataOverrun);

    // Trailing byte after valid OS string.
    let err = Decoder::new(&encode_with_raw_rdata(b"\x07RFC8482\x00\x00", false))
        .decode_message()
        .expect_err("trailing byte must fail");
    assert_eq!(err, DecodeError::TrailingRdataBytes { remaining: 1 });
}

#[test]
fn hinfo_encoder_rejects_string_longer_than_255_octets() {
    let rdata = RData::Hinfo(HinfoRdata::new(
        CharacterString::new(vec![b'A'; 256]),
        CharacterString::new(Vec::new()),
    ));
    let mut encoder = Encoder::new(512);
    let err = encoder
        .encode_rdata(&rdata)
        .expect_err("overflow must fail");
    assert_eq!(err, EncodeError::RdLengthOverflow(256));
}
