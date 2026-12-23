//! What the validator's integration tests add to the signed zones of `test_util`.

#![allow(dead_code, unused_imports)]
#![allow(clippy::expect_used)]

use styx_dnssec::domain::denial::DenialProof;
pub use styx_dnssec::test_util::{
    a_record, bitmap, clock, clock_at, name, nsec, nsec3_chain, ZoneKey, EXPIRATION, INCEPTION, NOW,
};
use styx_dnssec::{
    Delegation, InMemoryChainSource, TrustAnchor, TrustAnchorSource, TrustAnchors, ZoneCutMaterial,
};
use styx_proto::{
    Header, Message, Name, Opcode, Question, RData, RecordClass, RecordType, ResourceRecord, Ttl,
};

pub const ED25519: u8 = 15;
pub const DIGEST_SHA1: u8 = 1;
pub const DIGEST_SHA256: u8 = 2;

pub fn base32hex_encode(input: &[u8]) -> String {
    data_encoding::BASE32_DNSSEC.encode(input)
}

pub fn record(owner: &Name, rtype: RecordType, rdata: RData) -> ResourceRecord {
    ResourceRecord::new(
        owner.clone(),
        rtype,
        RecordClass::In,
        Ttl::from_secs(300),
        rdata,
    )
}

pub fn query(qname: &Name, qtype: RecordType) -> Message {
    let mut message = Message::new(Header::new_query(1, Opcode::Query, false));
    message.questions.push(Question {
        qname: qname.clone(),
        qtype,
        qclass: RecordClass::In,
    });
    message
}

/// Material for a delegation to `child` that `parent` proves unsigned.
pub fn unsigned_cut(parent: &ZoneKey, child: &Name) -> ZoneCutMaterial {
    let no_ds = nsec(child, &parent.zone, &[RecordType::NS, RecordType::NSEC]);
    ZoneCutMaterial::new(
        child.clone(),
        Delegation::Unsigned {
            ds_denial: DenialProof::from_records(&[&no_ds]).expect("an NSEC record"),
            signatures: vec![parent.sign(std::slice::from_ref(&no_ds))],
        },
    )
}

pub fn mark_non_cuts(source: &InMemoryChainSource, qname: &Name, authoritative_zone: &Name) {
    let start = authoritative_zone.label_count().saturating_add(1);
    for count in start..=qname.label_count() {
        if let Some(ancestor) = qname.ancestor(count) {
            source.record_not_a_cut(ancestor);
        }
    }
}

pub struct StaticAnchorSource {
    pub anchors: TrustAnchors,
}

impl StaticAnchorSource {
    pub fn new(anchors: Vec<TrustAnchor>) -> Self {
        Self {
            anchors: TrustAnchors::from_vec(anchors).expect("at least one anchor"),
        }
    }
}

impl TrustAnchorSource for StaticAnchorSource {
    fn anchors(&self) -> TrustAnchors {
        self.anchors.clone()
    }
}
