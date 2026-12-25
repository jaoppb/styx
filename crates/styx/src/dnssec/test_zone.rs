//! The signed zones of `styx-dnssec`'s fixtures, as the binary's DNSSEC tests use them.

use styx_dnssec::test_util::nsec3_chain::{chain, Node};
pub use styx_dnssec::test_util::{
    a_record, clock, name, nsec, record, ZoneKey, EXPIRATION, INCEPTION, NOW,
};
use styx_proto::{Name, RecordType, ResourceRecord};

/// A fresh key for `zone`.
pub fn zone_key(zone: &str) -> ZoneKey {
    ZoneKey::generate(&name(zone))
}

/// The answer to a DNSKEY query for `key`'s zone: its DNSKEY RRset with its self-signature.
pub fn dnskey_answer(key: &ZoneKey) -> Vec<ResourceRecord> {
    key.signed(vec![key.dnskey_record()])
}

/// The NSEC3 record of a `zone` that holds nothing but its apex: it matches the apex, and its
/// span covers every other name.
pub fn lone_nsec3(zone: &Name) -> ResourceRecord {
    apex_nsec3(zone, false)
}

/// [`lone_nsec3`] of a `zone` that opts out, so that its span may hide unsigned delegations.
pub fn lone_opt_out_nsec3(zone: &Name) -> ResourceRecord {
    apex_nsec3(zone, true)
}

fn apex_nsec3(zone: &Name, opt_out: bool) -> ResourceRecord {
    let apex = Node {
        owner: zone.clone(),
        types: &[RecordType::NS, RecordType::SOA, RecordType::RRSIG],
        opt_out,
    };
    let mut chain = chain(zone, &[apex]);
    chain.pop().expect("the apex's NSEC3")
}
