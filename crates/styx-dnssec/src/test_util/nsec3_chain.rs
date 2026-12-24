//! A zone's NSEC3 hash chain built from the names that exist in it.

use data_encoding::BASE32_DNSSEC;
use styx_proto::{Name, Nsec3Rdata, RData, RecordType, ResourceRecord, TypeBitmap};

use super::{bitmap, name, record, valid};
use crate::domain::denial::Nsec3Params;
use crate::domain::nsec3::hash_nsec3_name;
use crate::domain::policy::{Nsec3HashAlgorithm, Nsec3IterationsCap};

/// The salt of every chain.
pub const SALT: [u8; 2] = [0xAB, 0xCD];
/// The iterations cap the hashes are computed under.
pub const CAP: Nsec3IterationsCap = Nsec3IterationsCap::DEFAULT;
/// The types at a signed zone's apex.
pub const APEX_TYPES: &[RecordType] = &[
    RecordType::NS,
    RecordType::SOA,
    RecordType::RRSIG,
    RecordType::DNSKEY,
    RecordType::NSEC3PARAM,
];

/// The hash of `owner` in every chain.
#[must_use]
pub fn hash(owner: &Name) -> Vec<u8> {
    let params = Nsec3Params::new(Nsec3HashAlgorithm::SHA1, 1, SALT.to_vec());
    valid(hash_nsec3_name(owner, &params, CAP))
}

/// One existing name of the zone: its types, and whether the NSEC3 at it has Opt-Out.
#[derive(Debug, Clone)]
pub struct Node {
    /// The name.
    pub owner: Name,
    /// The types it has, none for an empty non-terminal.
    pub types: &'static [RecordType],
    /// Whether its NSEC3 may hide unsigned delegations.
    pub opt_out: bool,
}

/// `owner` with `types`, without Opt-Out.
#[must_use]
pub fn node(owner: &str, types: &'static [RecordType]) -> Node {
    Node {
        owner: name(owner),
        types,
        opt_out: false,
    }
}

/// The zone's NSEC3 chain in hash order, each record pointing at the next and the last
/// wrapping to the first.
#[must_use]
pub fn chain(zone: &Name, nodes: &[Node]) -> Vec<ResourceRecord> {
    let mut hashed: Vec<(Vec<u8>, &Node)> =
        nodes.iter().map(|node| (hash(&node.owner), node)).collect();
    hashed.sort_by(|left, right| left.0.cmp(&right.0));
    let nexts = hashed.iter().cycle().skip(1).map(|(next, _)| next.clone());
    hashed
        .iter()
        .zip(nexts)
        .map(|((owner_hash, node), next)| {
            let owner = name(&format!("{}.{zone}", BASE32_DNSSEC.encode(owner_hash)));
            let types = if node.types.is_empty() {
                TypeBitmap::new(Vec::new())
            } else {
                bitmap(node.types)
            };
            let flags = u8::from(node.opt_out);
            let rdata = Nsec3Rdata::new(1, flags, 1, SALT.to_vec(), next, types);
            record(&owner, RData::Nsec3(rdata))
        })
        .collect()
}

/// `nodes`, every one with Opt-Out.
#[must_use]
pub fn opt_out(mut nodes: Vec<Node>) -> Vec<Node> {
    for node in &mut nodes {
        node.opt_out = true;
    }
    nodes
}
