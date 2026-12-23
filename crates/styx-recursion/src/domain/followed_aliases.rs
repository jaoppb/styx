//! What a descent keeps of the aliases it followed, within what one response can carry.

use styx_proto::{Name, RData, ResourceRecord};

use crate::domain::proof::extend_rrsets;
use crate::domain::wire_size::records_fit;

/// The most proof records held for the aliases of one descent.
pub(crate) const MAX_ALIAS_PROOF: usize = 64;

/// The most octets, names uncompressed, that the aliases of one descent take together with
/// their signatures and their proof. With the 16 KiB a final proof may add, a quarter of the
/// largest message is left for the records of the final answer.
pub(crate) const MAX_ALIAS_WIRE: usize = 32 * 1024;

/// The aliases one descent followed. The servers choose how much they send beside each, so
/// the signatures and the proof of an alias are held only while they fit, and left out whole
/// when they do not: part of either would not validate anyway.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FollowedAliases {
    records: Vec<ResourceRecord>,
    proof: Vec<ResourceRecord>,
}

impl FollowedAliases {
    /// The aliases in the order they were followed, each with the signatures held for it.
    pub(crate) fn records(&self) -> &[ResourceRecord] {
        &self.records
    }

    /// The denial records held for the aliases.
    pub(crate) fn proof(&self) -> &[ResourceRecord] {
        &self.proof
    }

    /// Adds the `records` and the `proof` of one more alias, served by `zone`. The alias
    /// itself is always kept: the answer makes no sense without it.
    pub(crate) fn push(
        &mut self,
        zone: &Name,
        mut records: Vec<ResourceRecord>,
        proof: Vec<ResourceRecord>,
    ) {
        if !self.have_room_for(&records) {
            tracing::debug!(%zone, limit = MAX_ALIAS_WIRE, "alias signatures dropped: too many octets");
            records.retain(|record| !matches!(record.rdata, RData::Rrsig(_)));
        }
        extend_rrsets(&mut self.records, records);
        if self.proof.len().saturating_add(proof.len()) > MAX_ALIAS_PROOF {
            tracing::debug!(%zone, limit = MAX_ALIAS_PROOF, "alias proof dropped: too many records");
            return;
        }
        if !self.have_room_for(&proof) {
            tracing::debug!(%zone, limit = MAX_ALIAS_WIRE, "alias proof dropped: too many octets");
            return;
        }
        extend_rrsets(&mut self.proof, proof);
    }

    fn have_room_for(&self, added: &[ResourceRecord]) -> bool {
        let held = self.records.iter().chain(&self.proof);
        records_fit(MAX_ALIAS_WIRE, held.chain(added))
    }
}
