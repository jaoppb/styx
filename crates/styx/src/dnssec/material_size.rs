//! How much memory chain material takes. Whoever runs a signed zone decides how large its DS
//! and DNSKEY RRsets are, up to 64 KiB a reply, so counting entries does not bound a store.

use styx_dnssec::{ChainSourceError, Delegation, SignedRrset, ZoneCutMaterial};
use styx_proto::{Name, ResourceRecord};
use styx_resolution::HeapBytes;

use crate::dnssec::expiring_map::Weighed;

/// The most one zone's material may take. Three RSA-4096 keys with their signatures take
/// about 3 KiB, so only a zone built to be large is past it.
pub const MAX_MATERIAL: HeapBytes = HeapBytes::new(16 * 1024);

/// The records and signatures `delegation` carries.
pub fn records_of(delegation: &Delegation) -> Vec<&ResourceRecord> {
    match delegation {
        Delegation::NotACut => Vec::new(),
        Delegation::Apex { dnskey } => rrset_records(dnskey).collect(),
        Delegation::Signed { ds, dnskey } => {
            rrset_records(ds).chain(rrset_records(dnskey)).collect()
        }
        Delegation::Unsigned {
            ds_denial,
            signatures,
        } => ds_denial.records().iter().chain(signatures).collect(),
    }
}

impl Weighed for SignedRrset {
    fn octets(&self) -> HeapBytes {
        octets_of(rrset_records(self))
    }
}

impl Weighed for ZoneCutMaterial {
    fn octets(&self) -> HeapBytes {
        octets_of(records_of(&self.delegation))
    }
}

/// `delegation`, unless it is too large to hold.
pub fn within_limit(zone: &Name, delegation: Delegation) -> Result<Delegation, ChainSourceError> {
    let octets = octets_of(records_of(&delegation));
    if octets > MAX_MATERIAL {
        tracing::debug!(%zone, %octets, "chain material too large, treated as unavailable");
        return Err(ChainSourceError::Unavailable(zone.clone()));
    }
    Ok(delegation)
}

fn rrset_records(rrset: &SignedRrset) -> impl Iterator<Item = &ResourceRecord> {
    rrset.records.iter().chain(&rrset.signatures)
}

fn octets_of<'a>(records: impl IntoIterator<Item = &'a ResourceRecord>) -> HeapBytes {
    let octets = records
        .into_iter()
        .map(|record| {
            std::mem::size_of::<ResourceRecord>()
                .saturating_add(record.owner.wire_len())
                .saturating_add(record.rdata.heap_octets())
        })
        .fold(0, usize::saturating_add);
    HeapBytes::new(octets)
}
