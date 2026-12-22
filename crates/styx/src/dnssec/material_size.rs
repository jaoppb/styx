//! How much memory chain material takes. Whoever runs a signed zone decides how large its DS
//! and DNSKEY RRsets are, up to 64 KiB a reply, so counting entries does not bound a store.

use styx_dnssec::{ChainSourceError, Delegation, SignedRrset};
use styx_proto::{Name, RData, ResourceRecord};

use crate::dnssec::expiring_map::Weighed;
use crate::dnssec::material_cache::{Fetched, SourcedMaterial};

/// The most one zone's material may take. Three RSA-4096 keys with their signatures take
/// about 3 KiB, so only a zone built to be large is past it.
pub const MAX_MATERIAL_OCTETS: usize = 16 * 1024;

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
    fn octets(&self) -> usize {
        octets_of(rrset_records(self))
    }
}

impl Weighed for SourcedMaterial {
    fn octets(&self) -> usize {
        octets_of(records_of(&self.material.delegation))
    }
}

impl Weighed for Fetched {
    fn octets(&self) -> usize {
        self.as_ref()
            .map_or(0, |material| octets_of(records_of(&material.delegation)))
    }
}

/// `delegation`, unless it is too large to hold.
pub fn within_limit(zone: &Name, delegation: Delegation) -> Result<Delegation, ChainSourceError> {
    let octets = octets_of(records_of(&delegation));
    if octets > MAX_MATERIAL_OCTETS {
        tracing::debug!(%zone, octets, "chain material too large, treated as unavailable");
        return Err(ChainSourceError::Unavailable(zone.clone()));
    }
    Ok(delegation)
}

fn rrset_records(rrset: &SignedRrset) -> impl Iterator<Item = &ResourceRecord> {
    rrset.records.iter().chain(&rrset.signatures)
}

fn octets_of<'a>(records: impl IntoIterator<Item = &'a ResourceRecord>) -> usize {
    records
        .into_iter()
        .map(|record| {
            std::mem::size_of::<ResourceRecord>()
                .saturating_add(record.owner.as_wire_bytes().len())
                .saturating_add(rdata_heap(&record.rdata))
        })
        .fold(0, usize::saturating_add)
}

/// The octets on the heap behind the RDATA types chain material is made of.
fn rdata_heap(rdata: &RData) -> usize {
    match rdata {
        RData::Dnskey(key) => key.public_key().len(),
        RData::Ds(ds) => ds.digest().len(),
        RData::Rrsig(rrsig) => rrsig
            .signature()
            .len()
            .saturating_add(rrsig.signer_name().as_wire_bytes().len()),
        RData::Nsec(nsec) => nsec
            .next_domain()
            .as_wire_bytes()
            .len()
            .saturating_add(nsec.types().windows().len()),
        RData::Nsec3(nsec3) => nsec3
            .salt()
            .len()
            .saturating_add(nsec3.next_hashed_owner().len())
            .saturating_add(nsec3.types().windows().len()),
        RData::Unknown(unknown) => unknown.octets().len(),
        _ => 0,
    }
}
