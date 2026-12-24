//! Picking one signed RRset out of a section.

use styx_dnssec::SignedRrset;
use styx_proto::{Name, RData, RecordType, ResourceRecord};

/// The records of `rtype` owned by `owner`, and the RRSIGs over them.
pub fn signed_rrset(records: &[ResourceRecord], owner: &Name, rtype: RecordType) -> SignedRrset {
    let owned = || {
        records
            .iter()
            .filter(|record| record.owner.eq_ignore_case(owner))
    };
    SignedRrset::new(
        owned()
            .filter(|record| record.rtype == rtype)
            .cloned()
            .collect(),
        owned()
            .filter(|record| {
                matches!(&record.rdata, RData::Rrsig(signature) if signature.type_covered() == rtype)
            })
            .cloned()
            .collect(),
    )
}
