//! Which authority records of a response prove something about its answer, and so must
//! reach the validator behind the recursor.

use styx_proto::{Message, Name, RData, RecordType, ResourceRecord};

use crate::domain::bailiwick::is_in_bailiwick;

/// The NSEC and NSEC3 records of `message`, with their signatures, that a server for
/// `zone` may speak for. Beside a wildcard-expanded RRset they prove that nothing closer to
/// the asked name exists (RFC 4035 section 3.1.3.3), and without them it is Bogus.
pub(crate) fn denial_proof(zone: &Name, message: &Message) -> Vec<ResourceRecord> {
    authorities_of(zone, message, &[RecordType::NSEC, RecordType::NSEC3])
}

/// What a negative answer rests on: its [`denial_proof`] and the SOA that times it.
pub(crate) fn negative_proof(zone: &Name, message: &Message) -> Vec<ResourceRecord> {
    let types = [RecordType::SOA, RecordType::NSEC, RecordType::NSEC3];
    authorities_of(zone, message, &types)
}

/// Appends the `records` that `kept` does not hold yet: links of one alias chain served by
/// the same zone repeat its denial records, and may share a DNAME.
pub(crate) fn extend_distinct(
    kept: &mut Vec<ResourceRecord>,
    records: impl IntoIterator<Item = ResourceRecord>,
) {
    for record in records {
        if !kept.contains(&record) {
            kept.push(record);
        }
    }
}

/// Whether `record` is a signature over an RRset of type `covered`.
pub(crate) fn signs(record: &ResourceRecord, covered: RecordType) -> bool {
    matches!(&record.rdata, RData::Rrsig(signature) if signature.type_covered() == covered)
}

fn authorities_of(zone: &Name, message: &Message, types: &[RecordType]) -> Vec<ResourceRecord> {
    message
        .authorities
        .iter()
        .filter(|record| is_in_bailiwick(zone, &record.owner))
        .filter(|record| {
            types
                .iter()
                .any(|rtype| record.rtype == *rtype || signs(record, *rtype))
        })
        .cloned()
        .collect()
}
