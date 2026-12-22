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

/// Appends the RRsets of `records`, all from one reply, that `kept` does not hold yet. One
/// that comes with its signature also replaces a held one that lacks its own, which the
/// validator could only call Bogus.
///
/// Links of one alias chain served by the same zone repeat its denial records, and may share
/// a DNAME. A set is taken from one reply or the other, never from both: two servers of a
/// zone may be a serial apart, and no signature covers the two versions put together.
pub(crate) fn extend_rrsets(kept: &mut Vec<ResourceRecord>, records: Vec<ResourceRecord>) {
    let taken: Vec<ResourceRecord> = records
        .iter()
        .filter(|record| {
            let held = kept.iter().any(|held| same_rrset(held, record));
            !held || (has_signed_rrset(&records, record) && !has_signed_rrset(kept, record))
        })
        .cloned()
        .collect();
    kept.retain(|held| !taken.iter().any(|record| same_rrset(held, record)));
    kept.extend(taken);
}

/// Whether `records` hold both the RRset `member` belongs to and a signature over it.
fn has_signed_rrset(records: &[ResourceRecord], member: &ResourceRecord) -> bool {
    let holds = |signature: bool| {
        records.iter().any(|record| {
            same_rrset(record, member) && matches!(record.rdata, RData::Rrsig(_)) == signature
        })
    };
    holds(true) && holds(false)
}

/// An RRset and the signatures over it count as one set, so that neither is kept from one
/// reply and the other appended from the next.
fn same_rrset(left: &ResourceRecord, right: &ResourceRecord) -> bool {
    left.owner == right.owner && covered_type(left) == covered_type(right)
}

fn covered_type(record: &ResourceRecord) -> RecordType {
    match &record.rdata {
        RData::Rrsig(signature) => signature.type_covered(),
        _ => record.rtype,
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
