//! Which authority records of a response prove something about its answer, and so must
//! reach the validator behind the recursor.

use std::collections::HashMap;

use styx_proto::{Message, Name, RData, RecordType, ResourceRecord};

use crate::domain::bailiwick::is_in_bailiwick;

/// The most proof records taken from one reply. The largest real proof, an NXDOMAIN with a
/// SOA and three NSEC3 RRsets, takes 16 when each is signed three times over.
pub(crate) const MAX_REPLY_PROOF: usize = 32;

/// The most proof records held for the aliases of one descent. With the final reply's own,
/// they stay well under the 64 KiB a response can carry.
pub(crate) const MAX_ALIAS_PROOF: usize = 64;

/// The NSEC and NSEC3 records of `message`, with their signatures, that a server for
/// `zone` may speak for. Beside a wildcard-expanded RRset they prove that nothing closer to
/// the asked name exists (RFC 4035 section 3.1.3.3), and without them it is Bogus.
///
/// Empty when there are more than [`MAX_REPLY_PROOF`]: the server chooses how many it sends,
/// and some of them would be a broken proof.
pub(crate) fn denial_proof(zone: &Name, message: &Message) -> Vec<ResourceRecord> {
    authorities_of(zone, message, &[RecordType::NSEC, RecordType::NSEC3])
}

/// What a negative answer rests on: its [`denial_proof`] and the SOA that times it, under
/// the same limit.
pub(crate) fn negative_proof(zone: &Name, message: &Message) -> Vec<ResourceRecord> {
    let types = [RecordType::SOA, RecordType::NSEC, RecordType::NSEC3];
    authorities_of(zone, message, &types)
}

/// Adds the `proof` of one more alias to those `held`, or leaves it out whole when they could
/// pass [`MAX_ALIAS_PROOF`] together.
pub(crate) fn hold_alias_proof(held: &mut Vec<ResourceRecord>, proof: Vec<ResourceRecord>) {
    if held.len().saturating_add(proof.len()) <= MAX_ALIAS_PROOF {
        extend_rrsets(held, proof);
    }
}

/// Appends the RRsets of `records`, all from one reply, that `kept` does not hold yet. One
/// that comes with its signature also replaces a held one that lacks its own, which the
/// validator could only call Bogus.
///
/// Links of one alias chain served by the same zone repeat its denial records, and may share
/// a DNAME. A set is taken from one reply or the other, never from both: two servers of a
/// zone may be a serial apart, and no signature covers the two versions put together.
///
/// Linear in both lists, because a remote server decides how long they are.
pub(crate) fn extend_rrsets(kept: &mut Vec<ResourceRecord>, records: Vec<ResourceRecord>) {
    let held = RrsetIndex::of(kept);
    let offered = RrsetIndex::of(&records);
    let replaces = |record: &ResourceRecord| {
        offered.has_signed(record) && held.contains(record) && !held.has_signed(record)
    };
    let mut stale = kept.iter().map(replaces).collect::<Vec<_>>().into_iter();
    let taken: Vec<bool> = records
        .iter()
        .map(|record| !held.contains(record) || replaces(record))
        .collect();
    kept.retain(|_| !stale.next().unwrap_or(false));
    kept.extend(
        records
            .into_iter()
            .zip(taken)
            .filter_map(|(record, is_taken)| is_taken.then_some(record)),
    );
}

/// The RRsets of a list of records. An RRset and the signatures over it count as one set, so
/// that neither is kept from one reply and the other appended from the next.
struct RrsetIndex<'a> {
    sets: HashMap<RrsetKey<'a>, RrsetParts>,
}

#[derive(PartialEq, Eq, Hash)]
struct RrsetKey<'a> {
    owner: &'a Name,
    covered: RecordType,
}

#[derive(Default)]
struct RrsetParts {
    has_data: bool,
    has_signature: bool,
}

impl<'a> RrsetIndex<'a> {
    fn of(records: &'a [ResourceRecord]) -> Self {
        let mut sets: HashMap<RrsetKey<'a>, RrsetParts> = HashMap::new();
        for record in records {
            let parts = sets.entry(RrsetKey::of(record)).or_default();
            if matches!(record.rdata, RData::Rrsig(_)) {
                parts.has_signature = true;
            } else {
                parts.has_data = true;
            }
        }
        Self { sets }
    }

    /// Whether any part of the RRset `member` belongs to is here.
    fn contains(&self, member: &ResourceRecord) -> bool {
        self.sets.contains_key(&RrsetKey::of(member))
    }

    /// Whether both the RRset `member` belongs to and a signature over it are here.
    fn has_signed(&self, member: &ResourceRecord) -> bool {
        self.sets
            .get(&RrsetKey::of(member))
            .is_some_and(|parts| parts.has_data && parts.has_signature)
    }
}

impl<'a> RrsetKey<'a> {
    fn of(record: &'a ResourceRecord) -> Self {
        Self {
            owner: &record.owner,
            covered: covered_type(record),
        }
    }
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
    let proof: Vec<&ResourceRecord> = message
        .authorities
        .iter()
        .filter(|record| types.contains(&covered_type(record)))
        .filter(|record| is_in_bailiwick(zone, &record.owner))
        .take(MAX_REPLY_PROOF.saturating_add(1))
        .collect();
    if proof.len() > MAX_REPLY_PROOF {
        return Vec::new();
    }
    proof.into_iter().cloned().collect()
}
