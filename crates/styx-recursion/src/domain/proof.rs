//! Which authority records of a response prove something about its answer, and so must
//! reach the validator behind the recursor.

use std::collections::HashMap;

use styx_proto::{Message, Name, RData, RecordType, ResourceRecord};

use crate::domain::bailiwick::is_in_bailiwick;
use crate::domain::wire_size::records_fit;

/// The most proof records taken from one reply. The largest real proof, an NXDOMAIN with a
/// SOA and three NSEC3 RRsets, takes 16 when each is signed three times over.
pub(crate) const MAX_REPLY_PROOF: usize = 32;

/// The most octets, names uncompressed, that the proof taken from one reply has: 16 records
/// with 4096-bit RSA signatures take about half of it.
pub(crate) const MAX_REPLY_PROOF_WIRE: usize = 16 * 1024;

/// The NSEC and NSEC3 records of `message`, with their signatures, that a server for
/// `zone` may speak for. Beside a wildcard-expanded RRset they prove that nothing closer to
/// the asked name exists (RFC 4035 section 3.1.3.3), and without them it is Bogus.
///
/// Empty when they pass [`MAX_REPLY_PROOF`] or [`MAX_REPLY_PROOF_WIRE`]: the server chooses
/// how much it sends, and some of it would be a broken proof.
pub(crate) fn denial_proof(zone: &Name, message: &Message) -> Vec<ResourceRecord> {
    authorities_of(zone, message, &[RecordType::NSEC, RecordType::NSEC3])
}

/// What a negative answer rests on: its [`denial_proof`] and the SOA that times it, under
/// the same limits.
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
///
/// Linear in both lists, because a remote server decides how long they are.
pub(crate) fn extend_rrsets(kept: &mut Vec<ResourceRecord>, records: Vec<ResourceRecord>) {
    let held = RrsetIndex::of(kept);
    let offered = RrsetIndex::of(&records);
    let replaces = |record: &ResourceRecord| {
        offered.has_signed(record) && held.contains(record) && !held.has_signed(record)
    };
    kept.retain(|record| !replaces(record));
    kept.extend(
        records
            .into_iter()
            .filter(|record| !held.contains(record) || replaces(record)),
    );
}

/// The RRsets of a list of records. An RRset and the signatures over it count as one set, so
/// that neither is kept from one reply and the other appended from the next.
struct RrsetIndex {
    sets: HashMap<RrsetKey, RrsetParts>,
}

#[derive(PartialEq, Eq, Hash)]
struct RrsetKey {
    owner: Name,
    covered: RecordType,
}

#[derive(Default)]
struct RrsetParts {
    has_data: bool,
    has_signature: bool,
}

impl RrsetIndex {
    fn of(records: &[ResourceRecord]) -> Self {
        let mut sets: HashMap<RrsetKey, RrsetParts> = HashMap::new();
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

impl RrsetKey {
    fn of(record: &ResourceRecord) -> Self {
        Self {
            owner: record.owner.clone(),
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
        tracing::debug!(%zone, limit = MAX_REPLY_PROOF, "denial proof dropped: too many records");
        return Vec::new();
    }
    if !records_fit(MAX_REPLY_PROOF_WIRE, proof.iter().copied()) {
        tracing::debug!(%zone, limit = MAX_REPLY_PROOF_WIRE, "denial proof dropped: too many octets");
        return Vec::new();
    }
    proof.into_iter().cloned().collect()
}
