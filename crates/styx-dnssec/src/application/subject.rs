//! What the validator verifies against one zone's keys, and which zones to try for it.

use styx_proto::{Message, Name, RData, RecordType, ResourceRecord};

use crate::application::claimed_signer::claimed_signer;
use crate::application::descent::signer_search_name;
use crate::domain::node_types::OwnerTypes;
use crate::domain::trust_anchor::TrustAnchors;

/// One claim of a response that a single zone's signatures settle.
pub(crate) enum Subject<'m> {
    /// An RRset the response carries.
    Rrset(SectionRrset<'m>),
    /// That `target` holds no `qtype` data, which the authority section has to prove.
    Absence { target: &'m Name, qtype: RecordType },
}

/// An RRset beside the section it came in, which also holds the RRSIGs over it.
pub(crate) struct SectionRrset<'m> {
    pub(crate) records: Vec<&'m ResourceRecord>,
    pub(crate) section: &'m [ResourceRecord],
    /// Whether it may be a wildcard expansion, which the response then has to prove.
    pub(crate) may_be_expanded: bool,
    search: Name,
}

impl<'m> SectionRrset<'m> {
    /// An RRset of `message`'s answer section owned by `owner`.
    pub(crate) fn answer(
        owner: &Name,
        records: Vec<&'m ResourceRecord>,
        message: &'m Message,
    ) -> Self {
        let rtype = records.first().map_or(RecordType::ANY, |first| first.rtype);
        Self {
            search: signer_search_name(owner, rtype),
            records,
            section: &message.answers,
            may_be_expanded: true,
        }
    }

    /// An RRset of `message`'s authority section, or `None` when `records` is empty.
    pub(crate) fn authority(
        records: Vec<&'m ResourceRecord>,
        message: &'m Message,
    ) -> Option<Self> {
        Some(Self {
            search: authority_signer_search_name(&records)?,
            records,
            section: &message.authorities,
            may_be_expanded: false,
        })
    }

    /// The RRSIGs of the section, over this RRset or another.
    pub(crate) fn signatures(&self) -> impl Iterator<Item = &'m ResourceRecord> {
        self.section
            .iter()
            .filter(|record| matches!(record.rdata, RData::Rrsig(_)))
    }
}

impl Subject<'_> {
    /// The name whose enclosing zone, found by the full descent, signs the subject.
    pub(crate) fn search_name(&self) -> Name {
        match self {
            Self::Rrset(rrset) => rrset.search.clone(),
            Self::Absence { target, qtype } => signer_search_name(target, *qtype),
        }
    }

    /// The zone the response itself names as the signer, when it lies above
    /// [`Self::search_name`]: see [`claimed_signer`].
    pub(crate) fn claimed_zone(&self, message: &Message, anchors: &TrustAnchors) -> Option<Name> {
        let search = self.search_name();
        match self {
            Self::Rrset(rrset) => {
                let first = rrset.records.first()?;
                claimed_signer(rrset.section, &search, anchors, |signed, covered| {
                    *signed == first.owner && covered == first.rtype
                })
            }
            Self::Absence { .. } => {
                claimed_signer(&message.authorities, &search, anchors, |_, covered| {
                    matches!(covered, RecordType::NSEC | RecordType::NSEC3)
                })
            }
        }
    }
}

/// Returns the name whose zone signs an authority RRset: NSEC3 records belong to their
/// parent zone (RFC 5155 §3), and NSEC records at a delegation point (NS without SOA)
/// are parent-side (RFC 4035 §2.3).
fn authority_signer_search_name(rrset: &[&ResourceRecord]) -> Option<Name> {
    let first = rrset.first()?;
    if first.rtype == RecordType::NSEC3 {
        return Some(first.owner.parent().unwrap_or_else(|| first.owner.clone()));
    }
    if first.rtype == RecordType::NSEC {
        let is_delegation = rrset.iter().any(|record| {
            matches!(
                record.rdata,
                RData::Nsec(ref nsec) if OwnerTypes::new(&record.owner, nsec.types()).is_delegation()
            )
        });
        if is_delegation {
            return Some(first.owner.parent().unwrap_or_else(|| first.owner.clone()));
        }
    }
    Some(signer_search_name(&first.owner, first.rtype))
}
