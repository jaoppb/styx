//! The RRsets of a message section, as references into it.

use std::collections::HashMap;

use styx_proto::{Name, RecordClass, RecordType, ResourceRecord};

/// The records of one owner, class and type. Made only by [`group_into_rrsets`], from at
/// least one record, so that its owner and type are never missing.
pub(crate) struct Rrset<'m> {
    owner: &'m Name,
    rtype: RecordType,
    records: Vec<&'m ResourceRecord>,
}

impl<'m> Rrset<'m> {
    pub(crate) fn owner(&self) -> &'m Name {
        self.owner
    }

    pub(crate) fn rtype(&self) -> RecordType {
        self.rtype
    }

    pub(crate) fn records(&self) -> &[&'m ResourceRecord] {
        &self.records
    }
}

pub(crate) fn group_into_rrsets<'m>(
    records: impl IntoIterator<Item = &'m ResourceRecord>,
) -> Vec<Rrset<'m>> {
    let mut rrsets: HashMap<(&Name, RecordClass, RecordType), Rrset<'m>> = HashMap::new();
    for record in records {
        rrsets
            .entry((&record.owner, record.rclass, record.rtype))
            .or_insert_with(|| Rrset {
                owner: &record.owner,
                rtype: record.rtype,
                records: Vec::new(),
            })
            .records
            .push(record);
    }
    rrsets.into_values().collect()
}
