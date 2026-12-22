//! Which NSEC, NSEC3 and RRSIG records an authority section may carry.
//!
//! Every upstream query sets DO, so a signed negative or wildcard answer comes with the
//! records that prove it. Validation has used them by the time the answer is admitted and
//! the cache keeps none, but they are not forgeries and must not be reported as such.

use std::collections::{HashMap, HashSet};

use styx_proto::{RData, RecordType, ResourceRecord};

use crate::domain::cache::answer_scope::AnswerScope;
use crate::domain::cache::key::CanonicalName;

#[derive(Debug, PartialEq, Eq, Hash)]
struct SignedRRset {
    owner: CanonicalName,
    rtype: RecordType,
}

/// The authority RRsets signed by a zone that encloses a name of the alias chain.
#[derive(Debug)]
pub(crate) struct ProofScope {
    signed: HashSet<SignedRRset>,
}

impl ProofScope {
    pub(crate) fn of(scope: &AnswerScope, authorities: &[ResourceRecord]) -> Self {
        let mut signed = HashSet::new();
        let mut standing = HashMap::new();
        for record in authorities {
            let RData::Rrsig(signature) = &record.rdata else {
                continue;
            };
            let owner = CanonicalName::canonicalize(&record.owner);
            let signer = CanonicalName::canonicalize(signature.signer_name());
            if !owner.is_subdomain_of(&signer) {
                continue;
            }
            let has_standing = *standing
                .entry(signer)
                .or_insert_with_key(|signer| scope.passes_through(signer));
            if !has_standing {
                continue;
            }
            for rtype in [signature.type_covered(), RecordType::RRSIG] {
                let owner = owner.clone();
                signed.insert(SignedRRset { owner, rtype });
            }
        }
        Self { signed }
    }

    /// Whether the RRset of `rtype` at `owner` is a denial record or signature with
    /// standing in this response.
    pub(crate) fn holds(&self, owner: &CanonicalName, rtype: RecordType) -> bool {
        let is_proof = matches!(
            rtype,
            RecordType::NSEC | RecordType::NSEC3 | RecordType::RRSIG
        );
        if !is_proof {
            return false;
        }
        let owner = owner.clone();
        self.signed.contains(&SignedRRset { owner, rtype })
    }
}
