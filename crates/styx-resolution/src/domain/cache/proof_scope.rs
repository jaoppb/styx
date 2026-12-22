//! Which NSEC, NSEC3 and RRSIG records an authority section may carry.
//!
//! Every upstream query sets DO, so a signed negative or wildcard answer comes with the
//! records that prove it. Validation has used them by the time the answer is admitted and
//! the cache keeps none, but a real proof must not be reported as a forgery.
//!
//! Standing rests on the signer an RRSIG only claims: nothing verifies it here, and any zone
//! above the name asked for has standing, so a made-up signature by `com.` passes for a proof
//! of a `com.` name. That costs the forgery warning and nothing else, since no record labelled
//! a proof is stored or served from the cache. The cache logs each one at `debug`.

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
        if !rtype.is_dnssec_proof() {
            return false;
        }
        let owner = owner.clone();
        self.signed.contains(&SignedRRset { owner, rtype })
    }
}
