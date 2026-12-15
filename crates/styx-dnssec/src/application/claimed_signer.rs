//! The zone a response's own RRSIGs name as the signer, so that the chain descent can stop
//! there instead of asking about every label down to the name.

use styx_proto::{Name, RData, RecordType, ResourceRecord};

/// The deepest zone strictly above `search` that an RRSIG in `signatures` selected by
/// `covers` names as its signer, or `None` when one names `search` itself: there is then no
/// shorter descent to try.
///
/// The name is a claim of the response, not a fact. The caller descends to it through
/// authenticated cuts, verifies the RRSIG with the keys found there, and walks the full
/// descent when that ends Bogus.
pub(crate) fn claimed_signer<'a>(
    signatures: impl IntoIterator<Item = &'a ResourceRecord>,
    search: &Name,
    covers: impl Fn(&Name, RecordType) -> bool,
) -> Option<Name> {
    signatures
        .into_iter()
        .filter_map(|record| match record.rdata {
            RData::Rrsig(ref rrsig) if covers(&record.owner, rrsig.type_covered()) => {
                Some(rrsig.signer_name())
            }
            _ => None,
        })
        .filter(|signer| search.is_subdomain_of(signer))
        .max_by_key(|signer| signer.label_count())
        .filter(|signer| *signer != search)
        .cloned()
}

#[cfg(test)]
mod tests {
    use styx_proto::domain::rdata::RrsigRdata;
    use styx_proto::{RecordClass, Ttl};

    use super::*;

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    fn rrsig(owner: &str, covered: RecordType, signer: &str) -> ResourceRecord {
        let rdata = RrsigRdata::new(covered, 15, 2, 300, 2, 1, 1, name(signer), vec![0; 64]);
        ResourceRecord::new(
            name(owner),
            RecordType::RRSIG,
            RecordClass::In,
            Ttl::from_secs(300),
            RData::Rrsig(rdata),
        )
    }

    fn claimed(signatures: &[ResourceRecord]) -> Option<Name> {
        let owner = name("a.b.example.");
        claimed_signer(signatures, &owner, |signed, covered| {
            *signed == owner && covered == RecordType::A
        })
    }

    #[test]
    fn the_deepest_enclosing_signer_is_claimed() {
        let signatures = [
            rrsig("a.b.example.", RecordType::A, "."),
            rrsig("a.b.example.", RecordType::A, "example."),
        ];
        assert_eq!(claimed(&signatures), Some(name("example.")));
    }

    #[test]
    fn a_signature_by_the_name_itself_leaves_nothing_to_shorten() {
        let signatures = [
            rrsig("a.b.example.", RecordType::A, "example."),
            rrsig("a.b.example.", RecordType::A, "a.b.example."),
        ];
        assert_eq!(claimed(&signatures), None);
    }

    #[test]
    fn signatures_over_other_rrsets_or_by_unrelated_zones_claim_nothing() {
        let signatures = [
            rrsig("a.b.example.", RecordType::AAAA, "example."),
            rrsig("c.example.", RecordType::A, "example."),
            rrsig("a.b.example.", RecordType::A, "other."),
        ];
        assert_eq!(claimed(&signatures), None);
    }
}
