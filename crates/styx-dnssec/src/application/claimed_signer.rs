//! The zone a response's own RRSIGs name as the signer, so that the chain descent can stop
//! there instead of asking about every label down to the name.

use styx_proto::{Name, RData, RecordType, ResourceRecord};

use crate::domain::trust_anchor::TrustAnchors;

/// The deepest zone strictly above `search` that an RRSIG in `signatures` selected by
/// `covers` names as its signer, or `None` when one names `search` itself: there is then no
/// shorter descent to try.
///
/// A signer above the closest of `anchors` to `search` is `None` too. The operator anchored
/// that zone apart from the public tree, so its parent has no say in it, not even with
/// records it really signed.
///
/// The name is a claim of the response, not a fact. The caller descends to it through
/// authenticated cuts, verifies the RRSIG with the keys found there, and accepts the result
/// only when it is Secure. Any other outcome, Insecure and Indeterminate included, is
/// followed by the full descent, because the response chose this name.
pub(crate) fn claimed_signer<'a>(
    signatures: impl IntoIterator<Item = &'a ResourceRecord>,
    search: &Name,
    anchors: &TrustAnchors,
    covers: impl Fn(&Name, RecordType) -> bool,
) -> Option<Name> {
    let anchored = anchors.closest_zone(search)?;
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
        .filter(|signer| *signer != search && signer.is_subdomain_of(anchored))
        .cloned()
}

#[cfg(test)]
mod tests {
    use styx_proto::domain::rdata::{DsRdata, RrsigRdata};
    use styx_proto::{RecordClass, Ttl};

    use super::*;
    use crate::domain::trust_anchor::TrustAnchor;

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

    fn anchors(zones: &[&str]) -> TrustAnchors {
        let anchors = zones
            .iter()
            .map(|zone| TrustAnchor::new(name(zone), DsRdata::new(1, 15, 2, vec![0; 32])))
            .collect();
        TrustAnchors::from_vec(anchors).unwrap()
    }

    fn claimed_under(zones: &[&str], signatures: &[ResourceRecord]) -> Option<Name> {
        let owner = name("a.b.example.");
        claimed_signer(signatures, &owner, &anchors(zones), |signed, covered| {
            *signed == owner && covered == RecordType::A
        })
    }

    fn claimed(signatures: &[ResourceRecord]) -> Option<Name> {
        claimed_under(&["."], signatures)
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

    #[test]
    fn a_signer_above_the_closest_anchor_claims_nothing_and_the_anchor_itself_does() {
        let by_example = [rrsig("a.b.example.", RecordType::A, "example.")];

        assert_eq!(claimed_under(&[".", "b.example."], &by_example), None);
        assert_eq!(
            claimed_under(&[".", "example."], &by_example),
            Some(name("example."))
        );
    }
}
