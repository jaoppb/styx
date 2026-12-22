//! How much memory record data holds beyond its own size, for stores bounded in octets.

use super::{RData, RrsigRdata};

impl RData {
    /// The octets of names, keys, signatures and strings this RDATA keeps on the heap: what
    /// `size_of::<RData>()` leaves out. Allocator overhead is not counted.
    #[must_use]
    pub fn heap_octets(&self) -> usize {
        match self {
            Self::A(_) | Self::Aaaa(_) => 0,
            Self::Cname(target) | Self::Ns(target) | Self::Ptr(target) => target.wire_len(),
            Self::Soa(soa) => sum(&[soa.mname().wire_len(), soa.rname().wire_len()]),
            Self::Mx(mx) => mx.exchange().wire_len(),
            Self::Txt(txt) => txt
                .strings()
                .iter()
                .map(|string| std::mem::size_of_val(string).saturating_add(string.octets.len()))
                .fold(0, usize::saturating_add),
            Self::Srv(srv) => srv.target().wire_len(),
            Self::Dnskey(key) => key.public_key().len(),
            Self::Ds(ds) => ds.digest().len(),
            Self::Rrsig(signature) => signature.heap_octets(),
            Self::Nsec(nsec) => sum(&[nsec.next_domain().wire_len(), nsec.types().windows().len()]),
            Self::Nsec3(nsec3) => sum(&[
                nsec3.salt().len(),
                nsec3.next_hashed_owner().len(),
                nsec3.types().windows().len(),
            ]),
            Self::Nsec3Param(params) => params.salt().len(),
            Self::Unknown(unknown) => unknown.octets().len(),
        }
    }
}

impl RrsigRdata {
    /// The octets of the signer name and the signature, as [`RData::heap_octets`] counts them.
    #[must_use]
    pub fn heap_octets(&self) -> usize {
        sum(&[self.signer_name().wire_len(), self.signature().len()])
    }
}

fn sum(octets: &[usize]) -> usize {
    octets.iter().copied().fold(0, usize::saturating_add)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::domain::name::Name;
    use crate::domain::rdata::{NsecRdata, TypeBitmap};
    use crate::domain::record::RecordType;

    #[test]
    fn heap_octets_count_what_the_variant_points_at() {
        let signer = Name::from_ascii("example.").unwrap();
        let signature = RrsigRdata::new(
            RecordType::A,
            8,
            1,
            300,
            2,
            1,
            1,
            signer.clone(),
            vec![0; 256],
        );
        let nsec = NsecRdata::new(signer, TypeBitmap::new(vec![0, 1, 0x40]));

        assert_eq!(RData::A(Ipv4Addr::LOCALHOST).heap_octets(), 0);
        assert_eq!(RData::Rrsig(signature).heap_octets(), 9 + 256);
        assert_eq!(RData::Nsec(nsec).heap_octets(), 9 + 3);
    }
}
