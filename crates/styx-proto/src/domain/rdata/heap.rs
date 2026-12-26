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
            Self::Hinfo(hinfo) => sum(&[hinfo.cpu().octets.len(), hinfo.os().octets.len()]),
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
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::domain::name::Name;
    use crate::domain::rdata::{
        CharacterString, DnskeyRdata, DsRdata, HinfoRdata, MxRdata, Nsec3ParamRdata, Nsec3Rdata,
        NsecRdata, SoaRdata, SrvRdata, TxtRdata, TypeBitmap, UnknownRdata,
    };
    use crate::domain::record::RecordType;

    #[test]
    fn heap_octets_count_what_the_variant_points_at() {
        let short = Name::from_ascii("example.").unwrap();
        let long = Name::from_ascii("www.example.").unwrap();
        let types = TypeBitmap::new(vec![0, 1, 0x40]);
        let string = |octets| CharacterString::new(vec![b'x'; octets]);
        let inline_string = std::mem::size_of::<CharacterString>();
        let soa = SoaRdata::new(short.clone(), long.clone(), 1, 2, 3, 4, 5);
        let txt = TxtRdata::new(vec![string(5), string(7)]);
        let signature = RrsigRdata::new(
            RecordType::A,
            8,
            1,
            300,
            2,
            1,
            1,
            short.clone(),
            vec![0; 256],
        );
        let nsec3 = Nsec3Rdata::new(1, 0, 0, vec![0; 4], vec![0; 20], types.clone());

        for (rdata, octets) in [
            (RData::A(Ipv4Addr::LOCALHOST), 0),
            (RData::Aaaa(Ipv6Addr::LOCALHOST), 0),
            (RData::Cname(short.clone()), 9),
            (RData::Ns(short.clone()), 9),
            (RData::Ptr(short.clone()), 9),
            (RData::Soa(soa), 9 + 13),
            (RData::Hinfo(HinfoRdata::new(string(7), string(0))), 7),
            (RData::Mx(MxRdata::new(10, long.clone())), 13),
            (RData::Txt(txt), 2 * inline_string + 5 + 7),
            (RData::Srv(SrvRdata::new(1, 2, 53, long)), 13),
            (RData::Dnskey(DnskeyRdata::new(257, 3, 13, vec![0; 64])), 64),
            (RData::Ds(DsRdata::new(1, 13, 2, vec![0; 32])), 32),
            (RData::Rrsig(signature), 9 + 256),
            (RData::Nsec(NsecRdata::new(short, types)), 9 + 3),
            (RData::Nsec3(nsec3), 4 + 20 + 3),
            (
                RData::Nsec3Param(Nsec3ParamRdata::new(1, 0, 0, vec![0; 8])),
                8,
            ),
            (
                RData::Unknown(UnknownRdata::new(RecordType::DNAME, vec![0; 17])),
                17,
            ),
        ] {
            assert_eq!(rdata.heap_octets(), octets, "{rdata:?}");
        }
    }
}
