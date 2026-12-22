//! How long signed chain material may be kept (RFC 4035 §5.3.3).

use std::time::{Duration, SystemTime};

use styx_proto::{RData, ResourceRecord, Ttl};
use styx_resolution::domain::signature_lifetime::SignatureBound;

/// The longest any material is kept, whatever its TTLs say.
pub const MAX_LIFETIME: Duration = Duration::from_secs(3600);

/// The two bounds on signed material, apart because an expired signature and a zero TTL
/// mean different things to whoever keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedLifetime {
    /// The least of the records' TTLs, the RRSIGs' original TTLs and [`MAX_LIFETIME`]; zero
    /// when there are no records.
    pub ttls: Duration,
    /// The time until the earliest RRSIG expires: zero once one has, [`MAX_LIFETIME`] when
    /// there is none or it is further away.
    pub signatures: Duration,
}

impl SignedLifetime {
    /// The bounds `records`, an RRset's records and their RRSIGs, set at `now`.
    #[must_use]
    pub fn of<'a>(records: impl IntoIterator<Item = &'a ResourceRecord>, now: SystemTime) -> Self {
        let mut shortest_ttl: Option<Ttl> = None;
        let mut signatures = MAX_LIFETIME;
        for record in records {
            let mut ttl = record.ttl;
            if let RData::Rrsig(signature) = &record.rdata {
                let bound = SignatureBound::of(signature, record.ttl, now);
                ttl = bound.signed_ttl;
                signatures = signatures.min(duration(bound.remaining));
            }
            shortest_ttl = Some(shortest_ttl.map_or(ttl, |shortest| shortest.min(ttl)));
        }
        Self {
            ttls: shortest_ttl.map_or(Duration::ZERO, |ttl| duration(ttl).min(MAX_LIFETIME)),
            signatures,
        }
    }

    /// The shorter of the two bounds.
    #[must_use]
    pub fn shortest(self) -> Duration {
        self.ttls.min(self.signatures)
    }
}

/// `ttl` as a [`Duration`].
pub fn duration(ttl: Ttl) -> Duration {
    Duration::from_secs(u64::from(ttl.seconds()))
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use styx_proto::RrsigRdata;

    use super::*;
    use crate::dnssec::test_zone::{a_record, name, record, NOW};

    fn now() -> SystemTime {
        UNIX_EPOCH.checked_add(Duration::from_secs(NOW)).unwrap()
    }

    /// An A record of TTL `ttl` and an RRSIG over it, itself of that TTL, with the original
    /// TTL `original_ttl` and `signed_for` seconds left at [`NOW`].
    fn signed(ttl: u32, original_ttl: u32, signed_for: i32) -> [ResourceRecord; 2] {
        let owner = name("com.");
        let expiration = u32::try_from(NOW)
            .unwrap()
            .checked_add_signed(signed_for)
            .unwrap();
        let rrsig = RrsigRdata::new(
            styx_proto::RecordType::A,
            15,
            1,
            original_ttl,
            expiration,
            0,
            1,
            name("."),
            vec![0; 64],
        );
        [a_record(&owner), record(&owner, RData::Rrsig(rrsig))].map(|mut record| {
            record.ttl = Ttl::from_secs(ttl);
            record
        })
    }

    fn lifetime(ttl: u32, original_ttl: u32, signed_for: i32) -> Duration {
        SignedLifetime::of(&signed(ttl, original_ttl, signed_for), now()).shortest()
    }

    /// RFC 4035 §5.3.3: the TTL on the wire is the one bound an attacker can raise.
    #[test]
    fn material_lives_no_longer_than_its_ttl_original_ttl_and_signature() {
        assert_eq!(lifetime(200, 300, 400), Duration::from_secs(200));
        assert_eq!(lifetime(u32::MAX, 300, 400), Duration::from_secs(300));
        assert_eq!(lifetime(u32::MAX, 900, 400), Duration::from_secs(400));
        assert_eq!(lifetime(300, 300, -1), Duration::ZERO);
    }

    /// Around a key rollover an RRset carries RRSIGs that expire apart. Kept past the first
    /// expiration, it would still be vouched for by a signature that no longer holds.
    #[test]
    fn material_lives_no_longer_than_the_signature_that_expires_first() {
        for (signed_for, other, shortest) in [(100, 200, 100), (200, 100, 100), (200, -1, 0)] {
            let [_, first] = signed(900, 900, signed_for);
            let [_, second] = signed(900, 900, other);

            let lifetime = SignedLifetime::of(&[first, second], now());

            let shortest = Duration::from_secs(shortest);
            assert_eq!(lifetime.signatures, shortest, "{signed_for} and {other}");
            assert_eq!(lifetime.shortest(), shortest, "{signed_for} and {other}");
        }
    }

    #[test]
    fn no_material_lives_longer_than_the_bound_on_all() {
        assert_eq!(lifetime(86_400, 86_400, 864_000), MAX_LIFETIME);
    }

    #[test]
    fn no_records_give_no_lifetime() {
        assert_eq!(SignedLifetime::of([], now()).shortest(), Duration::ZERO);
    }
}
