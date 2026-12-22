//! Signed-zone fixtures for the binary's DNSSEC wiring tests, after
//! `styx-dnssec/tests/support`: one fresh Ed25519 key per zone, every signature over one
//! fixed validity window, so a test sets the injected clock rather than the calendar.

use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use ring::signature::{Ed25519KeyPair, KeyPair};
use styx_core::test_util::TestClock;
use styx_dnssec::domain::canonical::build_canonical_signed_data;
use styx_dnssec::domain::nsec3::hash_nsec3_name;
use styx_dnssec::domain::signature::compute_dnskey_digest;
use styx_dnssec::{
    DigestType, Nsec3HashAlgorithm, Nsec3IterationsCap, Nsec3Params, TrustAnchor, TrustAnchors,
};
use styx_proto::domain::rdata::{
    DnskeyRdata, DsRdata, Nsec3Rdata, NsecRdata, RrsigRdata, TypeBitmap,
};
use styx_proto::{Name, RData, RecordClass, RecordType, ResourceRecord, Ttl};

pub const INCEPTION: u32 = 1_700_000_000;
pub const EXPIRATION: u32 = 1_700_003_600;
pub const NOW: u64 = 1_700_000_100;
const ED25519: u8 = 15;
const ZONE_KEY_FLAGS: u16 = 257;

/// Parses a fixture name.
pub fn name(text: &str) -> Name {
    Name::from_ascii(text).expect("fixture name")
}

/// A test clock whose wall time is [`NOW`], inside every fixture signature's window.
pub fn clock() -> TestClock {
    let clock = TestClock::new();
    clock.set_utc(
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(NOW))
            .expect("fixture time"),
    );
    clock
}

/// A record of `rdata`'s type at `owner`, with a 300 s TTL.
pub fn record(owner: &Name, rdata: RData) -> ResourceRecord {
    ResourceRecord::new(
        owner.clone(),
        rdata.rtype(),
        RecordClass::In,
        Ttl::from_secs(300),
        rdata,
    )
}

/// An A record at `owner`.
pub fn a_record(owner: &Name) -> ResourceRecord {
    record(owner, RData::A(Ipv4Addr::new(192, 0, 2, 7)))
}

/// An NSEC record at `owner` pointing at `next`, listing `types` (all below 256).
pub fn nsec(owner: &Name, next: &Name, types: &[RecordType]) -> ResourceRecord {
    let rdata = NsecRdata::new(next.clone(), type_bitmap(types));
    record(owner, RData::Nsec(rdata))
}

/// The NSEC3 record of a `zone` that holds nothing but its apex: it matches the apex, and its
/// span covers every other name.
pub fn lone_nsec3(zone: &Name) -> ResourceRecord {
    apex_nsec3(zone, 0)
}

/// [`lone_nsec3`] of a `zone` that opts out, so that its span may hide unsigned delegations.
pub fn lone_opt_out_nsec3(zone: &Name) -> ResourceRecord {
    apex_nsec3(zone, 1)
}

fn apex_nsec3(zone: &Name, flags: u8) -> ResourceRecord {
    let sha1 = Nsec3HashAlgorithm::SHA1;
    let params = Nsec3Params::new(sha1, 0, Vec::new());
    let apex =
        hash_nsec3_name(zone, &params, Nsec3IterationsCap::DEFAULT).expect("supported parameters");
    let owner = name(&format!("{}.{zone}", base32hex(&apex)));
    let types = type_bitmap(&[RecordType::NS, RecordType::SOA, RecordType::RRSIG]);
    let rdata = Nsec3Rdata::new(sha1.value(), flags, 0, Vec::new(), apex, types);
    record(&owner, RData::Nsec3(rdata))
}

/// RFC 4648 §7 without padding, for a digest whose length is a multiple of five octets.
fn base32hex(digest: &[u8]) -> String {
    let digits = digest.chunks_exact(5).flat_map(|chunk| {
        let bits = chunk
            .iter()
            .fold(0u64, |bits, octet| bits << 8 | u64::from(*octet));
        [35, 30, 25, 20, 15, 10, 5, 0].map(|shift| (bits >> shift) & 31)
    });
    digits
        .map(|digit| {
            let digit = u32::try_from(digit).expect("five bits");
            char::from_digit(digit, 32).expect("five bits")
        })
        .collect()
}

fn type_bitmap(types: &[RecordType]) -> TypeBitmap {
    let mut octets = [0u8; 32];
    for rtype in types {
        let value = usize::from(rtype.value());
        let slot = octets.get_mut(value >> 3).expect("window-0 type");
        *slot |= 0x80 >> (value & 7);
    }
    let last = octets
        .iter()
        .rposition(|&octet| octet != 0)
        .expect("a type");
    let used = octets.get(..=last).expect("in range");
    let mut windows = vec![0, u8::try_from(used.len()).expect("at most 32")];
    windows.extend_from_slice(used);
    TypeBitmap::new(windows)
}

/// One zone's key, acting as both KSK and ZSK.
pub struct ZoneKey {
    zone: Name,
    pair: Ed25519KeyPair,
    dnskey: DnskeyRdata,
}

impl ZoneKey {
    /// A fresh key for `zone`.
    pub fn generate(zone: &str) -> Self {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate key");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse key");
        let public_key = pair.public_key().as_ref().to_vec();
        Self {
            zone: name(zone),
            pair,
            dnskey: DnskeyRdata::new(ZONE_KEY_FLAGS, 3, ED25519, public_key),
        }
    }

    /// The same key, publishing `padding` more octets of public key than it has: a zone built
    /// to be expensive to keep. Its signatures do not verify.
    pub fn padded(mut self, padding: usize) -> Self {
        let mut public_key = self.dnskey.public_key().to_vec();
        public_key.resize(public_key.len().saturating_add(padding), 0);
        self.dnskey = DnskeyRdata::new(ZONE_KEY_FLAGS, 3, ED25519, public_key);
        self
    }

    /// The zone this key signs for.
    pub fn zone(&self) -> &Name {
        &self.zone
    }

    /// The RRSIG this key makes over `rrset`, all of one owner and type.
    pub fn sign(&self, rrset: &[ResourceRecord]) -> ResourceRecord {
        let first = rrset.first().expect("non-empty rrset");
        self.sign_labels(rrset, first.owner.label_count())
    }

    /// The RRSIG over the wildcard below `encloser` that `rrset` was expanded from.
    pub fn sign_expanded(&self, rrset: &[ResourceRecord], encloser: &Name) -> ResourceRecord {
        self.sign_labels(rrset, encloser.label_count())
    }

    fn sign_labels(&self, rrset: &[ResourceRecord], labels: usize) -> ResourceRecord {
        let first = rrset.first().expect("non-empty rrset");
        let labels = u8::try_from(labels).expect("label count");
        let rrsig = |signature: Vec<u8>| {
            RrsigRdata::new(
                first.rtype,
                ED25519,
                labels,
                300,
                EXPIRATION,
                INCEPTION,
                self.dnskey.key_tag(),
                self.zone.clone(),
                signature,
            )
        };
        let rrset: Vec<&ResourceRecord> = rrset.iter().collect();
        let signed_data =
            build_canonical_signed_data(&rrsig(Vec::new()), &rrset).expect("canonical form");
        let signature = self.pair.sign(&signed_data).as_ref().to_vec();
        record(&first.owner, RData::Rrsig(rrsig(signature)))
    }

    /// `rrset` followed by this key's signature over it.
    pub fn signed(&self, rrset: Vec<ResourceRecord>) -> Vec<ResourceRecord> {
        let signature = self.sign(&rrset);
        rrset.into_iter().chain([signature]).collect()
    }

    /// The zone's DNSKEY RRset with its self-signature.
    pub fn dnskey_rrset(&self) -> Vec<ResourceRecord> {
        self.signed(vec![record(&self.zone, RData::Dnskey(self.dnskey.clone()))])
    }

    fn ds_rdata(&self) -> DsRdata {
        let digest =
            compute_dnskey_digest(&self.zone, &self.dnskey, DigestType::SHA256).expect("digest");
        DsRdata::new(
            self.dnskey.key_tag(),
            ED25519,
            DigestType::SHA256.value(),
            digest,
        )
    }

    /// The DS record for this zone, as its parent publishes it.
    pub fn ds_record(&self) -> ResourceRecord {
        record(&self.zone, RData::Ds(self.ds_rdata()))
    }

    /// A trust anchor at this zone vouching for its key.
    pub fn anchors(&self) -> TrustAnchors {
        TrustAnchors::new(TrustAnchor::new(self.zone.clone(), self.ds_rdata()))
    }
}
