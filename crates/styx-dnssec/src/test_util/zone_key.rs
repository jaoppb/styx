//! A zone's signing key and what it signs.

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use styx_proto::{DnskeyRdata, DsRdata, Name, RData, ResourceRecord, RrsigRdata};

use super::{record, valid, EXPIRATION, INCEPTION};
use crate::domain::canonical::build_canonical_signed_data;
use crate::domain::chain::{Delegation, SignedRrset, ZoneCutMaterial};
use crate::domain::policy::{DigestType, DnssecAlgorithm};
use crate::domain::signature::compute_dnskey_digest;
use crate::domain::trust_anchor::TrustAnchor;

const ZONE_KEY_AND_ENTRY_POINT: u16 = 257;

/// A zone's signing key: one Ed25519 key acting as both KSK and ZSK.
#[derive(Debug)]
pub struct ZoneKey {
    /// The zone the key signs for.
    pub zone: Name,
    /// The key pair.
    pub pair: Ed25519KeyPair,
    /// The public key as the zone publishes it.
    pub dnskey: DnskeyRdata,
}

/// The RRSIG fields a test varies.
struct SignatureTerms {
    labels: u8,
    inception: u32,
    expiration: u32,
}

impl ZoneKey {
    /// A fresh key for `zone`.
    #[must_use]
    pub fn generate(zone: &Name) -> Self {
        Self::generate_with_flags(zone, ZONE_KEY_AND_ENTRY_POINT)
    }

    /// A fresh key for `zone`, published with `flags`.
    #[must_use]
    pub fn generate_with_flags(zone: &Name, flags: u16) -> Self {
        let pkcs8 = valid(Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()));
        let pair = valid(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()));
        let public_key = pair.public_key().as_ref().to_vec();
        Self {
            zone: zone.clone(),
            pair,
            dnskey: DnskeyRdata::new(flags, 3, DnssecAlgorithm::ED25519.value(), public_key),
        }
    }

    /// The same key, publishing `padding` more octets of public key than it has: a zone built
    /// to be expensive to keep. Its signatures do not verify.
    #[must_use]
    pub fn padded(mut self, padding: usize) -> Self {
        let mut public_key = self.dnskey.public_key().to_vec();
        public_key.resize(public_key.len().saturating_add(padding), 0);
        let (flags, algorithm) = (self.dnskey.flags(), self.dnskey.algorithm());
        self.dnskey = DnskeyRdata::new(flags, self.dnskey.protocol(), algorithm, public_key);
        self
    }

    /// The tag RRSIG and DS records name this key by.
    #[must_use]
    pub fn key_tag(&self) -> u16 {
        self.dnskey.key_tag()
    }

    /// The RRSIG this key makes over `rrset`, all of one owner and type.
    #[must_use]
    pub fn sign(&self, rrset: &[ResourceRecord]) -> ResourceRecord {
        self.sign_window(rrset, INCEPTION, EXPIRATION)
    }

    /// [`sign`](Self::sign), valid from `inception` to `expiration`.
    #[must_use]
    pub fn sign_window(
        &self,
        rrset: &[ResourceRecord],
        inception: u32,
        expiration: u32,
    ) -> ResourceRecord {
        let labels = valid(u8::try_from(owner_of(rrset).label_count()));
        let terms = SignatureTerms {
            labels,
            inception,
            expiration,
        };
        self.sign_terms(rrset, &terms)
    }

    /// The RRSIG over the wildcard `rrset` was expanded from, whose name without the `*` has
    /// `labels` labels.
    #[must_use]
    pub fn sign_wildcard(&self, rrset: &[ResourceRecord], labels: u8) -> ResourceRecord {
        let terms = SignatureTerms {
            labels,
            inception: INCEPTION,
            expiration: EXPIRATION,
        };
        self.sign_terms(rrset, &terms)
    }

    fn sign_terms(&self, rrset: &[ResourceRecord], terms: &SignatureTerms) -> ResourceRecord {
        let covered = valid(rrset.first().ok_or("an empty RRset")).rtype;
        let rrsig = |signature: Vec<u8>| {
            RrsigRdata::new(
                covered,
                self.dnskey.algorithm(),
                terms.labels,
                300,
                terms.expiration,
                terms.inception,
                self.key_tag(),
                self.zone.clone(),
                signature,
            )
        };
        let records: Vec<&ResourceRecord> = rrset.iter().collect();
        let signed_data = valid(build_canonical_signed_data(&rrsig(Vec::new()), &records));
        let signature = self.pair.sign(&signed_data).as_ref().to_vec();
        record(owner_of(rrset), RData::Rrsig(rrsig(signature)))
    }

    /// `rrset` followed by this key's signature over it.
    #[must_use]
    pub fn signed(&self, rrset: Vec<ResourceRecord>) -> Vec<ResourceRecord> {
        let signature = self.sign(&rrset);
        rrset.into_iter().chain([signature]).collect()
    }

    /// The DNSKEY record of this key.
    #[must_use]
    pub fn dnskey_record(&self) -> ResourceRecord {
        record(&self.zone, RData::Dnskey(self.dnskey.clone()))
    }

    /// This zone's DNSKEY RRset, self-signed.
    #[must_use]
    pub fn dnskey_rrset(&self) -> SignedRrset {
        let records = vec![self.dnskey_record()];
        let signatures = vec![self.sign(&records)];
        SignedRrset::new(records, signatures)
    }

    /// The DS RDATA for this key under a digest of type `digest_type`.
    #[must_use]
    pub fn ds(&self, digest_type: u8) -> DsRdata {
        let digest = compute_dnskey_digest(&self.zone, &self.dnskey, DigestType::new(digest_type));
        let digest = valid(digest.ok_or("an unknown digest type"));
        DsRdata::new(self.key_tag(), self.dnskey.algorithm(), digest_type, digest)
    }

    /// The SHA-256 DS record for this zone, as its parent publishes it.
    #[must_use]
    pub fn ds_record(&self) -> ResourceRecord {
        let ds = self.ds(DigestType::SHA256.value());
        record(&self.zone, RData::Ds(ds))
    }

    /// A trust anchor at this zone vouching for its key.
    #[must_use]
    pub fn anchor(&self) -> TrustAnchor {
        TrustAnchor::new(self.zone.clone(), self.ds(DigestType::SHA256.value()))
    }

    /// Material for this zone as a trust-anchored apex.
    #[must_use]
    pub fn apex_cut(&self) -> ZoneCutMaterial {
        let dnskey = self.dnskey_rrset();
        ZoneCutMaterial::new(self.zone.clone(), Delegation::Apex { dnskey })
    }

    /// Material for a secure delegation to this zone, its DS RRset signed by `signer`.
    #[must_use]
    pub fn signed_cut(&self, signer: &ZoneKey) -> ZoneCutMaterial {
        let ds = vec![self.ds_record()];
        let ds_signatures = vec![signer.sign(&ds)];
        ZoneCutMaterial::new(
            self.zone.clone(),
            Delegation::Signed {
                ds: SignedRrset::new(ds, ds_signatures),
                dnskey: self.dnskey_rrset(),
            },
        )
    }
}

fn owner_of(rrset: &[ResourceRecord]) -> &Name {
    &valid(rrset.first().ok_or("an empty RRset")).owner
}
