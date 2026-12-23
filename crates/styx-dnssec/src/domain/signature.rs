//! Cryptographic signature verification and DS-to-DNSKEY digest computation.

use ring::signature::{self, RsaPublicKeyComponents};
use styx_core::Clock;
use styx_proto::domain::rdata::{DnskeyRdata, DsRdata, RrsigRdata};
use styx_proto::{Name, ResourceRecord, SerialTime};

use crate::domain::canonical::build_canonical_signed_data;
use crate::domain::policy::{AlgorithmSupport, DigestType, DnssecAlgorithm};
use crate::domain::verdict::VerdictReason;

/// Splits an RFC 3110 RSA public key into its exponent and modulus.
fn rsa_components(public_key: &[u8]) -> Option<RsaPublicKeyComponents<&[u8]>> {
    let (&first, rest) = public_key.split_first()?;
    let (exponent_length, rest) = if first == 0 {
        let (length, rest) = rest.split_first_chunk::<2>()?;
        (usize::from(u16::from_be_bytes(*length)), rest)
    } else {
        (usize::from(first), rest)
    };
    let (exponent, modulus) = rest.split_at_checked(exponent_length)?;
    if modulus.is_empty() {
        return None;
    }
    Some(RsaPublicKeyComponents {
        n: modulus,
        e: exponent,
    })
}

/// Verifies an RSA PKCS#1 v1.5 signature (RFC 5702).
fn verify_rsa_signature(
    standard: &'static signature::RsaParameters,
    legacy: &'static signature::RsaParameters,
    public_key: &[u8],
    signed_data: &[u8],
    signature: &[u8],
) -> bool {
    let Some(key) = rsa_components(public_key) else {
        return false;
    };
    let algorithm = if key.n.len() >= 256 { standard } else { legacy };
    key.verify(algorithm, signed_data, signature).is_ok()
}

/// Verifies an uncompressed raw-coordinate ECDSA signature (RFC 6605).
fn verify_ecdsa_signature(
    expected_key_len: usize,
    algorithm: &'static signature::EcdsaVerificationAlgorithm,
    public_key: &[u8],
    signed_data: &[u8],
    signature: &[u8],
) -> bool {
    if public_key.len() != expected_key_len {
        return false;
    }
    let mut uncompressed = Vec::with_capacity(expected_key_len.saturating_add(1));
    uncompressed.push(0x04);
    uncompressed.extend_from_slice(public_key);
    signature::UnparsedPublicKey::new(algorithm, &uncompressed)
        .verify(signed_data, signature)
        .is_ok()
}

/// Verifies an Ed25519 signature (RFC 8080).
fn verify_ed25519_signature(public_key: &[u8], signed_data: &[u8], signature: &[u8]) -> bool {
    public_key.len() == 32
        && signature::UnparsedPublicKey::new(&signature::ED25519, public_key)
            .verify(signed_data, signature)
            .is_ok()
}

impl DnssecAlgorithm {
    /// Whether [`verify_crypto_signature`] has a primitive for this algorithm. Kept next
    /// to that dispatch so the two cannot drift.
    #[must_use]
    pub const fn support(self) -> AlgorithmSupport {
        match self {
            Self::RSASHA256
            | Self::RSASHA512
            | Self::ECDSAP256SHA256
            | Self::ECDSAP384SHA384
            | Self::ED25519 => AlgorithmSupport::Supported,
            _ => AlgorithmSupport::Unsupported,
        }
    }
}

impl DigestType {
    /// Whether [`compute_dnskey_digest`] computes this digest for a DS match. SHA-1 is
    /// computed but deprecated for DS (RFC 8624 §3.3), so it is not supported.
    #[must_use]
    pub const fn support(self) -> AlgorithmSupport {
        match self {
            Self::SHA256 | Self::SHA384 => AlgorithmSupport::Supported,
            _ => AlgorithmSupport::Unsupported,
        }
    }
}

/// The DNSKEY flag marking a zone key (RFC 4034 §2.1.1).
const ZONE_KEY_FLAG: u16 = 0x0100;
/// The DNSKEY flag marking a revoked key (RFC 5011 §2.1).
const REVOKE_FLAG: u16 = 0x0080;
/// The only DNSKEY protocol value (RFC 4034 §2.1.2).
const DNSSEC_PROTOCOL: u8 = 3;

/// Whether `dnskey` may verify data at all: a zone key, not revoked, protocol 3
/// (RFC 4035 §5.3.1, RFC 5011 §2.1).
fn may_sign_data(dnskey: &DnskeyRdata) -> bool {
    dnskey.flags() & ZONE_KEY_FLAG != 0
        && dnskey.flags() & REVOKE_FLAG == 0
        && dnskey.protocol() == DNSSEC_PROTOCOL
}

/// Dispatches to the primitive for `algorithm`; [`DnssecAlgorithm::support`] lists the
/// algorithms that have one.
fn verify_crypto_signature(
    algorithm: DnssecAlgorithm,
    public_key: &[u8],
    signed_data: &[u8],
    signature: &[u8],
) -> bool {
    match algorithm {
        DnssecAlgorithm::RSASHA256 => verify_rsa_signature(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            public_key,
            signed_data,
            signature,
        ),
        DnssecAlgorithm::RSASHA512 => verify_rsa_signature(
            &signature::RSA_PKCS1_2048_8192_SHA512,
            &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
            public_key,
            signed_data,
            signature,
        ),
        DnssecAlgorithm::ECDSAP256SHA256 => verify_ecdsa_signature(
            64,
            &signature::ECDSA_P256_SHA256_FIXED,
            public_key,
            signed_data,
            signature,
        ),
        DnssecAlgorithm::ECDSAP384SHA384 => verify_ecdsa_signature(
            96,
            &signature::ECDSA_P384_SHA384_FIXED,
            public_key,
            signed_data,
            signature,
        ),
        DnssecAlgorithm::ED25519 => verify_ed25519_signature(public_key, signed_data, signature),
        _ => false,
    }
}

/// Checks the RRSIG validity window against the injected clock.
///
/// Each half asks for the order that makes the signature valid, rather than for the one that
/// refuses it, so that a time with no order to `now` is refused.
fn check_validity_window<C: Clock>(rrsig: &RrsigRdata, clock: &C) -> Result<(), VerdictReason> {
    let now = SerialTime::at(clock.now_utc()).ok_or(VerdictReason::SignatureNotYetValid)?;
    let inception = SerialTime::from_secs(rrsig.signature_inception());
    let expiration = SerialTime::from_secs(rrsig.signature_expiration());
    if inception != now && !inception.precedes(now) {
        return Err(VerdictReason::SignatureNotYetValid);
    }
    if expiration != now && !now.precedes(expiration) {
        return Err(VerdictReason::SignatureExpired);
    }
    Ok(())
}

/// Checks cheap RRSIG metadata and validity window before building canonical signed data.
pub(crate) fn check_rrsig_metadata<C: Clock>(
    rrsig: &RrsigRdata,
    rrset: &[&ResourceRecord],
    clock: &C,
) -> Result<DnssecAlgorithm, VerdictReason> {
    let Some(first) = rrset.first() else {
        return Err(VerdictReason::NoValidRrsig);
    };
    if usize::from(rrsig.labels()) > first.owner.label_count() {
        return Err(VerdictReason::NoValidRrsig);
    }
    if rrset.iter().any(|record| {
        !record.owner.eq_ignore_case(&first.owner)
            || record.rclass != first.rclass
            || record.rtype != rrsig.type_covered()
            || !record.owner.is_subdomain_of(rrsig.signer_name())
    }) {
        return Err(VerdictReason::NoValidRrsig);
    }
    let signature_algorithm = DnssecAlgorithm::new(rrsig.algorithm());
    if signature_algorithm.support() == AlgorithmSupport::Unsupported {
        return Err(VerdictReason::UnsupportedAlgorithm);
    }
    check_validity_window(rrsig, clock)?;
    Ok(signature_algorithm)
}

/// Whether `dnskey` at `dnskey_owner`, whose key tag is `dnskey_tag`, can verify `rrsig`.
/// The tag is passed in so a caller matching many RRSIGs computes it once per key.
pub(crate) fn key_matches_rrsig(
    rrsig: &RrsigRdata,
    dnskey: &DnskeyRdata,
    dnskey_owner: &Name,
    dnskey_tag: u16,
) -> bool {
    rrsig.key_tag() == dnskey_tag
        && may_sign_data(dnskey)
        && rrsig.algorithm() == dnskey.algorithm()
        && rrsig.signer_name() == dnskey_owner
}

/// Verifies pre-built canonical `signed_data` for `rrsig` using `dnskey`.
pub(crate) fn verify_rrsig_bytes(
    algorithm: DnssecAlgorithm,
    dnskey: &DnskeyRdata,
    signed_data: &[u8],
    signature: &[u8],
) -> bool {
    verify_crypto_signature(algorithm, dnskey.public_key(), signed_data, signature)
}

/// Verifies a single [`RrsigRdata`] over an RRset using a [`DnskeyRdata`] and injected [`Clock`].
///
/// # Errors
/// Returns a [`VerdictReason`] if validation fails.
pub fn verify_rrsig_record<C: Clock>(
    rrsig: &RrsigRdata,
    rrset: &[&ResourceRecord],
    dnskey: &DnskeyRdata,
    dnskey_owner: &Name,
    clock: &C,
) -> Result<(), VerdictReason> {
    if !key_matches_rrsig(rrsig, dnskey, dnskey_owner, dnskey.key_tag()) {
        return Err(VerdictReason::NoValidRrsig);
    }
    let signature_algorithm = check_rrsig_metadata(rrsig, rrset, clock)?;
    let signed_data =
        build_canonical_signed_data(rrsig, rrset).map_err(|_| VerdictReason::NoValidRrsig)?;
    if verify_rrsig_bytes(signature_algorithm, dnskey, &signed_data, rrsig.signature()) {
        Ok(())
    } else {
        Err(VerdictReason::NoValidRrsig)
    }
}

/// Computes the cryptographic digest of a DNSKEY according to RFC 4034 §5.1.4.
#[must_use]
pub fn compute_dnskey_digest(
    zone_name: &Name,
    dnskey: &DnskeyRdata,
    digest_type: DigestType,
) -> Option<Vec<u8>> {
    let canonical_name = zone_name.to_canonical();
    let wire_name = canonical_name.as_wire_bytes();

    let mut rdata_bytes = Vec::with_capacity(4usize.saturating_add(dnskey.public_key().len()));
    rdata_bytes.extend_from_slice(&dnskey.flags().to_be_bytes());
    rdata_bytes.push(dnskey.protocol());
    rdata_bytes.push(dnskey.algorithm());
    rdata_bytes.extend_from_slice(dnskey.public_key());

    let mut input = Vec::with_capacity(wire_name.len().saturating_add(rdata_bytes.len()));
    input.extend_from_slice(wire_name);
    input.extend_from_slice(&rdata_bytes);

    match digest_type {
        DigestType::SHA1 => {
            let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &input);
            Some(digest.as_ref().to_vec())
        }
        DigestType::SHA256 => {
            let digest = ring::digest::digest(&ring::digest::SHA256, &input);
            Some(digest.as_ref().to_vec())
        }
        DigestType::SHA384 => {
            let digest = ring::digest::digest(&ring::digest::SHA384, &input);
            Some(digest.as_ref().to_vec())
        }
        _ => None,
    }
}

/// Checks whether a single DS record authenticates a candidate DNSKEY.
#[must_use]
pub fn check_single_ds_linkage(zone_name: &Name, ds: &DsRdata, dnskey: &DnskeyRdata) -> bool {
    if ds.key_tag() != dnskey.key_tag() || ds.algorithm() != dnskey.algorithm() {
        return false;
    }
    match compute_dnskey_digest(zone_name, dnskey, DigestType::new(ds.digest_type())) {
        Some(computed) => computed.as_slice() == ds.digest(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use styx_core::test_util::TestClock;
    use styx_proto::RecordType;

    use super::*;

    fn rrsig(inception: u32, expiration: u32) -> RrsigRdata {
        RrsigRdata::new(
            RecordType::A,
            DnssecAlgorithm::ED25519.value(),
            0,
            300,
            expiration,
            inception,
            0,
            Name::root(),
            Vec::new(),
        )
    }

    fn clock_at(seconds: u64) -> TestClock {
        let clock = TestClock::new();
        let now = SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds));
        clock.set_utc(now.unwrap());
        clock
    }

    #[test]
    fn a_window_spanning_the_32_bit_wrap_is_valid_on_both_sides() {
        let window = rrsig(0xFFFF_FF00, 0x0000_0100);
        assert_eq!(
            check_validity_window(&window, &clock_at(0xFFFF_FFF0)),
            Ok(())
        );
        assert_eq!(
            check_validity_window(&window, &clock_at(0x1_0000_0010)),
            Ok(())
        );
    }

    #[test]
    fn a_window_spanning_the_32_bit_wrap_still_expires() {
        let window = rrsig(0xFFFF_FF00, 0x0000_0100);
        assert_eq!(
            check_validity_window(&window, &clock_at(0x1_0000_0200)),
            Err(VerdictReason::SignatureExpired)
        );
        assert_eq!(
            check_validity_window(&window, &clock_at(0xFFFF_FE00)),
            Err(VerdictReason::SignatureNotYetValid)
        );
    }

    /// RFC 1982 §3.2 gives two times 2^31 s apart no order: nothing shows that the signature
    /// has begun, or that it has not expired.
    #[test]
    fn a_window_edge_exactly_half_the_range_away_is_refused() {
        let now = 0x9000_0000;
        let half_away = 0x1000_0000;
        for (inception, expiration, refusal) in [
            (half_away, now, VerdictReason::SignatureNotYetValid),
            (now, half_away, VerdictReason::SignatureExpired),
        ] {
            let window = rrsig(inception, expiration);

            let checked = check_validity_window(&window, &clock_at(u64::from(now)));

            assert_eq!(checked, Err(refusal));
        }
        let widest = rrsig(half_away + 1, half_away - 1);
        assert_eq!(
            check_validity_window(&widest, &clock_at(u64::from(now))),
            Ok(())
        );
    }

    #[test]
    fn a_clock_before_the_epoch_accepts_no_signature() {
        let clock = TestClock::new();
        let before = SystemTime::UNIX_EPOCH.checked_sub(Duration::from_secs(1));
        clock.set_utc(before.unwrap());

        let checked = check_validity_window(&rrsig(0, 0x1000), &clock);

        assert_eq!(checked, Err(VerdictReason::SignatureNotYetValid));
    }

    #[test]
    fn time_after_2106_wraps_instead_of_saturating() {
        let window = rrsig(0x0000_0010, 0x0000_1000);
        assert_eq!(
            check_validity_window(&window, &clock_at(0x1_0000_0100)),
            Ok(())
        );
    }
}
