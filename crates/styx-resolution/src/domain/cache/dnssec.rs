//! DNSSEC validation metadata of a cached record.

use styx_proto::RrsigRdata;

use crate::domain::cache::bytes::HeapBytes;
pub use crate::domain::security_status::SecurityStatus;

/// DNSSEC metadata capturing validation status and associated cryptographic signatures.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DnssecMetadata {
    /// DNSSEC status is indeterminate; validation has not been performed.
    #[default]
    Indeterminate,
    /// Proved insecure via unsigned delegation or validated NSEC/NSEC3 proofs.
    Insecure,
    /// Cryptographically verified with attached valid RRSIG signatures.
    Secure {
        /// Attached RRSIG signatures.
        signatures: Vec<RrsigRdata>,
    },
    /// Validation failed, retaining signatures if available for diagnostics.
    Bogus {
        /// Attached RRSIG signatures if available.
        signatures: Vec<RrsigRdata>,
    },
}

impl DnssecMetadata {
    /// Creates an indeterminate DNSSEC metadata instance.
    #[must_use]
    pub const fn indeterminate() -> Self {
        Self::Indeterminate
    }

    /// Creates an insecure DNSSEC metadata instance.
    #[must_use]
    pub const fn insecure() -> Self {
        Self::Insecure
    }

    /// Creates a secure DNSSEC metadata instance with attached signatures.
    #[must_use]
    pub fn secure(signatures: Vec<RrsigRdata>) -> Self {
        Self::Secure { signatures }
    }

    /// Creates a bogus DNSSEC metadata instance with attached signatures.
    #[must_use]
    pub fn bogus(signatures: Vec<RrsigRdata>) -> Self {
        Self::Bogus { signatures }
    }

    /// Returns the high-level security status verdict.
    #[must_use]
    pub fn status(&self) -> SecurityStatus {
        match self {
            Self::Indeterminate => SecurityStatus::Indeterminate,
            Self::Insecure => SecurityStatus::Insecure,
            Self::Secure { .. } => SecurityStatus::Secure,
            Self::Bogus { .. } => SecurityStatus::Bogus,
        }
    }

    /// Returns the attached RRSIG signatures if present.
    #[must_use]
    pub fn signatures(&self) -> Option<&[RrsigRdata]> {
        match self {
            Self::Secure { signatures } | Self::Bogus { signatures } => Some(signatures.as_slice()),
            Self::Indeterminate | Self::Insecure => None,
        }
    }

    /// Returns `true` if the entry has been cryptographically validated.
    #[must_use]
    pub const fn is_secure(&self) -> bool {
        matches!(self, Self::Secure { .. })
    }

    /// Returns the estimated heap size consumed by this DNSSEC metadata.
    #[must_use]
    pub fn heap_size(&self) -> HeapBytes {
        let signatures = self.signatures().unwrap_or_default();
        let octets = signatures
            .iter()
            .map(|signature| {
                std::mem::size_of_val(signature).saturating_add(signature.heap_octets())
            })
            .fold(std::mem::size_of::<Self>(), usize::saturating_add);
        HeapBytes::new(octets)
    }
}

#[cfg(test)]
mod tests {
    use styx_proto::{Name, RecordType};

    use super::*;

    /// A byte-bounded cache under-counts a signed entry by whatever this leaves out.
    #[test]
    fn heap_size_counts_every_signature_with_its_signer_and_octets() {
        let signature = |octets| {
            let signer = Name::from_ascii("example.").unwrap();
            RrsigRdata::new(RecordType::A, 8, 1, 300, 2, 1, 1, signer, vec![0; octets])
        };
        let inline = std::mem::size_of::<DnssecMetadata>();
        let signatures = vec![signature(256), signature(64)];
        let held = 2 * std::mem::size_of::<RrsigRdata>() + (9 + 256) + (9 + 64);

        for metadata in [
            DnssecMetadata::secure(signatures.clone()),
            DnssecMetadata::bogus(signatures),
        ] {
            assert_eq!(metadata.heap_size(), HeapBytes::new(inline + held));
        }
        for metadata in [DnssecMetadata::indeterminate(), DnssecMetadata::insecure()] {
            assert_eq!(metadata.heap_size(), HeapBytes::new(inline));
        }
    }

    #[test]
    fn test_dnssec_metadata_variants_and_status() {
        let indet = DnssecMetadata::indeterminate();
        assert_eq!(indet.status(), SecurityStatus::Indeterminate);
        assert!(!indet.is_secure());
        assert_eq!(indet.signatures(), None);

        let insec = DnssecMetadata::insecure();
        assert_eq!(insec.status(), SecurityStatus::Insecure);
        assert!(!insec.is_secure());

        let sec = DnssecMetadata::secure(vec![]);
        assert_eq!(sec.status(), SecurityStatus::Secure);
        assert!(sec.is_secure());
        assert_eq!(sec.signatures(), Some([].as_slice()));

        let bogus = DnssecMetadata::bogus(vec![]);
        assert_eq!(bogus.status(), SecurityStatus::Bogus);
        assert!(!bogus.is_secure());
        assert_eq!(bogus.signatures(), Some([].as_slice()));
    }
}
