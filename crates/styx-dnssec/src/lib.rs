//! `styx-dnssec` — DNSSEC validation feature crate for the styx resolver.
//!
//! Provides cryptographic verification of DNSSEC chains, RFC 4034 canonical serialization,
//! RRSIG signature validation, DS-to-DNSKEY authentication, and denial of existence proofs
//! (NSEC and NSEC3).
//!
//! Follows the port-and-adapter architecture: external dependencies (trust anchors,
//! chain material, clock) are consumed via traits declared in the [`domain`] module.
//!
//! The `test-support` feature adds `test_util`, the signed zones that tests validate against.

pub mod application;
pub mod domain;
pub mod infrastructure;

#[cfg(feature = "test-support")]
pub mod test_util;

pub use application::validator::Validator;
pub use domain::chain::{Delegation, SignedRrset, ZoneCutMaterial};
pub use domain::denial::{
    ClosestEncloserProof, DenialProof, DenialStrength, Nsec3Params, Nsec3Proof, NsecProof,
};
pub use domain::error::{AnchorLineError, ChainSourceError, DenialError, TrustAnchorError};
pub use domain::policy::{
    AlgorithmSupport, DigestType, DnssecAlgorithm, FailureMode, Nsec3HashAlgorithm,
    Nsec3IterationsCap, ValidationPolicy,
};
pub use domain::ports::{ChainSource, TrustAnchorSource};
pub use domain::trust_anchor::{TrustAnchor, TrustAnchors};
pub use domain::verdict::{ValidationOutcome, ValidationVerdict, VerdictReason};
pub use infrastructure::chain_source::InMemoryChainSource;
pub use infrastructure::trust_anchor::{FileTrustAnchor, PinnedRootAnchor};
