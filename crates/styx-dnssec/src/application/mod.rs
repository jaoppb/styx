//! Application orchestration for DNSSEC validation.

pub(crate) mod authenticator;
mod claimed_signer;
pub(crate) mod denial_verifier;
pub(crate) mod descent;
mod rrset;
mod subject;
pub mod validator;

pub use validator::Validator;
