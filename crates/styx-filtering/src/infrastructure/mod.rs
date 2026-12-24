//! Infrastructure layer: adapters implementing the ports in [`crate::domain`].
//!
//! May use `crate::domain`, `crate::application`, `styx-proto` and `styx-core`. May not
//! name a sibling feature crate — a cross-feature need is a port here and an
//! adapter wired in the `styx` binary.

pub mod file_fetcher;
pub mod http_fetcher;
pub mod source_fetcher;
