//! Domain layer: ports (traits) and the error enums they return.
//!
//! Depends outward on nothing but `styx-proto`, `styx-core` and third-party crates. It may
//! not use `crate::application`, `crate::infrastructure`, or any sibling
//! feature crate.
//!
//! No synchronous I/O, no `unwrap`, no `expect`, no `panic!`.

pub mod adlist;
pub mod matcher;
pub mod ports;
