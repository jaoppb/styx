//! Test support for styx: in-process fake DNS servers driven over real sockets.
//!
//! **A dev-dependency only.** The fakes encode their responses with `hickory-proto`,
//! the test oracle, never with `styx-proto`'s encoder — if our own codec encoded the
//! fixtures, the resolver and its oracle would share every bug, and a green suite
//! would prove only self-consistency. `hickory-proto` is therefore a normal
//! dependency of this crate, and this crate must never be one of any shipping crate:
//! the `hickory-dev-only` gate rejects any normal or build path that reaches it.
//!
//! `config_example` is the one piece that is not about DNS: a scanner for the example
//! configuration file, shared so that every crate that parses a table of it can check
//! the example against its own keys without naming another feature crate.
//!
//! Harness pieces that wrap a feature crate's own types (such as a booted
//! `styx-resolution` server) stay in that crate's tests: this crate names no
//! feature crate, so every feature crate can depend on it without a cycle.

pub mod client;
pub mod commandable;
pub mod config_example;
mod convert;
pub mod error;
pub mod fake;
mod responder;
pub mod script;

pub use client::DnsClient;
pub use commandable::{CommandableUpstream, UpstreamBehavior};
pub use config_example::{ExampleDocument, ExampleEntry, SchemaMismatch, SchemaTable};
pub use error::HarnessError;
pub use fake::{bind_udp_tcp_pair, bind_udp_tcp_pair_on, FakeNameServer, FakeRole, UdpTcpPair};
pub use responder::ReceivedQuery;
pub use script::{
    DenialKind, ScriptedAnswer, ScriptedAuthority, ScriptedDenial, ScriptedDname, ScriptedGlue,
    ScriptedOrigin, ScriptedRcode, ScriptedReferral, ZoneScript,
};
pub use styx_core::test_util::{TestClock, TestSleeper};
