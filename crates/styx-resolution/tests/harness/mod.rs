//! Test harness module exports.
//!
//! The fake servers and the DNS client come from `styx-testkit`, shared with every
//! crate that tests DNS over real sockets. Only the fixtures that boot this crate's
//! own `Server` live here.

#![allow(unused_imports, dead_code)]

pub mod certificates;
pub mod encrypted;
pub mod forwarding;
pub mod server;

pub use forwarding::{question, ForwardingFixture};
pub use server::{ServerSettings, TestServer};
pub use styx_testkit::{
    CommandableUpstream, DnsClient, FakeNameServer, FakeRole, HarnessError, TestClock,
    UpstreamBehavior, ZoneScript,
};
