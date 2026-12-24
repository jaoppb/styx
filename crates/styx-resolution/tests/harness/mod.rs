//! Test harness module exports.
//!
//! The fake servers and the DNS client come from `styx-testkit`, shared with every
//! crate that tests DNS over real sockets. Only the fixtures that boot this crate's
//! own `Server` live here.

#![allow(unused_imports, dead_code)]

pub mod certificates;
pub mod encrypted;
pub mod forwarding;
pub mod pool;
pub mod server;
pub mod validation;

pub use forwarding::{question, ForwardingFixture};
pub use pool::single_forwarder_pool;
pub use server::{ServerSettings, TestServer};
pub use styx_testkit::{
    CommandableUpstream, DnsClient, FakeNameServer, FakeRole, HarnessError, TestClock,
    UpstreamBehavior, ZoneScript,
};
