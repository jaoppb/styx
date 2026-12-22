//! The fake upstream and the pool the binary's DNSSEC tests share.

use std::sync::Arc;
use std::time::Duration;

use styx_core::test_util::TestClock;
use styx_core::{Upstream, UpstreamId};
use styx_proto::RecordType;
use styx_resolution::{
    CanaryConfig, CircuitConfig, Do53Forwarder, EdnsBufferSize, OrderedFailover, PoolMember,
    ProbeConfig, ProbePolicy, UpstreamPool, Weight,
};
use styx_testkit::{FakeNameServer, ZoneScript};

use super::test_zone::{a_record, name, nsec, ZoneKey};

/// A name [`signed_world`] answers Secure.
pub const SIGNED: &str = "www.com.";
/// A name [`signed_world`] answers with a signature by a key nobody published.
pub const BOGUS: &str = "bogus.com.";

const FORWARDER_TIMEOUT: Duration = Duration::from_millis(500);

/// A pool of one Do53 forwarder.
pub type ForwarderPool = UpstreamPool<OrderedFailover, Do53Forwarder<TestClock>, TestClock>;

/// What a validating forwarder answers for a signed `com.` under `root`: the chain from the
/// root down, a signed `www.com.`, and `bogus.com.` signed by a key nobody published.
pub fn signed_world(root: &ZoneKey, com: &ZoneKey, stripped: bool) -> ZoneScript {
    let forger = ZoneKey::generate("com.");
    let www = name(SIGNED);
    let bogus = name(BOGUS);
    let not_a_cut = |owner: &str| {
        com.signed(vec![nsec(
            &name(owner),
            &name("zzz.com."),
            &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
        )])
    };
    let mut script = ZoneScript::new()
        .origin("com.", 300)
        .denial(SIGNED, RecordType::DS, not_a_cut(SIGNED))
        .denial(BOGUS, RecordType::DS, not_a_cut(BOGUS))
        .answer(BOGUS, RecordType::A, forger.signed(vec![a_record(&bogus)]));
    let chain = [
        (".", RecordType::DNSKEY, root.dnskey_rrset()),
        ("com.", RecordType::DS, root.signed(vec![com.ds_record()])),
        ("com.", RecordType::DNSKEY, com.dnskey_rrset()),
        (SIGNED, RecordType::A, com.signed(vec![a_record(&www)])),
    ];
    for (owner, rtype, records) in chain {
        let records = if stripped {
            records
                .into_iter()
                .filter(|r| r.rtype != RecordType::RRSIG)
                .collect()
        } else {
            records
        };
        script = script.answer(owner, rtype, records);
    }
    script
}

/// A pool whose one member forwards to `upstream`.
pub fn pool_to(upstream: &FakeNameServer, clock: &Arc<TestClock>) -> Arc<ForwarderPool> {
    pool_with_timeout(upstream, clock, FORWARDER_TIMEOUT)
}

/// [`pool_to`] with a forwarder that waits `timeout` for each reply.
pub fn pool_with_timeout(
    upstream: &FakeNameServer,
    clock: &Arc<TestClock>,
    timeout: Duration,
) -> Arc<ForwarderPool> {
    let forwarder = Do53Forwarder::new(
        UpstreamId::new("validating-forwarder"),
        upstream.udp_addr(),
        EdnsBufferSize::default(),
        timeout,
        timeout,
        Arc::clone(clock),
    );
    pool_of(forwarder, clock)
}

/// A pool whose one member is `upstream`.
pub fn pool_of<U: Upstream + Clone + 'static>(
    upstream: U,
    clock: &Arc<TestClock>,
) -> Arc<UpstreamPool<OrderedFailover, U, TestClock>> {
    let canary = CanaryConfig {
        qname: name("canary.check."),
        qtype: RecordType::A,
        timeout: FORWARDER_TIMEOUT,
    };
    Arc::new(UpstreamPool::new(
        vec![PoolMember::new(
            upstream.id(),
            upstream,
            Weight::new(1),
            canary,
        )],
        OrderedFailover::new(),
        Arc::clone(clock),
        CircuitConfig::default(),
        ProbePolicy::new(ProbeConfig::default()),
    ))
}
