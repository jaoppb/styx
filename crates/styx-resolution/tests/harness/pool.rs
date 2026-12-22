//! The smallest upstream pool a stage test needs.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use styx_core::UpstreamId;
use styx_proto::{Name, RecordType};
use styx_resolution::{
    CanaryConfig, CircuitConfig, Do53Forwarder, EdnsBufferSize, OrderedFailover, PoolMember,
    ProbeConfig, ProbePolicy, UpstreamPool, Weight,
};
use styx_testkit::TestClock;

pub type SingleForwarderPool = UpstreamPool<OrderedFailover, Do53Forwarder<TestClock>, TestClock>;

/// A pool whose one member forwards to `upstream`.
pub fn single_forwarder_pool(
    upstream: SocketAddr,
    clock: &Arc<TestClock>,
) -> Arc<SingleForwarderPool> {
    let id = UpstreamId::new("single");
    let timeout = Duration::from_millis(500);
    let forwarder = Do53Forwarder::new(
        id.clone(),
        upstream,
        EdnsBufferSize::default(),
        timeout,
        timeout,
        Arc::clone(clock),
    );
    let canary = CanaryConfig {
        qname: Name::root(),
        qtype: RecordType::NS,
        timeout,
    };
    Arc::new(UpstreamPool::new(
        vec![PoolMember::new(id, forwarder, Weight::new(1), canary)],
        OrderedFailover::new(),
        Arc::clone(clock),
        CircuitConfig::default(),
        ProbePolicy::new(ProbeConfig::default()),
    ))
}
