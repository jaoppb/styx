//! The fake upstream, the pool and the validating server the binary's DNSSEC tests share.

use std::sync::Arc;
use std::time::Duration;

use styx_core::test_util::TestClock;
use styx_core::{SystemSleeper, Upstream, UpstreamId};
use styx_dnssec::{FailureMode, TrustAnchors, ValidationPolicy};
use styx_proto::{Header, Message, Opcode, Opt, Question, RecordClass, RecordType};
use styx_recursion::domain::chain_material::{ChainMaterial, SignedReferral};
use styx_recursion::domain::ports::ChainMaterialSink;
use styx_resolution::{
    AllowAllFilter, CacheConfig, CacheStage, CanaryConfig, CircuitConfig, DiscardObserver,
    Do53Forwarder, EdnsBufferSize, NoLocalRecords, OrderedFailover, Pipeline, PoolMember,
    ProbeConfig, ProbePolicy, Server, ServerConfig, ShardedAnswerCache, UpstreamPool, Weight,
};
use styx_testkit::{DnsClient, FakeNameServer, ZoneScript};

use super::test_zone::{a_record, dnskey_answer, name, nsec, zone_key, ZoneKey};
use super::{test_log, validator_over, DnssecValidator, PushedReferrals};

/// A name [`signed_world`] answers Secure.
pub const SIGNED: &str = "www.com.";
/// A name [`signed_world`] answers with a signature by a key nobody published.
pub const BOGUS: &str = "bogus.com.";

const FORWARDER_TIMEOUT: Duration = Duration::from_millis(500);

/// A server whose cache stage validates what `U` answers.
pub type TestServer<U> = Server<
    NoLocalRecords,
    AllowAllFilter,
    DiscardObserver,
    TestClock,
    CacheStage<
        ShardedAnswerCache<TestClock>,
        OrderedFailover,
        U,
        TestClock,
        DnssecValidator<OrderedFailover, U, TestClock>,
    >,
>;

/// A pool of one Do53 forwarder.
pub type ForwarderPool = UpstreamPool<OrderedFailover, Do53Forwarder<TestClock>, TestClock>;

/// What a validating forwarder answers for a signed `com.` under `root`: the chain from the
/// root down, a signed `www.com.`, and `bogus.com.` signed by a key nobody published.
pub fn signed_world(root: &ZoneKey, com: &ZoneKey) -> ZoneScript {
    let forger = zone_key("com.");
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
        .answer(
            BOGUS,
            RecordType::A,
            forger.signed(vec![a_record(&bogus, 7)]),
        );
    let chain = [
        (".", RecordType::DNSKEY, dnskey_answer(root)),
        ("com.", RecordType::DS, root.signed(vec![com.ds_record()])),
        ("com.", RecordType::DNSKEY, dnskey_answer(com)),
        (SIGNED, RecordType::A, com.signed(vec![a_record(&www, 7)])),
    ];
    for (owner, rtype, records) in chain {
        script = script.answer(owner, rtype, records);
    }
    script
}

/// `script` as a forwarder that strips DNSSEC passes it on: no RRSIG and no denial record in
/// any section.
pub fn stripped(mut script: ZoneScript) -> ZoneScript {
    let sections = script
        .answers
        .iter_mut()
        .map(|answer| &mut answer.records)
        .chain(script.denials.iter_mut().map(|denial| &mut denial.records));
    for records in sections {
        records.retain(|record| !record.rtype.is_dnssec_proof());
    }
    script
}

/// Pushes `referral` as a recursor's descent does.
pub fn push_referral(pushed: &PushedReferrals<TestClock>, referral: SignedReferral) {
    let mut material = ChainMaterial::default();
    material.push_referral(referral);
    pushed.push(material);
}

/// The referral to `child` that `parent` signed, carrying the DS of `ds`'s key.
pub fn referral(parent: &ZoneKey, child: &ZoneKey, ds: &ZoneKey) -> SignedReferral {
    SignedReferral {
        parent_zone: parent.zone.clone(),
        child_zone: child.zone.clone(),
        ds_records: parent.signed(vec![ds.ds_record()]),
    }
}

/// A pool whose one member forwards to `upstream`.
pub fn pool_to(upstream: &FakeNameServer, clock: &Arc<TestClock>) -> Arc<ForwarderPool> {
    pool_with_timeout(upstream, clock, FORWARDER_TIMEOUT)
}

/// [`pool_to`], as the main pool asks, with a forwarder that waits `timeout` for each reply.
pub fn pool_with_timeout(
    upstream: &FakeNameServer,
    clock: &Arc<TestClock>,
    timeout: Duration,
) -> Arc<ForwarderPool> {
    pool_of(forwarder_with_timeout(upstream, clock, timeout), clock)
}

/// The forwarder of [`pool_to`]'s pool.
pub fn forwarder_to(upstream: &FakeNameServer, clock: &Arc<TestClock>) -> Do53Forwarder<TestClock> {
    forwarder_with_timeout(upstream, clock, FORWARDER_TIMEOUT)
}

fn forwarder_with_timeout(
    upstream: &FakeNameServer,
    clock: &Arc<TestClock>,
    timeout: Duration,
) -> Do53Forwarder<TestClock> {
    Do53Forwarder::new(
        UpstreamId::new("validating-forwarder"),
        upstream.udp_addr(),
        EdnsBufferSize::default(),
        timeout,
        timeout,
        Arc::clone(clock),
    )
    .with_checking_disabled()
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

/// A bound server that resolves through `pool` and validates against `root`'s anchor, taking
/// DS RRsets from `pushed` and other chain material from `pool`.
pub async fn serve<U: Upstream + Clone + 'static>(
    pool: Arc<UpstreamPool<OrderedFailover, U, TestClock>>,
    pushed: Arc<PushedReferrals<TestClock>>,
    root: &ZoneKey,
    clock: &Arc<TestClock>,
    failure_mode: FailureMode,
) -> TestServer<U> {
    test_log::install();
    let policy = ValidationPolicy {
        failure_mode,
        ..ValidationPolicy::default()
    };
    let validator = validator_over(
        Arc::clone(&pool),
        pushed,
        clock,
        Duration::from_secs(1),
        TrustAnchors::new(root.anchor()),
        policy,
    );
    let cache = Arc::new(ShardedAnswerCache::with_defaults(Arc::clone(clock)));
    let stage = CacheStage::from_config(
        cache,
        pool,
        &CacheConfig::default(),
        Arc::clone(clock),
        Duration::from_secs(2),
    )
    .with_validator(Arc::new(validator));
    let pipeline = Pipeline::new(
        Arc::new(NoLocalRecords::new()),
        Arc::new(AllowAllFilter::new()),
        Arc::new(DiscardObserver::new()),
        Arc::clone(clock),
    )
    .with_terminal(Arc::new(stage));
    Server::bind(
        ServerConfig::from_toml_str("listen_addrs = [\"127.0.0.1:0\"]").expect("fixture config"),
        Arc::new(pipeline),
        Arc::clone(clock),
        Arc::new(SystemSleeper::new()),
    )
    .await
    .expect("bound server")
}

/// What `server` replies to a DO=1 client asking for `qname`'s A records.
pub async fn ask<U: Upstream + Clone + 'static>(server: &TestServer<U>, qname: &str) -> Message {
    let mut query = Message::new(Header::new_query(0x5150, Opcode::Query, true));
    query
        .questions
        .push(Question::new(name(qname), RecordType::A, RecordClass::In));
    query.opt = Some(Opt::new(1232, 0, true, Vec::new()));
    let addresses = server.local_addrs();
    let server = addresses.first().expect("a UDP listener");
    DnsClient::new()
        .query_udp(*server, &query)
        .await
        .expect("a reply")
}
