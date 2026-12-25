//! The pool chain source over real sockets: a fake upstream serves signed DS, DNSKEY and
//! NSEC records through a Do53 forwarder pool, the way a validating forwarder would.

use std::sync::Arc;
use std::time::Duration;

use styx_core::test_util::TestClock;
use styx_dnssec::{ChainSourceError, Delegation, Nsec3IterationsCap, TrustAnchors};
use styx_proto::{Name, RecordType, ResourceRecord};
use styx_resolution::{Do53Forwarder, OrderedFailover};
use styx_testkit::{FakeNameServer, FakeRole, ZoneScript};

use super::PoolChainSource;
use crate::dnssec::material_cache::{AcceptedDs, Fetched};
use crate::dnssec::material_size::MAX_MATERIAL;
use crate::dnssec::pushed::PushedReferrals;
use crate::dnssec::test_log;
use crate::dnssec::test_support::{pool_to, push_referral, referral};
use crate::dnssec::test_zone::{
    self, a_record, dnskey_answer, lone_opt_out_nsec3, name, nsec, zone_key, ZoneKey,
};

type Source = PoolChainSource<OrderedFailover, Do53Forwarder<TestClock>, TestClock>;

struct Fixture {
    clock: Arc<TestClock>,
    upstream: FakeNameServer,
    pushed: Arc<PushedReferrals<TestClock>>,
    source: Source,
}

impl Fixture {
    async fn boot(script: ZoneScript, anchor: &ZoneKey) -> Self {
        test_log::install();
        let upstream = FakeNameServer::start(FakeRole::Authoritative, script)
            .await
            .unwrap();
        let clock = Arc::new(test_zone::clock());
        let pushed = Arc::new(PushedReferrals::new(Arc::clone(&clock)));
        let source = PoolChainSource::new(
            pool_to(&upstream, &clock),
            Arc::clone(&pushed),
            Arc::clone(&clock),
            Duration::from_secs(1),
            &TrustAnchors::new(anchor.anchor()),
            Nsec3IterationsCap::DEFAULT,
        );
        Self {
            clock,
            upstream,
            pushed,
            source,
        }
    }

    fn push_ds(&self, parent: &ZoneKey, child: &ZoneKey, ds: &ZoneKey) {
        push_referral(&self.pushed, referral(parent, child, ds));
    }

    /// What a first validation gets for `zone`.
    async fn material(&self, zone: &Name) -> Fetched {
        self.source.material(zone, AcceptedDs::PushedOrPulled).await
    }

    fn asked(&self) -> Vec<(String, RecordType)> {
        self.upstream
            .received()
            .into_iter()
            .map(|query| (query.question.qname.to_string(), query.question.qtype))
            .collect()
    }

    /// How many DS queries were asked. A fetch may drop its DNSKEY query unanswered, so when
    /// that one is counted is down to chance.
    fn ds_queries(&self) -> usize {
        let asked = self.asked().into_iter();
        asked.filter(|(_, rtype)| *rtype == RecordType::DS).count()
    }
}

fn delegation_script(root: &ZoneKey, com: &ZoneKey) -> ZoneScript {
    ZoneScript::new()
        .answer(".", RecordType::DNSKEY, dnskey_answer(root))
        .answer("com.", RecordType::DS, root.signed(vec![com.ds_record()]))
        .answer("com.", RecordType::DNSKEY, dnskey_answer(com))
}

#[tokio::test]
async fn an_anchored_zone_is_an_apex_with_its_signed_dnskey_rrset() {
    let root = zone_key(".");
    let fixture = Fixture::boot(delegation_script(&root, &zone_key("com.")), &root).await;

    let material = fixture.material(&Name::root()).await.unwrap().material;

    let Delegation::Apex { dnskey } = material.delegation else {
        panic!("expected an apex, got {:?}", material.delegation);
    };
    assert_eq!(dnskey.records.len(), 1);
    assert_eq!(dnskey.signatures.len(), 1);
    assert!(fixture
        .upstream
        .received()
        .iter()
        .all(|query| query.dnssec_ok));
}

#[tokio::test]
async fn a_signed_ds_rrset_makes_a_secure_delegation_with_the_child_dnskey() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;

    let material = fixture.material(&com.zone).await.unwrap().material;

    let Delegation::Signed { ds, dnskey } = material.delegation else {
        panic!(
            "expected a signed delegation, got {:?}",
            material.delegation
        );
    };
    assert_eq!(ds.records, vec![com.ds_record()]);
    assert_eq!(ds.signatures.len(), 1);
    assert_eq!(dnskey.signatures.len(), 1);
}

#[tokio::test]
async fn the_parents_signed_nsec_without_ds_makes_an_unsigned_delegation() {
    let root = zone_key(".");
    let insecure = name("insecure.");
    let proof = root.signed(vec![nsec(
        &insecure,
        &name("zzz."),
        &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
    )]);
    let script = ZoneScript::new()
        .origin(".", 300)
        .denial("insecure.", RecordType::DS, proof);
    let fixture = Fixture::boot(script, &root).await;

    let material = fixture.material(&insecure).await.unwrap().material;

    let Delegation::Unsigned { signatures, .. } = material.delegation else {
        panic!(
            "expected an unsigned delegation, got {:?}",
            material.delegation
        );
    };
    assert_eq!(signatures.len(), 1);
}

/// `com.` and most large TLDs deny a DS with NSEC3 records that opt out, not with NSEC.
#[tokio::test]
async fn the_parents_opt_out_nsec3_makes_an_unsigned_delegation() {
    let com = zone_key("com.");
    let nx = name("nx.com.");
    let proof = com.signed(vec![lone_opt_out_nsec3(&com.zone)]);
    let script = ZoneScript::new()
        .origin("com.", 300)
        .denial("nx.com.", RecordType::DS, proof);
    let fixture = Fixture::boot(script, &zone_key(".")).await;

    let material = fixture.material(&nx).await.unwrap().material;

    let Delegation::Unsigned { signatures, .. } = material.delegation else {
        panic!(
            "expected an unsigned delegation, got {:?}",
            material.delegation
        );
    };
    assert_eq!(signatures.len(), 1);
}

#[tokio::test]
async fn a_name_whose_nsec_lists_no_ns_is_not_a_zone_cut() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let www = name("www.com.");
    let proof = com.signed(vec![nsec(
        &www,
        &name("zzz.com."),
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    )]);
    let script = ZoneScript::new()
        .answer("www.com.", RecordType::A, vec![a_record(&www, 7)])
        .origin("com.", 300)
        .denial("www.com.", RecordType::DS, proof);
    let fixture = Fixture::boot(script, &root).await;

    let material = fixture.material(&www).await.unwrap().material;

    assert_eq!(material.delegation, Delegation::NotACut);
    let logged = test_log::logged_at_debug();
    let refusal = "no unsigned delegation proven zone=www.com. signer=com. error=";
    assert!(logged.contains(refusal), "{logged}");
}

/// Signed records arrived, so an operator sent to look for a stripping forwarder would look
/// in the wrong place.
#[tokio::test]
async fn a_signed_denial_that_mixes_nsec_and_nsec3_is_unavailable_but_not_stripped() {
    let com = zone_key("com.");
    let nx = name("nx.com.");
    let types = [RecordType::A, RecordType::RRSIG, RecordType::NSEC];
    let mut mixed = com.signed(vec![nsec(&nx, &name("zzz.com."), &types)]);
    mixed.extend(com.signed(vec![lone_opt_out_nsec3(&com.zone)]));
    let script = ZoneScript::new()
        .origin("com.", 300)
        .denial("nx.com.", RecordType::DS, mixed);
    let fixture = Fixture::boot(script, &zone_key(".")).await;

    let material = fixture.material(&nx).await;

    assert_eq!(material, Err(ChainSourceError::Unavailable(nx)));
    let logged = test_log::logged_at_debug();
    assert!(logged.contains("no usable DS denial"), "{logged}");
    assert!(!logged.contains("may strip DNSSEC"), "{logged}");
}

fn without_signatures(records: Vec<ResourceRecord>) -> Vec<ResourceRecord> {
    let unsigned = records.into_iter();
    unsigned
        .filter(|record| record.rtype != RecordType::RRSIG)
        .collect()
}

/// 6d.3: a forwarder that strips DNSSEC records gives no chain material, which the validator
/// turns into Indeterminate — never an unsigned (Insecure) zone, nor a Bogus one. Each case
/// strips one reply and leaves the others whole, so that nothing else can fail the fetch.
#[tokio::test]
async fn a_reply_stripped_of_dnssec_records_is_an_error_not_an_unsigned_zone() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let ds = root.signed(vec![com.ds_record()]);
    let unsigned_ds = ZoneScript::new()
        .answer("com.", RecordType::DS, without_signatures(ds.clone()))
        .answer("com.", RecordType::DNSKEY, dnskey_answer(&com));
    let unsigned_dnskey = ZoneScript::new().answer("com.", RecordType::DS, ds).answer(
        "com.",
        RecordType::DNSKEY,
        without_signatures(dnskey_answer(&com)),
    );
    let unsigned_apex_dnskey = ZoneScript::new().answer(
        ".",
        RecordType::DNSKEY,
        without_signatures(dnskey_answer(&root)),
    );
    let nodata_without_nsec = ZoneScript::new().origin(".", 300);
    let unsigned_nsec = nsec(
        &com.zone,
        &name("zzz."),
        &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
    );
    let nodata_with_unsigned_nsec =
        ZoneScript::new()
            .origin(".", 300)
            .denial("com.", RecordType::DS, vec![unsigned_nsec]);

    for (case, script, zone) in [
        ("unsigned DS", unsigned_ds, &com.zone),
        ("unsigned DNSKEY", unsigned_dnskey, &com.zone),
        ("unsigned apex DNSKEY", unsigned_apex_dnskey, &root.zone),
        ("NODATA without NSEC", nodata_without_nsec, &com.zone),
        ("unsigned NSEC", nodata_with_unsigned_nsec, &com.zone),
    ] {
        let fixture = Fixture::boot(script, &root).await;

        let material = fixture.material(zone).await;

        let unavailable = Err(ChainSourceError::Unavailable(zone.clone()));
        assert_eq!(material, unavailable, "{case}");
    }
}

#[tokio::test]
async fn fetched_material_is_kept_for_the_next_validation() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;

    let first = fixture.material(&com.zone).await.unwrap();
    let second = fixture.material(&com.zone).await.unwrap();

    assert_eq!(first, second);
    assert_eq!(fixture.upstream.received().len(), 2);
}

/// AGENTS.md: work shared between callers belongs to a task. Three validations that need one
/// cold zone cost one DS and one DNSKEY query.
#[tokio::test]
async fn concurrent_misses_for_one_zone_share_one_fetch() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;

    let (first, second, third) = tokio::join!(
        fixture.material(&com.zone),
        fixture.material(&com.zone),
        fixture.material(&com.zone),
    );

    assert!(first.is_ok());
    assert_eq!(first, second);
    assert_eq!(second, third);
    assert_eq!(fixture.upstream.received().len(), 2);
}

/// A stripping or dead upstream is not asked again for every client query, but is soon.
#[tokio::test]
async fn a_failed_fetch_is_remembered_for_a_few_seconds() {
    let root = zone_key(".");
    let fixture = Fixture::boot(ZoneScript::new().origin(".", 300), &root).await;
    let root_zone = Name::root();

    assert!(fixture.material(&root_zone).await.is_err());
    assert!(fixture.material(&root_zone).await.is_err());
    assert_eq!(fixture.upstream.received().len(), 1);

    fixture.clock.advance(Duration::from_secs(5));
    assert!(fixture.material(&root_zone).await.is_err());
    assert_eq!(fixture.upstream.received().len(), 2);
}

/// A failure has no DS RRset in it to turn down, so it holds for a retry too.
#[tokio::test]
async fn a_failed_fetch_is_remembered_for_a_validation_that_takes_no_pushed_ds() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let fixture = Fixture::boot(ZoneScript::new().origin(".", 300), &root).await;

    let failed = fixture.material(&com.zone).await;
    let pulled = fixture
        .source
        .material(&com.zone, AcceptedDs::PulledOnly)
        .await;

    assert_eq!(failed, Err(ChainSourceError::Unavailable(com.zone)));
    assert_eq!(pulled, failed);
    assert_eq!(fixture.ds_queries(), 1);
}

/// Whoever runs a signed zone chooses how large its keys are, and they stay in memory for up
/// to an hour. What is too large is a failed fetch, remembered as one.
#[tokio::test]
async fn oversized_material_is_unavailable_and_remembered_as_a_failure() {
    let root = zone_key(".");
    let com = zone_key("com.").padded(MAX_MATERIAL.get());
    let fixture = Fixture::boot(delegation_script(&root, &com).truncate_udp(), &root).await;

    let first = fixture.material(&com.zone).await;
    let queries = fixture.asked().len();
    let second = fixture.material(&com.zone).await;

    let unavailable = Err(ChainSourceError::Unavailable(com.zone.clone()));
    assert!(test_log::logged_at_debug().contains("chain material too large"));
    assert_eq!(first, unavailable);
    assert_eq!(second, unavailable);
    assert_eq!(fixture.asked().len(), queries);
}

/// An oversized apex goes through another branch than a delegation.
#[tokio::test]
async fn an_oversized_apex_is_unavailable() {
    let root = zone_key(".").padded(MAX_MATERIAL.get());
    let fixture = Fixture::boot(
        delegation_script(&root, &zone_key("com.")).truncate_udp(),
        &root,
    )
    .await;

    let apex = fixture.material(&Name::root()).await;

    assert_eq!(apex, Err(ChainSourceError::Unavailable(Name::root())));
    assert!(test_log::logged_at_debug().contains("chain material too large"));
}

/// The fetch runs in a task of its own: without a span its events name no validation.
#[tokio::test]
async fn a_fetch_logs_under_a_span_naming_its_zone() {
    let root = zone_key(".");
    let fixture = Fixture::boot(ZoneScript::new().origin(".", 300), &root).await;

    assert!(fixture.material(&Name::root()).await.is_err());

    let logged = test_log::logged_at_debug();
    assert!(logged.contains("chain_fetch{zone=.}"), "{logged}");
}

/// A stray or forged denial RRSIG listed ahead of the parent's must not misclassify an
/// unsigned delegation as `NotACut`.
#[tokio::test]
async fn a_stray_denial_rrsig_listed_first_does_not_hide_an_unsigned_delegation() {
    let root = zone_key(".");
    let stray = zone_key("other.");
    let insecure = name("insecure.");
    let denial = nsec(
        &insecure,
        &name("zzz."),
        &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
    );
    let authority = vec![
        stray.sign(std::slice::from_ref(&denial)),
        root.sign(std::slice::from_ref(&denial)),
        denial,
    ];
    let script = ZoneScript::new()
        .origin(".", 300)
        .denial("insecure.", RecordType::DS, authority);
    let fixture = Fixture::boot(script, &root).await;

    let material = fixture.material(&insecure).await.unwrap().material;

    assert!(matches!(material.delegation, Delegation::Unsigned { .. }));
}

#[path = "pull_order_tests.rs"]
mod order;
#[path = "pull_pushed_tests.rs"]
mod pushed_ds;
