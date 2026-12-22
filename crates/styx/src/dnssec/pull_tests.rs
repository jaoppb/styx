//! The pool chain source over real sockets: a fake upstream serves signed DS, DNSKEY and
//! NSEC records through a Do53 forwarder pool, the way a validating forwarder would.

use std::sync::Arc;
use std::time::Duration;

use styx_core::test_util::TestClock;
use styx_dnssec::{ChainSource, ChainSourceError, Delegation, Nsec3IterationsCap};
use styx_proto::{DsRdata, Name, RData, RecordType, ResourceRecord};
use styx_recursion::domain::chain_material::{ChainMaterial, SignedReferral};
use styx_recursion::domain::ports::ChainMaterialSink;
use styx_resolution::{Do53Forwarder, OrderedFailover};
use styx_testkit::{FakeNameServer, FakeRole, ZoneScript};

use super::PoolChainSource;
use crate::dnssec::material_size::MAX_MATERIAL_OCTETS;
use crate::dnssec::pushed::PushedReferrals;
use crate::dnssec::test_log;
use crate::dnssec::test_support::pool_to;
use crate::dnssec::test_zone::{self, a_record, lone_opt_out_nsec3, name, nsec, ZoneKey};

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
            &anchor.anchors(),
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
        let mut material = ChainMaterial::default();
        material.push_referral(SignedReferral {
            parent_zone: parent.zone().clone(),
            child_zone: child.zone().clone(),
            ds_records: parent.signed(vec![ds.ds_record()]),
        });
        self.pushed.push(material);
    }

    fn asked(&self) -> Vec<(String, RecordType)> {
        self.upstream
            .received()
            .into_iter()
            .map(|query| (query.question.qname.to_string(), query.question.qtype))
            .collect()
    }
}

fn delegation_script(root: &ZoneKey, com: &ZoneKey) -> ZoneScript {
    ZoneScript::new()
        .answer(".", RecordType::DNSKEY, root.dnskey_rrset())
        .answer("com.", RecordType::DS, root.signed(vec![com.ds_record()]))
        .answer("com.", RecordType::DNSKEY, com.dnskey_rrset())
}

#[tokio::test]
async fn an_anchored_zone_is_an_apex_with_its_signed_dnskey_rrset() {
    let root = ZoneKey::generate(".");
    let fixture = Fixture::boot(delegation_script(&root, &ZoneKey::generate("com.")), &root).await;

    let material = fixture.source.material_for(&Name::root()).await.unwrap();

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
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;

    let material = fixture.source.material_for(com.zone()).await.unwrap();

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

/// 6d.2: a DS RRset a recursor's referral carried is used as is; only the DNSKEY is asked.
#[tokio::test]
async fn a_pushed_ds_rrset_saves_the_ds_query() {
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    fixture.push_ds(&root, &com, &com);

    let material = fixture.source.material_for(com.zone()).await.unwrap();

    assert!(matches!(material.delegation, Delegation::Signed { .. }));
    assert_eq!(
        fixture.asked(),
        vec![("com.".to_string(), RecordType::DNSKEY)]
    );
}

#[tokio::test]
async fn the_parents_signed_nsec_without_ds_makes_an_unsigned_delegation() {
    let root = ZoneKey::generate(".");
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

    let material = fixture.source.material_for(&insecure).await.unwrap();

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
    let com = ZoneKey::generate("com.");
    let nx = name("nx.com.");
    let proof = com.signed(vec![lone_opt_out_nsec3(com.zone())]);
    let script = ZoneScript::new()
        .origin("com.", 300)
        .denial("nx.com.", RecordType::DS, proof);
    let fixture = Fixture::boot(script, &ZoneKey::generate(".")).await;

    let material = fixture.source.material_for(&nx).await.unwrap();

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
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.");
    let www = name("www.com.");
    let proof = com.signed(vec![nsec(
        &www,
        &name("zzz.com."),
        &[RecordType::A, RecordType::RRSIG, RecordType::NSEC],
    )]);
    let script = ZoneScript::new()
        .answer("www.com.", RecordType::A, vec![a_record(&www)])
        .origin("com.", 300)
        .denial("www.com.", RecordType::DS, proof);
    let fixture = Fixture::boot(script, &root).await;

    let material = fixture.source.material_for(&www).await.unwrap();

    assert_eq!(material.delegation, Delegation::NotACut);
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
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.");
    let ds = root.signed(vec![com.ds_record()]);
    let unsigned_ds = ZoneScript::new()
        .answer("com.", RecordType::DS, without_signatures(ds.clone()))
        .answer("com.", RecordType::DNSKEY, com.dnskey_rrset());
    let unsigned_dnskey = ZoneScript::new().answer("com.", RecordType::DS, ds).answer(
        "com.",
        RecordType::DNSKEY,
        without_signatures(com.dnskey_rrset()),
    );
    let unsigned_apex_dnskey = ZoneScript::new().answer(
        ".",
        RecordType::DNSKEY,
        without_signatures(root.dnskey_rrset()),
    );
    let nodata_without_nsec = ZoneScript::new().origin(".", 300);

    for (case, script, zone) in [
        ("unsigned DS", unsigned_ds, com.zone()),
        ("unsigned DNSKEY", unsigned_dnskey, com.zone()),
        ("unsigned apex DNSKEY", unsigned_apex_dnskey, root.zone()),
        ("NODATA without NSEC", nodata_without_nsec, com.zone()),
    ] {
        let fixture = Fixture::boot(script, &root).await;

        let material = fixture.source.material_for(zone).await;

        let unavailable = Err(ChainSourceError::Unavailable(zone.clone()));
        assert_eq!(material, unavailable, "{case}");
    }
}

#[tokio::test]
async fn fetched_material_is_kept_for_the_next_validation() {
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;

    let first = fixture.source.material_for(com.zone()).await.unwrap();
    let second = fixture.source.material_for(com.zone()).await.unwrap();

    assert_eq!(first, second);
    assert_eq!(fixture.upstream.received().len(), 2);
}

/// AGENTS.md: work shared between callers belongs to a task. Three validations that need one
/// cold zone cost one DS and one DNSKEY query.
#[tokio::test]
async fn concurrent_misses_for_one_zone_share_one_fetch() {
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;

    let source = &fixture.source;
    let (first, second, third) = tokio::join!(
        source.material_for(com.zone()),
        source.material_for(com.zone()),
        source.material_for(com.zone()),
    );

    assert!(first.is_ok());
    assert_eq!(first, second);
    assert_eq!(second, third);
    assert_eq!(fixture.upstream.received().len(), 2);
}

/// A stripping or dead upstream is not asked again for every client query, but is soon.
#[tokio::test]
async fn a_failed_fetch_is_remembered_for_a_few_seconds() {
    let root = ZoneKey::generate(".");
    let fixture = Fixture::boot(ZoneScript::new().origin(".", 300), &root).await;
    let root_zone = Name::root();

    assert!(fixture.source.material_for(&root_zone).await.is_err());
    assert!(fixture.source.material_for(&root_zone).await.is_err());
    assert_eq!(fixture.upstream.received().len(), 1);

    fixture.clock.advance(Duration::from_secs(5));
    assert!(fixture.source.material_for(&root_zone).await.is_err());
    assert_eq!(fixture.upstream.received().len(), 2);
}

/// Whoever runs a signed zone chooses how large its keys are, and they stay in memory for up
/// to an hour. What is too large is a failed fetch, remembered as one.
#[tokio::test]
async fn oversized_material_is_unavailable_and_remembered_as_a_failure() {
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.").padded(MAX_MATERIAL_OCTETS);
    let fixture = Fixture::boot(delegation_script(&root, &com).truncate_udp(), &root).await;

    let first = fixture.source.material_for(com.zone()).await;
    let queries = fixture.asked().len();
    let second = fixture.source.material_for(com.zone()).await;

    let unavailable = Err(ChainSourceError::Unavailable(com.zone().clone()));
    assert!(test_log::logged_at_debug().contains("chain material too large"));
    assert_eq!(first, unavailable);
    assert_eq!(second, unavailable);
    assert_eq!(fixture.asked().len(), queries);
}

/// An oversized apex goes through another branch than a delegation.
#[tokio::test]
async fn an_oversized_apex_is_unavailable() {
    let root = ZoneKey::generate(".").padded(MAX_MATERIAL_OCTETS);
    let fixture = Fixture::boot(
        delegation_script(&root, &ZoneKey::generate("com.")).truncate_udp(),
        &root,
    )
    .await;

    let apex = fixture.source.material_for(&Name::root()).await;

    assert_eq!(apex, Err(ChainSourceError::Unavailable(Name::root())));
    assert!(test_log::logged_at_debug().contains("chain material too large"));
}

/// A pushed DS is not authenticated. One that leaves no room for the genuine DNSKEY must not
/// make its zone unavailable for as long as it is held.
#[tokio::test]
async fn a_pushed_ds_that_leaves_no_room_for_the_dnskey_gives_way_to_the_pools() {
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.").padded(MAX_MATERIAL_OCTETS.div_euclid(2));
    let fixture = Fixture::boot(delegation_script(&root, &com).truncate_udp(), &root).await;
    let mut ds_records = root.signed(vec![com.ds_record()]);
    let digest = vec![0; MAX_MATERIAL_OCTETS.div_euclid(2)];
    for record in &mut ds_records {
        if matches!(record.rdata, RData::Ds(_)) {
            record.rdata = RData::Ds(DsRdata::new(1, 15, 2, digest.clone()));
        }
    }
    let mut material = ChainMaterial::default();
    material.push_referral(SignedReferral {
        parent_zone: Name::root(),
        child_zone: com.zone().clone(),
        ds_records,
    });
    fixture.pushed.push(material);
    assert!(fixture.pushed.ds_for(com.zone()).is_some());

    let pulled = fixture.source.material_for(com.zone()).await.unwrap();

    let Delegation::Signed { ds, .. } = pulled.delegation else {
        panic!("expected a signed delegation, got {:?}", pulled.delegation);
    };
    assert_eq!(ds.records, vec![com.ds_record()]);
}

/// The fetch runs in a task of its own: without a span its events name no validation.
#[tokio::test]
async fn a_fetch_logs_under_a_span_naming_its_zone() {
    let root = ZoneKey::generate(".");
    let fixture = Fixture::boot(ZoneScript::new().origin(".", 300), &root).await;

    assert!(fixture.source.material_for(&Name::root()).await.is_err());

    let logged = test_log::logged_at_debug();
    assert!(logged.contains("chain_fetch{zone=.}"), "{logged}");
}

/// Once a validation that used it ends Bogus, a pushed DS gives way to the pool's.
#[tokio::test]
async fn a_distrusted_pushed_ds_is_replaced_by_the_pools() {
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.");
    let stale = ZoneKey::generate("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    fixture.push_ds(&root, &com, &stale);
    let ds_of = |material: Delegation| match material {
        Delegation::Signed { ds, .. } => ds.records,
        other => panic!("expected a signed delegation, got {other:?}"),
    };
    let zones = [Name::root(), com.zone().clone()];

    let pushed = fixture.source.material_for(com.zone()).await.unwrap();
    assert_eq!(ds_of(pushed.delegation), vec![stale.ds_record()]);
    assert!(fixture.source.distrust(&zones));
    assert!(test_log::logged_at_debug().contains("a validation that used it ended Bogus"));

    let pulled = fixture.source.material_for(com.zone()).await.unwrap();
    assert_eq!(ds_of(pulled.delegation), vec![com.ds_record()]);
    assert!(!fixture.source.distrust(&zones));
}

/// A DS forged for an unsigned zone has no DNSKEY to go with it. It must not keep the zone
/// unavailable for as long as it is held: the parent's signed denial decides.
#[tokio::test]
async fn a_pushed_ds_without_a_dnskey_gives_way_to_the_parents_denial() {
    let root = ZoneKey::generate(".");
    let insecure = ZoneKey::generate("insecure.");
    let proof = root.signed(vec![nsec(
        insecure.zone(),
        &name("zzz."),
        &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
    )]);
    let script = ZoneScript::new()
        .origin(".", 300)
        .denial("insecure.", RecordType::DS, proof);
    let fixture = Fixture::boot(script, &root).await;
    fixture.push_ds(&root, &insecure, &insecure);

    let material = fixture.source.material_for(insecure.zone()).await.unwrap();

    assert!(matches!(material.delegation, Delegation::Unsigned { .. }));
    assert_eq!(fixture.pushed.ds_for(insecure.zone()), None);
}

/// Material with a zero TTL is never held, so its origin is unknown; the pushed DS it was
/// built on must still give way.
#[tokio::test]
async fn a_distrusted_pushed_ds_is_dropped_even_when_its_material_was_not_held() {
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.");
    let mut dnskey = com.dnskey_rrset();
    for record in &mut dnskey {
        record.ttl = styx_proto::Ttl::from_secs(0);
    }
    let script = ZoneScript::new().answer("com.", RecordType::DNSKEY, dnskey);
    let fixture = Fixture::boot(script, &root).await;
    fixture.push_ds(&root, &com, &ZoneKey::generate("com."));
    assert!(fixture.source.material_for(com.zone()).await.is_ok());

    assert!(fixture.source.distrust(&[com.zone().clone()]));

    assert_eq!(fixture.pushed.ds_for(com.zone()), None);
}

/// A stray or forged denial RRSIG listed ahead of the parent's must not misclassify an
/// unsigned delegation as `NotACut`.
#[tokio::test]
async fn a_stray_denial_rrsig_listed_first_does_not_hide_an_unsigned_delegation() {
    let root = ZoneKey::generate(".");
    let stray = ZoneKey::generate("other.");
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

    let material = fixture.source.material_for(&insecure).await.unwrap();

    assert!(matches!(material.delegation, Delegation::Unsigned { .. }));
}
