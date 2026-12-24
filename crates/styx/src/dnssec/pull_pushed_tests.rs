//! What the chain source does with a DS RRset a recursor pushed: when it saves a query, and
//! when it gives way to the pool's.

use std::time::Duration;

use styx_dnssec::{ChainSourceError, Delegation};
use styx_proto::{DsRdata, RData, RecordType, Ttl};
use styx_testkit::ZoneScript;

use super::{delegation_script, Fixture};
use crate::dnssec::material_cache::{AcceptedDs, DsOrigin, SourcedMaterial};
use crate::dnssec::material_size::MAX_MATERIAL;
use crate::dnssec::pull::ConsultedZone;
use crate::dnssec::test_log;
use crate::dnssec::test_support::{push_referral, referral};
use crate::dnssec::test_zone::{dnskey_answer, name, nsec, zone_key};

/// 6d.2: a DS RRset a recursor's referral carried is used as is; only the DNSKEY is asked.
#[tokio::test]
async fn a_pushed_ds_rrset_saves_the_ds_query() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    fixture.push_ds(&root, &com, &com);

    let material = fixture.material(&com.zone).await.unwrap().material;

    assert!(matches!(material.delegation, Delegation::Signed { .. }));
    assert_eq!(
        fixture.asked(),
        vec![("com.".to_string(), RecordType::DNSKEY)]
    );
}

/// A DS the parent withdrew must not go on vouching for the zone because it was first used
/// just before its TTL ran out.
#[tokio::test]
async fn a_pushed_ds_used_just_before_it_expires_is_not_kept_past_its_expiry() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    fixture.push_ds(&root, &com, &com);
    let asked_for_ds = || {
        let ds_query = ("com.".to_string(), RecordType::DS);
        fixture.asked().contains(&ds_query)
    };

    fixture.clock.advance(Duration::from_secs(299));
    assert!(fixture.material(&com.zone).await.is_ok());
    assert!(!asked_for_ds());
    fixture.clock.advance(Duration::from_secs(1));
    assert!(fixture.material(&com.zone).await.is_ok());

    assert!(asked_for_ds());
}

/// A pushed DS is not authenticated. One that leaves no room for the genuine DNSKEY must not
/// make its zone unavailable for as long as it is held.
#[tokio::test]
async fn a_pushed_ds_that_leaves_no_room_for_the_dnskey_gives_way_to_the_pools() {
    let root = zone_key(".");
    let com = zone_key("com.").padded(MAX_MATERIAL.get().div_euclid(2));
    let fixture = Fixture::boot(delegation_script(&root, &com).truncate_udp(), &root).await;
    let mut oversized = referral(&root, &com, &com);
    let digest = vec![0; MAX_MATERIAL.get().div_euclid(2)];
    for record in &mut oversized.ds_records {
        if matches!(record.rdata, RData::Ds(_)) {
            record.rdata = RData::Ds(DsRdata::new(1, 15, 2, digest.clone()));
        }
    }
    push_referral(&fixture.pushed, oversized);
    assert!(fixture.pushed.ds_for(&com.zone).is_some());

    let pulled = fixture.material(&com.zone).await.unwrap().material;

    let Delegation::Signed { ds, .. } = pulled.delegation else {
        panic!("expected a signed delegation, got {:?}", pulled.delegation);
    };
    assert_eq!(ds.records, vec![com.ds_record()]);
}

/// What a validation remembers of the `found` material it used.
fn consulted_zone(found: &SourcedMaterial) -> ConsultedZone {
    ConsultedZone {
        zone: found.material.zone.clone(),
        ds_origin: found.ds_origin,
    }
}

/// Once a validation that used it ends Bogus, a pushed DS gives way to the pool's.
#[tokio::test]
async fn a_distrusted_pushed_ds_is_replaced_by_the_pools() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let stale = zone_key("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    fixture.push_ds(&root, &com, &stale);
    let ds_of = |material: Delegation| match material {
        Delegation::Signed { ds, .. } => ds.records,
        other => panic!("expected a signed delegation, got {other:?}"),
    };

    let pushed = fixture.material(&com.zone).await.unwrap();
    let consulted = [consulted_zone(&pushed)];
    assert_eq!(ds_of(pushed.material.delegation), vec![stale.ds_record()]);
    assert!(fixture.source.distrust(&consulted));
    assert!(test_log::logged_at_debug().contains("a validation that used it ended Bogus"));

    let pulled = fixture.material(&com.zone).await.unwrap();
    let consulted = [consulted_zone(&pulled)];
    assert_eq!(ds_of(pulled.material.delegation), vec![com.ds_record()]);
    assert!(!fixture.source.distrust(&consulted));
}

/// The second opinion on a pushed DS must not come from another one, wherever it is held.
#[tokio::test]
async fn pulled_material_passes_over_a_pushed_ds_and_what_was_built_on_it() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    fixture.push_ds(&root, &com, &zone_key("com."));
    let held = fixture.material(&com.zone).await.unwrap();
    assert!(matches!(held.ds_origin, DsOrigin::Pushed { .. }));

    let pulled = fixture
        .source
        .material(&com.zone, AcceptedDs::PulledOnly)
        .await
        .unwrap();

    assert_eq!(pulled.ds_origin, DsOrigin::Pulled);
    let Delegation::Signed { ds, .. } = pulled.material.delegation else {
        panic!("expected a signed delegation");
    };
    assert_eq!(ds.records, vec![com.ds_record()]);
}

/// A retry's fetch may find no cut, or nothing at all, where a pushed cut is held. Each later
/// retry must find that outcome instead of asking the pool again, a failure included (RFC 9520
/// §3.2), and the pushed cut goes on serving the validations that take it.
#[tokio::test]
async fn what_the_pool_gave_is_remembered_beside_a_pushed_cut() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let with_keys = || {
        let script = ZoneScript::new().origin(".", 300);
        script.answer("com.", RecordType::DNSKEY, dnskey_answer(&com))
    };
    let denying = |types: &[RecordType]| {
        let proof = root.signed(vec![nsec(&com.zone, &name("zzz."), types)]);
        with_keys().denial("com.", RecordType::DS, proof)
    };
    let unsigned = denying(&[RecordType::NS, RecordType::RRSIG, RecordType::NSEC]);
    let not_a_cut = denying(&[RecordType::A, RecordType::RRSIG, RecordType::NSEC]);

    for (case, script) in [
        ("unsigned", unsigned),
        ("not a cut", not_a_cut),
        ("failed", with_keys()),
    ] {
        let fixture = Fixture::boot(script, &root).await;
        fixture.push_ds(&root, &com, &com);
        let pushed = fixture.material(&com.zone).await;
        assert!(pushed.is_ok(), "{case}");
        let pull = || fixture.source.material(&com.zone, AcceptedDs::PulledOnly);

        let first = pull().await;
        let second = pull().await;

        assert_eq!(first.is_err(), case == "failed", "{case}");
        assert_eq!(first, second, "{case}");
        assert_eq!(fixture.ds_queries(), 1, "{case}");
        assert_eq!(fixture.material(&com.zone).await, pushed, "{case}");
    }
}

/// Material the pool itself gave says nothing against a DS pushed since.
#[tokio::test]
async fn distrusting_pulled_material_keeps_a_ds_pushed_later() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    let pulled = fixture.material(&com.zone).await.unwrap();
    fixture.push_ds(&root, &com, &com);

    assert!(!fixture.source.distrust(&[consulted_zone(&pulled)]));

    assert!(fixture.pushed.ds_for(&com.zone).is_some());
}

/// An upstream that does not answer says nothing against the DS, and asking it for the DS as
/// well would hold every validation waiting for the zone through a second timeout.
#[tokio::test]
async fn a_pushed_ds_outlives_a_dnskey_query_that_got_no_reply() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let fixture = Fixture::boot(ZoneScript::new().silent(), &root).await;
    fixture.push_ds(&root, &com, &com);

    let material = fixture.material(&com.zone).await;

    let unavailable = Err(ChainSourceError::Unavailable(com.zone.clone()));
    assert_eq!(material, unavailable);
    assert!(fixture.pushed.ds_for(&com.zone).is_some());
    let mut asked = fixture.asked();
    asked.dedup();
    assert_eq!(asked, [("com.".to_string(), RecordType::DNSKEY)]);
}

/// A DS forged for an unsigned zone has no DNSKEY to go with it. It must not keep the zone
/// unavailable for as long as it is held: the parent's signed denial decides.
#[tokio::test]
async fn a_pushed_ds_without_a_dnskey_gives_way_to_the_parents_denial() {
    let root = zone_key(".");
    let insecure = zone_key("insecure.");
    let proof = root.signed(vec![nsec(
        &insecure.zone,
        &name("zzz."),
        &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
    )]);
    let script = ZoneScript::new()
        .origin(".", 300)
        .denial("insecure.", RecordType::DS, proof);
    let fixture = Fixture::boot(script, &root).await;
    fixture.push_ds(&root, &insecure, &insecure);

    let material = fixture.material(&insecure.zone).await.unwrap().material;

    assert!(matches!(material.delegation, Delegation::Unsigned { .. }));
    assert_eq!(fixture.pushed.ds_for(&insecure.zone), None);
}

/// Material with a zero TTL is never held; the pushed DS it was built on must still give way.
#[tokio::test]
async fn a_distrusted_pushed_ds_is_dropped_even_when_its_material_was_not_held() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let mut dnskey = dnskey_answer(&com);
    for record in &mut dnskey {
        record.ttl = Ttl::from_secs(0);
    }
    let script = ZoneScript::new().answer("com.", RecordType::DNSKEY, dnskey);
    let fixture = Fixture::boot(script, &root).await;
    fixture.push_ds(&root, &com, &zone_key("com."));
    let unheld = fixture.material(&com.zone).await.unwrap();

    assert!(fixture.source.distrust(&[consulted_zone(&unheld)]));

    assert_eq!(fixture.pushed.ds_for(&com.zone), None);
}
