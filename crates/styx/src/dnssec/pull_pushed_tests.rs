//! What the chain source does with a DS RRset a recursor pushed: when it saves a query, and
//! when it gives way to the pool's.

use std::time::Duration;

use styx_dnssec::{ChainSource, ChainSourceError, Delegation};
use styx_proto::{DsRdata, Name, RData, RecordType, Ttl};
use styx_testkit::ZoneScript;

use super::{delegation_script, Fixture};
use crate::dnssec::material_size::MAX_MATERIAL;
use crate::dnssec::test_log;
use crate::dnssec::test_support::{push_referral, referral};
use crate::dnssec::test_zone::{name, nsec, ZoneKey};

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

/// A DS the parent withdrew must not go on vouching for the zone because it was first used
/// just before its TTL ran out.
#[tokio::test]
async fn a_pushed_ds_used_just_before_it_expires_is_not_kept_past_its_expiry() {
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    fixture.push_ds(&root, &com, &com);
    let asked_for_ds = || {
        let ds_query = ("com.".to_string(), RecordType::DS);
        fixture.asked().contains(&ds_query)
    };

    fixture.clock.advance(Duration::from_secs(299));
    assert!(fixture.source.material_for(com.zone()).await.is_ok());
    assert!(!asked_for_ds());
    fixture.clock.advance(Duration::from_secs(1));
    assert!(fixture.source.material_for(com.zone()).await.is_ok());

    assert!(asked_for_ds());
}

/// A pushed DS is not authenticated. One that leaves no room for the genuine DNSKEY must not
/// make its zone unavailable for as long as it is held.
#[tokio::test]
async fn a_pushed_ds_that_leaves_no_room_for_the_dnskey_gives_way_to_the_pools() {
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.").padded(MAX_MATERIAL.get().div_euclid(2));
    let fixture = Fixture::boot(delegation_script(&root, &com).truncate_udp(), &root).await;
    let mut oversized = referral(&root, &com, &com);
    let digest = vec![0; MAX_MATERIAL.get().div_euclid(2)];
    for record in &mut oversized.ds_records {
        if matches!(record.rdata, RData::Ds(_)) {
            record.rdata = RData::Ds(DsRdata::new(1, 15, 2, digest.clone()));
        }
    }
    push_referral(&fixture.pushed, oversized);
    assert!(fixture.pushed.ds_for(com.zone()).is_some());

    let pulled = fixture.source.material_for(com.zone()).await.unwrap();

    let Delegation::Signed { ds, .. } = pulled.delegation else {
        panic!("expected a signed delegation, got {:?}", pulled.delegation);
    };
    assert_eq!(ds.records, vec![com.ds_record()]);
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

/// Material the pool itself gave says nothing against a DS pushed since.
#[tokio::test]
async fn distrusting_pulled_material_keeps_a_ds_pushed_later() {
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.");
    let fixture = Fixture::boot(delegation_script(&root, &com), &root).await;
    assert!(fixture.source.material_for(com.zone()).await.is_ok());
    fixture.push_ds(&root, &com, &com);

    assert!(!fixture.source.distrust(&[com.zone().clone()]));

    assert!(fixture.pushed.ds_for(com.zone()).is_some());
}

/// An upstream that does not answer says nothing against the DS, and asking it for the DS as
/// well would hold every validation waiting for the zone through a second timeout.
#[tokio::test]
async fn a_pushed_ds_outlives_a_dnskey_query_that_got_no_reply() {
    let root = ZoneKey::generate(".");
    let com = ZoneKey::generate("com.");
    let fixture = Fixture::boot(ZoneScript::new().silent(), &root).await;
    fixture.push_ds(&root, &com, &com);

    let material = fixture.source.material_for(com.zone()).await;

    let unavailable = Err(ChainSourceError::Unavailable(com.zone().clone()));
    assert_eq!(material, unavailable);
    assert!(fixture.pushed.ds_for(com.zone()).is_some());
    let mut asked = fixture.asked();
    asked.dedup();
    assert_eq!(asked, [("com.".to_string(), RecordType::DNSKEY)]);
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
        record.ttl = Ttl::from_secs(0);
    }
    let script = ZoneScript::new().answer("com.", RecordType::DNSKEY, dnskey);
    let fixture = Fixture::boot(script, &root).await;
    fixture.push_ds(&root, &com, &ZoneKey::generate("com."));
    assert!(fixture.source.material_for(com.zone()).await.is_ok());

    assert!(fixture.source.distrust(&[com.zone().clone()]));

    assert_eq!(fixture.pushed.ds_for(com.zone()), None);
}
