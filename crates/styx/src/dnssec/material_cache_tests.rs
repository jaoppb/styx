use std::sync::Arc;
use std::time::Duration;

use styx_core::test_util::TestClock;
use styx_dnssec::{ChainSourceError, Delegation, SignedRrset, ZoneCutMaterial};
use styx_proto::{Name, ResourceRecord, Ttl};

use super::{DsOrigin, MaterialCache, SourcedMaterial, MAX_CUTS, MAX_DEAD_ENDS};
use crate::dnssec::test_zone::{clock, name, ZoneKey};

const SECOND: Duration = Duration::from_secs(1);

fn cache() -> (Arc<TestClock>, MaterialCache<TestClock>) {
    let clock = Arc::new(clock());
    (Arc::clone(&clock), MaterialCache::new(clock))
}

fn pulled(zone: &Name, delegation: Delegation) -> SourcedMaterial {
    SourcedMaterial {
        material: ZoneCutMaterial::new(zone.clone(), delegation),
        ds_origin: DsOrigin::Pulled,
    }
}

/// The apex material of a fresh `com.`, every record with TTL `ttl`.
fn apex(ttl: u32) -> SourcedMaterial {
    let com = ZoneKey::generate("com.");
    let mut records: Vec<ResourceRecord> = com.dnskey_rrset();
    for record in &mut records {
        record.ttl = Ttl::from_secs(ttl);
    }
    let signatures = records.split_off(1);
    let dnskey = SignedRrset::new(records, signatures);
    pulled(com.zone(), Delegation::Apex { dnskey })
}

fn assert_lasts(clock: &TestClock, cache: &MaterialCache<TestClock>, zone: &Name, lasts: Duration) {
    clock.advance(lasts.checked_sub(SECOND).unwrap());
    assert!(cache.get(zone).is_some(), "gone before {lasts:?}");
    clock.advance(SECOND);
    assert!(cache.get(zone).is_none(), "still held after {lasts:?}");
}

#[test]
fn a_cut_lasts_its_shortest_ttl() {
    let (clock, cache) = cache();
    cache.keep(apex(120));
    assert_lasts(&clock, &cache, &name("com."), Duration::from_secs(120));
}

/// The fixture signs with an original TTL of 300 s: no wire TTL stretches past it.
#[test]
fn a_huge_wire_ttl_does_not_outlast_the_signed_original_ttl() {
    let (clock, cache) = cache();
    cache.keep(apex(u32::MAX));
    assert_lasts(&clock, &cache, &name("com."), Duration::from_secs(300));
}

/// A broken zone must not be fetched again for every query, nor stay broken for its TTL.
#[test]
fn material_whose_signature_has_expired_is_kept_briefly() {
    let (clock, cache) = cache();
    clock.advance(Duration::from_secs(4000));
    cache.keep(apex(300));
    assert_lasts(&clock, &cache, &name("com."), Duration::from_secs(60));
}

/// Repeated Bogus verdicts must not keep pushing the expiry back.
#[test]
fn distrusted_material_is_gone_within_a_minute_however_often_it_is_distrusted() {
    let (clock, cache) = cache();
    let com = name("com.");
    cache.keep(apex(300));

    assert_eq!(cache.distrust(&com), Some(DsOrigin::Pulled));
    clock.advance(Duration::from_secs(30));
    assert_eq!(cache.distrust(&com), Some(DsOrigin::Pulled));

    assert_lasts(&clock, &cache, &com, Duration::from_secs(30));
}

#[test]
fn distrusted_material_built_on_a_pushed_ds_is_dropped_at_once() {
    let (_, cache) = cache();
    let com = name("com.");
    cache.keep(SourcedMaterial {
        ds_origin: DsOrigin::Pushed,
        ..apex(300)
    });

    assert_eq!(cache.distrust(&com), Some(DsOrigin::Pushed));

    assert_eq!(cache.get(&com), None);
    assert_eq!(cache.distrust(&com), None);
}

#[test]
fn a_name_that_is_not_a_cut_lasts_a_minute_and_a_failure_five_seconds() {
    let (clock, cache) = cache();
    let www = name("www.com.");
    cache.keep(pulled(&www, Delegation::NotACut));
    assert_lasts(&clock, &cache, &www, Duration::from_secs(60));

    let error = ChainSourceError::Unavailable(www.clone());
    cache.keep_failure(&www, error.clone());
    assert_eq!(cache.get(&www), Some(Err(error)));
    assert_lasts(&clock, &cache, &www, Duration::from_secs(5));
}

/// Deep random names under a signed zone must not stop the root and the TLDs being kept.
#[test]
fn names_that_are_no_cut_never_push_out_a_zone_cut() {
    let (_, cache) = cache();
    cache.keep(apex(300));

    for index in 0..=MAX_CUTS.max(MAX_DEAD_ENDS) {
        let random = name(&format!("n{index}.com."));
        cache.keep(pulled(&random, Delegation::NotACut));
    }

    assert!(cache.get(&name("com.")).is_some());
    assert!(cache.get(&name("n0.com.")).is_none());
}
