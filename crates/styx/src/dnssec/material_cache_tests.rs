use std::sync::Arc;
use std::time::Duration;

use styx_core::test_util::TestClock;
use styx_core::Clock;
use styx_dnssec::{ChainSourceError, Delegation, DenialProof, SignedRrset};
use styx_proto::{Name, RData, RecordType, ResourceRecord, RrsigRdata, Ttl};

use super::{
    AcceptedDs, DsOrigin, Fetched, MaterialCache, SourcedMaterial, DEAD_ENDS, SIGNED_CUTS,
    UNSIGNED_CUTS,
};
use crate::dnssec::material_size::MAX_MATERIAL;
use crate::dnssec::test_zone::{
    clock, dnskey_answer, name, nsec, record, zone_key, EXPIRATION, INCEPTION,
};

const SECOND: Duration = Duration::from_secs(1);

fn cache() -> (Arc<TestClock>, MaterialCache<TestClock>) {
    let clock = Arc::new(clock());
    (Arc::clone(&clock), MaterialCache::new(clock))
}

/// The origin of a pushed DS that has `left` to live.
fn pushed_for(clock: &TestClock, left: Duration) -> DsOrigin {
    let expires_at = clock.now_monotonic().checked_add(left).unwrap();
    DsOrigin::Pushed { expires_at }
}

/// The apex material of a fresh `com.`, every record with TTL `ttl`.
fn apex(ttl: u32) -> SourcedMaterial {
    let com = zone_key("com.");
    let dnskey = with_ttl(dnskey_answer(&com), ttl);
    SourcedMaterial::pulled(&com.zone, Delegation::Apex { dnskey })
}

/// What `cache` gives a first validation for `zone`.
fn held(cache: &MaterialCache<TestClock>, zone: &Name) -> Option<Fetched> {
    cache.get(zone, AcceptedDs::PushedOrPulled)
}

fn assert_lasts(clock: &TestClock, cache: &MaterialCache<TestClock>, zone: &Name, lasts: Duration) {
    clock.advance(lasts.checked_sub(SECOND).unwrap());
    assert!(held(cache, zone).is_some(), "gone before {lasts:?}");
    clock.advance(SECOND);
    assert!(held(cache, zone).is_none(), "still held after {lasts:?}");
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

    cache.distrust(&com, DsOrigin::Pulled);
    clock.advance(Duration::from_secs(30));
    cache.distrust(&com, DsOrigin::Pulled);

    assert_lasts(&clock, &cache, &com, Duration::from_secs(30));
}

#[test]
fn distrusted_material_built_on_a_pushed_ds_is_dropped_at_once() {
    let (clock, cache) = cache();
    let com = name("com.");
    let pushed = pushed_for(&clock, Duration::from_secs(300));
    cache.keep(SourcedMaterial {
        ds_origin: pushed,
        ..signed_delegation(300, 300)
    });

    cache.distrust(&com, pushed);

    assert_eq!(held(&cache, &com), None);
}

/// Several validations may use one zone's material and end Bogus after another has replaced
/// it. Their verdict says nothing about the new material.
#[test]
fn distrust_leaves_alone_material_from_another_origin_than_the_distrusted_one() {
    let (clock, cache) = cache();
    let com = name("com.");
    let pushed = pushed_for(&clock, Duration::from_secs(300));

    cache.keep(signed_delegation(300, 300));
    cache.distrust(&com, pushed);
    assert_lasts(&clock, &cache, &com, Duration::from_secs(300));

    let pushed = pushed_for(&clock, Duration::from_secs(300));
    cache.keep(SourcedMaterial {
        ds_origin: pushed,
        ..signed_delegation(300, 300)
    });
    cache.distrust(&com, DsOrigin::Pulled);
    assert_lasts(&clock, &cache, &com, Duration::from_secs(300));
}

#[test]
fn a_name_that_is_not_a_cut_lasts_a_minute_and_a_failure_five_seconds() {
    let (clock, cache) = cache();
    let www = name("www.com.");
    cache.keep(SourcedMaterial::pulled(&www, Delegation::NotACut));
    assert_lasts(&clock, &cache, &www, Duration::from_secs(60));

    let error = ChainSourceError::Unavailable(www.clone());
    cache.keep_failure(&www, error.clone());
    assert_eq!(held(&cache, &www), Some(Err(error)));
    assert_lasts(&clock, &cache, &www, Duration::from_secs(5));
}

/// Deep random names under a signed zone must not stop the root and the TLDs being kept.
#[test]
fn names_that_are_no_cut_never_push_out_a_zone_cut() {
    let (_, cache) = cache();
    cache.keep(apex(300));

    for index in 0..=SIGNED_CUTS.zones.max(DEAD_ENDS.zones) {
        let random = name(&format!("n{index}.com."));
        cache.keep(SourcedMaterial::pulled(&random, Delegation::NotACut));
    }

    assert!(held(&cache, &name("com.")).is_some());
    assert!(held(&cache, &name("n0.com.")).is_none());
}

/// Nor must the names an opt-out parent "proves" unsigned, which need not exist.
#[test]
fn unsigned_delegations_never_push_out_a_signed_cut() {
    let (_, cache) = cache();
    cache.keep(apex(300));
    let proof = unsigned_delegation(300).material.delegation;

    for index in 0..=SIGNED_CUTS.zones.max(UNSIGNED_CUTS.zones) {
        cache.keep(SourcedMaterial::pulled(
            &name(&format!("n{index}.com.")),
            proof.clone(),
        ));
    }

    assert!(held(&cache, &name("com.")).is_some());
    assert!(held(&cache, &name("n0.com.")).is_none());
}

/// Zones may be signed validly and still be built to fill memory: the octets are bounded too.
#[test]
fn large_material_is_evicted_long_before_the_zones_run_out() {
    let (_, cache) = cache();
    let padding = MAX_MATERIAL.get().div_euclid(2);
    let key = zone_key("com.").padded(padding);
    let dnskey = with_ttl(dnskey_answer(&key), 300);
    let fitting = SIGNED_CUTS.octets.get().div_euclid(padding);
    assert!(fitting < SIGNED_CUTS.zones);

    for index in 0..=fitting {
        let zone = name(&format!("n{index}.com."));
        let dnskey = dnskey.clone();
        cache.keep(SourcedMaterial::pulled(&zone, Delegation::Apex { dnskey }));
    }

    assert!(held(&cache, &name("n0.com.")).is_none());
    assert!(held(&cache, &name(&format!("n{fitting}.com."))).is_some());
}

/// The proofs of unsigned delegations have an octet budget of their own.
#[test]
fn large_unsigned_proofs_are_evicted_long_before_the_zones_run_out() {
    let (_, cache) = cache();
    let padding = MAX_MATERIAL.get().div_euclid(2);
    let mut delegation = unsigned_delegation(300).material.delegation;
    if let Delegation::Unsigned { signatures, .. } = &mut delegation {
        signatures.push(padded_signature(padding));
    }
    let fitting = UNSIGNED_CUTS.octets.get().div_euclid(padding);
    assert!(fitting < UNSIGNED_CUTS.zones);

    for index in 0..=fitting {
        let zone = name(&format!("n{index}.com."));
        cache.keep(SourcedMaterial::pulled(&zone, delegation.clone()));
    }

    assert!(held(&cache, &name("n0.com.")).is_none());
    assert!(held(&cache, &name(&format!("n{fitting}.com."))).is_some());
}

/// An RRSIG with `octets` of signature, valid as long as the fixture's.
fn padded_signature(octets: usize) -> ResourceRecord {
    let signature = RrsigRdata::new(
        RecordType::NSEC,
        15,
        1,
        300,
        EXPIRATION,
        INCEPTION,
        1,
        Name::root(),
        vec![0; octets],
    );
    record(&name("insecure."), RData::Rrsig(signature))
}

/// A refuted proof of an unsigned delegation is asked for again as soon as a refuted key.
#[test]
fn a_distrusted_unsigned_delegation_is_gone_within_a_minute() {
    let (clock, cache) = cache();
    let insecure = name("insecure.");
    cache.keep(unsigned_delegation(300));

    cache.distrust(&insecure, DsOrigin::Pulled);

    assert_lasts(&clock, &cache, &insecure, Duration::from_secs(60));
}

fn with_ttl(mut records: Vec<ResourceRecord>, ttl: u32) -> SignedRrset {
    for record in &mut records {
        record.ttl = Ttl::from_secs(ttl);
    }
    let signatures = records.split_off(1);
    SignedRrset::new(records, signatures)
}

fn signed_delegation(ds_ttl: u32, dnskey_ttl: u32) -> SourcedMaterial {
    let root = zone_key(".");
    let com = zone_key("com.");
    let ds = with_ttl(root.signed(vec![com.ds_record()]), ds_ttl);
    let dnskey = with_ttl(dnskey_answer(&com), dnskey_ttl);
    SourcedMaterial::pulled(&com.zone, Delegation::Signed { ds, dnskey })
}

/// The proof that `insecure.` is unsigned: an NSEC of TTL `nsec_ttl` under an RRSIG of TTL 300.
fn unsigned_delegation(nsec_ttl: u32) -> SourcedMaterial {
    let root = zone_key(".");
    let insecure = name("insecure.");
    let mut proof = root.signed(vec![nsec(
        &insecure,
        &name("zzz."),
        &[RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
    )]);
    let signatures = proof.split_off(1);
    for record in &mut proof {
        record.ttl = Ttl::from_secs(nsec_ttl);
    }
    let refs: Vec<&ResourceRecord> = proof.iter().collect();
    let ds_denial = DenialProof::from_records(&refs).unwrap();
    SourcedMaterial::pulled(
        &insecure,
        Delegation::Unsigned {
            ds_denial,
            signatures,
        },
    )
}

#[test]
fn a_signed_delegation_lasts_the_shorter_of_its_ds_and_dnskey_ttls() {
    let (clock, store) = cache();
    store.keep(signed_delegation(90, 240));
    assert_lasts(&clock, &store, &name("com."), Duration::from_secs(90));

    let (clock, store) = cache();
    store.keep(signed_delegation(240, 80));
    assert_lasts(&clock, &store, &name("com."), Duration::from_secs(80));
}

/// The records keep the TTLs they were pushed with, whatever is left of them.
#[test]
fn a_delegation_built_on_a_pushed_ds_lasts_no_longer_than_that_ds() {
    for (ds_left, lasts) in [(10, 10), (300, 240)] {
        let (clock, store) = cache();
        store.keep(SourcedMaterial {
            ds_origin: pushed_for(&clock, Duration::from_secs(ds_left)),
            ..signed_delegation(300, 240)
        });
        assert_lasts(&clock, &store, &name("com."), Duration::from_secs(lasts));
    }
}

#[test]
fn an_unsigned_delegation_lasts_the_shorter_of_its_nsec_ttl_and_signature_expiry() {
    // At fixture NOW, the signature has 3500 s left, so NSEC TTL (100 s) bounds it.
    let (clock, store) = cache();
    store.keep(unsigned_delegation(100));
    assert_lasts(&clock, &store, &name("insecure."), Duration::from_secs(100));

    // Advance until only 120 s remain on the signature, shorter than NSEC TTL (300 s).
    let (clock, store) = cache();
    clock.advance(Duration::from_secs(3380));
    store.keep(unsigned_delegation(300));
    assert_lasts(&clock, &store, &name("insecure."), Duration::from_secs(120));
}

#[test]
fn an_unsigned_delegation_with_an_expired_signature_gets_the_sixty_second_floor() {
    let (clock, cache) = cache();
    clock.advance(Duration::from_secs(4000));
    cache.keep(unsigned_delegation(300));
    assert_lasts(&clock, &cache, &name("insecure."), Duration::from_secs(60));
}

#[test]
fn distrust_shortens_not_a_cut_entries_in_dead_ends_to_failure_lifetime() {
    let (clock, store) = cache();
    let zone = name("www.com.");
    store.keep(SourcedMaterial::pulled(&zone, Delegation::NotACut));
    assert!(held(&store, &zone).is_some());

    store.distrust(&zone, DsOrigin::Pulled);
    assert_lasts(&clock, &store, &zone, Duration::from_secs(5));
}
