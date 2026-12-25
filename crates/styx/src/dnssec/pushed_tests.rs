use std::sync::Arc;
use std::time::Duration;

use styx_core::test_util::TestClock;
use styx_proto::{DsRdata, Name, RData, ResourceRecord, RrsigRdata, Ttl};
use styx_recursion::domain::chain_material::SignedReferral;

use super::{PushedReferrals, BOUNDS};
use crate::dnssec::material_size::MAX_MATERIAL;
use crate::dnssec::test_log;
use crate::dnssec::test_support::{push_referral as push, referral as referral_with_ds};
use crate::dnssec::test_zone::{self, name, zone_key, ZoneKey, INCEPTION};

fn referral(parent: &ZoneKey, child: &ZoneKey) -> SignedReferral {
    referral_with_ds(parent, child, child)
}

fn store() -> (Arc<TestClock>, PushedReferrals<TestClock>) {
    let clock = Arc::new(test_zone::clock());
    (Arc::clone(&clock), PushedReferrals::new(clock))
}

#[test]
fn a_parent_signed_ds_rrset_is_kept_for_its_child() {
    let (_, store) = store();
    let com = zone_key("com.");
    let example = zone_key("example.com.");

    push(&store, referral(&com, &example));

    let ds = store.ds_for(&name("EXAMPLE.com.")).expect("pushed DS");
    assert_eq!(ds.rrset.records, vec![example.ds_record()]);
    assert_eq!(ds.rrset.signatures.len(), 1);
}

#[test]
fn a_child_not_below_the_referring_zone_is_dropped() {
    let (_, store) = store();
    let org = zone_key("org.");
    let example = zone_key("example.com.");

    push(&store, referral(&org, &example));

    assert_eq!(store.ds_for(&example.zone), None);
}

/// Descents push the same DS over and over, which must not pass for a change of DS.
#[test]
fn a_ds_is_held_until_another_is_pushed_or_it_is_dropped() {
    let (_, store) = store();
    let com = zone_key("com.");
    let example = zone_key("example.com.");
    push(&store, referral(&com, &example));
    let pushed = store.ds_for(&example.zone).expect("pushed DS").rrset;

    push(&store, referral(&com, &example));
    assert!(store.holds(&example.zone, &pushed));

    push(
        &store,
        referral_with_ds(&com, &example, &zone_key("example.com.")),
    );
    assert!(!store.holds(&example.zone, &pushed));

    push(&store, referral(&com, &example));
    store.forget(&example.zone);
    assert!(!store.holds(&example.zone, &pushed));
}

/// A server for `com.` cannot vouch for `example.com.`'s DS with another zone's signature,
/// nor slip in a DS record owned by some other name.
#[test]
fn records_outside_the_parent_and_child_are_dropped() {
    let (_, store) = store();
    let com = zone_key("com.");
    let other = zone_key("other.com.");
    let example = zone_key("example.com.");

    push(
        &store,
        SignedReferral {
            parent_zone: com.zone.clone(),
            child_zone: example.zone.clone(),
            ds_records: other.signed(vec![example.ds_record()]),
        },
    );
    push(
        &store,
        SignedReferral {
            parent_zone: com.zone.clone(),
            child_zone: example.zone.clone(),
            ds_records: com.signed(vec![other.ds_record()]),
        },
    );

    assert_eq!(store.ds_for(&example.zone), None);
}

/// A zone cannot vouch for itself.
#[test]
fn a_referral_from_a_zone_to_itself_is_dropped() {
    let (_, store) = store();
    let com = zone_key("com.");

    push(&store, referral(&com, &com));

    assert_eq!(store.ds_for(&com.zone), None);
}

/// Without this the DS would be kept unsigned, for the validator to find Bogus. The operator
/// must be able to see why the pool is asked for a DS the recursor has just received.
#[test]
fn a_ds_rrset_without_a_signature_over_it_is_dropped_and_logged() {
    test_log::install();
    let (_, store) = store();
    let com = zone_key("com.");
    let example = zone_key("example.com.");
    let other_type = com.sign(&[test_zone::a_record(&example.zone, 7)]);
    let mut unsigned = referral(&com, &example);
    unsigned.ds_records = vec![example.ds_record(), other_type];

    push(&store, unsigned);

    assert_eq!(store.ds_for(&example.zone), None);
    let logged = test_log::logged_at_debug();
    assert!(logged.contains("pushed DS dropped"), "{logged}");
    assert!(logged.contains("zone=example.com."), "{logged}");
}

/// Most referrals are to unsigned zones: an event for each would bury the rejections.
#[test]
fn a_referral_without_a_ds_is_not_logged_as_dropped() {
    test_log::install();
    let (_, store) = store();
    let com = zone_key("com.");
    let mut insecure = referral(&com, &zone_key("example.com."));
    insecure.ds_records.clear();

    push(&store, insecure);

    assert!(!test_log::logged_at_debug().contains("pushed DS dropped"));
}

#[test]
fn a_pushed_ds_rrset_lasts_its_ttl() {
    let (clock, store) = store();
    let root = zone_key(".");
    let com = zone_key("com.");
    push(&store, referral(&root, &com));

    clock.advance(Duration::from_secs(299));
    assert!(store.ds_for(&Name::root()).is_none());
    assert!(store.ds_for(&com.zone).is_some());
    clock.advance(Duration::from_secs(1));
    assert!(store.ds_for(&com.zone).is_none());
}

/// The TTL on the wire is not signed: RFC 4035 §5.3.3 bounds it by the original TTL, 300 s
/// in the fixture.
#[test]
fn a_huge_wire_ttl_does_not_keep_a_pushed_ds_past_its_original_ttl() {
    let (clock, store) = store();
    let root = zone_key(".");
    let com = zone_key("com.");
    let mut huge = referral(&root, &com);
    for record in &mut huge.ds_records {
        record.ttl = Ttl::from_secs(u32::MAX);
    }
    push(&store, huge);

    clock.advance(Duration::from_secs(299));
    assert!(store.ds_for(&com.zone).is_some());
    clock.advance(Duration::from_secs(1));
    assert!(store.ds_for(&com.zone).is_none());
}

#[test]
fn a_ds_rrset_whose_signature_has_expired_is_dropped_and_logged() {
    test_log::install();
    let (clock, store) = store();
    let com = zone_key("com.");
    clock.advance(Duration::from_secs(4000));

    push(&store, referral(&zone_key("."), &com));

    assert_eq!(store.ds_for(&com.zone), None);
    assert!(test_log::logged_at_debug().contains("pushed DS dropped: expired"));
}

/// A push that is of no use says nothing against the DS the parent signed before it.
#[test]
fn a_ds_rrset_already_held_outlives_an_expired_or_zero_ttl_push() {
    let root = zone_key(".");
    let com = zone_key("com.");
    let useless = |edit: fn(&mut ResourceRecord)| {
        let mut later = referral_with_ds(&root, &com, &zone_key("com."));
        later.ds_records.iter_mut().for_each(edit);
        later
    };
    let zero_ttl = useless(|record| record.ttl = Ttl::ZERO);
    let expired = useless(|record| {
        if let RData::Rrsig(signature) = &record.rdata {
            record.rdata = RData::Rrsig(expired_at_inception(signature));
        }
    });

    for later in [zero_ttl, expired] {
        let (_, store) = store();
        push(&store, referral(&root, &com));

        push(&store, later);

        let ds = store.ds_for(&com.zone).expect("the DS pushed first");
        assert_eq!(ds.rrset.records, vec![com.ds_record()]);
    }
}

fn expired_at_inception(signature: &RrsigRdata) -> RrsigRdata {
    RrsigRdata::new(
        signature.type_covered(),
        signature.algorithm(),
        signature.labels(),
        signature.original_ttl(),
        INCEPTION,
        INCEPTION,
        signature.key_tag(),
        signature.signer_name().clone(),
        signature.signature().to_vec(),
    )
}

/// Whoever runs the parent zone chooses how large its DS RRset is.
#[test]
fn an_oversized_ds_rrset_is_not_kept() {
    let (_, store) = store();
    let com = zone_key("com.");
    let mut oversized = referral(&zone_key("."), &com);
    let digest = vec![0; MAX_MATERIAL.get()];
    for record in &mut oversized.ds_records {
        if let RData::Ds(ds) = &record.rdata {
            record.rdata = RData::Ds(DsRdata::new(ds.key_tag(), 15, 2, digest.clone()));
        }
    }

    push(&store, oversized);

    assert_eq!(store.ds_for(&com.zone), None);
}

/// A referral stream an attacker steers evicts the zones nobody validates, not the one in
/// use, and a zone already held is refreshed even when the store is full.
#[test]
fn a_full_store_keeps_the_zones_in_use_and_still_refreshes_them() {
    let (clock, store) = store();
    let root = zone_key(".");
    let com = zone_key("com.");
    let template = referral(&root, &com);
    let under = |child: Name| {
        let mut referral = template.clone();
        for record in &mut referral.ds_records {
            record.owner = child.clone();
        }
        referral.child_zone = child;
        referral
    };
    push(&store, template.clone());
    for index in 1..BOUNDS.zones {
        push(&store, under(name(&format!("n{index}."))));
    }
    assert!(store.ds_for(&com.zone).is_some());

    push(&store, under(name("one-more.")));
    assert!(store.ds_for(&name("n1.")).is_none());
    assert!(store.ds_for(&name("n2.")).is_some());

    clock.advance(Duration::from_secs(200));
    push(&store, template.clone());
    clock.advance(Duration::from_secs(200));
    assert!(store.ds_for(&com.zone).is_some());
    assert!(store.ds_for(&name("one-more.")).is_none());
}
