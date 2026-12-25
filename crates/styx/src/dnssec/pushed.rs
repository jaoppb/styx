//! The push half of the validator's chain source (Phase 06, 6d.2): the DS RRsets the
//! recursor's DO=1 descent already received in its referrals (RFC 4035 §3.1.4), kept so the
//! pull half need not ask for them again.
//!
//! Pushed material is a shortcut around a fetch, not around provenance: a referral is kept
//! only for a child strictly below the zone that gave it, and only the DS records owned by
//! that child and the RRSIGs over them signed by that parent zone. The validator still
//! authenticates every record against the parent's keys before relying on it.

use std::sync::Arc;
use std::time::Instant;

use styx_core::Clock;
use styx_dnssec::SignedRrset;
use styx_proto::{Name, RData, RecordType};
use styx_recursion::domain::chain_material::{ChainMaterial, SignedReferral};
use styx_recursion::domain::ports::ChainMaterialSink;
use styx_resolution::HeapBytes;

use crate::dnssec::expiring_map::{ExpiringMap, MapBounds, Weighed};
use crate::dnssec::lifetime::SignedLifetime;
use crate::dnssec::material_size::MAX_MATERIAL;
use crate::dnssec::signed_rrset::signed_rrset;

/// How much is kept at once, which a referral stream an attacker steers cannot exceed. A DS
/// RRset and its signature take about 500 octets.
const BOUNDS: MapBounds = MapBounds {
    zones: 4096,
    octets: HeapBytes::new(2 * 1024 * 1024),
};

/// A DS RRset a recursor pushed, and until when it may be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedDs {
    /// The DS RRset and the parent's signatures over it.
    pub rrset: SignedRrset,
    /// The end of its lifetime, which counts from the push: the TTLs in `rrset` are those it
    /// was pushed with.
    pub expires_at: Instant,
}

/// DS RRsets pushed by recursor descents, keyed by the delegated zone.
#[derive(Debug)]
pub struct PushedReferrals<C> {
    clock: Arc<C>,
    zones: ExpiringMap<SignedRrset, C>,
}

impl<C: Clock> PushedReferrals<C> {
    /// An empty store reading time from `clock`.
    #[must_use]
    pub fn new(clock: Arc<C>) -> Self {
        Self {
            zones: ExpiringMap::new(Arc::clone(&clock), BOUNDS),
            clock,
        }
    }

    /// The signed DS RRset last pushed for `zone`, while it lasts: no longer than its TTLs,
    /// its original TTL and its signatures allow (RFC 4035 §5.3.3), nor than the bound on
    /// all chain material.
    #[must_use]
    pub fn ds_for(&self, zone: &Name) -> Option<PushedDs> {
        self.zones.get(zone).map(|held| PushedDs {
            rrset: (*held.value).clone(),
            expires_at: held.expires_at,
        })
    }

    /// Whether `ds` is still what is held for `zone`, neither dropped nor replaced by another.
    #[must_use]
    pub fn holds(&self, zone: &Name, ds: &SignedRrset) -> bool {
        self.zones.peek(zone).is_some_and(|held| *held == *ds)
    }

    /// Drops the DS RRset pushed for `zone`, so that the pool is asked for it instead.
    /// Returns whether there was one.
    pub fn forget(&self, zone: &Name) -> bool {
        self.zones.remove(zone)
    }
}

impl<C: Clock> ChainMaterialSink for PushedReferrals<C> {
    fn push(&self, material: ChainMaterial) {
        let now = self.clock.now_utc();
        for referral in material.referrals() {
            // A referral to an unsigned zone carries no DS, which is nothing to report.
            if referral.ds_records.is_empty() {
                continue;
            }
            let zone = &referral.child_zone;
            let Some(ds) = in_bailiwick(referral) else {
                tracing::debug!(%zone, "pushed DS dropped: not signed by the referring parent");
                continue;
            };
            let octets = ds.octets();
            if octets > MAX_MATERIAL {
                tracing::debug!(%zone, %octets, "pushed DS dropped: too large");
                continue;
            }
            let lifetime =
                SignedLifetime::of(ds.records.iter().chain(&ds.signatures), now).shortest();
            if lifetime.is_zero() {
                tracing::debug!(%zone, "pushed DS dropped: expired, or a TTL of 0");
                continue;
            }
            self.zones.insert(zone, ds, lifetime);
        }
    }
}

/// Where one recursor pushes its referrals.
///
/// The validator has one root of trust, so it can only use referrals from descents that
/// start at the same root servers. When recursors are given different root hints, nothing
/// says which of them see the public root: none of their referrals is kept, and the
/// validator asks the pool for every DS.
#[derive(Debug)]
pub enum ReferralSink<C> {
    /// Every recursor starts from the same root hints.
    Kept(Arc<PushedReferrals<C>>),
    /// Recursors start from different root hints.
    Discarded,
}

impl<C: Clock> ChainMaterialSink for ReferralSink<C> {
    fn push(&self, material: ChainMaterial) {
        match self {
            Self::Kept(store) => store.push(material),
            Self::Discarded => {}
        }
    }
}

/// The referral's DS RRset, when it is the parent zone's to give: a child strictly below
/// the parent, DS records owned by the child, and at least one RRSIG over them by the parent.
fn in_bailiwick(referral: &SignedReferral) -> Option<SignedRrset> {
    let SignedReferral {
        parent_zone,
        child_zone,
        ds_records,
    } = referral;
    if !child_zone.is_subdomain_of(parent_zone) || child_zone.eq_ignore_case(parent_zone) {
        return None;
    }
    let mut ds = signed_rrset(ds_records, child_zone, RecordType::DS);
    ds.signatures.retain(|record| {
        matches!(&record.rdata, RData::Rrsig(signature)
            if signature.signer_name().eq_ignore_case(parent_zone))
    });
    if ds.records.is_empty() || ds.signatures.is_empty() {
        return None;
    }
    Some(ds)
}

#[cfg(test)]
#[path = "pushed_tests.rs"]
mod tests;
