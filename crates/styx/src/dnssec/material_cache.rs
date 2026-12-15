//! Chain material fetched for one validation, kept for the next ones.
//!
//! Without it every validated cache miss would ask the pool for the DS and DNSKEY RRsets of
//! every zone cut from the root down, a handful of round trips before the answer leaves.
//!
//! Material is kept before the validator has authenticated it, since only the validator can.
//! Two bounds keep a forged, stale or broken reply from doing lasting harm: an entry lives
//! no longer than its records and signatures allow ([`SignedLifetime`]), and
//! [`distrust`](MaterialCache::distrust) cuts it to [`REJECTED_LIFETIME`] as soon as a
//! validation that used it ends Bogus.
//!
//! What is not a zone cut, and what could not be fetched, is kept in a small map of its own:
//! clients choose those names, and they must not compete with the zones every chain needs.

use std::sync::Arc;
use std::time::Duration;

use styx_core::Clock;
use styx_dnssec::{ChainSourceError, Delegation, SignedRrset, ZoneCutMaterial};
use styx_proto::{Name, ResourceRecord};

use crate::dnssec::expiring_map::ExpiringMap;
use crate::dnssec::lifetime::SignedLifetime;
use crate::dnssec::zone_flights::Fetched;

/// How many zone cuts' material is kept at once.
const MAX_CUTS: usize = 4096;

/// How many names that are not a cut, or could not be fetched, are remembered at once.
const MAX_DEAD_ENDS: usize = 1024;

/// How long a "not a zone cut" answer is kept. It carries no records of its own to take a
/// TTL from, and a new delegation should be noticed within minutes.
const NOT_A_CUT_LIFETIME: Duration = Duration::from_secs(60);

/// The longest material is kept once a validation that used it ended Bogus, as unbound's
/// `BOGUS_KEY_TTL`: short enough to recover soon, long enough that a broken zone is not
/// fetched again for every query.
const REJECTED_LIFETIME: Duration = Duration::from_secs(60);

/// How long a failed fetch is remembered (RFC 9520 §3.2: at least 1 s, at most 5 min).
const FAILURE_LIFETIME: Duration = Duration::from_secs(5);

/// Where a secure delegation's DS RRset came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsOrigin {
    /// A recursor's referral pushed it.
    Pushed,
    /// It was asked of the pool.
    Pulled,
}

/// What a fetch found, and where its DS RRset, if any, came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcedMaterial {
    /// The material fetched.
    pub material: ZoneCutMaterial,
    /// The origin of its DS RRset; [`DsOrigin::Pulled`] when it has none.
    pub ds_origin: DsOrigin,
}

/// Material per zone, each entry with its own expiry.
#[derive(Debug)]
pub struct MaterialCache<C> {
    clock: Arc<C>,
    cuts: ExpiringMap<SourcedMaterial, C>,
    dead_ends: ExpiringMap<Fetched, C>,
}

impl<C: Clock> MaterialCache<C> {
    /// An empty cache reading time from `clock`.
    #[must_use]
    pub fn new(clock: Arc<C>) -> Self {
        Self {
            cuts: ExpiringMap::new(Arc::clone(&clock), MAX_CUTS),
            dead_ends: ExpiringMap::new(Arc::clone(&clock), MAX_DEAD_ENDS),
            clock,
        }
    }

    /// What the last fetch for `zone` ended with, unless it has expired.
    #[must_use]
    pub fn get(&self, zone: &Name) -> Option<Fetched> {
        self.cuts
            .get(zone)
            .map(|kept| Ok(kept.material.clone()))
            .or_else(|| self.dead_ends.get(zone).map(|kept| (*kept).clone()))
    }

    /// Keeps `found` for as long as its records allow.
    pub fn keep(&self, found: SourcedMaterial) {
        let zone = found.material.zone.clone();
        match self.lifetime(&found.material.delegation) {
            Some(lifetime) => self.cuts.insert(&zone, found, lifetime),
            None => self
                .dead_ends
                .insert(&zone, Ok(found.material), NOT_A_CUT_LIFETIME),
        }
    }

    /// Remembers that `zone`'s material could not be fetched.
    pub fn keep_failure(&self, zone: &Name, error: ChainSourceError) {
        self.dead_ends.insert(zone, Err(error), FAILURE_LIFETIME);
    }

    /// Trusts `zone`'s material less, after a validation that used it ended Bogus. Any
    /// `dead_ends` entry (`NotACut`) is shortened to [`FAILURE_LIFETIME`] rather than dropped
    /// at once so a genuinely bogus leaf is not refetched on every query; cut material built
    /// on a pushed DS is dropped, since the pool may give another DS; anything else lives
    /// [`REJECTED_LIFETIME`] more at most. Returns the origin of what was held in `cuts`.
    pub fn distrust(&self, zone: &Name) -> Option<DsOrigin> {
        self.dead_ends.shorten(zone, FAILURE_LIFETIME);
        let origin = self.cuts.peek(zone)?.ds_origin;
        match origin {
            DsOrigin::Pushed => {
                self.cuts.remove(zone);
            }
            DsOrigin::Pulled => self.cuts.shorten(zone, REJECTED_LIFETIME),
        }
        Some(origin)
    }

    /// How long a zone cut's material is kept; `None` when `delegation` is not a cut.
    fn lifetime(&self, delegation: &Delegation) -> Option<Duration> {
        let records: Vec<&ResourceRecord> = match delegation {
            Delegation::NotACut => return None,
            Delegation::Apex { dnskey } => rrset_records(dnskey).collect(),
            Delegation::Signed { ds, dnskey } => {
                rrset_records(ds).chain(rrset_records(dnskey)).collect()
            }
            Delegation::Unsigned {
                ds_denial,
                signatures,
            } => ds_denial.records().iter().chain(signatures).collect(),
        };
        let lifetime = SignedLifetime::of(records, self.clock.now_utc());
        // An expired signature can only end Bogus, so its material is as good as rejected:
        // dropping it at once would fetch a broken zone again for every query.
        let signed_for = if lifetime.signatures.is_zero() {
            REJECTED_LIFETIME
        } else {
            lifetime.signatures
        };
        Some(lifetime.ttls.min(signed_for))
    }
}

fn rrset_records(rrset: &SignedRrset) -> impl Iterator<Item = &ResourceRecord> {
    rrset.records.iter().chain(&rrset.signatures)
}

#[cfg(test)]
#[path = "material_cache_tests.rs"]
mod tests;
