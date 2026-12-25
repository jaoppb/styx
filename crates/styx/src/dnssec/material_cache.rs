//! Chain material fetched for one validation, kept for the next ones.
//!
//! Without it every validated cache miss would ask the pool for the DS and DNSKEY RRsets of
//! every zone cut from the root down, a handful of round trips before the answer leaves.
//!
//! Material is kept before the validator has authenticated it, since only the validator can.
//! Two bounds keep a forged, stale or broken reply from doing lasting harm: an entry lives
//! no longer than its records and signatures allow ([`SignedLifetime`]), or
//! [`REJECTED_LIFETIME`] when a signature has already expired, and
//! [`distrust`](MaterialCache::distrust) shortens or drops it as soon as a validation that
//! used it ends Bogus.
//!
//! Clients choose the names asked about, and those must not compete with the signed zones
//! every chain needs. What is not a zone cut, and what could not be fetched, has a small map
//! of its own. So has an unsigned delegation, since a parent whose NSEC3 records opt out
//! "proves" one at every name that does not exist.

use std::sync::Arc;
use std::time::{Duration, Instant};

use styx_core::Clock;
use styx_dnssec::{ChainSourceError, Delegation, ZoneCutMaterial};
use styx_proto::{Name, Ttl};
use styx_resolution::HeapBytes;

use crate::dnssec::expiring_map::{ExpiringMap, MapBounds, Weighed};
use crate::dnssec::lifetime::SignedLifetime;
use crate::dnssec::material_size::records_of;

const MEBIBYTE: usize = 1024 * 1024;

/// How much is kept of the zones that have a DNSKEY RRset. Few take over 2 KiB.
const SIGNED_CUTS: MapBounds = MapBounds {
    zones: 4096,
    octets: HeapBytes::new(8 * MEBIBYTE),
};

/// How much is kept of the proofs that a delegation is unsigned.
const UNSIGNED_CUTS: MapBounds = MapBounds {
    zones: 4096,
    octets: HeapBytes::new(4 * MEBIBYTE),
};

/// How many names that are not a cut, or could not be fetched, are remembered at once. They
/// carry no records.
const DEAD_ENDS: MapBounds = MapBounds {
    zones: 1024,
    octets: HeapBytes::zero(),
};

/// How long a "not a zone cut" answer is kept. It carries no records of its own to take a
/// TTL from, and a new delegation should be noticed within minutes.
const NOT_A_CUT_LIFETIME: Duration = Duration::from_secs(60);

/// The longest material is kept once a validation that used it ended Bogus, as unbound's
/// `BOGUS_KEY_TTL`: short enough to recover soon, long enough that a broken zone is not
/// fetched again for every query.
const REJECTED_LIFETIME: Duration = Duration::from_secs(60);

/// How long a failed fetch is remembered (RFC 9520 §3.2: at least 1 s, at most 5 min).
pub const FAILURE_TTL: Ttl = Ttl::from_secs(5);

/// What fetching one zone's material ended with.
pub type Fetched = Result<SourcedMaterial, ChainSourceError>;

/// Where a secure delegation's DS RRset came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsOrigin {
    /// A recursor's referral pushed it.
    Pushed {
        /// The end of the DS RRset's lifetime, which material built on it does not outlive.
        expires_at: Instant,
    },
    /// It was asked of the pool.
    Pulled,
}

/// Which DS RRsets a validation takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AcceptedDs {
    /// A pushed one when there is one, and the pool's otherwise.
    PushedOrPulled,
    /// The pool's alone, even where a pushed one is held or being used by a fetch in flight.
    PulledOnly,
}

impl AcceptedDs {
    /// Whether material with a DS RRset from `origin` may be used.
    #[must_use]
    pub fn accepts(self, origin: DsOrigin) -> bool {
        match self {
            Self::PushedOrPulled => true,
            Self::PulledOnly => origin == DsOrigin::Pulled,
        }
    }
}

/// What a fetch found, and where its DS RRset, if any, came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcedMaterial {
    /// The material fetched.
    pub material: ZoneCutMaterial,
    /// The origin of its DS RRset; [`DsOrigin::Pulled`] when it has none.
    pub ds_origin: DsOrigin,
}

impl SourcedMaterial {
    /// `zone`'s `delegation`, for which the pool gave everything there is.
    #[must_use]
    pub fn pulled(zone: &Name, delegation: Delegation) -> Self {
        Self {
            material: ZoneCutMaterial::new(zone.clone(), delegation),
            ds_origin: DsOrigin::Pulled,
        }
    }
}

impl Weighed for SourcedMaterial {
    fn octets(&self) -> HeapBytes {
        self.material.octets()
    }
}

impl Weighed for Fetched {
    fn octets(&self) -> HeapBytes {
        self.as_ref().map_or(HeapBytes::zero(), Weighed::octets)
    }
}

/// Material per zone, each entry with its own expiry.
#[derive(Debug)]
pub struct MaterialCache<C> {
    clock: Arc<C>,
    signed_cuts: ExpiringMap<SourcedMaterial, C>,
    unsigned_cuts: ExpiringMap<SourcedMaterial, C>,
    dead_ends: ExpiringMap<Fetched, C>,
}

impl<C: Clock> MaterialCache<C> {
    /// An empty cache reading time from `clock`.
    #[must_use]
    pub fn new(clock: Arc<C>) -> Self {
        Self {
            signed_cuts: ExpiringMap::new(Arc::clone(&clock), SIGNED_CUTS),
            unsigned_cuts: ExpiringMap::new(Arc::clone(&clock), UNSIGNED_CUTS),
            dead_ends: ExpiringMap::new(Arc::clone(&clock), DEAD_ENDS),
            clock,
        }
    }

    /// What is kept of `zone`, unless it has expired. A cut built on a DS RRset not `accepted`
    /// hides nothing: the pool may since have shown that there is no such cut, or failed.
    #[must_use]
    pub fn get(&self, zone: &Name, accepted: AcceptedDs) -> Option<Fetched> {
        let signed = self.signed_cuts.get(zone);
        let cut = signed
            .filter(|cut| accepted.accepts(cut.value.ds_origin))
            .or_else(|| self.unsigned_cuts.get(zone));
        if let Some(cut) = cut {
            return Some(Ok((*cut.value).clone()));
        }
        self.dead_ends.get(zone).map(|kept| (*kept.value).clone())
    }

    /// Keeps `found` for as long as its records allow.
    pub fn keep(&self, found: SourcedMaterial) {
        let zone = found.material.zone.clone();
        let lifetime = self.lifetime(&found);
        match found.material.delegation {
            Delegation::NotACut => {
                self.dead_ends.insert(&zone, Ok(found), NOT_A_CUT_LIFETIME);
            }
            Delegation::Unsigned { .. } => {
                self.unsigned_cuts.insert(&zone, found, lifetime);
            }
            Delegation::Apex { .. } | Delegation::Signed { .. } => {
                self.signed_cuts.insert(&zone, found, lifetime);
            }
        }
    }

    /// Remembers that `zone`'s material could not be fetched.
    pub fn keep_failure(&self, zone: &Name, error: ChainSourceError) {
        self.dead_ends
            .insert(zone, Err(error), FAILURE_TTL.as_duration());
    }

    /// Trusts `zone`'s material less, after a validation that used some with a DS RRset from
    /// `ds_origin` ended Bogus. A cut still held that was built on a pushed DS is dropped,
    /// since the pool may give another DS. Of material from the pool, a `dead_ends` entry
    /// (`NotACut`) is shortened to [`FAILURE_TTL`] rather than dropped at once so a genuinely
    /// bogus leaf is not refetched on every query; anything else lives [`REJECTED_LIFETIME`]
    /// more at most.
    ///
    /// Another validation may have replaced the material since, and what this one did not use
    /// is left alone.
    pub fn distrust(&self, zone: &Name, ds_origin: DsOrigin) {
        let held = self.signed_cuts.peek(zone).map(|cut| cut.ds_origin);
        match (ds_origin, held) {
            (DsOrigin::Pushed { .. }, Some(DsOrigin::Pushed { .. })) => {
                self.signed_cuts.remove(zone);
            }
            (DsOrigin::Pushed { .. }, _) => {}
            (DsOrigin::Pulled, held) => {
                self.dead_ends.shorten(zone, FAILURE_TTL.as_duration());
                self.unsigned_cuts.shorten(zone, REJECTED_LIFETIME);
                if held == Some(DsOrigin::Pulled) {
                    self.signed_cuts.shorten(zone, REJECTED_LIFETIME);
                }
            }
        }
    }

    /// How long a zone cut's material is kept.
    fn lifetime(&self, found: &SourcedMaterial) -> Duration {
        let records = records_of(&found.material.delegation);
        let lifetime = SignedLifetime::of(records, self.clock.now_utc());
        // An expired signature can only end Bogus, so its material is as good as rejected:
        // dropping it at once would fetch a broken zone again for every query.
        let signed_for = if lifetime.signatures.is_zero() {
            REJECTED_LIFETIME
        } else {
            lifetime.signatures
        };
        let lifetime = lifetime.ttls.min(signed_for);
        match found.ds_origin {
            DsOrigin::Pushed { expires_at } => {
                let ds_left = expires_at.saturating_duration_since(self.clock.now_monotonic());
                lifetime.min(ds_left)
            }
            DsOrigin::Pulled => lifetime,
        }
    }
}

#[cfg(test)]
#[path = "material_cache_tests.rs"]
mod tests;
