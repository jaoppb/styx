//! A bounded map from zone to value, each entry with its own expiry.
//!
//! The names asked about are chosen by clients, so a full map must neither grow nor refuse
//! the zones every validation needs: it evicts the entry used least recently, and the root
//! and the TLDs are used by every chain. How large a value is depends on whoever runs the
//! zone, so the map is bounded in octets as well.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use styx_core::Clock;
use styx_proto::Name;
use styx_resolution::HeapBytes;

/// What a value takes beyond its map entry.
pub trait Weighed {
    /// An estimate of the octets the value holds on the heap.
    fn octets(&self) -> HeapBytes;
}

/// How much an [`ExpiringMap`] holds: both bounds apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapBounds {
    /// The most zones held at once.
    pub zones: usize,
    /// The most octets their values take together, as [`Weighed`] counts them.
    pub octets: HeapBytes,
}

/// A value an [`ExpiringMap`] holds, and until when.
#[derive(Debug)]
pub struct Held<V> {
    /// The value.
    pub value: Arc<V>,
    /// The instant from which the map no longer gives it.
    pub expires_at: Instant,
}

/// Values keyed by zone, within [`MapBounds`], each until its own expiry.
#[derive(Debug)]
pub struct ExpiringMap<V, C> {
    clock: Arc<C>,
    bounds: MapBounds,
    entries: Mutex<Entries<V>>,
}

#[derive(Debug)]
struct Entries<V> {
    by_zone: HashMap<Name, Entry<V>>,
    /// Zones by the use that touched them last, so the first one is evicted.
    by_use: BTreeMap<u64, Name>,
    uses: u64,
    octets: HeapBytes,
}

#[derive(Debug)]
struct Entry<V> {
    value: Arc<V>,
    octets: HeapBytes,
    expires_at: Instant,
    last_use: u64,
}

impl<V: Weighed, C: Clock> ExpiringMap<V, C> {
    /// An empty map within `bounds`, reading time from `clock`.
    #[must_use]
    pub fn new(clock: Arc<C>, bounds: MapBounds) -> Self {
        Self {
            clock,
            bounds,
            entries: Mutex::new(Entries {
                by_zone: HashMap::new(),
                by_use: BTreeMap::new(),
                uses: 0,
                octets: HeapBytes::zero(),
            }),
        }
    }

    /// The value held for `zone`, unless it has expired. Touches LRU recency.
    #[must_use]
    pub fn get(&self, zone: &Name) -> Option<Held<V>> {
        let now = self.clock.now_monotonic();
        self.with_entries(|entries| entries.touch(zone, now))
    }

    /// The value held for `zone`, unless it has expired, without touching LRU recency.
    #[must_use]
    pub fn peek(&self, zone: &Name) -> Option<Arc<V>> {
        let now = self.clock.now_monotonic();
        self.with_entries(|entries| entries.peek(zone, now))
    }

    /// Holds `value` for `zone` for `lifetime` in place of whatever was held, evicting the
    /// zones used least recently until it fits. A value with a zero lifetime, or larger than
    /// the whole map may be, leaves nothing held for `zone`.
    pub fn insert(&self, zone: &Name, value: V, lifetime: Duration) {
        let now = self.clock.now_monotonic();
        let expires_at = now.checked_add(lifetime).filter(|expiry| *expiry > now);
        let octets = value.octets();
        let value = Arc::new(value);
        self.with_entries(|entries| {
            entries.remove(zone);
            let Some(expires_at) = expires_at.filter(|_| octets <= self.bounds.octets) else {
                return;
            };
            while !entries.fits(octets, self.bounds) && entries.evict_least_recent() {}
            entries.add(zone, value, octets, expires_at);
        });
    }

    /// Drops what is held for `zone`, returning whether anything was.
    pub fn remove(&self, zone: &Name) -> bool {
        self.with_entries(|entries| entries.remove(zone))
    }

    /// Lets the value held for `zone` live at most `limit` longer. Never extends it.
    pub fn shorten(&self, zone: &Name, limit: Duration) {
        let Some(latest) = self.clock.now_monotonic().checked_add(limit) else {
            return;
        };
        self.with_entries(|entries| {
            if let Some(entry) = entries.by_zone.get_mut(zone) {
                entry.expires_at = entry.expires_at.min(latest);
            }
        });
    }

    fn with_entries<R>(&self, operation: impl FnOnce(&mut Entries<V>) -> R) -> R {
        let mut guard = match self.entries.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        operation(&mut guard)
    }
}

impl<V> Entries<V> {
    fn touch(&mut self, zone: &Name, now: Instant) -> Option<Held<V>> {
        let this_use = self.next_use();
        let entry = self.by_zone.get_mut(zone)?;
        if entry.expires_at <= now {
            self.remove(zone);
            return None;
        }
        if let Some(name) = self.by_use.remove(&entry.last_use) {
            self.by_use.insert(this_use, name);
        }
        entry.last_use = this_use;
        Some(Held {
            value: Arc::clone(&entry.value),
            expires_at: entry.expires_at,
        })
    }

    fn peek(&mut self, zone: &Name, now: Instant) -> Option<Arc<V>> {
        let entry = self.by_zone.get(zone)?;
        if entry.expires_at <= now {
            self.remove(zone);
            return None;
        }
        Some(Arc::clone(&entry.value))
    }

    /// Whether one more value of `octets` stays within `bounds`.
    fn fits(&self, octets: HeapBytes, bounds: MapBounds) -> bool {
        self.by_zone.len() < bounds.zones && self.octets.saturating_add(octets) <= bounds.octets
    }

    fn add(&mut self, zone: &Name, value: Arc<V>, octets: HeapBytes, expires_at: Instant) {
        self.octets = self.octets.saturating_add(octets);
        let last_use = self.next_use();
        self.by_use.insert(last_use, zone.clone());
        let entry = Entry {
            value,
            octets,
            expires_at,
            last_use,
        };
        self.by_zone.insert(zone.clone(), entry);
    }

    fn remove(&mut self, zone: &Name) -> bool {
        let Some(entry) = self.by_zone.remove(zone) else {
            return false;
        };
        self.by_use.remove(&entry.last_use);
        self.octets = self.octets.saturating_sub(entry.octets);
        true
    }

    fn evict_least_recent(&mut self) -> bool {
        let Some(zone) = self.by_use.first_key_value().map(|(_, zone)| zone.clone()) else {
            return false;
        };
        self.remove(&zone)
    }

    fn next_use(&mut self) -> u64 {
        self.uses = self.uses.saturating_add(1);
        self.uses
    }
}

#[cfg(test)]
mod tests {
    use styx_core::test_util::TestClock;

    use super::*;
    use crate::dnssec::test_zone::name;

    const MINUTE: Duration = Duration::from_secs(60);

    /// A test value weighs as many octets as it says.
    impl Weighed for u8 {
        fn octets(&self) -> HeapBytes {
            HeapBytes::new(usize::from(*self))
        }
    }

    fn map_of(zones: usize) -> (Arc<TestClock>, ExpiringMap<u8, TestClock>) {
        map_within(MapBounds {
            zones,
            octets: HeapBytes::new(usize::MAX),
        })
    }

    fn map_within(bounds: MapBounds) -> (Arc<TestClock>, ExpiringMap<u8, TestClock>) {
        let clock = Arc::new(TestClock::new());
        (Arc::clone(&clock), ExpiringMap::new(clock, bounds))
    }

    fn get_u8(map: &ExpiringMap<u8, TestClock>, zone: &str) -> Option<u8> {
        map.get(&name(zone)).map(|held| *held.value)
    }

    #[test]
    fn an_entry_lasts_its_lifetime_in_any_letter_case() {
        let (clock, map) = map_of(2);
        map.insert(&name("com."), 1, MINUTE);

        clock.advance(Duration::from_secs(59));
        assert_eq!(get_u8(&map, "COM."), Some(1));
        clock.advance(Duration::from_secs(1));
        assert_eq!(get_u8(&map, "com."), None);
    }

    /// Client-chosen names must not push out the zones every chain uses.
    #[test]
    fn a_full_map_evicts_the_zone_used_least_recently() {
        let (_, map) = map_of(2);
        map.insert(&name("com."), 1, MINUTE);
        map.insert(&name("a.com."), 2, MINUTE);
        assert_eq!(get_u8(&map, "com."), Some(1));

        map.insert(&name("b.com."), 3, MINUTE);

        assert_eq!(get_u8(&map, "com."), Some(1));
        assert_eq!(get_u8(&map, "a.com."), None);
        assert_eq!(get_u8(&map, "b.com."), Some(3));
    }

    /// A few large values must not take what many small ones may.
    #[test]
    fn a_map_out_of_octets_evicts_the_zones_used_least_recently_until_the_value_fits() {
        let (_, map) = map_within(MapBounds {
            zones: 9,
            octets: HeapBytes::new(100),
        });
        map.insert(&name("com."), 40, MINUTE);
        map.insert(&name("a.com."), 30, MINUTE);
        map.insert(&name("b.com."), 30, MINUTE);
        assert_eq!(get_u8(&map, "com."), Some(40));

        map.insert(&name("c.com."), 60, MINUTE);

        assert_eq!(get_u8(&map, "com."), Some(40));
        assert_eq!(get_u8(&map, "a.com."), None);
        assert_eq!(get_u8(&map, "b.com."), None);
        assert_eq!(get_u8(&map, "c.com."), Some(60));
    }

    /// Octets that were never given back would shrink the map until it holds nothing.
    #[test]
    fn a_value_that_leaves_gives_its_octets_back() {
        let (clock, map) = map_within(MapBounds {
            zones: 9,
            octets: HeapBytes::new(100),
        });
        map.insert(&name("com."), 90, MINUTE);
        map.insert(&name("com."), 90, MINUTE);
        map.remove(&name("com."));
        map.insert(&name("org."), 90, MINUTE);
        clock.advance(MINUTE);
        assert_eq!(get_u8(&map, "org."), None);

        map.insert(&name("com."), 50, MINUTE);
        map.insert(&name("org."), 50, MINUTE);

        assert_eq!(get_u8(&map, "com."), Some(50));
        assert_eq!(get_u8(&map, "org."), Some(50));
    }

    #[test]
    fn a_value_larger_than_the_map_evicts_nothing_else() {
        let (_, map) = map_within(MapBounds {
            zones: 9,
            octets: HeapBytes::new(100),
        });
        map.insert(&name("com."), 90, MINUTE);

        map.insert(&name("org."), 101, MINUTE);

        assert_eq!(get_u8(&map, "org."), None);
        assert_eq!(get_u8(&map, "com."), Some(90));
    }

    #[test]
    fn peeking_does_not_refresh_lru_recency() {
        let (_, map) = map_of(2);
        map.insert(&name("com."), 1, MINUTE);
        map.insert(&name("a.com."), 2, MINUTE);
        assert_eq!(map.peek(&name("com.")).as_deref().copied(), Some(1));

        map.insert(&name("b.com."), 3, MINUTE);

        assert_eq!(get_u8(&map, "com."), None);
        assert_eq!(get_u8(&map, "a.com."), Some(2));
        assert_eq!(get_u8(&map, "b.com."), Some(3));
    }

    #[test]
    fn peeking_finds_nothing_once_the_entry_has_expired() {
        let (clock, map) = map_of(2);
        map.insert(&name("com."), 1, MINUTE);
        let peek = || map.peek(&name("com.")).as_deref().copied();

        clock.advance(Duration::from_secs(59));
        assert_eq!(peek(), Some(1));
        clock.advance(Duration::from_secs(1));
        assert_eq!(peek(), None);
    }

    #[test]
    fn refreshing_a_zone_in_a_full_map_evicts_nothing() {
        let (clock, map) = map_of(2);
        map.insert(&name("com."), 1, MINUTE);
        map.insert(&name("org."), 2, MINUTE);
        clock.advance(Duration::from_secs(30));

        map.insert(&name("com."), 3, MINUTE);
        clock.advance(Duration::from_secs(29));

        assert_eq!(get_u8(&map, "org."), Some(2));
        clock.advance(Duration::from_secs(1));
        assert_eq!(get_u8(&map, "com."), Some(3));
    }

    #[test]
    fn shortening_never_extends_a_lifetime() {
        let (clock, map) = map_of(2);
        map.insert(&name("com."), 1, MINUTE);
        map.insert(&name("org."), 2, Duration::from_secs(5));

        map.shorten(&name("com."), Duration::from_secs(10));
        map.shorten(&name("org."), Duration::from_secs(10));
        clock.advance(Duration::from_secs(5));

        assert_eq!(get_u8(&map, "com."), Some(1));
        assert_eq!(get_u8(&map, "org."), None);
        clock.advance(Duration::from_secs(5));
        assert_eq!(get_u8(&map, "com."), None);
    }

    #[test]
    fn a_zero_lifetime_and_a_removed_zone_hold_nothing() {
        let (_, map) = map_of(2);
        map.insert(&name("com."), 1, Duration::ZERO);
        assert_eq!(get_u8(&map, "com."), None);

        map.insert(&name("com."), 1, MINUTE);
        map.remove(&name("com."));
        assert_eq!(get_u8(&map, "com."), None);

        map.insert(&name("com."), 1, MINUTE);
        map.insert(&name("com."), 2, Duration::ZERO);
        assert_eq!(get_u8(&map, "com."), None);
    }
}
