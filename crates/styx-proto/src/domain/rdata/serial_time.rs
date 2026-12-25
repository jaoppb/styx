//! RRSIG validity times, which are serial numbers rather than points on a line.

use std::time::{SystemTime, UNIX_EPOCH};

/// RFC 1982 §3.2 half of the number space: how far ahead a serial number may still be "after".
const HALF_RANGE: u32 = 0x8000_0000;

/// An RRSIG inception or expiration: seconds since 1970-01-01 modulo 2^32, compared by serial
/// number arithmetic (RFC 4034 §3.1.5).
///
/// Two times exactly 2^31 seconds apart have no defined order (RFC 1982 §3.2). Here neither
/// precedes the other, so a check that asks for an order refuses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SerialTime {
    seconds: u32,
}

impl SerialTime {
    /// The time an RRSIG field of `seconds` stands for.
    #[must_use]
    pub const fn from_secs(seconds: u32) -> Self {
        Self { seconds }
    }

    /// `time` as an RRSIG would write it, or `None` before 1970: a clock set there is wrong,
    /// and no signature can be judged by it.
    #[must_use]
    pub fn at(time: SystemTime) -> Option<Self> {
        let since_epoch = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
        let seconds = u32::try_from(since_epoch & u64::from(u32::MAX)).ok()?;
        Some(Self { seconds })
    }

    /// Whether `later` comes after this time.
    #[must_use]
    pub fn precedes(self, later: Self) -> bool {
        self.seconds_until(later) > 0
    }

    /// The seconds from this time to `later`, zero when `later` does not come after it.
    #[must_use]
    pub fn seconds_until(self, later: Self) -> u32 {
        let ahead = later.seconds.wrapping_sub(self.seconds);
        if ahead < HALF_RANGE {
            ahead
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const NOW: SerialTime = SerialTime::from_secs(1_700_000_000);

    fn after(seconds: u32) -> SerialTime {
        SerialTime::from_secs(NOW.seconds.wrapping_add(seconds))
    }

    #[test]
    fn a_time_precedes_the_ones_after_it_and_not_itself() {
        assert!(NOW.precedes(after(1)));
        assert!(!after(1).precedes(NOW));
        assert!(!NOW.precedes(NOW));
        assert_eq!(NOW.seconds_until(after(20)), 20);
        assert_eq!(after(20).seconds_until(NOW), 0);
        assert_eq!(NOW.seconds_until(NOW), 0);
    }

    #[test]
    fn the_order_holds_across_the_wrap_at_2_to_the_32() {
        let before = SerialTime::from_secs(u32::MAX - 9);
        let past = SerialTime::from_secs(10);

        assert!(before.precedes(past));
        assert!(!past.precedes(before));
        assert_eq!(before.seconds_until(past), 20);
        assert_eq!(past.seconds_until(before), 0);
    }

    /// RFC 1982 §3.2 leaves the order undefined there. Either answer would let an RRSIG
    /// through as "already begun" or "not yet expired", so neither is given.
    #[test]
    fn times_exactly_2_to_the_31_apart_have_no_order() {
        let opposite = after(HALF_RANGE);

        assert!(!NOW.precedes(opposite));
        assert!(!opposite.precedes(NOW));
        assert_eq!(NOW.seconds_until(opposite), 0);
        assert_eq!(opposite.seconds_until(NOW), 0);
        assert_eq!(NOW.seconds_until(after(HALF_RANGE - 1)), HALF_RANGE - 1);
    }

    #[test]
    fn a_wall_clock_time_is_taken_modulo_2_to_the_32() {
        let at = |seconds| SerialTime::at(UNIX_EPOCH + Duration::from_secs(seconds));

        assert_eq!(at(0), Some(SerialTime::from_secs(0)));
        assert_eq!(at(1_700_000_000), Some(NOW));
        assert_eq!(at((1 << 32) + 7), Some(SerialTime::from_secs(7)));
    }

    #[test]
    fn a_clock_before_the_epoch_has_no_serial_time() {
        assert_eq!(SerialTime::at(UNIX_EPOCH - Duration::from_secs(1)), None);
    }
}
