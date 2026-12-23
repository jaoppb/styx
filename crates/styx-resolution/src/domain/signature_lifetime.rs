//! How long a validated answer may live: never past the earliest RRSIG expiration it rests
//! on, nor longer than the zone signed it for.
//!
//! A record's TTL and its signature's validity are two different clocks (Phase 06, 6d.6).
//! Of the two ways to keep them apart — recompute the verdict on every cache hit, or bound
//! the cached entry by the signature — styx bounds the entry: a Secure answer's TTLs are
//! capped at the time its earliest RRSIG has left (RFC 4035 §5.3.3, a MUST), and an answer
//! whose signatures expire sooner than the cache's TTL floor is served but not cached, since
//! the floor would otherwise stretch the entry past them. So no cache entry outlives a
//! signature of its own answer. The DS and DNSKEY signatures above it are not in the message
//! read here, so an entry may outlive one of those until its own TTL ends.
//!
//! The same section caps them at the RRSIG's own TTL and Original TTL. No signature covers
//! the TTL on the wire, so without this cap a sender in the middle could pin a genuine
//! record for as long as the cache keeps anything. The floor may stretch an entry past this
//! cap: that is the operator's choice, and the signature is still valid.
//!
//! The cap reads the wall clock, the entry's deadline the monotonic one: a wall clock set
//! back after admission can keep an entry past its signatures by as much as it moved.

use std::time::{SystemTime, UNIX_EPOCH};

use styx_proto::{Message, RData, RrsigRdata, Ttl};

/// RFC 1982 half-range: a serial-number difference at or past it means "before", not "after".
const SERIAL_HALF_RANGE: u32 = 0x8000_0000;

/// What the RRSIGs of one answer allow it: the smallest of each value over all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureBound {
    /// The time before the first signature expires: zero when one already has.
    pub remaining: Ttl,
    /// The shortest TTL a signature was received with or gives its RRset.
    pub signed_ttl: Ttl,
}

impl SignatureBound {
    /// What `signature`, received with a TTL of `received_ttl`, allows its RRset at `now`.
    #[must_use]
    pub fn of(signature: &RrsigRdata, received_ttl: Ttl, now: SystemTime) -> Self {
        Self {
            remaining: Ttl::from_secs(seconds_until(
                signature.signature_expiration(),
                serial_seconds(now),
            )),
            signed_ttl: received_ttl.min(Ttl::from_secs(signature.original_ttl())),
        }
    }

    /// The longest TTL any record of the answer may have (RFC 4035 §5.3.3).
    #[must_use]
    pub fn ttl_limit(&self) -> Ttl {
        self.remaining.min(self.signed_ttl)
    }
}

/// The bound at `now` that the RRSIGs in the answer and authority sections of `message` put
/// on it, `None` when it has none. One bound for the whole message also covers a CNAME
/// synthesized from a DNAME, which has no signature of its own.
#[must_use]
pub fn signature_bound(message: &Message, now: SystemTime) -> Option<SignatureBound> {
    message
        .answers
        .iter()
        .chain(&message.authorities)
        .filter_map(|record| match &record.rdata {
            RData::Rrsig(signature) => Some(SignatureBound::of(signature, record.ttl, now)),
            _ => None,
        })
        .reduce(|tightest, bound| SignatureBound {
            remaining: tightest.remaining.min(bound.remaining),
            signed_ttl: tightest.signed_ttl.min(bound.signed_ttl),
        })
}

/// Lowers every TTL above `limit` to it, in all three sections.
pub fn cap_ttls(message: &mut Message, limit: Ttl) {
    let additionals = &mut message.additionals;
    let signed_sections = message.answers.iter_mut().chain(&mut message.authorities);
    for record in signed_sections.chain(additionals) {
        record.ttl = record.ttl.min(limit);
    }
}

/// Seconds from `now` to `expiration`, both RRSIG serial times (RFC 4034 §3.1.5); zero once
/// `expiration` is not after `now`.
fn seconds_until(expiration: u32, now: u32) -> u32 {
    let ahead = expiration.wrapping_sub(now);
    if ahead < SERIAL_HALF_RANGE {
        ahead
    } else {
        0
    }
}

/// `now` as an RRSIG timestamp: seconds since the epoch modulo 2^32 (RFC 4034 §3.1.5).
fn serial_seconds(now: SystemTime) -> u32 {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let [_, _, _, _, high, upper, lower, low] = seconds.to_be_bytes();
    u32::from_be_bytes([high, upper, lower, low])
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use styx_proto::{Name, Question, RecordClass, RecordType, ResourceRecord, RrsigRdata};

    use super::*;

    const NOW: u64 = 1_700_000_100;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .unwrap_or(UNIX_EPOCH)
    }

    fn remaining(message: &Message, now: u64) -> Option<Ttl> {
        signature_bound(message, at(now)).map(|bound| bound.remaining)
    }

    fn rrsig(expiration: u32) -> ResourceRecord {
        let signature = RrsigRdata::new(
            RecordType::A,
            15,
            2,
            300,
            expiration,
            1_700_000_000,
            1,
            Name::root(),
            vec![0; 64],
        );
        ResourceRecord::new(
            Name::root(),
            RecordType::RRSIG,
            RecordClass::In,
            Ttl::from_secs(300),
            RData::Rrsig(signature),
        )
    }

    fn signed(expirations: &[u32]) -> Message {
        let question = Question::new(Name::root(), RecordType::A, RecordClass::In);
        let mut message = Message::response_to(1, question);
        message.answers.push(ResourceRecord::new(
            Name::root(),
            RecordType::A,
            RecordClass::In,
            Ttl::from_secs(3600),
            RData::A(Ipv4Addr::LOCALHOST),
        ));
        message
            .answers
            .extend(expirations.iter().map(|&expiration| rrsig(expiration)));
        message
    }

    #[test]
    fn the_earliest_expiration_bounds_the_life() {
        let message = signed(&[1_700_000_400, 1_700_000_200]);

        assert_eq!(remaining(&message, NOW), Some(Ttl::from_secs(100)));
    }

    #[test]
    fn an_expired_signature_leaves_no_life() {
        let message = signed(&[1_700_000_050]);

        assert_eq!(remaining(&message, NOW), Some(Ttl::ZERO));
    }

    /// The three TTL bounds of RFC 4035 §5.3.3 that are not the RRset's own, each the
    /// smallest in turn, on a signature in the authority section.
    #[test]
    fn the_limit_is_the_smallest_of_received_original_and_remaining_time() {
        for (received, expiration, limit) in [
            (300, 1_800_000_000, 300),
            (40, 1_800_000_000, 40),
            (300, 1_700_000_120, 20),
        ] {
            let mut signature = rrsig(expiration);
            signature.ttl = Ttl::from_secs(received);
            let mut message = signed(&[1_900_000_000]);
            message.answers.last_mut().unwrap().ttl = Ttl::from_secs(3600);
            message.authorities.push(signature);

            let bound = signature_bound(&message, at(NOW)).unwrap();

            assert_eq!(bound.ttl_limit(), Ttl::from_secs(limit));
        }
    }

    #[test]
    fn a_message_without_rrsig_has_no_signature_bound() {
        assert_eq!(signature_bound(&signed(&[]), at(NOW)), None);
    }

    /// RFC 4034 §3.1.5: timestamps are serial numbers, so an expiration just past the 2^32
    /// wrap still lies ahead of a `now` just before it.
    #[test]
    fn the_expiration_is_compared_across_the_serial_wrap() {
        let message = signed(&[10]);

        assert_eq!(
            remaining(&message, u64::from(u32::MAX - 9)),
            Some(Ttl::from_secs(20))
        );
    }

    #[test]
    fn the_cap_only_lowers_ttls() {
        let mut message = signed(&[1_700_000_200]);
        message.authorities.push(rrsig(1_700_000_200));
        message.additionals.push(rrsig(1_700_000_200));

        for limit in [100, 500] {
            cap_ttls(&mut message, Ttl::from_secs(limit));

            let signed_sections = message.answers.iter().chain(&message.authorities);
            let records = signed_sections.chain(&message.additionals);
            let ttls: Vec<u32> = records.map(|record| record.ttl.seconds()).collect();
            assert_eq!(ttls, vec![100; 4]);
        }
    }
}
