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

use std::time::SystemTime;

use styx_proto::{Message, RData, RrsigRdata, SerialTime, Ttl};

/// What the RRSIGs of one answer allow it: the smallest of each value over all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureBound {
    /// The time before the first signature expires: zero when one already has, or when the
    /// clock is set before 1970 and cannot tell.
    pub remaining: Ttl,
    /// The shortest TTL a signature was received with or gives its RRset.
    pub signed_ttl: Ttl,
}

impl SignatureBound {
    /// What `signature`, received with a TTL of `received_ttl`, allows its RRset at `now`.
    #[must_use]
    pub fn of(signature: &RrsigRdata, received_ttl: Ttl, now: SystemTime) -> Self {
        let expiration = SerialTime::from_secs(signature.signature_expiration());
        let remaining = SerialTime::at(now).map_or(0, |now| now.seconds_until(expiration));
        Self {
            remaining: Ttl::from_secs(remaining),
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

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, UNIX_EPOCH};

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

    /// Nothing says how far off the expiration is, so a clock before the epoch keeps the answer
    /// out of the cache instead of giving it the seconds since 1970.
    #[test]
    fn a_clock_before_the_epoch_leaves_no_life() {
        let before = UNIX_EPOCH.checked_sub(Duration::from_secs(1)).unwrap();

        let bound = signature_bound(&signed(&[1_700_000_200]), before).unwrap();

        assert_eq!(bound.remaining, Ttl::ZERO);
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
