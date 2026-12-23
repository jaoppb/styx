use std::net::Ipv4Addr;
use std::time::{Duration, UNIX_EPOCH};

use styx_proto::{Name, Question, RData, RecordClass, RecordType, ResourceRecord, RrsigRdata, Ttl};

use super::*;

const NOW: u32 = 1_700_000_000;
const FLOOR: u32 = 5;

const SECURE: Validation = Validation {
    status: SecurityStatus::Secure,
    disposition: Disposition::Admit { ttl_limit: None },
};

fn record(ttl: u32, rdata: RData) -> ResourceRecord {
    let ttl = Ttl::from_secs(ttl);
    ResourceRecord::new(Name::root(), rdata.rtype(), RecordClass::In, ttl, rdata)
}

/// An A record, received with AD set as a validating upstream would.
fn unsigned() -> Message {
    let question = Question::new(Name::root(), RecordType::A, RecordClass::In);
    let mut message = Message::response_to(1, question);
    message.header.authentic_data = true;
    message
        .answers
        .push(record(300, RData::A(Ipv4Addr::LOCALHOST)));
    message
}

/// [`unsigned`] with an RRSIG that gives its RRset `original_ttl` for `signed_for` seconds.
fn signed(original_ttl: u32, signed_for: u32) -> Message {
    let signature = RrsigRdata::new(
        RecordType::A,
        15,
        0,
        original_ttl,
        NOW.saturating_add(signed_for),
        NOW.saturating_sub(100),
        1,
        Name::root(),
        vec![0; 64],
    );
    let mut message = unsigned();
    message.answers.push(record(300, RData::Rrsig(signature)));
    message
}

fn terms(checking_disabled: bool) -> Terms {
    let seconds = Ttl::from_secs;
    Terms {
        checking_disabled,
        now: UNIX_EPOCH
            .checked_add(Duration::from_secs(u64::from(NOW)))
            .unwrap(),
        ttl: TtlPolicy::new(seconds(FLOOR), seconds(3600), seconds(3600)).unwrap(),
    }
}

fn ttls(message: &Message) -> Vec<u32> {
    message
        .answers
        .iter()
        .map(|record| record.ttl.seconds())
        .collect()
}

/// AD means Secure and nothing else: an unsigned zone is Insecure, which is no reason to
/// refuse or to shorten its answer, and none to vouch for it either.
#[test]
fn only_a_secure_verdict_sets_ad() {
    for (status, authentic_data) in [
        (SecurityStatus::Secure, true),
        (SecurityStatus::Insecure, false),
        (SecurityStatus::Indeterminate, false),
        (SecurityStatus::Bogus, false),
    ] {
        let mut message = signed(300, 3600);
        let disposition = Disposition::Admit { ttl_limit: None };
        let validation = Validation {
            status,
            disposition,
        };

        let caching = apply_verdict(&mut message, validation, terms(false)).unwrap();

        assert_eq!(message.header.authentic_data, authentic_data, "{status:?}");
        assert_eq!(caching, Caching::Allowed, "{status:?}");
        assert_eq!(ttls(&message), [300, 300], "{status:?}");
    }
}

/// The port lets a validator contradict itself. A refused answer is never vouched for,
/// whatever its status says.
#[test]
fn a_refused_answer_never_carries_ad_or_enters_the_cache() {
    for status in [SecurityStatus::Bogus, SecurityStatus::Secure] {
        let validation = Validation {
            status,
            disposition: Disposition::Refuse,
        };
        let mut message = signed(300, 3600);

        let caching = apply_verdict(&mut message, validation, terms(true)).unwrap();
        assert_eq!(caching, Caching::Forbidden(NotCached::RefusedVerdict));
        assert!(!message.header.authentic_data, "{status:?}");

        let refused = apply_verdict(&mut signed(300, 3600), validation, terms(false));
        assert!(
            matches!(refused, Err(PipelineError::ValidationFailed(given)) if given == status),
            "{status:?}"
        );
    }
}

/// Nothing without a signature can be Secure, so the verdict is the validator's mistake.
#[test]
fn a_secure_verdict_on_an_unsigned_answer_is_not_believed() {
    let mut message = unsigned();

    let caching = apply_verdict(&mut message, SECURE, terms(false)).unwrap();

    assert!(!message.header.authentic_data);
    let reason = NotCached::SecureWithoutSignature;
    assert_eq!(caching, Caching::Forbidden(reason));
}

/// Of a Secure answer's two bounds, only the expiration keeps it out of the cache: the floor
/// may stretch an entry past the TTL its zone signed, but not past the signature.
#[test]
fn only_a_signature_that_expires_under_the_floor_forbids_caching() {
    let forbidden = Caching::Forbidden(NotCached::SignatureUnderTtlFloor);
    for (original_ttl, signed_for, caching) in [
        (FLOOR - 1, 3600, Caching::Allowed),
        (300, FLOOR, Caching::Allowed),
        (300, FLOOR - 1, forbidden),
    ] {
        let mut message = signed(original_ttl, signed_for);

        let decided = apply_verdict(&mut message, SECURE, terms(false)).unwrap();

        assert_eq!(decided, caching, "{original_ttl} {signed_for}");
        assert_eq!(ttls(&message), [original_ttl.min(signed_for); 2]);
    }
}

#[test]
fn a_validators_limit_under_the_floor_forbids_caching() {
    let forbidden = Caching::Forbidden(NotCached::LimitUnderTtlFloor);
    for (limit, caching) in [(FLOOR, Caching::Allowed), (FLOOR - 1, forbidden)] {
        let mut message = signed(300, 3600);
        let ttl_limit = Some(Ttl::from_secs(limit));
        let validation = Validation {
            status: SecurityStatus::Indeterminate,
            disposition: Disposition::Admit { ttl_limit },
        };

        let decided = apply_verdict(&mut message, validation, terms(false)).unwrap();

        assert_eq!(decided, caching);
        assert_eq!(ttls(&message), [limit, limit]);
    }
}

/// A signature that outlives the floor does not lift the validator's own limit.
#[test]
fn a_secure_answer_is_not_cached_under_a_floor_above_the_validators_limit() {
    let mut message = signed(300, 3600);
    let limit = FLOOR - 1;
    let ttl_limit = Some(Ttl::from_secs(limit));
    let validation = Validation {
        status: SecurityStatus::Secure,
        disposition: Disposition::Admit { ttl_limit },
    };

    let decided = apply_verdict(&mut message, validation, terms(false)).unwrap();

    let reason = NotCached::LimitUnderTtlFloor;
    assert_eq!(decided, Caching::Forbidden(reason));
    assert!(message.header.authentic_data);
    assert_eq!(ttls(&message), [limit, limit]);
}
