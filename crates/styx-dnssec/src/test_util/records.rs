//! Names, records and the clock that signed-zone fixtures are built from.

use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use styx_core::test_util::TestClock;
use styx_proto::{
    Name, NsecRdata, RData, RecordClass, RecordType, ResourceRecord, Ttl, TypeBitmap,
};

use super::valid;

/// When every fixture signature starts to be valid.
pub const INCEPTION: u32 = 1_700_000_000;
/// When every fixture signature expires.
pub const EXPIRATION: u32 = 1_700_003_600;
/// The wall time of [`clock`], inside the window of every fixture signature.
pub const NOW: u64 = 1_700_000_100;

/// Parses a fixture name.
#[must_use]
pub fn name(text: &str) -> Name {
    valid(Name::from_ascii(text))
}

/// A test clock whose wall time is `seconds` after the epoch.
#[must_use]
pub fn clock_at(seconds: u64) -> TestClock {
    let clock = TestClock::new();
    let time = SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds));
    clock.set_utc(valid(time.ok_or("a wall time out of range")));
    clock
}

/// A test clock whose wall time is [`NOW`].
#[must_use]
pub fn clock() -> TestClock {
    clock_at(NOW)
}

/// A record of `rdata`'s type at `owner`, with a 300 s TTL.
#[must_use]
pub fn record(owner: &Name, rdata: RData) -> ResourceRecord {
    ResourceRecord::new(
        owner.clone(),
        rdata.rtype(),
        RecordClass::In,
        Ttl::from_secs(300),
        rdata,
    )
}

/// An A record at `owner` for `192.0.2.last_octet`.
#[must_use]
pub fn a_record(owner: &Name, last_octet: u8) -> ResourceRecord {
    record(owner, RData::A(Ipv4Addr::new(192, 0, 2, last_octet)))
}

/// An NSEC record at `owner` pointing at `next`, listing `types`, all below 256.
#[must_use]
pub fn nsec(owner: &Name, next: &Name, types: &[RecordType]) -> ResourceRecord {
    let rdata = NsecRdata::new(next.clone(), bitmap(types));
    record(owner, RData::Nsec(rdata))
}

/// A window-0 type bitmap listing `types`, at least one and all below 256.
#[must_use]
pub fn bitmap(types: &[RecordType]) -> TypeBitmap {
    let mut octets = [0u8; 32];
    for rtype in types {
        let value = usize::from(rtype.value());
        let slot = octets.get_mut(value >> 3);
        *valid(slot.ok_or("a type above 255")) |= 0x80 >> (value & 7);
    }
    let last = octets.iter().rposition(|&octet| octet != 0);
    let used = last.and_then(|last| octets.get(..=last));
    let used = valid(used.ok_or("a bitmap without types"));
    let mut windows = vec![0, valid(u8::try_from(used.len()))];
    windows.extend_from_slice(used);
    TypeBitmap::new(windows)
}
