#![no_main]

//! Drives the adlist parser over arbitrary bodies. A domain it returns is blocked or allowed
//! with every name below it, so none may be a top-level domain or an address, whatever the
//! body holds.

use libfuzzer_sys::fuzz_target;
use styx_filtering::ParsedAdlist;

const MAX_DOMAINS: usize = 256;

fuzz_target!(|data: &[u8]| {
    let Ok(parsed) = ParsedAdlist::parse(data, MAX_DOMAINS) else {
        return;
    };
    assert!(parsed.domains().count() <= MAX_DOMAINS);
    let lines = data.split(|byte| *byte == b'\n').count();
    assert!(parsed.skipped_lines() <= lines);
    let domains = parsed.domains();
    for side in [domains.blocked(), domains.allowed()] {
        assert!(side.windows(2).all(|pair| pair.first() != pair.last()));
        for domain in side {
            assert!(domain.label_count() >= 2);
            assert!(domain.wire_len() <= 255);
            assert_eq!(domain.as_wire_bytes(), domain.to_lowercase_wire());
            let text = domain.to_string();
            assert!(text
                .trim_end_matches('.')
                .parse::<std::net::IpAddr>()
                .is_err());
        }
    }
});
