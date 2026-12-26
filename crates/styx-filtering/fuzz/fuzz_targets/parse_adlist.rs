#![no_main]

//! Drives the adlist parser over arbitrary bodies. A domain it returns is blocked or allowed
//! with every name below it, so none may be a top-level domain, an address, a zone directly
//! under `arpa` or an entry of the machine itself, whatever the body holds.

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
    assert!(parsed.skipped_exceptions() <= parsed.skipped_lines());
    let domains = parsed.domains();
    for side in [domains.blocked(), domains.allowed()] {
        assert!(side.is_sorted_by(|left, right| left.as_wire_bytes() < right.as_wire_bytes()));
        for domain in side {
            let top_level = domain.labels().next_back().unwrap().as_bytes();
            let fewest_labels = if top_level == b"arpa" { 3 } else { 2 };
            assert!(domain.label_count() >= fewest_labels);
            assert!(!matches!(
                top_level,
                b"localdomain" | b"localdomain4" | b"localdomain6"
            ));
            assert!(!top_level.iter().all(u8::is_ascii_digit));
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
