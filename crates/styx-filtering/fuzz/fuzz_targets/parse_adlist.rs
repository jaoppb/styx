#![no_main]

//! Drives the adlist parser over arbitrary bodies. A domain it returns blocks every name
//! below it, so none may be a top-level domain or an address, whatever the body holds.

use libfuzzer_sys::fuzz_target;
use styx_filtering::ParsedAdlist;

fuzz_target!(|data: &[u8]| {
    let parsed = ParsedAdlist::parse(data);
    let lines = data.split(|byte| *byte == b'\n').count();
    assert!(parsed.skipped_lines() <= lines);
    for domain in parsed.domains() {
        assert!(domain.label_count() >= 2);
        assert!(domain.wire_len() <= 255);
        assert_eq!(domain.as_wire_bytes(), domain.to_lowercase_wire());
        let text = domain.to_string();
        assert!(text
            .trim_end_matches('.')
            .parse::<std::net::IpAddr>()
            .is_err());
    }
});
