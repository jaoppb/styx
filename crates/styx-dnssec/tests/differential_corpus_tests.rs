//! Nothing runs the differential corpus before task 6d.8, so this is what notices a typo in
//! an expected outcome until then.

#![allow(clippy::expect_used)]

use std::collections::HashSet;

use styx_proto::Name;

const CORPUS: &str = include_str!("../differential/corpus.txt");
const TYPES: [&str; 3] = ["A", "SOA", "HINFO"];
const RCODES: [&str; 3] = ["NOERROR", "NXDOMAIN", "SERVFAIL"];
const VERDICTS: [&str; 4] = ["Secure", "Insecure", "Bogus", "Indeterminate"];

/// What is wrong with one corpus line, if anything.
fn defect(line: &str) -> Option<&'static str> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let [name, rtype, rcode, ad, verdict, hard_fail] = fields.as_slice() else {
        return Some("expected six fields");
    };
    let refused = matches!(*verdict, "Bogus" | "Indeterminate");
    let after_the_flip = if refused { "SERVFAIL" } else { rcode };
    let checks = [
        (Name::from_ascii(name).is_ok(), "bad name"),
        (name.ends_with('.'), "name is not absolute"),
        (TYPES.contains(rtype), "unknown type"),
        (RCODES.contains(rcode), "unknown RCODE"),
        (VERDICTS.contains(verdict), "unknown verdict"),
        (["ad", "-"].contains(ad), "AD is neither ad nor -"),
        (
            (*ad == "ad") == (*verdict == "Secure"),
            "AD belongs to Secure, and only to it",
        ),
        (
            *hard_fail == after_the_flip,
            "only a refused verdict changes the RCODE, to SERVFAIL",
        ),
    ];
    checks
        .into_iter()
        .find_map(|(holds, defect)| (!holds).then_some(defect))
}

#[test]
fn every_corpus_line_states_a_coherent_outcome() {
    let mut questions = HashSet::new();
    let mut defects = Vec::new();
    for (index, line) in CORPUS.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let question: Vec<&str> = line.split_whitespace().take(2).collect();
        let repeated = !questions.insert(question);
        let found = defect(line).or(repeated.then_some("asked twice"));
        defects.extend(found.map(|defect| (index.saturating_add(1), defect)));
    }

    assert!(!questions.is_empty());
    assert_eq!(defects, Vec::new());
}

#[test]
fn a_typo_in_an_expected_outcome_is_found() {
    for (line, expected) in [
        ("isc.org. A NOERROR ad Secure", "expected six fields"),
        ("isc..org. A NOERROR ad Secure NOERROR", "bad name"),
        ("isc.org. Q NOERROR ad Secure NOERROR", "unknown type"),
        ("isc.org. A NOEROR ad Secure NOEROR", "unknown RCODE"),
        ("isc.org. A NOERROR - Insecur NOERROR", "unknown verdict"),
        (
            "isc.org. A NOERROR ad Insecure NOERROR",
            "AD belongs to Secure, and only to it",
        ),
        (
            "isc.org. A NOERROR - Bogus NOERROR",
            "only a refused verdict changes the RCODE, to SERVFAIL",
        ),
    ] {
        assert_eq!(defect(line), Some(expected), "{line}");
    }
}
