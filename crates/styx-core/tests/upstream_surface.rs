//! The `Upstream` port carries no DNSSEC chain material (Phase 06, task 6d.4).
//!
//! A pool hands back forwarders and recursors behind this one port, so a "chain material
//! observed en route" member would be permanently empty for every forwarder, and nothing at
//! the call site would say so. The validator gets its material through its own
//! `ChainSource` port instead. These checks fail the moment the port grows such a member:
//! the first two at compile time for any new method or response field, the third for a
//! DNSSEC-shaped name anywhere in the port's source, default methods included.

use std::time::{Duration, Instant};

use styx_core::{Upstream, UpstreamError, UpstreamId, UpstreamKind, UpstreamResponse};
use styx_proto::{Header, Message, Opcode, Question};

const PORT_SOURCE: &str = include_str!("../src/domain/upstream.rs");

/// Words that name DNSSEC chain material. Request flags (DO, CD) are inputs every
/// upstream kind honours, so they are not on the list.
const CHAIN_MATERIAL_WORDS: &[&str] = &[
    "anchor",
    "chain",
    "delegation",
    "dnskey",
    "dnssec",
    "ds",
    "material",
    "nsec",
    "nsec3",
    "proof",
    "referral",
    "rrsig",
    "signature",
    "trust",
];

/// Implements exactly the port's three methods: a fourth required method fails to compile.
struct ThreeMethods;

impl Upstream for ThreeMethods {
    fn id(&self) -> UpstreamId {
        UpstreamId::new("three-methods")
    }

    fn kind(&self) -> UpstreamKind {
        UpstreamKind::Forwarder
    }

    async fn resolve(
        &self,
        _query: &Question,
        _deadline: Instant,
    ) -> Result<UpstreamResponse, UpstreamError> {
        Err(UpstreamError::Timeout)
    }
}

#[test]
fn the_port_has_exactly_three_required_methods() {
    let upstream = ThreeMethods;
    assert_eq!(upstream.id(), UpstreamId::new("three-methods"));
    assert_eq!(upstream.kind(), UpstreamKind::Forwarder);
}

/// Names every field: a new field on the response fails to compile here.
#[test]
fn the_response_has_exactly_its_six_fields() {
    let response = UpstreamResponse {
        message: Message::new(Header::new_query(0, Opcode::Query, false)),
        answered_by: UpstreamId::new("forwarder"),
        kind: UpstreamKind::Forwarder,
        elapsed: Duration::ZERO,
        via_tcp: false,
        raced_count: 1,
    };

    let UpstreamResponse {
        message,
        answered_by,
        kind,
        elapsed,
        via_tcp,
        raced_count,
    } = response;

    assert!(message.answers.is_empty());
    assert_eq!(answered_by.as_str(), "forwarder");
    assert_eq!(kind, UpstreamKind::Forwarder);
    assert_eq!(elapsed, Duration::ZERO);
    assert!(!via_tcp);
    assert_eq!(raced_count, 1);
}

#[test]
fn no_identifier_in_the_port_names_chain_material() {
    let offending: Vec<String> = code_words(PORT_SOURCE)
        .into_iter()
        .filter(|word| names_chain_material(word))
        .collect();

    assert!(
        offending.is_empty(),
        "the Upstream port names DNSSEC chain material ({offending:?}); \
         give the validator a ChainSource adapter instead"
    );
}

#[test]
fn the_scan_finds_a_chain_material_member() {
    for member in [
        "fn chain_material(&self) -> Vec<Record>;",
        "fn records(&self) -> Vec<DsRecord>;",
        "fn records(&self) -> Vec<DSRecord>;",
        "fn records(&self) -> Vec<DNSKEYRecord>;",
        "fn signatures(&self) -> Vec<Record> { Vec::new() }",
        "fn proofs(&self) -> Vec<Record> { Vec::new() }",
        "fn rrsigs(&self) -> Vec<Record> { Vec::new() }",
        "fn records(&self) -> Vec<RRSIG> { Vec::new() }",
        "fn records(&self) -> Vec<RRSIGs>;",
        "fn records(&self) -> Vec<DSs>;",
        "const DS: u16 = 43;",
        "fn nsec3s(&self) -> Vec<Record>;",
    ] {
        let words = code_words(member);

        assert!(
            words.iter().any(|word| names_chain_material(word)),
            "{member}: {words:?}"
        );
    }
}

#[test]
fn the_scan_accepts_names_that_only_contain_such_a_word() {
    for member in ["fn seconds(&self) -> u64;", "fn odds(&self) -> UDPSocket;"] {
        let words = code_words(member);

        assert!(
            !words.iter().any(|word| names_chain_material(word)),
            "{member}: {words:?}"
        );
    }
}

/// The port's documentation may name what the port leaves out, in either comment syntax.
#[test]
fn the_scan_skips_comments_and_nothing_after_them() {
    let source = "
        /* A chain /* of DS */ and
           RRSIG records // */ fn first(&self);
        // DNSKEY /* and NSEC
        fn second(&self); /** proof */ fn third(&self); // trust
    ";

    assert_eq!(
        code_words(source),
        ["fn", "first", "self", "fn", "second", "self", "fn", "third", "self"]
    );
}

/// Whether `word` is one of [`CHAIN_MATERIAL_WORDS`], in the singular or the plural.
fn names_chain_material(word: &str) -> bool {
    let singular = word.strip_suffix('s').unwrap_or(word);
    CHAIN_MATERIAL_WORDS.contains(&word) || CHAIN_MATERIAL_WORDS.contains(&singular)
}

/// The lower-case words of every identifier outside comments, split at underscores and
/// at camel-case humps, so `chain_material` and `DsRecord` both yield their parts.
fn code_words(source: &str) -> Vec<String> {
    without_comments(source)
        .split(|c: char| !c.is_ascii_alphanumeric())
        .flat_map(camel_parts)
        .collect()
}

/// `source` with a space for every comment. Rust's block comments nest.
fn without_comments(source: &str) -> String {
    let mut code = String::new();
    let mut open_blocks = 0_usize;
    let mut rest = source;
    while let Some(letter) = rest.chars().next() {
        if let Some(inside) = rest.strip_prefix("/*") {
            open_blocks = open_blocks.saturating_add(1);
            rest = inside;
        } else if let (1.., Some(after)) = (open_blocks, rest.strip_prefix("*/")) {
            open_blocks = open_blocks.saturating_sub(1);
            code.push(' ');
            rest = after;
        } else if open_blocks == 0 && rest.starts_with("//") {
            rest = rest.trim_start_matches(|c| c != '\n');
        } else {
            if open_blocks == 0 {
                code.push(letter);
            }
            rest = rest.strip_prefix(letter).unwrap_or_default();
        }
    }
    code
}

/// Splits where a capital follows a lower-case letter or digit, and before the last capital
/// of an acronym that a word follows: `DSRecord` is `ds` and `record`, `RRSIG` is one word. A
/// lone `s` is the plural of the acronym, not a word: `RRSIGs` is `rrsigs`.
fn camel_parts(part: &str) -> Vec<String> {
    let letters: Vec<char> = part.chars().collect();
    let mut parts = Vec::new();
    let mut current = String::new();
    for (index, letter) in letters.iter().enumerate() {
        let previous = index.checked_sub(1).and_then(|before| letters.get(before));
        let next = index.checked_add(1).and_then(|after| letters.get(after));
        let after_word = previous.is_some_and(|before| !before.is_ascii_uppercase());
        let after_next = index.checked_add(2).and_then(|after| letters.get(after));
        let is_plural = next == Some(&'s') && !after_next.is_some_and(char::is_ascii_lowercase);
        let before_word = next.is_some_and(char::is_ascii_lowercase) && !is_plural;
        if letter.is_ascii_uppercase() && previous.is_some() && (after_word || before_word) {
            parts.push(std::mem::take(&mut current));
        }
        current.push(letter.to_ascii_lowercase());
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}
