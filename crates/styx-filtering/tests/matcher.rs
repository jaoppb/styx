//! Which names a rule covers, through the public API.

#![allow(clippy::unwrap_used)]

use styx_filtering::{DomainRule, GroupId, GroupMask, MatcherSnapshot, RuleAction, Verdict};
use styx_proto::{Label, Name};

fn name(text: &str) -> Name {
    Name::from_ascii(text).unwrap()
}

fn everyone() -> GroupMask {
    GroupMask::from_group(GroupId::IMPLICIT)
}

fn blocking(domains: &[Name]) -> MatcherSnapshot {
    MatcherSnapshot::from_rules(
        domains
            .iter()
            .map(|domain| DomainRule::new(domain, RuleAction::Block, everyone()).unwrap()),
    )
}

/// The domain of the rule that blocks `query`, if one does.
fn blocked_by(snapshot: &MatcherSnapshot, query: &str) -> Option<String> {
    match snapshot.evaluate(&name(query), everyone()) {
        Verdict::Blocked { rule } => Some(rule.to_string()),
        Verdict::Allowed { .. } => None,
    }
}

#[test]
fn matcher_block_covers_the_domain_and_every_name_below_it() {
    let snapshot = blocking(&[name("ads.example.com")]);
    for covered in [
        "ads.example.com",
        "x.ads.example.com",
        "y.x.ads.example.com",
    ] {
        assert_eq!(
            blocked_by(&snapshot, covered).as_deref(),
            Some("ads.example.com."),
            "{covered}"
        );
    }
    for outside in [
        "example.com",
        "bads.example.com",
        "ads.example.com.net",
        "com",
        ".",
    ] {
        assert_eq!(blocked_by(&snapshot, outside), None, "{outside}");
    }
}

#[test]
fn matcher_ignores_case_and_the_trailing_dot() {
    for rule in ["ads.example.com", "ADS.Example.COM."] {
        let snapshot = blocking(&[name(rule)]);
        for query in ["ads.example.com", "ADS.Example.COM.", "aDs.eXample.com"] {
            assert_eq!(
                blocked_by(&snapshot, query).as_deref(),
                Some("ads.example.com."),
                "rule {rule}, query {query}"
            );
        }
    }
}

#[test]
fn matcher_reports_the_longest_blocked_domain() {
    let snapshot = blocking(&[name("ads.example.com"), name("example.com")]);
    let rule = |query| blocked_by(&snapshot, query);
    assert_eq!(
        rule("x.ads.example.com").as_deref(),
        Some("ads.example.com.")
    );
    assert_eq!(rule("www.example.com").as_deref(), Some("example.com."));
}

#[test]
fn matcher_finds_every_domain_whatever_the_rule_order() {
    let mut domains: Vec<Name> = (0..200)
        .map(|number| name(&format!("host{number}.Zone{}.test", number & 7)))
        .chain(["x.B.test", "B.test", "a.test", "b.test", "y.b.test"].map(name))
        .collect();
    let ordered = blocking(&domains);
    domains.reverse();
    let reversed = blocking(&domains);
    for domain in &domains {
        let expected = Some(domain.to_canonical().to_string());
        assert_eq!(blocked_by(&ordered, &domain.to_string()), expected);
        assert_eq!(blocked_by(&reversed, &domain.to_string()), expected);
    }
    assert_eq!(blocked_by(&ordered, "zone1.test"), None);
    assert_eq!(blocked_by(&ordered, "host200.zone0.test"), None);
}

#[test]
fn matcher_covers_a_single_label_name() {
    let snapshot = blocking(&[name("localhost")]);
    assert_eq!(
        blocked_by(&snapshot, "localhost").as_deref(),
        Some("localhost.")
    );
    assert_eq!(blocked_by(&snapshot, "local"), None);
}

#[test]
fn matcher_compares_labels_as_octets() {
    let dot_inside = Name::new(vec![
        Label::new(b"ads.example".to_vec()).unwrap(),
        Label::new(b"com".to_vec()).unwrap(),
    ])
    .unwrap();
    let snapshot = blocking(&[name("ads.example.com")]);
    assert_eq!(
        snapshot.evaluate(&dot_inside, everyone()),
        Verdict::Allowed { overridden: None }
    );
}

/// Labels on both sides of the seven octets that a node holds itself, and pairs that differ
/// only in length, only after those octets or only in their last one.
#[test]
fn matcher_tells_similar_labels_apart() {
    let labels: Vec<Vec<u8>> = vec![
        b"abcdef".to_vec(),
        b"abcdefg".to_vec(),
        b"abcdefgh".to_vec(),
        b"abcdefgi".to_vec(),
        b"abcdefghi".to_vec(),
        b"abcdefghj".to_vec(),
        b"abcdef\0".to_vec(),
        b"abcdef\0\0".to_vec(),
        b"abcdefg\0".to_vec(),
        b"abcdefg\xFF".to_vec(),
        b"\0".to_vec(),
        b"\0\0".to_vec(),
        b"\xFF".to_vec(),
        vec![0xFF; 7],
        vec![0xFF; 8],
        vec![b'a'; 63],
        [vec![b'a'; 62], vec![b'b']].concat(),
        [vec![b'a'; 62], vec![0xFF]].concat(),
    ];
    let domains: Vec<Name> = labels
        .iter()
        .map(|label| {
            let parent = Label::new(b"test".to_vec()).unwrap();
            Name::new(vec![Label::new(label.clone()).unwrap(), parent]).unwrap()
        })
        .collect();
    let everything = blocking(&domains);
    for (position, domain) in domains.iter().enumerate() {
        let uppercase = Name::from_wire(
            domain
                .as_wire_bytes()
                .iter()
                .map(u8::to_ascii_uppercase)
                .collect(),
        );
        for query in [domain, &uppercase] {
            let Verdict::Blocked { rule } = everything.evaluate(query, everyone()) else {
                panic!("{query} must be blocked");
            };
            assert_eq!(rule.to_string(), domain.to_string());
        }
        let mut others = domains.clone();
        others.remove(position);
        assert_eq!(
            blocking(&others).evaluate(domain, everyone()),
            Verdict::Allowed { overridden: None },
            "{domain} has no rule of its own"
        );
    }
}

#[test]
fn matcher_verdicts_are_equal_when_their_rules_are() {
    let snapshot = blocking(&["example.com", "ads.example.com", "img.example.com"].map(name));
    let (first, second) = (name("a.example.com"), name("b.c.EXAMPLE.com"));
    let other = name("ads.example.com");
    let verdict = snapshot.evaluate(&first, everyone());
    assert_eq!(verdict, snapshot.evaluate(&second, everyone()));
    assert_ne!(verdict, snapshot.evaluate(&other, everyone()));
    let same_depth = name("img.example.com");
    assert_ne!(
        snapshot.evaluate(&other, everyone()),
        snapshot.evaluate(&same_depth, everyone())
    );
}

#[test]
fn matcher_handles_the_deepest_name() {
    let deepest = name(&vec!["a"; 127].join("."));
    let parent = deepest.parent().unwrap();
    let snapshot = blocking(&[deepest.clone(), parent.clone()]);
    assert_eq!(
        blocked_by(&snapshot, &deepest.to_string()),
        Some(deepest.to_string())
    );
    assert_eq!(
        blocked_by(&snapshot, &parent.to_string()),
        Some(parent.to_string())
    );
}

#[test]
fn matcher_without_rules_allows_everything() {
    let snapshot = MatcherSnapshot::from_rules([]);
    for query in ["example.com", "."] {
        assert_eq!(blocked_by(&snapshot, query), None);
    }
}

#[test]
fn matcher_snapshot_is_shared_between_threads() {
    fn assert_shareable<T: Send + Sync + 'static>() {}
    assert_shareable::<MatcherSnapshot>();
}
