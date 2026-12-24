//! Allow over block, and the isolation between groups.

#![allow(clippy::unwrap_used)]

use styx_filtering::{DomainRule, GroupId, GroupMask, MatcherSnapshot, RuleAction, Verdict};
use styx_proto::Name;

fn name(text: &str) -> Name {
    Name::from_ascii(text).unwrap()
}

fn group(index: u8) -> GroupMask {
    GroupMask::from_group(GroupId::new(index).unwrap())
}

struct Rule {
    domain: Name,
    action: RuleAction,
    groups: GroupMask,
}

fn allow(domain: &str, groups: GroupMask) -> Rule {
    Rule {
        domain: name(domain),
        action: RuleAction::Allow,
        groups,
    }
}

fn block(domain: &str, groups: GroupMask) -> Rule {
    Rule {
        domain: name(domain),
        action: RuleAction::Block,
        groups,
    }
}

fn compile<'list>(rules: impl IntoIterator<Item = &'list Rule>) -> MatcherSnapshot {
    MatcherSnapshot::from_rules(
        rules
            .into_iter()
            .map(|rule| DomainRule::new(&rule.domain, rule.action, rule.groups).unwrap()),
    )
}

fn is_blocked(snapshot: &MatcherSnapshot, query: &str, groups: GroupMask) -> bool {
    matches!(
        snapshot.evaluate(&name(query), groups),
        Verdict::Blocked { .. }
    )
}

#[test]
fn precedence_allow_below_a_block_reopens_only_its_own_names() {
    let snapshot = compile(&[
        block("example.com", group(0)),
        allow("ok.example.com", group(0)),
    ]);
    assert!(!is_blocked(&snapshot, "a.ok.example.com", group(0)));
    assert!(!is_blocked(&snapshot, "ok.example.com", group(0)));
    assert!(is_blocked(&snapshot, "b.example.com", group(0)));
    assert!(is_blocked(&snapshot, "example.com", group(0)));
}

#[test]
fn precedence_allow_beats_a_more_specific_block() {
    let snapshot = compile(&[
        allow("example.com", group(0)),
        block("ads.example.com", group(0)),
    ]);
    assert!(!is_blocked(&snapshot, "x.ads.example.com", group(0)));
}

#[test]
fn precedence_allow_beats_a_block_on_the_same_domain_in_another_spelling() {
    let snapshot = compile(&[
        allow("CDN.Example.COM.", group(0)),
        block("cdn.example.com", group(0)),
    ]);
    assert!(!is_blocked(&snapshot, "cdn.example.com", group(0)));
}

#[test]
fn precedence_verdict_names_both_rules_of_an_overridden_block() {
    let snapshot = compile(&[
        block("example.com", group(0)),
        allow("ok.example.com", group(0)),
    ]);
    let query = name("a.OK.example.com");
    let Verdict::Allowed {
        overridden: Some(overridden),
    } = snapshot.evaluate(&query, group(0))
    else {
        panic!("the allow must be reported as beating the block");
    };
    assert_eq!(overridden.allow.to_string(), "ok.example.com.");
    assert_eq!(overridden.block.to_string(), "example.com.");
}

#[test]
fn precedence_verdict_names_the_longest_of_two_allows() {
    let snapshot = compile(&[
        block("com", group(0)),
        allow("example.com", group(0)),
        allow("ok.example.com", group(0)),
    ]);
    let query = name("a.ok.example.com");
    let Verdict::Allowed {
        overridden: Some(overridden),
    } = snapshot.evaluate(&query, group(0))
    else {
        panic!("the allows must be reported as beating the block");
    };
    assert_eq!(overridden.allow.to_string(), "ok.example.com.");
    assert_eq!(overridden.block.to_string(), "com.");
}

#[test]
fn precedence_allow_without_a_block_is_a_plain_allowed() {
    let snapshot = compile(&[allow("example.com", group(0))]);
    assert_eq!(
        snapshot.evaluate(&name("example.com"), group(0)),
        Verdict::Allowed { overridden: None }
    );
}

#[test]
fn precedence_allow_of_one_group_does_not_rescue_another() {
    let snapshot = compile(&[
        block("example.com", group(1).union(group(2))),
        allow("example.com", group(1)),
    ]);
    assert!(!is_blocked(&snapshot, "example.com", group(1)));
    assert!(is_blocked(&snapshot, "example.com", group(2)));
    assert!(!is_blocked(&snapshot, "example.com", group(3)));
    assert!(!is_blocked(
        &snapshot,
        "example.com",
        group(1).union(group(2))
    ));
}

#[test]
fn precedence_verdict_skips_a_longer_domain_of_another_group() {
    let snapshot = compile(&[
        block("example.com", group(1)),
        block("ads.example.com", group(2)),
        allow("ok.ads.example.com", group(1)),
        allow("a.ok.ads.example.com", group(2)),
    ]);
    let blocked = name("x.ads.example.com");
    let rescued = name("a.ok.ads.example.com");
    for (groups, block, allow) in [
        (group(1), "example.com.", "ok.ads.example.com."),
        (group(2), "ads.example.com.", "a.ok.ads.example.com."),
    ] {
        let Verdict::Blocked { rule } = snapshot.evaluate(&blocked, groups) else {
            panic!("{blocked} must be blocked for {groups:?}");
        };
        assert_eq!(rule.to_string(), block);
        let Verdict::Allowed {
            overridden: Some(overridden),
        } = snapshot.evaluate(&rescued, groups)
        else {
            panic!("{rescued} must be rescued for {groups:?}");
        };
        assert_eq!(overridden.allow.to_string(), allow);
        assert_eq!(overridden.block.to_string(), block);
    }
}

#[test]
fn precedence_duplicate_blocks_add_up_their_groups() {
    let snapshot = compile(&[
        block("example.com", group(1)),
        block("EXAMPLE.com", group(63)),
        block("example.com", group(1)),
    ]);
    assert!(is_blocked(&snapshot, "example.com", group(1)));
    assert!(is_blocked(&snapshot, "example.com", group(63)));
    assert!(!is_blocked(&snapshot, "example.com", group(2)));
}

/// Every name of one to three labels over a two-letter alphabet, shortest first.
fn small_world() -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut longest = vec![String::new()];
    for _ in 0..3 {
        longest = longest
            .iter()
            .flat_map(|parent| ["a", "b"].map(|label| format!("{label}.{parent}")))
            .collect();
        names.extend(longest.iter().cloned());
    }
    names
}

/// The subset of `rules` whose bits are set in `selection`.
fn select(rules: &[Rule], selection: u32) -> impl Iterator<Item = &Rule> {
    rules
        .iter()
        .enumerate()
        .filter(move |(position, _)| selection & (1 << position) != 0)
        .map(|(_, rule)| rule)
}

/// Every combination of block rules on six domains, with an allow added for each name that
/// can be asked: the allow must win in all of them.
#[test]
fn precedence_adding_an_allow_always_yields_allowed() {
    let both = group(3).union(group(4));
    let world = small_world();
    let blocks: Vec<Rule> = world
        .iter()
        .take(6)
        .map(|domain| block(domain, both))
        .collect();
    for query in &world {
        let added = allow(query, group(3));
        for selection in 0..(1 << blocks.len()) {
            let snapshot = compile(select(&blocks, selection).chain([&added]));
            for groups in [group(3), both] {
                assert!(
                    !is_blocked(&snapshot, query, groups),
                    "{query} blocked by {selection:b}"
                );
            }
        }
    }
}

/// Every combination of block and allow rules on six domains, against the definition of the
/// verdict applied to the plain list of rules.
#[test]
fn precedence_agrees_with_a_scan_of_the_rules() {
    let world = small_world();
    let rules: Vec<Rule> = world
        .iter()
        .take(6)
        .flat_map(|domain| [block(domain, group(0)), allow(domain, group(0))])
        .collect();
    let queries: Vec<Name> = world.iter().map(|query| name(query)).collect();
    for selection in 0..(1 << rules.len()) {
        let snapshot = compile(select(&rules, selection));
        for query in &queries {
            let covered_by = |action| {
                select(&rules, selection)
                    .any(|rule| rule.action == action && query.is_subdomain_of(&rule.domain))
            };
            let expected = covered_by(RuleAction::Block) && !covered_by(RuleAction::Allow);
            let verdict = snapshot.evaluate(query, group(0));
            assert_eq!(
                matches!(verdict, Verdict::Blocked { .. }),
                expected,
                "{query} with rules {selection:b}"
            );
        }
    }
}
