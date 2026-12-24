//! A lookup must not allocate, and neither must writing the rule it matched: they run for
//! every query styx answers or blocks.
//!
//! Alone in its file because the allocator it counts with is global to the test binary.

#![allow(clippy::unwrap_used)]

use std::alloc::System;
use std::cell::RefCell;
use std::fmt::Write;
use std::hint::black_box;

use stats_alloc::{Region, StatsAlloc};
use styx_filtering::{DomainRule, GroupId, GroupMask, MatcherSnapshot, RuleAction, Verdict};
use styx_proto::Name;

#[global_allocator]
static GLOBAL: StatsAlloc<System> = StatsAlloc::system();

/// The fewest allocations counted over several runs of `work`. The test harness has a thread
/// of its own that may allocate during one run; what `work` allocates is in all of them.
fn allocations(work: impl Fn()) -> usize {
    (0..10)
        .map(|_| {
            let region = Region::new(&GLOBAL);
            work();
            region.change().allocations
        })
        .min()
        .unwrap()
}

#[test]
fn matcher_lookup_does_not_allocate() {
    let name = |text: &str| Name::from_ascii(text).unwrap();
    let groups = GroupMask::from_group(GroupId::IMPLICIT);
    let blocked = name("example.com");
    let allowed = name("ok.example.com");
    let long_label = name("doubleclick.net");
    let snapshot = MatcherSnapshot::from_rules([
        DomainRule::new(&blocked, RuleAction::Block, groups).unwrap(),
        DomainRule::new(&allowed, RuleAction::Allow, groups).unwrap(),
        DomainRule::new(&long_label, RuleAction::Block, groups).unwrap(),
    ]);

    let is_blocked = |query: &Name| {
        matches!(
            snapshot.evaluate(black_box(query), groups),
            Verdict::Blocked { .. }
        )
    };
    let unmatched = name("Www.Example.NET");
    let covered = name("X.Ads.Example.Com");
    let rescued = name("X.OK.Example.Com");
    assert!(is_blocked(&covered) && !is_blocked(&rescued) && !is_blocked(&unmatched));
    // A node holds the first seven octets of its label, and the rest is compared elsewhere.
    let same_tail = name("X.DoubleClick.Net");
    let other_tail = name("X.DoubleClock.Net");
    assert!(is_blocked(&same_tail) && !is_blocked(&other_tail));
    for query in [&unmatched, &covered, &rescued, &same_tail, &other_tail] {
        let counted = allocations(|| {
            black_box(is_blocked(query));
        });
        assert_eq!(counted, 0, "{query}");
    }

    let Verdict::Blocked { rule } = snapshot.evaluate(&covered, groups) else {
        panic!("{covered} must be blocked");
    };
    let text = RefCell::new(String::with_capacity(64));
    let written = allocations(|| {
        let mut text = text.borrow_mut();
        text.clear();
        write!(text, "{rule}").unwrap();
    });
    assert_eq!(text.borrow().as_str(), "example.com.");
    assert_eq!(written, 0, "writing the rule");

    let copy = allocations(|| {
        black_box(covered.to_canonical());
    });
    assert_eq!(copy, 1, "the counter must see an allocation");
}
