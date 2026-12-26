//! Decides whether a staged body may replace the copy of a list that is in force.

use crate::domain::adlist::parser::without_byte_order_mark;
use crate::domain::adlist::{
    CollapseRatioError, DomainCounts, ParsedAdlist, RejectReason, StagingBuffer,
};

const MARKUP_PREFIXES: [&[u8]; 4] = [b"<!doctype", b"<html", b"<?xml", b"<head"];

/// The share of the previous count below which a list has collapsed, in `(0.0, 1.0]`.
///
/// Zero or less would accept any collapse, and more than one would reject a list that only
/// stayed the same; either would defeat the check.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CollapseRatio(f64);

impl CollapseRatio {
    /// Tolerates the churn of a maintained list and catches a truncated or replaced one.
    pub const DEFAULT: Self = Self(0.5);

    /// Creates a ratio.
    ///
    /// # Errors
    ///
    /// Returns [`CollapseRatioError`] for a value outside `(0.0, 1.0]`, or not a number.
    pub fn new(value: f64) -> Result<Self, CollapseRatioError> {
        if value > 0.0 && value <= 1.0 {
            return Ok(Self(value));
        }
        Err(CollapseRatioError(value))
    }

    /// Returns the ratio.
    #[must_use]
    pub const fn value(self) -> f64 {
        self.0
    }

    fn is_collapse(self, found: usize, previous: usize) -> bool {
        as_f64(found) < as_f64(previous) * self.0
    }
}

/// Converts a count exactly. One above `u32::MAX` is clamped, far beyond what a list whose
/// body is bounded in memory can hold.
fn as_f64(count: usize) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(u32::MAX))
}

/// The checks a staged body must pass, all of them, before it replaces anything.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SanityChecks {
    /// The fewest valid domains a list may have, blocked and allowed together. A repeat on the
    /// same side does not count.
    pub min_valid_domains: usize,
    /// The most domains a body may name, blocked and allowed together, repeats included. It
    /// bounds what a list takes once parsed, which is many times its body when the names are
    /// short.
    pub max_domains: usize,
    /// How far a list may shrink from its last good copy, in all its domains and in the
    /// blocked ones alone. Without the second, a list whose blocks turn into allows would
    /// keep its size and block nothing.
    pub collapse_ratio: CollapseRatio,
}

impl Default for SanityChecks {
    /// 50 domains is above what an error page yields and below any list worth subscribing to.
    /// Two million is twice the largest curated list measured (HaGeZi TIF, 972,901 in
    /// December 2026) and keeps the parsed names near 100 MB.
    fn default() -> Self {
        Self {
            min_valid_domains: 50,
            max_domains: 2_000_000,
            collapse_ratio: CollapseRatio::DEFAULT,
        }
    }
}

impl SanityChecks {
    /// Accepts or rejects a staged body whole, and drops it either way.
    ///
    /// `previous` is the size of the last good copy. A first ingest has none, so only the
    /// minimum count applies to it.
    ///
    /// # Errors
    ///
    /// Returns the [`RejectReason`] of the first check that fails.
    pub fn evaluate(
        &self,
        buffer: StagingBuffer,
        previous: Option<DomainCounts>,
    ) -> Result<ParsedAdlist, RejectReason> {
        if let Some(declared) = buffer.content_type().filter(|kind| kind.is_html()) {
            return Err(RejectReason::HtmlContentType(declared.essence().to_owned()));
        }
        if starts_like_markup(buffer.bytes()) {
            return Err(RejectReason::HtmlBodySniffed);
        }
        let parsed = ParsedAdlist::parse(buffer.bytes(), self.max_domains)?;
        let counts = parsed.domains().counts();
        let found = counts.total();
        if found < self.min_valid_domains {
            return Err(RejectReason::TooFewValidDomains {
                found,
                required: self.min_valid_domains,
                skipped_lines: parsed.skipped_lines(),
                format: parsed.format(),
            });
        }
        let Some(previous) = previous else {
            return Ok(parsed);
        };
        if self.collapse_ratio.is_collapse(found, previous.total()) {
            return Err(RejectReason::CountCollapsed {
                found,
                previous: previous.total(),
                format: parsed.format(),
            });
        }
        if self
            .collapse_ratio
            .is_collapse(counts.blocked, previous.blocked)
        {
            return Err(RejectReason::BlockedCollapsed {
                found: counts.blocked,
                previous: previous.blocked,
                format: parsed.format(),
            });
        }
        Ok(parsed)
    }
}

fn starts_like_markup(body: &[u8]) -> bool {
    let start = without_byte_order_mark(body.trim_ascii_start()).trim_ascii_start();
    MARKUP_PREFIXES.iter().any(|prefix| {
        start
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::adlist::{AdlistFormat, ContentType};

    fn staged(content_type: Option<&str>, body: &[u8]) -> StagingBuffer {
        let content_type = content_type.map(|value| ContentType::new(value.to_owned()));
        let mut buffer = StagingBuffer::new(content_type, body.len());
        buffer.push(body).unwrap();
        buffer
    }

    fn list_of(count: usize) -> String {
        (0..count)
            .map(|index| format!("0.0.0.0 ads{index}.example.com\n"))
            .collect()
    }

    fn adblock_list(blocked: usize, allowed: usize) -> String {
        let blocks = (0..blocked).map(|index| format!("||ads{index}.example.com^\n"));
        let allows = (0..allowed).map(|index| format!("@@||cdn{index}.example.com^\n"));
        blocks.chain(allows).collect()
    }

    const fn counts(blocked: usize, allowed: usize) -> DomainCounts {
        DomainCounts { blocked, allowed }
    }

    fn evaluate(count: usize, previous: Option<usize>) -> Result<ParsedAdlist, RejectReason> {
        let previous = previous.map(|blocked| counts(blocked, 0));
        SanityChecks::default().evaluate(staged(None, list_of(count).as_bytes()), previous)
    }

    #[test]
    fn a_body_served_as_html_is_rejected_even_when_it_holds_a_full_list() {
        let long_parameter = format!("text/html; {}", "x".repeat(4096));
        for (declared, reported) in [
            ("text/html", "text/html"),
            ("Text/HTML ; charset=utf-8", "Text/HTML"),
            ("text/html\t;charset=utf-8", "text/html"),
            ("application/xhtml+xml", "application/xhtml+xml"),
            (long_parameter.as_str(), "text/html"),
        ] {
            let verdict = SanityChecks::default()
                .evaluate(staged(Some(declared), list_of(100).as_bytes()), None);
            assert_eq!(
                verdict,
                Err(RejectReason::HtmlContentType(reported.to_owned()))
            );
        }
    }

    #[test]
    fn a_body_that_starts_like_a_page_is_rejected_whatever_its_declared_type() {
        for start in [
            "<!DOCTYPE html>",
            "<!doctype html>",
            "\u{feff}\r\n <html>",
            "\n\u{feff}<HEAD>",
            "<?xml version=\"1.0\"?>",
        ] {
            let body = format!("{start}\n{}", list_of(100));
            let verdict =
                SanityChecks::default().evaluate(staged(Some("text/plain"), body.as_bytes()), None);
            assert_eq!(verdict, Err(RejectReason::HtmlBodySniffed), "{start:?}");
        }
    }

    #[test]
    fn a_plain_text_list_is_accepted() {
        let buffer = staged(Some("text/plain; charset=utf-8"), list_of(100).as_bytes());
        let parsed = SanityChecks::default().evaluate(buffer, None).unwrap();
        assert_eq!(parsed.domains().blocked().len(), 100);
    }

    #[test]
    fn a_list_needs_fifty_valid_domains() {
        assert_eq!(
            evaluate(49, None),
            Err(RejectReason::TooFewValidDomains {
                found: 49,
                required: 50,
                skipped_lines: 0,
                format: AdlistFormat::HostsOrDomains,
            })
        );
        assert_eq!(evaluate(50, None).unwrap().domains().count(), 50);
    }

    #[test]
    fn allowed_domains_count_like_blocked_ones() {
        let evaluate = |body: String, previous: Option<usize>| {
            let previous = previous.map(|allowed| counts(0, allowed));
            SanityChecks::default().evaluate(staged(None, body.as_bytes()), previous)
        };

        let parsed = evaluate(adblock_list(30, 20), Some(100)).unwrap();
        assert_eq!(parsed.domains().blocked().len(), 30);
        assert_eq!(parsed.domains().allowed().len(), 20);
        assert_eq!(
            evaluate(adblock_list(30, 19), None),
            Err(RejectReason::TooFewValidDomains {
                found: 49,
                required: 50,
                skipped_lines: 0,
                format: AdlistFormat::Adblock,
            })
        );
        assert_eq!(
            evaluate(adblock_list(30, 20), Some(101)),
            Err(RejectReason::CountCollapsed {
                found: 50,
                previous: 101,
                format: AdlistFormat::Adblock,
            })
        );
    }

    #[test]
    fn a_repeated_domain_counts_once_towards_the_minimum_and_the_collapse() {
        let too_few = "ads.example.com\n".repeat(50);
        assert_eq!(
            SanityChecks::default().evaluate(staged(None, too_few.as_bytes()), None),
            Err(RejectReason::TooFewValidDomains {
                found: 1,
                required: 50,
                skipped_lines: 0,
                format: AdlistFormat::HostsOrDomains,
            })
        );
        let collapsed = list_of(100).repeat(10);
        assert_eq!(
            SanityChecks::default()
                .evaluate(staged(None, collapsed.as_bytes()), Some(counts(1000, 0))),
            Err(RejectReason::CountCollapsed {
                found: 100,
                previous: 1000,
                format: AdlistFormat::HostsOrDomains,
            })
        );
    }

    #[test]
    fn a_repeated_exception_counts_once_towards_the_minimum() {
        let body = "@@||cdn.example.com^\n".repeat(50);
        assert_eq!(
            SanityChecks::default().evaluate(staged(None, body.as_bytes()), None),
            Err(RejectReason::TooFewValidDomains {
                found: 1,
                required: 50,
                skipped_lines: 0,
                format: AdlistFormat::Adblock,
            })
        );
    }

    #[test]
    fn a_body_of_the_shortest_exceptions_is_rejected_at_the_domain_limit() {
        let checks = SanityChecks {
            max_domains: 1000,
            ..SanityChecks::default()
        };
        let evaluate = |count: usize| {
            let body = "@@||a.b^\n".repeat(count);
            checks.evaluate(staged(None, body.as_bytes()), None)
        };
        assert_eq!(
            evaluate(1001),
            Err(RejectReason::TooManyDomains { limit: 1000 })
        );
        assert!(matches!(
            evaluate(1000),
            Err(RejectReason::TooFewValidDomains { found: 1, .. })
        ));
    }

    #[test]
    fn lines_the_parser_skips_do_not_reject_a_list_and_do_not_count_towards_the_minimum() {
        let mut body = list_of(50);
        body.push_str("not a domain\n");
        let parsed = SanityChecks::default()
            .evaluate(staged(None, body.as_bytes()), None)
            .unwrap();
        assert_eq!(parsed.skipped_lines(), 1);

        let mut body = list_of(49);
        body.push_str("not a domain\n");
        assert_eq!(
            SanityChecks::default().evaluate(staged(None, body.as_bytes()), None),
            Err(RejectReason::TooFewValidDomains {
                found: 49,
                required: 50,
                skipped_lines: 1,
                format: AdlistFormat::HostsOrDomains,
            })
        );
    }

    #[test]
    fn a_list_may_shrink_to_half_and_no_further() {
        assert!(evaluate(500, Some(1000)).is_ok());
        assert_eq!(
            evaluate(499, Some(1000)),
            Err(RejectReason::CountCollapsed {
                found: 499,
                previous: 1000,
                format: AdlistFormat::HostsOrDomains,
            })
        );
    }

    #[test]
    fn the_blocked_domains_of_a_list_may_shrink_to_half_and_no_further_whatever_it_allows() {
        let evaluate = |blocked: usize, allowed: usize| {
            let body = adblock_list(blocked, allowed);
            SanityChecks::default()
                .evaluate(staged(None, body.as_bytes()), Some(counts(1000, 0)))
                .map(|parsed| parsed.domains().counts())
        };
        let collapsed_to = |found: usize| {
            Err(RejectReason::BlockedCollapsed {
                found,
                previous: 1000,
                format: AdlistFormat::Adblock,
            })
        };
        assert_eq!(evaluate(0, 500), collapsed_to(0));
        assert_eq!(evaluate(499, 501), collapsed_to(499));
        assert_eq!(evaluate(500, 1), Ok(counts(500, 1)));
    }

    #[test]
    fn a_list_that_blocked_nothing_has_no_blocks_to_lose() {
        let body = adblock_list(0, 60);
        let verdict = SanityChecks::default()
            .evaluate(staged(None, body.as_bytes()), Some(counts(0, 60)))
            .map(|parsed| parsed.domains().counts());
        assert_eq!(verdict, Ok(counts(0, 60)));
    }

    /// Held in an `f32`, 0.6 would be slightly more than 0.6 and reject the list of 600.
    #[test]
    fn a_ratio_with_no_exact_binary_form_still_accepts_a_list_at_its_boundary() {
        let checks = SanityChecks {
            collapse_ratio: CollapseRatio::new(0.6).unwrap(),
            ..SanityChecks::default()
        };
        let evaluate = |count| {
            checks.evaluate(
                staged(None, list_of(count).as_bytes()),
                Some(counts(1000, 0)),
            )
        };
        assert!(evaluate(600).is_ok());
        assert_eq!(
            evaluate(599),
            Err(RejectReason::CountCollapsed {
                found: 599,
                previous: 1000,
                format: AdlistFormat::HostsOrDomains,
            })
        );
    }

    #[test]
    fn configured_thresholds_replace_the_defaults() {
        let checks = SanityChecks {
            min_valid_domains: 3,
            max_domains: 12,
            collapse_ratio: CollapseRatio::new(1.0).unwrap(),
        };
        let accepts = |count: usize, previous: Option<usize>| {
            let previous = previous.map(|blocked| counts(blocked, 0));
            checks
                .evaluate(staged(None, list_of(count).as_bytes()), previous)
                .is_ok()
        };
        assert!(accepts(3, None));
        assert!(!accepts(2, None));
        assert!(accepts(10, Some(10)));
        assert!(!accepts(9, Some(10)));
        assert!(accepts(12, None));
        assert!(!accepts(13, None));
    }

    #[test]
    fn a_collapse_ratio_outside_its_range_is_refused() {
        for value in [0.0, -0.5, 1.01, f64::NAN, f64::INFINITY] {
            assert!(CollapseRatio::new(value).is_err(), "{value}");
        }
        assert_eq!(CollapseRatio::new(1.0).unwrap().value(), 1.0);
    }

    #[test]
    fn a_reason_tells_the_operator_what_happened() {
        let reason = RejectReason::CountCollapsed {
            found: 499,
            previous: 1000,
            format: AdlistFormat::HostsOrDomains,
        };
        assert_eq!(
            reason.describe(),
            "the list fell from 1000 to 499 valid domains"
        );
        let reason = RejectReason::BlockedCollapsed {
            found: 0,
            previous: 1000,
            format: AdlistFormat::Adblock,
        };
        assert_eq!(
            reason.describe(),
            "the blocked domains of the list fell from 1000 to 0"
        );
    }
}
