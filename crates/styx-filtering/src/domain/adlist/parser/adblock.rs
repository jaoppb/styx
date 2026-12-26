//! Reads adblock-style rules that name a whole domain, and skips every other rule.
//!
//! The syntax is the one AdGuard documents for DNS lists
//! (<https://adguard-dns.io/kb/general/dns-filtering-syntax/>): `||` matches the start of a
//! hostname and any subdomain, `^` its end, and `@@` makes an exception. The same syntax
//! serves browsers, which can hide one element or refuse one path. DNS can only refuse the
//! whole name, so a rule that says less than that is never widened into one.

use styx_proto::Name;

use super::{parse_domain, ParsedAdlist};
use crate::domain::adlist::RejectReason;
use crate::domain::matcher::RuleAction;

const HEADER_START: &[u8] = b"[adblock";
const EXCEPTION: &[u8] = b"@@";
const HOSTNAME_START: &[u8] = b"||";
const HOSTNAME_END: &[u8] = b"^";
const END_POINTER: &[u8] = b"|";
const COSMETIC_MARKERS: [&[u8]; 10] = [
    b"##", b"#@#", b"#?#", b"#@?#", b"#$#", b"#@$#", b"#$?#", b"#@$?#", b"#%#", b"#@%#",
];

impl ParsedAdlist {
    /// Reads one line. `||domain^` blocks a domain and `@@||domain^` allows it, with every
    /// name below it.
    ///
    /// Everything else is skipped, a domain on its own included: in this syntax it does not
    /// cover the subdomains, as a rule here would, and browser lists have file names of the
    /// same shape, such as `_chartbeat.js`.
    pub(super) fn read_adblock_line(
        &mut self,
        line: &[u8],
        max_domains: usize,
    ) -> Result<(), RejectReason> {
        let line = line.trim_ascii();
        if line.is_empty() || is_comment(line) || is_header(line) {
            return Ok(());
        }
        let (action, pattern) = match line.strip_prefix(EXCEPTION) {
            Some(pattern) => (RuleAction::Allow, pattern),
            None => (RuleAction::Block, line),
        };
        let Some(domain) = parse_pattern(pattern) else {
            self.skip_line();
            if action == RuleAction::Allow {
                self.skipped_exceptions = self.skipped_exceptions.saturating_add(1);
            }
            return Ok(());
        };
        self.domains.add(action, domain, max_domains)
    }
}

/// Reads `||domain^` or `||domain^|`. The `^` already marks the end of the hostname and a
/// last `|` points to that same end, so both say the same.
///
/// A modifier follows the `^`, so a rule with one is refused whole: without it,
/// `||example.com^$dnstype=AAAA` would block far more than it asks for.
fn parse_pattern(pattern: &[u8]) -> Option<Name> {
    let domain = pattern
        .strip_suffix(END_POINTER)
        .unwrap_or(pattern)
        .strip_prefix(HOSTNAME_START)?
        .strip_suffix(HOSTNAME_END)?;
    parse_domain(std::str::from_utf8(domain).ok()?)
}

/// Returns true for a line that starts like a rule on a hostname, readable or not.
pub(super) fn is_hostname_rule(line: &[u8]) -> bool {
    line.strip_prefix(EXCEPTION)
        .unwrap_or(line)
        .starts_with(HOSTNAME_START)
}

/// Returns true for a header such as `[Adblock Plus 2.0]`.
pub(super) fn is_header(line: &[u8]) -> bool {
    line.get(..HEADER_START.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(HEADER_START))
}

/// A `#` starts a comment in a DNS list, but also a cosmetic rule for every site, such as
/// `##.banner`.
fn is_comment(line: &[u8]) -> bool {
    let is_cosmetic = COSMETIC_MARKERS
        .iter()
        .any(|marker| line.starts_with(marker));
    line.starts_with(b"!") || (line.starts_with(b"#") && !is_cosmetic)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::adlist::parser::tests::names;

    /// Parses `lines` below a header, so that no line depends on what the others look like.
    fn parse(lines: &str) -> ParsedAdlist {
        ParsedAdlist::parse(
            format!("[Adblock Plus 2.0]\n{lines}").as_bytes(),
            usize::MAX,
        )
        .unwrap()
    }

    #[test]
    fn a_rule_for_a_whole_domain_blocks_it() {
        let parsed = parse("||ads.example.com^\n  ||ADS.Example.NET^\r\n||my-ads.xn--p1ai^\n");
        assert_eq!(
            parsed.domains().blocked(),
            names(&["ads.example.com", "ads.example.net", "my-ads.xn--p1ai"])
        );
        assert_eq!(parsed.domains().allowed(), []);
        assert_eq!(parsed.skipped_lines(), 0);
    }

    #[test]
    fn an_exception_for_a_whole_domain_allows_it_and_blocks_nothing() {
        let parsed = parse("||example.com^\n@@||cdn.example.com^\n");
        assert_eq!(parsed.domains().blocked(), names(&["example.com"]));
        assert_eq!(parsed.domains().allowed(), names(&["cdn.example.com"]));
        assert_eq!(parsed.domains().count(), 2);
        assert_eq!(parsed.skipped_lines(), 0);
        assert_eq!(parsed.skipped_exceptions(), 0);
    }

    #[test]
    fn a_pointer_after_the_end_of_the_hostname_changes_nothing() {
        let parsed = parse("||example.com^|\n@@||cdn.example.com^|\n");
        assert_eq!(parsed.domains().blocked(), names(&["example.com"]));
        assert_eq!(parsed.domains().allowed(), names(&["cdn.example.com"]));
        assert_eq!(parsed.skipped_lines(), 0);
    }

    #[test]
    fn comments_headers_and_blank_lines_are_neither_rules_nor_skipped_lines() {
        let parsed =
            parse("! ||a.example.com^\n!\n!#if x\n# ||b.example.com^\n#\n\n  \n[Adblock Plus]\n");
        assert_eq!(parsed.domains().count(), 0);
        assert_eq!(parsed.skipped_lines(), 0);

        let body = b"[Adblock Plus 2.0]\n! caf\xE9\n# caf\xE9\n";
        let parsed = ParsedAdlist::parse(body, usize::MAX).unwrap();
        assert_eq!(parsed.domains().count(), 0);
        assert_eq!(parsed.skipped_lines(), 0);
    }

    #[test]
    fn a_byte_order_mark_hides_neither_the_header_nor_the_first_rule() {
        let body = "\u{FEFF}[Adblock Plus 2.0]\n_chartbeat.js\n";
        let parsed = ParsedAdlist::parse(body.as_bytes(), usize::MAX).unwrap();
        assert_eq!(parsed.domains().count(), 0);
        assert_eq!(parsed.skipped_lines(), 1);

        let body = "\u{FEFF}||ads.example.com^\n";
        let parsed = ParsedAdlist::parse(body.as_bytes(), usize::MAX).unwrap();
        assert_eq!(parsed.domains().blocked(), names(&["ads.example.com"]));
        assert_eq!(parsed.skipped_lines(), 0);
    }

    #[test]
    fn a_rule_that_is_not_for_a_whole_domain_is_skipped_and_counted() {
        for rule in [
            "example.com##.banner",
            "example.com#@#.ad",
            "example.com,example.net##.ad",
            "##.banner",
            "#@#.ad",
            "#?#.ad:has(a)",
            "#@?#.ad:has(a)",
            "#$#.ad { display: none; }",
            "#@$#.ad { display: none; }",
            "#$?#.ad:has(a) { display: none; }",
            "#@$?#.ad:has(a) { display: none; }",
            "#%#window.ads = 1;",
            "#@%#window.ads = 1;",
            "[$path=/page]##.banner",
            "$$script",
            "||example.com/ads.js",
            "||example.com/ads^",
            "||example.com:8080^",
            "/ads.js",
            "example.com",
            "example.com^",
            "|example.com^",
            "0.0.0.0 example.com",
            "||example.com",
            "||example.com|",
            "||example.com.",
            "||example.com^||",
            "||example.com^|$important",
            "||example.com|^",
            "||*.example.com^",
            "||ads*.example.com^",
            "||example.*^",
            r"/^ads\.example\.com$/",
            "||example.com ^",
            "||example.com^ # why",
            "||caf\u{e9}.example.com^",
        ] {
            for (line, exceptions) in [(rule.to_owned(), 0), (format!("@@{rule}"), 1)] {
                let parsed = parse(&line);
                assert_eq!(parsed.domains().count(), 0, "{line}");
                assert_eq!(parsed.skipped_lines(), 1, "{line}");
                assert_eq!(parsed.skipped_exceptions(), exceptions, "{line}");
            }
        }
    }

    #[test]
    fn a_rule_with_a_modifier_is_skipped_whole() {
        for modifier in [
            "important",
            "dnstype=AAAA",
            "client=192.168.0.0/24",
            "third-party",
            "badfilter",
            "unknown",
            "",
        ] {
            for (start, exceptions) in [("", 0), ("@@", 1)] {
                let line = format!("{start}||example.com^${modifier}");
                let parsed = parse(&line);
                assert_eq!(parsed.domains().count(), 0, "{line}");
                assert_eq!(parsed.skipped_lines(), 1, "{line}");
                assert_eq!(parsed.skipped_exceptions(), exceptions, "{line}");
            }
        }
    }

    #[test]
    fn a_domain_is_valid_by_the_same_rules_as_in_the_other_formats() {
        for domain in [
            "com",
            "192.0.2.1",
            "localhost.localdomain",
            "a..example",
            "",
        ] {
            for start in ["", "@@"] {
                let line = format!("{start}||{domain}^");
                let parsed = parse(&line);
                assert_eq!(parsed.domains().count(), 0, "{line}");
                assert_eq!(parsed.skipped_lines(), 1, "{line}");
            }
        }
    }

    /// The allow is refused as well: `@@||ip6.arpa^` in one list would unblock every phishing
    /// name that any other list blocks below it.
    #[test]
    fn a_zone_directly_under_arpa_is_neither_blocked_nor_allowed() {
        let parsed = parse("||home.arpa^\n@@||in-addr.arpa^\n@@||ip6.arpa^|\n");
        assert_eq!(parsed.domains().count(), 0);
        assert_eq!(parsed.skipped_lines(), 3);

        let parsed = parse("||phish.8.b.d.0.ip6.arpa^\n@@||nas.home.arpa^\n");
        assert_eq!(
            parsed.domains().blocked(),
            names(&["phish.8.b.d.0.ip6.arpa"])
        );
        assert_eq!(parsed.domains().allowed(), names(&["nas.home.arpa"]));
    }

    #[test]
    fn a_domain_repeated_is_kept_once_on_each_side() {
        let parsed = parse(
            "||b.example.com^\n||a.example.com^\n||B.example.com^\n\
             @@||b.example.com^\n@@||a.example.org^\n@@||b.example.com^|\n",
        );
        assert_eq!(
            parsed.domains().blocked(),
            names(&["a.example.com", "b.example.com"])
        );
        assert_eq!(
            parsed.domains().allowed(),
            names(&["a.example.org", "b.example.com"])
        );
        assert_eq!(parsed.domains().count(), 4);
        assert_eq!(parsed.skipped_lines(), 0);
    }

    #[test]
    fn a_body_that_names_more_domains_than_allowed_is_given_up() {
        for body in [
            "||a.b^\n||a.c^\n||a.d^\n",
            "@@||a.b^\n@@||a.c^\n@@||a.d^\n",
            "||a.b^\n@@||a.c^\n||a.d^\n",
            "||a.b^\n||a.c^\n@@||a.b^\n",
        ] {
            let parsed = ParsedAdlist::parse(body.as_bytes(), 3).unwrap();
            assert_eq!(parsed.domains().count(), 3, "{body:?}");
            assert_eq!(
                ParsedAdlist::parse(body.as_bytes(), 2),
                Err(RejectReason::TooManyDomains { limit: 2 }),
                "{body:?}"
            );
        }
    }

    #[test]
    fn an_adblock_rule_never_blocks_the_site_it_applies_to() {
        let parsed = ParsedAdlist::parse(
            b"example.com##.banner\nexample.com#@#.ad\n||ads.example.com^\n\
            @@||example.com^\nexample.com,example.net##.ad\n",
            usize::MAX,
        )
        .unwrap();
        assert_eq!(parsed.domains().blocked(), names(&["ads.example.com"]));
        assert_eq!(parsed.domains().allowed(), names(&["example.com"]));
        assert_eq!(parsed.skipped_lines(), 3);
    }
}
