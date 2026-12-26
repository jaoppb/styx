//! Tells which syntax an adlist is written in.

use std::fmt;

use super::{adblock, hosts};

/// Enough that a few stray lines at the top of a list do not outnumber the rest, and few
/// enough that a large list of rules or entries is not read twice.
const SAMPLE_SIZE: usize = 1000;

/// The syntax of a whole adlist.
///
/// Hosts entries and plain domains share a variant because neither can be taken for the
/// other, so they are told apart line by line and a list may mix them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdlistFormat {
    /// Hosts entries (`0.0.0.0 ads.example.com`), plain domains, or both.
    HostsOrDomains,
    /// Adblock-style rules (`||ads.example.com^`).
    Adblock,
}

impl fmt::Display for AdlistFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::HostsOrDomains => "hosts or domains",
            Self::Adblock => "adblock",
        })
    }
}

impl AdlistFormat {
    /// Detects the format from two kinds of line: rules on a hostname, which start with `||`
    /// or `@@||`, and entries, which have the shape of a hosts entry or of a plain domain. An
    /// adblock header above the first of them decides. Without one, the majority does, so
    /// that a stray line of the other format costs that line and not the whole list.
    ///
    /// Only the first [`SAMPLE_SIZE`] of those lines count, so a large list is decided near
    /// its top. A body with fewer of them, such as one of comments, blank lines or cosmetic
    /// rules, is read to the end: a cap on the lines examined would let a long comment header
    /// hide the rules.
    pub(super) fn detect(body: &[u8]) -> Self {
        let mut rules = 0_usize;
        let mut entries = 0_usize;
        for line in body.split(|byte| *byte == b'\n') {
            let line = line.trim_ascii_start();
            if rules == 0 && entries == 0 && adblock::is_header(line) {
                return Self::Adblock;
            }
            if adblock::is_hostname_rule(line) {
                rules = rules.saturating_add(1);
            } else if hosts::is_entry(line) {
                entries = entries.saturating_add(1);
            }
            if rules.saturating_add(entries) >= SAMPLE_SIZE {
                break;
            }
        }
        if rules > entries {
            return Self::Adblock;
        }
        Self::HostsOrDomains
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sample_of_each_supported_format_is_recognised() {
        for (sample, format) in [
            (
                "# Title: hosts\n127.0.0.1 localhost\n::1 localhost\n0.0.0.0 ads.example.com\n",
                AdlistFormat::HostsOrDomains,
            ),
            (
                "# Title: domains\nads.example.com\ntracker.example.net\n",
                AdlistFormat::HostsOrDomains,
            ),
            (
                "[Adblock Plus 2.0]\n! Title: adblock\n||ads.example.com^\n",
                AdlistFormat::Adblock,
            ),
            (
                "! Title: adblock\n||ads.example.com^\n@@||cdn.example.com^\n",
                AdlistFormat::Adblock,
            ),
        ] {
            assert_eq!(AdlistFormat::detect(sample.as_bytes()), format, "{sample}");
        }
    }

    #[test]
    fn a_header_decides_even_when_no_rule_names_a_whole_domain() {
        for header in ["[Adblock Plus 2.0]", "[AdBlock]", "[adblock plus 3.1]"] {
            let body = format!("! Title: x\r\n\r\n{header}\r\n_chartbeat.js\r\n##.banner\r\n");
            assert_eq!(
                AdlistFormat::detect(body.as_bytes()),
                AdlistFormat::Adblock,
                "{header}"
            );
        }
    }

    #[test]
    fn a_header_below_an_entry_or_a_rule_does_not_decide() {
        for first in ["0.0.0.0 ads.example.com", "||ads.example.com^"] {
            let body = format!(
                "{first}\n[Adblock Plus 2.0]\n0.0.0.0 spy.example.com\n0.0.0.0 web.example.com\n"
            );
            assert_eq!(
                AdlistFormat::detect(body.as_bytes()),
                AdlistFormat::HostsOrDomains,
                "{first}"
            );
        }
    }

    #[test]
    fn the_majority_decides_without_a_header() {
        for (body, format) in [
            (
                "||stray.example.com^\nads.example.com # why\nspy.example.com # why\n",
                AdlistFormat::HostsOrDomains,
            ),
            (
                "||ads.example.com^\n@@||a.example.com^\n@@||b.example.com^\n\
                 0.0.0.0 stray.example.com\nstray.example.net\n",
                AdlistFormat::Adblock,
            ),
            (
                "  ||ads.example.com^\n\t||spy.example.com^\nstray.example.com\n",
                AdlistFormat::Adblock,
            ),
            (
                "||ads.example.com^\nnot an entry\nnor is this\n",
                AdlistFormat::Adblock,
            ),
        ] {
            assert_eq!(AdlistFormat::detect(body.as_bytes()), format, "{body}");
        }
    }

    #[test]
    fn a_rule_on_a_hostname_counts_even_when_it_is_skipped() {
        let bodies: [&[u8]; 2] = [
            b"||ads.example.com^$third-party\r\n||spy.example.com^$important\r\n_chartbeat.js\r\n",
            b"||example.com/publicit\xE9/\n",
        ];
        for body in bodies {
            let text = String::from_utf8_lossy(body);
            assert_eq!(AdlistFormat::detect(body), AdlistFormat::Adblock, "{text}");
        }
    }

    #[test]
    fn an_entry_counts_whatever_its_address_and_even_when_it_blocks_nothing() {
        let entries: [&[u8]; 5] = [
            b"localhost",
            b"127.0.0.1 localhost",
            b"192.0.2.1 nas.example.com",
            b":: ads.example.com",
            b"ads.example.com # caf\xE9",
        ];
        for entry in entries {
            let text = String::from_utf8_lossy(entry);
            let body = [b"||stray.example.com^", entry].join(&b'\n');
            assert_eq!(
                AdlistFormat::detect(&body),
                AdlistFormat::HostsOrDomains,
                "{text}"
            );
        }
    }

    #[test]
    fn a_line_that_is_neither_a_rule_on_a_hostname_nor_an_entry_does_not_count() {
        let lines: [&[u8]; 5] = [
            b"# ||old.example.com^",
            b"# From an [Adblock Plus 2.0] list",
            b"@@/ads.js",
            b"caf\xE9",
            b"0.0.0.0 caf\xE9.example.com",
        ];
        for line in lines {
            let text = String::from_utf8_lossy(line);
            let above_a_rule = [line, line, b"||ads.example.com^"].join(&b'\n');
            assert_eq!(
                AdlistFormat::detect(&above_a_rule),
                AdlistFormat::Adblock,
                "{text}"
            );
            let above_an_entry = [line, line, b"ads.example.com"].join(&b'\n');
            assert_eq!(
                AdlistFormat::detect(&above_an_entry),
                AdlistFormat::HostsOrDomains,
                "{text}"
            );
        }
    }

    #[test]
    fn the_first_thousand_lines_of_either_kind_decide() {
        let entries = |count: usize| "0.0.0.0 ads.example.com\n".repeat(count);
        let rules = |count: usize| "||ads.example.com^\n".repeat(count);
        let comments = "# comment\n".repeat(SAMPLE_SIZE);
        for (body, format) in [
            (entries(499) + &rules(501), AdlistFormat::Adblock),
            (entries(500) + &rules(2000), AdlistFormat::HostsOrDomains),
            (rules(501) + &entries(2000), AdlistFormat::Adblock),
            (comments + &rules(1), AdlistFormat::Adblock),
        ] {
            assert_eq!(AdlistFormat::detect(body.as_bytes()), format);
        }
    }

    #[test]
    fn a_stray_line_of_the_other_format_does_not_change_the_format() {
        let hosts = b"||stray.example.com^\n0.0.0.0 ads.example.com\n0.0.0.0 spy.example.com\n";
        assert_eq!(AdlistFormat::detect(hosts), AdlistFormat::HostsOrDomains);
        let adblock = b"stray.example.com\n||ads.example.com^\n||spy.example.com^\n";
        assert_eq!(AdlistFormat::detect(adblock), AdlistFormat::Adblock);
    }

    #[test]
    fn a_body_with_neither_kind_of_line_is_not_adblock() {
        for body in ["", "\n\n", "# only a comment\n", "! only a comment\n"] {
            assert_eq!(
                AdlistFormat::detect(body.as_bytes()),
                AdlistFormat::HostsOrDomains,
                "{body:?}"
            );
        }
    }
}
