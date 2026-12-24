//! Reads an adlist body in hosts format or as a plain list of domains.
//!
//! The body is untrusted network input. A line that cannot be read is skipped and counted,
//! never fatal: whether the list as a whole is credible is for
//! [`SanityChecks`](crate::domain::adlist::SanityChecks) to say.

use std::net::IpAddr;

use styx_proto::Name;

use crate::domain::adlist::RejectReason;

const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

/// The domains one adlist body blocks, and how many of its lines were skipped.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedAdlist {
    domains: Vec<Name>,
    skipped_lines: usize,
}

impl ParsedAdlist {
    /// Parses a body. The format is found line by line: a line whose first field is an IP
    /// address is a hosts entry, and any other is a domain on its own.
    ///
    /// # Errors
    ///
    /// Returns [`RejectReason::TooManyDomains`] as soon as the body names more than
    /// `max_domains`, repeats included. A name of three bytes takes about 48 in memory, so a
    /// bound on the body does not bound its domains.
    pub fn parse(body: &[u8], max_domains: usize) -> Result<Self, RejectReason> {
        let body = without_byte_order_mark(body);
        let mut parsed = Self::default();
        for line in body.split(|byte| *byte == b'\n') {
            parsed.read_line(line, max_domains)?;
        }
        parsed.drop_repeats();
        Ok(parsed)
    }

    /// Returns the domains, lowercased, each one once. They are sorted, not in the order of
    /// the list.
    #[must_use]
    pub fn domains(&self) -> &[Name] {
        &self.domains
    }

    /// Returns how many lines, neither blank nor only a comment, gave no domain to block.
    #[must_use]
    pub const fn skipped_lines(&self) -> usize {
        self.skipped_lines
    }

    /// Consumes the list and returns its domains.
    #[must_use]
    pub fn into_domains(self) -> Vec<Name> {
        self.domains
    }

    /// Leaves each domain once, because the sanity checks count them: a body that repeats one
    /// name is as empty as a body that holds it once.
    fn drop_repeats(&mut self) {
        self.domains
            .sort_unstable_by(|left, right| left.as_wire_bytes().cmp(right.as_wire_bytes()));
        self.domains.dedup();
    }

    fn read_line(&mut self, line: &[u8], max_domains: usize) -> Result<(), RejectReason> {
        let entry = without_comment(line).trim_ascii();
        if entry.is_empty() {
            return Ok(());
        }
        let domains_before = self.domains.len();
        if let Ok(text) = std::str::from_utf8(entry) {
            self.read_entry(text, max_domains)?;
        }
        if self.domains.len() == domains_before {
            self.skipped_lines = self.skipped_lines.saturating_add(1);
        }
        Ok(())
    }

    fn read_entry(&mut self, entry: &str, max_domains: usize) -> Result<(), RejectReason> {
        let mut fields = entry.split_ascii_whitespace();
        let Some(first) = fields.next() else {
            return Ok(());
        };
        let Ok(address) = first.parse::<IpAddr>() else {
            if fields.next().is_some() {
                return Ok(());
            }
            return self.add(parse_domain(first), max_domains);
        };
        if !is_sink(address) {
            return Ok(());
        }
        fields
            .map(parse_domain)
            .try_for_each(|domain| self.add(domain, max_domains))
    }

    fn add(&mut self, domain: Option<Name>, max_domains: usize) -> Result<(), RejectReason> {
        let Some(domain) = domain else {
            return Ok(());
        };
        if self.domains.len() >= max_domains {
            return Err(RejectReason::TooManyDomains { limit: max_domains });
        }
        self.domains.push(domain);
        Ok(())
    }
}

pub(super) fn without_byte_order_mark(body: &[u8]) -> &[u8] {
    body.strip_prefix(BYTE_ORDER_MARK).unwrap_or(body)
}

/// Cuts a comment, which starts the line or follows a space. A marker glued to a name is
/// not one: an adblock rule such as `example.com##.banner` hides one element of a page, and
/// cutting it at the `#` would block the whole site.
fn without_comment(line: &[u8]) -> &[u8] {
    let mut after_space = true;
    let start = line.iter().position(|byte| {
        let starts_comment = after_space && matches!(byte, b'#' | b'!');
        after_space = byte.is_ascii_whitespace();
        starts_comment
    });
    start.and_then(|end| line.get(..end)).unwrap_or(line)
}

/// A hosts entry blocks a name by sending it nowhere. One that names a real address, such
/// as `192.168.1.10 nas.home.arpa`, says where the name is, not that it is blocked.
const fn is_sink(address: IpAddr) -> bool {
    address.is_unspecified() || address.is_loopback()
}

/// Reads a hostname, or returns `None` for a text that is not one a list may block.
///
/// A single label is refused because hosts lists carry the machine's own entries, such as
/// `127.0.0.1 local`, and a rule covers every name below its own; `localhost.localdomain`
/// and its `4` and `6` forms are more of those entries. A numeric last label is refused
/// because it is an address (`0.0.0.0 0.0.0.0`), never a domain. A name directly under `arpa`,
/// such as `home.arpa` or `in-addr.arpa`, is refused because it is a zone of the DNS itself:
/// a rule for it would cover the whole local network or every reverse lookup.
fn parse_domain(text: &str) -> Option<Name> {
    let is_hostname = text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    if !is_hostname {
        return None;
    }
    let name = Name::from_ascii(&text.to_ascii_lowercase()).ok()?;
    let top_level = name.labels().next_back()?.as_bytes();
    let is_own_entry = matches!(
        top_level,
        b"localdomain" | b"localdomain4" | b"localdomain6"
    );
    let is_public = !is_own_entry && !top_level.iter().all(u8::is_ascii_digit);
    let fewest_labels = if top_level == b"arpa" { 3 } else { 2 };
    (name.label_count() >= fewest_labels && is_public).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(domains: &[&str]) -> Vec<Name> {
        domains
            .iter()
            .map(|text| Name::from_ascii(text).unwrap())
            .collect()
    }

    fn assert_parses(body: &[u8], domains: &[&str], skipped_lines: usize) {
        let parsed = ParsedAdlist::parse(body, usize::MAX).unwrap();
        let text = String::from_utf8_lossy(body);
        let mut expected = names(domains);
        expected.sort_unstable_by(|left, right| left.as_wire_bytes().cmp(right.as_wire_bytes()));
        assert_eq!(parsed.domains(), expected, "{text:?}");
        assert_eq!(parsed.skipped_lines(), skipped_lines, "{text:?}");
    }

    #[test]
    fn a_hosts_list_blocks_every_name_it_sends_nowhere() {
        let body = b"0.0.0.0 ads.example.com\n\
            127.0.0.1\ttracker.example.net  pixel.example.net\n\
            :: six.example.org\n\
            ::1 loop.example.org\n";
        assert_parses(
            body,
            &[
                "ads.example.com",
                "tracker.example.net",
                "pixel.example.net",
                "six.example.org",
                "loop.example.org",
            ],
            0,
        );
    }

    #[test]
    fn a_domain_list_blocks_every_name_on_it() {
        let body = b"ads.example.com\n  under_score.example.net  \nrooted.example.org.\n";
        assert_parses(
            body,
            &[
                "ads.example.com",
                "under_score.example.net",
                "rooted.example.org",
            ],
            0,
        );
    }

    #[test]
    fn comments_and_blank_lines_are_not_skipped_lines() {
        let body = b"# title\n! title\n\n   \n  # indented\n\
            0.0.0.0 ads.example.com # why\n\
            tracker.example.net\t#why\n\
            pixel.example.net ! why\n\
            latin.example.net # caf\xE9\n";
        assert_parses(
            body,
            &[
                "ads.example.com",
                "tracker.example.net",
                "pixel.example.net",
                "latin.example.net",
            ],
            0,
        );
    }

    #[test]
    fn crlf_and_a_byte_order_mark_are_not_part_of_a_name() {
        let body = b"\xEF\xBB\xBFads.example.com\r\n\r\n0.0.0.0 tracker.example.net\r\n";
        assert_parses(body, &["ads.example.com", "tracker.example.net"], 0);
    }

    #[test]
    fn names_are_stored_in_lowercase() {
        let parsed = ParsedAdlist::parse(b"ADS.Example.COM\n", usize::MAX).unwrap();
        let [name] = parsed.domains() else {
            panic!("one name expected");
        };
        assert_eq!(name.as_wire_bytes(), b"\x03ads\x07example\x03com\x00");
    }

    #[test]
    fn a_malformed_line_is_skipped_and_counted_and_the_rest_is_kept() {
        let long_label = "a".repeat(64);
        let body = format!(
            "ads.example.com\nnot a domain\nexample.org is down\na..example.com\n{long_label}.example.com\n\
             0.0.0.0\nb\\.c.example.com\n*.example.com\ntracker.example.net\n"
        );
        assert_parses(
            body.as_bytes(),
            &["ads.example.com", "tracker.example.net"],
            7,
        );
        assert_parses(
            b"caf\xE9.example.com\nads.example.com",
            &["ads.example.com"],
            1,
        );
    }

    #[test]
    fn the_machines_own_hosts_entries_are_never_blocked() {
        let body = b"127.0.0.1 localhost\n127.0.0.1 localhost.localdomain\n\
            127.0.0.1 localhost4.localdomain4\n::1 localhost6.localdomain6\n\
            127.0.0.1 local\n255.255.255.255 broadcasthost\n\
            fe80::1%lo0 localhost\nff02::1 ip6-allnodes\n0.0.0.0 0.0.0.0\n";
        assert_parses(body, &[], 9);
    }

    #[test]
    fn a_zone_directly_under_arpa_is_never_blocked_and_a_name_below_one_may_be() {
        let body = b"home.arpa\n0.0.0.0 in-addr.arpa\nIP6.ARPA.\nphish.8.b.d.0.ip6.arpa\n";
        assert_parses(body, &["phish.8.b.d.0.ip6.arpa"], 3);
    }

    #[test]
    fn a_hosts_entry_with_a_real_address_is_not_a_block() {
        let body = b"192.168.1.10 nas.home.arpa\n255.255.255.255 all.example.com\n";
        assert_parses(body, &[], 2);
    }

    #[test]
    fn an_adblock_rule_never_blocks_the_site_it_applies_to() {
        let body = b"example.com##.banner\nexample.com#@#.ad\n||ads.example.com^\n\
            @@||example.com^\nexample.com,example.net##.ad\n";
        assert_parses(body, &[], 5);
    }

    #[test]
    fn a_domain_listed_twice_is_kept_once_and_no_line_of_it_is_skipped() {
        let body = b"b.example.com\n0.0.0.0 a.example.com B.example.com\nb.example.com.\n";
        assert_parses(body, &["a.example.com", "b.example.com"], 0);
    }

    #[test]
    fn a_body_that_names_more_domains_than_allowed_is_given_up() {
        for body in [
            "a.b\na.c\na.d\n",
            "0.0.0.0 a.b a.c a.d",
            "a.b\n:: a.c a.d\n",
        ] {
            let parsed = ParsedAdlist::parse(body.as_bytes(), 3).unwrap();
            assert_eq!(parsed.domains().len(), 3, "{body:?}");
            assert_eq!(
                ParsedAdlist::parse(body.as_bytes(), 2),
                Err(RejectReason::TooManyDomains { limit: 2 }),
                "{body:?}"
            );
        }
    }
}
