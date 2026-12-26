//! Reads hosts entries and plain domains, which one list may mix.

use std::net::IpAddr;
use std::str::SplitAsciiWhitespace;

use super::{has_only_hostname_characters, parse_domain, ParsedAdlist};
use crate::domain::adlist::RejectReason;
use crate::domain::matcher::RuleAction;

/// What a line of a hosts or domain list says.
enum HostsLine<'line> {
    /// Nothing, or only a comment.
    Blank,
    /// A hosts entry that sends these names nowhere.
    Sink(SplitAsciiWhitespace<'line>),
    /// A hosts entry that names a real address.
    RealAddress,
    /// A domain on its own, which may still not be one a list may block.
    Domain(&'line str),
    /// Anything else. What comes before a comment has to be UTF-8.
    Unreadable,
}

impl<'line> HostsLine<'line> {
    /// Classifies a line. One whose first field is an IP address is a hosts entry.
    fn classify(line: &'line [u8]) -> Self {
        let Ok(entry) = std::str::from_utf8(without_comment(line)) else {
            return Self::Unreadable;
        };
        let mut fields = entry.split_ascii_whitespace();
        let Some(first) = fields.next() else {
            return Self::Blank;
        };
        if let Ok(address) = first.parse::<IpAddr>() {
            return if is_sink(address) {
                Self::Sink(fields)
            } else {
                Self::RealAddress
            };
        }
        if fields.next().is_none() && has_only_hostname_characters(first) {
            return Self::Domain(first);
        }
        Self::Unreadable
    }
}

impl ParsedAdlist {
    /// Reads one line, which blocks every name of a hosts entry or a domain on its own.
    pub(super) fn read_hosts_line(
        &mut self,
        line: &[u8],
        max_domains: usize,
    ) -> Result<(), RejectReason> {
        let count_before = self.domains.count();
        match HostsLine::classify(line) {
            HostsLine::Blank => return Ok(()),
            HostsLine::Sink(mut names) => {
                names.try_for_each(|name| self.block(name, max_domains))?;
            }
            HostsLine::Domain(name) => self.block(name, max_domains)?,
            HostsLine::RealAddress | HostsLine::Unreadable => {}
        }
        if self.domains.count() == count_before {
            self.skip_line();
        }
        Ok(())
    }

    fn block(&mut self, text: &str, max_domains: usize) -> Result<(), RejectReason> {
        let Some(domain) = parse_domain(text) else {
            return Ok(());
        };
        self.domains.add(RuleAction::Block, domain, max_domains)
    }
}

/// Returns true for a line with the shape of a hosts entry or of a domain on its own,
/// whether or not it names something a list may block.
pub(super) fn is_entry(line: &[u8]) -> bool {
    matches!(
        HostsLine::classify(line),
        HostsLine::Sink(_) | HostsLine::RealAddress | HostsLine::Domain(_)
    )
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
