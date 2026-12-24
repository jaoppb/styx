//! Reads hosts entries and plain domains, which one list may mix.

use std::net::IpAddr;

use super::{has_only_hostname_characters, parse_domain, ParsedAdlist};
use crate::domain::adlist::domains::DomainAction;
use crate::domain::adlist::RejectReason;

impl ParsedAdlist {
    /// Reads one line. A line whose first field is an IP address is a hosts entry, and any
    /// other is a domain on its own.
    pub(super) fn read_hosts_line(
        &mut self,
        line: &[u8],
        max_domains: usize,
    ) -> Result<(), RejectReason> {
        let entry = without_comment(line).trim_ascii();
        if entry.is_empty() {
            return Ok(());
        }
        let count_before = self.domains.count();
        if let Ok(text) = std::str::from_utf8(entry) {
            self.read_entry(text, max_domains)?;
        }
        if self.domains.count() == count_before {
            self.skip_line();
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
            return self.block(first, max_domains);
        };
        if !is_sink(address) {
            return Ok(());
        }
        fields.try_for_each(|field| self.block(field, max_domains))
    }

    fn block(&mut self, text: &str, max_domains: usize) -> Result<(), RejectReason> {
        let Some(domain) = parse_domain(text) else {
            return Ok(());
        };
        self.domains.add(DomainAction::Block, domain, max_domains)
    }
}

/// Returns true for a line with the shape of a hosts entry or of a domain on its own,
/// whether or not it names something a list may block. What comes before a comment has to be
/// UTF-8.
pub(super) fn is_entry(line: &[u8]) -> bool {
    let Ok(entry) = std::str::from_utf8(without_comment(line)) else {
        return false;
    };
    let mut fields = entry.split_ascii_whitespace();
    let Some(first) = fields.next() else {
        return false;
    };
    first.parse::<IpAddr>().is_ok()
        || (fields.next().is_none() && has_only_hostname_characters(first))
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
