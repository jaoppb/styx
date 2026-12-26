//! The URL an adlist is fetched from.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use http::uri::{Scheme, Uri};
use styx_proto::Name;

use crate::domain::adlist::AdlistUrlError;

/// The host of an [`AdlistUrl`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdlistHost {
    /// An IP literal, which needs no resolution.
    Address(IpAddr),
    /// A name to resolve.
    Name(Name),
}

/// An absolute `http` or `https` URL that carries no credentials.
///
/// A query often holds a token, so neither [`Display`](fmt::Display) nor
/// [`Debug`](fmt::Debug) shows it: both end up in logs and in the reason a list is stale.
/// They cut a long path too, because a redirect lets a server choose it.
#[derive(Clone, PartialEq, Eq)]
pub struct AdlistUrl {
    uri: Uri,
    host: AdlistHost,
    port: u16,
}

const SHOWN_PATH_LEN: usize = 256;

/// The most characters a name has, with its final dot.
const HOST_LEN: usize = 254;

impl AdlistUrl {
    /// The most characters [`Display`](fmt::Display) writes.
    pub(crate) const SHOWN_LEN: usize =
        "https://".len() + HOST_LEN + ":65535".len() + SHOWN_PATH_LEN + "?<hidden>".len();

    /// Parses an absolute URL and normalises it, so that what is shown is what is sent: an
    /// empty path becomes `/`, dot segments are resolved, and an empty or default port and
    /// the fragment are dropped.
    ///
    /// # Errors
    ///
    /// Returns [`AdlistUrlError`] when `text` is not such a URL.
    pub fn parse(text: &str) -> Result<Self, AdlistUrlError> {
        let given: Uri = text.parse().map_err(|_| AdlistUrlError::Invalid)?;
        let scheme = match given.scheme() {
            Some(scheme) if *scheme == Scheme::HTTP || *scheme == Scheme::HTTPS => scheme.clone(),
            _ => return Err(AdlistUrlError::UnsupportedScheme),
        };
        let authority = given.authority().ok_or(AdlistUrlError::Invalid)?.as_str();
        if authority.contains('@') {
            return Err(AdlistUrlError::Credentials);
        }
        // `Authority` tolerates a signed or oversized port and text around an IPv6 literal.
        let host_len = match authority.find(']') {
            Some(bracket) => bracket.saturating_add(1),
            None => authority.find(':').unwrap_or(authority.len()),
        };
        let (host_text, port_text) = authority
            .split_at_checked(host_len)
            .ok_or(AdlistUrlError::Invalid)?;
        let host = parse_host(host_text)?;
        let default_port = default_port(&scheme);
        let port = parse_port(port_text)?.unwrap_or(default_port);
        let authority = match &host {
            AdlistHost::Address(IpAddr::V6(address)) => format!("[{address}]"),
            AdlistHost::Address(IpAddr::V4(_)) | AdlistHost::Name(_) => host_text.to_owned(),
        };
        let authority = if port == default_port {
            authority
        } else {
            format!("{authority}:{port}")
        };
        let mut target = remove_dot_segments(given.path());
        if let Some(query) = given.query() {
            target.push('?');
            target.push_str(query);
        }
        let uri = Uri::builder()
            .scheme(scheme)
            .authority(authority)
            .path_and_query(target)
            .build()
            .map_err(|_| AdlistUrlError::Invalid)?;
        Ok(Self { uri, host, port })
    }

    /// Returns the host.
    #[must_use]
    pub const fn host(&self) -> &AdlistHost {
        &self.host
    }

    /// Returns true when the URL asks for TLS.
    #[must_use]
    pub fn is_https(&self) -> bool {
        self.uri.scheme() == Some(&Scheme::HTTPS)
    }

    /// Returns the port, or the default one of the scheme.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    pub(crate) const fn uri(&self) -> &Uri {
        &self.uri
    }
}

fn default_port(scheme: &Scheme) -> u16 {
    if *scheme == Scheme::HTTPS {
        443
    } else {
        80
    }
}

fn parse_host(host: &str) -> Result<AdlistHost, AdlistUrlError> {
    if let Some(bracketed) = host.strip_prefix('[') {
        let address: Ipv6Addr = bracketed
            .strip_suffix(']')
            .and_then(|literal| literal.parse().ok())
            .ok_or(AdlistUrlError::Invalid)?;
        return Ok(AdlistHost::Address(address.into()));
    }
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Ok(AdlistHost::Address(address.into()));
    }
    let is_host_byte = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte);
    if !host.bytes().all(is_host_byte) {
        return Err(AdlistUrlError::Invalid);
    }
    match Name::from_ascii(host) {
        Ok(name) if !name.is_root() => Ok(AdlistHost::Name(name)),
        _ => Err(AdlistUrlError::Invalid),
    }
}

/// Reads what follows the host. A port may be empty (RFC 3986 §3.2.3), and `parse` alone would
/// take a sign.
fn parse_port(text: &str) -> Result<Option<u16>, AdlistUrlError> {
    if text.is_empty() || text == ":" {
        return Ok(None);
    }
    let digits = text.strip_prefix(':').ok_or(AdlistUrlError::Invalid)?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AdlistUrlError::Invalid);
    }
    digits
        .parse()
        .map(Some)
        .map_err(|_| AdlistUrlError::Invalid)
}

/// Removes the `.` and `..` segments of an absolute path (RFC 3986 §5.2.4). As the last
/// segment, each one names a directory, so the path keeps its final slash.
fn remove_dot_segments(path: &str) -> String {
    let mut segments = Vec::new();
    for segment in path.split('/').skip(1) {
        match segment {
            "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }
    if path.ends_with("/.") || path.ends_with("/..") {
        segments.push("");
    }
    format!("/{}", segments.join("/"))
}

impl fmt::Display for AdlistUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = self.uri.scheme_str().unwrap_or_default();
        let authority = self
            .uri
            .authority()
            .map_or("", |authority| authority.as_str());
        let path = self.uri.path();
        write!(f, "{scheme}://{authority}{path:.SHOWN_PATH_LEN$}")?;
        if self.uri.query().is_some() {
            f.write_str("?<hidden>")?;
        }
        Ok(())
    }
}

impl fmt::Debug for AdlistUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AdlistUrl({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::adlist::AdlistSource;

    fn parse(text: &str) -> AdlistUrl {
        AdlistUrl::parse(text).unwrap()
    }

    #[test]
    fn the_port_defaults_to_the_one_of_the_scheme() {
        assert_eq!(parse("http://lists.example.com/a").port(), 80);
        assert_eq!(parse("HTTPS://lists.example.com/a").port(), 443);
        assert_eq!(parse("https://lists.example.com:8443/a").port(), 8443);
    }

    #[test]
    fn an_ip_literal_is_an_address_and_anything_else_a_name() {
        let address = |text: &str| AdlistHost::Address(text.parse().unwrap());
        assert_eq!(*parse("http://192.0.2.1:80/").host(), address("192.0.2.1"));
        assert_eq!(
            *parse("http://[2001:db8::1]/").host(),
            address("2001:db8::1")
        );
        assert_eq!(
            *parse("http://lists.example.com").host(),
            AdlistHost::Name(Name::from_ascii("lists.example.com").unwrap())
        );
    }

    #[test]
    fn a_url_that_cannot_be_fetched_is_refused() {
        for text in [
            "",
            "https://",
            "http://a..example.com/",
            "http://example.com:65536/",
            "http://example.com:https/",
            "http://[fe80::1%25eth0]/",
            "http://./list",
            "http://h:+80/",
            "http://h:-1/",
            "http://h:8:0/",
            "http://[::1]x:80/",
            "http://[::1]80/",
            "http://x[::1]:80/",
            "http://::1/",
            "http://:80/list",
            "http://a%41.example.com/",
            "http://a,b.example.com/",
            "https://example.com/a list",
        ] {
            assert_eq!(
                AdlistUrl::parse(text),
                Err(AdlistUrlError::Invalid),
                "{text}"
            );
        }
        for text in ["ftp://example.com/list", "/etc/list", "example.com"] {
            assert_eq!(
                AdlistUrl::parse(text),
                Err(AdlistUrlError::UnsupportedScheme),
                "{text}"
            );
        }
    }

    #[test]
    fn a_url_is_shown_as_it_is_sent() {
        for (text, expected) in [
            ("http://h", "http://h/"),
            ("http://h?a=1", "http://h/?a=1"),
            ("HTTP://h:/list", "http://h/list"),
            ("http://h:80/list", "http://h/list"),
            ("https://h:443/list", "https://h/list"),
            ("https://h:80/list", "https://h:80/list"),
            ("http://my-cdn.a_b.example/", "http://my-cdn.a_b.example/"),
            ("http://h:0008080/list", "http://h:8080/list"),
            ("http://[0:0::1]:81/list", "http://[::1]:81/list"),
            ("http://h/a/../b/./c?d/../e", "http://h/b/c?d/../e"),
        ] {
            assert_eq!(parse(text).uri().to_string(), expected, "{text}");
        }
        let long = format!("http://h:{}81/", "0".repeat(60_000));
        assert_eq!(parse(&long).to_string(), "http://h:81/");
    }

    #[test]
    fn a_url_never_shows_a_secret_it_was_given() {
        let error = AdlistUrl::parse("https://user:hunter2@example.com/").unwrap_err();
        assert_eq!(error, AdlistUrlError::Credentials);
        assert!(!format!("{error} {error:?}").contains("hunter2"));

        let url = parse("https://example.com/list?token=hunter2");
        assert_eq!(url.to_string(), "https://example.com/list?<hidden>");
        let source = AdlistSource::Url(url.clone());
        assert_eq!(source.to_string(), url.to_string());
        assert!(!format!("{source:?}").contains("hunter2"));
    }

    #[test]
    fn a_long_path_is_cut_when_shown() {
        let path = "a".repeat(5000);
        let shown = parse(&format!("https://example.com/{path}")).to_string();
        assert_eq!(
            shown,
            format!("https://example.com/{}", &path[1..SHOWN_PATH_LEN])
        );
    }
}
