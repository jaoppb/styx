//! Resolves the `Location` of a redirect against the URL that answered (RFC 3986 §5.2).

use crate::domain::adlist::{AdlistUrl, AdlistUrlError};

/// Returns the URL that `reference` names when `base` answers with it.
pub(super) fn resolve(base: &AdlistUrl, reference: &str) -> Result<AdlistUrl, AdlistUrlError> {
    let reference = reference.split('#').next().unwrap_or_default();
    if has_scheme(reference) {
        return AdlistUrl::parse(reference);
    }
    let base = base.uri();
    let scheme = base.scheme_str().unwrap_or_default();
    if reference.starts_with("//") {
        return AdlistUrl::parse(&format!("{scheme}:{reference}"));
    }
    let (path, query) = match reference.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (reference, None),
    };
    let query = match query {
        None if path.is_empty() => base.query(),
        query => query,
    };
    let query = query.map(|query| format!("?{query}")).unwrap_or_default();
    let authority = base.authority().map_or("", |authority| authority.as_str());
    let path = merge(base.path(), path);
    AdlistUrl::parse(&format!("{scheme}://{authority}{path}{query}"))
}

fn has_scheme(reference: &str) -> bool {
    reference
        .split(['/', '?'])
        .next()
        .is_some_and(|first| first.contains(':'))
}

/// Appends `path` to the directory of `base`. [`AdlistUrl::parse`] resolves the dot segments.
fn merge(base: &str, path: &str) -> String {
    if path.is_empty() {
        return base.to_owned();
    }
    if path.starts_with('/') {
        return path.to_owned();
    }
    let directory = base.rsplit_once('/').map_or("", |(directory, _)| directory);
    format!("{directory}/{path}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "https://lists.example.com:8443/b/c/list.txt?q=1";

    fn resolved(reference: &str) -> String {
        let url = resolve(&AdlistUrl::parse(BASE).unwrap(), reference).unwrap();
        url.uri().to_string()
    }

    #[test]
    fn a_relative_reference_is_read_against_the_url_that_answered() {
        let host = "https://lists.example.com:8443";
        for (reference, expected) in [
            ("/new.txt", "/new.txt"),
            ("new.txt", "/b/c/new.txt"),
            ("./new.txt?v=2", "/b/c/new.txt?v=2"),
            ("../new.txt", "/b/new.txt"),
            ("../../../new.txt", "/new.txt"),
            ("..", "/b/"),
            ("a/./b/../c", "/b/c/a/c"),
            ("/a//b", "/a//b"),
            ("?v=2", "/b/c/list.txt?v=2"),
            ("?at=10:30", "/b/c/list.txt?at=10:30"),
            ("/lists/a:b", "/lists/a:b"),
            ("", "/b/c/list.txt?q=1"),
            ("new.txt#top", "/b/c/new.txt"),
            ("/at?from=http://x/../y", "/at?from=http://x/../y"),
        ] {
            assert_eq!(
                resolved(reference),
                format!("{host}{expected}"),
                "{reference}"
            );
        }
    }

    /// The results are those of RFC 3986 §5.4, except that a fragment is dropped, since it is
    /// never sent, that an empty path becomes `/`, and that `g:h` and `http:g` are refused,
    /// since they name no host to fetch from.
    #[test]
    fn the_examples_of_the_rfc_resolve_to_what_is_fetched() {
        let base = AdlistUrl::parse("http://a/b/c/d;p?q").unwrap();
        for (reference, expected) in [
            ("g", "http://a/b/c/g"),
            ("./g", "http://a/b/c/g"),
            ("g/", "http://a/b/c/g/"),
            ("/g", "http://a/g"),
            ("//g", "http://g/"),
            ("?y", "http://a/b/c/d;p?y"),
            ("g?y", "http://a/b/c/g?y"),
            ("#s", "http://a/b/c/d;p?q"),
            ("g#s", "http://a/b/c/g"),
            ("g?y#s", "http://a/b/c/g?y"),
            (";x", "http://a/b/c/;x"),
            ("g;x", "http://a/b/c/g;x"),
            ("g;x?y#s", "http://a/b/c/g;x?y"),
            ("", "http://a/b/c/d;p?q"),
            (".", "http://a/b/c/"),
            ("./", "http://a/b/c/"),
            ("..", "http://a/b/"),
            ("../", "http://a/b/"),
            ("../g", "http://a/b/g"),
            ("../..", "http://a/"),
            ("../../", "http://a/"),
            ("../../g", "http://a/g"),
            ("../../../g", "http://a/g"),
            ("../../../../g", "http://a/g"),
            ("/./g", "http://a/g"),
            ("/../g", "http://a/g"),
            ("g.", "http://a/b/c/g."),
            (".g", "http://a/b/c/.g"),
            ("g..", "http://a/b/c/g.."),
            ("..g", "http://a/b/c/..g"),
            ("./../g", "http://a/b/g"),
            ("./g/.", "http://a/b/c/g/"),
            ("g/./h", "http://a/b/c/g/h"),
            ("g/../h", "http://a/b/c/h"),
            ("g;x=1/./y", "http://a/b/c/g;x=1/y"),
            ("g;x=1/../y", "http://a/b/c/y"),
            ("g?y/./x", "http://a/b/c/g?y/./x"),
            ("g?y/../x", "http://a/b/c/g?y/../x"),
            ("g#s/./x", "http://a/b/c/g"),
            ("g#s/../x", "http://a/b/c/g"),
        ] {
            let url = resolve(&base, reference).unwrap();
            assert_eq!(url.uri().to_string(), expected, "{reference}");
        }
        for refused in ["g:h", "http:g"] {
            assert!(resolve(&base, refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_reference_may_name_another_host() {
        for (reference, expected) in [
            ("//cdn.example.net/l", "https://cdn.example.net/l"),
            ("//cdn.example.net/x/./y/..", "https://cdn.example.net/x/"),
            ("http://cdn.example.net/l", "http://cdn.example.net/l"),
            ("http://cdn.example.net/x/../y", "http://cdn.example.net/y"),
            ("http://cdn.example.net?y", "http://cdn.example.net/?y"),
        ] {
            assert_eq!(resolved(reference), expected, "{reference}");
        }
    }

    #[test]
    fn a_reference_to_anything_but_a_web_page_is_refused() {
        let base = AdlistUrl::parse(BASE).unwrap();
        assert_eq!(
            resolve(&base, "ftp://example.com/list"),
            Err(AdlistUrlError::UnsupportedScheme)
        );
        assert!(resolve(&base, "file:/etc/passwd").is_err());
        assert_eq!(
            resolve(&base, "https://user:secret@example.com/"),
            Err(AdlistUrlError::Credentials)
        );
    }
}
