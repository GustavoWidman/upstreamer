use super::record;
use super::store::{About, Picks};
use crate::msg;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::ops::Bound;
use std::sync::Arc;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Purge {
    all: bool,
    urls: HashSet<Vec<u8>>,
    prefixes: BTreeSet<Vec<u8>>,
}

impl Purge {
    pub fn everything() -> Purge {
        Purge {
            all: true,
            ..Purge::default()
        }
    }

    pub fn of(urls: &[String]) -> Result<Purge, String> {
        let mut purge = Purge::default();
        for url in urls {
            purge
                .add(url)
                .map_err(|why| format!("{}: {why}", shown(url)))?;
        }
        let mut last: Option<Vec<u8>> = None;
        purge.prefixes.retain(|prefix| {
            let covered = last.as_ref().is_some_and(|last| prefix.starts_with(last));
            if !covered {
                last = Some(prefix.clone());
            }
            !covered
        });
        Ok(purge)
    }

    fn add(&mut self, url: &str) -> Result<(), &'static str> {
        let (url, prefix) = match url.strip_suffix('*') {
            Some(start) => (start, true),
            None => (url, false),
        };
        if url.contains('*') {
            return Err("a `*` can only be the last character, for any rest of the URL");
        }
        if url.contains('#') {
            return Err("what follows a `#` stays in the browser; leave it out");
        }
        let scheme = url
            .split_once("://")
            .filter(|(scheme, _)| !scheme.contains(['/', '?']));
        let (schemes, rest) = match scheme {
            None => (&[false, true][..], url),
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => (&[false][..], rest),
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => (&[true][..], rest),
            Some(_) => return Err("the scheme is neither http nor https"),
        };
        let (host, target) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        if host.is_empty() {
            return Err("it has no host: write example.com/path");
        }
        if !msg::is_authority(host.as_bytes()) {
            return Err("it has no valid host");
        }
        if target.is_empty() && prefix {
            return Err("a `*` cannot be in the host: write example.com/*");
        }
        let slash = if target.starts_with('/') { "" } else { "/" };
        let target = [slash, target].concat();
        for &https in schemes {
            let mut url = Vec::new();
            write_url(https, host.as_bytes(), target.as_bytes(), &mut url);
            match prefix {
                true => self.prefixes.insert(url),
                false => self.urls.insert(url),
            };
        }
        Ok(())
    }

    pub fn picks(self) -> Arc<Picks> {
        Arc::new(move |key, url, about| {
            let asked = match about {
                About::Head(head) => record::asked(head),
                About::Asked(asked) => asked,
            };
            self.takes(key, url, asked)
        })
    }

    fn takes(&self, key: &[u8], url: usize, asked: &[u8]) -> bool {
        if self.all {
            return true;
        }
        let Some((https, (sent_host, sent))) =
            https(key, url).zip(key.get(url..).and_then(split_url))
        else {
            return false;
        };
        let path = asked.iter().position(|&b| b == b'/');
        let asked = path.map(|path| asked.split_at(path));
        let host = asked.map_or(sent_host, |(host, _)| host);
        let mut url =
            Vec::with_capacity(host.len() + sent.len().max(asked.map_or(0, |a| a.1.len())) + 8);
        let mut named = |target: &[u8]| {
            url.clear();
            write_url(https, host, target, &mut url);
            self.names(&url)
        };
        named(sent) || asked.is_some_and(|(_, target)| named(target))
    }

    fn names(&self, url: &[u8]) -> bool {
        let up_to = (Bound::Unbounded, Bound::Included(url));
        let last = self.prefixes.range::<[u8], _>(up_to).next_back();
        self.urls.contains(url) || last.is_some_and(|prefix| url.starts_with(prefix))
    }
}

fn https(key: &[u8], url: usize) -> Option<bool> {
    const FLAGS: usize = 32;
    key.get(FLAGS)
        .filter(|_| url > FLAGS)
        .map(|flags| flags & 1 != 0)
}

pub(super) fn split_url(url: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = url.split_first_chunk()?;
    rest.split_at_checked(u32::from_le_bytes(*len) as usize)
}

/// The URL with its host in lowercase, without a dot at the end and without the port of either
/// scheme.
pub(super) fn with_one_host(url: &[u8]) -> Cow<'_, [u8]> {
    let Some((authority, target)) = split_url(url) else {
        return Cow::Borrowed(url);
    };
    let host = msg::host_of(authority);
    let port = match msg::split_port(authority).1 {
        b":" | b":80" | b":443" => b"",
        port => port,
    };
    let len = host.len() + port.len();
    if len == authority.len() && !host.iter().any(u8::is_ascii_uppercase) {
        return Cow::Borrowed(url);
    }
    let mut one = Vec::with_capacity(url.len());
    one.extend_from_slice(&(len as u32).to_le_bytes());
    one.extend(host.iter().map(u8::to_ascii_lowercase));
    one.extend_from_slice(port);
    one.extend_from_slice(target);
    Cow::Owned(one)
}

fn write_url(https: bool, authority: &[u8], target: &[u8], out: &mut Vec<u8>) {
    let (scheme, implied) = match https {
        true => (&b"https://"[..], &b":443"[..]),
        false => (&b"http://"[..], &b":80"[..]),
    };
    out.extend_from_slice(scheme);
    out.extend(msg::host_of(authority).iter().map(u8::to_ascii_lowercase));
    let (_, port) = msg::split_port(authority);
    if port.len() > 1 && port != implied {
        out.extend_from_slice(port);
    }
    out.extend_from_slice(target);
}

fn shown(url: &str) -> String {
    const MOST: usize = 200;
    match url.char_indices().nth(MOST) {
        None => format!("{url:?}"),
        Some((end, _)) => format!("{:?}…", &url[..end]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_url_is_one_however_its_host_is_written() {
        let one = |authority: &str| {
            let mut url = (authority.len() as u32).to_le_bytes().to_vec();
            url.extend_from_slice(authority.as_bytes());
            url.extend_from_slice(b"/A.B:80");
            with_one_host(&url).into_owned()
        };
        for same in [
            "A.Test",
            "a.test.",
            "a.test:80",
            "a.test:443",
            "a.test:",
            "A.TEST.:80",
        ] {
            assert_eq!(one(same), one("a.test"), "{same}");
        }
        assert_eq!(one("[2001:DB8::1]:80"), one("[2001:db8::1]"));
        assert_eq!(&one("A.test")[4..], b"a.test/A.B:80");
        for other in ["a.test:8080", "b.a.test", "a.tes", "atest"] {
            assert_ne!(one(other), one("a.test"), "{other}");
        }
        for not_a_url in [&b""[..], b"/a", b"/no length"] {
            assert_eq!(&*with_one_host(not_a_url), not_a_url);
        }
    }

    fn purge(urls: &[&str]) -> Purge {
        Purge::of(&urls.iter().map(|&url| url.to_owned()).collect::<Vec<_>>()).unwrap()
    }

    fn key(https: bool, host: &str, target: &str) -> (Vec<u8>, usize) {
        let mut key = vec![7; 32];
        key.push(u8::from(https) | 2);
        key.extend_from_slice(b"the parts in between");
        let url = key.len();
        key.extend_from_slice(&(host.len() as u32).to_le_bytes());
        key.extend_from_slice(host.as_bytes());
        key.extend_from_slice(target.as_bytes());
        (key, url)
    }

    fn takes(purge: &Purge, https: bool, host: &str, target: &str) -> bool {
        let (key, url) = key(https, host, target);
        purge.takes(&key, url, b"")
    }

    #[test]
    fn a_url_names_its_own_responses_alone() {
        let one = purge(&["https://a.test/b?c=1"]);
        assert!(takes(&one, true, "a.test", "/b?c=1"));
        for (https, host, target) in [
            (false, "a.test", "/b?c=1"),
            (true, "b.test", "/b?c=1"),
            (true, "a.test:8443", "/b?c=1"),
            (true, "a.test", "/b"),
            (true, "a.test", "/b?c=12"),
            (true, "a.test", "/B?c=1"),
            (true, "a.test", "/%62?c=1"),
        ] {
            assert!(!takes(&one, https, host, target), "{https} {host} {target}");
        }
    }

    #[test]
    fn a_url_without_a_scheme_means_both() {
        let both = purge(&["a.test:8080/b?u=http://c"]);
        for https in [false, true] {
            assert!(takes(&both, https, "a.test:8080", "/b?u=http://c"));
        }
        assert!(!takes(&both, true, "a.test", "/b?u=http://c"));
    }

    #[test]
    fn a_host_has_one_form() {
        for (url, host) in [
            ("https://A.test/", "a.TEST"),
            ("https://a.test./", "a.test"),
            ("https://a.test:443/", "a.test"),
            ("HTTPS://a.test", "a.test:443"),
            ("a.test:/", "a.test."),
            ("https://[::1]:8443/", "[::1]:8443"),
        ] {
            assert!(takes(&purge(&[url]), true, host, "/"), "{url} {host}");
        }
        assert!(!takes(&purge(&["https://a.test:80/"]), true, "a.test", "/"));
        assert!(takes(&purge(&["a.test?b"]), true, "a.test", "/?b"));
    }

    #[test]
    fn a_star_at_the_end_is_for_any_rest() {
        let blog = purge(&["https://a.test/blog/*", "a.test/x?*"]);
        for target in ["/blog/", "/blog/a/b?c", "/x?", "/x?y"] {
            assert!(takes(&blog, true, "a.test", target), "{target}");
        }
        for target in ["/blog", "/blogs/", "/", "/x"] {
            assert!(!takes(&blog, true, "a.test", target), "{target}");
        }
        assert!(!takes(&blog, false, "a.test", "/blog/a"));
        assert!(!takes(&purge(&["a.test/*"]), true, "a.test.b", "/"));
    }

    #[test]
    fn a_rewritten_url_is_found_by_the_client_s_or_the_origin_s() {
        let (key, url) = key(true, "origin.internal", "/index?p=1");
        let takes = |text: &str| purge(&[text]).takes(&key, url, b"a.test:8443/p/1");
        assert!(takes("https://a.test:8443/p/1"));
        assert!(takes("https://a.test:8443/p/*"));
        assert!(takes("https://a.test:8443/index?p=1"));
        assert!(!takes("https://a.test/p/1"));
        assert!(!takes("http://a.test:8443/p/1"));
        assert!(!takes("https://origin.internal/index?p=1"));
    }

    #[test]
    fn what_is_no_url_is_refused_with_the_reason() {
        for (url, why) in [
            ("https://a.test/*/b", "last character"),
            ("https://*.a.test/", "last character"),
            ("https://a.test/**", "last character"),
            ("https://a.test*", "example.com/*"),
            ("*", "no host"),
            ("/blog", "no host"),
            ("https:///blog", "no host"),
            ("", "no host"),
            ("ftp://a.test/", "scheme"),
            ("https://u@a.test/", "valid host"),
            ("https://ä.test/", "valid host"),
            ("https://a.test/#b", "`#`"),
        ] {
            let refused = Purge::of(&[url.to_owned()]).unwrap_err();
            assert!(refused.contains(why), "{url}: {refused}");
        }
        let long = Purge::of(&["x".repeat(100_000) + "/*/"]).unwrap_err();
        assert!(long.len() < 1000, "{}", long.len());
    }

    #[test]
    fn a_key_that_is_of_no_request_goes_only_with_everything() {
        let host = purge(&["a.test/*"]);
        for len in [0, 17, 32, 33, 34, 40, 100] {
            for url in [0, 16, 17, 32, 33, 36, 100, 1000] {
                let key = vec![0xff; len];
                assert!(!host.takes(&key, url, b""), "{len} {url}");
                assert!(Purge::everything().takes(&key, url, b""), "{len} {url}");
            }
        }
        assert!(takes(&Purge::everything(), true, "a.test", "/"));
    }

    proptest! {
        #[test]
        fn prefixes_find_what_starts_with_one(
            prefixes in prop::collection::vec("[ab]{0,4}", 1..8),
            target in "[ab]{0,6}",
        ) {
            let urls: Vec<_> = prefixes.iter().map(|p| format!("https://h/{p}*")).collect();
            let purge = Purge::of(&urls).unwrap();
            let expected = prefixes.iter().any(|prefix| target.starts_with(prefix));
            prop_assert_eq!(takes(&purge, true, "h", &format!("/{target}")), expected);
        }

        #[test]
        fn any_key_is_no_panic(
            key in prop::collection::vec(any::<u8>(), 0..80),
            url in 0..90usize,
            asked in prop::collection::vec(any::<u8>(), 0..20),
        ) {
            purge(&["a.test/", "b.test/*"]).takes(&key, url, &asked);
        }
    }
}
