//! Request headers shaped like desktop Chrome's: the same fields in the same order with values
//! of the same length, per request type. A document carries the navigation fields; a
//! subresource carries a referer and its own `accept`, `sec-fetch-*` and `priority`.
//!
//! Each user has one cookie header of the size the trace drew for it, the same on every
//! request and session of that user, so HPACK and QPACK see what a browser sends: a large
//! header repeated on a connection.

use crate::dist::Rng;
use crate::trace::{Kind, Protocol};

pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const SEC_CH_UA: &str =
    "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"";
const ACCEPT_ENCODING: &str = "gzip, deflate, br, zstd";
const ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";
const DOCUMENT_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";
const IMAGE_ACCEPT: &str = "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8";
/// The page every subresource names as its referer.
pub const PAGE: &str = "/articles/2025/12/a-page-of-typical-length.html";

pub struct Header {
    pub name: &'static str,
    pub value: Value,
}

pub enum Value {
    Static(&'static str),
    Owned(String),
}

impl Value {
    pub fn as_str(&self) -> &str {
        match self {
            Value::Static(s) => s,
            Value::Owned(s) => s,
        }
    }
}

/// Per-type fields: accept, sec-fetch-mode, sec-fetch-dest, priority (HTTP/2 and HTTP/3).
fn fetch(kind: Kind) -> (&'static str, &'static str, &'static str, &'static str) {
    match kind {
        Kind::Html => (DOCUMENT_ACCEPT, "navigate", "document", "u=0, i"),
        Kind::Js => ("*/*", "no-cors", "script", "u=1"),
        Kind::Css => ("text/css,*/*;q=0.1", "no-cors", "style", "u=0"),
        Kind::Image => (IMAGE_ACCEPT, "no-cors", "image", "u=2, i"),
        Kind::Font => ("*/*", "cors", "font", "u=0"),
    }
}

/// The header fields after the request line or the pseudo-headers. HTTP/1.1 adds `host` and
/// `connection` first, as Chrome does; HTTP/2 and HTTP/3 carry the authority in a pseudo-header
/// and add `priority`.
pub fn fields(
    kind: Kind,
    protocol: Protocol,
    origin: &str,
    referer: &str,
    cookie: Option<&str>,
) -> Vec<Header> {
    let (accept, mode, dest, priority) = fetch(kind);
    let s = Value::Static;
    let mut h = Vec::with_capacity(18);
    h.push(Header {
        name: "sec-ch-ua",
        value: s(SEC_CH_UA),
    });
    h.push(Header {
        name: "sec-ch-ua-mobile",
        value: s("?0"),
    });
    h.push(Header {
        name: "sec-ch-ua-platform",
        value: s("\"Windows\""),
    });
    if kind == Kind::Html {
        h.push(Header {
            name: "upgrade-insecure-requests",
            value: s("1"),
        });
    }
    if kind == Kind::Font {
        h.push(Header {
            name: "origin",
            value: Value::Owned(origin.to_owned()),
        });
    }
    h.push(Header {
        name: "user-agent",
        value: s(USER_AGENT),
    });
    h.push(Header {
        name: "accept",
        value: s(accept),
    });
    h.push(Header {
        name: "sec-fetch-site",
        value: s(if kind == Kind::Html {
            "none"
        } else {
            "same-origin"
        }),
    });
    h.push(Header {
        name: "sec-fetch-mode",
        value: s(mode),
    });
    if kind == Kind::Html {
        h.push(Header {
            name: "sec-fetch-user",
            value: s("?1"),
        });
    }
    h.push(Header {
        name: "sec-fetch-dest",
        value: s(dest),
    });
    if kind != Kind::Html {
        h.push(Header {
            name: "referer",
            value: Value::Owned(referer.to_owned()),
        });
    }
    h.push(Header {
        name: "accept-encoding",
        value: s(ACCEPT_ENCODING),
    });
    h.push(Header {
        name: "accept-language",
        value: s(ACCEPT_LANGUAGE),
    });
    if let Some(c) = cookie {
        h.push(Header {
            name: "cookie",
            value: Value::Owned(c.to_owned()),
        });
    }
    if protocol != Protocol::H1 {
        h.push(Header {
            name: "priority",
            value: s(priority),
        });
    }
    h
}

/// A user's cookie header value, exactly `len` bytes: `name=value` pairs of about 37 bytes
/// (the Web Almanac's median cookie) separated by `; `, drawn from the user's id.
pub fn cookie(user: u64, len: usize) -> Option<String> {
    if len == 0 {
        return None;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut rng = Rng::new(user, "cookie-value");
    let mut out = String::with_capacity(len + 40);
    let mut n = 0;
    while out.len() < len {
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(&format!("c{n}="));
        n += 1;
        for _ in 0..30 {
            out.push(HEX[(rng.next_u64() & 15) as usize] as char);
        }
    }
    out.truncate(len);
    // A pair cut after its `=` or inside the separator still parses; a trailing space or `;`
    // would not be what a browser sends.
    while out.ends_with([' ', ';']) {
        out.pop();
        out.push('x');
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_has_the_drawn_length() {
        for len in [1, 2, 36, 37, 38, 39, 161, 681] {
            let c = cookie(9, len).unwrap();
            assert_eq!(c.len(), len, "{c}");
            assert!(!c.ends_with(' ') && !c.ends_with(';'));
        }
        assert_eq!(cookie(9, 161), cookie(9, 161));
        assert_ne!(cookie(9, 161), cookie(10, 161));
    }

    #[test]
    fn header_sizes_are_chrome_like() {
        let origin = "https://localhost:19443";
        let referer = format!("{origin}{PAGE}");
        let size = |kind, cookie: Option<&str>| -> usize {
            fields(kind, Protocol::H1, origin, &referer, cookie)
                .iter()
                .map(|h| h.name.len() + h.value.as_str().len() + 4)
                .sum()
        };
        let c = cookie(1, 161).unwrap();
        // Chrome's request headers run about 550 to 800 bytes with a median cookie; a navigation
        // request, with its long accept and its sec-fetch-user and upgrade fields, a little more.
        for kind in [Kind::Html, Kind::Js, Kind::Css, Kind::Image, Kind::Font] {
            let n = size(kind, Some(&c)) + "GET /bytes/12345?u=123456 HTTP/1.1\r\nhost: localhost:19443\r\nconnection: keep-alive\r\n\r\n".len();
            eprintln!("{kind:?}: {n} bytes");
            assert!((500..=900).contains(&n), "{kind:?}: {n}");
        }
    }
}
