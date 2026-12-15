//! Downstream protocol drivers. Each turns its wire protocol into `Exchange` + `RequestBody`,
//! calls `pipeline::handle`, and writes the `Response` back. Routing, proxying and files are
//! protocol-blind.
//!
//! All three are ours end to end: h1 is the dominant path behind a CDN (Cloudflare connects
//! to origins over HTTP/1.1, and upstreams are HTTP/1.1), h2 is what browsers speak to a host
//! they reach directly, and h3 runs on quinn-proto's QUIC ([`crate::net::quic`]). h2 and h3
//! judge a request head with the same builder ([`head`]) and share the Huffman code of their
//! field compressions ([`huffman`]).

pub(crate) mod h1;
pub(crate) mod h2;
pub(crate) mod h3;
mod head;
mod huffman;
mod qpack;

/// The content-length of an h2 or h3 request: decimal digits only, within 64 bits.
fn parse_length(value: &[u8]) -> Option<u64> {
    if value.is_empty() {
        return None;
    }
    value.iter().try_fold(0u64, |length, &b| {
        b.is_ascii_digit()
            .then(|| length.checked_mul(10)?.checked_add(u64::from(b - b'0')))?
    })
}
