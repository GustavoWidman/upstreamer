//! HTTP/1.1 towards upstreams: the request head as the origin gets it. The proxy drives the
//! IO; this module only knows which fields go out.

use crate::exchange::Exchange;
use crate::msg::Known;
use crate::plan::template::write_ip;
use crate::plan::{CLIENT_ADDRESS_FIELDS, ProxyPlan};
use crate::proto::h1::codec::{self, OutFraming};
use std::io::Write;

/// Writes the upstream request head into `ex.out`, replacing what was there:
/// - the request's fields are edited first: a TRACE or OPTIONS request's Max-Forwards becomes
///   the value received less one, or `u64::MAX` when that is less (RFC 9110 §7.6.2), then the
///   client address fields the request carries take the client's address, then the proxy
///   plan's header ops apply (the defaults X-Forwarded-For/-Proto/-Host, X-Real-IP and
///   Forwarded, then the config's), values expanded from templates;
/// - request line: method, `RequestHead::write_upstream_target`, `HTTP/1.1`;
/// - every live field except hop-by-hop ones, those named in `Connection`, and `Expect`;
/// - framing, and `Connection: upgrade` + `Upgrade` copied when the client asked to upgrade.
///
/// Host is the client's, passed through unchanged, unless an op sets it.
pub(crate) fn write_request_head(
    ex: &mut Exchange,
    proxy: &ProxyPlan,
    framing: OutFraming,
    upgrade: bool,
) {
    if let Some(received) = crate::proxy::max_forwards(ex) {
        let left = received.saturating_sub(1).min(u128::from(u64::MAX));
        let mut digits = [0u8; 20];
        let mut free = &mut digits[..];
        write!(free, "{left}").expect("a u64 has at most 20 digits");
        let len = 20 - free.len();
        ex.req.fields.set_known(Known::MaxForwards, &digits[..len]);
    }
    if ex.req.fields.any_of(proxy.client_fields) {
        let client = ex.client;
        let addr = ex.arena.build(|out| write_ip(out, client));
        for tag in CLIENT_ADDRESS_FIELDS {
            if proxy.client_fields.contains(tag) && ex.req.fields.get(tag).is_some() {
                ex.req.fields.set_known(tag, ex.arena.get(addr));
            }
        }
    }
    for op in proxy.headers.iter() {
        match &op.value {
            None => ex.req.fields.remove(&op.name),
            Some(template) => {
                let value = template.expand_field(ex);
                ex.req.fields.set(&op.name, ex.arena.get(value));
            }
        }
    }
    ex.out.clear();
    codec::write_request_head(&ex.req, framing, upgrade, &mut ex.out);
}
