//! HTTP/1.1 towards upstreams: the request head as the origin gets it. The proxy drives the
//! IO; this module only knows which fields go out.

use crate::exchange::Exchange;
use crate::exchange::Scheme;
use crate::msg::Known;
use crate::plan::template::write_ip;
use crate::plan::{
    CLIENT_FIELDS, FORWARDED, Forwarding, ProxyPlan, Written, X_REAL_IP, client_field, underscored,
};
use crate::proto::h1::codec::{self, OutFraming};
use std::io::Write;

/// Writes the upstream request head into `ex.out`, replacing what was there:
/// - the request's fields are edited first: a TRACE or OPTIONS request's Max-Forwards becomes
///   the value received less one, or `u64::MAX` when that is less (RFC 9110 §7.6.2), then the
///   [`forwarding`] fields are written, then the config's header ops apply, values expanded
///   from templates;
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
    forwarding(ex, proxy.forwarding);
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

/// Writes the fields the step's [`Forwarding`] owns: X-Forwarded-For, -Proto and -Host,
/// X-Real-IP, and the [`CLIENT_FIELDS`] the request carries, which name the client in place of
/// what it sent; Forwarded is removed. One pass over the request's fields drops the ones the
/// step writes and their underscore spellings ([`underscored`]), then each is appended once.
fn forwarding(ex: &mut Exchange, f: Forwarding) {
    let chain = (f.forwarded_for && f.chain).then(|| {
        let Exchange {
            req,
            conn,
            trusted_peer,
            arena,
            ..
        } = &mut *ex;
        arena.build(|out| crate::trust::forwarded_for(req, conn, *trusted_peer, out))
    });
    let fields = &mut ex.req.fields;
    let mut present = 0u16;
    for field in fields.table.iter_mut().filter(|field| field.live) {
        let replaced = match field.tag {
            Known::XForwardedFor => f.forwarded_for,
            Known::XForwardedProto => f.forwarded_proto,
            Known::XForwardedHost => f.forwarded_host,
            Known::Other => {
                let name = field.name.get(&fields.buf);
                match client_field(name) {
                    Some(i) if f.client & 1 << i != 0 => {
                        present |= 1 << i;
                        true
                    }
                    Some(_) => false,
                    // An underscore spelling goes with its field and is not written back.
                    None => match underscored(name) {
                        Some(Written::ForwardedFor) => f.forwarded_for,
                        Some(Written::ForwardedProto) => f.forwarded_proto,
                        Some(Written::ForwardedHost) => f.forwarded_host,
                        Some(Written::Client(i)) => f.client & 1 << i != 0,
                        None => false,
                    },
                }
            }
            _ => false,
        };
        if replaced {
            field.live = false;
        }
    }
    let carried = (present | 1 << X_REAL_IP) & f.client & !(1 << FORWARDED);
    let client = ex.client;
    // The client's address is written once, as the value of the first field that carries it,
    // and copied into the others.
    let mut addr = None;
    if f.forwarded_for {
        let xff = (Known::XForwardedFor.name(), Known::XForwardedFor);
        match chain {
            Some(chain) => {
                let chain = ex.arena.get(chain);
                fields.append_with(xff.0, xff.1, false, |out| out.extend_from_slice(chain));
            }
            None => {
                addr = Some(fields.append_with(xff.0, xff.1, true, |out| write_ip(out, client)))
            }
        }
    }
    if f.forwarded_proto {
        let scheme: &[u8] = match ex.conn.scheme {
            Scheme::Http => b"http",
            Scheme::Https => b"https",
        };
        fields.append_own(
            Known::XForwardedProto.name(),
            Known::XForwardedProto,
            scheme,
        );
    }
    if f.forwarded_host {
        let host = ex.req.host_span();
        ex.req.fields.append_copy(
            Known::XForwardedHost.name(),
            Known::XForwardedHost,
            host,
            false,
        );
    }
    let fields = &mut ex.req.fields;
    for (i, name) in CLIENT_FIELDS.iter().enumerate() {
        if carried & 1 << i != 0 {
            let name = name.as_bytes();
            match addr {
                Some(addr) => fields.append_copy(name, Known::Other, addr, true),
                None => {
                    addr = Some(
                        fields.append_with(name, Known::Other, true, |out| write_ip(out, client)),
                    );
                }
            }
        }
    }
}
