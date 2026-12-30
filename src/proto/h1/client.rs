use crate::exchange::Exchange;
use crate::exchange::Scheme;
use crate::msg::Known;
use crate::plan::template::write_ip;
use crate::plan::{
    CLIENT_FIELDS, FORWARDED, Forwarding, ProxyPlan, Written, X_REAL_IP, client_field,
    drop_respelled, respelled,
};
use crate::proto::h1::codec::{self, OutFraming};
use std::io::Write;

pub(crate) fn write_request_head(
    ex: &mut Exchange,
    proxy: &ProxyPlan,
    framing: OutFraming,
    upgrade: bool,
) {
    edit_request(ex, proxy);
    ex.out.clear();
    codec::write_request_head(&ex.req, framing, upgrade, &mut ex.out);
}

pub(crate) fn edit_request(ex: &mut Exchange, proxy: &ProxyPlan) {
    if let Some(received) = crate::proxy::max_forwards(ex) {
        let left = received.saturating_sub(1).min(u128::from(u64::MAX));
        let mut digits = [0u8; 20];
        let mut free = &mut digits[..];
        write!(free, "{left}").expect("a u64 has at most 20 digits");
        let len = 20 - free.len();
        ex.req.fields.set_known(Known::MaxForwards, &digits[..len]);
    }
    let received = ex.req.fields.table.len();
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
    drop_respelled(&proxy.headers, &mut ex.req.fields, received);
}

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
                    None => match respelled(name) {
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
