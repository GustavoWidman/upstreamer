use crate::msg::{Fields, spells};
use crate::plan::{CLIENT_FIELDS, Plan};

/// What a request's head never passes on as the client sent it, whatever the config says.
const OWN: [&[u8]; 12] = [
    b"connection",
    b"expect",
    b"host",
    b"keep-alive",
    b"max-forwards",
    b"proxy-connection",
    b"te",
    b"upgrade",
    b"via",
    b"x-forwarded-for",
    b"x-forwarded-host",
    b"x-forwarded-proto",
];

/// The trailers of a request that its origin may have. One that merges them into the head would
/// read a field there as the proxy's own.
pub(super) fn admitted(plan: &Plan, mut trailers: Box<Fields>) -> Option<Box<Fields>> {
    if plan.identity.is_some() {
        return None;
    }
    let Fields { buf, table, .. } = &mut *trailers;
    for field in table.iter_mut() {
        let name = field.name.get(buf);
        let mut kept = OWN
            .into_iter()
            .chain(CLIENT_FIELDS.iter().map(|name| name.as_bytes()))
            .chain(plan.request_edits.iter().map(|name| &**name));
        field.live = !kept.any(|kept| spells(name, kept));
    }
    let any = trailers.live().next().is_some();
    any.then_some(trailers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::testing::plan_from;
    use serde_json::{Value, json};

    fn admitted_of(routes: Value, names: &[&str]) -> Vec<String> {
        let config = json!({
            "version": 1,
            "sites": [{ "name": "a", "hosts": ["*"], "routes": routes }],
        });
        let mut trailers = Box::<Fields>::default();
        for name in names {
            trailers.push(name.as_bytes(), b"x");
        }
        let admitted = admitted(&plan_from(1, &config), trailers);
        let live = admitted.iter().flat_map(|fields| fields.live());
        live.map(|(name, ..)| name.escape_ascii().to_string())
            .collect()
    }

    #[test]
    fn a_trailer_does_not_bring_back_a_field_the_proxy_removes_or_writes() {
        let routes = json!([
            { "requestHeaders": { "X-Zone": "a", "X-Gone": null } },
            { "proxy": { "to": "http://a", "http2": true, "headers": { "X-App-Key": "b" } } },
        ]);
        for name in [
            "x-zone",
            "x_zone",
            "x-gone",
            "x.gone",
            "x-app-key",
            "x_app-key",
            "x-real-ip",
            "x_real_ip",
            "forwarded",
            "cf_connecting_ip",
            "x-forwarded-for",
            "x_forwarded_for",
            "x_forwarded_host",
            "host",
            "via",
            "keep_alive",
            "max_forwards",
        ] {
            let left = admitted_of(routes.clone(), &[name, "checksum"]);
            assert_eq!(left, ["checksum"], "{name}");
            assert!(admitted_of(routes.clone(), &[name]).is_empty(), "{name}");
        }
    }

    #[test]
    fn no_trailer_passes_where_auth_steps_name_the_user() {
        let routes = json!([
            { "forwardAuth": {
                "to": "http://auth:9091/verify",
                "copyHeaders": ["Remote-User"],
            } },
            { "proxy": { "to": "http://a", "http2": true } },
        ]);
        assert!(admitted_of(routes, &["remote_user", "checksum"]).is_empty());
    }
}
