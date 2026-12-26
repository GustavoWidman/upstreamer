//! `forwardAuth`: a step that asks an auth server whether a request may go on.

use super::{Dur, header_edits};
use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ForwardAuthSpec {
    /// The auth server's endpoint: `http://host:port/path?query`, or `https`.
    pub to: String,
    /// Fields of an answer that lets the request pass, which the request goes on with.
    #[serde(default)]
    pub copy_headers: CopyHeaders,
    /// The answer's field that names the user in the access log.
    pub user: Option<String>,
    /// To connect, and again for the answer's head. Default 10s.
    pub timeout: Option<Dur>,
    #[serde(default)]
    pub denied: Denied,
    /// Edits of the auth request, expanded against the client's request.
    #[serde(default, deserialize_with = "header_edits")]
    pub headers: BTreeMap<String, Option<String>>,
    #[serde(default)]
    pub tls_skip_verify: bool,
}

/// What the client gets when the auth server refuses the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Denied {
    /// The auth server's answer.
    #[default]
    Pass,
    /// What the site's error routes make of its status.
    Errors,
}

/// Names, or `{ "name in the request" = "name in the answer" }`.
#[derive(Debug, Default)]
pub(crate) struct CopyHeaders(pub Vec<Copy>);

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Copy {
    /// The field of the request.
    pub to: String,
    /// The field of the answer.
    pub from: String,
    /// The entry's place in the list or map, as a pointer segment before escaping.
    pub at: String,
}

impl<'de> Deserialize<'de> for CopyHeaders {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = CopyHeaders;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of field names, or a map from request field to answer field")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<CopyHeaders, A::Error> {
                let mut copies = Vec::new();
                while let Some(name) = seq.next_element::<String>()? {
                    copies.push(Copy {
                        to: name.clone(),
                        from: name,
                        at: copies.len().to_string(),
                    });
                }
                Ok(CopyHeaders(copies))
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<CopyHeaders, A::Error> {
                let map: BTreeMap<String, String> =
                    Deserialize::deserialize(de::value::MapAccessDeserializer::new(map))?;
                let copies = map.into_iter().map(|(to, from)| Copy {
                    at: to.clone(),
                    to,
                    from,
                });
                Ok(CopyHeaders(copies.collect()))
            }
        }
        d.deserialize_any(V)
    }
}
