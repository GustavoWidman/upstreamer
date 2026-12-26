//! The auth steps: `forwardAuth` asks an auth server whether a request may go on, `basicAuth`
//! looks at the name and the password that came with it.

use super::{Dur, header_edits};
use crate::auth::password::user;
use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;
use std::marker::PhantomData;
use std::path::PathBuf;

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

/// Its errors show no key that is not one of these and no value: each may be a password, or its
/// hash, that someone put in the wrong place.
#[derive(Debug, Default)]
pub(crate) struct BasicAuthSpec {
    pub users: Option<Users>,
    /// A file with a `name:hash` line for each user.
    pub users_file: Option<PathBuf>,
    /// What browsers show beside the question for a password.
    pub realm: Option<String>,
    /// The request field that tells the origin the user's name.
    pub user_header: Option<String>,
    /// Whether the origin gets the `Authorization` field that was checked.
    pub forward_authorization: bool,
}

/// The hash of each user's password, by name.
pub(crate) struct Users(pub BTreeMap<String, String>);

impl fmt::Debug for Users {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl<'de> Deserialize<'de> for BasicAuthSpec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(SecretMap(PhantomData))
    }
}

impl<'de> Deserialize<'de> for Users {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(SecretMap(PhantomData))
    }
}

/// Reads a `T` from a map, and says of any other value only that it is none.
struct SecretMap<T>(PhantomData<T>);

trait FromMap: Sized {
    const EXPECTED: &'static str;
    fn from_map<'de, A: MapAccess<'de>>(map: A) -> Result<Self, A::Error>;
}

impl<'de, T: FromMap> Visitor<'de> for SecretMap<T> {
    type Value = T;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(T::EXPECTED)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
        T::from_map(map)
    }
    // The defaults show the value.
    fn visit_str<E: de::Error>(self, _: &str) -> Result<T, E> {
        Err(expected(T::EXPECTED))
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<T, E> {
        Err(expected(T::EXPECTED))
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<T, E> {
        Err(expected(T::EXPECTED))
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<T, E> {
        Err(expected(T::EXPECTED))
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<T, E> {
        Err(expected(T::EXPECTED))
    }
}

fn expected<E: de::Error>(what: &str) -> E {
    E::custom(format_args!("wrong type, expected {what}"))
}

impl FromMap for BasicAuthSpec {
    const EXPECTED: &'static str = "a map with `users` or `usersFile`";

    fn from_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<Self, A::Error> {
        let mut spec = BasicAuthSpec::default();
        let mut seen = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "users" => spec.users = map.next_value()?,
                "usersFile" => spec.users_file = map.next_value::<Text>()?.0.map(PathBuf::from),
                "realm" => spec.realm = map.next_value::<Text>()?.0,
                "userHeader" => spec.user_header = map.next_value::<Text>()?.0,
                "forwardAuthorization" => {
                    spec.forward_authorization = map.next_value::<Flag>()?.0;
                }
                _ => {
                    return Err(de::Error::custom(
                        "an unknown key, expected one of `users`, `usersFile`, `realm`, \
                         `userHeader`, `forwardAuthorization`",
                    ));
                }
            }
            if seen.contains(&key) {
                return Err(de::Error::custom(format_args!("`{key}` is there twice")));
            }
            seen.push(key);
        }
        Ok(spec)
    }
}

impl FromMap for Users {
    const EXPECTED: &'static str = "a map from names to hashes";

    fn from_map<'de, A: MapAccess<'de>>(mut map: A) -> Result<Self, A::Error> {
        let mut users = BTreeMap::new();
        while let Some((name, hash)) = map.next_entry::<String, Value>()? {
            let wrong = |what| Err(de::Error::custom(format!("{} {what}", user(&name))));
            let Value::String(hash) = hash else {
                return wrong("has a hash that is not a string");
            };
            match users.entry(name.clone()) {
                Entry::Vacant(free) => free.insert(hash),
                Entry::Occupied(_) => return wrong("is there twice"),
            };
        }
        Ok(Users(users))
    }
}

/// A string, or nothing.
struct Text(Option<String>);

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::String(text) => Ok(Text(Some(text))),
            Value::Null => Ok(Text(None)),
            _ => Err(expected("a string")),
        }
    }
}

struct Flag(bool);

impl<'de> Deserialize<'de> for Flag {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::Bool(flag) => Ok(Flag(flag)),
            _ => Err(expected("true or false")),
        }
    }
}
