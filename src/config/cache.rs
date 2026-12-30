use super::{Dur, Size};
use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct StoreSettings {
    pub size: Option<Size>,
    pub path: Option<PathBuf>,
    pub memory: Option<Size>,
    pub max_object: Option<Size>,
}

#[derive(Debug)]
pub(crate) enum CacheSpec {
    Off,
    On(CacheSettings),
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct CacheSettings {
    pub ttl: Option<Ttl>,
    pub stale_while_revalidate: Option<Dur>,
    pub stale_if_error: Option<Dur>,
    #[serde(default)]
    pub by: Vec<String>,
    pub max_object: Option<Size>,
    pub slice: Option<Size>,
    #[serde(default)]
    pub status_header: bool,
}

#[derive(Debug)]
pub(crate) enum Ttl {
    Common(Dur),
    ByStatus(BTreeMap<u16, Dur>),
}

impl<'de> Deserialize<'de> for CacheSpec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = CacheSpec;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "true, false, or { ttl?, staleWhileRevalidate?, staleIfError?, by?, \
                     maxObject?, slice?, statusHeader? }",
                )
            }
            fn visit_bool<E: de::Error>(self, on: bool) -> Result<CacheSpec, E> {
                Ok(match on {
                    true => CacheSpec::On(CacheSettings::default()),
                    false => CacheSpec::Off,
                })
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<CacheSpec, A::Error> {
                Deserialize::deserialize(de::value::MapAccessDeserializer::new(map))
                    .map(CacheSpec::On)
            }
        }
        d.deserialize_any(V)
    }
}

impl<'de> Deserialize<'de> for Ttl {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Ttl;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a duration, or a map from status to duration")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Ttl, E> {
                Dur::deserialize(de::value::StrDeserializer::new(s)).map(Ttl::Common)
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Ttl, A::Error> {
                Deserialize::deserialize(de::value::MapAccessDeserializer::new(map))
                    .map(Ttl::ByStatus)
            }
        }
        d.deserialize_any(V)
    }
}
