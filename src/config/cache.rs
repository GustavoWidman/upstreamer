//! The response cache: `[cache]`, the store every cached step shares, and `proxy.cache`, which
//! turns it on for a step.

use super::{Dur, Size};
use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

/// `[cache]`. A cached step without it uses the defaults.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct StoreSettings {
    /// Room for responses, in memory or, with `path`, on disk. Default 256 MiB.
    pub size: Option<Size>,
    /// The directory that bodies are kept in, which no other process uses. Responses there are
    /// still good after a restart.
    pub path: Option<PathBuf>,
    /// With `path`: memory for the keys and heads of responses. Default 64 MiB, or an eighth of
    /// `size` if that is less.
    pub memory: Option<Size>,
    /// The largest response stored. Default a 16th of `size`.
    pub max_object: Option<Size>,
}

/// `cache = true`, `false`, or the settings.
#[derive(Debug)]
pub(crate) enum CacheSpec {
    Off,
    On(CacheSettings),
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct CacheSettings {
    /// How long a response is fresh whose origin does not say. Without it such a response is
    /// not stored.
    pub ttl: Option<Ttl>,
    /// How long a stale response is served while one request revalidates it, when the response
    /// does not say.
    pub stale_while_revalidate: Option<Dur>,
    /// How long a stale response stands in for a failing origin, when the response does not say.
    pub stale_if_error: Option<Dur>,
    /// Templates the response depends on, beside the request the origin gets.
    #[serde(default)]
    pub by: Vec<String>,
    /// The largest response this step stores. Default `cache.maxObject`.
    pub max_object: Option<Size>,
    /// Ask the origin for files in ranges of this size and store each. Default: ask for a file at
    /// once and store it whole.
    pub slice: Option<Size>,
    /// Add `Cache-Status` (RFC 9211) to the responses.
    #[serde(default)]
    pub status_header: bool,
}

/// One duration for 200, 301 and 302, or one for each status named.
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
