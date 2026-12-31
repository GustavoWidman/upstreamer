use super::{Dur, PassiveSpec};
use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use std::fmt;
use std::net::SocketAddr;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Forward {
    pub name: String,
    #[serde(default)]
    pub protocol: Protocol,
    pub listen: Vec<SocketAddr>,
    pub to: Origins,
    #[serde(default)]
    pub balance: Option<Balance>,
    #[serde(default)]
    pub health: Option<Health>,
    #[serde(default)]
    pub proxy_protocol: Option<ProxyProtocol>,
    #[serde(default)]
    pub max_sessions: Option<u32>,
    #[serde(default)]
    pub timeouts: Timeouts,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Protocol {
    #[default]
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ProxyProtocol {
    V1,
    V2,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Balance {
    RoundRobin,
    LeastConnections,
    Hash(String),
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Health {
    #[serde(default)]
    pub passive: Option<PassiveSpec>,
    #[serde(default)]
    pub active: Option<Active>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Active {
    #[serde(default)]
    pub interval: Option<Dur>,
    #[serde(default)]
    pub timeout: Option<Dur>,
    #[serde(default)]
    pub healthy_after: Option<u8>,
    #[serde(default)]
    pub unhealthy_after: Option<u8>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Timeouts {
    #[serde(default)]
    pub dial: Option<Dur>,
    #[serde(default)]
    pub idle: Option<Dur>,
}

#[derive(Debug)]
pub(crate) enum Origins {
    One(String),
    List(Vec<Origin>),
}

#[derive(Debug)]
pub(crate) enum Origin {
    Address(String),
    Weighted { address: String, weight: u16 },
}

impl<'de> Deserialize<'de> for Origins {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Origins;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an address (host:port) or a list of them")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Origins, E> {
                Ok(Origins::One(s.to_owned()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Origins, A::Error> {
                Deserialize::deserialize(de::value::SeqAccessDeserializer::new(seq))
                    .map(Origins::List)
            }
        }
        d.deserialize_any(V)
    }
}

impl<'de> Deserialize<'de> for Origin {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Weighted {
            address: String,
            weight: u16,
        }
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Origin;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an address (host:port) or { address, weight }")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Origin, E> {
                Ok(Origin::Address(s.to_owned()))
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Origin, A::Error> {
                let Weighted { address, weight } =
                    Deserialize::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(Origin::Weighted { address, weight })
            }
        }
        d.deserialize_any(V)
    }
}
