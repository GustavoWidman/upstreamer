//! The trace: every session a run replays, drawn once from a seed and the inputs, and written
//! as JSON Lines so it can be read, diffed and replayed against every server.
//!
//! The first line is the header: the format, protocol, seed, offered rate, duration, the inputs
//! it was drawn from and a summary of what was drawn. Each further line is one session, in
//! start order:
//!
//! ```json
//! {"t_us":81234,"user":17,"returning":true,"src":42,"cookie":161,"read_bps":null,
//!  "requests":[{"type":"html","bytes":35012,"id":40},{"type":"js","bytes":4710,"id":41}]}
//! ```
//!
//! `t_us` is the session's start from the trace's start. A session is one connection. Its
//! requests go to `/bytes/<bytes>?u=<id>`, and every `id` in a trace is distinct.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::dist::{PerConnection, Quantiles, Rng, mix};

pub const FORMAT: &str = "bench-client-trace/1";
pub const INPUTS_FORMAT: &str = "bench-client-inputs/1";
pub const DEFAULT_INPUTS: &str = include_str!("../inputs.json");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    H1,
    H2,
    H3,
}

impl Protocol {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "h1" => Ok(Self::H1),
            "h2" => Ok(Self::H2),
            "h3" => Ok(Self::H3),
            _ => Err(format!(
                "unknown protocol {s:?}: h1 (HTTP/1.1 over TLS), h2 or h3"
            )),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::H1 => "h1",
            Self::H2 => "h2",
            Self::H3 => "h3",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Html,
    Js,
    Css,
    Image,
    Font,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TypeInputs {
    pub share: f64,
    pub bytes: Quantiles,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SlowReaders {
    pub share: f64,
    pub bytes_per_s: Quantiles,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Inputs {
    pub format: String,
    #[serde(default)]
    pub notes: Vec<String>,
    pub types: BTreeMap<Kind, TypeInputs>,
    pub requests_per_connection: BTreeMap<Protocol, PerConnection>,
    pub cookie_bytes: Quantiles,
    pub returning_share: f64,
    pub return_gap_s: f64,
    pub source_addresses: u32,
    pub slow_readers: SlowReaders,
}

impl Inputs {
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let text = match path {
            Some(p) => std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?,
            None => DEFAULT_INPUTS.to_owned(),
        };
        let inputs: Inputs = serde_json::from_str(&text).map_err(|e| format!("inputs: {e}"))?;
        inputs.validate()?;
        Ok(inputs)
    }

    fn validate(&self) -> Result<(), String> {
        if self.format != INPUTS_FORMAT {
            return Err(format!(
                "inputs format {:?}, expected {INPUTS_FORMAT:?}",
                self.format
            ));
        }
        let total: f64 = self.types.values().map(|t| t.share).sum();
        if self.types.is_empty()
            || (total - 1.0).abs() > 1e-6
            || self.types.values().any(|t| t.share < 0.0)
        {
            return Err(format!(
                "type shares must be >= 0 and sum to 1, not {total}"
            ));
        }
        for (kind, t) in &self.types {
            t.bytes.validate(&format!("{kind:?} bytes"))?;
        }
        for p in [Protocol::H1, Protocol::H2, Protocol::H3] {
            self.requests_per_connection
                .get(&p)
                .ok_or_else(|| format!("requests_per_connection has no {}", p.name()))?
                .validate(p.name())?;
        }
        self.cookie_bytes.validate("cookie_bytes")?;
        if !(0.0..=1.0).contains(&self.returning_share)
            || !(0.0..=1.0).contains(&self.slow_readers.share)
        {
            return Err("returning_share and slow_readers.share must lie in [0, 1]".into());
        }
        if self.source_addresses == 0 || self.return_gap_s < 0.0 {
            return Err("source_addresses must be >= 1 and return_gap_s >= 0".into());
        }
        self.slow_readers
            .bytes_per_s
            .validate("slow_readers.bytes_per_s")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    #[serde(rename = "type")]
    pub kind: Kind,
    pub bytes: u64,
    pub id: u64,
}

impl Request {
    pub fn path(&self) -> String {
        let mut s = String::with_capacity(32);
        let _ = write!(s, "/bytes/{}?u={}", self.bytes, self.id);
        s
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    pub t_us: u64,
    pub user: u64,
    pub returning: bool,
    pub src: u32,
    pub cookie: u32,
    pub read_bps: Option<u64>,
    pub requests: Vec<Request>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Summary {
    pub sessions: u64,
    pub requests: u64,
    pub returning_sessions: u64,
    pub slow_sessions: u64,
    pub users: u64,
    pub response_bytes: u64,
    /// Requests per connection: how many sessions have each k.
    pub k: BTreeMap<u32, u64>,
    pub k_mean: f64,
    pub k_mean_expected: f64,
    pub types: BTreeMap<Kind, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Header {
    pub format: String,
    pub protocol: Protocol,
    pub seed: u64,
    /// Offered requests per second: sessions arrive at rate / E[k].
    pub rate: f64,
    pub duration_s: f64,
    /// Seconds over which arrivals rise evenly from none to the rate.
    pub ramp_s: f64,
    pub path_template: String,
    pub summary: Summary,
    pub inputs: Inputs,
}

pub struct Trace {
    pub header: Header,
    pub sessions: Vec<Session>,
}

pub fn generate(
    inputs: &Inputs,
    protocol: Protocol,
    seed: u64,
    rate: f64,
    duration_s: f64,
    ramp_s: f64,
) -> Trace {
    let per_conn = &inputs.requests_per_connection[&protocol];
    let k_mean_expected = per_conn.mean();
    let session_rate = rate / k_mean_expected;
    let mut arrivals = Rng::new(seed, "arrivals");
    let mut users_rng = Rng::new(seed, "users");
    let mut cookies = Rng::new(seed, "cookies");
    let mut ks = Rng::new(seed, "requests-per-connection");
    let mut types = Rng::new(seed, "types");
    let mut sizes = Rng::new(seed, "sizes");
    let mut readers = Rng::new(seed, "readers");

    let kinds: Vec<(Kind, &TypeInputs)> = inputs.types.iter().map(|(k, t)| (*k, t)).collect();
    // Users in the order they first appeared, with their first start and cookie size.
    let mut users: Vec<(u64, u32)> = Vec::new();
    let mut sessions = Vec::new();
    let mut summary = Summary {
        sessions: 0,
        requests: 0,
        returning_sessions: 0,
        slow_sessions: 0,
        users: 0,
        response_bytes: 0,
        k: BTreeMap::new(),
        k_mean: 0.0,
        k_mean_expected,
        types: BTreeMap::new(),
    };
    let gap_us = (inputs.return_gap_s * 1e6) as u64;
    let end_us = (duration_s * 1e6) as u64;
    // The time at which a constant rate would have brought as many arrivals.
    let mut even = 0.0f64;
    let mut next_id = 0u64;
    loop {
        even += arrivals.exp(session_rate);
        let t = if even < ramp_s / 2.0 {
            (2.0 * ramp_s * even).sqrt()
        } else {
            even + ramp_s / 2.0
        };
        let t_us = (t * 1e6) as u64;
        if t_us >= end_us {
            break;
        }
        // Users whose first session started at least the gap ago form a prefix of `users`.
        let eligible = users.partition_point(|&(first, _)| first + gap_us <= t_us);
        let wants_return = users_rng.unit() <= inputs.returning_share;
        let pick = users_rng.below(eligible.max(1) as u64) as usize;
        let (user, returning) = if wants_return && eligible > 0 {
            (pick as u64, true)
        } else {
            users.push((t_us, inputs.cookie_bytes.draw(&mut cookies) as u32));
            (users.len() as u64 - 1, false)
        };
        let k = per_conn.draw(&mut ks);
        let slow = readers.unit() <= inputs.slow_readers.share;
        let read_bps = if slow {
            Some(inputs.slow_readers.bytes_per_s.draw(&mut readers).max(1))
        } else {
            None
        };
        let mut requests = Vec::with_capacity(k as usize);
        for _ in 0..k {
            let mut u = types.unit();
            let mut kind = kinds[kinds.len() - 1];
            for &(name, ti) in &kinds {
                if u <= ti.share {
                    kind = (name, ti);
                    break;
                }
                u -= ti.share;
            }
            let bytes = kind.1.bytes.draw(&mut sizes);
            *summary.types.entry(kind.0).or_default() += 1;
            summary.response_bytes += bytes;
            requests.push(Request {
                kind: kind.0,
                bytes,
                id: next_id,
            });
            next_id += 1;
        }
        summary.sessions += 1;
        summary.requests += k as u64;
        summary.returning_sessions += returning as u64;
        summary.slow_sessions += slow as u64;
        *summary.k.entry(k).or_default() += 1;
        sessions.push(Session {
            t_us,
            user,
            returning,
            src: (mix(user) % inputs.source_addresses as u64) as u32,
            cookie: users[user as usize].1,
            read_bps,
            requests,
        });
    }
    summary.users = users.len() as u64;
    summary.k_mean = if summary.sessions > 0 {
        summary.requests as f64 / summary.sessions as f64
    } else {
        0.0
    };
    Trace {
        header: Header {
            format: FORMAT.into(),
            protocol,
            seed,
            rate,
            duration_s,
            ramp_s,
            path_template: "/bytes/{bytes}?u={id}".into(),
            summary,
            inputs: inputs.clone(),
        },
        sessions,
    }
}

impl Trace {
    pub fn write(&self, path: &Path) -> std::io::Result<()> {
        let mut out = BufWriter::new(std::fs::File::create(path)?);
        serde_json::to_writer(&mut out, &self.header)?;
        out.write_all(b"\n")?;
        for s in &self.sessions {
            serde_json::to_writer(&mut out, s)?;
            out.write_all(b"\n")?;
        }
        out.flush()
    }

    pub fn read(path: &Path) -> Result<Self, String> {
        let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut lines = BufReader::new(file).lines();
        let first = lines
            .next()
            .ok_or("empty trace")?
            .map_err(|e| e.to_string())?;
        let header: Header =
            serde_json::from_str(&first).map_err(|e| format!("trace header: {e}"))?;
        if header.format != FORMAT {
            return Err(format!(
                "trace format {:?}, expected {FORMAT:?}",
                header.format
            ));
        }
        let mut sessions = Vec::with_capacity(header.summary.sessions as usize);
        for (n, line) in lines.enumerate() {
            let line = line.map_err(|e| e.to_string())?;
            if line.is_empty() {
                continue;
            }
            sessions.push(
                serde_json::from_str(&line).map_err(|e| format!("trace line {}: {e}", n + 2))?,
            );
        }
        if sessions.len() as u64 != header.summary.sessions {
            return Err(format!(
                "trace holds {} sessions, its header says {}",
                sessions.len(),
                header.summary.sessions
            ));
        }
        Ok(Trace { header, sessions })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_trace() {
        let inputs = Inputs::load(None).unwrap();
        let a = generate(&inputs, Protocol::H2, 3, 2000.0, 5.0, 0.0);
        let b = generate(&inputs, Protocol::H2, 3, 2000.0, 5.0, 0.0);
        let ja: Vec<String> = a
            .sessions
            .iter()
            .map(|s| serde_json::to_string(s).unwrap())
            .collect();
        let jb: Vec<String> = b
            .sessions
            .iter()
            .map(|s| serde_json::to_string(s).unwrap())
            .collect();
        assert_eq!(ja, jb);
    }

    #[test]
    fn arrivals_rise_to_the_rate_over_the_ramp() {
        let inputs = Inputs::load(None).unwrap();
        let t = generate(&inputs, Protocol::H2, 7, 200_000.0, 6.0, 2.0);
        let per_s = t.header.rate / t.header.summary.k_mean_expected;
        let within = |from: f64, to: f64| {
            let at = |s: &&Session| (from..to).contains(&(s.t_us as f64 / 1e6));
            t.sessions.iter().filter(at).count() as f64 / per_s
        };
        // The area under the line from 0 at 0 s to 1 at 2 s, then 1 for each second.
        for (from, to, want) in [
            (0.0, 1.0, 0.25),
            (1.0, 2.0, 0.75),
            (2.0, 3.0, 1.0),
            (5.0, 6.0, 1.0),
        ] {
            let got = within(from, to);
            assert!(
                (got - want).abs() < 0.03,
                "{from} to {to} s: {got} of a second's sessions"
            );
        }
    }

    #[test]
    fn rate_and_shares_follow_inputs() {
        let inputs = Inputs::load(None).unwrap();
        let t = generate(&inputs, Protocol::H1, 11, 5000.0, 60.0, 0.0);
        let s = &t.header.summary;
        let rate = s.requests as f64 / 60.0;
        assert!((rate - 5000.0).abs() / 5000.0 < 0.05, "offered {rate}");
        let returning = s.returning_sessions as f64 / s.sessions as f64;
        assert!((returning - 0.4).abs() < 0.02, "returning {returning}");
        let ids: std::collections::HashSet<u64> = t
            .sessions
            .iter()
            .flat_map(|s| s.requests.iter().map(|r| r.id))
            .collect();
        assert_eq!(ids.len() as u64, s.requests);
        assert!(t.sessions.windows(2).all(|w| w[0].t_us <= w[1].t_us));
    }

    /// Mean response bytes per type that inputs.json's tails are fitted to: the median desktop
    /// home page's bytes of the type over its requests of the type (Web Almanac 2025, Page
    /// Weight, Figure 14.6 and the data sheet of Figure 14.33), and the five types together.
    const MEAN_KIB: [(Kind, f64); 5] = [
        (Kind::Html, 22.0 / 3.0),
        (Kind::Css, 82.0 / 8.0),
        (Kind::Font, 139.0 / 4.0),
        (Kind::Js, 697.0 / 22.0),
        (Kind::Image, 1058.0 / 20.0),
    ];
    const MIX_MEAN_KIB: f64 = (22.0 + 82.0 + 139.0 + 697.0 + 1058.0) / 57.0;

    #[test]
    fn default_sizes_keep_their_published_means() {
        let inputs = Inputs::load(None).unwrap();
        let n = 2_000_000;
        let mut mix = 0.0;
        for (kind, want) in MEAN_KIB {
            let t = &inputs.types[&kind];
            let mut rng = Rng::new(3, "sizes");
            let mean =
                (0..n).map(|_| t.bytes.draw(&mut rng) as f64).sum::<f64>() / n as f64 / 1024.0;
            assert!(
                (mean - want).abs() / want < 0.10,
                "{kind:?}: mean {mean:.2} KiB, published {want:.2} KiB"
            );
            mix += t.share * mean;
        }
        assert!(
            (mix - MIX_MEAN_KIB).abs() / MIX_MEAN_KIB < 0.10,
            "mix: mean {mix:.2} KiB, published {MIX_MEAN_KIB:.2} KiB"
        );
        // The same mix drawn as a trace: requests pick a type by share, then a size.
        let t = generate(&inputs, Protocol::H2, 9, 20_000.0, 60.0, 0.0);
        let s = &t.header.summary;
        let drawn = s.response_bytes as f64 / s.requests as f64 / 1024.0;
        assert!(
            (drawn - MIX_MEAN_KIB).abs() / MIX_MEAN_KIB < 0.10,
            "trace: mean {drawn:.2} KiB, published {MIX_MEAN_KIB:.2} KiB"
        );
    }

    #[test]
    fn returning_users_started_a_gap_earlier() {
        let inputs = Inputs::load(None).unwrap();
        let t = generate(&inputs, Protocol::H3, 5, 1000.0, 10.0, 0.0);
        let mut first = std::collections::HashMap::new();
        for s in &t.sessions {
            let f = *first.entry(s.user).or_insert(s.t_us);
            assert_eq!(s.returning, f != s.t_us);
            if s.returning {
                assert!(s.t_us >= f + 1_000_000);
            }
        }
    }
}
