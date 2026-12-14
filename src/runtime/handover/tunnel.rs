//! A tunnel as one message from a predecessor to its successor.
//!
//! A tunnel is a connection that was answered 101: bytes both ways between a client and an
//! origin until one of them closes. Its two sockets can change hands between two processes;
//! everything else a tunnel is travels as a [`Tunnel`]: the client's TLS session and the
//! records in flight, the bytes read from either side and not yet written to the other, the
//! idle timeout and how much of it is left, and what the request is accounted with once the
//! tunnel ends.
//!
//! The encoding is read by another version of this program. It starts with [`VERSION`], and a
//! decoder refuses a version it does not know. Integers are big-endian, a byte string follows
//! its length, and every length has a bound, so a message is at most [`MAX_MESSAGE`] bytes.
//! There is one encoding of a tunnel: what decodes encodes to the same bytes.
//!
//! The kind of the client's TLS follows the version: none, the user-space record layer's
//! session and its records in flight, or kernel TLS. Kernel TLS keeps its keys, sequence
//! numbers and records in flight with the socket, which carries them to the successor: the
//! message names the suite and, under TLS 1.3, the traffic secrets key updates go on from. A
//! decoder that does not know a kind refuses the message, and the tunnel stays.
//!
//! A message holds the keys of the client's TLS session. [`Tunnel::encode`] returns it in a
//! buffer that is zeroed when dropped, and whoever receives one holds it the same way.

use crate::net::{ClientTls, TlsState};
use crate::plan::{ListenerKey, ListenerKind};
use crate::tls::ktls::Handoff;
use crate::tls::record::{Direction, Material, State};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;
use zeroize::Zeroizing;

/// The encoding's version, its first byte.
pub(crate) const VERSION: u8 = 1;

/// The kinds of the client's TLS, the byte after the version.
const NO_TLS: u8 = 0;
const USER_TLS: u8 = 1;
const KERNEL_TLS: u8 = 2;

/// The most one of a tunnel's four buffers holds. A tunnel reads into a buffer of 64 KiB and
/// reads again only once it is written, so a buffer in use is far below this.
pub(crate) const MAX_BUFFER: usize = 256 * 1024;
/// The most the request's fields of an access log line take.
pub(crate) const MAX_REQUEST: usize = 64 * 1024;
/// The longest path of an access log.
pub(crate) const MAX_PATH: usize = 4096;
/// The longest name: a site, a route, an origin's host or label.
pub(crate) const MAX_NAME: usize = 1024;
/// The longest message: every part at its bound, and the fixed-size parts.
pub(crate) const MAX_MESSAGE: usize = 4 * MAX_BUFFER + MAX_REQUEST + MAX_PATH + 4 * MAX_NAME + 256;

/// Why bytes are not a tunnel, or a tunnel has no encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Malformed {
    /// The encoding of another version of the program.
    Version(u8),
    /// The message ends inside a part.
    Truncated,
    /// The named part is longer than its bound.
    TooLong(&'static str),
    /// The named part has a value it cannot have.
    Invalid(&'static str),
    /// Bytes follow the tunnel.
    Trailing,
}

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Malformed::Version(version) => write!(f, "tunnel encoding version {version}"),
            Malformed::Truncated => f.write_str("a tunnel cut short"),
            Malformed::TooLong(part) => write!(f, "a tunnel whose {part} is too long"),
            Malformed::Invalid(part) => write!(f, "a tunnel with an invalid {part}"),
            Malformed::Trailing => f.write_str("bytes after a tunnel"),
        }
    }
}

/// All a tunnel is besides its two sockets.
#[derive(Debug)]
pub(crate) struct Tunnel<'a> {
    /// The client's TLS, `None` on a cleartext connection.
    pub tls: Option<ClientTls<'a>>,
    /// Bytes the client sent that the origin has not been written.
    pub to_origin: &'a [u8],
    /// Bytes the origin sent that the client has not been written.
    pub to_client: &'a [u8],
    pub idle: Option<Idle>,
    pub account: Account<'a>,
}

/// A tunnel's idle timeout, and how much of it is left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Idle {
    /// The tunnel ends once nothing has moved for this long.
    pub after: Duration,
    /// The time left until it ends if nothing moves: at most `after`.
    pub left: Duration,
}

/// What the request that became a tunnel is accounted with when the tunnel ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Account<'a> {
    /// When the request started, in nanoseconds of the machine's monotonic clock, which every
    /// process reads the same.
    pub started: u64,
    /// The status the client was answered with.
    pub status: u16,
    /// Bytes delivered to the client so far.
    pub sent: u64,
    /// The listener that accepted the client's connection.
    pub listener: ListenerKey,
    pub origin: Origin<'a>,
    pub log: Option<Log<'a>>,
    pub metrics: Option<Metrics<'a>>,
}

/// The origin a tunnel runs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Origin<'a> {
    /// Its label: what its series and its requests in flight are counted under.
    pub label: &'a str,
    /// Its host and port, as an access log line names it.
    pub host: &'a str,
    pub port: u16,
    /// Whether the tunnel counts as a request in flight on the origin: a pool chose it.
    pub pooled: bool,
}

/// The request's access log line, but for what is known only at its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Log<'a> {
    /// The file the line belongs in.
    pub path: &'a [u8],
    /// The request's fields, as `access::request_fields` formats them.
    pub request: &'a [u8],
}

/// The series the request counts in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Metrics<'a> {
    pub site: &'a str,
    pub route: &'a str,
    /// What the origin answered (a status code, or the code of a failure's cause) and how
    /// many microseconds that took.
    pub answer: Option<(u16, u32)>,
}

impl<'a> Tunnel<'a> {
    /// The tunnel's encoding, in a buffer that never moved while it was written: no copy of
    /// the keys is left behind in memory that was given back. An error when a part is longer
    /// than a decoder accepts.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Malformed> {
        let mut len = Count(0);
        self.write(&mut len)?;
        let mut out = Zeroizing::new(Vec::with_capacity(len.0));
        self.write(&mut *out)?;
        debug_assert_eq!((out.len(), out.capacity()), (len.0, len.0));
        Ok(out)
    }

    fn write(&self, out: &mut impl Sink) -> Result<(), Malformed> {
        out.put(&[VERSION]);
        match &self.tls {
            None => out.put(&[NO_TLS]),
            Some(ClientTls::User(tls)) => {
                out.put(&[USER_TLS]);
                let State {
                    suite,
                    seal,
                    open,
                    owe_key_update,
                    quiet,
                } = &tls.session;
                out.put(&suite.to_be_bytes());
                put_bool(out, *owe_key_update);
                out.put(&[*quiet]);
                for direction in [seal, open] {
                    out.put(&direction.seq.to_be_bytes());
                    put_material(out, &direction.material);
                }
                put_bytes(out, tls.rx, MAX_BUFFER, "received records")?;
                put_bytes(out, tls.tx, MAX_BUFFER, "records to send")?;
            }
            Some(ClientTls::Kernel(handoff)) => {
                out.put(&[KERNEL_TLS]);
                out.put(&handoff.suite.to_be_bytes());
                match &handoff.secrets {
                    Some(secrets) if Handoff::has_secrets(handoff.suite) => {
                        for secret in secrets {
                            put_material(out, secret);
                        }
                    }
                    None if !Handoff::has_secrets(handoff.suite) => {}
                    _ => return Err(Malformed::Invalid("kernel TLS secrets")),
                }
            }
        }
        put_bytes(out, self.to_origin, MAX_BUFFER, "bytes for the origin")?;
        put_bytes(out, self.to_client, MAX_BUFFER, "bytes for the client")?;
        put_bool(out, self.idle.is_some());
        if let Some(Idle { after, left }) = self.idle {
            if left > after {
                return Err(Malformed::Invalid("idle time left"));
            }
            for (time, part) in [(after, "idle"), (left, "idle time left")] {
                let nanos = u64::try_from(time.as_nanos()).map_err(|_| Malformed::Invalid(part))?;
                out.put(&nanos.to_be_bytes());
            }
        }
        self.account.write(out)
    }

    /// The tunnel `message` encodes, which borrows its buffers and names from it.
    pub fn decode(message: &'a [u8]) -> Result<Tunnel<'a>, Malformed> {
        let mut input = Reader(message);
        match input.u8()? {
            VERSION => {}
            version => return Err(Malformed::Version(version)),
        }
        let tls = match input.u8()? {
            NO_TLS => None,
            USER_TLS => {
                let suite = input.u16()?;
                let owe_key_update = input.bool("key update flag")?;
                let quiet = input.u8()?;
                let mut direction = || -> Result<Direction, Malformed> {
                    let seq = input.u64()?;
                    Ok(Direction {
                        seq,
                        material: input.material()?,
                    })
                };
                let (seal, open) = (direction()?, direction()?);
                Some(ClientTls::User(TlsState {
                    session: State {
                        suite,
                        seal,
                        open,
                        owe_key_update,
                        quiet,
                    },
                    rx: input.bytes(MAX_BUFFER, "received records")?,
                    tx: input.bytes(MAX_BUFFER, "records to send")?,
                }))
            }
            KERNEL_TLS => {
                let suite = input.u16()?;
                let secrets = match Handoff::has_secrets(suite) {
                    true => Some([input.material()?, input.material()?]),
                    false => None,
                };
                Some(ClientTls::Kernel(Handoff { suite, secrets }))
            }
            _ => return Err(Malformed::Invalid("TLS kind")),
        };
        let to_origin = input.bytes(MAX_BUFFER, "bytes for the origin")?;
        let to_client = input.bytes(MAX_BUFFER, "bytes for the client")?;
        let idle = match input.bool("idle flag")? {
            false => None,
            true => {
                let after = Duration::from_nanos(input.u64()?);
                let left = Duration::from_nanos(input.u64()?);
                if left > after {
                    return Err(Malformed::Invalid("idle time left"));
                }
                Some(Idle { after, left })
            }
        };
        let account = Account::read(&mut input)?;
        if !input.0.is_empty() {
            return Err(Malformed::Trailing);
        }
        Ok(Tunnel {
            tls,
            to_origin,
            to_client,
            idle,
            account,
        })
    }
}

impl<'a> Account<'a> {
    fn write(&self, out: &mut impl Sink) -> Result<(), Malformed> {
        out.put(&self.started.to_be_bytes());
        if !STATUSES.contains(&self.status) {
            return Err(Malformed::Invalid("status"));
        }
        out.put(&self.status.to_be_bytes());
        out.put(&self.sent.to_be_bytes());
        out.put(&[match self.listener.kind {
            ListenerKind::Http => HTTP,
            ListenerKind::Https => HTTPS,
            ListenerKind::Quic => return Err(Malformed::Invalid("listener")),
        }]);
        match self.listener.addr {
            SocketAddr::V4(addr) => {
                out.put(&[4]);
                out.put(&addr.ip().octets());
            }
            SocketAddr::V6(addr) => {
                out.put(&[6]);
                out.put(&addr.ip().octets());
                out.put(&addr.scope_id().to_be_bytes());
            }
        }
        out.put(&self.listener.addr.port().to_be_bytes());
        let Origin {
            label,
            host,
            port,
            pooled,
        } = self.origin;
        put_bytes(out, label.as_bytes(), MAX_NAME, "origin label")?;
        put_bytes(out, host.as_bytes(), MAX_NAME, "origin host")?;
        out.put(&port.to_be_bytes());
        put_bool(out, pooled);
        put_bool(out, self.log.is_some());
        if let Some(log) = &self.log {
            put_bytes(out, log.path, MAX_PATH, "access log path")?;
            put_bytes(out, log.request, MAX_REQUEST, "request fields")?;
        }
        put_bool(out, self.metrics.is_some());
        if let Some(metrics) = &self.metrics {
            put_bytes(out, metrics.site.as_bytes(), MAX_NAME, "site")?;
            put_bytes(out, metrics.route.as_bytes(), MAX_NAME, "route")?;
            put_bool(out, metrics.answer.is_some());
            if let Some((answer, took)) = metrics.answer {
                out.put(&answer.to_be_bytes());
                out.put(&took.to_be_bytes());
            }
        }
        Ok(())
    }

    fn read(input: &mut Reader<'a>) -> Result<Account<'a>, Malformed> {
        let started = input.u64()?;
        let status = input.u16()?;
        if !STATUSES.contains(&status) {
            return Err(Malformed::Invalid("status"));
        }
        let sent = input.u64()?;
        let kind = match input.u8()? {
            HTTP => ListenerKind::Http,
            HTTPS => ListenerKind::Https,
            _ => return Err(Malformed::Invalid("listener")),
        };
        let (ip, scope) = match input.u8()? {
            4 => (IpAddr::V4(Ipv4Addr::from(input.array::<4>()?)), 0),
            6 => (
                IpAddr::V6(Ipv6Addr::from(input.array::<16>()?)),
                input.u32()?,
            ),
            _ => return Err(Malformed::Invalid("listener address")),
        };
        let port = input.u16()?;
        let addr = match ip {
            IpAddr::V4(_) => SocketAddr::new(ip, port),
            IpAddr::V6(ip) => SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope)),
        };
        let origin = Origin {
            label: input.str(MAX_NAME, "origin label")?,
            host: input.str(MAX_NAME, "origin host")?,
            port: input.u16()?,
            pooled: input.bool("pool flag")?,
        };
        let log = match input.bool("access log flag")? {
            false => None,
            true => Some(Log {
                path: input.bytes(MAX_PATH, "access log path")?,
                request: input.bytes(MAX_REQUEST, "request fields")?,
            }),
        };
        let metrics = match input.bool("metrics flag")? {
            false => None,
            true => Some(Metrics {
                site: input.str(MAX_NAME, "site")?,
                route: input.str(MAX_NAME, "route")?,
                answer: match input.bool("answer flag")? {
                    false => None,
                    true => Some((input.u16()?, input.u32()?)),
                },
            }),
        };
        Ok(Account {
            started,
            status,
            sent,
            listener: ListenerKey { addr, kind },
            origin,
            log,
            metrics,
        })
    }
}

/// The status codes HTTP has.
const STATUSES: std::ops::Range<u16> = 100..1000;
const HTTP: u8 = 0;
const HTTPS: u8 = 1;

/// Where an encoding goes: a buffer, or a count of its bytes.
trait Sink {
    fn put(&mut self, bytes: &[u8]);
}

impl Sink for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

struct Count(usize);

impl Sink for Count {
    fn put(&mut self, bytes: &[u8]) {
        self.0 += bytes.len();
    }
}

fn put_bool(out: &mut impl Sink, value: bool) {
    out.put(&[u8::from(value)]);
}

/// A byte string of at most `max` bytes after its length.
fn put_material(out: &mut impl Sink, material: &Material) {
    let bytes = material.as_bytes();
    out.put(&[bytes.len() as u8]);
    out.put(bytes);
}

fn put_bytes(
    out: &mut impl Sink,
    bytes: &[u8],
    max: usize,
    part: &'static str,
) -> Result<(), Malformed> {
    if bytes.len() > max {
        return Err(Malformed::TooLong(part));
    }
    out.put(&(bytes.len() as u32).to_be_bytes());
    out.put(bytes);
    Ok(())
}

/// What is left of a message.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Malformed> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(Malformed::Truncated)?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        Ok(self.take(N)?.try_into().expect("N bytes taken"))
    }

    fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, Malformed> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Result<u32, Malformed> {
        self.array().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64, Malformed> {
        self.array().map(u64::from_be_bytes)
    }

    fn material(&mut self) -> Result<Material, Malformed> {
        let len = usize::from(self.u8()?);
        Material::new(self.take(len)?).ok_or(Malformed::TooLong("key"))
    }

    /// One encoding per value: a flag is 0 or 1.
    fn bool(&mut self, part: &'static str) -> Result<bool, Malformed> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed::Invalid(part)),
        }
    }

    /// The bound is checked before the bytes are looked for: a length says nothing about how
    /// much memory its message takes.
    fn bytes(&mut self, max: usize, part: &'static str) -> Result<&'a [u8], Malformed> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(Malformed::TooLong(part));
        }
        self.take(len)
    }

    fn str(&mut self, max: usize, part: &'static str) -> Result<&'a str, Malformed> {
        std::str::from_utf8(self.bytes(max, part)?).map_err(|_| Malformed::Invalid(part))
    }
}

/// Fuzz entry point; not part of the API.
#[cfg(any(test, feature = "internals"))]
pub mod harness {
    use super::*;
    use crate::tls::record::Session;

    /// A message from a predecessor, as a successor reads it. Whatever the bytes are, they
    /// decode without a panic to a tunnel or to an error; a tunnel lies within every bound,
    /// encodes back to the same bytes, and its TLS state makes a session that exports the
    /// same state, or none.
    pub fn input(data: &[u8]) {
        let Ok(tunnel) = Tunnel::decode(data) else {
            return;
        };
        assert!(data.len() <= MAX_MESSAGE);
        assert!(tunnel.to_origin.len() <= MAX_BUFFER && tunnel.to_client.len() <= MAX_BUFFER);
        let encoded = tunnel.encode().expect("what decodes has an encoding");
        assert!(encoded[..] == *data, "one encoding per tunnel");
        if let Some(ClientTls::Kernel(handoff)) = &tunnel.tls {
            // A handoff that names its suite and secrets well is the one a kernel connection
            // exports; the socket is checked when it is taken.
            let _ = crate::tls::ktls::check_handoff(handoff);
        }
        if let Some(ClientTls::User(tls)) = &tunnel.tls {
            assert!(tls.rx.len() <= MAX_BUFFER && tls.tx.len() <= MAX_BUFFER);
            let Ok(session) = Session::import(&tls.session) else {
                return;
            };
            let state = session.export();
            assert_eq!(state.suite, tls.session.suite);
            assert_eq!(state.quiet, tls.session.quiet);
            assert_eq!(state.owe_key_update, tls.session.owe_key_update);
            for (ours, theirs) in [
                (&state.seal, &tls.session.seal),
                (&state.open, &tls.session.open),
            ] {
                assert_eq!(ours.seq, theirs.seq);
                assert!(ours.material.as_bytes() == theirs.material.as_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::record::Session;
    use proptest::prelude::*;

    fn material(len: usize) -> Material {
        let bytes: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37) ^ 0xa5).collect();
        Material::new(&bytes).unwrap()
    }

    fn tls<'a>(suite: u16, key: usize, rx: &'a [u8], tx: &'a [u8]) -> ClientTls<'a> {
        ClientTls::User(TlsState {
            session: State {
                suite,
                seal: Direction {
                    seq: 7,
                    material: material(key),
                },
                open: Direction {
                    seq: 9,
                    material: material(key),
                },
                owe_key_update: false,
                quiet: 3,
            },
            rx,
            tx,
        })
    }

    fn user<'t, 'a>(tls: &'t Option<ClientTls<'a>>) -> &'t TlsState<'a> {
        match tls {
            Some(ClientTls::User(tls)) => tls,
            _ => panic!("not user-space TLS"),
        }
    }

    fn account<'a>() -> Account<'a> {
        Account {
            started: 123_456_789_000,
            status: 101,
            sent: 4096,
            listener: ListenerKey {
                addr: "[::]:443".parse().unwrap(),
                kind: ListenerKind::Https,
            },
            origin: Origin {
                label: "derp.internal:3340",
                host: "derp.internal",
                port: 3340,
                pooled: true,
            },
            log: Some(Log {
                path: b"/var/log/upstreamer/access.log",
                request: b"\"remote_ip\":\"192.0.2.1\",\"remote_port\":50000",
            }),
            metrics: Some(Metrics {
                site: "derp.example.org",
                route: "relay",
                answer: Some((101, 1500)),
            }),
        }
    }

    /// TLS_AES_128_GCM_SHA256 and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.
    const TLS13: u16 = 0x1301;
    const TLS12: u16 = 0xc02f;

    fn sample<'a>() -> Tunnel<'a> {
        Tunnel {
            tls: Some(tls(TLS13, 32, b"\x17\x03\x03\x00\x20partial", b"unsent")),
            to_origin: b"client frame",
            to_client: b"origin frame",
            idle: Some(Idle {
                after: Duration::from_secs(300),
                left: Duration::from_secs(120),
            }),
            account: account(),
        }
    }

    /// The fields of two tunnels side by side: key material has no `PartialEq`, on purpose.
    fn assert_same(a: &Tunnel<'_>, b: &Tunnel<'_>) {
        assert_eq!(
            (a.to_origin, a.to_client, a.idle, a.account),
            (b.to_origin, b.to_client, b.idle, b.account)
        );
        let (a, b) = match (&a.tls, &b.tls) {
            (None, None) => return,
            (Some(ClientTls::Kernel(a)), Some(ClientTls::Kernel(b))) => {
                assert_eq!(a.suite, b.suite);
                let secrets = |h: &Handoff| {
                    h.secrets
                        .as_ref()
                        .map(|s| s.each_ref().map(|m| m.as_bytes().to_vec()))
                };
                assert_eq!(secrets(a), secrets(b));
                return;
            }
            (Some(ClientTls::User(a)), Some(ClientTls::User(b))) => (a, b),
            _ => panic!("another kind of TLS"),
        };
        {
            assert_eq!((a.rx, a.tx), (b.rx, b.tx));
            let (a, b) = (&a.session, &b.session);
            assert_eq!(
                (a.suite, a.owe_key_update, a.quiet, a.seal.seq, a.open.seq),
                (b.suite, b.owe_key_update, b.quiet, b.seal.seq, b.open.seq)
            );
            assert_eq!(a.seal.material.as_bytes(), b.seal.material.as_bytes());
            assert_eq!(a.open.material.as_bytes(), b.open.material.as_bytes());
        }
    }

    #[test]
    fn a_tunnel_decodes_to_what_was_encoded() {
        let cleartext = Tunnel {
            tls: None,
            to_origin: b"",
            to_client: b"",
            idle: None,
            account: Account {
                listener: ListenerKey {
                    addr: "127.0.0.1:8080".parse().unwrap(),
                    kind: ListenerKind::Http,
                },
                log: None,
                metrics: None,
                ..account()
            },
        };
        let scoped = Tunnel {
            tls: Some(tls(TLS12, 28, b"", b"")),
            account: Account {
                listener: ListenerKey {
                    addr: "[fe80::1%3]:8443".parse().unwrap(),
                    kind: ListenerKind::Https,
                },
                origin: Origin {
                    label: "",
                    host: "::1",
                    port: 0,
                    pooled: false,
                },
                metrics: Some(Metrics {
                    answer: None,
                    ..account().metrics.unwrap()
                }),
                ..account()
            },
            ..sample()
        };
        for tunnel in [sample(), cleartext, scoped] {
            let message = tunnel.encode().unwrap();
            assert_same(&Tunnel::decode(&message).unwrap(), &tunnel);
            harness::input(&message);
        }
    }

    #[test]
    fn the_decoded_tls_state_is_the_session_that_was_exported() {
        use rustls::crypto::aws_lc_rs::cipher_suite::*;
        for suite in [
            TLS13_AES_256_GCM_SHA384,
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ] {
            let session = crate::tls::record::harness::session(suite);
            let tunnel = Tunnel {
                tls: Some(ClientTls::User(TlsState {
                    session: session.export(),
                    rx: b"",
                    tx: b"",
                })),
                ..sample()
            };
            let message = tunnel.encode().unwrap();
            let decoded = Tunnel::decode(&message).unwrap();
            assert_same(&decoded, &tunnel);
            assert!(Session::import(&user(&decoded.tls).session).is_ok());
        }
    }

    #[test]
    fn a_message_cut_anywhere_is_truncated_and_a_longer_one_has_trailing_bytes() {
        let message = sample().encode().unwrap();
        for len in 1..message.len() {
            assert_eq!(
                Tunnel::decode(&message[..len]).unwrap_err(),
                Malformed::Truncated,
                "cut at {len}"
            );
        }
        let mut longer = message.to_vec();
        longer.push(0);
        assert_eq!(Tunnel::decode(&longer).unwrap_err(), Malformed::Trailing);
        assert_eq!(Tunnel::decode(&[]).unwrap_err(), Malformed::Truncated);
    }

    #[test]
    fn another_version_is_refused_by_its_first_byte() {
        let mut message = sample().encode().unwrap().to_vec();
        message[0] = VERSION + 1;
        assert_eq!(
            Tunnel::decode(&message).unwrap_err(),
            Malformed::Version(VERSION + 1)
        );
        assert_eq!(Tunnel::decode(&[0]).unwrap_err(), Malformed::Version(0));
    }

    #[test]
    fn a_part_past_its_bound_is_neither_encoded_nor_decoded() {
        let long = vec![0u8; MAX_BUFFER + 1];
        let name = "n".repeat(MAX_NAME + 1);
        let too_long = [
            Tunnel {
                to_origin: &long,
                ..sample()
            },
            Tunnel {
                to_client: &long,
                ..sample()
            },
            Tunnel {
                tls: Some(tls(TLS13, 32, &long, b"")),
                ..sample()
            },
            Tunnel {
                tls: Some(tls(TLS13, 32, b"", &long)),
                ..sample()
            },
            Tunnel {
                account: Account {
                    log: Some(Log {
                        path: &long[..MAX_PATH + 1],
                        ..account().log.unwrap()
                    }),
                    ..account()
                },
                ..sample()
            },
            Tunnel {
                account: Account {
                    log: Some(Log {
                        request: &long[..MAX_REQUEST + 1],
                        ..account().log.unwrap()
                    }),
                    ..account()
                },
                ..sample()
            },
            Tunnel {
                account: Account {
                    metrics: Some(Metrics {
                        site: &name,
                        ..account().metrics.unwrap()
                    }),
                    ..account()
                },
                ..sample()
            },
            Tunnel {
                account: Account {
                    origin: Origin {
                        host: &name,
                        ..account().origin
                    },
                    ..account()
                },
                ..sample()
            },
        ];
        for tunnel in &too_long {
            assert!(matches!(tunnel.encode(), Err(Malformed::TooLong(_))));
        }

        // A length past its bound is refused before the bytes it announces are looked for.
        let message = Tunnel {
            tls: None,
            ..sample()
        }
        .encode()
        .unwrap();
        let mut huge = message[..2].to_vec();
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            Tunnel::decode(&huge).unwrap_err(),
            Malformed::TooLong("bytes for the origin")
        );

        let full = vec![7u8; MAX_BUFFER];
        let largest = Tunnel {
            tls: Some(tls(TLS13, 48, &full, &full)),
            to_origin: &full,
            to_client: &full,
            account: Account {
                origin: Origin {
                    label: &name[..MAX_NAME],
                    host: &name[..MAX_NAME],
                    port: 443,
                    pooled: true,
                },
                log: Some(Log {
                    path: &full[..MAX_PATH],
                    request: &full[..MAX_REQUEST],
                }),
                metrics: Some(Metrics {
                    site: &name[..MAX_NAME],
                    route: &name[..MAX_NAME],
                    answer: Some((101, 1)),
                }),
                ..account()
            },
            ..sample()
        };
        let message = largest.encode().unwrap();
        assert!(message.len() <= MAX_MESSAGE, "{} bytes", message.len());
        assert_same(&Tunnel::decode(&message).unwrap(), &largest);
    }

    #[test]
    fn values_a_tunnel_cannot_have_are_refused() {
        let quic = Tunnel {
            account: Account {
                listener: ListenerKey {
                    addr: "[::]:443".parse().unwrap(),
                    kind: ListenerKind::Quic,
                },
                ..account()
            },
            ..sample()
        };
        assert_eq!(quic.encode().unwrap_err(), Malformed::Invalid("listener"));
        let status = Tunnel {
            account: Account {
                status: 99,
                ..account()
            },
            ..sample()
        };
        assert_eq!(status.encode().unwrap_err(), Malformed::Invalid("status"));

        let cleartext = Tunnel {
            tls: None,
            to_origin: b"",
            to_client: b"",
            idle: None,
            ..sample()
        };
        let message = cleartext.encode().unwrap();
        // The version, the TLS kind, two empty buffers and the idle flag come first.
        let at = |offset: usize, value: u8| {
            let mut changed = message.to_vec();
            changed[offset] = value;
            Tunnel::decode(&changed).unwrap_err()
        };
        assert_eq!(at(10, 2), Malformed::Invalid("idle flag"));
        assert_eq!(at(11 + 9, 0), Malformed::Invalid("status"));
        assert_eq!(at(11 + 18, 2), Malformed::Invalid("listener"));
        assert_eq!(at(11 + 19, 5), Malformed::Invalid("listener address"));

        let second = Duration::from_secs(1);
        let longer = Tunnel {
            tls: None,
            idle: Some(Idle {
                after: second,
                left: second * 2,
            }),
            ..cleartext
        };
        let invalid = Malformed::Invalid("idle time left");
        assert_eq!(longer.encode().unwrap_err(), invalid);
        let idle = Tunnel {
            tls: None,
            idle: Some(Idle {
                after: second,
                left: second,
            }),
            ..cleartext
        };
        let mut message = idle.encode().unwrap().to_vec();
        // The idle flag, the timeout, then the time left.
        message[11 + 8] = 0xff;
        assert_eq!(Tunnel::decode(&message).unwrap_err(), invalid);

        let named = Tunnel {
            account: Account {
                log: None,
                metrics: Some(Metrics {
                    site: "s",
                    route: "",
                    answer: None,
                }),
                ..account()
            },
            ..cleartext
        };
        let mut message = named.encode().unwrap().to_vec();
        let site = message.len() - 1 - 4 - 1;
        assert_eq!(message[site], b's');
        message[site] = 0xff;
        assert_eq!(
            Tunnel::decode(&message).unwrap_err(),
            Malformed::Invalid("site")
        );
    }

    #[test]
    fn a_kernel_tls_tunnel_carries_its_suite_and_its_tls13_secrets() {
        let kernel = |suite: u16, secrets: Option<[Material; 2]>| Tunnel {
            tls: Some(ClientTls::Kernel(Handoff { suite, secrets })),
            ..sample()
        };
        for tunnel in [
            kernel(TLS13, Some([material(32), material(32)])),
            kernel(0x1302, Some([material(48), material(48)])),
            kernel(TLS12, None),
        ] {
            let message = tunnel.encode().unwrap();
            let decoded = Tunnel::decode(&message).unwrap();
            assert_same(&decoded, &tunnel);
            let Some(ClientTls::Kernel(handoff)) = &decoded.tls else {
                unreachable!()
            };
            assert!(crate::tls::ktls::check_handoff(handoff));
            harness::input(&message);
        }
        let invalid = Malformed::Invalid("kernel TLS secrets");
        assert_eq!(kernel(TLS13, None).encode().unwrap_err(), invalid);
        let secrets = Some([material(32), material(32)]);
        assert_eq!(kernel(TLS12, secrets).encode().unwrap_err(), invalid);
        // Secrets of another hash, or of none, decode and are refused when the socket is
        // taken.
        let wrong = kernel(0x1302, Some([material(32), material(32)]));
        let Some(ClientTls::Kernel(handoff)) = &wrong.tls else {
            unreachable!()
        };
        assert!(!crate::tls::ktls::check_handoff(handoff));
        assert!(!crate::tls::ktls::check_handoff(&Handoff {
            suite: 0x1304,
            secrets: Some([material(32), material(32)]),
        }));

        let mut message = kernel(TLS12, None).encode().unwrap().to_vec();
        message[1] = 3;
        assert_eq!(
            Tunnel::decode(&message).unwrap_err(),
            Malformed::Invalid("TLS kind")
        );
    }

    #[test]
    fn nothing_of_a_key_is_printed() {
        let tunnel = sample();
        let material = &user(&tunnel.tls).session.seal.material;
        assert_eq!(material.as_bytes()[..2], [165, 128]);
        let printed = format!("{tunnel:?}");
        assert!(printed.contains("Material { .. }"), "{printed}");
        assert!(!printed.contains("165, 128"), "{printed}");
    }

    fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(any::<u8>(), 0..max)
    }

    fn name() -> impl Strategy<Value = String> {
        "[a-z0-9.é:-]{0,24}"
    }

    proptest! {
        /// Whatever a tunnel holds within the bounds, its message decodes to it, and the
        /// message is the only one that does.
        #[test]
        fn any_tunnel_survives_its_encoding(
            tls in proptest::option::of((
                any::<u16>(),
                any::<bool>(),
                any::<u8>(),
                any::<[u64; 2]>(),
                (0usize..=48, 0usize..=48),
                (bytes(600), bytes(600)),
            )),
            buffers in (bytes(600), bytes(600)),
            idle in proptest::option::of(any::<[u64; 2]>()),
            numbers in (any::<u64>(), 100u16..1000, any::<u64>(), any::<bool>(), any::<u16>()),
            v6 in proptest::option::of((any::<[u8; 16]>(), any::<u32>())),
            v4 in any::<[u8; 4]>(),
            origin in (name(), name(), any::<u16>(), any::<bool>()),
            log in proptest::option::of((bytes(64), bytes(300))),
            metrics in proptest::option::of((
                name(),
                name(),
                proptest::option::of((any::<u16>(), any::<u32>())),
            )),
        ) {
            let (started, status, sent, https, port) = numbers;
            let addr = match v6 {
                Some((ip, scope)) => SocketAddr::V6(SocketAddrV6::new(ip.into(), port, 0, scope)),
                None => SocketAddr::new(IpAddr::V4(v4.into()), port),
            };
            let tunnel = Tunnel {
                tls: tls.as_ref().map(|(suite, owe, quiet, seq, keys, (rx, tx))| ClientTls::User(TlsState {
                    session: State {
                        suite: *suite,
                        seal: Direction { seq: seq[0], material: material(keys.0) },
                        open: Direction { seq: seq[1], material: material(keys.1) },
                        owe_key_update: *owe,
                        quiet: *quiet,
                    },
                    rx,
                    tx,
                })),
                to_origin: &buffers.0,
                to_client: &buffers.1,
                idle: idle.map(|[a, b]| Idle {
                    after: Duration::from_nanos(a.max(b)),
                    left: Duration::from_nanos(a.min(b)),
                }),
                account: Account {
                    started,
                    status,
                    sent,
                    listener: ListenerKey {
                        addr,
                        kind: if https { ListenerKind::Https } else { ListenerKind::Http },
                    },
                    origin: Origin {
                        label: &origin.0,
                        host: &origin.1,
                        port: origin.2,
                        pooled: origin.3,
                    },
                    log: log.as_ref().map(|(path, request)| Log { path, request }),
                    metrics: metrics.as_ref().map(|(site, route, answer)| Metrics {
                        site,
                        route,
                        answer: *answer,
                    }),
                },
            };
            let message = tunnel.encode().unwrap();
            let decoded = Tunnel::decode(&message).unwrap();
            assert_same(&decoded, &tunnel);
            prop_assert!(decoded.encode().unwrap()[..] == message[..]);
            harness::input(&message);
        }

        /// A message with bytes changed, cut short or made of anything decodes to an error
        /// or to a tunnel that keeps what the harness checks. It never panics.
        #[test]
        fn a_damaged_message_is_an_error_or_another_tunnel(
            changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..6),
            cut in proptest::option::of(any::<prop::sample::Index>()),
            noise in bytes(200),
        ) {
            let mut message = sample().encode().unwrap().to_vec();
            for (at, value) in changes {
                let at = at.index(message.len());
                message[at] = value;
            }
            if let Some(cut) = cut {
                message.truncate(cut.index(message.len()));
            }
            harness::input(&message);
            harness::input(&noise);
        }
    }
}
