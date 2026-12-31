//! What the messages about moving connections are made of.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

#[cfg(not(target_os = "epitaph"))]
pub(crate) const MAX_BUFFER: usize = 256 * 1024;
#[cfg(target_os = "epitaph")]
pub(crate) const MAX_BUFFER: usize = 2 * 1024 * 1024;
pub(crate) const MAX_NAME: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Malformed {
    Version(u8),
    Truncated,
    TooLong(&'static str),
    Invalid(&'static str),
    Trailing,
}

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Malformed::Version(version) => write!(f, "encoding version {version}"),
            Malformed::Truncated => f.write_str("a message cut short"),
            Malformed::TooLong(part) => write!(f, "a message with a part that is too long: {part}"),
            Malformed::Invalid(part) => write!(f, "a message with an invalid {part}"),
            Malformed::Trailing => f.write_str("bytes after a message"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Idle {
    pub after: Duration,
    pub left: Duration,
}

impl Idle {
    pub fn of(after: Duration) -> Idle {
        Idle { after, left: after }
    }
}

pub(crate) trait Sink {
    fn put(&mut self, bytes: &[u8]);
}

impl Sink for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

pub(crate) struct Count(pub usize);

impl Sink for Count {
    fn put(&mut self, bytes: &[u8]) {
        self.0 += bytes.len();
    }
}

pub(crate) fn put_bool(out: &mut impl Sink, value: bool) {
    out.put(&[u8::from(value)]);
}

pub(crate) fn put_bytes(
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

pub(crate) fn put_idle(out: &mut impl Sink, idle: Option<Idle>) -> Result<(), Malformed> {
    put_bool(out, idle.is_some());
    let Some(Idle { after, left }) = idle else {
        return Ok(());
    };
    if left > after {
        return Err(Malformed::Invalid("idle time left"));
    }
    for (time, part) in [(after, "idle"), (left, "idle time left")] {
        let nanos = u64::try_from(time.as_nanos()).map_err(|_| Malformed::Invalid(part))?;
        out.put(&nanos.to_be_bytes());
    }
    Ok(())
}

pub(crate) fn put_addr(out: &mut impl Sink, addr: SocketAddr) {
    match addr {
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
    out.put(&addr.port().to_be_bytes());
}

pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(message: &'a [u8]) -> Reader<'a> {
        Reader(message)
    }

    pub fn end(&self) -> Result<(), Malformed> {
        match self.0 {
            [] => Ok(()),
            _ => Err(Malformed::Trailing),
        }
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], Malformed> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or(Malformed::Truncated)?;
        self.0 = rest;
        Ok(taken)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        Ok(self.take(N)?.try_into().expect("N bytes taken"))
    }

    pub fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16, Malformed> {
        self.array().map(u16::from_be_bytes)
    }

    pub fn u32(&mut self) -> Result<u32, Malformed> {
        self.array().map(u32::from_be_bytes)
    }

    pub fn u64(&mut self) -> Result<u64, Malformed> {
        self.array().map(u64::from_be_bytes)
    }

    pub fn bool(&mut self, part: &'static str) -> Result<bool, Malformed> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed::Invalid(part)),
        }
    }

    pub fn bytes(&mut self, max: usize, part: &'static str) -> Result<&'a [u8], Malformed> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(Malformed::TooLong(part));
        }
        self.take(len)
    }

    pub fn str(&mut self, max: usize, part: &'static str) -> Result<&'a str, Malformed> {
        std::str::from_utf8(self.bytes(max, part)?).map_err(|_| Malformed::Invalid(part))
    }

    pub fn idle(&mut self) -> Result<Option<Idle>, Malformed> {
        if !self.bool("idle flag")? {
            return Ok(None);
        }
        let after = Duration::from_nanos(self.u64()?);
        let left = Duration::from_nanos(self.u64()?);
        if left > after {
            return Err(Malformed::Invalid("idle time left"));
        }
        Ok(Some(Idle { after, left }))
    }

    pub fn addr(&mut self, part: &'static str) -> Result<SocketAddr, Malformed> {
        Ok(match self.u8()? {
            4 => {
                let ip = Ipv4Addr::from(self.array::<4>()?);
                SocketAddr::V4(SocketAddrV4::new(ip, self.u16()?))
            }
            6 => {
                let ip = Ipv6Addr::from(self.array::<16>()?);
                let scope = self.u32()?;
                SocketAddr::V6(SocketAddrV6::new(ip, self.u16()?, 0, scope))
            }
            _ => return Err(Malformed::Invalid(part)),
        })
    }
}
