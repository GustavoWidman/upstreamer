//! Replacing the running binary without closing a listening socket.
//!
//! On SIGHUP the control thread compares the file at the path it was started from with the
//! file it runs ([`Launch::replaced`]). The same file: a config reload. Another file: a
//! handover to it, the two processes called predecessor and successor here.
//!
//! 1. The predecessor starts the file with its own arguments, as a child of its own parent
//!    (the service manager), and hands it a descriptor of every listening socket of every
//!    core, the socket it is asked to reload on ([`super::reload`]), its session ticket keys,
//!    and two pipes. The [`Document`] that says which descriptor is what travels on a third
//!    pipe, whose number is in [`ENV`].
//! 2. The successor loads the config and starts its cores with every listener held: it accepts
//!    nothing and binds nothing. It then writes `ready` to the first pipe. A successor that
//!    cannot start writes `failed <reason>`, or just exits.
//! 3. On `ready` the predecessor's cores stop accepting, each keeping its sockets. Once every
//!    core has, the predecessor tells the service manager that the successor is the main
//!    process, writes one byte to the second pipe, and drains. On anything else (a failure, an
//!    exit, [`READY_TIMEOUT`]) it kills the successor and keeps serving: no connection ever
//!    reached the successor, and its cores never stopped accepting. When the byte cannot be
//!    written, which is a successor that went away after it reported, its cores accept again
//!    and it keeps serving.
//! 4. On that byte the successor serves the TCP listeners: the same sockets, so a connection
//!    that arrived since the predecessor's cores stopped waited in their queues, and none
//!    that arrives after the handover is reported reaches the predecessor. The QUIC listeners
//!    stay held until the second pipe closes, which the predecessor's cores do once they read
//!    no UDP socket any more: their QUIC connections are gone. A predecessor that dies closes
//!    it as well.
//!
//! The document is read by another version of this program. A field may be added and is
//! ignored by a version that does not know it; a change an older version must not ignore
//! raises [`VERSION`], and a successor refuses a version it does not know, which fails the
//! handover and leaves the predecessor serving.
//!
//! What a successor can do beyond that it says after `ready`, on the same line: words of the
//! form `name=value` ([`Capabilities`]). A predecessor ignores a word it does not know, and a
//! successor says a word only in answer to the field of the document that asks for it, so
//! each of two versions meets in the other the protocol it knows: a predecessor that knows no
//! capability reads `ready` alone, as it expects, because it wrote no such field.
//!
//! There are two capabilities:
//!
//! - Taking tunnels. The predecessor makes a Unix socket pair per core ([`channel`]) and names
//!   the successor's ends in the document; a successor that can continue a tunnel it is sent
//!   ([`tunnel`]) says `tunnels=1`.
//! - Taking a response cache in memory. The predecessor makes one more pair, and a successor
//!   whose cache is in memory too says `cache=<format>`, with the format of the responses it
//!   reads (`cache::store::handover`). One with its cache on disk, or with none, says `cache=0`:
//!   it takes no responses, but hears what changes in the predecessor's cache.

pub(crate) mod channel;
pub(crate) mod moving;
pub(crate) mod tunnel;

use crate::cache::{self, Heir, Token};
use crate::net::listen::{Inherited, SocketKind};
use crate::tls::{TicketKey, TicketKeys};
use serde::{Deserialize, Serialize};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

/// The environment variable that names the descriptor a successor reads its [`Document`]
/// from.
pub(crate) const ENV: &str = "UPSTREAMER_HANDOVER";

const VERSION: u32 = 1;

/// How long a successor has to report that it is ready. Whoever waits for the reload waits
/// longer: [`super::reload::PATIENCE`] for a client of the reload socket, `TimeoutStartSec`
/// (90 s by default) for systemd.
pub(crate) const READY_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a successor waits to be made the main process after it reported ready.
const PROMOTION_TIMEOUT: Duration = Duration::from_secs(30);

/// The byte that makes a successor the main process.
const PROMOTED: u8 = b'M';

/// What a predecessor tells its successor: the descriptors the successor inherited, by
/// number, and the state worth carrying over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Document {
    version: u32,
    /// The pipe the successor reports on: one line, `ready` or `failed <reason>`.
    ready: RawFd,
    /// The pipe the predecessor answers on: [`PROMOTED`], then its end.
    control: RawFd,
    listeners: Vec<Sockets>,
    /// The listening socket the predecessor is asked to reload on, when it has one: the
    /// successor accepts on it once it is the main process.
    #[serde(default)]
    reload_socket: Option<RawFd>,
    #[serde(default)]
    tickets: Option<Tickets>,
    /// The successor's ends of the channels tunnels move on, one per core of the predecessor
    /// in core order. A successor that takes tunnels says so when it reports ready.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tunnels: Vec<RawFd>,
    /// Names the response cache on disk that the predecessor leaves when the successor has taken
    /// over. None when it has no such cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cache: Option<Token>,
    /// The successor's end of the socket that a response cache in memory is sent over. None when
    /// the predecessor has no such cache. A successor that takes it says so when it reports ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cache_socket: Option<RawFd>,
}

/// Where a predecessor has its response cache.
#[derive(Clone, Copy, Debug)]
pub(crate) enum CacheKept {
    /// The successor finds it by this name.
    OnDisk(Token),
    InMemory,
}

/// What a successor says it can do, after `ready`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Capabilities {
    /// It continues the tunnels it is sent on the channels the document names.
    pub tunnels: bool,
    /// It takes a response cache in memory over the socket the document names. This is the format
    /// of the responses it reads, or 0 if it only hears what changes.
    pub cache: Option<u32>,
}

impl Capabilities {
    /// The word that says a successor takes tunnels, and how: the number is the channel's
    /// protocol, and another number is another protocol.
    const TUNNELS: &str = "tunnels=1";
    /// The word that says a successor takes a cache, up to the format.
    const CACHE: &str = "cache=";

    /// The line a successor reports ready with.
    fn line(self) -> String {
        let mut line = "ready".to_owned();
        if self.tunnels {
            line.push(' ');
            line.push_str(Capabilities::TUNNELS);
        }
        if let Some(format) = self.cache {
            line.push_str(&format!(" {}{format}", Capabilities::CACHE));
        }
        line.push('\n');
        line
    }

    /// Reads a successor's line. `None` when it does not say ready.
    fn parse(line: &str) -> Option<Capabilities> {
        let mut words = line.split(' ');
        if words.next() != Some("ready") {
            return None;
        }
        let mut can = Capabilities::default();
        for word in words {
            can.tunnels |= word == Capabilities::TUNNELS;
            if let Some(format) = word.strip_prefix(Capabilities::CACHE) {
                can.cache = format.parse().ok();
            }
        }
        Some(can)
    }
}

/// The sockets of one address, one per core of the predecessor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Sockets {
    transport: SocketKind,
    addr: SocketAddr,
    fds: Vec<RawFd>,
}

/// Session ticket keys, so a session resumes on the successor.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Tickets {
    lifetime_secs: u32,
    /// Since the current key became current: the successor rotates on the same schedule.
    age_secs: u64,
    current: Key,
    #[serde(default)]
    previous: Option<Key>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Key {
    /// 4 bytes, hexadecimal.
    id: String,
    /// 32 bytes, hexadecimal.
    secret: String,
}

impl std::fmt::Debug for Tickets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tickets")
            .field("age_secs", &self.age_secs)
            .finish_non_exhaustive()
    }
}

impl Tickets {
    pub fn of(keys: &TicketKeys, age: Duration) -> Tickets {
        let key = |key: &TicketKey| Key {
            id: hex(&key.id),
            secret: hex(key.secret()),
        };
        Tickets {
            lifetime_secs: keys.lifetime_secs,
            age_secs: age.as_secs(),
            current: key(&keys.current),
            previous: keys.previous.as_ref().map(key),
        }
    }

    /// The keys, and how long the current one has been current.
    fn keys(&self) -> Result<(TicketKeys, Duration), String> {
        let key = |key: &Key| -> Result<TicketKey, String> {
            let id = unhex(&key.id).ok_or("a ticket key id is not 4 hexadecimal bytes")?;
            let secret = unhex(&key.secret).ok_or("a ticket key is not 32 hexadecimal bytes")?;
            Ok(TicketKey::new(id, secret))
        };
        let keys = TicketKeys {
            current: key(&self.current)?,
            previous: self.previous.as_ref().map(key).transpose()?,
            lifetime_secs: self.lifetime_secs,
        };
        Ok((keys, Duration::from_secs(self.age_secs)))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let text = text.as_bytes();
    if text.len() != 2 * N || !text.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(text.chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

impl Document {
    /// Describes `sockets` (each core's, in core order), the reload socket and the two pipe
    /// ends by their descriptor numbers, which are the same in a process forked from this one.
    fn describe(
        ready: RawFd,
        control: RawFd,
        sockets: &[Inherited],
        reload_socket: Option<RawFd>,
        tickets: Option<Tickets>,
        tunnels: &[OwnedFd],
        cache: Option<Token>,
    ) -> Document {
        let mut listeners: Vec<Sockets> = Vec::new();
        for socket in sockets {
            let fd = socket.fd.as_raw_fd();
            match listeners
                .iter_mut()
                .find(|l| (l.transport, l.addr) == (socket.transport, socket.addr))
            {
                Some(listener) => listener.fds.push(fd),
                None => listeners.push(Sockets {
                    transport: socket.transport,
                    addr: socket.addr,
                    fds: vec![fd],
                }),
            }
        }
        Document {
            version: VERSION,
            ready,
            control,
            listeners,
            reload_socket,
            tickets,
            tunnels: tunnels.iter().map(AsRawFd::as_raw_fd).collect(),
            cache,
            cache_socket: None,
        }
    }

    /// Reads a document: a version this build knows, and descriptor numbers that can be an
    /// inherited descriptor each, none of them twice.
    fn parse(text: &str) -> Result<Document, String> {
        #[derive(Deserialize)]
        struct Versioned {
            version: u32,
        }
        let versioned: Versioned =
            serde_json::from_str(text).map_err(|e| format!("not a handover document: {e}"))?;
        if versioned.version != VERSION {
            return Err(format!(
                "handover version {} is not the version {VERSION} this build speaks",
                versioned.version
            ));
        }
        let document: Document =
            serde_json::from_str(text).map_err(|e| format!("not a handover document: {e}"))?;
        let mut seen = Vec::new();
        for fd in document.fds() {
            if fd <= libc::STDERR_FILENO {
                return Err(format!("descriptor {fd} cannot be an inherited one"));
            }
            if seen.contains(&fd) {
                return Err(format!("descriptor {fd} is named twice"));
            }
            seen.push(fd);
        }
        if let Some(tickets) = &document.tickets {
            tickets.keys()?;
        }
        Ok(document)
    }

    /// Every descriptor the document names.
    fn fds(&self) -> impl Iterator<Item = RawFd> {
        let sockets = self.listeners.iter().flat_map(|l| l.fds.iter().copied());
        [self.ready, self.control]
            .into_iter()
            .chain(self.reload_socket)
            .chain(self.cache_socket)
            .chain(sockets)
            .chain(self.tunnels.iter().copied())
    }

    /// Takes the descriptors the document names: each must be open, and each socket must be
    /// what the document says it is.
    ///
    /// # Safety
    ///
    /// Nothing else in this process owns a descriptor the document names: it describes the
    /// descriptors this process inherited, and is claimed once.
    unsafe fn claim(self) -> Result<Start, String> {
        if let Some(closed) = self.fds().find(|&fd| !is_open(fd)) {
            // Nothing is owned yet, so nothing of the document is closed on this path.
            return Err(format!("descriptor {closed} is not open"));
        }
        // SAFETY: open, distinct (`parse`), and nothing else owns them (the caller).
        let own = |fd: RawFd| unsafe { OwnedFd::from_raw_fd(fd) };
        let (ready, control) = (own(self.ready), own(self.control));
        let reload = self.reload_socket.map(own);
        let tunnels: Vec<OwnedFd> = self.tunnels.iter().copied().map(own).collect();
        let cache = self.cache_socket.map(own);
        // Owned before any is checked, so an error closes them all.
        let owned: Vec<(SocketKind, SocketAddr, OwnedFd)> = self
            .listeners
            .iter()
            .flat_map(|l| l.fds.iter().map(|&fd| (l.transport, l.addr, own(fd))))
            .collect();
        let mut sockets = Vec::with_capacity(owned.len());
        for (transport, addr, fd) in owned {
            let number = fd.as_raw_fd();
            let socket = Inherited::identify(fd)
                .map_err(|e| format!("descriptor {number} for {transport:?} {addr}: {e}"))?;
            if (socket.transport, socket.addr) != (transport, addr) {
                return Err(format!(
                    "descriptor {number} is {:?} {}, not {transport:?} {addr}",
                    socket.transport, socket.addr
                ));
            }
            sockets.push(socket);
        }
        for fd in [&ready, &control] {
            set_cloexec(fd.as_raw_fd()).map_err(|e| format!("a handover pipe: {e}"))?;
        }
        let channels = tunnels.iter().map(|fd| (fd, "tunnels"));
        for (fd, what) in channels.chain(cache.iter().map(|fd| (fd, "the cache"))) {
            let number = fd.as_raw_fd();
            channel::Channel::check(fd.as_fd())
                .and_then(|()| set_cloexec(number))
                .map_err(|e| format!("descriptor {number} for {what}: {e}"))?;
        }
        let tickets = self.tickets.as_ref().map(Tickets::keys).transpose()?;
        Ok(Start {
            launch: None,
            sockets,
            tickets,
            cache: cache::Left {
                token: self.cache,
                stream: cache.map(Into::into),
                ear: None,
            },
            reload: reload.map(super::reload::Source::Inherited),
            predecessor: Some(Predecessor {
                ready: Some(ready),
                control: Some(control),
                pipe: None,
                tunnels,
            }),
        })
    }
}

fn is_open(fd: RawFd) -> bool {
    // SAFETY: F_GETFD reads the descriptor's flags and fails on a closed one.
    unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 }
}

fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: sets a flag of a descriptor; fails on a closed one.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// What a process starts with besides its config.
#[derive(Default)]
pub(crate) struct Start {
    /// How to start this program again, where a running binary can be replaced.
    pub launch: Option<Launch>,
    /// Listening sockets to serve instead of binding new ones.
    pub sockets: Vec<Inherited>,
    /// Session ticket keys to start with, and the age of the current one.
    pub tickets: Option<(TicketKeys, Duration)>,
    /// The response cache that the predecessor leaves.
    pub cache: cache::Left,
    /// Where this process is asked to reload.
    pub reload: Option<super::reload::Source>,
    /// The process this one takes over from.
    pub predecessor: Option<Predecessor>,
}

impl Start {
    /// What this process was started with: as a successor when [`ENV`] says so, else with the
    /// sockets the service manager kept for it, if any.
    pub fn from_env() -> Result<Start, String> {
        let var = |name: &str| std::env::var(name).ok();
        let mut start = match var(ENV) {
            // SAFETY: the variable is set by the predecessor that started this process, for
            // the descriptors it left open in it, and this runs once, before anything else
            // opens a descriptor.
            Some(fd) => unsafe { Start::inherit(&fd) }.map_err(|e| format!("{ENV}: {e}"))?,
            None => {
                let passed = passed_fds(
                    var("LISTEN_PID").as_deref(),
                    var("LISTEN_FDS").as_deref(),
                    std::process::id(),
                );
                Start {
                    // SAFETY: the service manager passed these descriptors to this process,
                    // and this runs once, before anything else opens a descriptor.
                    sockets: unsafe { stored(passed) },
                    ..Start::default()
                }
            }
        };
        start.launch = Launch::capture();
        Ok(start)
    }

    /// Reads the document from the descriptor numbered `fd` and claims what it names.
    ///
    /// # Safety
    ///
    /// As [`Document::claim`], for `fd` as well.
    unsafe fn inherit(fd: &str) -> Result<Start, String> {
        let fd: RawFd = fd
            .parse()
            .ok()
            .filter(|&fd| fd > libc::STDERR_FILENO && is_open(fd))
            .ok_or_else(|| format!("{fd:?} is not an open descriptor"))?;
        // SAFETY: open, and this process's alone (the caller).
        let mut pipe = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let mut text = String::new();
        io::Read::read_to_string(&mut pipe, &mut text).map_err(|e| e.to_string())?;
        let document = Document::parse(&text)?;
        if document.fds().any(|named| named == fd) {
            return Err(format!("descriptor {fd} is named twice"));
        }
        drop(pipe);
        // SAFETY: the caller's.
        unsafe { document.claim() }
    }
}

/// The descriptors the service manager passed to the process `own_pid`, from the two variables
/// of its protocol (`sd_listen_fds`): `LISTEN_FDS` descriptors from number 3 on, meant for the
/// process `LISTEN_PID` alone, which a child that inherited the environment is not.
fn passed_fds(pid: Option<&str>, count: Option<&str>, own_pid: u32) -> std::ops::Range<RawFd> {
    const FIRST: RawFd = 3;
    let count = match (pid.map(str::parse::<u32>), count.map(str::parse::<RawFd>)) {
        (Some(Ok(pid)), Some(Ok(count))) if pid == own_pid && count > 0 => count,
        _ => 0,
    };
    FIRST..FIRST.saturating_add(count)
}

/// Takes the passed descriptors: those that are listening sockets become inherited ones, the
/// others are closed.
///
/// # Safety
///
/// Nothing else in this process owns a descriptor in `passed`.
unsafe fn stored(passed: impl IntoIterator<Item = RawFd>) -> Vec<Inherited> {
    let mut sockets = Vec::new();
    for fd in passed.into_iter().filter(|&fd| is_open(fd)) {
        // SAFETY: open, and this process's alone (the caller).
        match Inherited::identify(unsafe { OwnedFd::from_raw_fd(fd) }) {
            Ok(socket) => sockets.push(socket),
            Err(e) => crate::log::warning!("descriptor {fd} from the service manager: {e}"),
        }
    }
    sockets
}

/// A successor's end of the handover.
pub(crate) struct Predecessor {
    ready: Option<OwnedFd>,
    control: Option<OwnedFd>,
    pipe: Option<tokio::net::unix::pipe::Receiver>,
    /// This process's ends of the channels the predecessor sends tunnels on, one per core of
    /// the predecessor. Empty when the predecessor sends none.
    tunnels: Vec<OwnedFd>,
}

impl Predecessor {
    /// Reports that this process is ready to serve, and what else it can do. A capability
    /// the predecessor did not ask about is left unsaid: a predecessor that knows none
    /// takes nothing but `ready` for an answer.
    pub fn ready(&mut self, can: Capabilities) -> io::Result<()> {
        let asked = Capabilities {
            tunnels: can.tunnels && !self.tunnels.is_empty(),
            // Only a process that was given the socket has one that takes it over.
            cache: can.cache,
        };
        self.report(&asked.line())
    }

    /// The channels the predecessor sends tunnels on, to be read from now on.
    pub fn take_tunnels(&mut self) -> Vec<OwnedFd> {
        std::mem::take(&mut self.tunnels)
    }

    /// Reports why this process cannot serve. Says nothing once `ready` was reported.
    pub fn failed(&mut self, reason: &str) {
        let _ = self.report(&format!("failed {}\n", reason.replace('\n', " ")));
    }

    fn report(&mut self, line: &str) -> io::Result<()> {
        match self.ready.take() {
            Some(fd) => io::Write::write_all(&mut std::fs::File::from(fd), line.as_bytes()),
            None => Ok(()),
        }
    }

    fn pipe(&mut self) -> io::Result<&mut tokio::net::unix::pipe::Receiver> {
        if let Some(fd) = self.control.take() {
            self.pipe = Some(tokio::net::unix::pipe::Receiver::from_owned_fd(fd)?);
        }
        self.pipe
            .as_mut()
            .ok_or_else(|| io::Error::other("the handover pipe is closed"))
    }

    /// Resolves once the predecessor made this process the main one. An error when it went
    /// away instead, or said nothing for [`PROMOTION_TIMEOUT`].
    pub async fn promoted(&mut self) -> io::Result<()> {
        use tokio::io::AsyncReadExt;
        let pipe = self.pipe()?;
        let mut byte = [0u8; 1];
        match tokio::time::timeout(PROMOTION_TIMEOUT, pipe.read(&mut byte)).await {
            Ok(Ok(1)) if byte[0] == PROMOTED => Ok(()),
            Ok(Ok(_)) => Err(io::Error::other(
                "the process this one takes over from went away",
            )),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(io::Error::other(
                "the process this one takes over from never let go",
            )),
        }
    }

    /// Resolves once the predecessor reads the UDP sockets no more: it said so, or it is gone.
    pub async fn released(&mut self) {
        use tokio::io::AsyncReadExt;
        let Ok(pipe) = self.pipe() else { return };
        let mut rest = [0u8; 16];
        while matches!(pipe.read(&mut rest).await, Ok(n) if n > 0) {}
    }
}

/// Identity of a file: the device it is on and its inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
}

impl FileId {
    fn of(path: &std::path::Path) -> io::Result<FileId> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path)?;
        Ok(FileId {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
}

/// How this process was started, to start its replacement the same way.
#[derive(Debug, Clone)]
pub(crate) struct Launch {
    /// The path the program was started from, symbolic links unresolved: the name whose
    /// target changes when the program is replaced.
    path: std::path::PathBuf,
    args: Vec<std::ffi::OsString>,
    running: FileId,
}

impl Launch {
    /// `None` where a handover is not supported (anything but Linux), or when the running
    /// file cannot be told from another: SIGHUP then always reloads the config.
    pub fn capture() -> Option<Launch> {
        if !cfg!(any(target_os = "linux", target_os = "epitaph")) {
            return None;
        }
        let mut args = std::env::args_os();
        let name = std::path::PathBuf::from(args.next()?);
        // A name without a slash was found through PATH; the kernel's name for the running
        // file then stands in, as it is before anything replaces the file.
        let path = if name.components().count() > 1 {
            std::path::absolute(&name).ok()?
        } else {
            std::env::current_exe().ok()?
        };
        let running = FileId::of(std::path::Path::new("/proc/self/exe"))
            .or_else(|_| FileId::of(&path))
            .ok()?;
        Some(Launch {
            path,
            args: args.collect(),
            running,
        })
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Whether the file at the start path is another file than the one this process runs.
    /// A path that cannot be read (a replacement under way) counts as the same file.
    pub fn replaced(&self) -> bool {
        FileId::of(&self.path).is_ok_and(|now| now != self.running)
    }
}

pub(crate) use predecessor::{Successor, offer};

/// Without the system calls a handover takes, [`Launch::capture`] finds nothing to hand over
/// to and no offer is ever made.
#[cfg(not(any(target_os = "linux", target_os = "epitaph")))]
mod predecessor {
    use super::*;

    pub(crate) struct Successor {
        pub pid: libc::pid_t,
        pub tunnels: Vec<OwnedFd>,
        pub cache: Option<Heir>,
    }

    impl Successor {
        pub fn promote(self) -> io::Result<std::sync::Arc<OwnedFd>> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    pub(crate) async fn offer(
        _launch: &Launch,
        _sockets: Vec<Inherited>,
        _reload_socket: Option<OwnedFd>,
        _tickets: Option<Tickets>,
        _cache: Option<CacheKept>,
        _cores: usize,
        _patience: Duration,
    ) -> Result<Successor, String> {
        Err("not supported on this system".to_owned())
    }
}

#[cfg(any(target_os = "linux", target_os = "epitaph"))]
mod predecessor {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::sync::Arc;
    use tokio::io::AsyncBufReadExt;

    /// A started successor. Killed when dropped, unless it was promoted.
    pub(crate) struct Successor {
        pub pid: libc::pid_t,
        /// This process's ends of the channels tunnels move on, one per core in core order.
        /// Empty when the successor takes none.
        pub tunnels: Vec<OwnedFd>,
        /// The successor as the one that a response cache in memory is sent to. None when there is
        /// no such cache, or the successor takes none.
        pub cache: Option<Heir>,
        /// A handle on the process that cannot come to mean another one, where the kernel
        /// has them.
        pidfd: Option<OwnedFd>,
        control: Option<OwnedFd>,
    }

    impl Successor {
        /// Tells the successor it is the main process. The returned descriptor is the
        /// handover pipe: the successor serves QUIC once every copy of it is closed. An error
        /// when the successor is gone: nothing reads the pipe.
        pub fn promote(mut self) -> io::Result<Arc<OwnedFd>> {
            let control = self.control.take().expect("promoted once");
            let mut pipe = std::fs::File::from(control);
            io::Write::write_all(&mut pipe, &[PROMOTED])?;
            Ok(Arc::new(pipe.into()))
        }

        /// Whether no process holds the read end of the handover pipe any more.
        #[cfg(test)]
        pub fn unread(&self) -> bool {
            let control = self.control.as_ref().expect("not promoted");
            let mut poll = libc::pollfd {
                fd: control.as_raw_fd(),
                events: 0,
                revents: 0,
            };
            // SAFETY: polls one descriptor this owns, without waiting. The write end of a pipe
            // reports POLLERR once the pipe has no reader.
            unsafe { libc::poll(&mut poll, 1, 0) == 1 && poll.revents & libc::POLLERR != 0 }
        }

        fn kill(&self) {
            // SAFETY: signals a process this one started. Through the pidfd the signal cannot
            // reach another process; without one the pid is the successor's unless it exited
            // and the number was given out again since it started.
            unsafe {
                match &self.pidfd {
                    Some(pidfd) => {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            pidfd.as_raw_fd(),
                            libc::SIGKILL,
                            std::ptr::null::<libc::siginfo_t>(),
                            0,
                        );
                    }
                    None => {
                        libc::kill(self.pid, libc::SIGKILL);
                    }
                }
            }
        }
    }

    impl Drop for Successor {
        fn drop(&mut self) {
            if self.control.is_some() {
                self.kill();
            }
        }
    }

    fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` has room for the two descriptors pipe2 returns, which nothing else
        // owns.
        unsafe {
            if libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
        }
    }

    /// Starts the program at `launch` as a successor that inherits `sockets`,
    /// `reload_socket`, one end of a tunnel channel per core of `cores` and, for a `cache` in
    /// memory, one of the socket it is sent over, and waits until it is ready. An error says why it is not; the successor is dead by then.
    pub(crate) async fn offer(
        launch: &Launch,
        sockets: Vec<Inherited>,
        reload_socket: Option<OwnedFd>,
        tickets: Option<Tickets>,
        cache: Option<CacheKept>,
        cores: usize,
        patience: Duration,
    ) -> Result<Successor, String> {
        let (mut successor, ready) = start(launch, sockets, reload_socket, tickets, cache, cores)
            .map_err(|e| format!("cannot start it: {e}"))?;
        let ready = tokio::net::unix::pipe::Receiver::from_owned_fd(ready)
            .map_err(|e| format!("the handover pipe: {e}"))?;
        let mut line = String::new();
        let mut ready = tokio::io::BufReader::new(ready);
        match tokio::time::timeout(patience, ready.read_line(&mut line)).await {
            Err(_) => Err(format!("not ready after {} s", patience.as_secs())),
            Ok(Err(e)) => Err(format!("the handover pipe: {e}")),
            Ok(Ok(_)) => match (line.trim_end(), Capabilities::parse(line.trim_end())) {
                (_, Some(can)) => {
                    if !can.tunnels {
                        // Closed: a successor that takes no tunnel never reads its ends.
                        successor.tunnels.clear();
                    }
                    let heir = successor.cache.take().zip(can.cache);
                    successor.cache = heir.map(|(heir, format)| Heir { format, ..heir });
                    Ok(successor)
                }
                ("", None) => Err("it exited before it was ready".to_owned()),
                (other, None) => Err(other.strip_prefix("failed ").unwrap_or(other).to_owned()),
            },
        }
    }

    /// Starts the successor; returns it and the pipe it reports on.
    fn start(
        launch: &Launch,
        sockets: Vec<Inherited>,
        reload_socket: Option<OwnedFd>,
        tickets: Option<Tickets>,
        cache: Option<CacheKept>,
        cores: usize,
    ) -> io::Result<(Successor, OwnedFd)> {
        let (document_r, document_w) = pipe()?;
        let (ready_r, ready_w) = pipe()?;
        let (control_r, control_w) = pipe()?;
        let (pid_r, pid_w) = pipe()?;
        // A handover needs no channel: without them the tunnels stay in this process.
        let pairs = (0..cores)
            .map(|_| channel::Channel::pair())
            .collect::<io::Result<Vec<_>>>()
            .unwrap_or_else(|e| {
                crate::log::warning!("no tunnel moves to the new program: {e}");
                Vec::new()
            });
        let (tunnels, tunnels_theirs): (Vec<OwnedFd>, Vec<OwnedFd>) = pairs.into_iter().unzip();
        let (token, pair) = match cache {
            None => (None, None),
            Some(CacheKept::OnDisk(token)) => (Some(token), None),
            Some(CacheKept::InMemory) => {
                let pair = std::os::unix::net::UnixStream::pair().inspect_err(|e| {
                    crate::log::warning!("the new program gets no response cache: {e}");
                });
                (None, pair.ok())
            }
        };
        let (cache, cache_theirs) = pair.unzip();
        let document = Document {
            cache_socket: cache_theirs.as_ref().map(AsRawFd::as_raw_fd),
            ..Document::describe(
                ready_w.as_raw_fd(),
                control_r.as_raw_fd(),
                &sockets,
                reload_socket.as_ref().map(AsRawFd::as_raw_fd),
                tickets,
                &tunnels_theirs,
                token,
            )
        };
        write_document(document_w, &document)?;

        // The descriptors the successor keeps, at the numbers they have here.
        let keep: Vec<RawFd> = document.fds().chain([document_r.as_raw_fd()]).collect();
        let pid_w_fd = pid_w.as_raw_fd();
        let mut command = std::process::Command::new(&launch.path);
        command
            .args(&launch.args)
            .env(ENV, document_r.as_raw_fd().to_string())
            // The service manager's socket activation variables name this process.
            .env_remove("LISTEN_PID")
            .env_remove("LISTEN_FDS")
            .env_remove("LISTEN_FDNAMES");
        // SAFETY: the closure runs in the forked child, where it only calls fcntl, clone,
        // write and _exit, none of which allocates or takes a lock.
        unsafe {
            command.pre_exec(move || {
                for &fd in &keep {
                    if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                }
                // The program runs in a child of this child, which exits at once: the
                // program's parent is then this process's parent, the service manager, which
                // supervises a main process fully only when it is its own child.
                match libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0) {
                    -1 => Err(io::Error::last_os_error()),
                    0 => Ok(()),
                    pid => {
                        let pid = (pid as libc::pid_t).to_ne_bytes();
                        libc::write(pid_w_fd, pid.as_ptr().cast(), pid.len());
                        libc::_exit(0)
                    }
                }
            });
        }
        // Returns once the program runs (or could not be run), which is after the middle
        // process wrote the pid.
        let mut middle = command.spawn()?;
        let _ = middle.wait();
        drop((
            pid_w,
            document_r,
            ready_w,
            control_r,
            sockets,
            reload_socket,
            tunnels_theirs,
            cache_theirs,
        ));
        let mut pid = [0u8; size_of::<libc::pid_t>()];
        io::Read::read_exact(&mut std::fs::File::from(pid_r), &mut pid)?;
        let pid = libc::pid_t::from_ne_bytes(pid);
        // SAFETY: pidfd_open takes a pid and flags, and returns a new descriptor or -1.
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        // SAFETY: a descriptor pidfd_open just returned, owned by nothing else.
        let pidfd = (pidfd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(pidfd as RawFd) });
        let successor = Successor {
            pid,
            tunnels,
            // It says which format it reads when it is ready.
            cache: cache.map(|socket| Heir { socket, format: 0 }),
            pidfd,
            control: Some(control_w),
        };
        Ok((successor, ready_r))
    }

    /// Writes the document into its pipe and closes the pipe, before anything reads it: the
    /// pipe is made as large as the document where the default does not hold it.
    fn write_document(pipe: OwnedFd, document: &Document) -> io::Result<()> {
        let text = serde_json::to_vec(document).map_err(io::Error::other)?;
        // SAFETY: both calls take the descriptor and an integer.
        unsafe {
            if libc::fcntl(pipe.as_raw_fd(), libc::F_GETPIPE_SZ) < text.len() as libc::c_int
                && libc::fcntl(
                    pipe.as_raw_fd(),
                    libc::F_SETPIPE_SZ,
                    text.len() as libc::c_int,
                ) == -1
            {
                return Err(io::Error::last_os_error());
            }
        }
        io::Write::write_all(&mut std::fs::File::from(pipe), &text)
    }
}

/// Shell scripts that stand in for a successor.
#[cfg(all(test, any(target_os = "linux", target_os = "epitaph")))]
pub(crate) mod stand_in {
    use super::{FileId, Launch};

    /// A launch of `/bin/sh -c script`.
    pub(crate) fn shell(script: &str) -> Launch {
        let path = std::path::PathBuf::from("/bin/sh");
        Launch {
            running: FileId::of(&path).unwrap(),
            path,
            args: vec!["-c".into(), script.into()],
        }
    }

    /// Reads the document and binds the descriptor numbers of its two pipes to `$ready` and
    /// `$control`. Descriptors are reached through `/proc/self/fd`: not every `sh` redirects
    /// to a number above 9.
    pub(crate) const READ: &str = r#"doc=$(cat "/proc/self/fd/$UPSTREAMER_HANDOVER")
        ready=$(printf %s "$doc" | sed 's/.*"ready":\([0-9]*\).*/\1/')
        control=$(printf %s "$doc" | sed 's/.*"control":\([0-9]*\).*/\1/')"#;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::ListenerKind;
    use std::os::fd::IntoRawFd;

    use ListenerKind::{Http, Https, Quic};

    fn pipe() -> (OwnedFd, OwnedFd) {
        let (read, write) = std::io::pipe().unwrap();
        (read.into(), write.into())
    }

    /// A document for `sockets` and two fresh pipes, with the ends the predecessor keeps.
    fn described(
        sockets: &[Inherited],
        tickets: Option<Tickets>,
    ) -> (Document, OwnedFd, OwnedFd, OwnedFd, OwnedFd) {
        let (ready_r, ready_w) = pipe();
        let (control_r, control_w) = pipe();
        let document = Document::describe(
            ready_w.as_raw_fd(),
            control_r.as_raw_fd(),
            sockets,
            None,
            tickets,
            &[],
            None,
        );
        (document, ready_r, ready_w, control_r, control_w)
    }

    /// Gives up the descriptors a document names, as a process forked from the describing one
    /// holds them: by number only.
    fn hand_down(ready_w: OwnedFd, control_r: OwnedFd, sockets: Vec<Inherited>) {
        let _ = ready_w.into_raw_fd();
        let _ = control_r.into_raw_fd();
        for socket in sockets {
            let _ = socket.fd.into_raw_fd();
        }
    }

    /// A document that names `cores` channels for tunnels, claimed as the successor claims
    /// it, with the ends the predecessor keeps: of the ready pipe and of each channel.
    fn claimed_with_channels(cores: usize) -> (Result<Start, String>, OwnedFd, Vec<OwnedFd>) {
        let (ours, theirs): (Vec<OwnedFd>, Vec<OwnedFd>) = (0..cores)
            .map(|_| channel::Channel::pair().unwrap())
            .unzip();
        let (document, ready_r, ready_w, control_r, _control_w) = described(&[], None);
        let document = Document {
            tunnels: theirs.iter().map(AsRawFd::as_raw_fd).collect(),
            ..document
        };
        hand_down(ready_w, control_r, Vec::new());
        for fd in theirs {
            let _ = fd.into_raw_fd();
        }
        // SAFETY: every descriptor the document names was given up above.
        (unsafe { document.claim() }, ready_r, ours)
    }

    fn said(ready_r: OwnedFd) -> String {
        let mut said = String::new();
        io::Read::read_to_string(&mut std::fs::File::from(ready_r), &mut said).unwrap();
        said
    }

    #[test]
    fn a_claim_takes_the_channels_for_tunnels_a_document_names() {
        let (start, _ready_r, ours) = claimed_with_channels(2);
        let mut predecessor = start.unwrap().predecessor.unwrap();
        let mut theirs = predecessor.take_tunnels();
        assert_eq!(theirs.len(), 2);
        assert!(predecessor.take_tunnels().is_empty(), "taken once");
        for (ours, theirs) in ours.into_iter().zip(theirs.drain(..)) {
            // SAFETY: reads the flags of an open descriptor.
            let flags = unsafe { libc::fcntl(theirs.as_raw_fd(), libc::F_GETFD) };
            assert_eq!(
                flags & libc::FD_CLOEXEC,
                libc::FD_CLOEXEC,
                "not passed on to a program this process starts"
            );
            let (mut ours, mut theirs) = (
                std::os::unix::net::UnixStream::from(ours),
                std::os::unix::net::UnixStream::from(theirs),
            );
            io::Write::write_all(&mut ours, b"core").unwrap();
            let mut got = [0u8; 4];
            io::Read::read_exact(&mut theirs, &mut got).unwrap();
            assert_eq!(&got, b"core", "each channel reaches its own other end");
        }
    }

    #[test]
    fn a_claim_takes_the_socket_a_cache_is_sent_over() {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let (document, _ready_r, ready_w, control_r, _control_w) = described(&[], None);
        let document = Document {
            cache_socket: Some(theirs.into_raw_fd()),
            ..document
        };
        hand_down(ready_w, control_r, Vec::new());
        // SAFETY: every descriptor the document names was given up above.
        let left = unsafe { document.claim() }.unwrap().cache;
        assert!(left.token.is_none());
        let mut theirs = left.stream.expect("the socket");
        // SAFETY: reads the flags of an open descriptor.
        let flags = unsafe { libc::fcntl(theirs.as_raw_fd(), libc::F_GETFD) };
        assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        io::Write::write_all(&mut &ours, b"page").unwrap();
        let mut got = [0u8; 4];
        io::Read::read_exact(&mut theirs, &mut got).unwrap();
        assert_eq!(&got, b"page");
    }

    #[test]
    fn a_descriptor_for_tunnels_that_is_no_unix_stream_socket_fails_the_claim() {
        let (document, _ready_r, ready_w, control_r, _control_w) = described(&[], None);
        let (not_a_socket, other) = pipe();
        let document = Document {
            tunnels: vec![not_a_socket.as_raw_fd()],
            ..document
        };
        hand_down(ready_w, control_r, Vec::new());
        let number = not_a_socket.into_raw_fd();
        // SAFETY: every descriptor the document names was given up above.
        let refused = unsafe { document.claim() }.err().unwrap();
        assert!(
            refused.contains(&format!("descriptor {number} for tunnels")),
            "{refused}"
        );
        // Not by its number, which a test running alongside may be given as soon as it is
        // free: the pipe has no reader left. A child another test forks holds a copy until it
        // runs its program, so that may take a moment.
        let mut other = std::fs::File::from(other);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match io::Write::write(&mut other, b"x") {
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => break,
                written => assert!(
                    std::time::Instant::now() < deadline,
                    "the pipe is still read: closed with the rest of the document? {written:?}"
                ),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_successor_says_it_takes_tunnels_only_to_a_predecessor_that_made_channels() {
        let takes = Capabilities {
            tunnels: true,
            cache: None,
        };
        let (start, ready_r, _ours) = claimed_with_channels(1);
        start.unwrap().predecessor.unwrap().ready(takes).unwrap();
        assert_eq!(said(ready_r), "ready tunnels=1\n");

        let (start, ready_r, _ours) = claimed_with_channels(1);
        let mut predecessor = start.unwrap().predecessor.unwrap();
        predecessor.ready(Capabilities::default()).unwrap();
        assert_eq!(said(ready_r), "ready\n", "a successor that takes none");

        // A predecessor that names no channel knows no capability: to it, any line but
        // `ready` is a failure.
        let (start, ready_r, _ours) = claimed_with_channels(0);
        start.unwrap().predecessor.unwrap().ready(takes).unwrap();
        assert_eq!(said(ready_r), "ready\n");
    }

    #[test]
    fn a_predecessor_reads_the_capabilities_it_knows_and_ignores_the_others() {
        let none = Capabilities::default();
        let takes = Capabilities {
            tunnels: true,
            cache: None,
        };
        assert_eq!(Capabilities::parse("ready"), Some(none));
        assert_eq!(Capabilities::parse("ready tunnels=1"), Some(takes));
        assert_eq!(Capabilities::parse("ready later=3 tunnels=1"), Some(takes));
        assert_eq!(Capabilities::parse("ready later=3"), Some(none));
        assert_eq!(
            Capabilities::parse("ready tunnels=2"),
            Some(none),
            "tunnels over another protocol than this build speaks"
        );
        assert_eq!(Capabilities::parse("ready tunnels=10"), Some(none));
        for line in ["", "readytunnels=1", "failed ready", "failed tunnels=1"] {
            assert_eq!(Capabilities::parse(line), None, "{line:?}");
        }
        let caches = Capabilities {
            cache: Some(3),
            ..none
        };
        assert_eq!(caches.line(), "ready cache=3\n");
        assert_eq!(Capabilities::parse("ready cache=3"), Some(caches));
        assert_eq!(Capabilities::parse("ready cache=x"), Some(none));
        let both = Capabilities {
            tunnels: true,
            ..caches
        };
        assert_eq!(Capabilities::parse(both.line().trim_end()), Some(both));
        assert_eq!(Capabilities::parse(takes.line().trim_end()), Some(takes));
        assert_eq!(Capabilities::parse(none.line().trim_end()), Some(none));
    }

    #[test]
    fn a_document_lists_each_address_once_with_its_sockets_in_core_order() {
        let first = [
            Inherited::fresh(Http),
            Inherited::fresh(Https),
            Inherited::fresh(Quic),
        ];
        let second = [
            first[0].sibling(Http),
            first[1].sibling(Https),
            first[2].sibling(Quic),
        ];
        let sockets: Vec<Inherited> = first.into_iter().chain(second).collect();
        let (a, b, c) = (sockets[0].addr, sockets[1].addr, sockets[2].addr);
        let fd = |i: usize| sockets[i].fd.as_raw_fd();
        let (document, ..) = described(&sockets, None);
        assert_eq!(
            document.listeners,
            [
                Sockets {
                    transport: SocketKind::Tcp,
                    addr: a,
                    fds: vec![fd(0), fd(3)]
                },
                Sockets {
                    transport: SocketKind::Tcp,
                    addr: b,
                    fds: vec![fd(1), fd(4)]
                },
                Sockets {
                    transport: SocketKind::Udp,
                    addr: c,
                    fds: vec![fd(2), fd(5)]
                },
            ]
        );
        let text = serde_json::to_string(&document).unwrap();
        assert_eq!(Document::parse(&text).unwrap(), document);
    }

    #[test]
    fn the_wire_form_is_the_documented_one() {
        let addr: SocketAddr = "[::]:443".parse().unwrap();
        let document = Document {
            version: 1,
            ready: 7,
            control: 9,
            listeners: vec![Sockets {
                transport: SocketKind::Udp,
                addr,
                fds: vec![11, 12],
            }],
            reload_socket: Some(13),
            tickets: Some(Tickets {
                lifetime_secs: 43_200,
                age_secs: 60,
                current: Key {
                    id: "01020304".into(),
                    secret: "ab".repeat(32),
                },
                previous: None,
            }),
            tunnels: Vec::new(),
            cache: None,
            cache_socket: None,
        };
        let wire = serde_json::json!({
            "version": 1,
            "ready": 7,
            "control": 9,
            "listeners": [{ "transport": "udp", "addr": "[::]:443", "fds": [11, 12] }],
            "reloadSocket": 13,
            "tickets": {
                "lifetimeSecs": 43_200,
                "ageSecs": 60,
                "current": { "id": "01020304", "secret": "ab".repeat(32) },
                "previous": null,
            },
        });
        assert_eq!(serde_json::to_value(&document).unwrap(), wire);
        assert_eq!(Document::parse(&wire.to_string()).unwrap(), document);

        let token = "00112233445566778899aabbccddeeff".to_owned();
        let document = Document {
            tunnels: vec![14, 15],
            cache: Some(token.clone().try_into().unwrap()),
            cache_socket: Some(16),
            ..document
        };
        let mut wire = wire;
        wire["tunnels"] = serde_json::json!([14, 15]);
        wire["cache"] = serde_json::json!(token);
        wire["cacheSocket"] = serde_json::json!(16);
        assert_eq!(serde_json::to_value(&document).unwrap(), wire);
        assert_eq!(Document::parse(&wire.to_string()).unwrap(), document);
    }

    #[test]
    fn a_field_this_build_does_not_know_is_ignored_and_another_version_is_refused() {
        let known = serde_json::json!({
            "version": 1, "ready": 7, "control": 9, "listeners": [], "later": { "x": 1 },
        });
        let document = Document::parse(&known.to_string()).unwrap();
        assert_eq!((document.ready, document.control), (7, 9));
        assert_eq!((document.reload_socket, document.tickets), (None, None));
        assert!(
            document.tunnels.is_empty(),
            "a predecessor that names no channel for tunnels sends none"
        );

        let newer = serde_json::json!({ "version": 2, "sockets": "elsewhere" });
        let refused = Document::parse(&newer.to_string()).unwrap_err();
        assert!(
            refused.contains("version 2") && refused.contains("version 1"),
            "{refused}"
        );
    }

    #[test]
    fn a_document_that_cannot_describe_inherited_descriptors_is_refused() {
        let with = |ready: i32, control: i32, fds: &[i32], tickets: serde_json::Value| {
            let text = serde_json::json!({
                "version": 1, "ready": ready, "control": control,
                "listeners": [{ "transport": "tcp", "addr": "127.0.0.1:80", "fds": fds }],
                "tickets": tickets,
            });
            Document::parse(&text.to_string())
        };
        let none = serde_json::Value::Null;
        assert!(with(7, 9, &[10, 11], none.clone()).is_ok());
        let twice = with(7, 9, &[10, 7], none.clone()).unwrap_err();
        assert!(twice.contains("descriptor 7 is named twice"), "{twice}");
        let same = with(7, 7, &[], none.clone()).unwrap_err();
        assert!(same.contains("named twice"), "{same}");
        let stdio = with(7, 9, &[2], none.clone()).unwrap_err();
        assert!(stdio.contains("descriptor 2 cannot"), "{stdio}");
        let negative = with(-1, 9, &[], none.clone()).unwrap_err();
        assert!(negative.contains("descriptor -1 cannot"), "{negative}");

        let key = |id: &str, secret: &str| {
            serde_json::json!({
                "lifetimeSecs": 60, "ageSecs": 0, "current": { "id": id, "secret": secret },
            })
        };
        assert!(with(7, 9, &[], key("0a0b0c0d", &"00".repeat(32))).is_ok());
        let short = with(7, 9, &[], key("0a0b0c0d", "00")).unwrap_err();
        assert!(short.contains("not 32 hexadecimal bytes"), "{short}");
        let id = with(7, 9, &[], key("xyzw0000", &"00".repeat(32))).unwrap_err();
        assert!(id.contains("not 4 hexadecimal bytes"), "{id}");

        let garbage = Document::parse("ready").unwrap_err();
        assert!(garbage.starts_with("not a handover document"), "{garbage}");
    }

    #[test]
    fn descriptors_are_passed_to_the_process_the_service_manager_named() {
        assert_eq!(passed_fds(Some("41"), Some("3"), 41), 3..6);
        assert_eq!(
            passed_fds(Some("40"), Some("3"), 41),
            3..3,
            "meant for another process: this one inherited the variables"
        );
        assert_eq!(passed_fds(None, Some("3"), 41), 3..3);
        assert_eq!(passed_fds(Some("41"), None, 41), 3..3);
        assert_eq!(passed_fds(Some("41"), Some("0"), 41), 3..3);
        assert_eq!(passed_fds(Some("41"), Some("-2"), 41), 3..3);
        assert_eq!(passed_fds(Some("41"), Some("many"), 41), 3..3);
    }

    #[test]
    fn passed_descriptors_that_are_listening_sockets_are_inherited() {
        let tcp = Inherited::fresh(Http);
        let addr = tcp.addr;
        let (read, _write) = pipe();
        // A socket, a pipe and a number that is no descriptor, as if passed by the service
        // manager.
        let passed = [tcp.fd.into_raw_fd(), read.into_raw_fd(), RawFd::MAX];
        // SAFETY: the test gave up the two descriptors, and the third is not one.
        let sockets = unsafe { stored(passed) };
        let inherited: Vec<_> = sockets
            .iter()
            .map(|socket| (socket.transport, socket.addr, socket.fd.as_raw_fd()))
            .collect();
        assert_eq!(
            inherited,
            [(SocketKind::Tcp, addr, passed[0])],
            "the socket, and not the pipe"
        );
    }

    #[test]
    fn ticket_keys_survive_the_document() {
        use rustls::server::ProducesTickets;
        let keys = TicketKeys::generate(600).rotated();
        let ticket = keys.encrypt(b"session").unwrap();
        let old = TicketKeys {
            current: TicketKey::new(
                keys.previous.as_ref().unwrap().id,
                *keys.previous.as_ref().unwrap().secret(),
            ),
            previous: None,
            lifetime_secs: 600,
        }
        .encrypt(b"older session")
        .unwrap();

        let tickets = Tickets::of(&keys, Duration::from_secs(90));
        let text = serde_json::to_string(&tickets).unwrap();
        let (carried, age) = serde_json::from_str::<Tickets>(&text)
            .unwrap()
            .keys()
            .unwrap();
        assert_eq!(age, Duration::from_secs(90));
        assert_eq!(carried.lifetime_secs, 600);
        assert_eq!(carried.decrypt(&ticket).as_deref(), Some(&b"session"[..]));
        assert_eq!(
            carried.decrypt(&old).as_deref(),
            Some(&b"older session"[..]),
            "the previous key decrypts too"
        );
        assert!(
            !format!("{tickets:?}").contains(&tickets.current.secret),
            "a key is not printed"
        );
    }

    #[test]
    fn claiming_a_document_yields_the_sockets_it_describes() {
        let (tcp, udp) = (Inherited::fresh(Http), Inherited::fresh(Quic));
        let (a, b) = (tcp.addr, udp.addr);
        let other_core = tcp.sibling(Http);
        let sockets = vec![tcp, udp, other_core];
        let numbers: Vec<RawFd> = sockets.iter().map(|s| s.fd.as_raw_fd()).collect();
        let keys = TicketKeys::generate(600);
        let tickets = Tickets::of(&keys, Duration::from_secs(5));
        let (document, _ready_r, ready_w, control_r, _control_w) =
            described(&sockets, Some(tickets));
        hand_down(ready_w, control_r, sockets);

        // SAFETY: `hand_down` gave up every descriptor the document names.
        let start = unsafe { document.claim() }.unwrap();
        let claimed: Vec<_> = start
            .sockets
            .iter()
            .map(|s| (s.transport, s.addr, s.fd.as_raw_fd()))
            .collect();
        assert_eq!(
            claimed,
            [
                (SocketKind::Tcp, a, numbers[0]),
                (SocketKind::Tcp, a, numbers[2]),
                (SocketKind::Udp, b, numbers[1]),
            ],
            "grouped by address, each address's sockets in core order"
        );
        let (carried, age) = start.tickets.unwrap();
        assert_eq!(carried.current.id, keys.current.id);
        assert_eq!(age, Duration::from_secs(5));
        assert!(start.predecessor.is_some());
    }

    #[test]
    fn claiming_a_document_yields_the_reload_socket_it_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reload");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let (mut document, _ready_r, ready_w, control_r, _control_w) = described(&[], None);
        let number = OwnedFd::from(listener).into_raw_fd();
        document.reload_socket = Some(number);
        assert!(document.fds().any(|fd| fd == number));
        hand_down(ready_w, control_r, Vec::new());

        // SAFETY: `hand_down` and `into_raw_fd` gave up every descriptor the document names.
        let start = unsafe { document.claim() }.unwrap();
        let Some(crate::runtime::reload::Source::Inherited(fd)) = start.reload else {
            panic!("the successor listens on the socket it was handed");
        };
        assert_eq!(fd.as_raw_fd(), number);
        let listener = std::os::unix::net::UnixListener::from(fd);
        let client = std::os::unix::net::UnixStream::connect(&path).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        drop(client);
    }

    #[test]
    fn a_socket_that_is_not_what_the_document_says_fails_the_claim() {
        let sockets = vec![Inherited::fresh(Http)];
        let a = sockets[0].addr;
        let b = SocketAddr::new(a.ip(), a.port().wrapping_add(1));
        let (mut document, _ready_r, ready_w, control_r, _control_w) = described(&sockets, None);
        document.listeners[0].addr = b;
        hand_down(ready_w, control_r, sockets);
        // SAFETY: `hand_down` gave up every descriptor the document names.
        let moved = unsafe { document.claim() }.err().unwrap();
        assert!(
            moved.contains(&format!("is Tcp {a}, not Tcp {b}")),
            "{moved}"
        );

        let sockets = vec![Inherited::fresh(Quic)];
        let a = sockets[0].addr;
        let (mut document, _ready_r, ready_w, control_r, _control_w) = described(&sockets, None);
        document.listeners[0].transport = SocketKind::Tcp;
        hand_down(ready_w, control_r, sockets);
        // SAFETY: as above.
        let datagram = unsafe { document.claim() }.err().unwrap();
        assert!(
            datagram.contains(&format!("is Udp {a}, not Tcp {a}")),
            "{datagram}"
        );

        let (file_r, _file_w) = pipe();
        let (mut document, _ready_r, ready_w, control_r, _control_w) = described(&[], None);
        document.listeners.push(Sockets {
            transport: SocketKind::Tcp,
            addr: a,
            fds: vec![file_r.as_raw_fd()],
        });
        let _ = file_r.into_raw_fd();
        hand_down(ready_w, control_r, Vec::new());
        // SAFETY: as above, the pipe that stands in for a socket included.
        let not_a_socket = unsafe { document.claim() }.err().unwrap();
        assert!(
            not_a_socket.contains(&format!("for Tcp {a}")),
            "{not_a_socket}"
        );
    }

    #[test]
    fn a_descriptor_that_is_not_open_fails_the_claim_and_leaves_the_others_alone() {
        let sockets = vec![Inherited::fresh(Http)];
        let (mut document, _ready_r, ready_w, _control_r, _control_w) = described(&sockets, None);
        // No process has this many descriptors, so the number is never an open one.
        document.control = RawFd::MAX;
        // SAFETY: nothing is taken when a descriptor is not open; the test keeps its own.
        let error = unsafe { document.claim() }.err().unwrap();
        assert_eq!(error, format!("descriptor {} is not open", RawFd::MAX));
        assert!(
            is_open(ready_w.as_raw_fd()) && is_open(sockets[0].fd.as_raw_fd()),
            "a refused document closes nothing"
        );
    }

    #[test]
    fn a_successor_reports_once_and_follows_the_predecessor() {
        let (document, ready_r, ready_w, control_r, control_w) = described(&[], None);
        hand_down(ready_w, control_r, Vec::new());
        // SAFETY: `hand_down` gave up every descriptor the document names.
        let mut predecessor = unsafe { document.claim() }.unwrap().predecessor.unwrap();
        predecessor.ready(Capabilities::default()).unwrap();
        predecessor.failed("too late to matter");
        assert_eq!(said(ready_r), "ready\n");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut control = std::fs::File::from(control_w);
            let waiting = tokio::time::timeout(Duration::from_millis(50), predecessor.promoted());
            assert!(waiting.await.is_err(), "not promoted before the byte");
            io::Write::write_all(&mut control, &[PROMOTED]).unwrap();
            predecessor.promoted().await.unwrap();
            let held = tokio::time::timeout(Duration::from_millis(50), predecessor.released());
            assert!(held.await.is_err(), "held while the pipe is open");
            drop(control);
            predecessor.released().await;
        });
    }

    #[test]
    fn a_successor_reports_its_failure_and_gives_up_when_the_predecessor_is_gone() {
        let (document, ready_r, ready_w, control_r, control_w) = described(&[], None);
        hand_down(ready_w, control_r, Vec::new());
        // SAFETY: `hand_down` gave up every descriptor the document names.
        let mut predecessor = unsafe { document.claim() }.unwrap().predecessor.unwrap();
        predecessor.failed("/sites/0: broken\nand more");
        let mut said = String::new();
        io::Read::read_to_string(&mut std::fs::File::from(ready_r), &mut said).unwrap();
        assert_eq!(said, "failed /sites/0: broken and more\n");

        drop(control_w);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let gone = runtime.block_on(predecessor.promoted()).unwrap_err();
        assert!(gone.to_string().contains("went away"), "{gone}");
    }

    #[cfg(any(target_os = "linux", target_os = "epitaph"))]
    mod offers {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        use super::super::stand_in::{READ, shell};

        fn offered(script: &str, patience: Duration) -> Result<Successor, String> {
            offered_channels(script, 0, patience)
        }

        /// An offer by a predecessor of `cores` cores.
        fn offered_channels(
            script: &str,
            cores: usize,
            patience: Duration,
        ) -> Result<Successor, String> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(offer(
                &shell(script),
                Vec::new(),
                None,
                None,
                None,
                cores,
                patience,
            ))
        }

        /// The descriptors a document names for tunnels, as the successor `script` saw them
        /// written to `seen`.
        fn named_channels(seen: &std::path::Path) -> Vec<RawFd> {
            let document: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(seen).unwrap()).unwrap();
            serde_json::from_value(document["tunnels"].clone()).unwrap()
        }

        #[test]
        fn a_successor_that_knows_no_capability_is_ready_and_is_sent_no_tunnel() {
            let dir = tempfile::tempdir().unwrap();
            let seen = dir.path().join("document");
            // What a version without tunnels does with the document: it reads the fields it
            // knows and answers `ready`.
            let script = format!(
                r#"{READ}
                printf %s "$doc" > {seen}.part && mv {seen}.part {seen}
                echo ready > "/proc/self/fd/$ready"
                cat "/proc/self/fd/$control" > /dev/null"#,
                seen = seen.display()
            );
            let successor = offered_channels(&script, 2, Duration::from_secs(10)).unwrap();
            assert_eq!(
                named_channels(&seen).len(),
                2,
                "a channel per core was offered"
            );
            assert!(
                successor.tunnels.is_empty(),
                "no channel is kept towards a successor that did not say it takes tunnels"
            );
            successor.promote().unwrap();
        }

        #[test]
        fn a_successor_that_takes_tunnels_keeps_a_channel_per_core() {
            let dir = tempfile::tempdir().unwrap();
            let seen = dir.path().join("document");
            let script = format!(
                r#"{READ}
                printf %s "$doc" > {seen}.part && mv {seen}.part {seen}
                echo "ready later=3 tunnels=1" > "/proc/self/fd/$ready"
                cat "/proc/self/fd/$control" > /dev/null"#,
                seen = seen.display()
            );
            let successor = offered_channels(&script, 3, Duration::from_secs(10)).unwrap();
            let named = named_channels(&seen);
            assert_eq!(named.len(), 3);
            assert_eq!(successor.tunnels.len(), 3, "one channel per core, kept");
            for ours in &successor.tunnels {
                assert!(channel::Channel::check(ours.as_fd()).is_ok());
            }
            successor.promote().unwrap();
        }

        #[test]
        fn a_predecessor_with_no_core_to_move_tunnels_from_names_no_channel() {
            let dir = tempfile::tempdir().unwrap();
            let seen = dir.path().join("document");
            let script = format!(
                r#"{READ}
                printf %s "$doc" > {seen}.part && mv {seen}.part {seen}
                echo "ready tunnels=1" > "/proc/self/fd/$ready""#,
                seen = seen.display()
            );
            let successor = offered(&script, Duration::from_secs(10)).unwrap();
            let document = std::fs::read_to_string(&seen).unwrap();
            assert!(!document.contains("tunnels"), "{document}");
            assert!(successor.tunnels.is_empty());
        }

        /// Whether `pid` still runs (a process that exited and awaits its parent does not).
        fn runs(pid: libc::pid_t) -> bool {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|stat| !stat.rsplit(')').next().unwrap_or("").starts_with(" Z"))
        }

        fn eventually(what: &str, condition: impl Fn() -> bool) {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !condition() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "never happened: {what}"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        #[test]
        fn a_successor_that_reports_ready_is_promoted_and_outlives_the_offer() {
            let dir = tempfile::tempdir().unwrap();
            let seen = dir.path().join("seen");
            let script = format!(
                r#"{READ}
                echo ready > "/proc/self/fd/$ready"
                head -c 1 "/proc/self/fd/$control" > {seen}.part
                echo " $(cut -d' ' -f4 /proc/$$/stat)" >> {seen}.part
                mv {seen}.part {seen}
                cat "/proc/self/fd/$control" > /dev/null
                echo released > {seen}.released"#,
                seen = seen.display()
            );
            let successor = offered(&script, Duration::from_secs(10)).unwrap();
            let pid = successor.pid;
            assert!(runs(pid), "the successor waits to be promoted");
            let pipe = successor.promote().unwrap();
            eventually("the successor read the promotion", || seen.exists());
            let said = std::fs::read_to_string(&seen).unwrap();
            let (byte, parent) = said.trim().split_once(' ').unwrap();
            assert_eq!(byte, "M");
            assert_ne!(
                parent.parse::<u32>().unwrap(),
                std::process::id(),
                "the successor is not this process's child"
            );
            let released = dir.path().join("seen.released");
            std::thread::sleep(Duration::from_millis(50));
            assert!(!released.exists(), "held while a copy of the pipe is open");
            drop(pipe);
            eventually("the pipe's end reached the successor", || released.exists());
        }

        #[test]
        fn a_successor_that_went_away_after_it_reported_ready_cannot_be_promoted() {
            let script = format!(r#"{READ}; echo ready > "/proc/self/fd/$ready""#);
            let successor = offered(&script, Duration::from_secs(10)).unwrap();
            let pid = successor.pid;
            eventually("the successor exited", || !runs(pid));
            // A child another test forked while the pipe was open holds a copy of its read end
            // until it runs its own program.
            eventually("nothing reads the pipe", || successor.unread());
            let gone = successor.promote().expect_err("nothing reads the pipe");
            assert_eq!(gone.kind(), io::ErrorKind::BrokenPipe, "{gone}");
        }

        #[test]
        fn a_successor_that_exits_before_it_is_ready_fails_the_offer() {
            let error = offered("exit 3", Duration::from_secs(10)).err().unwrap();
            assert_eq!(error, "it exited before it was ready");
        }

        #[test]
        fn a_successor_that_says_why_it_failed_fails_the_offer_with_its_reason() {
            let script =
                format!(r#"{READ}; echo 'failed /sites/0: broken' > "/proc/self/fd/$ready""#);
            let error = offered(&script, Duration::from_secs(10)).err().unwrap();
            assert_eq!(error, "/sites/0: broken");
        }

        #[test]
        fn a_successor_that_is_never_ready_is_killed_when_patience_runs_out() {
            let dir = tempfile::tempdir().unwrap();
            let pid_file = dir.path().join("pid");
            let script = format!("echo $$ > {}; exec sleep 600", pid_file.display());
            let started = std::time::Instant::now();
            let error = offered(&script, Duration::from_millis(300)).err().unwrap();
            assert_eq!(error, "not ready after 0 s");
            assert!(started.elapsed() < Duration::from_secs(5));
            let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            eventually("the successor is killed", || !runs(pid));
        }

        #[test]
        fn a_file_that_cannot_be_run_fails_the_offer() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("upstreamer");
            std::fs::write(&path, b"not a program").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let launch = Launch {
                running: FileId::of(&path).unwrap(),
                path,
                args: Vec::new(),
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let offer = offer(
                &launch,
                Vec::new(),
                None,
                None,
                None,
                0,
                Duration::from_secs(10),
            );
            let error = runtime.block_on(offer).err().unwrap();
            assert!(error.starts_with("cannot start it: "), "{error}");
        }

        #[test]
        fn another_file_at_the_start_path_is_a_replacement_and_a_missing_one_is_not() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("upstreamer");
            std::fs::write(&path, b"one").unwrap();
            let launch = Launch {
                running: FileId::of(&path).unwrap(),
                path: path.clone(),
                args: Vec::new(),
            };
            assert!(!launch.replaced(), "the file it runs");
            std::fs::write(&path, b"rewritten in place").unwrap();
            assert!(!launch.replaced(), "the same file with other content");

            let link = dir.path().join("current");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            let through_link = Launch {
                path: link.clone(),
                ..launch.clone()
            };
            assert!(!through_link.replaced(), "a link to the file it runs");

            let next = dir.path().join("next");
            std::fs::write(&next, b"two").unwrap();
            std::fs::remove_file(&link).unwrap();
            assert!(!through_link.replaced(), "no file at the path");
            std::os::unix::fs::symlink(&next, &link).unwrap();
            assert!(through_link.replaced(), "the link names another file");

            std::fs::rename(&next, &path).unwrap();
            assert!(launch.replaced(), "another file renamed over the path");
        }
    }
}
