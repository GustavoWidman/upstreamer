//! Kernel TLS: the records of an established server connection sealed and opened by the
//! kernel (Linux `tls` module), so the socket carries plaintext to and from this process.
//!
//! Why: the kernel encrypts from the pages it is handed and decrypts into the reader's
//! buffer, so a body spliced from an origin's socket ([`crate::proxy::relay`]) or sent from a
//! file never passes through this process, and a body read from a client is decrypted where
//! it is read, not copied and then opened.
//!
//! Supported: TLS 1.3 and 1.2 with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, every suite
//! the server offers.
//!
//! Sequence: a connection that is quiescent (no record buffered either way, none being
//! filled, no key update owed) hands its session's keys and sequence numbers to the kernel:
//! setsockopt TCP_ULP "tls", then TLS_TX, then TLS_RX. The user-space session is dropped; only
//! the TLS 1.3 traffic secrets stay, for key updates.
//!
//! Records other than application data surface to a read as an error (EIO), and are then
//! received with their type as a control message: close_notify ends the stream, a TLS 1.3
//! KeyUpdate moves the kernel to the next key of that direction (and of ours when the peer
//! asks), every other alert or handshake message fails the connection. A kernel that cannot
//! take a new key (before Linux 6.14) fails the setsockopt, which ends the connection.
//!
//! Failure before TLS_TX is set leaves the connection to the user-space record layer: nothing
//! changed on it. A kernel without the module, or one that refuses the ULP, stops offload for
//! the rest of the process.

use super::record::Material;
use super::schedule::{Hash, Secret};
use crate::net::Socket;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

/// What user space keeps of a connection whose records are the kernel's.
pub(crate) struct Kernel {
    /// The suite's IANA code.
    suite: u16,
    /// TLS 1.3: the traffic secrets in use, for key updates. `None` on TLS 1.2, which has
    /// none.
    rekey: Option<Box<Rekey>>,
    /// The peer's close_notify was received: reads report the end of the stream.
    peer_closed: bool,
    /// Our close_notify was sent: nothing more is written.
    closed: bool,
}

struct Rekey {
    hash: Hash,
    cipher: Cipher,
    /// The secret our records are sealed under.
    seal: Secret,
    /// The secret the peer's records are opened under.
    open: Secret,
}

/// The kernel's cipher of a suite, and the key length it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Cipher {
    fn key_len(self) -> usize {
        match self {
            Cipher::Aes128Gcm => 16,
            Cipher::Aes256Gcm | Cipher::ChaCha20Poly1305 => 32,
        }
    }
}

/// How a suite's records are protected: its version, cipher and, for TLS 1.3, the hash of its
/// key schedule. `None` for a suite the server does not offer.
fn suite(iana: u16) -> Option<(Version, Cipher, Option<Hash>)> {
    use Cipher::*;
    Some(match iana {
        0x1301 => (Version::Tls13, Aes128Gcm, Some(Hash::Sha256)),
        0x1302 => (Version::Tls13, Aes256Gcm, Some(Hash::Sha384)),
        0x1303 => (Version::Tls13, ChaCha20Poly1305, Some(Hash::Sha256)),
        0xc02b | 0xc02f => (Version::Tls12, Aes128Gcm, None),
        0xc02c | 0xc030 => (Version::Tls12, Aes256Gcm, None),
        0xcca8 | 0xcca9 => (Version::Tls12, ChaCha20Poly1305, None),
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Version {
    Tls12,
    Tls13,
}

/// Why a connection stays on the user-space record layer.
#[derive(Debug)]
pub(crate) enum OffloadError {
    /// No kernel TLS here: another OS, no `tls` module, or it was refused once already.
    Unsupported,
    /// Records are buffered or being filled, or a key update is owed: not at a record
    /// boundary both ways.
    Pending,
    /// A suite the kernel is not given.
    Cipher,
    /// The kernel took the sealing keys and refused the opening keys: the connection can go
    /// on neither way and must close.
    Broken(io::Error),
}

/// Set once the kernel refused the ULP or a cipher it should know: offload is not tried
/// again in this process.
static REFUSED: AtomicBool = AtomicBool::new(false);
/// The first refusal is logged, the rest are not.
static LOGGED: AtomicBool = AtomicBool::new(false);

/// Whether offload is worth trying in this process.
pub(crate) fn available() -> bool {
    cfg!(target_os = "linux") && !REFUSED.load(Ordering::Relaxed)
}

fn refuse(why: &str, e: &io::Error) {
    REFUSED.store(true, Ordering::Relaxed);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        crate::log::warning!("kernel TLS unavailable ({why}: {e}); TLS stays in user space");
    }
}

/// One direction's key, as the kernel takes it.
struct Keys {
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl Drop for Keys {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
        self.iv.zeroize();
    }
}

/// What the kernel is given for a session: its version and cipher, the sealing keys, the
/// opening keys, and what is kept for key updates.
type KernelKeys = (Version, Cipher, Keys, Keys, Option<Box<Rekey>>);

/// The kernel's state for `session`, both directions.
fn keys(session: &super::record::State) -> Result<KernelKeys, OffloadError> {
    let (version, cipher, hash) = suite(session.suite).ok_or(OffloadError::Cipher)?;
    let key_len = cipher.key_len();
    let direction = |direction: &super::record::Direction| -> Result<Keys, OffloadError> {
        let material = direction.material.as_bytes();
        let mut keys = Keys {
            key: [0; 32],
            iv: [0; 12],
            seq: direction.seq,
        };
        match hash {
            Some(hash) => {
                let secret = Secret::new(material)
                    .filter(|secret| secret.fits(hash))
                    .ok_or(OffloadError::Cipher)?;
                secret.key(hash, &mut keys.key[..key_len]);
                keys.iv = secret.iv(hash);
            }
            None => {
                if material.len() != key_len + 12 {
                    return Err(OffloadError::Cipher);
                }
                keys.key[..key_len].copy_from_slice(&material[..key_len]);
                keys.iv.copy_from_slice(&material[key_len..]);
            }
        }
        Ok(keys)
    };
    let (seal, open) = (direction(&session.seal)?, direction(&session.open)?);
    let rekey = match hash {
        Some(hash) => {
            let secret = |direction: &super::record::Direction| {
                Secret::new(direction.material.as_bytes()).ok_or(OffloadError::Cipher)
            };
            Some(Box::new(Rekey {
                hash,
                cipher,
                seal: secret(&session.seal)?,
                open: secret(&session.open)?,
            }))
        }
        None => None,
    };
    Ok((version, cipher, seal, open, rekey))
}

/// Hands the records of `sock` to the kernel, with the keys and sequence numbers of
/// `session`, which must describe the connection at a record boundary both ways: nothing
/// received and not opened, nothing sealed and not written.
pub(crate) fn offload(
    sock: &Socket,
    session: &super::record::State,
) -> Result<Kernel, OffloadError> {
    if !available() {
        return Err(OffloadError::Unsupported);
    }
    if session.owe_key_update {
        return Err(OffloadError::Pending);
    }
    let (version, cipher, seal, open, rekey) = keys(session)?;
    sys::offload(sock, version, cipher, &seal, &open)?;
    Ok(Kernel {
        suite: session.suite,
        rekey,
        peer_closed: false,
        closed: false,
    })
}

/// A kernel TLS connection's user-space part as plain data, for another process that takes
/// its socket: the kernel's keys, sequence numbers and records in flight stay with the socket.
#[derive(Clone)]
pub(crate) struct Handoff {
    /// The suite's IANA code.
    pub suite: u16,
    /// TLS 1.3: the traffic secrets in use, ours then the peer's. `None` on TLS 1.2.
    pub secrets: Option<[Material; 2]>,
}

impl std::fmt::Debug for Handoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handoff")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl Handoff {
    /// Whether a suite's handoff carries traffic secrets: TLS 1.3's do.
    pub fn has_secrets(suite: u16) -> bool {
        suite >> 8 == 0x13
    }

    /// The suite's protection and what is kept for key updates. An error for a suite the
    /// kernel is not given, or secrets that are not of its hash.
    fn check(&self) -> Result<(Version, Cipher, Option<Box<Rekey>>), &'static str> {
        let (version, cipher, hash) = suite(self.suite).ok_or("an unknown suite")?;
        let rekey = match (hash, &self.secrets) {
            (None, None) => None,
            (Some(hash), Some([seal, open])) => {
                let secret = |material: &Material| {
                    Secret::new(material.as_bytes())
                        .filter(|secret| secret.fits(hash))
                        .ok_or("a traffic secret of another hash")
                };
                Some(Box::new(Rekey {
                    hash,
                    cipher,
                    seal: secret(seal)?,
                    open: secret(open)?,
                }))
            }
            _ => return Err("traffic secrets that do not fit its version"),
        };
        Ok((version, cipher, rekey))
    }
}

impl Kernel {
    /// The connection's user-space part, for another process to go on with on the same
    /// socket. `None` for a connection that is ending.
    pub fn export(&self) -> Option<Handoff> {
        if self.peer_closed || self.closed {
            return None;
        }
        let secrets = self.rekey.as_ref().map(|rekey| {
            [&rekey.seal, &rekey.open]
                .map(|secret| Material::new(secret.as_bytes()).expect("a secret fits"))
        });
        Some(Handoff {
            suite: self.suite,
            secrets,
        })
    }

    /// The user-space part `handoff` describes, of `sock`, which must carry kernel TLS of the
    /// same version and cipher both ways. The reason it is refused names no secret.
    pub fn import(sock: &Socket, handoff: &Handoff) -> Result<Kernel, String> {
        let (version, cipher, rekey) = handoff.check()?;
        sys::attached(sock, version, cipher).map_err(|e| format!("its kernel TLS: {e}"))?;
        Ok(Kernel {
            suite: handoff.suite,
            rekey,
            peer_closed: false,
            closed: false,
        })
    }
}

#[cfg(any(test, feature = "internals"))]
/// Fuzz entry point; not part of the API.
pub fn check_handoff(handoff: &Handoff) -> bool {
    handoff.check().is_ok()
}

/// What a read of a kernel TLS socket found that is not application data.
enum Control {
    /// A record to skip: a key update handled, an ignorable alert.
    Skip,
    /// close_notify: the end of the stream.
    Closed,
}

/// The TLS record content types and messages user space handles (RFC 8446 5.1, 4.6.3, 6).
const ALERT: u8 = 21;
const APPLICATION_DATA: u8 = 23;
const HANDSHAKE: u8 = 22;
const KEY_UPDATE: u8 = 24;
const CLOSE_NOTIFY: u8 = 0;
const USER_CANCELED: u8 = 90;
const WARNING: u8 = 1;

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

impl Kernel {
    /// Whether reads report the end of the stream without reading.
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// Takes the record a read stopped at because it is not application data. `Ok(true)`
    /// when reads go on, `Ok(false)` at the end of the stream. `WouldBlock` when it has not
    /// arrived whole.
    pub fn take_control(&mut self, sock: &Socket) -> io::Result<bool> {
        let mut payload = [0u8; 16];
        let (typ, n) = sys::recv_control(sock, &mut payload)?;
        match self.control(sock, typ, &payload[..n])? {
            Control::Skip => Ok(true),
            Control::Closed => {
                self.peer_closed = true;
                Ok(false)
            }
        }
    }

    fn control(&mut self, sock: &Socket, typ: u8, payload: &[u8]) -> io::Result<Control> {
        let tls13 = self.rekey.is_some();
        match (typ, payload) {
            (ALERT, &[_, CLOSE_NOTIFY]) => Ok(Control::Closed),
            (ALERT, &[_, USER_CANCELED]) => Ok(Control::Skip),
            // TLS 1.2 warnings are not fatal; TLS 1.3 makes every other alert fatal.
            (ALERT, &[WARNING, _]) if !tls13 => Ok(Control::Skip),
            (ALERT, _) => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the peer sent a fatal alert",
            )),
            (HANDSHAKE, &[KEY_UPDATE, 0, 0, 1, request]) if tls13 && request <= 1 => {
                self.key_update(sock, request == 1)?;
                Ok(Control::Skip)
            }
            (HANDSHAKE, _) => Err(invalid("a handshake message after the handshake")),
            _ => Err(invalid("a record of an unknown content type")),
        }
    }

    /// The peer moved to its next key (RFC 8446 4.6.3): so do the kernel's opening keys. When
    /// the peer asks, our KeyUpdate goes out under the old sealing key and the kernel moves
    /// to the next one.
    fn key_update(&mut self, sock: &Socket, requested: bool) -> io::Result<()> {
        let rekey = self.rekey.as_mut().expect("checked: TLS 1.3");
        rekey.open = rekey.open.next(rekey.hash);
        sys::set_keys(
            sock,
            sys::Direction::Rx,
            Version::Tls13,
            rekey.cipher,
            &derive(rekey.hash, rekey.cipher, &rekey.open),
        )?;
        if requested && !self.closed {
            let message = [KEY_UPDATE, 0, 0, 1, 0];
            if sys::send_control(sock, HANDSHAKE, &message)? != message.len() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            rekey.seal = rekey.seal.next(rekey.hash);
            sys::set_keys(
                sock,
                sys::Direction::Tx,
                Version::Tls13,
                rekey.cipher,
                &derive(rekey.hash, rekey.cipher, &rekey.seal),
            )?;
        }
        Ok(())
    }

    /// Ends the record the kernel holds open after a send that said more follows, and has it
    /// sent: a zero-length send that names the record type closes the open record first.
    pub fn flush(&mut self, sock: &Socket) -> io::Result<()> {
        sys::send_control(sock, APPLICATION_DATA, &[]).map(drop)
    }

    /// Sends close_notify once, in one attempt that never waits: a peer that stopped reading
    /// must not hold the connection open.
    pub fn close_notify(&mut self, sock: &Socket) {
        if !self.closed {
            self.closed = true;
            let _ = sys::send_control(sock, ALERT, &[WARNING, CLOSE_NOTIFY]);
        }
    }
}

/// The keys of a TLS 1.3 traffic secret, before its first record.
fn derive(hash: Hash, cipher: Cipher, secret: &Secret) -> Keys {
    let mut keys = Keys {
        key: [0; 32],
        iv: secret.iv(hash),
        seq: 0,
    };
    secret.key(hash, &mut keys.key[..cipher.key_len()]);
    keys
}

#[cfg(target_os = "linux")]
mod sys {
    use super::{Cipher, Keys, OffloadError, Version, refuse};
    use crate::net::Socket;
    use std::io;
    use std::os::fd::AsRawFd;

    const TCP_ULP: libc::c_int = 31;
    const SOL_TLS: libc::c_int = 282;
    const TLS_TX: libc::c_int = 1;
    const TLS_RX: libc::c_int = 2;
    const TLS_RX_EXPECT_NO_PAD: libc::c_int = 4;
    const TLS_SET_RECORD_TYPE: libc::c_int = 1;
    const TLS_GET_RECORD_TYPE: libc::c_int = 2;
    const TLS_1_2_VERSION: u16 = 0x0303;
    const TLS_1_3_VERSION: u16 = 0x0304;
    const TLS_CIPHER_AES_GCM_128: u16 = 51;
    const TLS_CIPHER_AES_GCM_256: u16 = 52;
    const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

    #[derive(Clone, Copy)]
    pub(super) enum Direction {
        Tx,
        Rx,
    }

    /// `struct tls_crypto_info`, the first four bytes of every crypto info: the version and
    /// the cipher.
    fn header(version: Version, cipher: Cipher) -> [u8; 4] {
        let version = match version {
            Version::Tls12 => TLS_1_2_VERSION,
            Version::Tls13 => TLS_1_3_VERSION,
        };
        let code = match cipher {
            Cipher::Aes128Gcm => TLS_CIPHER_AES_GCM_128,
            Cipher::Aes256Gcm => TLS_CIPHER_AES_GCM_256,
            Cipher::ChaCha20Poly1305 => TLS_CIPHER_CHACHA20_POLY1305,
        };
        let mut header = [0u8; 4];
        header[..2].copy_from_slice(&version.to_ne_bytes());
        header[2..].copy_from_slice(&code.to_ne_bytes());
        header
    }

    /// `struct tls12_crypto_info_*` of `cipher`: the version and cipher, then the explicit
    /// IV, the key, the salt and the record sequence number, as `include/uapi/linux/tls.h`
    /// lays them out. 56 bytes is the largest of them.
    fn crypto_info(version: Version, cipher: Cipher, keys: &Keys, tx: bool) -> ([u8; 56], usize) {
        let mut info = [0u8; 56];
        info[..4].copy_from_slice(&header(version, cipher));
        let key_len = cipher.key_len();
        let seq = keys.seq.to_be_bytes();
        let len = match cipher {
            Cipher::Aes128Gcm | Cipher::Aes256Gcm => {
                // iv[8], key, salt[4], rec_seq[8]. The salt is the IV's first four bytes; the
                // kernel forms each nonce from it and the eight bytes after.
                let explicit = match (version == Version::Tls12, tx) {
                    (true, true) => tls12_explicit(&keys.iv, keys.seq),
                    _ => keys.iv[4..].try_into().expect("eight bytes"),
                };
                info[4..12].copy_from_slice(&explicit);
                info[12..12 + key_len].copy_from_slice(&keys.key[..key_len]);
                let at = 12 + key_len;
                info[at..at + 4].copy_from_slice(&keys.iv[..4]);
                info[at + 4..at + 12].copy_from_slice(&seq);
                at + 12
            }
            Cipher::ChaCha20Poly1305 => {
                // iv[12], key[32], no salt, rec_seq[8].
                info[4..16].copy_from_slice(&keys.iv);
                info[16..48].copy_from_slice(&keys.key);
                info[48..56].copy_from_slice(&seq);
                56
            }
        };
        (info, len)
    }

    /// The first explicit nonce the kernel sends on a TLS 1.2 GCM connection, which then
    /// counts up by one a record. The user-space record layer sent the IV's last eight bytes
    /// XOR the sequence number for each record before `seq`: values that differ from those
    /// bytes only in the bits below `seq`'s highest. The kernel starts just past that block,
    /// so it would wrap around to it only after 2^64 less the block's size records: no nonce
    /// is used twice under the key.
    fn tls12_explicit(iv: &[u8; 12], seq: u64) -> [u8; 8] {
        let base = u64::from_be_bytes(iv[4..].try_into().expect("eight bytes"));
        let bits = 64 - seq.saturating_sub(1).leading_zeros();
        let low = if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        (base | low).wrapping_add(1).to_be_bytes()
    }

    fn setsockopt(
        sock: &Socket,
        level: libc::c_int,
        name: libc::c_int,
        value: &[u8],
    ) -> io::Result<()> {
        // SAFETY: `value` is valid for its length; the kernel copies it.
        let r = unsafe {
            libc::setsockopt(
                sock.fd().as_raw_fd(),
                level,
                name,
                value.as_ptr().cast(),
                value.len() as libc::socklen_t,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn set_keys(
        sock: &Socket,
        direction: Direction,
        version: Version,
        cipher: Cipher,
        keys: &Keys,
    ) -> io::Result<()> {
        let tx = matches!(direction, Direction::Tx);
        let (mut info, len) = crypto_info(version, cipher, keys, tx);
        let set = setsockopt(
            sock,
            SOL_TLS,
            if tx { TLS_TX } else { TLS_RX },
            &info[..len],
        );
        use zeroize::Zeroize;
        info.zeroize();
        set
    }

    pub(super) fn offload(
        sock: &Socket,
        version: Version,
        cipher: Cipher,
        seal: &Keys,
        open: &Keys,
    ) -> Result<(), OffloadError> {
        match setsockopt(sock, libc::IPPROTO_TCP, TCP_ULP, b"tls") {
            Ok(()) => {}
            // Installed by an earlier attempt that failed later on: still unused.
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOPROTOOPT)) => {
                refuse("no tls module", &e);
                return Err(OffloadError::Unsupported);
            }
            // The connection is closing, or another failure of this socket alone.
            Err(_) => return Err(OffloadError::Pending),
        }
        if let Err(e) = set_keys(sock, Direction::Tx, version, cipher, seal) {
            if matches!(
                e.raw_os_error(),
                Some(libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
            ) {
                refuse("the kernel refused the sealing keys", &e);
                return Err(OffloadError::Unsupported);
            }
            return Err(OffloadError::Pending);
        }
        set_keys(sock, Direction::Rx, version, cipher, open).map_err(OffloadError::Broken)?;
        if version == Version::Tls13 {
            // Decrypt straight into the reader's buffer, trusting the peer not to pad its
            // records; the kernel checks and decrypts again the record of a peer that does.
            let _ = setsockopt(sock, SOL_TLS, TLS_RX_EXPECT_NO_PAD, &1u32.to_ne_bytes());
        }
        Ok(())
    }

    /// Receives the record a read stopped at, without waiting: its content type and its
    /// first bytes, up to `payload`'s length (a record longer than that is never one user
    /// space accepts).
    pub(super) fn recv_control(sock: &Socket, payload: &mut [u8]) -> io::Result<(u8, usize)> {
        // SAFETY: CMSG_SPACE is a pure computation.
        const SPACE: usize = unsafe { libc::CMSG_SPACE(1) } as usize;
        let mut control = [0u64; SPACE.div_ceil(8)];
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        // SAFETY: an all-zero msghdr is valid; the pointers set below outlive the call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = SPACE as _;
        // SAFETY: `msg` describes valid buffers.
        let n = unsafe { libc::recvmsg(sock.fd().as_raw_fd(), &raw mut msg, libc::MSG_DONTWAIT) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `msg` was filled by recvmsg; the header it points at lies in `control`.
        let header = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        if header.is_null() {
            return Err(super::invalid("a TLS record without its type"));
        }
        // SAFETY: a non-null header from CMSG_FIRSTHDR is within `control`.
        let (level, typ) = unsafe { ((*header).cmsg_level, (*header).cmsg_type) };
        if level != SOL_TLS || typ != TLS_GET_RECORD_TYPE {
            return Err(super::invalid("a TLS record without its type"));
        }
        // SAFETY: TLS_GET_RECORD_TYPE carries one byte.
        let record = unsafe { *libc::CMSG_DATA(header) };
        Ok((record, n as usize))
    }

    /// Sends `payload` as one record of content type `typ`, without waiting. Returns the bytes
    /// the kernel took.
    pub(super) fn send_control(sock: &Socket, typ: u8, payload: &[u8]) -> io::Result<usize> {
        // SAFETY: CMSG_SPACE is a pure computation.
        const SPACE: usize = unsafe { libc::CMSG_SPACE(1) } as usize;
        let mut control = [0u64; SPACE.div_ceil(8)];
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        // SAFETY: an all-zero msghdr is valid; the pointers set below outlive the call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = SPACE as _;
        // SAFETY: `control` has room for one header with one byte of data.
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&raw const msg);
            (*header).cmsg_level = SOL_TLS;
            (*header).cmsg_type = TLS_SET_RECORD_TYPE;
            (*header).cmsg_len = libc::CMSG_LEN(1) as _;
            *libc::CMSG_DATA(header) = typ;
        }
        // SAFETY: `msg` describes valid buffers.
        let n = unsafe {
            libc::sendmsg(
                sock.fd().as_raw_fd(),
                &raw const msg,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    /// Whether `sock` carries kernel TLS of `version` and `cipher` both ways. Asks for the
    /// crypto info's first four bytes only, its version and cipher: no key leaves the kernel.
    pub(super) fn attached(sock: &Socket, version: Version, cipher: Cipher) -> io::Result<()> {
        let want = header(version, cipher);
        for direction in [TLS_TX, TLS_RX] {
            let mut info = [0u8; 4];
            let mut len = info.len() as libc::socklen_t;
            // SAFETY: `info` is valid for `len` bytes, which the kernel writes at most.
            let r = unsafe {
                libc::getsockopt(
                    sock.fd().as_raw_fd(),
                    SOL_TLS,
                    direction,
                    info.as_mut_ptr().cast(),
                    &raw mut len,
                )
            };
            if r != 0 {
                return Err(io::Error::last_os_error());
            }
            if info != want || len as usize != info.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "another version or cipher",
                ));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn tls12_explicit_for_test(iv: &[u8; 12], seq: u64) -> [u8; 8] {
        tls12_explicit(iv, seq)
    }
}

#[cfg(not(target_os = "linux"))]
mod sys {
    use super::{Cipher, Keys, OffloadError, Version};
    use crate::net::Socket;
    use std::io;

    #[derive(Clone, Copy)]
    pub(super) enum Direction {
        Tx,
        Rx,
    }

    pub(super) fn set_keys(
        _: &Socket,
        _: Direction,
        _: Version,
        _: Cipher,
        _: &Keys,
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn offload(
        _: &Socket,
        _: Version,
        _: Cipher,
        _: &Keys,
        _: &Keys,
    ) -> Result<(), OffloadError> {
        Err(OffloadError::Unsupported)
    }

    pub(super) fn attached(_: &Socket, _: Version, _: Cipher) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn recv_control(_: &Socket, _: &mut [u8]) -> io::Result<(u8, usize)> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(super) fn send_control(_: &Socket, _: u8, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::sys::tls12_explicit_for_test as explicit;

    /// The kernel's TLS 1.2 GCM nonces count up from past every nonce the user-space record
    /// layer sent before them: its IV's last eight bytes XOR each earlier sequence number.
    #[test]
    fn tls12_explicit_nonces_start_past_those_already_sent() {
        for base in [0u64, 1, 0x1234_5678_9abc_def0, u64::MAX - 3, u64::MAX] {
            let mut iv = [0u8; 12];
            iv[4..].copy_from_slice(&base.to_be_bytes());
            for seq in [0u64, 1, 2, 3, 7, 8, 1000, 1 << 40] {
                let start = u64::from_be_bytes(explicit(&iv, seq));
                for sent in (0..seq.min(5000)).chain(seq.saturating_sub(5000)..seq) {
                    let used = base ^ sent;
                    // The kernel sends start, start + 1, ...: `used` is reached only after
                    // wrapping all the way around.
                    let steps = used.wrapping_sub(start);
                    assert!(
                        steps > u64::MAX - (1 << 41),
                        "base {base:#x} seq {seq} sent {sent}"
                    );
                }
            }
        }
    }
}
