//! The record layer of an established TLS connection, in the caller's buffers.
//!
//! rustls runs the handshake. `dangerous_into_kernel_connection` then hands over the traffic keys
//! and sequence numbers, the same hand-over kernel TLS uses, and records are sealed and opened in
//! place with ring, whose AES-GCM uses VAES and VPCLMULQDQ on 256-bit registers where the CPU
//! has them (aws-lc, under rustls, has a wide AES-GCM only for AVX-512). rustls copies every record into a `Vec` of its own on both paths; this
//! layer allocates nothing per record, and a write gathers any number of slices into full-size
//! records. Nothing of rustls outlives the handshake: a TLS 1.3 connection holds its two traffic
//! secrets and derives the keys of a key update itself ([`super::schedule`]), in both
//! directions, so everything a connection is made of is plain data.
//!
//! Record formats: RFC 8446 5.2 (TLS 1.3), RFC 5288 (TLS 1.2 AES-GCM), RFC 7905 (TLS 1.2
//! ChaCha20-Poly1305).

use super::schedule::{Hash, MAX_SECRET, Secret, Secrets};
use bytes::BytesMut;
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce,
    UnboundKey,
};
use rustls::{
    AlertDescription, CipherSuite, ConnectionTrafficSecrets, Error, ExtractedSecrets,
    InvalidMessage, PeerMisbehaved, SupportedCipherSuite,
};
use std::cell::RefCell;
use std::io::IoSlice;
use std::mem::{ManuallyDrop, MaybeUninit};
use std::ops::Range;
use zeroize::Zeroize;

const HEADER: usize = 5;
const TAG: usize = 16;
pub(crate) const MAX_PLAINTEXT: usize = 1 << 14;
/// The largest record a peer may send (RFC 5246 6.2.3 allows TLS 1.2 2048 bytes of expansion;
/// TLS 1.3 allows 256, checked per record).
pub(crate) const MAX_RECORD: usize = HEADER + MAX_PLAINTEXT + 2048;

const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const KEY_UPDATE: u8 = 24;
const CLOSE_NOTIFY: u8 = 0;
const USER_CANCELED: u8 = 90;
const WARNING: u8 = 1;
const FATAL: u8 = 2;
/// Records in a row that carry no data (empty records, key updates, ignorable alerts) before
/// the peer counts as misbehaving, as rustls counts them during its own record processing.
const MAX_QUIET_RECORDS: u8 = 32;
const LEGACY_VERSION: [u8; 2] = [3, 3];
/// A sequence number no connection reaches. A session is not continued from a higher one: the
/// counters must never wrap (RFC 8446 5.3).
const MAX_SEQ: u64 = 1 << 62;

/// The length of the record at the front of `buf`, once all of it has arrived.
pub(crate) fn record_len(buf: &[u8]) -> Result<Option<usize>, Error> {
    let Some(header) = buf.get(..HEADER) else {
        return Ok(None);
    };
    let len = HEADER + usize::from(u16::from_be_bytes([header[3], header[4]]));
    if len > MAX_RECORD {
        return Err(Error::PeerSentOversizedRecord);
    }
    Ok((buf.len() >= len).then_some(len))
}

/// How records of the negotiated version and cipher are laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    /// Outer type application_data; the real type is the last non-zero plaintext byte; the
    /// header is the additional data.
    Tls13,
    /// An 8-byte explicit nonce after the header; additional data is seq, type, version, length.
    Tls12Gcm,
    /// No explicit nonce; additional data as for GCM.
    Tls12ChaCha,
}

impl Framing {
    /// Bytes one record adds to its plaintext.
    fn overhead(self) -> usize {
        self.prefix() + self.suffix()
    }
    /// Bytes before the plaintext: the header, and TLS 1.2 GCM's explicit nonce.
    fn prefix(self) -> usize {
        match self {
            Framing::Tls12Gcm => HEADER + 8,
            Framing::Tls13 | Framing::Tls12ChaCha => HEADER,
        }
    }
    /// Bytes after the plaintext: TLS 1.3's content type, and the tag.
    fn suffix(self) -> usize {
        match self {
            Framing::Tls13 => 1 + TAG,
            Framing::Tls12Gcm | Framing::Tls12ChaCha => TAG,
        }
    }
}

/// The AEAD of a cipher suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Cipher {
    fn algorithm(self) -> &'static Algorithm {
        match self {
            Cipher::Aes128Gcm => &AES_128_GCM,
            Cipher::Aes256Gcm => &AES_256_GCM,
            Cipher::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

/// How `suite` frames its records, its AEAD, and the hash of its key schedule.
fn layout(suite: SupportedCipherSuite) -> Result<(Framing, Cipher, Hash), Error> {
    use Cipher::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
    use CipherSuite as S;
    Ok(match suite.suite() {
        S::TLS13_AES_128_GCM_SHA256 => (Framing::Tls13, Aes128Gcm, Hash::Sha256),
        S::TLS13_AES_256_GCM_SHA384 => (Framing::Tls13, Aes256Gcm, Hash::Sha384),
        S::TLS13_CHACHA20_POLY1305_SHA256 => (Framing::Tls13, ChaCha20Poly1305, Hash::Sha256),
        S::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 | S::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => {
            (Framing::Tls12Gcm, Aes128Gcm, Hash::Sha256)
        }
        S::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 | S::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => {
            (Framing::Tls12Gcm, Aes256Gcm, Hash::Sha384)
        }
        S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        | S::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
            (Framing::Tls12ChaCha, ChaCha20Poly1305, Hash::Sha256)
        }
        _ => {
            return Err(Error::General(
                "cipher without a userspace record layer".into(),
            ));
        }
    })
}

/// Records one key of `suite` may protect: its confidentiality limit.
fn seal_limit(suite: SupportedCipherSuite) -> u64 {
    match suite {
        SupportedCipherSuite::Tls13(suite) => suite.common.confidentiality_limit,
        SupportedCipherSuite::Tls12(suite) => suite.common.confidentiality_limit,
    }
}

/// One direction's AEAD key, IV and record sequence number, as they are made. A session keeps
/// the key in its [`Expanded`] block and the rest as a [`Counter`].
struct Keys {
    aead: LessSafeKey,
    iv: [u8; NONCE_LEN],
    seq: u64,
}

impl Keys {
    fn new(cipher: Cipher, key: &[u8], iv: &[u8], seq: u64) -> Result<Keys, Error> {
        let unbound = UnboundKey::new(cipher.algorithm(), key).map_err(|_| Error::EncryptError)?;
        Ok(Keys {
            aead: LessSafeKey::new(unbound),
            iv: iv.try_into().map_err(|_| Error::EncryptError)?,
            seq,
        })
    }

    /// The keys rustls extracted for one direction.
    fn extracted(
        cipher: Cipher,
        (seq, secrets): &(u64, ConnectionTrafficSecrets),
    ) -> Result<Keys, Error> {
        let (key, iv) = raw(cipher, secrets)?;
        Keys::new(cipher, key, iv, *seq)
    }

    /// The TLS 1.2 keys of `material`: the key, then the IV.
    fn kept(cipher: Cipher, material: &Material, seq: u64) -> Result<Keys, Error> {
        let material = material.as_bytes();
        let key_len = cipher.algorithm().key_len();
        if material.len() != key_len + NONCE_LEN {
            return Err(unusable("no key and IV of the cipher suite"));
        }
        let (key, iv) = material.split_at(key_len);
        Keys::new(cipher, key, iv, seq)
    }

    /// The TLS 1.3 keys `secret` gives (RFC 8446 7.3), before their first record.
    fn derived(cipher: Cipher, hash: Hash, secret: &Secret) -> Result<Keys, Error> {
        let mut key = [0u8; 32];
        let key = &mut key[..cipher.algorithm().key_len()];
        secret.key(hash, key);
        let keys = Keys::new(cipher, key, &secret.iv(hash), 0);
        key.zeroize();
        keys
    }

    /// The key, and the IV and sequence number a session counts with.
    fn split(self) -> (LessSafeKey, Counter) {
        let counter = Counter {
            iv: self.iv,
            seq: self.seq,
        };
        (self.aead, counter)
    }

    #[cfg(any(test, feature = "internals"))]
    fn nonce(&self) -> [u8; NONCE_LEN] {
        nonce(self.iv, self.seq)
    }
}

/// One direction's IV and the sequence number of its next record.
struct Counter {
    iv: [u8; NONCE_LEN],
    seq: u64,
}

impl Counter {
    fn nonce(&self) -> [u8; NONCE_LEN] {
        nonce(self.iv, self.seq)
    }
}

/// IV XOR the sequence number: the TLS 1.3 and ChaCha nonce, and for TLS 1.2 GCM the salt
/// followed by the explicit nonce rustls would send.
fn nonce(iv: [u8; NONCE_LEN], seq: u64) -> [u8; NONCE_LEN] {
    let mut nonce = iv;
    for (b, s) in nonce[NONCE_LEN - 8..].iter_mut().zip(seq.to_be_bytes()) {
        *b ^= s;
    }
    nonce
}

/// Both directions' expanded AEAD keys, about 1 KiB, in a heap block of their own: a session
/// with nothing in flight gives the block up ([`Session::rest`]) and keeps only what the keys
/// are made from.
///
/// ring's keys have no `Drop`, so nothing would clear their bytes. The block holds them as
/// `MaybeUninit`, initialised from [`Expanded::new`] to the drop, and the drop overwrites every
/// byte of it with zeroes ([`wipe`]) before the block goes back to the core's free list or the
/// allocator. A key replaced by a key update is wiped the same way first. Nothing reads a key
/// after its wipe.
struct Expanded(ManuallyDrop<Box<MaybeUninit<Pair>>>);

struct Pair {
    seal: LessSafeKey,
    open: LessSafeKey,
}

// Ending a key's life by overwriting its bytes, without running a drop, skips no clean-up.
const _: () = assert!(!std::mem::needs_drop::<LessSafeKey>());
// `wipe` writes a `Pair` and a key as whole words.
const _: () = assert!(
    align_of::<LessSafeKey>() >= 8
        && size_of::<LessSafeKey>().is_multiple_of(8)
        && size_of::<Pair>().is_multiple_of(8)
);

/// Overwrites every byte of `slot` with zeroes, padding included, as volatile writes of whole
/// words (`zeroize`): the compiler may neither elide them as dead stores nor move them past
/// the memory's free or reuse.
fn wipe<T>(slot: &mut MaybeUninit<T>) {
    // SAFETY: `T`'s alignment and size are multiples of 8 (asserted above for the types this
    // is called with), so the slot is that many whole, aligned words, and any bytes are valid
    // for `MaybeUninit`.
    let words = unsafe {
        std::slice::from_raw_parts_mut(
            slot.as_mut_ptr().cast::<MaybeUninit<u64>>(),
            size_of::<T>() / 8,
        )
    };
    words.zeroize();
}

/// The most wiped blocks a core keeps for later sessions: a wave of handshakes then takes no
/// allocation for its keys, and a wave of rests or closes frees the rest at once.
const SPARE_BLOCKS: usize = 256;

thread_local! {
    static BLOCKS: RefCell<crate::spare::Spare<Box<MaybeUninit<Pair>>>> =
        const { RefCell::new(crate::spare::Spare::new()) };
}

/// Frees the spare key blocks no session took since the last trim; returns how many.
pub(crate) fn trim_blocks() -> usize {
    BLOCKS
        .try_with(|blocks| blocks.borrow_mut().trim_with(drop))
        .unwrap_or(0)
}

impl Expanded {
    fn new(seal: LessSafeKey, open: LessSafeKey) -> Expanded {
        let spare = BLOCKS.try_with(|blocks| blocks.borrow_mut().pop());
        let mut block = spare
            .ok()
            .flatten()
            .unwrap_or_else(|| Box::new(MaybeUninit::uninit()));
        block.write(Pair { seal, open });
        Expanded(ManuallyDrop::new(block))
    }

    fn keys(&self) -> &Pair {
        // SAFETY: initialised in `new` and until the drop.
        unsafe { self.0.assume_init_ref() }
    }

    /// Replaces one direction's key, wiping the one it had first.
    fn replace(&mut self, sealing: bool, key: LessSafeKey) {
        // SAFETY: initialised in `new` and until the drop.
        let pair = unsafe { self.0.assume_init_mut() };
        let slot = match sealing {
            true => &mut pair.seal,
            false => &mut pair.open,
        };
        // SAFETY: `MaybeUninit<T>` has `T`'s layout, the old key needs no drop, and the slot
        // holds a valid key again once written below, before anything reads it.
        let slot = unsafe { &mut *std::ptr::from_mut(slot).cast::<MaybeUninit<LessSafeKey>>() };
        wipe(slot);
        slot.write(key);
    }
}

impl Drop for Expanded {
    fn drop(&mut self) {
        // SAFETY: taken once, here; `self.0` is not used again.
        let mut block = unsafe { ManuallyDrop::take(&mut self.0) };
        wipe(&mut block);
        let _ = BLOCKS.try_with(|blocks| {
            if let Ok(mut blocks) = blocks.try_borrow_mut()
                && blocks.len() < SPARE_BLOCKS
            {
                blocks.push(block);
            }
        });
    }
}

/// The key and IV rustls extracted for one direction, which must be `cipher`'s.
fn raw(cipher: Cipher, secrets: &ConnectionTrafficSecrets) -> Result<(&[u8], &[u8]), Error> {
    let (of, key, iv) = match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => (Cipher::Aes128Gcm, key.as_ref(), iv),
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => (Cipher::Aes256Gcm, key.as_ref(), iv),
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            (Cipher::ChaCha20Poly1305, key.as_ref(), iv)
        }
        _ => {
            return Err(Error::General(
                "cipher without a userspace record layer".into(),
            ));
        }
    };
    if of != cipher {
        return Err(Error::General("keys of another cipher suite".into()));
    }
    Ok((key, iv.as_ref()))
}

/// What the keys of a connection come from once the handshake is over.
enum Schedule {
    /// The traffic secret of each direction, which a key update replaces by its successor.
    Tls13 {
        hash: Hash,
        seal: Secret,
        open: Secret,
    },
    /// TLS 1.2 keeps the keys of its handshake: each direction's key, then its IV.
    Tls12 { seal: Material, open: Material },
}

/// One direction's key material as plain data: a TLS 1.3 traffic secret, or a TLS 1.2 key
/// followed by its IV. Zeroed when dropped, and never printed.
#[derive(Clone)]
pub(crate) struct Material {
    bytes: [u8; MAX_SECRET],
    len: u8,
}

impl Material {
    /// `None` when `bytes` is longer than the material of any suite.
    pub fn new(bytes: &[u8]) -> Option<Material> {
        Material::join(bytes, &[])
    }

    fn join(key: &[u8], iv: &[u8]) -> Option<Material> {
        let len = key.len() + iv.len();
        let mut material = Material {
            bytes: [0; MAX_SECRET],
            len: 0,
        };
        let bytes = material.bytes.get_mut(..len)?;
        bytes[..key.len()].copy_from_slice(key);
        bytes[key.len()..].copy_from_slice(iv);
        material.len = len as u8;
        Some(material)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl Drop for Material {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl std::fmt::Debug for Material {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Material").finish_non_exhaustive()
    }
}

/// One direction of a [`State`].
#[derive(Debug)]
pub(crate) struct Direction {
    /// The sequence number of the next record.
    pub seq: u64,
    pub material: Material,
}

/// A session as plain data: all that whoever holds the connection's socket needs to go on
/// sealing and opening its records. It holds the connection's keys.
#[derive(Debug)]
pub(crate) struct State {
    /// The cipher suite, by its IANA number.
    pub suite: u16,
    pub seal: Direction,
    pub open: Direction,
    pub owe_key_update: bool,
    pub quiet: u8,
}

fn unusable(what: &'static str) -> Error {
    Error::General(what.into())
}

/// The additional data of a TLS 1.2 record: its sequence number, and the type, version and
/// plaintext length of its header (RFC 5246 6.2.3.3), so none of them can change on the way.
fn tls12_aad(seq: u64, typ: u8, version: [u8; 2], len: usize) -> [u8; 13] {
    let mut aad = [0u8; 13];
    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8] = typ;
    aad[9..11].copy_from_slice(&version);
    aad[11..].copy_from_slice(&(len as u16).to_be_bytes());
    aad
}

/// What one opened record carried.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Opened {
    /// Application data, at this range of the record's bytes.
    Data(Range<usize>),
    /// Nothing for the caller: an empty record, a key update, an ignorable alert.
    Nothing,
    /// The peer's close_notify: no more data follows.
    Closed,
}

/// Both directions of an established connection.
pub(crate) struct Session {
    /// The cipher suite's IANA number.
    suite: u16,
    framing: Framing,
    cipher: Cipher,
    seal: Counter,
    open: Counter,
    /// The AEAD keys of both directions; `None` while the session rests ([`Session::rest`]).
    expanded: Option<Expanded>,
    schedule: Schedule,
    /// Records the sealing key may protect (the suite's confidentiality limit).
    seal_limit: u64,
    /// TLS 1.3: our key update goes out before our next record (the peer asked for one, or the
    /// sealing key reached its limit).
    owe_key_update: bool,
    /// Records opened in a row that carried no data.
    quiet: u8,
}

impl Session {
    /// The server's side of a connection that negotiated `suite`: the keys and sequence
    /// numbers rustls `extracted`, and for TLS 1.3 the `traffic` secrets those keys came from.
    pub fn new(
        extracted: ExtractedSecrets,
        suite: SupportedCipherSuite,
        traffic: Option<Secrets>,
    ) -> Result<Session, Error> {
        let (framing, cipher, hash) = layout(suite)?;
        let seal = Keys::extracted(cipher, &extracted.tx)?;
        let open = Keys::extracted(cipher, &extracted.rx)?;
        let schedule = match framing {
            Framing::Tls13 => {
                let Secrets { client, server } = traffic
                    .filter(|traffic| traffic.client.fits(hash) && traffic.server.fits(hash))
                    .ok_or_else(|| {
                        Error::General("no traffic secrets for the cipher suite".into())
                    })?;
                debug_assert!(
                    [(&server, &seal), (&client, &open)]
                        .iter()
                        .all(|(secret, keys)| {
                            Keys::derived(cipher, hash, secret).is_ok_and(|derived| {
                                derived.iv == keys.iv
                                    && derived.aead.algorithm() == keys.aead.algorithm()
                            })
                        }),
                    "the traffic secrets are those of this connection"
                );
                Schedule::Tls13 {
                    hash,
                    seal: server,
                    open: client,
                }
            }
            Framing::Tls12Gcm | Framing::Tls12ChaCha => {
                let kept = |(_, secrets): &(u64, ConnectionTrafficSecrets)| {
                    let (key, iv) = raw(cipher, secrets)?;
                    Material::join(key, iv).ok_or(Error::EncryptError)
                };
                Schedule::Tls12 {
                    seal: kept(&extracted.tx)?,
                    open: kept(&extracted.rx)?,
                }
            }
        };
        let ((seal_key, seal), (open_key, open)) = (seal.split(), open.split());
        Ok(Session {
            suite: u16::from(suite.suite()),
            framing,
            cipher,
            seal,
            open,
            expanded: Some(Expanded::new(seal_key, open_key)),
            schedule,
            seal_limit: seal_limit(suite),
            owe_key_update: false,
            quiet: 0,
        })
    }

    /// The session as plain data. A record begun with [`Session::begin`] and not finished is
    /// not part of it.
    pub fn export(&self) -> State {
        let material = |bytes: &[u8]| Material::new(bytes).expect("a secret is material");
        let (seal, open) = match &self.schedule {
            Schedule::Tls13 { seal, open, .. } => {
                (material(seal.as_bytes()), material(open.as_bytes()))
            }
            Schedule::Tls12 { seal, open } => (seal.clone(), open.clone()),
        };
        State {
            suite: self.suite,
            seal: Direction {
                seq: self.seal.seq,
                material: seal,
            },
            open: Direction {
                seq: self.open.seq,
                material: open,
            },
            owe_key_update: self.owe_key_update,
            quiet: self.quiet,
        }
    }

    /// The session `state` describes. An error when `state` is none a session of the server's
    /// cipher suites exports: a suite the server does not offer, material of another length, a
    /// counter out of range.
    pub fn import(state: &State) -> Result<Session, Error> {
        let suite = super::SERVER_CIPHER_SUITES
            .into_iter()
            .find(|suite| u16::from(suite.suite()) == state.suite)
            .ok_or_else(|| unusable("a cipher suite the server does not offer"))?;
        let (framing, cipher, hash) = layout(suite)?;
        if state.seal.seq >= MAX_SEQ || state.open.seq >= MAX_SEQ {
            return Err(unusable("a sequence number out of range"));
        }
        if state.quiet > MAX_QUIET_RECORDS {
            return Err(unusable("more quiet records than a session counts"));
        }
        let (seal, open, schedule) = match framing {
            Framing::Tls13 => {
                let secret = |direction: &Direction| {
                    Secret::new(direction.material.as_bytes())
                        .filter(|secret| secret.fits(hash))
                        .ok_or_else(|| unusable("no traffic secret of the cipher suite"))
                };
                let keys = |direction: &Direction, secret: &Secret| {
                    Keys::derived(cipher, hash, secret).map(|keys| Keys {
                        seq: direction.seq,
                        ..keys
                    })
                };
                let (seal, open) = (secret(&state.seal)?, secret(&state.open)?);
                (
                    keys(&state.seal, &seal)?,
                    keys(&state.open, &open)?,
                    Schedule::Tls13 { hash, seal, open },
                )
            }
            Framing::Tls12Gcm | Framing::Tls12ChaCha => {
                if state.owe_key_update {
                    return Err(unusable("a key update owed on TLS 1.2"));
                }
                let keys =
                    |direction: &Direction| Keys::kept(cipher, &direction.material, direction.seq);
                let schedule = Schedule::Tls12 {
                    seal: state.seal.material.clone(),
                    open: state.open.material.clone(),
                };
                (keys(&state.seal)?, keys(&state.open)?, schedule)
            }
        };
        let ((seal_key, seal), (open_key, open)) = (seal.split(), open.split());
        Ok(Session {
            suite: state.suite,
            framing,
            cipher,
            seal,
            open,
            expanded: Some(Expanded::new(seal_key, open_key)),
            schedule,
            seal_limit: seal_limit(suite),
            owe_key_update: state.owe_key_update,
            quiet: state.quiet,
        })
    }

    /// Moves one direction to the keys of its next traffic secret (RFC 8446 7.2): the peer's
    /// after its KeyUpdate, ours after the one we sent.
    fn update(&mut self, sealing: bool) -> Result<(), Error> {
        let Schedule::Tls13 { hash, seal, open } = &mut self.schedule else {
            return Err(Error::InvalidMessage(InvalidMessage::InvalidKeyUpdate));
        };
        let (secret, counter) = match sealing {
            true => (seal, &mut self.seal),
            false => (open, &mut self.open),
        };
        *secret = secret.next(*hash);
        let (key, next) = Keys::derived(self.cipher, *hash, secret)?.split();
        *counter = next;
        // A resting session has no key to replace: it rebuilds from the new secret.
        if let Some(expanded) = &mut self.expanded {
            expanded.replace(sealing, key);
        }
        Ok(())
    }

    /// Gives up the AEAD keys of both directions, about 1 KiB of expanded key state that a
    /// connection with nothing in flight does not need, wiped as they go ([`Expanded`]). The
    /// session keeps the secrets and sequence numbers they come from, and the next record
    /// opened or sealed rebuilds them.
    pub fn rest(&mut self) {
        self.expanded = None;
    }

    /// Both directions' AEAD keys, rebuilt first if the session rests: from the current traffic
    /// secrets (TLS 1.3) or the keys of the handshake (TLS 1.2). Takes the fields it needs
    /// rather than the session, so the counters stay free to borrow beside the keys.
    fn woken<'a>(
        expanded: &'a mut Option<Expanded>,
        cipher: Cipher,
        schedule: &Schedule,
    ) -> Result<&'a Pair, Error> {
        if expanded.is_none() {
            *expanded = Some(Session::rebuild(cipher, schedule)?);
        }
        match expanded {
            Some(expanded) => Ok(expanded.keys()),
            None => Err(Error::EncryptError),
        }
    }

    /// Opens from `keys` on: the fuzz harness's client starts over with its first keys.
    #[cfg(feature = "internals")]
    fn reopen(&mut self, keys: Keys) {
        let (key, counter) = keys.split();
        self.open = counter;
        let expanded = self
            .expanded
            .as_mut()
            .expect("the harness does not rest sessions");
        expanded.replace(false, key);
    }

    #[cold]
    fn rebuild(cipher: Cipher, schedule: &Schedule) -> Result<Expanded, Error> {
        let (seal, open) = match schedule {
            Schedule::Tls13 { hash, seal, open } => (
                Keys::derived(cipher, *hash, seal)?,
                Keys::derived(cipher, *hash, open)?,
            ),
            Schedule::Tls12 { seal, open } => {
                (Keys::kept(cipher, seal, 0)?, Keys::kept(cipher, open, 0)?)
            }
        };
        Ok(Expanded::new(seal.aead, open.aead))
    }

    /// Opens the complete record that starts `at` bytes into `buf` and runs to its end (header
    /// included, as measured by [`record_len`]). Its plaintext is written at the front of `buf`
    /// as it is decrypted, so records read back to back can be opened into one run of
    /// plaintext without a copy; `at` 0 opens a record where it lies.
    pub fn open(&mut self, buf: &mut [u8], at: usize) -> Result<Opened, Error> {
        let header: [u8; HEADER] = buf[at..at + HEADER].try_into().expect("a whole header");
        let body_len = buf.len() - at - HEADER;
        let outer = header[0];
        let aead = &Session::woken(&mut self.expanded, self.cipher, &self.schedule)?.open;
        let keys = &self.open;
        let (typ, content) = match self.framing {
            Framing::Tls13 => {
                if outer != APPLICATION_DATA {
                    return Err(unexpected("unprotected record after the handshake"));
                }
                if body_len > MAX_PLAINTEXT + 256 {
                    return Err(Error::PeerSentOversizedRecord);
                }
                let nonce = Nonce::assume_unique_for_key(keys.nonce());
                let inner = aead
                    .open_within(nonce, Aad::from(header), buf, at + HEADER..)
                    .map_err(|_| Error::DecryptError)?;
                // TLSInnerPlaintext: content, type and padding together (RFC 8446 5.4).
                if inner.len() > MAX_PLAINTEXT + 1 {
                    return Err(Error::PeerSentOversizedRecord);
                }
                let end = inner
                    .iter()
                    .rposition(|&b| b != 0)
                    .ok_or(Error::InvalidMessage(InvalidMessage::InvalidContentType))?;
                (inner[end], 0..end)
            }
            Framing::Tls12Gcm => {
                if body_len < 8 + TAG {
                    return Err(Error::DecryptError);
                }
                let mut nonce = keys.iv;
                nonce[4..].copy_from_slice(&buf[at + HEADER..at + HEADER + 8]);
                let version = [header[1], header[2]];
                let aad = tls12_aad(keys.seq, outer, version, body_len - 8 - TAG);
                let plain = aead
                    .open_within(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad),
                        buf,
                        at + HEADER + 8..,
                    )
                    .map_err(|_| Error::DecryptError)?;
                (outer, 0..plain.len())
            }
            Framing::Tls12ChaCha => {
                if body_len < TAG {
                    return Err(Error::DecryptError);
                }
                let version = [header[1], header[2]];
                let aad = tls12_aad(keys.seq, outer, version, body_len - TAG);
                let nonce = Nonce::assume_unique_for_key(keys.nonce());
                let plain = aead
                    .open_within(nonce, Aad::from(aad), buf, at + HEADER..)
                    .map_err(|_| Error::DecryptError)?;
                (outer, 0..plain.len())
            }
        };
        if content.len() > MAX_PLAINTEXT {
            return Err(Error::PeerSentOversizedRecord);
        }
        self.open.seq += 1;
        let opened = match typ {
            APPLICATION_DATA if content.is_empty() => Opened::Nothing,
            APPLICATION_DATA => Opened::Data(content),
            ALERT => self.alert(&buf[content])?,
            HANDSHAKE => self.post_handshake(&buf[content])?,
            _ => return Err(Error::InvalidMessage(InvalidMessage::InvalidContentType)),
        };
        if opened == Opened::Nothing {
            self.quiet += 1;
            if self.quiet > MAX_QUIET_RECORDS {
                return Err(Error::PeerMisbehaved(PeerMisbehaved::TooManyEmptyFragments));
            }
        } else {
            self.quiet = 0;
        }
        Ok(opened)
    }

    fn alert(&self, alert: &[u8]) -> Result<Opened, Error> {
        let &[level, description] = alert else {
            return Err(Error::InvalidMessage(InvalidMessage::MessageTooShort));
        };
        match description {
            CLOSE_NOTIFY => Ok(Opened::Closed),
            USER_CANCELED => Ok(Opened::Nothing),
            // TLS 1.2 warnings are not fatal; TLS 1.3 makes every other alert fatal.
            _ if level == WARNING && self.framing != Framing::Tls13 => Ok(Opened::Nothing),
            _ => Err(Error::AlertReceived(AlertDescription::from(description))),
        }
    }

    /// A client may send only a KeyUpdate after the TLS 1.3 handshake (no renegotiation in
    /// TLS 1.2). The record must hold exactly that message: keys change right after it.
    fn post_handshake(&mut self, message: &[u8]) -> Result<Opened, Error> {
        let &[KEY_UPDATE, 0, 0, 1, request] = message else {
            return Err(unexpected("handshake message after the handshake"));
        };
        if self.framing != Framing::Tls13 || request > 1 {
            return Err(Error::InvalidMessage(InvalidMessage::InvalidKeyUpdate));
        }
        self.update(false)?;
        if request == 1 {
            self.owe_key_update = true;
        }
        Ok(Opened::Nothing)
    }

    /// Seals the plaintext of `bufs`, starting `skip` bytes in, into records written at the
    /// front of `out`, as long as the next record fits. Full-size records except the last.
    /// Returns `(plaintext_sealed, ciphertext_written)`; seals at least one record when `out`
    /// holds a full record and any key update that must precede it.
    pub fn seal_into(
        &mut self,
        out: &mut [u8],
        bufs: &[IoSlice<'_>],
        skip: usize,
    ) -> Result<(usize, usize), Error> {
        let left = bufs.iter().map(|b| b.len()).sum::<usize>() - skip;
        let mut sealed = 0;
        let mut written = 0;
        while sealed < left {
            let n = (left - sealed).min(MAX_PLAINTEXT);
            let key_update = self.key_update_due()?;
            let need = n + self.framing.overhead() + key_update * (5 + self.framing.overhead());
            if out.len() - written < need {
                break;
            }
            if key_update == 1 {
                let message = [IoSlice::new(&[KEY_UPDATE, 0, 0, 1, 0])];
                let plain = Plain::Slices {
                    bufs: &message,
                    skip: 0,
                    n: 5,
                };
                written += self.seal_one(&mut out[written..], HANDSHAKE, plain)?;
                self.update(true)?;
                self.owe_key_update = false;
            }
            let plain = Plain::Slices {
                bufs,
                skip: skip + sealed,
                n,
            };
            written += self.seal_one(&mut out[written..], APPLICATION_DATA, plain)?;
            sealed += n;
        }
        Ok((sealed, written))
    }

    /// Starts an application-data record at the end of `tx`, after the key update it must
    /// follow when one is due. [`Session::fill`] adds its plaintext and [`Session::finish`]
    /// seals it; nothing else may be sealed into `tx` meanwhile. Returns the record's offset,
    /// or `None` when `tx` has no room for its overhead and one byte of plaintext.
    pub fn begin(&mut self, tx: &mut BytesMut) -> Result<Option<usize>, Error> {
        let key_update = self.key_update_due()?;
        let need = 1 + self.framing.overhead() + key_update * (5 + self.framing.overhead());
        if tx.capacity() - tx.len() < need {
            return Ok(None);
        }
        if key_update == 1 {
            self.append_record(tx, HANDSHAKE, &[KEY_UPDATE, 0, 0, 1, 0])?;
            self.update(true)?;
            self.owe_key_update = false;
        }
        Ok(Some(self.start(tx)))
    }

    /// Appends as much of `bufs` to the record begun at `start` as both the record and `tx`'s
    /// capacity hold. Returns the bytes taken, and whether the record is full.
    pub fn fill(&self, tx: &mut BytesMut, start: usize, bufs: &[IoSlice<'_>]) -> (usize, bool) {
        let used = tx.len() - start - self.framing.prefix();
        let room = (MAX_PLAINTEXT - used).min(tx.capacity() - tx.len() - self.framing.suffix());
        let n = room.min(bufs.iter().map(|b| b.len()).sum());
        for chunk in chunks(bufs, 0, n) {
            tx.extend_from_slice(chunk);
        }
        (n, n == room)
    }

    /// Seals the record begun at `start`.
    pub fn finish(&mut self, tx: &mut BytesMut, start: usize) -> Result<(), Error> {
        self.seal_started(tx, start, APPLICATION_DATA)
    }

    /// Bytes a record adds before its plaintext and after it.
    pub fn record_overhead(&self) -> (usize, usize) {
        (self.framing.prefix(), self.framing.suffix())
    }

    /// Readies the key to seal `records` application-data records with
    /// [`Session::seal_placed`], no key update between them: a key update that is due, or
    /// would fall due among them, is appended to `tx` first. False when TLS 1.2, which has no
    /// key update, is that close to its limit.
    pub fn ready_to_place(&mut self, tx: &mut BytesMut, records: u64) -> Result<bool, Error> {
        if self.seal.seq + records + 1 >= self.seal_limit {
            if self.framing != Framing::Tls13 {
                return Ok(false);
            }
            self.owe_key_update = true;
        }
        if self.owe_key_update {
            self.append_record(tx, HANDSHAKE, &[KEY_UPDATE, 0, 0, 1, 0])?;
            self.update(true)?;
            self.owe_key_update = false;
        }
        Ok(true)
    }

    /// Seals the application-data record whose `n` bytes of plaintext lie in `out` after
    /// room for the record's prefix, and room for its suffix after them. Returns its length.
    /// [`Session::ready_to_place`] said the key may seal it.
    pub fn seal_placed(&mut self, out: &mut [u8], n: usize) -> Result<usize, Error> {
        debug_assert!(!self.owe_key_update && self.seal.seq + 1 < self.seal_limit);
        self.seal_one(out, APPLICATION_DATA, Plain::InPlace(n))
    }

    /// 1 when a key update must precede the next record: the update itself is the last record
    /// the old key protects. TLS 1.2 has no key update, so its connection ends one record short
    /// of the limit, which leaves room for close_notify.
    fn key_update_due(&mut self) -> Result<usize, Error> {
        if self.seal.seq + 1 >= self.seal_limit {
            if self.framing != Framing::Tls13 {
                return Err(Error::EncryptError);
            }
            self.owe_key_update = true;
        }
        Ok(usize::from(self.owe_key_update))
    }

    /// Appends a close_notify alert to `tx`.
    pub fn seal_close_notify(&mut self, tx: &mut BytesMut) -> Result<(), Error> {
        self.append_record(tx, ALERT, &[WARNING, CLOSE_NOTIFY])
    }

    /// Appends the fatal alert that answers `error` from [`Session::open`] (RFC 8446 6.2), if
    /// it has one: none for an alert the peer sent, after which it is gone. True if appended.
    pub fn seal_fatal_alert(&mut self, tx: &mut BytesMut, error: &Error) -> bool {
        let description = match error {
            Error::AlertReceived(_) => return false,
            Error::DecryptError => AlertDescription::BadRecordMac,
            Error::PeerSentOversizedRecord => AlertDescription::RecordOverflow,
            Error::InvalidMessage(InvalidMessage::InvalidKeyUpdate) => {
                AlertDescription::IllegalParameter
            }
            Error::InvalidMessage(InvalidMessage::MessageTooShort) => AlertDescription::DecodeError,
            _ => AlertDescription::UnexpectedMessage,
        };
        self.append_record(tx, ALERT, &[FATAL, u8::from(description)])
            .is_ok()
    }

    /// Appends one record of type `typ` holding `plain`.
    fn append_record(&mut self, tx: &mut BytesMut, typ: u8, plain: &[u8]) -> Result<(), Error> {
        let start = self.start(tx);
        tx.extend_from_slice(plain);
        self.seal_started(tx, start, typ)
    }

    /// Appends room for what precedes a record's plaintext. Returns the record's offset.
    fn start(&self, tx: &mut BytesMut) -> usize {
        let start = tx.len();
        tx.resize(start + self.framing.prefix(), 0);
        start
    }

    /// Seals the record of type `typ` at `start`, whose plaintext runs to the end of `tx`.
    fn seal_started(&mut self, tx: &mut BytesMut, start: usize, typ: u8) -> Result<(), Error> {
        let n = tx.len() - start - self.framing.prefix();
        tx.resize(tx.len() + self.framing.suffix(), 0);
        self.seal_one(&mut tx[start..], typ, Plain::InPlace(n))?;
        Ok(())
    }

    /// Seals one record of type `typ` at the front of `out`, which must have room for it, and
    /// returns its length. Plaintext from slices is gathered into `out` and sealed in place.
    fn seal_one(&mut self, out: &mut [u8], typ: u8, plain: Plain<'_>) -> Result<usize, Error> {
        let (Plain::InPlace(n) | Plain::Slices { n, .. }) = plain;
        let prefix = self.framing.prefix();
        let total = prefix + n + self.framing.suffix();
        let aead = &Session::woken(&mut self.expanded, self.cipher, &self.schedule)?.seal;
        let keys = &mut self.seal;
        let nonce = keys.nonce();
        let [len_hi, len_lo] = ((total - HEADER) as u16).to_be_bytes();
        let outer = match self.framing {
            Framing::Tls13 => APPLICATION_DATA,
            Framing::Tls12Gcm | Framing::Tls12ChaCha => typ,
        };
        let header = [outer, LEGACY_VERSION[0], LEGACY_VERSION[1], len_hi, len_lo];
        out[..HEADER].copy_from_slice(&header);
        if self.framing == Framing::Tls12Gcm {
            out[HEADER..prefix].copy_from_slice(&nonce[4..]);
        }
        let mut aad = [0u8; 13];
        let aad_len = match self.framing {
            Framing::Tls13 => {
                aad[..HEADER].copy_from_slice(&header);
                HEADER
            }
            Framing::Tls12Gcm | Framing::Tls12ChaCha => {
                aad = tls12_aad(keys.seq, typ, LEGACY_VERSION, n);
                aad.len()
            }
        };
        let nonce = Nonce::assume_unique_for_key(nonce);
        let aad = Aad::from(&aad[..aad_len]);
        if let Plain::Slices { bufs, skip, .. } = plain {
            let mut at = prefix;
            for chunk in chunks(bufs, skip, n) {
                out[at..at + chunk.len()].copy_from_slice(chunk);
                at += chunk.len();
            }
        }
        let tag_at = total - TAG;
        if self.framing == Framing::Tls13 {
            out[prefix + n] = typ;
        }
        let tag = aead
            .seal_in_place_separate_tag(nonce, aad, &mut out[prefix..tag_at])
            .map_err(|_| Error::EncryptError)?;
        out[tag_at..total].copy_from_slice(tag.as_ref());
        keys.seq += 1;
        Ok(total)
    }
}

/// Where [`Session::seal_one`] finds a record's `n` bytes of plaintext.
enum Plain<'a> {
    /// Already in place, right after the record's prefix.
    InPlace(usize),
    /// In the concatenation of `bufs`, starting `skip` bytes in.
    Slices {
        bufs: &'a [IoSlice<'a>],
        skip: usize,
        n: usize,
    },
}

/// The non-empty pieces of `n` bytes of the concatenation of `bufs`, starting `skip` bytes in.
fn chunks<'a>(
    bufs: &'a [IoSlice<'_>],
    mut skip: usize,
    mut n: usize,
) -> impl Iterator<Item = &'a [u8]> {
    bufs.iter().filter_map(move |buf| {
        let buf: &'a [u8] = buf;
        if skip >= buf.len() {
            skip -= buf.len();
            return None;
        }
        let take = (buf.len() - skip).min(n);
        let chunk = &buf[skip..skip + take];
        (skip, n) = (0, n - take);
        (take > 0).then_some(chunk)
    })
}

fn unexpected(what: &'static str) -> Error {
    Error::InvalidMessage(InvalidMessage::UnexpectedMessage(what))
}

/// Fuzz entry points; not part of the API.
#[cfg(any(test, feature = "internals"))]
pub mod harness {
    use super::*;
    use rustls::client::ClientConnection;
    use rustls::crypto::CryptoProvider;
    use rustls::server::{ClientHello, ResolvesServerCert, UnbufferedServerConnection};
    use rustls::sign::CertifiedKey;
    use rustls::unbuffered::{ConnectionState, EncodeError};
    use std::cell::RefCell;
    use std::sync::Arc;

    /// A connection's server half after the handshake, and what its client seals with.
    pub(super) struct Connection {
        pub session: Session,
        /// The client's sending key, IV and first sequence number: the server's opening ones.
        client: (&'static Algorithm, Vec<u8>, [u8; NONCE_LEN], u64),
    }

    impl Connection {
        pub fn keys(&self) -> Keys {
            let (algorithm, key, iv, seq) = &self.client;
            Keys {
                aead: LessSafeKey::new(UnboundKey::new(algorithm, key).unwrap()),
                iv: *iv,
                seq: *seq,
            }
        }
    }

    #[derive(Debug)]
    struct One(Arc<CertifiedKey>);

    impl ResolvesServerCert for One {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    /// A finished handshake: what the server's side of it leaves, and its client.
    pub(super) struct Handshake {
        pub suite: SupportedCipherSuite,
        pub extracted: ExtractedSecrets,
        /// rustls's own key schedule for the connection.
        #[cfg(test)]
        pub kernel: rustls::kernel::KernelConnection<rustls::server::ServerConnectionData>,
        pub traffic: Option<Secrets>,
        pub client: ClientConnection,
    }

    /// A handshake between a rustls client and the unbuffered server the proxy runs, in
    /// memory, with one cipher suite.
    pub(super) fn connect(suite: SupportedCipherSuite) -> Connection {
        let Handshake {
            suite,
            extracted,
            traffic,
            client,
            ..
        } = handshake(suite);
        let session = Session::new(extracted, suite, traffic).unwrap();
        let (seq, secrets) = client.dangerous_extract_secrets().unwrap().tx;
        let (algorithm, key, iv) = match &secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => (&AES_128_GCM, key, iv),
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => (&AES_256_GCM, key, iv),
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => (&CHACHA20_POLY1305, key, iv),
            _ => unreachable!("an AEAD suite"),
        };
        Connection {
            session,
            client: (
                algorithm,
                key.as_ref().to_vec(),
                iv.as_ref().try_into().unwrap(),
                seq,
            ),
        }
    }

    /// The server's side of a connection that negotiated `suite`.
    #[cfg(test)]
    pub(crate) fn session(suite: SupportedCipherSuite) -> Session {
        connect(suite).session
    }

    pub(super) fn handshake(suite: SupportedCipherSuite) -> Handshake {
        let provider = Arc::new(CryptoProvider {
            cipher_suites: vec![suite],
            ..rustls::crypto::aws_lc_rs::default_provider()
        });
        let version = suite.version();
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(One(crate::tls::self_signed("fuzz.test").unwrap())));
        server.enable_secret_extraction = true;
        server.key_log = Arc::new(crate::tls::schedule::Capture);
        server.send_tls13_tickets = 0;
        let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[version])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::tls::AcceptAnyCert { provider }))
            .with_no_client_auth();
        client.enable_secret_extraction = true;
        let mut client =
            ClientConnection::new(Arc::new(client), "fuzz.test".try_into().unwrap()).unwrap();
        let mut server = UnbufferedServerConnection::new(Arc::new(server)).unwrap();
        let (mut to_server, mut to_client) = (Vec::new(), Vec::new());
        loop {
            while client.wants_write() {
                client.write_tls(&mut to_server).unwrap();
            }
            let mut done = false;
            loop {
                let status = server.process_tls_records(&mut to_server);
                let discard = status.discard;
                let more = match status.state.unwrap() {
                    ConnectionState::EncodeTlsData(mut data) => {
                        let start = to_client.len();
                        to_client.resize(start + 16 * 1024, 0);
                        let n = match data.encode(&mut to_client[start..]) {
                            Ok(n) => n,
                            Err(EncodeError::InsufficientSize(e)) => panic!("{e:?}"),
                            Err(e) => panic!("{e:?}"),
                        };
                        to_client.truncate(start + n);
                        true
                    }
                    ConnectionState::TransmitTlsData(data) => {
                        data.done();
                        true
                    }
                    ConnectionState::BlockedHandshake => false,
                    ConnectionState::WriteTraffic(_) => {
                        done = true;
                        false
                    }
                    _ => panic!("unexpected handshake state"),
                };
                to_server.drain(..discard);
                if !more {
                    break;
                }
            }
            let mut from_server = &to_client[..];
            while !from_server.is_empty() {
                client.read_tls(&mut from_server).unwrap();
            }
            to_client.clear();
            client.process_new_packets().unwrap();
            if done && !server.is_handshaking() && !client.is_handshaking() {
                break;
            }
        }
        let traffic = crate::tls::schedule::take();
        let (extracted, kernel) = server.dangerous_into_kernel_connection().unwrap();
        Handshake {
            suite: kernel.negotiated_cipher_suite(),
            extracted,
            #[cfg(test)]
            kernel,
            traffic,
            client,
        }
    }

    thread_local! {
        static CONNECTIONS: RefCell<Vec<Connection>> = RefCell::new({
            use rustls::crypto::aws_lc_rs::cipher_suite::*;
            [
                TLS13_AES_128_GCM_SHA256,
                TLS13_AES_256_GCM_SHA384,
                TLS13_CHACHA20_POLY1305_SHA256,
                TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            ]
            .into_iter()
            .map(connect)
            .collect()
        });
    }

    /// Seals one record as the client would: `typ` and `plain`, and for TLS 1.3 `pad` zero
    /// bytes of padding after the content type.
    pub(super) fn seal(
        framing: Framing,
        keys: &mut Keys,
        typ: u8,
        plain: &[u8],
        pad: usize,
    ) -> Vec<u8> {
        let nonce = keys.nonce();
        let (outer, mut body, aad) = match framing {
            Framing::Tls13 => {
                let mut inner = plain.to_vec();
                inner.push(typ);
                inner.resize(inner.len() + pad, 0);
                (APPLICATION_DATA, inner, None)
            }
            _ => (
                typ,
                plain.to_vec(),
                Some(tls12_aad(keys.seq, typ, LEGACY_VERSION, plain.len())),
            ),
        };
        let explicit = match framing {
            Framing::Tls12Gcm => nonce[4..].to_vec(),
            _ => Vec::new(),
        };
        let len = (explicit.len() + body.len() + TAG) as u16;
        let header = [
            outer,
            LEGACY_VERSION[0],
            LEGACY_VERSION[1],
            (len >> 8) as u8,
            len as u8,
        ];
        let tag = match aad {
            None => keys.aead.seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(header),
                &mut body,
            ),
            Some(aad) => keys.aead.seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut body,
            ),
        }
        .unwrap();
        keys.seq += 1;
        let mut record = header.to_vec();
        record.extend_from_slice(&explicit);
        record.extend_from_slice(&body);
        record.extend_from_slice(tag.as_ref());
        record
    }

    /// A client's bytes after the handshake, opened as the connection's transport opens
    /// them. The first byte picks the cipher suite (TLS 1.3 AES-128-GCM, AES-256-GCM or
    /// ChaCha20-Poly1305, TLS 1.2 AES-128-GCM or ChaCha20-Poly1305). Then steps, each a
    /// kind byte, a length byte and that many bytes: raw bytes (kind 0 mod 4); a sealed
    /// record of application data (1); a sealed record whose first byte is its content
    /// type (2); or a sealed record with one byte changed (3). The kind's upper bits add that
    /// many 64-byte runs to the bytes and, for TLS 1.3, as many bytes of padding.
    ///
    /// Whatever the bytes are, the record layer opens only the records the client sealed,
    /// unchanged, and the application data of each is the bytes sealed in it.
    #[cfg(feature = "internals")]
    pub fn input(data: &[u8]) {
        let Some((&suite, mut steps)) = data.split_first() else {
            return;
        };
        CONNECTIONS.with_borrow_mut(|connections| {
            let count = connections.len();
            let connection = &mut connections[usize::from(suite) % count];
            let framing = connection.session.framing;
            let mut client = connection.keys();
            connection.session.reopen(connection.keys());
            connection.session.quiet = 0;
            connection.session.owe_key_update = false;

            let mut stream = Vec::new();
            // The records the client sealed and left alone: where each starts, its length,
            // its content type and its plaintext.
            let mut sealed = Vec::new();
            while let [kind, len, rest @ ..] = steps {
                let len = usize::from(*len).min(rest.len());
                let (bytes, tail) = rest.split_at(len);
                steps = tail;
                let runs = usize::from(kind >> 2);
                let mut bytes = bytes.to_vec();
                bytes.resize(bytes.len() + runs * 64, b'r');
                let bytes = &bytes[..bytes.len().min(MAX_PLAINTEXT + 64)];
                let pad = runs * 64;
                match kind & 3 {
                    0 => stream.extend_from_slice(bytes),
                    1 | 2 => {
                        let (typ, plain) = match kind & 3 {
                            1 => (APPLICATION_DATA, bytes),
                            _ => bytes
                                .split_first()
                                .map_or((APPLICATION_DATA, &[][..]), |(&t, p)| (t, p)),
                        };
                        let record = seal(framing, &mut client, typ, plain, pad);
                        // TLS 1.3's content type is the last byte of the inner plaintext that
                        // is not zero: a type of 0 is padding, and what precedes it decides.
                        let expected = match framing {
                            Framing::Tls13 if typ == 0 => plain
                                .iter()
                                .rposition(|&b| b != 0)
                                .map(|end| (plain[end], &plain[..end])),
                            _ => Some((typ, plain)),
                        };
                        if let Some((typ, plain)) = expected {
                            sealed.push((stream.len(), record.len(), typ, plain.to_vec()));
                        }
                        stream.extend_from_slice(&record);
                    }
                    _ => {
                        let mut record = seal(framing, &mut client, APPLICATION_DATA, bytes, 0);
                        let at = (runs * 7 + bytes.len()) % record.len();
                        record[at] ^= 1 + (kind >> 4);
                        stream.extend_from_slice(&record);
                    }
                }
            }

            let session = &mut connection.session;
            let mut at = 0;
            while let Ok(Some(len)) = record_len(&stream[at..]) {
                assert!(len <= MAX_RECORD);
                let record = &mut stream[at..at + len];
                let opened = session.open(record, 0);
                if let Ok(opened) = &opened {
                    let Some((_, _, typ, plain)) = sealed.iter().find(|s| (s.0, s.1) == (at, len))
                    else {
                        panic!("a record the client did not seal opened: {opened:?}");
                    };
                    match opened {
                        Opened::Data(range) => {
                            assert_eq!(*typ, APPLICATION_DATA);
                            assert_eq!(&record[range.clone()], &plain[..]);
                        }
                        Opened::Nothing if *typ == APPLICATION_DATA => assert!(plain.is_empty()),
                        Opened::Nothing | Opened::Closed => assert_ne!(*typ, APPLICATION_DATA),
                    }
                }
                match opened {
                    Ok(Opened::Data(_) | Opened::Nothing) => at += len,
                    Ok(Opened::Closed) | Err(_) => break,
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::harness::{connect, seal};
    use super::*;
    use rustls::crypto::aws_lc_rs::cipher_suite::*;

    #[test]
    fn a_key_update_precedes_the_record_that_would_reach_the_sealing_limit() {
        let records = |tx: &[u8]| {
            let mut rest = tx;
            let mut count = 0;
            while let Ok(Some(len)) = record_len(rest) {
                rest = &rest[len..];
                count += 1;
            }
            count
        };
        let data = [IoSlice::new(b"a")];

        let mut tls13 = connect(TLS13_AES_128_GCM_SHA256).session;
        tls13.seal.seq = tls13.seal_limit - 2;
        let mut tx = [0u8; 1024];
        let (_, n1) = tls13.seal_into(&mut tx, &data, 0).unwrap();
        assert_eq!(records(&tx[..n1]), 1, "the last record the key may seal");
        let (_, n2) = tls13.seal_into(&mut tx[n1..], &data, 0).unwrap();
        assert_eq!(
            records(&tx[..n1 + n2]),
            3,
            "a KeyUpdate, then the record under the new key"
        );
        assert_eq!(tls13.seal.seq, 1, "the new key has sealed one record");

        let mut tls12 = connect(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256).session;
        tls12.seal.seq = tls12.seal_limit - 1;
        let mut tx = [0u8; 1024];
        assert!(
            tls12.seal_into(&mut tx, &data, 0).is_err(),
            "TLS 1.2 has no key update: the connection ends a record short of the limit"
        );
    }

    const TLS13: [SupportedCipherSuite; 3] = [
        TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384,
        TLS13_CHACHA20_POLY1305_SHA256,
    ];

    /// The key and IV rustls derived for one direction.
    fn rustls_keys(secrets: &ConnectionTrafficSecrets) -> (Vec<u8>, Vec<u8>) {
        match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv }
            | ConnectionTrafficSecrets::Aes256Gcm { key, iv }
            | ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                (key.as_ref().to_vec(), iv.as_ref().to_vec())
            }
            _ => unreachable!("an AEAD suite"),
        }
    }

    /// The key and IV this schedule derives from `secret`.
    fn own_keys(cipher: Cipher, hash: Hash, secret: &Secret) -> (Vec<u8>, Vec<u8>) {
        let mut key = vec![0u8; cipher.algorithm().key_len()];
        secret.key(hash, &mut key);
        (key, secret.iv(hash).to_vec())
    }

    #[test]
    fn the_key_schedule_agrees_with_rustls_across_key_updates_in_both_directions() {
        for suite in TLS13 {
            let harness::Handshake {
                extracted,
                mut kernel,
                traffic,
                ..
            } = harness::handshake(suite);
            let (_, cipher, hash) = layout(suite).unwrap();
            let Secrets {
                mut client,
                mut server,
            } = traffic.expect("rustls logged the secrets of a TLS 1.3 handshake");
            assert_eq!(
                own_keys(cipher, hash, &server),
                rustls_keys(&extracted.tx.1),
                "{suite:?}: the keys the server starts sending with"
            );
            assert_eq!(
                own_keys(cipher, hash, &client),
                rustls_keys(&extracted.rx.1),
                "{suite:?}: the keys the client starts sending with"
            );
            // Unevenly, so neither direction's secret can stand in for the other's.
            for update in 0..6 {
                if update % 3 != 2 {
                    client = client.next(hash);
                    let (seq, theirs) = kernel.update_rx_secret().unwrap();
                    assert_eq!(seq, 0);
                    assert_eq!(
                        own_keys(cipher, hash, &client),
                        rustls_keys(&theirs),
                        "{suite:?}: the client's keys after update {update}"
                    );
                }
                if update % 2 == 0 {
                    server = server.next(hash);
                    let (_, theirs) = kernel.update_tx_secret().unwrap();
                    assert_eq!(
                        own_keys(cipher, hash, &server),
                        rustls_keys(&theirs),
                        "{suite:?}: the server's keys after update {update}"
                    );
                }
            }
        }
    }

    /// Opens every record of `wire` and returns the application data.
    fn open_all(session: &mut Session, wire: &mut [u8]) -> Vec<u8> {
        let (mut at, mut data) = (0, Vec::new());
        while let Some(len) = record_len(&wire[at..]).unwrap() {
            let record = &mut wire[at..at + len];
            if let Opened::Data(range) = session.open(record, 0).unwrap() {
                data.extend_from_slice(&record[range]);
            }
            at += len;
        }
        assert_eq!(at, wire.len(), "whole records");
        data
    }

    #[test]
    fn a_rustls_client_and_the_session_follow_each_others_key_updates() {
        use std::io::{Read, Write};
        for suite in TLS13 {
            let harness::Handshake {
                suite,
                extracted,
                traffic,
                mut client,
                ..
            } = harness::handshake(suite);
            let mut session = Session::new(extracted, suite, traffic).unwrap();
            for round in 0..5u8 {
                // The client moves to its next sending key and asks the server to do the same.
                client.refresh_traffic_keys().unwrap();
                client.writer().write_all(&[round; 9]).unwrap();
                let mut wire = Vec::new();
                while client.wants_write() {
                    client.write_tls(&mut wire).unwrap();
                }
                assert_eq!(open_all(&mut session, &mut wire), [round; 9], "{suite:?}");
                assert!(session.owe_key_update, "the client asked for an update");

                let mut tx = [0u8; 1024];
                let rounds = [round; 4];
                let reply = [IoSlice::new(&rounds), IoSlice::new(b"pong")];
                let (sealed, written) = session.seal_into(&mut tx, &reply, 0).unwrap();
                assert_eq!(sealed, 8);
                assert_eq!(session.seal.seq, 1, "one record under the new key");
                let mut wire = &tx[..written];
                while !wire.is_empty() {
                    client.read_tls(&mut wire).unwrap();
                }
                client.process_new_packets().unwrap();
                let mut got = [0u8; 8];
                client.reader().read_exact(&mut got).unwrap();
                assert_eq!(got, [round, round, round, round, b'p', b'o', b'n', b'g']);
            }
        }
    }

    #[test]
    fn a_tls13_session_needs_the_traffic_secrets_of_its_suite() {
        let missing = harness::handshake(TLS13_AES_128_GCM_SHA256);
        assert!(Session::new(missing.extracted, missing.suite, None).is_err());

        let sha256 = harness::handshake(TLS13_AES_128_GCM_SHA256);
        let sha384 = harness::handshake(TLS13_AES_256_GCM_SHA384);
        assert!(
            Session::new(sha384.extracted, sha384.suite, sha256.traffic).is_err(),
            "secrets of another hash"
        );

        let tls12 = harness::handshake(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
        assert!(tls12.traffic.is_none(), "TLS 1.2 has no traffic secret");
        let mut tls12 = Session::new(tls12.extracted, tls12.suite, None).unwrap();
        assert!(tls12.update(false).is_err() && tls12.update(true).is_err());
    }

    const TLS12: [SupportedCipherSuite; 3] = [
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ];

    /// One exchange: the client's bytes open in the session, and the session's in the client.
    fn exchange(session: &mut Session, client: &mut rustls::ClientConnection, round: u8) {
        use std::io::{Read, Write};
        client.writer().write_all(&[round; 9]).unwrap();
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        assert_eq!(open_all(session, &mut wire), [round; 9]);

        let mut tx = [0u8; 1024];
        let reply = [round; 7];
        let (sealed, written) = session
            .seal_into(&mut tx, &[IoSlice::new(&reply)], 0)
            .unwrap();
        assert_eq!(sealed, 7);
        let mut wire = &tx[..written];
        while !wire.is_empty() {
            client.read_tls(&mut wire).unwrap();
        }
        client.process_new_packets().unwrap();
        let mut got = [0u8; 7];
        client.reader().read_exact(&mut got).unwrap();
        assert_eq!(got, reply);
    }

    fn established(suite: SupportedCipherSuite) -> (Session, rustls::ClientConnection) {
        let harness::Handshake {
            suite,
            extracted,
            traffic,
            client,
            ..
        } = harness::handshake(suite);
        (Session::new(extracted, suite, traffic).unwrap(), client)
    }

    #[test]
    fn an_imported_session_continues_the_connection_through_key_updates() {
        for suite in TLS13.into_iter().chain(TLS12) {
            let (mut session, mut client) = established(suite);
            let tls13 = session.framing == Framing::Tls13;
            exchange(&mut session, &mut client, 0);
            if tls13 {
                // Exported while the server owes the client a key update.
                client.refresh_traffic_keys().unwrap();
            }
            exchange(&mut session, &mut client, 1);

            for round in 2..6 {
                let state = session.export();
                assert_eq!(state.suite, u16::from(suite.suite()));
                assert_eq!(
                    (state.seal.seq, state.open.seq),
                    (session.seal.seq, session.open.seq)
                );
                drop(session);
                session = Session::import(&state).unwrap();
                let again = session.export();
                assert_eq!(
                    again.seal.material.as_bytes(),
                    state.seal.material.as_bytes(),
                    "{suite:?}"
                );
                assert_eq!(
                    again.open.material.as_bytes(),
                    state.open.material.as_bytes()
                );
                if tls13 {
                    // A key update in each direction: the client's with the request, the
                    // server's before its answer.
                    client.refresh_traffic_keys().unwrap();
                }
                exchange(&mut session, &mut client, round);
                assert!(!session.owe_key_update);
            }
        }
    }

    #[test]
    fn a_session_that_rested_continues_the_connection_through_key_updates() {
        for suite in TLS13.into_iter().chain(TLS12) {
            let (mut session, mut client) = established(suite);
            let tls13 = session.framing == Framing::Tls13;
            exchange(&mut session, &mut client, 0);
            for round in 1..6 {
                session.rest();
                assert!(session.expanded.is_none());
                if tls13 && round % 2 == 0 {
                    // The key update arrives in the first record after the rest.
                    client.refresh_traffic_keys().unwrap();
                }
                exchange(&mut session, &mut client, round);
                assert!(session.expanded.is_some());
                assert!(!session.owe_key_update, "{suite:?}");
            }
        }
    }

    /// The block that held a session's expanded keys is all zeroes once the session rests or
    /// ends, and so is the slot of a key a key update replaced. The core's free list keeps the
    /// block, so the test reads it where the keys were.
    #[test]
    fn expanded_keys_are_wiped_when_given_up() {
        let bytes = |block: &MaybeUninit<Pair>| {
            // SAFETY: the wipe wrote every byte of the block, and nothing wrote it since.
            unsafe {
                std::slice::from_raw_parts(
                    std::ptr::from_ref(block).cast::<u8>(),
                    size_of::<Pair>(),
                )
                .to_vec()
            }
        };
        let spare = || BLOCKS.with(|blocks| blocks.borrow_mut().pop().unwrap());
        for suite in TLS13.into_iter().chain(TLS12) {
            for rest in [true, false] {
                let (mut session, _) = established(suite);
                let block: *const MaybeUninit<Pair> = &**session.expanded.as_ref().unwrap().0;
                match rest {
                    true => session.rest(),
                    false => drop(session),
                }
                let given_up = spare();
                assert!(std::ptr::eq(&*given_up, block), "{suite:?}");
                assert!(bytes(&given_up).iter().all(|&b| b == 0), "{suite:?}");
                BLOCKS.with(|blocks| blocks.borrow_mut().push(given_up));
            }
        }
    }

    #[test]
    fn a_state_no_session_exports_is_not_imported() {
        let refused = |change: fn(&mut State), suite| {
            let (session, _) = established(suite);
            let mut state = session.export();
            assert!(Session::import(&state).is_ok());
            change(&mut state);
            Session::import(&state).is_err()
        };
        for suite in [
            TLS13_AES_128_GCM_SHA256,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ] {
            assert!(refused(|state| state.suite = 0x002f, suite), "{suite:?}");
            assert!(refused(|state| state.seal.seq = MAX_SEQ, suite));
            assert!(refused(|state| state.open.seq = u64::MAX, suite));
            assert!(refused(|state| state.quiet = MAX_QUIET_RECORDS + 1, suite));
            assert!(refused(
                |state| state.seal.material = Material::new(&[]).unwrap(),
                suite
            ));
        }
        // The other version's suite with the same AEAD: a secret is no key and IV.
        assert!(refused(
            |state| state.suite = u16::from(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256.suite()),
            TLS13_AES_128_GCM_SHA256
        ));
        assert!(refused(
            |state| state.suite = u16::from(TLS13_AES_128_GCM_SHA256.suite()),
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        ));
        // A secret of the other hash.
        assert!(refused(
            |state| state.suite = u16::from(TLS13_AES_256_GCM_SHA384.suite()),
            TLS13_AES_128_GCM_SHA256
        ));
        assert!(refused(
            |state| state.owe_key_update = true,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        ));
    }

    #[test]
    fn key_material_is_not_printed() {
        let (session, _) = established(TLS13_AES_128_GCM_SHA256);
        let state = session.export();
        let printed = format!("{state:?}");
        assert!(printed.contains("Material { .. }"), "{printed}");
        assert!(Material::new(&[0; MAX_SECRET + 1]).is_none());
    }

    #[test]
    fn a_tls12_record_whose_version_changed_does_not_open() {
        for suite in [
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ] {
            let mut connection = connect(suite);
            let framing = connection.session.framing;
            let mut client = connection.keys();
            let mut record = seal(framing, &mut client, APPLICATION_DATA, b"payload", 0);
            let mut changed = seal(framing, &mut client, APPLICATION_DATA, b"payload", 0);
            changed[2] = 2;
            let opened = connection.session.open(&mut record, 0).unwrap();
            assert_eq!(opened, Opened::Data(0..7));
            assert_eq!(&record[..7], b"payload");
            assert_eq!(
                connection.session.open(&mut changed, 0),
                Err(Error::DecryptError),
                "{suite:?}"
            );
        }
    }

    #[test]
    fn seal_into_round_trips_single_and_split_multi_record_writes() {
        use std::io::Read;
        let payload: Vec<u8> = (0..(MAX_PLAINTEXT * 2 + 123))
            .map(|i| (i.wrapping_mul(31) ^ (i >> 5)) as u8)
            .collect();
        for suite in TLS13.into_iter().chain(TLS12) {
            let (mut session, mut client) = established(suite);
            let (head, tail) = payload.split_at(77);
            let slices = [IoSlice::new(head), IoSlice::new(b""), IoSlice::new(tail)];
            let mut out = vec![0u8; 64 * 1024];
            let mut got = Vec::with_capacity(payload.len());
            let mut sealed = 0;
            while sealed < payload.len() {
                let (n, written) = session.seal_into(&mut out, &slices, sealed).unwrap();
                assert!(n > 0);
                sealed += n;
                let mut wire = &out[..written];
                while !wire.is_empty() {
                    client.read_tls(&mut wire).unwrap();
                    client.process_new_packets().unwrap();
                    let mut chunk = [0u8; 8192];
                    loop {
                        match client.reader().read(&mut chunk) {
                            Ok(0) => break,
                            Ok(k) => got.extend_from_slice(&chunk[..k]),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(e) => panic!("{e}"),
                        }
                    }
                }
            }
            assert_eq!(got, payload, "{suite:?}");
        }
    }
}
