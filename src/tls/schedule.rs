//! The TLS 1.3 key schedule after the handshake (RFC 8446 7.1 to 7.3): a connection's two
//! application traffic secrets, the key and IV each gives, and the secret that follows each at
//! a key update.
//!
//! rustls runs the handshake and derives the first pair of secrets. It hands out the keys they
//! give but keeps the secrets, behind an object that only derives the next ones in place. A
//! connection whose state is plain data needs the secrets themselves, so [`Capture`] takes them
//! as rustls logs them: a `KeyLog` that writes nowhere and keeps the pair in a slot of the
//! thread the handshake runs on, where [`take`] collects it right after the call that logged
//! it. From then on everything derived from a secret is derived here.

use aws_lc_rs::hkdf;
use std::cell::RefCell;
use zeroize::Zeroize;

/// The longest secret a suite has: the output of SHA-384.
pub(crate) const MAX_SECRET: usize = 48;

/// The hash a suite's key schedule runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    /// The length of its output, which is the length of every secret.
    pub fn len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
        }
    }

    fn hkdf(self) -> hkdf::Algorithm {
        match self {
            Hash::Sha256 => hkdf::HKDF_SHA256,
            Hash::Sha384 => hkdf::HKDF_SHA384,
        }
    }
}

/// An application traffic secret. Zeroed when dropped, and never printed.
pub(crate) struct Secret {
    bytes: [u8; MAX_SECRET],
    len: u8,
}

impl Secret {
    /// `None` when `bytes` is not the output of a hash a suite uses.
    pub fn new(bytes: &[u8]) -> Option<Secret> {
        if bytes.len() != Hash::Sha256.len() && bytes.len() != Hash::Sha384.len() {
            return None;
        }
        let mut secret = Secret {
            bytes: [0; MAX_SECRET],
            len: bytes.len() as u8,
        };
        secret.bytes[..bytes.len()].copy_from_slice(bytes);
        Some(secret)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Whether this is a secret of a suite whose schedule runs on `hash`.
    pub fn fits(&self, hash: Hash) -> bool {
        usize::from(self.len) == hash.len()
    }

    /// `application_traffic_secret_N+1` (RFC 8446 7.2).
    pub fn next(&self, hash: Hash) -> Secret {
        let mut next = Secret {
            bytes: [0; MAX_SECRET],
            len: self.len,
        };
        self.expand(hash, b"traffic upd", &mut next.bytes[..hash.len()]);
        next
    }

    /// The traffic key (RFC 8446 7.3), as long as `key`.
    pub fn key(&self, hash: Hash, key: &mut [u8]) {
        self.expand(hash, b"key", key);
    }

    /// The traffic IV (RFC 8446 7.3).
    pub fn iv(&self, hash: Hash) -> [u8; 12] {
        let mut iv = [0u8; 12];
        self.expand(hash, b"iv", &mut iv);
        iv
    }

    /// `HKDF-Expand-Label(secret, label, "", out.len())` (RFC 8446 7.1).
    fn expand(&self, hash: Hash, label: &[u8], out: &mut [u8]) {
        debug_assert!(self.fits(hash));
        const PREFIX: &[u8] = b"tls13 ";
        let length = (out.len() as u16).to_be_bytes();
        let label_len = [(PREFIX.len() + label.len()) as u8];
        // HkdfLabel: the length, the prefixed label and an empty context, each with its own
        // length in front.
        let info = [&length[..], &label_len, PREFIX, label, &[0]];
        let prk = hkdf::Prk::new_less_safe(hash.hkdf(), self.as_bytes());
        prk.expand(&info, Len(out.len()))
            .and_then(|okm| okm.fill(out))
            .expect("a traffic key, IV or secret is far below the 255 blocks HKDF expands to");
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret").finish_non_exhaustive()
    }
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// A connection's two secrets, each named by the side that sends under it.
#[derive(Debug)]
pub(crate) struct Secrets {
    pub client: Secret,
    pub server: Secret,
}

const CLIENT: &str = "CLIENT_TRAFFIC_SECRET_0";
const SERVER: &str = "SERVER_TRAFFIC_SECRET_0";

/// What [`Capture`] holds between rustls's call and [`take`]. Plain bytes without a
/// destructor: the slot is thread-local storage that is read on every handshake.
struct Slot {
    client: [u8; MAX_SECRET],
    server: [u8; MAX_SECRET],
    /// The secrets' lengths; 0 for one that was not logged.
    client_len: u8,
    server_len: u8,
}

thread_local! {
    static SLOT: RefCell<Slot> = const {
        RefCell::new(Slot {
            client: [0; MAX_SECRET],
            server: [0; MAX_SECRET],
            client_len: 0,
            server_len: 0,
        })
    };
}

/// A `KeyLog` for the server config of TLS over TCP that keeps the application traffic secrets
/// of the handshake rustls is working on, and nothing else: no handshake or exporter secret,
/// no TLS 1.2 master secret. It writes no file and reads no `SSLKEYLOGFILE`.
#[derive(Debug)]
pub(crate) struct Capture;

impl rustls::KeyLog for Capture {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        if secret.len() > MAX_SECRET {
            return;
        }
        SLOT.with_borrow_mut(|slot| {
            let (bytes, len) = match label {
                CLIENT => (&mut slot.client, &mut slot.client_len),
                SERVER => (&mut slot.server, &mut slot.server_len),
                _ => return,
            };
            bytes[..secret.len()].copy_from_slice(secret);
            *len = secret.len() as u8;
        });
    }

    fn will_log(&self, label: &str) -> bool {
        label == CLIENT || label == SERVER
    }
}

/// The secrets rustls logged on this thread since the last call, and the slot zeroed. rustls
/// logs both inside one `process_tls_records` call; the caller takes them before it awaits, so
/// no other connection's handshake on this thread comes between.
pub(crate) fn take() -> Option<Secrets> {
    SLOT.with_borrow_mut(|slot| {
        if slot.client_len == 0 && slot.server_len == 0 {
            return None;
        }
        let client = Secret::new(&slot.client[..usize::from(slot.client_len)]);
        let server = Secret::new(&slot.server[..usize::from(slot.server_len)]);
        slot.client.zeroize();
        slot.server.zeroize();
        (slot.client_len, slot.server_len) = (0, 0);
        Some(Secrets {
            client: client?,
            server: server?,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// RFC 8448 section 3, "Simple 1-RTT Handshake": the server's application traffic secret
    /// and the write key and IV it gives, on TLS_AES_128_GCM_SHA256.
    #[test]
    fn a_traffic_secret_gives_the_key_and_iv_of_rfc_8448() {
        let secret = Secret::new(&unhex(
            "a1 1a f9 f0 55 31 f8 56 ad 47 11 6b 45 a9 50 32
             82 04 b4 f4 4b fb 6b 3a 4b 4f 1f 3f cb 63 16 43",
        ))
        .unwrap();
        let mut key = [0u8; 16];
        secret.key(Hash::Sha256, &mut key);
        assert_eq!(
            key.to_vec(),
            unhex("9f 02 28 3b 6c 9c 07 ef c2 6b b9 f2 ac 92 e3 56")
        );
        assert_eq!(
            secret.iv(Hash::Sha256).to_vec(),
            unhex("cf 78 2b 88 dd 83 54 9a ad f1 e9 84")
        );
    }

    #[test]
    fn a_secret_is_as_long_as_a_hash_and_is_not_printed() {
        assert!(Secret::new(&[7; 32]).is_some_and(|s| s.fits(Hash::Sha256)));
        assert!(Secret::new(&[7; 48]).is_some_and(|s| s.fits(Hash::Sha384)));
        for len in [0, 16, 31, 33, 47, 49, 64] {
            assert!(Secret::new(&vec![7; len]).is_none(), "{len} bytes");
        }
        let secret = Secret::new(&[0xab; 32]).unwrap();
        let printed = format!("{secret:?}");
        assert_eq!(printed, "Secret { .. }");
        let next = secret.next(Hash::Sha256);
        assert!(next.fits(Hash::Sha256));
        assert_ne!(next.as_bytes(), secret.as_bytes());
    }

    #[test]
    fn the_capture_keeps_the_two_application_secrets_until_they_are_taken() {
        use rustls::KeyLog;
        assert!(take().is_none());
        for label in [
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "EXPORTER_SECRET",
            "CLIENT_RANDOM",
            "CLIENT_EARLY_TRAFFIC_SECRET",
        ] {
            assert!(!Capture.will_log(label), "{label}");
            Capture.log(label, &[0; 32], &[9; 32]);
        }
        assert!(take().is_none(), "no other secret is kept");

        assert!(Capture.will_log(CLIENT) && Capture.will_log(SERVER));
        Capture.log(CLIENT, &[0; 32], &[1; 48]);
        Capture.log(SERVER, &[0; 32], &[2; 48]);
        let taken = take().unwrap();
        assert_eq!(taken.client.as_bytes(), [1; 48]);
        assert_eq!(taken.server.as_bytes(), [2; 48]);
        assert!(take().is_none(), "taken once");
        SLOT.with_borrow(|slot| {
            assert!(
                slot.client.iter().chain(&slot.server).all(|&b| b == 0),
                "the slot is zeroed"
            );
        });

        Capture.log(CLIENT, &[0; 32], &[1; 32]);
        assert!(take().is_none(), "half a pair is no pair");
        assert!(take().is_none(), "and is dropped");
    }
}
