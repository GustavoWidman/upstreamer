//! The TLS 1.3 key schedule's HKDF (RFC 5869) and HMAC (RFC 2104) on aws-lc's SHA-256 and
//! SHA-384, with each key's padded blocks hashed once.
//!
//! rustls's aws-lc-rs provider runs HKDF through aws-lc-rs's `hkdf`, which keeps an extracted
//! key as its input and salt and computes HKDF-Extract again on every expansion, and which
//! hashes the key into HMAC's inner and outer pads again on every HMAC. A handshake expands
//! some 30 labels from about a dozen secrets. Here a key is the two hash states its pads leave,
//! computed once: an HMAC copies them and hashes only its message and the inner digest. The
//! all-zero salt of the early secret is such a key, computed once per process. The output is
//! the same bytes.

use super::sha::{MAX_HASH_LEN, Md, Sha256, Sha384, wipe};
use rustls::crypto::hmac::Tag;
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock, OutputLengthError};
use std::sync::LazyLock;
use zeroize::Zeroize;

/// The longest hash block: SHA-384's.
const MAX_BLOCK: usize = 128;

/// HKDF with HMAC-SHA256, for the SHA-256 suites.
pub(crate) static HKDF_SHA256: HmacHkdf<Sha256> = HmacHkdf {
    zero_salt: LazyLock::new(|| Key::new(&[0; Sha256::LEN])),
};
/// HKDF with HMAC-SHA384, for TLS_AES_256_GCM_SHA384.
pub(crate) static HKDF_SHA384: HmacHkdf<Sha384> = HmacHkdf {
    zero_salt: LazyLock::new(|| Key::new(&[0; Sha384::LEN])),
};

/// An HMAC key: the hash states after the key's inner and outer padded blocks.
pub(crate) struct Key<M: Md> {
    inner: M::Ctx,
    outer: M::Ctx,
}

impl<M: Md> Key<M> {
    fn new(key: &[u8]) -> Key<M> {
        let mut block = [0u8; MAX_BLOCK];
        if key.len() > M::BLOCK {
            let mut digest = [0u8; MAX_HASH_LEN];
            let mut ctx = M::start();
            M::update(&mut ctx, key);
            M::finish(&mut ctx, &mut digest);
            wipe(&mut ctx);
            block[..M::LEN].copy_from_slice(&digest[..M::LEN]);
            digest.zeroize();
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let pad = &mut block[..M::BLOCK];
        pad.iter_mut().for_each(|b| *b ^= 0x36);
        let mut inner = M::start();
        M::update(&mut inner, pad);
        pad.iter_mut().for_each(|b| *b ^= 0x36 ^ 0x5c);
        let mut outer = M::start();
        M::update(&mut outer, pad);
        block.zeroize();
        Key { inner, outer }
    }

    /// HMAC of the message `feed` hashes, into `out[..LEN]`.
    fn sign_with(&self, out: &mut [u8; MAX_HASH_LEN], feed: impl FnOnce(&mut M::Ctx)) {
        let mut ctx = self.inner;
        feed(&mut ctx);
        M::finish(&mut ctx, out);
        ctx = self.outer;
        M::update(&mut ctx, &out[..M::LEN]);
        M::finish(&mut ctx, out);
        wipe(&mut ctx);
    }

    fn sign(&self, message: &[u8], out: &mut [u8; MAX_HASH_LEN]) {
        self.sign_with(out, |ctx| M::update(ctx, message));
    }
}

impl<M: Md> Drop for Key<M> {
    fn drop(&mut self) {
        wipe(&mut self.inner);
        wipe(&mut self.outer);
    }
}

pub(crate) struct HmacHkdf<M: Md> {
    zero_salt: LazyLock<Key<M>>,
}

impl<M: Md> HmacHkdf<M> {
    fn expander(&self, prk: &[u8]) -> Box<dyn HkdfExpander> {
        Box::new(Expander {
            key: Key::<M>::new(prk),
        })
    }
}

impl<M: Md> Hkdf for HmacHkdf<M> {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        self.extract_from_secret(salt, &[0u8; MAX_HASH_LEN][..M::LEN])
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        let mut prk = [0u8; MAX_HASH_LEN];
        match salt {
            None => self.zero_salt.sign(secret, &mut prk),
            Some(salt) => Key::<M>::new(salt).sign(secret, &mut prk),
        }
        let expander = self.expander(&prk[..M::LEN]);
        prk.zeroize();
        expander
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        self.expander(okm.as_ref())
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> Tag {
        let mut tag = [0u8; MAX_HASH_LEN];
        Key::<M>::new(key.as_ref()).sign(message, &mut tag);
        let out = Tag::new(&tag[..M::LEN]);
        tag.zeroize();
        out
    }
}

/// HKDF-Expand from one pseudorandom key.
struct Expander<M: Md> {
    key: Key<M>,
}

impl<M: Md> HkdfExpander for Expander<M> {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        if output.len() > 255 * M::LEN {
            return Err(OutputLengthError);
        }
        // T(i) = HMAC(PRK, T(i-1) | info | i), T(0) empty; the two blocks take turns.
        let mut t = [[0u8; MAX_HASH_LEN]; 2];
        let mut t_len = 0;
        for (i, chunk) in output.chunks_mut(M::LEN).enumerate() {
            let [even, odd] = &mut t;
            let (previous, next) = if i % 2 == 0 { (odd, even) } else { (even, odd) };
            self.key.sign_with(next, |ctx| {
                M::update(ctx, &previous[..t_len]);
                for part in info {
                    M::update(ctx, part);
                }
                M::update(ctx, &[i as u8 + 1]);
            });
            t_len = M::LEN;
            chunk.copy_from_slice(&next[..chunk.len()]);
        }
        t.zeroize();
        Ok(())
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        let mut block = [0u8; MAX_HASH_LEN];
        self.expand_slice(info, &mut block[..M::LEN])
            .expect("one block is within HKDF's limit");
        let out = OkmBlock::new(&block[..M::LEN]);
        block.zeroize();
        out
    }

    fn hash_len(&self) -> usize {
        M::LEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rustls provider's HKDF, which this one stands in for.
    fn reference(sha384: bool) -> &'static dyn Hkdf {
        use rustls::crypto::aws_lc_rs::cipher_suite::{
            TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
        };
        let suite = if sha384 {
            TLS13_AES_256_GCM_SHA384
        } else {
            TLS13_AES_128_GCM_SHA256
        };
        suite.tls13().expect("a TLS 1.3 suite").hkdf_provider
    }

    fn okm(expander: &dyn HkdfExpander, info: &[&[u8]], len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        expander.expand_slice(info, &mut out).expect("within limit");
        out
    }

    #[test]
    fn matches_the_provider_hkdf() {
        for (ours, sha384) in [(&HKDF_SHA256 as &dyn Hkdf, false), (&HKDF_SHA384, true)] {
            let theirs = reference(sha384);
            let info: &[&[u8]] = &[b"\x00\x20", b"\x0dtls13 derived", b"\x00"];
            for salt in [None, Some(&b"some salt"[..])] {
                let a = ours.extract_from_secret(salt, b"input keying material");
                let b = theirs.extract_from_secret(salt, b"input keying material");
                for len in [0, 12, 16, 32, 48, 33, 100, 255 * a.hash_len()] {
                    assert_eq!(okm(&*a, info, len), okm(&*b, info, len), "len {len}");
                }
                assert_eq!(a.expand_block(info).as_ref(), b.expand_block(info).as_ref());
                let a = ours.extract_from_zero_ikm(salt);
                let b = theirs.extract_from_zero_ikm(salt);
                assert_eq!(a.expand_block(info).as_ref(), b.expand_block(info).as_ref());
            }
            let block = theirs.extract_from_zero_ikm(None).expand_block(&[b"okm"]);
            assert_eq!(
                ours.expander_for_okm(&block).expand_block(info).as_ref(),
                theirs.expander_for_okm(&block).expand_block(info).as_ref()
            );
            assert_eq!(
                ours.hmac_sign(&block, b"transcript").as_ref(),
                theirs.hmac_sign(&block, b"transcript").as_ref()
            );
            let long = [7u8; 300];
            let a = ours.extract_from_secret(None, b"ikm");
            let b = theirs.extract_from_secret(None, b"ikm");
            for info in [&[&long[..]][..], &[&long[..100], &long[..90]]] {
                assert_eq!(okm(&*a, info, 100), okm(&*b, info, 100));
            }
            let a = ours.extract_from_zero_ikm(None);
            let mut too_long = vec![0u8; 255 * a.hash_len() + 1];
            assert!(a.expand_slice(info, &mut too_long).is_err());
        }
    }

    /// RFC 4231, test case 6: a key longer than the hash's block is hashed first.
    #[test]
    fn rfc4231_case_6_key_longer_than_a_block() {
        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }
        let key = [0xaau8; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let mut out = [0u8; MAX_HASH_LEN];
        Key::<Sha256>::new(&key).sign(data, &mut out);
        assert_eq!(
            hex(&out[..Sha256::LEN]),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        Key::<Sha384>::new(&key).sign(data, &mut out);
        assert_eq!(
            hex(&out[..Sha384::LEN]),
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c6\
             0c2ef6ab4030fe8296248df163f44952"
        );
    }

    /// RFC 5869, appendix A.1 (test case 1).
    #[test]
    fn rfc5869_case_1() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let expander = HKDF_SHA256.extract_from_secret(Some(&salt), &ikm);
        let expected = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                        34007208d5b887185865";
        let got = okm(&*expander, &[&info], 42);
        let hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, expected);
    }
}
