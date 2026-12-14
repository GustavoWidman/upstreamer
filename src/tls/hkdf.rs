//! The TLS 1.3 key schedule's HKDF (RFC 5869) over aws-lc's HMAC, with each pseudorandom key
//! set up as an HMAC key once.
//!
//! rustls's aws-lc-rs provider runs HKDF through aws-lc-rs's `hkdf`, which keeps an extracted
//! key as its input and salt and computes HKDF-Extract again on every expansion, and which
//! hashes the key into HMAC's inner and outer pads again on every HMAC. A handshake expands
//! some 30 labels from about a dozen secrets: here a secret's pads are hashed once, when it
//! becomes a key, and each expansion hashes only its label and the outer block. That is about
//! a third of a TLS 1.3 handshake's SHA-256 compressions. The output is the same bytes.

use aws_lc_rs::hmac;
use rustls::crypto::hmac::Tag;
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock, OutputLengthError};
use zeroize::Zeroize;

/// HKDF with HMAC-SHA256, for the SHA-256 suites.
pub(crate) static HKDF_SHA256: HmacHkdf = HmacHkdf(hmac::HMAC_SHA256);
/// HKDF with HMAC-SHA384, for TLS_AES_256_GCM_SHA384.
pub(crate) static HKDF_SHA384: HmacHkdf = HmacHkdf(hmac::HMAC_SHA384);

/// The longest hash output: SHA-512's, as rustls's [`Tag`] and [`OkmBlock`] size it.
const MAX_HASH_LEN: usize = 64;

pub(crate) struct HmacHkdf(hmac::Algorithm);

impl HmacHkdf {
    fn hash_len(&self) -> usize {
        self.0.digest_algorithm().output_len()
    }

    fn expander(&self, prk: &[u8]) -> Box<dyn HkdfExpander> {
        Box::new(Expander {
            key: hmac::Key::new(self.0, prk),
            hash_len: self.hash_len(),
        })
    }
}

impl Hkdf for HmacHkdf {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        let zeroes = [0u8; MAX_HASH_LEN];
        self.extract_from_secret(salt, &zeroes[..self.hash_len()])
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        let zeroes = [0u8; MAX_HASH_LEN];
        let len = self.hash_len();
        let salt = salt.unwrap_or(&zeroes[..len]);
        let mut prk = [0u8; MAX_HASH_LEN];
        hmac::sign_to_buffer(&hmac::Key::new(self.0, salt), secret, &mut prk[..len])
            .expect("a buffer of the hash's length");
        let expander = self.expander(&prk[..len]);
        prk.zeroize();
        expander
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        self.expander(okm.as_ref())
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> Tag {
        let len = self.hash_len();
        let mut tag = [0u8; MAX_HASH_LEN];
        hmac::sign_to_buffer(&hmac::Key::new(self.0, key.as_ref()), message, &mut tag[..len])
            .expect("a buffer of the hash's length");
        let out = Tag::new(&tag[..len]);
        tag.zeroize();
        out
    }
}

/// HKDF-Expand from one pseudorandom key, held as an HMAC key with its pads already hashed.
struct Expander {
    key: hmac::Key,
    hash_len: usize,
}

impl HkdfExpander for Expander {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        if output.len() > 255 * self.hash_len {
            return Err(OutputLengthError);
        }
        // T(i) = HMAC(PRK, T(i-1) | info | i), T(0) empty.
        let mut t = [0u8; MAX_HASH_LEN];
        let mut t_len = 0;
        for (i, chunk) in output.chunks_mut(self.hash_len).enumerate() {
            let mut ctx = hmac::Context::with_key(&self.key);
            ctx.update(&t[..t_len]);
            for part in info {
                ctx.update(part);
            }
            ctx.update(&[i as u8 + 1]);
            let tag = ctx.sign();
            t[..self.hash_len].copy_from_slice(tag.as_ref());
            t_len = self.hash_len;
            chunk.copy_from_slice(&t[..chunk.len()]);
        }
        t.zeroize();
        Ok(())
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        let mut block = [0u8; MAX_HASH_LEN];
        self.expand_slice(info, &mut block[..self.hash_len])
            .expect("one block is within HKDF's limit");
        let out = OkmBlock::new(&block[..self.hash_len]);
        block.zeroize();
        out
    }

    fn hash_len(&self) -> usize {
        self.hash_len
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
        for (ours, sha384) in [(&HKDF_SHA256, false), (&HKDF_SHA384, true)] {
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
            let a = ours.extract_from_zero_ikm(None);
            let mut too_long = vec![0u8; 255 * a.hash_len() + 1];
            assert!(a.expand_slice(info, &mut too_long).is_err());
        }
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
