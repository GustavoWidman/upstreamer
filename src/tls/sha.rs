//! aws-lc's SHA-256 and SHA-384 through their plain-data states.
//!
//! A state is a few hundred bytes of plain data, so a saved prefix is a copy: an HMAC key is
//! the state its pads leave (see [`super::hkdf`]).

use aws_lc_sys as sys;
use std::mem::MaybeUninit;

/// The longest digest, as rustls sizes its digests, tags and secrets.
pub(crate) const MAX_HASH_LEN: usize = 64;

/// One of aws-lc's hash functions, through its incremental interface.
pub(crate) trait Md: Send + Sync + 'static {
    /// The hash state: plain data, copied to start a message from a saved prefix.
    type Ctx: Copy + Send + Sync;
    const LEN: usize;
    const BLOCK: usize;
    fn start() -> Self::Ctx;
    fn update(ctx: &mut Self::Ctx, data: &[u8]);
    /// Writes the digest to `out[..LEN]`.
    fn finish(ctx: &mut Self::Ctx, out: &mut [u8; MAX_HASH_LEN]);
}

pub(crate) struct Sha256;

impl Md for Sha256 {
    type Ctx = sys::SHA256_CTX;
    const LEN: usize = 32;
    const BLOCK: usize = 64;
    fn start() -> Self::Ctx {
        let mut ctx = MaybeUninit::uninit();
        // SAFETY: SHA256_Init writes the whole context and cannot fail.
        unsafe {
            sys::SHA256_Init(ctx.as_mut_ptr());
            ctx.assume_init()
        }
    }
    fn update(ctx: &mut Self::Ctx, data: &[u8]) {
        // SAFETY: `ctx` was initialized by SHA256_Init; `data` is valid for its length.
        unsafe { sys::SHA256_Update(ctx, data.as_ptr().cast(), data.len()) };
    }
    fn finish(ctx: &mut Self::Ctx, out: &mut [u8; MAX_HASH_LEN]) {
        // SAFETY: `out` has room for the 32-byte digest.
        unsafe { sys::SHA256_Final(out.as_mut_ptr(), ctx) };
    }
}

pub(crate) struct Sha384;

impl Md for Sha384 {
    type Ctx = sys::SHA512_CTX;
    const LEN: usize = 48;
    const BLOCK: usize = 128;
    fn start() -> Self::Ctx {
        let mut ctx = MaybeUninit::uninit();
        // SAFETY: SHA384_Init writes the whole context and cannot fail.
        unsafe {
            sys::SHA384_Init(ctx.as_mut_ptr());
            ctx.assume_init()
        }
    }
    fn update(ctx: &mut Self::Ctx, data: &[u8]) {
        // SAFETY: `ctx` was initialized by SHA384_Init; `data` is valid for its length.
        unsafe { sys::SHA384_Update(ctx, data.as_ptr().cast(), data.len()) };
    }
    fn finish(ctx: &mut Self::Ctx, out: &mut [u8; MAX_HASH_LEN]) {
        // SAFETY: `out` has room for the 48-byte digest.
        unsafe { sys::SHA384_Final(out.as_mut_ptr(), ctx) };
    }
}

/// Overwrites a hash state that held key material, in a way the compiler keeps.
pub(crate) fn wipe<T: Copy>(value: &mut T) {
    // SAFETY: `value` is a live, exclusively borrowed object of `size_of::<T>()` bytes.
    unsafe { sys::OPENSSL_cleanse((value as *mut T).cast(), size_of::<T>()) };
}
