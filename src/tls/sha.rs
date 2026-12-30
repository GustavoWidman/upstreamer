use aws_lc_sys as sys;
use rustls::crypto::hash::{self, HashAlgorithm, Output};
use std::mem::MaybeUninit;

pub(crate) static SHA256: Transcript<Sha256> = Transcript(std::marker::PhantomData);
pub(crate) static SHA384: Transcript<Sha384> = Transcript(std::marker::PhantomData);

/// The longest digest, as rustls sizes its digests, tags and secrets.
pub(crate) const MAX_HASH_LEN: usize = 64;

pub(crate) trait Md: Send + Sync + 'static {
    type Ctx: Copy + Send + Sync;
    const LEN: usize;
    const BLOCK: usize;
    const ALGORITHM: HashAlgorithm;
    fn start() -> Self::Ctx;
    fn update(ctx: &mut Self::Ctx, data: &[u8]);
    fn finish(ctx: &mut Self::Ctx, out: &mut [u8; MAX_HASH_LEN]);
}

pub(crate) struct Sha256;

impl Md for Sha256 {
    type Ctx = sys::SHA256_CTX;
    const LEN: usize = 32;
    const BLOCK: usize = 64;
    const ALGORITHM: HashAlgorithm = HashAlgorithm::SHA256;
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
    const ALGORITHM: HashAlgorithm = HashAlgorithm::SHA384;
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

pub(crate) fn wipe<T: Copy>(value: &mut T) {
    // SAFETY: `value` is a live, exclusively borrowed object of `size_of::<T>()` bytes.
    unsafe { sys::OPENSSL_cleanse((value as *mut T).cast(), size_of::<T>()) };
}

pub(crate) struct Transcript<M: Md>(std::marker::PhantomData<M>);

impl<M: Md> hash::Hash for Transcript<M> {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Running::<M> { ctx: M::start() })
    }

    fn hash(&self, data: &[u8]) -> Output {
        let mut running = Running::<M> { ctx: M::start() };
        hash::Context::update(&mut running, data);
        running.digest()
    }

    fn output_len(&self) -> usize {
        M::LEN
    }

    fn algorithm(&self) -> HashAlgorithm {
        M::ALGORITHM
    }
}

struct Running<M: Md> {
    ctx: M::Ctx,
}

impl<M: Md> Running<M> {
    fn digest(mut self) -> Output {
        let mut out = [0u8; MAX_HASH_LEN];
        M::finish(&mut self.ctx, &mut out);
        Output::new(&out[..M::LEN])
    }
}

impl<M: Md> hash::Context for Running<M> {
    fn fork_finish(&self) -> Output {
        Running::<M> { ctx: self.ctx }.digest()
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Running::<M> { ctx: self.ctx })
    }

    fn finish(self: Box<Self>) -> Output {
        (*self).digest()
    }

    fn update(&mut self, data: &[u8]) {
        M::update(&mut self.ctx, data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::digest;
    use rustls::crypto::hash::Hash;

    fn check<M: Md>(ours: &Transcript<M>, theirs: &'static digest::Algorithm) {
        assert_eq!(
            ours.start().finish().as_ref(),
            digest::digest(theirs, b"").as_ref()
        );
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        assert_eq!(
            ours.hash(&data).as_ref(),
            digest::digest(theirs, &data).as_ref()
        );
        let mut running = ours.start();
        let mut fed = 0;
        for size in [0, 1, 63, 64, 65, 127, 128, 300] {
            running.update(&data[fed..fed + size]);
            fed += size;
            let fork = running.fork();
            assert_eq!(
                running.fork_finish().as_ref(),
                digest::digest(theirs, &data[..fed]).as_ref()
            );
            assert_eq!(
                fork.finish().as_ref(),
                digest::digest(theirs, &data[..fed]).as_ref()
            );
        }
        assert_eq!(
            running.finish().as_ref(),
            digest::digest(theirs, &data[..fed]).as_ref()
        );
        assert_eq!(ours.output_len(), theirs.output_len());
    }

    #[test]
    fn transcript_matches_aws_lc_rs() {
        check(&SHA256, &digest::SHA256);
        check(&SHA384, &digest::SHA384);
        assert_eq!(SHA256.algorithm(), HashAlgorithm::SHA256);
        assert_eq!(SHA384.algorithm(), HashAlgorithm::SHA384);
    }
}
