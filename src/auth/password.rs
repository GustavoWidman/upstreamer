//! Password hashes as `htpasswd` and other tools write them, and the check of a password against
//! one: bcrypt and argon2id.
//!
//! A hash is taken apart when the config is read, and one that a check could fail on is refused
//! there, so a check says yes or no and nothing else. Its costs are capped: whoever sends a
//! password makes this process do the work.
//!
//! An error here never has any of the hash in it. Its type sees to that.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64ct::{Base64Bcrypt, Base64Unpadded, Encoding};
use std::fmt;
use std::ptr::NonNull;

/// The highest bcrypt cost: some three seconds of one core.
const MAX_BCRYPT_COST: u32 = 15;
/// The most memory one argon2id check takes, in KiB.
const MAX_ARGON2_MEMORY: u32 = 256 * 1024;
/// The most passes it makes over that memory.
const MAX_ARGON2_PASSES: u32 = 10;
/// What bcrypt reads of a password.
const BCRYPT_READS: usize = 72;

const NOT_A_HASH: &str = "is neither a bcrypt hash ($2y$...) nor an argon2id one ($argon2id$...)";
const BROKEN_BCRYPT: &str = "begins like a bcrypt hash and is a broken one";
const BROKEN_ARGON2: &str = "begins like an argon2id hash and is a broken one";

/// Whether `text` has a hash in it, of any kind: those that `crypt` knows name theirs between two
/// `$`.
pub(crate) fn holds_hash(text: &str) -> bool {
    text.matches('$').count() > 1
}

/// The user `name` in a message, which may have a piece of a hash in the place of a name.
pub(crate) fn user(name: &str) -> String {
    match name.contains('$') {
        true => "a user with `$` in the name".to_owned(),
        false => format!("user {name:?}"),
    }
}

/// What is stored of one user's password.
pub(crate) struct Hash {
    text: Box<str>,
    parts: Parts,
}

enum Parts {
    Bcrypt {
        cost: u32,
        salt: [u8; 16],
        sum: [u8; 23],
    },
    Argon2id {
        params: Params,
        salt: Box<[u8]>,
        sum: Box<[u8]>,
    },
}

/// Whoever prints a plan prints no hash.
impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hash(..)")
    }
}

impl Hash {
    /// The error completes a sentence that names the user.
    pub fn parse(text: &str) -> Result<Hash, &'static str> {
        let parts = if let Some(rest) = text.strip_prefix("$argon2id$") {
            argon2id(rest)?
        } else if ["$2a$", "$2b$", "$2y$"].iter().any(|v| text.starts_with(v)) {
            bcrypt(&text[4..])?
        } else {
            return Err(NOT_A_HASH);
        };
        Ok(Hash {
            text: text.into(),
            parts,
        })
    }

    /// The hash as it was written.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether `password` is the one that was hashed, or `None` when there is no memory to find
    /// out. Slow, as it is meant to be: never on a core's thread.
    pub fn verify(&self, password: &[u8]) -> Option<bool> {
        Some(match &self.parts {
            Parts::Bcrypt { cost, salt, sum } => {
                // The password ends with a NUL, unless it fills all that is read.
                let mut key = zeroize::Zeroizing::new([0; BCRYPT_READS]);
                let read = password.len().min(BCRYPT_READS);
                key[..read].copy_from_slice(&password[..read]);
                let key = &key[..(read + 1).min(BCRYPT_READS)];
                let made = ::bcrypt::bcrypt(*cost, *salt, key);
                // Whoever knows the first 72 bytes of a longer one does not know the password.
                same(&made[..sum.len()], sum) && password.len() <= BCRYPT_READS
            }
            Parts::Argon2id { params, salt, sum } => {
                let mut made = vec![0; sum.len()];
                let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
                let memory = Memory::map(params.block_count())?;
                let hashed =
                    argon2.hash_password_into_with_memory(password, salt, &mut made, memory);
                hashed.is_ok() && same(&made, sum)
            }
        })
    }
}

/// What one argon2id hash works in: a mapping of its own, which goes back to the system with it.
/// The allocator would keep it, and more than one for each thread.
struct Memory {
    base: NonNull<Block>,
    blocks: usize,
}

impl Memory {
    fn map(blocks: usize) -> Option<Memory> {
        #[cfg(test)]
        if NO_MEMORY.get() {
            return None;
        }
        // SAFETY: a new anonymous mapping at an address the kernel picks touches no memory that
        // exists.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                blocks * size_of::<Block>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        let mapped = base != libc::MAP_FAILED;
        let base = NonNull::new(base.cast()).filter(|_| mapped)?;
        Some(Memory { base, blocks })
    }
}

#[cfg(test)]
thread_local! {
    static NO_MEMORY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `f` while this thread gets no memory to hash in.
#[cfg(test)]
pub(crate) fn without_memory(f: impl FnOnce()) {
    NO_MEMORY.set(true);
    f();
    NO_MEMORY.set(false);
}

impl AsMut<[Block]> for Memory {
    fn as_mut(&mut self) -> &mut [Block] {
        // SAFETY: the mapping has room for `blocks` of them, starts on a page, which is aligned for
        // a block, and is zeroed: a block is plain integers. Nobody else knows its address.
        unsafe { std::slice::from_raw_parts_mut(self.base.as_ptr(), self.blocks) }
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: the whole mapping, which no slice borrows any more.
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.blocks * size_of::<Block>()) };
    }
}

/// Compares in a time that tells nothing about where the two differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// What follows `$2y$`: a cost of two digits, `$`, 22 characters of salt and 31 of the sum.
fn bcrypt(rest: &str) -> Result<Parts, &'static str> {
    let (cost, coded) = rest.split_once('$').ok_or(BROKEN_BCRYPT)?;
    let cost = match cost.len() {
        2 => number(cost).ok_or(BROKEN_BCRYPT)?,
        _ => return Err(BROKEN_BCRYPT),
    };
    if coded.len() != 53 || !coded.is_ascii() || cost < 4 {
        return Err(BROKEN_BCRYPT);
    }
    if cost > MAX_BCRYPT_COST {
        return Err("has a bcrypt cost of more than 15");
    }
    let (mut salt, mut sum) = ([0; 16], [0; 23]);
    for (coded, bytes) in [(&coded[..22], &mut salt[..]), (&coded[22..], &mut sum[..])] {
        match Base64Bcrypt::decode(coded, bytes) {
            Ok(read) if read.len() == coded.len() * 3 / 4 => {}
            _ => return Err(BROKEN_BCRYPT),
        }
    }
    Ok(Parts::Bcrypt { cost, salt, sum })
}

/// What follows `$argon2id$`: `v=19$m=<KiB>,t=<passes>,p=<lanes>$<salt>$<sum>`.
fn argon2id(rest: &str) -> Result<Parts, &'static str> {
    let rest = rest
        .strip_prefix("v=19$")
        .ok_or("is an argon2id hash of a version other than 19")?;
    let mut parts = rest.split('$');
    let (Some(costs), Some(salt), Some(sum), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(BROKEN_ARGON2);
    };
    let mut costs = costs.split(',');
    let mut cost = |name| number(costs.next()?.strip_prefix(name)?);
    let (Some(memory), Some(passes), Some(lanes)) = (cost("m="), cost("t="), cost("p=")) else {
        return Err(BROKEN_ARGON2);
    };
    if costs.next().is_some() {
        return Err(BROKEN_ARGON2);
    }
    if memory > MAX_ARGON2_MEMORY || passes > MAX_ARGON2_PASSES {
        return Err("is an argon2id hash of more than 256 MiB (m=262144) or 10 passes (t=10)");
    }
    let decode = |coded: &str| Base64Unpadded::decode_vec(coded).map_err(|_| BROKEN_ARGON2);
    let (salt, sum) = (decode(salt)?, decode(sum)?);
    // Shorter ones say too little, and nothing writes longer ones.
    if !(8..=64).contains(&salt.len()) || !(16..=64).contains(&sum.len()) {
        return Err(BROKEN_ARGON2);
    }
    let params = Params::new(memory, passes, lanes, Some(sum.len())).map_err(|_| BROKEN_ARGON2)?;
    Ok(Parts::Argon2id {
        params,
        salt: salt.into(),
        sum: sum.into(),
    })
}

/// Digits alone: `parse` takes a sign too.
fn number(digits: &str) -> Option<u32> {
    let all = digits.bytes().all(|b| b.is_ascii_digit());
    all.then(|| digits.parse().ok())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Hashes that other programs made, and their passwords.
    const KNOWN: [(&str, &str); 6] = [
        // jBCrypt's test vectors, `$2b$` and `$2y$` being other names for the same.
        (
            "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.",
            "",
        ),
        (
            "$2b$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe",
            "a",
        ),
        (
            "$2y$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i",
            "abc",
        ),
        // `htpasswd -nbBC 4 bob 'pässword'`.
        (
            "$2y$04$DsIBGUb8HtdoJcPTviIrKOaBDrGNHKHQtvBqC0Xy6VmBmgSSR2Hfq",
            "pässword",
        ),
        // The tests of the reference implementation of argon2.
        (
            "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4",
            "password",
        ),
        (
            "$argon2id$v=19$m=256,t=2,p=2$c29tZXNhbHQ$bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc",
            "password",
        ),
    ];

    #[test]
    fn hashes_of_other_programs_verify_their_password_alone() {
        for (text, password) in KNOWN {
            let hash = Hash::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(hash.verify(password.as_bytes()), Some(true), "{text}");
            let longer = format!("{password}x");
            assert_eq!(hash.verify(longer.as_bytes()), Some(false), "{text}");
            assert_eq!(hash.text(), text);
            assert_eq!(format!("{hash:?}"), "Hash(..)");
        }
    }

    #[test]
    fn the_part_of_a_password_that_bcrypt_reads_is_not_the_password() {
        let made = ::bcrypt::bcrypt(4, [7; 16], &[b'x'; 72]);
        let text = format!(
            "$2b$04${}{}",
            Base64Bcrypt::encode_string(&[7; 16]),
            Base64Bcrypt::encode_string(&made[..23])
        );
        let hash = Hash::parse(&text).unwrap();
        assert_eq!(hash.verify(&[b'x'; 72]), Some(true));
        for others in [71, 73, 100] {
            let right = hash.verify(&vec![b'x'; others]);
            assert_eq!(right, Some(false), "{others}");
        }
    }

    #[test]
    fn what_is_no_hash_is_refused_without_a_word_of_it() {
        let [salt, sum] = ["c29tZXNhbHQ", "nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4"];
        let bcrypt = &KNOWN[0].0[7..];
        for (text, message) in [
            ("hunter2".to_owned(), NOT_A_HASH),
            (String::new(), NOT_A_HASH),
            ("$apr1$tJWKqVXk$x".to_owned(), NOT_A_HASH),
            ("{SHA}qUqP5cyxm6YcTAhz05Hph5gvu9M=".to_owned(), NOT_A_HASH),
            (format!("$2x$06${bcrypt}"), NOT_A_HASH),
            (
                format!("$argon2i$v=19$m=256,t=2,p=1${salt}${sum}"),
                NOT_A_HASH,
            ),
            (format!("$2y$16${bcrypt}"), "cost of more than 15"),
            (format!("$2y$31${bcrypt}"), "cost of more than 15"),
            (format!("$2y$99${bcrypt}"), "cost of more than 15"),
            (format!("$2y$03${bcrypt}"), BROKEN_BCRYPT),
            (format!("$2y$6${bcrypt}"), BROKEN_BCRYPT),
            (format!("$2y$+6${bcrypt}"), BROKEN_BCRYPT),
            (format!("$2y$06${bcrypt}."), BROKEN_BCRYPT),
            (format!("$2y$06${}", &bcrypt[1..]), BROKEN_BCRYPT),
            (format!("$2y$06$é{}", &bcrypt[2..]), BROKEN_BCRYPT),
            (
                format!("$argon2id$v=16$m=256,t=2,p=1${salt}${sum}"),
                "version",
            ),
            (format!("$argon2id$m=256,t=2,p=1${salt}${sum}"), "version"),
            (
                format!("$argon2id$v=19$m=262145,t=2,p=1${salt}${sum}"),
                "256 MiB",
            ),
            (
                format!("$argon2id$v=19$m=256,t=11,p=1${salt}${sum}"),
                "10 passes",
            ),
            (
                format!("$argon2id$v=19$m=256,t=0,p=1${salt}${sum}"),
                BROKEN_ARGON2,
            ),
            (
                format!("$argon2id$v=19$m=256,t=2,p=0${salt}${sum}"),
                BROKEN_ARGON2,
            ),
            // Eight blocks a lane at least, whatever the product overflows to.
            (
                format!("$argon2id$v=19$m=256,t=2,p=33${salt}${sum}"),
                BROKEN_ARGON2,
            ),
            (
                format!("$argon2id$v=19$m=256,t=2,p=536870912${salt}${sum}"),
                BROKEN_ARGON2,
            ),
            (
                format!("$argon2id$v=19$m=99999999999,t=2,p=1${salt}${sum}"),
                BROKEN_ARGON2,
            ),
            (
                format!("$argon2id$v=19$t=2,m=256,p=1${salt}${sum}"),
                BROKEN_ARGON2,
            ),
            (
                format!("$argon2id$v=19$m=256,t=2,p=1,keyid=a${salt}${sum}"),
                BROKEN_ARGON2,
            ),
            (
                format!("$argon2id$v=19$m=256,t=2,p=1${salt}"),
                BROKEN_ARGON2,
            ),
            (
                format!("$argon2id$v=19$m=256,t=2,p=1${salt}${sum}$"),
                BROKEN_ARGON2,
            ),
            (
                format!("$argon2id$v=19$m=256,t=2,p=1$c2hvcnQ${sum}"),
                BROKEN_ARGON2,
            ),
            (
                format!("$argon2id$v=19$m=256,t=2,p=1${salt}$c2hvcnQ"),
                BROKEN_ARGON2,
            ),
            (
                format!("$argon2id$v=19$m=256,t=2,p=1${salt}${sum}="),
                BROKEN_ARGON2,
            ),
        ] {
            let error = Hash::parse(&text).expect_err(&text);
            assert!(error.contains(message), "{text}: {error}");
        }
        // An argon2id sum may have any length from 16 bytes on, and a cut one is right for no
        // password.
        for (text, _) in KNOWN {
            let least = match text.rfind('$') {
                Some(sum) if text.starts_with("$argon2id") => sum + 1 + 22,
                _ => text.len(),
            };
            for cut in 0..least {
                assert!(Hash::parse(&text[..cut]).is_err(), "{}", &text[..cut]);
            }
        }
    }

    impl Hash {
        /// How much work a check is, with one pass over 8 KiB as 1.
        fn work(&self) -> u32 {
            match &self.parts {
                Parts::Bcrypt { cost, .. } => 1 << (cost - 4),
                Parts::Argon2id { params, .. } => params.m_cost() / 8 * params.t_cost(),
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        /// Whatever a file has in place of a hash, reading it fails or a check comes to an end.
        #[test]
        fn a_broken_hash_never_panics(
            which in 0..KNOWN.len(),
            at in any::<prop::sample::Index>(),
            gone in 0usize..4,
            put in "[$=,./+0-9a-zé\u{0}]{0,4}",
            cut in any::<prop::sample::Index>(),
            whole in prop::bool::weighted(0.8),
        ) {
            let mut text: Vec<char> = KNOWN[which].0.chars().collect();
            let at = at.index(text.len());
            let end = (at + gone).min(text.len());
            text.splice(at..end, put.chars());
            if !whole {
                text.truncate(cut.index(text.len() + 1));
            }
            let text: String = text.into_iter().collect();
            if let Ok(hash) = Hash::parse(&text)
                && hash.work() <= 64
            {
                hash.verify(b"password");
            }
        }

        #[test]
        fn text_that_is_no_hash_never_panics(text in "(\\$(2[aby]|argon2id)\\$)?\\PC{0,80}") {
            prop_assert!(Hash::parse(&text).is_err());
        }
    }
}
