//! Whether a password is right, for the whole process: the threads that hash, the logins that
//! wait for them, and those that were right before.
//!
//! A hash takes a thread tens of milliseconds and much memory, by design, and anyone can ask for
//! one. So it never runs on a core. A few threads of their own hash one password at a time each,
//! and that bounds the time and the memory whatever clients do: a client that leaves takes its
//! login out of the queue, and stops no hash that has begun. The queue has room for a few logins of
//! each network and a few hundred in all.
//!
//! **Every request has the password, and one hash is enough.** A login that was right is
//! remembered by a digest that only this process can make, first by the core and then for all. The
//! digest covers the stored hash, so a login ends with the reload that changes or removes it.
//! Nothing else ends one, as that would put a user behind whoever fills the queue. Requests with
//! the same login that come while it waits, or is hashed, share the answer.
//!
//! **A name tells nothing.** An unknown one costs the hash of some user of the step, always the
//! same one, and fails whatever the password.

use super::password::Hash;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use rustc_hash::FxHashMap;
use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// The most threads that hash.
const MAX_THREADS: usize = 4;
/// The most logins of one network (`{remote_net}`) that wait for a thread.
const MAX_WAITING_OF_NET: usize = 8;
/// The most that wait in all.
const MAX_WAITING: usize = 256;
/// The logins remembered, by each core and for all of them.
const MAX_REMEMBERED: usize = 1024;
/// The time from one line in the log about missing memory to the next.
const BETWEEN_COMPLAINTS: Duration = Duration::from_secs(60);

/// A user, the stored hash and a password, as one value that nobody can work back from or make
/// without the key of this process.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Digest([u8; 32]);

/// Logins that were right. The least recently used one goes for a new one.
#[derive(Default)]
pub(crate) struct Remembered {
    /// When each was last used, by `uses`.
    logins: FxHashMap<Digest, u64>,
    uses: u64,
}

impl Remembered {
    pub fn knows(&mut self, login: &Digest) -> bool {
        self.uses += 1;
        let used = self.logins.get_mut(login).map(|used| *used = self.uses);
        used.is_some()
    }

    pub fn add(&mut self, login: Digest) {
        if self.logins.len() >= MAX_REMEMBERED && !self.logins.contains_key(&login) {
            let oldest = self.logins.iter().min_by_key(|(_, used)| **used);
            if let Some(oldest) = oldest.map(|(login, _)| *login) {
                self.logins.remove(&oldest);
            }
        }
        self.uses += 1;
        self.logins.insert(login, self.uses);
    }
}

/// A login to check.
pub(crate) struct Login {
    pub digest: Digest,
    pub net: IpAddr,
    /// What the password is hashed for: the user's, or for an unknown name anyone's.
    pub hash: Arc<Hash>,
    pub known: bool,
    pub password: Zeroizing<Vec<u8>>,
}

/// What comes of asking about one.
pub(crate) enum Asked {
    /// It is remembered.
    Right,
    /// The answer comes from a thread, or none when it had no memory to find out.
    Waits(oneshot::Receiver<bool>),
    /// There is no room in the queue.
    Full,
}

/// The requests that wait for one login.
type Waiting = Vec<oneshot::Sender<bool>>;

#[derive(Default)]
struct Queue {
    threads: usize,
    remembered: Remembered,
    logins: VecDeque<(Login, Waiting)>,
    /// The logins being hashed, one a thread at most.
    hashing: Vec<(Digest, Waiting)>,
    /// When the log last had a word about missing memory.
    complained: Option<Instant>,
}

impl Queue {
    /// Takes the next login that someone waits for.
    fn next(&mut self) -> Option<Login> {
        self.forget_abandoned();
        let (login, waiting) = self.logins.pop_front()?;
        self.hashing.push((login.digest, waiting));
        Some(login)
    }

    fn forget_abandoned(&mut self) {
        self.logins
            .retain(|(_, waiting)| waiting.iter().any(|request| !request.is_closed()));
    }

    /// Notes what came of a login that [`Queue::next`] gave. Returns who waits for the answer.
    fn done(&mut self, digest: Digest, right: Option<bool>) -> Waiting {
        if right == Some(true) {
            self.remembered.add(digest);
        }
        let at = self.hashing.iter().position(|(other, _)| *other == digest);
        at.map_or_else(Vec::new, |at| self.hashing.swap_remove(at).1)
    }
}

pub(crate) struct Logins {
    key: hmac::Key,
    names: RandomState,
    queue: Mutex<Queue>,
    /// Told of each login that is added to the queue.
    added: Condvar,
    #[cfg(test)]
    hashes: std::sync::atomic::AtomicUsize,
}

static LOGINS: LazyLock<Arc<Logins>> = LazyLock::new(Arc::default);

/// The logins of the process.
pub(crate) fn logins() -> &'static Arc<Logins> {
    &LOGINS
}

impl Default for Logins {
    fn default() -> Logins {
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new());
        Logins {
            key: key.expect("the system gives random bytes"),
            names: RandomState::new(),
            queue: Mutex::default(),
            added: Condvar::new(),
            #[cfg(test)]
            hashes: Default::default(),
        }
    }
}

impl Logins {
    /// Starts the threads, unless they run: half as many as there are `cpus`, and four at most.
    /// They live as long as the process, and nothing waits for them: a process that stops in the
    /// middle of a hash is gone all the same.
    ///
    /// They inherit the CPUs of the caller, which must not be a core.
    pub fn start(self: &Arc<Logins>, cpus: usize) {
        let mut queue = self.queue();
        while queue.threads < (cpus / 2).clamp(1, MAX_THREADS) {
            let logins = self.clone();
            let thread = std::thread::Builder::new().name("login".into());
            if let Err(e) = thread.spawn(move || logins.work()) {
                crate::log::error!(
                    "{} threads check passwords, and no more start: {e}",
                    queue.threads
                );
                return;
            }
            queue.threads += 1;
        }
    }

    fn work(&self) {
        let mut queue = self.queue();
        loop {
            let Some(login) = queue.next() else {
                queue = self.added.wait(queue).unwrap_or_else(|e| e.into_inner());
                continue;
            };
            drop(queue);
            self.answer(&login);
            queue = self.queue();
        }
    }

    /// Hashes the password of a login that [`Queue::next`] gave, and tells whoever waits. They get
    /// no answer when there is no memory for it.
    fn answer(&self, login: &Login) {
        let right = self.check(login);
        let mut queue = self.queue();
        let waiting = queue.done(login.digest, right);
        let complain = right.is_none()
            && queue
                .complained
                .is_none_or(|at| at.elapsed() >= BETWEEN_COMPLAINTS);
        if complain {
            queue.complained = Some(Instant::now());
        }
        drop(queue);
        if complain {
            crate::log::error!("no memory to check a password in; such logins get a 503");
        }
        for request in waiting {
            if let Some(right) = right {
                let _ = request.send(right);
            }
        }
    }

    /// `None` when there is no memory for it.
    fn check(&self, login: &Login) -> Option<bool> {
        #[cfg(test)]
        self.hashes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(login.hash.verify(&login.password)? && login.known)
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The digest of a login with the name `name`, for which `hash` is stored if it is `known`.
    pub fn digest(&self, known: bool, hash: &Hash, name: &[u8], password: &[u8]) -> Digest {
        let mut all = hmac::Context::with_key(&self.key);
        all.update(&[u8::from(known)]);
        for part in [hash.text().as_bytes(), name, password] {
            all.update(&(part.len() as u64).to_le_bytes());
            all.update(part);
        }
        let mut digest = [0; 32];
        digest.copy_from_slice(all.sign().as_ref());
        Digest(digest)
    }

    /// Which of `users` users, one or more, an unknown name is hashed for. Nobody can tell from
    /// outside.
    pub fn stand_in(&self, name: &[u8], users: usize) -> usize {
        (self.names.hash_one(name) % users as u64) as usize
    }

    /// Whether a login is right, now or later.
    pub fn ask(&self, login: Login) -> Asked {
        let mut queue = self.queue();
        let queue = &mut *queue;
        if queue.remembered.knows(&login.digest) {
            return Asked::Right;
        }
        let (request, answer) = oneshot::channel();
        let hashing = queue.hashing.iter_mut();
        let hashing = hashing.map(|(digest, waiting)| (*digest, waiting));
        let waiting = queue.logins.iter_mut();
        let waiting = waiting.map(|(login, waiting)| (login.digest, waiting));
        let same = hashing.chain(waiting).find(|(it, _)| *it == login.digest);
        if let Some((_, waiting)) = same {
            // Clients that come and leave take no memory for as long as the hash takes.
            if waiting.len() == waiting.capacity() {
                waiting.retain(|request| !request.is_closed());
            }
            waiting.push(request);
            return Asked::Waits(answer);
        }
        queue.forget_abandoned();
        let of_net = queue.logins.iter().filter(|(it, _)| it.net == login.net);
        let full = queue.logins.len() >= MAX_WAITING || of_net.count() >= MAX_WAITING_OF_NET;
        if full || queue.threads == 0 {
            return Asked::Full;
        }
        queue.logins.push_back((login, vec![request]));
        self.added.notify_one();
        Asked::Waits(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering::Relaxed;

    /// bcrypt of `a`, at the cost of 6.
    const HASH: &str = "$2b$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe";

    /// Logins whose threads are the test.
    fn idle() -> Arc<Logins> {
        let logins = Arc::<Logins>::default();
        logins.queue().threads = 1;
        logins
    }

    fn login(logins: &Logins, net: u8, name: &str, password: &str) -> Login {
        let hash = Arc::new(Hash::parse(HASH).unwrap());
        Login {
            digest: logins.digest(true, &hash, name.as_bytes(), password.as_bytes()),
            net: IpAddr::from([192, 0, 2, net]),
            hash,
            known: true,
            password: Zeroizing::new(password.into()),
        }
    }

    fn waits(asked: Asked) -> oneshot::Receiver<bool> {
        match asked {
            Asked::Waits(answer) => answer,
            Asked::Right => panic!("remembered"),
            Asked::Full => panic!("full"),
        }
    }

    /// One turn of a thread; whether there was something to do.
    fn turn(logins: &Logins) -> bool {
        let Some(login) = logins.queue().next() else {
            return false;
        };
        logins.answer(&login);
        true
    }

    #[test]
    fn the_least_recently_used_login_is_forgotten() {
        let digest = |n: usize| {
            let mut digest = [0; 32];
            digest[..8].copy_from_slice(&n.to_le_bytes());
            Digest(digest)
        };
        let mut remembered = Remembered::default();
        for n in 0..MAX_REMEMBERED {
            remembered.add(digest(n));
        }
        remembered.add(digest(5));
        assert!(remembered.knows(&digest(0)));
        remembered.add(digest(MAX_REMEMBERED));
        assert_eq!(remembered.logins.len(), MAX_REMEMBERED);
        assert!(!remembered.knows(&digest(1)));
        for n in [0, 2, 5, MAX_REMEMBERED] {
            assert!(remembered.knows(&digest(n)), "{n}");
        }
    }

    #[test]
    fn every_part_of_a_login_is_in_its_digest() {
        let (logins, other) = (idle(), idle());
        let hash = |text: &str| Hash::parse(text).unwrap();
        let (one, two) = (hash(HASH), hash(&HASH.replace("$2b$", "$2y$")));
        let all = [
            logins.digest(true, &one, b"ab", b"c"),
            logins.digest(false, &one, b"ab", b"c"),
            logins.digest(true, &two, b"ab", b"c"),
            logins.digest(true, &one, b"a", b"bc"),
            logins.digest(true, &one, b"ab", b"cd"),
            other.digest(true, &one, b"ab", b"c"),
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(all[..i].iter().all(|b| a != b), "{i}");
        }
        assert!(all[0] == logins.digest(true, &one, b"ab", b"c"));
    }

    #[test]
    fn requests_with_one_login_share_one_hash() {
        let logins = idle();
        for (password, right) in [("wrong", false), ("a", true)] {
            let before = logins.hashes.load(Relaxed);
            let mut answers: Vec<_> = (0..30)
                .map(|_| waits(logins.ask(login(&logins, 1, "u", password))))
                .collect();
            // One more comes while a thread hashes.
            let taken = logins.queue().next().unwrap();
            answers.push(waits(logins.ask(login(&logins, 1, "u", password))));
            logins.answer(&taken);
            for mut answer in answers {
                assert_eq!(answer.try_recv(), Ok(right));
            }
            assert!(!turn(&logins));
            assert_eq!(logins.hashes.load(Relaxed) - before, 1);
        }
        // Only the right one is remembered.
        let again = logins.ask(login(&logins, 2, "u", "a"));
        assert!(matches!(again, Asked::Right));
        waits(logins.ask(login(&logins, 2, "u", "wrong")));
    }

    #[test]
    fn a_login_with_an_unknown_name_fails_after_a_hash() {
        let logins = idle();
        for round in 1..=2 {
            let login = Login {
                known: false,
                ..login(&logins, 1, "nobody", "a")
            };
            let mut answer = waits(logins.ask(login));
            assert!(turn(&logins));
            assert_eq!(answer.try_recv(), Ok(false));
            assert_eq!(logins.hashes.load(Relaxed), round);
        }
    }

    #[test]
    fn a_check_without_memory_has_no_answer_and_is_not_remembered() {
        let logins = idle();
        // argon2id of `password`.
        let hash =
            "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4";
        let hash = Arc::new(Hash::parse(hash).unwrap());
        let login = |known| Login {
            digest: logins.digest(known, &hash, b"u", b"password"),
            hash: hash.clone(),
            known,
            ..login(&logins, 1, "u", "password")
        };
        for known in [true, false] {
            let mut answer = waits(logins.ask(login(known)));
            crate::auth::password::without_memory(|| assert!(turn(&logins)));
            assert_eq!(answer.try_recv(), Err(oneshot::error::TryRecvError::Closed));
            let mut answer = waits(logins.ask(login(known)));
            assert!(turn(&logins));
            assert_eq!(answer.try_recv(), Ok(known));
        }
    }

    #[test]
    fn an_unknown_name_has_one_stand_in() {
        let logins = idle();
        let of = |n: usize| logins.stand_in(n.to_string().as_bytes(), 7);
        let picked: std::collections::HashSet<usize> = (0..200).map(of).collect();
        assert_eq!(picked.len(), 7, "every user stands in for some names");
        assert!((0..200).all(|n| of(n) == of(n)));
    }

    #[test]
    fn the_queue_has_room_for_some_of_each_network_and_some_in_all() {
        let logins = idle();
        let mut kept = Vec::new();
        for net in 0..32 {
            for n in 0..MAX_WAITING_OF_NET {
                kept.push(waits(logins.ask(login(&logins, net, "u", &n.to_string()))));
            }
            // The passwords are the same ones for every network, and so are the hashes.
            if net == 0 {
                let more = logins.ask(login(&logins, net, "u", "one more"));
                assert!(matches!(more, Asked::Full));
            }
        }
        assert_eq!(logins.queue().logins.len(), MAX_WAITING_OF_NET);
        for net in 1..32 {
            for n in 0..MAX_WAITING_OF_NET {
                let name = format!("u{net}");
                kept.push(waits(logins.ask(login(
                    &logins,
                    net,
                    &name,
                    &n.to_string(),
                ))));
            }
        }
        assert_eq!(logins.queue().logins.len(), MAX_WAITING);
        let more = logins.ask(login(&logins, 99, "u", "one more"));
        assert!(matches!(more, Asked::Full));
        // A thread makes room by taking one.
        assert!(turn(&logins));
        kept.push(waits(logins.ask(login(&logins, 99, "u", "one more"))));
    }

    #[test]
    fn a_login_nobody_waits_for_is_not_hashed_and_takes_no_room() {
        let logins = idle();
        let ask = |password: &str| waits(logins.ask(login(&logins, 1, "u", password)));
        let left: Vec<_> = (0..MAX_WAITING_OF_NET)
            .map(|n| ask(&n.to_string()))
            .collect();
        drop(left);
        assert!(!turn(&logins), "nothing is left to hash");
        drop(ask("again"));
        // All of the network's room is there.
        let kept: Vec<_> = (10..10 + MAX_WAITING_OF_NET)
            .map(|n| ask(&n.to_string()))
            .collect();
        // One of two that share a login is enough.
        drop(ask("10"));
        let mut hashed = 0;
        while turn(&logins) {
            hashed += 1;
        }
        assert_eq!(hashed, MAX_WAITING_OF_NET);
        for mut answer in kept {
            assert_eq!(answer.try_recv(), Ok(false));
        }
        // One whose client leaves during the hash is hashed to its end, and remembered.
        let answer = ask("a");
        let taken = logins.queue().next().unwrap();
        drop(answer);
        let right = logins.check(&taken);
        assert_eq!(logins.queue().done(taken.digest, right).len(), 1);
        assert!(matches!(
            logins.ask(login(&logins, 1, "u", "a")),
            Asked::Right
        ));
    }

    #[test]
    fn requests_that_leave_a_shared_login_take_no_memory() {
        let logins = idle();
        let ask = || waits(logins.ask(login(&logins, 1, "u", "a")));
        let _kept = ask();
        for _ in 0..1000 {
            drop(ask());
        }
        assert!(logins.queue().logins[0].1.len() <= 8);
    }

    #[test]
    fn without_threads_nobody_waits() {
        let logins = Arc::<Logins>::default();
        assert!(matches!(
            logins.ask(login(&logins, 1, "u", "a")),
            Asked::Full
        ));
    }

    #[test]
    fn threads_are_started_once_and_answer() {
        let logins = Arc::<Logins>::default();
        for (cpus, threads) in [(1, 1), (3, 1), (4, 2), (64, 4), (2, 4)] {
            logins.start(cpus);
            assert_eq!(logins.queue().threads, threads, "{cpus} CPUs");
        }
        let asked = ["a", "b", "c", "d", "e"].map(|p| waits(logins.ask(login(&logins, 1, "u", p))));
        let answers = asked.map(|answer| answer.blocking_recv().unwrap());
        assert_eq!(answers, [true, false, false, false, false]);
        assert_eq!(logins.queue().hashing.len(), 0);
    }
}
