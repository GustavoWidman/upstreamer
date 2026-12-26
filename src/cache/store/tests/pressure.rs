//! The store under random operations, against a plain map, and under several cores at once.

use super::*;
use crate::runtime::testing::disruptive_section;
use proptest::prelude::*;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;

/// What an object's bytes are derived from. Its head has all three numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Content {
    key: u64,
    variant: u8,
    version: u64,
}

impl Content {
    fn head(self) -> Vec<u8> {
        let mut head = vec![self.variant];
        head.extend(self.key.to_le_bytes());
        head.extend(self.version.to_le_bytes());
        head
    }

    fn read(head: &[u8]) -> Content {
        let number = |at: usize| u64::from_le_bytes(head[at..at + 8].try_into().unwrap());
        Content {
            key: number(1),
            variant: head[0],
            version: number(9),
        }
    }

    fn word(self, at: usize) -> [u8; 8] {
        let mixed = self.key << 40 ^ self.version << 8 ^ u64::from(self.variant);
        (mixed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ at as u64).to_le_bytes()
    }

    /// Mostly small, some over [`SMALL_BODY`], a few with a segment of their own.
    fn len(self) -> usize {
        let mixed = (self.key ^ self.version << 3).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
        let len = match mixed % 16 {
            0 => 300_000,
            1..4 => 70_000,
            _ => 9_000,
        };
        len + mixed as usize % 1000 * 8
    }

    fn body(self) -> Vec<u8> {
        (0..self.len() / 8).flat_map(|at| self.word(at)).collect()
    }

    fn check_sent(self, body: &Stored) {
        self.check(&bytes_of(body, self.len()));
    }

    fn check(self, body: &[u8]) {
        assert_eq!(body.len(), self.len(), "{self:?}");
        let mut words = body.as_chunks().0.iter().enumerate();
        assert!(words.all(|(at, word)| *word == self.word(at)), "{self:?}");
    }
}

#[derive(Clone, Debug)]
enum Op {
    Lead(u64, u8),
    /// Ends the fill at this place of those in flight.
    Publish(usize),
    Freshen(usize, u64, u8),
    Drop(usize),
    Invalidate(u64),
    Remove(u64, u8),
    Lookup(usize, u64, u8, bool),
    Release,
    Clear,
    Evict,
    Sweep,
}

fn op() -> impl Strategy<Value = Op> {
    let (key, variant) = (0..6u64, 0..2u8);
    prop_oneof![
        8 => (key.clone(), variant.clone()).prop_map(|(k, v)| Op::Lead(k, v)),
        8 => (0..4usize).prop_map(Op::Publish),
        3 => (0..2usize, key.clone(), variant.clone()).prop_map(|(l, k, v)| Op::Freshen(l, k, v)),
        1 => (0..4usize).prop_map(Op::Drop),
        2 => key.clone().prop_map(Op::Invalidate),
        1 => (key.clone(), variant.clone()).prop_map(|(k, v)| Op::Remove(k, v)),
        12 => (0..2usize, key, variant, prop::bool::ANY)
            .prop_map(|(l, k, v, hold)| Op::Lookup(l, k, v, hold)),
        2 => Just(Op::Release),
        1 => Just(Op::Clear),
        4 => Just(Op::Evict),
        2 => Just(Op::Sweep),
    ]
}

/// Three URIs of two keys each, so keys share a hash.
fn uri_of(key: u64) -> u64 {
    key / 2
}

/// The latest object stored of each key and variant: the version in its head, and the content
/// its body was made from.
type Model = HashMap<(u64, u8), (u64, Content)>;

fn check_against(model: &Model, key: u64, variant: u8, object: &Object<u32>) -> Content {
    let head = Content::read(object.head());
    assert_eq!((head.key, head.variant), (key, variant));
    let (version, body) = model[&(key, variant)];
    assert_eq!(head.version, version);
    body.check(&object.bytes());
    body
}

fn run_model(store: &Kept, ops: Vec<Op>) {
    let locals = [(); 2].map(|()| Local::new(store.store.clone()));
    let mut model = Model::new();
    let mut fills: Vec<(Content, FillGuard<u32>)> = Vec::new();
    let mut held = VecDeque::new();
    let mut version = 0;
    for op in ops {
        match op {
            Op::Lead(key, variant) => {
                version += 1;
                let content = Content {
                    key,
                    variant,
                    version,
                };
                // Any object found is taken as stale.
                let found = locals[0].lookup(uri_of(key), &key.to_le_bytes(), starts(variant));
                let key = key.to_le_bytes();
                let role = store.fill(
                    uri_of(content.key),
                    &key,
                    0,
                    found.as_deref(),
                    starts(variant),
                    starts(variant),
                );
                if let Role::Lead(mut guard) = role {
                    let len = content.len();
                    let length = version.is_multiple_of(2).then_some(len);
                    if guard.head(&content.head(), 0, length) {
                        fills.push((content, guard));
                    }
                }
            }
            Op::Publish(at) if at < fills.len() => {
                let (content, mut guard) = fills.remove(at);
                let id = (content.key, content.variant);
                let later = model.get(&id).is_some_and(|(v, _)| *v > content.version);
                if content.body().chunks(7_000).all(|piece| guard.push(piece))
                    && publish(guard, starts(content.variant))
                {
                    assert!(!later, "{content:?} over a later one");
                    model.insert(id, (content.version, content));
                }
            }
            Op::Drop(at) if at < fills.len() => drop(fills.remove(at)),
            Op::Publish(_) | Op::Drop(_) => {}
            Op::Freshen(local, key, variant) => {
                let (uri, bytes) = (uri_of(key), key.to_le_bytes());
                let Some(stale) = locals[local].lookup(uri, &bytes, starts(variant)) else {
                    continue;
                };
                let body = check_against(&model, key, variant, &stale);
                let role = store.fill(
                    uri,
                    &bytes,
                    0,
                    Some(&stale),
                    starts(variant),
                    starts(variant),
                );
                if let Role::Lead(guard) = role {
                    version += 1;
                    let head = Content {
                        key,
                        variant,
                        version,
                    };
                    if guard.freshen(&stale, &head.head(), 0, starts(variant)) {
                        model.insert((key, variant), (version, body));
                    }
                }
            }
            Op::Invalidate(key) => {
                store.invalidate(uri_of(key));
                model.retain(|(k, _), _| uri_of(*k) != uri_of(key));
                for (content, guard) in fills.extract_if(.., |(c, _)| uri_of(c.key) == uri_of(key))
                {
                    let mut guard = guard;
                    assert!(content.body().chunks(7_000).all(|piece| guard.push(piece)));
                    assert!(!publish(guard, starts(content.variant)));
                }
            }
            Op::Remove(key, variant) => {
                let found = locals[1].lookup(uri_of(key), &key.to_le_bytes(), starts(variant));
                if let Some(object) = found {
                    store.remove(&object);
                    model.remove(&(key, variant));
                }
            }
            Op::Lookup(local, key, variant, hold) => {
                let bytes = key.to_le_bytes();
                let found = locals[local].lookup(uri_of(key), &bytes, starts(variant));
                if let Some(object) = found {
                    let content = check_against(&model, key, variant, &object);
                    if hold {
                        held.push_back((content, object.body()));
                    }
                }
            }
            Op::Release => drop(held.pop_front()),
            Op::Clear => {
                store.clear();
                model.clear();
                fills.clear();
            }
            Op::Evict => {
                store.evict();
                if store.disk.is_some() {
                    disk::evict(store);
                }
            }
            Op::Sweep => locals.iter().for_each(Local::sweep),
        }
        assert!(store.stats().bytes <= 8 * WIDE);
        assert!(store.stats().objects as usize <= model.len());
        held.iter()
            .for_each(|(content, body)| content.check_sent(body));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn a_store_has_the_latest_of_each_key_or_nothing(ops in prop::collection::vec(op(), 1..120)) {
        run_model(&Kept { store: store_of(8, WIDE), dir: None }, ops);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    #[test]
    fn a_store_on_disk_has_the_latest_of_each_key_or_nothing(
        ops in prop::collection::vec(op(), 1..120),
    ) {
        run_model(&disk::store_of(8, WIDE), ops);
    }
}

const KEYS: u64 = 96;

/// The origin of the stress test, and what readers may rely on.
struct World {
    store: Arc<Store<u32>>,
    /// The version the origin has of each key.
    origin: Vec<AtomicU64>,
    /// The version below which an invalidation that has returned leaves nothing.
    floor: Vec<AtomicU64>,
    stop: AtomicBool,
    hits: AtomicU64,
    stored: AtomicU64,
    followed: AtomicU64,
}

/// One core: looks keys up, fetches what is missing, changes some, and holds bodies.
async fn core(world: Arc<World>, seed: u64) {
    let (store, local) = (&world.store, Rc::new(Local::new(world.store.clone())));
    let keeper = tokio::task::spawn_local({
        let local = local.clone();
        async move { local.keep().await }
    });
    let mut held: VecDeque<(Content, Stored)> = VecDeque::new();
    let mut random = seed;
    while !world.stop.load(Relaxed) {
        random = random
            .wrapping_mul(0x5851_F42D_4C95_7F2D)
            .wrapping_add(seed | 1);
        let (dice, key) = (random >> 40, (random >> 33) % KEYS);
        // Some keys are asked for far more than others.
        let key = if dice.is_multiple_of(2) { key % 8 } else { key };
        let (uri, bytes) = (uri_of(key), key.to_le_bytes());
        let at = key as usize;
        if dice % 64 == 5 {
            let version = world.origin[at].fetch_add(1, SeqCst) + 1;
            store.invalidate(uri);
            world.floor[at].fetch_max(version, SeqCst);
        }
        let floor = world.floor[at].load(SeqCst);
        let mut stale = None;
        if let Some(object) = local.lookup(uri, &bytes, every) {
            let content = Content::read(object.head());
            assert_eq!(content.key, key);
            assert!(content.version >= floor, "{content:?} is under {floor}");
            assert!(local.read(&object), "the disk is fine");
            let body = object.body();
            content.check_sent(&body);
            world.hits.fetch_add(1, Relaxed);
            if dice % 8 == 1 {
                held.push_back((content, body));
            }
            if dice % 32 != 2 {
                tokio::task::yield_now().await;
                continue;
            }
            stale = Some(object);
        }
        match store.fill(uri, &bytes, 0, stale.as_deref(), every, every) {
            Role::Lead(mut guard) => {
                let content = Content {
                    key,
                    variant: 0,
                    version: world.origin[at].load(SeqCst),
                };
                tokio::task::yield_now().await;
                let stored = match stale {
                    Some(stale) if Content::read(stale.head()) == content => {
                        guard.freshen(&stale, &content.head(), 0, every)
                    }
                    _ if dice % 32 == 3 => false,
                    _ => {
                        let length = dice.is_multiple_of(3).then(|| content.len());
                        guard.head(&content.head(), 0, length)
                            && content.body().chunks(16_000).all(|piece| guard.push(piece))
                            && guard.publish(every)
                    }
                };
                world.stored.fetch_add(stored.into(), Relaxed);
            }
            Role::Follow(follow) => {
                world.followed.fetch_add(1, Relaxed);
                let deadline = Instant::now() + Duration::from_secs(5);
                follow.wait(deadline, every).await;
            }
            Role::Alone | Role::Again => {}
        }
        if (held.len() > 8 || dice % 16 == 4)
            && let Some((content, body)) = held.pop_front()
        {
            content.check_sent(&body);
        }
        tokio::task::yield_now().await;
    }
    for (content, body) in held {
        content.check_sent(&body);
    }
    drop(local);
    keeper.abort();
    let _ = keeper.await;
}

/// Until so many responses have been stored, or for so long.
fn stress(kept: &Kept, most: u64, time: Duration) {
    let budget = 8 * WIDE;
    let numbers = |first| (0..KEYS).map(|_| AtomicU64::new(first)).collect();
    let world = Arc::new(World {
        store: kept.store.clone(),
        origin: numbers(1),
        floor: numbers(0),
        stop: AtomicBool::new(false),
        hits: AtomicU64::new(0),
        stored: AtomicU64::new(0),
        followed: AtomicU64::new(0),
    });
    let cores: Vec<_> = (0..4)
        .map(|seed| {
            let world = world.clone();
            std::thread::spawn(move || {
                let tasks = tokio::task::LocalSet::new();
                tasks.block_on(&runtime(false), core(world, 0x1234_5678 + 2 * seed))
            })
        })
        .collect();
    let start = std::time::Instant::now();
    let done = || start.elapsed() >= time || world.stored.load(Relaxed) >= most;
    while !done() && !cores.iter().any(|core| core.is_finished()) {
        assert!(world.store.stats().bytes <= budget);
        std::thread::sleep(Duration::from_micros(200));
    }
    world.stop.store(true, Relaxed);
    for core in cores {
        core.join().unwrap();
    }
    let stats = world.store.stats();
    let counts = [&world.hits, &world.stored, &world.followed].map(|n| n.load(Relaxed));
    println!("hits, stored, followed: {counts:?}; {stats:?}");
    assert!(counts.iter().all(|&n| n > 0), "{counts:?}");
    assert!(stats.evictions > 0);

    // Nothing is left behind: not an object, a byte of a copy, or a range of the region.
    world.store.shutdown();
    if let Some(disk) = &world.store.disk {
        assert!(disk.join(Duration::from_secs(20)));
        assert!(kept.segments().is_empty());
    }
    assert_eq!(world.store.stats().objects, 0);
    assert_eq!(world.store.stats().bytes, 0);
    assert_eq!(world.store.copies.load(Relaxed), 0);
}

#[test]
fn cores_share_a_store_under_pressure() {
    let _alone = disruptive_section();
    let store = Kept {
        store: store_of(8, WIDE),
        dir: None,
    };
    stress(&store, u64::MAX, Duration::from_secs(2));
}

/// Some 60 MB written, which is seven times its size.
#[test]
fn cores_share_a_store_on_disk_under_pressure() {
    let _alone = disruptive_section();
    let store = disk::store_of(8, WIDE);
    stress(&store, 1500, Duration::from_secs(20));
}

#[test]
#[ignore = "takes a minute"]
fn cores_share_a_store_under_pressure_for_a_minute() {
    let _alone = disruptive_section();
    let store = Kept {
        store: store_of(8, WIDE),
        dir: None,
    };
    stress(&store, u64::MAX, Duration::from_secs(60));
}
