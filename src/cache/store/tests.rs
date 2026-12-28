use super::fill::{Follow, Head};
use super::index::Joined;
use super::*;
use crate::runtime::testing::thread_allocations;
use std::os::unix::fs::FileExt;
use std::rc::Rc;
use std::time::Duration;
use tokio::time::Instant;

mod disk;
mod handover;
mod pressure;

impl Meta for u32 {
    const LEN: usize = 4;
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
    fn read(bytes: &[u8]) -> Option<u32> {
        bytes.try_into().map(u32::from_le_bytes).ok()
    }
    fn variant(head: &[u8]) -> Option<&[u8]> {
        head.get(..1)
    }
    fn travels(key: &[u8]) -> bool {
        !key.starts_with(b"here")
    }
}

/// Four grains: a body over [`SMALL_BODY`] is just over a quarter of it.
const SEGMENT: usize = 256 * 1024;
/// A segment that several bodies over [`SMALL_BODY`] share.
const WIDE: usize = MIB;

fn store_of(segments: usize, segment: usize) -> Arc<Store<u32>> {
    let store = Store::with_segment(segments * segment, segment, None, None).unwrap();
    settle(&store);
    store
}

fn store() -> Arc<Store<u32>> {
    store_of(32, SEGMENT)
}

/// A store and, if it is on disk, its directory.
struct Kept {
    store: Arc<Store<u32>>,
    dir: Option<tempfile::TempDir>,
}

impl std::ops::Deref for Kept {
    type Target = Arc<Store<u32>>;
    fn deref(&self) -> &Arc<Store<u32>> {
        &self.store
    }
}

/// Runs each test on a store in memory and on one on disk.
macro_rules! on_both_kinds {
    ($($test:ident)*) => {
        mod in_memory {
            $(#[test] fn $test() { super::$test(super::Kept { store: super::store(), dir: None }) })*
        }
        mod on_disk {
            $(#[test] fn $test() { super::$test(super::disk::store()) })*
        }
    };
}

on_both_kinds! {
    a_published_response_is_found_on_every_core
    a_body_of_any_length_comes_back_whole
    keys_that_share_a_hash_are_apart
    the_least_recently_used_of_seventeen_variants_makes_way
    a_response_replaces_what_its_request_would_have_been_given
    a_page_with_one_variant_does_not_hide_a_later_one
    one_request_leads_and_the_others_follow
    a_guard_that_is_dropped_wakes_its_followers
    a_follower_waits_until_its_deadline
    a_head_that_does_not_answer_lets_the_follower_go
    a_response_that_answers_but_is_not_shared_has_no_followers
    a_key_is_marked_until_a_response_is_stored
    an_old_fill_takes_no_new_followers_and_stores_nothing_over_a_later_one
    an_old_fill_that_ends_first_is_stored_until_the_later_one_ends
    an_object_is_validated_by_as_many_at_once_as_fills_are_allowed
    a_marked_key_has_one_leader_and_no_followers
    marks_take_a_fixed_room
    copies_in_flight_are_bounded
    a_copy_takes_room_as_it_grows
    a_response_that_can_never_fit_is_refused_by_its_head
    a_body_shorter_or_longer_than_announced_is_not_stored
    an_invalidation_removes_every_variant_and_the_fills_in_flight
    a_purge_removes_what_it_picks_and_the_fills_in_flight
    a_freshened_object_has_a_new_head_over_the_same_body
    a_body_keeps_its_name_and_no_other_gets_it
}

/// Publishes, and says whether the response is stored now.
fn publish(guard: FillGuard<u32>, matches: impl Fn(&[u8], &u32) -> bool + Send + 'static) -> bool {
    let (store, uri, version) = (guard.store.clone(), guard.uri, guard.version());
    let published = guard.publish(matches);
    if store.disk.is_none() {
        return published;
    }
    disk::flush(&store);
    let index = store.shard(uri).lock();
    let mut slots = index.slots.get(&uri).into_iter().flatten();
    slots.any(|slot| slot.version == version)
}

/// Waits until the store's thread has nothing left to do.
fn settle(store: &Store<u32>) {
    let start = std::time::Instant::now();
    while store.segments.pool.is_short() {
        assert!(start.elapsed() < Duration::from_secs(20), "no memory");
        std::thread::yield_now();
    }
}

fn every(_: &[u8], _: &u32) -> bool {
    true
}

/// Matches a head that starts with `variant`.
fn starts(variant: u8) -> impl Fn(&[u8], &u32) -> bool + Copy {
    move |head, _| head[0] == variant
}

fn lead_as(
    store: &Arc<Store<u32>>,
    uri: u64,
    key: &[u8],
    matches: impl Fn(&[u8], &u32) -> bool,
) -> FillGuard<u32> {
    match store.fill(uri, key, 0, None, &matches, &matches) {
        Role::Lead(guard) => guard,
        other => panic!("not the leader but {}", name(&other)),
    }
}

fn lead(store: &Arc<Store<u32>>, uri: u64) -> FillGuard<u32> {
    lead_as(store, uri, b"key", every)
}

fn name(role: &Role<u32>) -> &'static str {
    match role {
        Role::Lead(_) => "lead",
        Role::Follow(_) => "follow",
        Role::Alone => "alone",
        Role::Again => "again",
    }
}

fn role(store: &Arc<Store<u32>>, uri: u64) -> &'static str {
    name(&store.fill(uri, b"key", 0, None, every, every))
}

fn follow(store: &Arc<Store<u32>>, uri: u64) -> Follow<u32> {
    match store.fill(uri, b"key", 0, None, every, every) {
        Role::Follow(follow) => follow,
        other => panic!("no follower but {}", name(&other)),
    }
}

/// Gives a fill its whole response and publishes it.
fn finish(mut guard: FillGuard<u32>, head: &[u8], body: &[u8]) -> bool {
    guard.head(head, 7, Some(body.len())) && guard.push(body) && publish(guard, every)
}

/// Stores a response that comes slowly enough for memory to be ready at its end.
fn put(store: &Arc<Store<u32>>, uri: u64, body: &[u8]) {
    let mut guard = lead(store, uri);
    assert!(guard.head(b"head", 7, Some(body.len())));
    settle(store);
    assert!(guard.push(body) && publish(guard, every));
}

impl Object<u32> {
    /// The whole body, however it is sent.
    fn bytes(&self) -> bytes::Bytes {
        bytes_of(&self.body(), self.body_len())
    }
}

fn bytes_of(body: &Stored, len: usize) -> bytes::Bytes {
    match body {
        Stored::Bytes(bytes) => bytes.clone(),
        Stored::File(from, at) => {
            let mut bytes = bytes::BytesMut::zeroed(len);
            let file = std::fs::File::from(from.fd().try_clone_to_owned().unwrap());
            file.read_exact_at(&mut bytes, *at).unwrap();
            bytes.freeze()
        }
    }
}

fn get(local: &Local<u32>, uri: u64) -> Option<Rc<Object<u32>>> {
    local.lookup(uri, b"key", every)
}

/// Retires segments until every one there was at the start has had its turn.
fn evict_round(store: &Store<u32>) {
    for _ in 0..store.segments.count() {
        store.evict();
    }
}

fn runtime(paused: bool) -> tokio::runtime::Runtime {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_time().start_paused(paused).build().unwrap()
}

fn a_published_response_is_found_on_every_core(store: Kept) {
    let (a, b) = (Local::new(store.clone()), Local::new(store.clone()));
    assert!(get(&a, 1).is_none());
    let mut guard = lead(&store, 1);
    assert!(guard.head(b"head", 7, None));
    assert!(guard.push(b"one "));
    assert!(guard.push(b""));
    assert!(guard.push(b"two"));
    assert!(publish(guard, every));
    for local in [&a, &b, &a] {
        let object = get(local, 1).unwrap();
        assert_eq!(object.head(), b"head");
        assert_eq!(*object.meta(), 7);
        assert_eq!(object.bytes(), "one two");
        assert_eq!(object.body_len(), 7);
    }
    assert_eq!(store.stats().objects, 1);
}

fn a_body_of_any_length_comes_back_whole(store: Kept) {
    let local = Local::new(store.clone());
    let quarter = store.segments.shared() - b"keyhead".len();
    for (uri, len) in [0, 1, 1023, quarter, quarter + 1, SEGMENT, 3 * SEGMENT]
        .into_iter()
        .enumerate()
    {
        let body: Vec<u8> = (0..len).map(|i| (i / 7) as u8).collect();
        for known in [None, Some(len)] {
            store.invalidate(uri as u64);
            let mut guard = lead(&store, uri as u64);
            assert!(guard.head(b"head", 7, known));
            assert!(body.chunks(10_000).all(|piece| guard.push(piece)));
            settle(&store);
            assert!(publish(guard, every), "{len} bytes, {known:?}");
            assert_eq!(get(&local, uri as u64).unwrap().bytes(), body);
        }
    }
}

#[test]
fn a_hit_takes_no_lock_and_allocates_nothing() {
    let store = store();
    let local = Local::new(store.clone());
    put(&store, 1, b"body");
    get(&local, 1).unwrap();
    // A hit that wanted a lock would wait for this thread.
    let locked = store.shard(1).lock();
    let before = thread_allocations();
    let body = get(&local, 1).unwrap().bytes();
    let missed = local.lookup(1, b"key", |_, _| false).is_none();
    assert_eq!(thread_allocations(), before);
    drop(locked);
    assert_eq!(body, "body");
    assert!(missed);
}

fn keys_that_share_a_hash_are_apart(store: Kept) {
    let local = Local::new(store.clone());
    for key in [b"a", b"b"] {
        assert!(finish(lead_as(&store, 1, key, every), b"head", key));
    }
    for _ in 0..2 {
        assert_eq!(local.lookup(1, b"a", every).unwrap().bytes(), "a");
        assert_eq!(local.lookup(1, b"b", every).unwrap().bytes(), "b");
        assert!(local.lookup(1, b"c", every).is_none());
    }
    let guard = lead_as(&store, 1, b"c", every);
    assert_eq!(name(&store.fill(1, b"d", 0, None, every, every)), "lead");
    drop(guard);
    store.invalidate(1);
    assert!(local.lookup(1, b"a", every).is_none());
    assert!(local.lookup(1, b"b", every).is_none());
}

fn the_least_recently_used_of_seventeen_variants_makes_way(store: Kept) {
    let local = Local::new(store.clone());
    let publish = |variant: u8| {
        let mut guard = lead_as(&store, 1, b"key", starts(variant));
        assert!(guard.head(&[variant], 0, None) && guard.push(&[variant]));
        assert!(publish(guard, starts(variant)));
    };
    let find = |variant| {
        local
            .lookup(1, b"key", starts(variant))
            .map(|o| o.bytes()[0])
    };
    (0..16).for_each(publish);
    assert_eq!(find(0), Some(0));
    publish(16);
    assert_eq!(find(1), None);
    for variant in [0, 2, 15, 16] {
        assert_eq!(find(variant), Some(variant));
    }
    assert_eq!(store.stats().objects, 16);
    assert_eq!(store.stats().evictions, 1);
}

fn a_response_replaces_what_its_request_would_have_been_given(store: Kept) {
    let local = Local::new(store.clone());
    for variant in [1, 2] {
        let mut guard = lead_as(&store, 1, b"key", starts(variant));
        assert!(guard.head(&[variant], 0, None));
        assert!(publish(guard, starts(variant)));
    }
    let stale = local.lookup(1, b"key", starts(1)).unwrap();
    let Role::Lead(mut guard) = store.fill(1, b"key", 0, Some(&stale), starts(1), starts(1)) else {
        panic!("a stale object is no answer");
    };
    assert!(guard.head(&[1, 1], 0, None));
    assert!(publish(guard, starts(1)));
    assert_eq!(local.lookup(1, b"key", starts(1)).unwrap().head(), [1, 1]);
    assert_eq!(local.lookup(1, b"key", starts(2)).unwrap().head(), [2]);
    assert_eq!(store.stats().objects, 2);
}

fn a_page_with_one_variant_does_not_hide_a_later_one(store: Kept) {
    let local = Local::new(store.clone());
    let publish = |head: &[u8]| {
        let mut guard = lead_as(&store, 1, b"key", |_, _| false);
        assert!(guard.head(head, 0, None));
        assert!(publish(guard, |_, _| false));
    };
    publish(b"old");
    publish(b"new");
    // Only the first of the two answers this request, and both the next.
    let old = local.lookup(1, b"key", |head, _| head == b"old");
    assert_eq!(old.unwrap().head(), b"old");
    assert_eq!(get(&local, 1).unwrap().head(), b"new");
}

fn one_request_leads_and_the_others_follow(store: Kept) {
    let guard = lead(&store, 1);
    let followers: Vec<_> = (0..3).map(|_| follow(&store, 1)).collect();
    assert_eq!(role(&store, 2), "lead", "another key");
    let waiting: Vec<_> = followers
        .into_iter()
        .map(|follow| {
            let store = store.clone();
            std::thread::spawn(move || {
                runtime(false).block_on(async {
                    let deadline = Instant::now() + Duration::from_secs(20);
                    let ended = follow.wait(deadline, every).await;
                    let local = Local::new(store);
                    (ended, get(&local, 1).map(|o| o.bytes()))
                })
            })
        })
        .collect();
    assert!(finish(guard, b"head", b"body"));
    for thread in waiting {
        let (ended, body) = thread.join().unwrap();
        assert_eq!(ended, Ended::Again);
        assert_eq!(body.unwrap(), "body");
    }
    // Stored between the lookup and the question.
    assert_eq!(role(&store, 1), "again");
}

fn a_guard_that_is_dropped_wakes_its_followers(store: Kept) {
    let guard = lead(&store, 1);
    let follower = follow(&store, 1);
    let waiting = std::thread::spawn(move || {
        runtime(false).block_on(async {
            let deadline = Instant::now() + Duration::from_secs(20);
            follower.wait(deadline, every).await
        })
    });
    drop(guard);
    assert_eq!(waiting.join().unwrap(), Ended::Again);
    assert_eq!(role(&store, 1), "lead");
}

fn a_follower_waits_until_its_deadline(store: Kept) {
    runtime(true).block_on(async {
        let _guard = lead(&store, 1);
        let start = Instant::now();
        let deadline = start + Duration::from_secs(3);
        assert_eq!(follow(&store, 1).wait(deadline, every).await, Ended::Alone);
        assert!(start.elapsed() >= Duration::from_secs(3));
    });
}

fn a_head_that_does_not_answer_lets_the_follower_go(store: Kept) {
    runtime(true).block_on(async {
        let mut guard = lead_as(&store, 1, b"key", starts(1));
        let Role::Follow(follow) = store.fill(1, b"key", 0, None, starts(2), starts(2)) else {
            panic!("the head is not known yet");
        };
        assert!(!follow.head_known());
        assert!(guard.head(&[1], 0, None));
        assert!(follow.head_known());
        let deadline = Instant::now() + Duration::from_secs(3);
        assert_eq!(follow.wait(deadline, starts(2)).await, Ended::Again);
        // It is no answer to this request, which leads its own, and is to another.
        let other = lead_as(&store, 1, b"key", starts(2));
        let same = store.fill(1, b"key", 0, None, starts(1), starts(1));
        assert_eq!(name(&same), "follow");
        assert!(publish(guard, starts(1)));
        drop(other);
    });
}

fn a_response_that_answers_but_is_not_shared_has_no_followers(store: Kept) {
    let local = Local::new(store.clone());
    put(&store, 1, b"body");
    let stale = get(&local, 1).unwrap();
    let never = |_: &[u8], _: &u32| false;
    let ask = || store.fill(1, b"key", 0, Some(&stale), every, never);
    let Role::Lead(mut first) = ask() else {
        panic!("the object cannot be served as it is");
    };
    assert_eq!(name(&ask()), "follow", "its head may be another");
    assert!(first.head(b"head", 0, None));
    assert_eq!(name(&ask()), "lead");
    assert!(publish(first, every));
    assert_eq!(name(&ask()), "again");
}

fn a_key_is_marked_until_a_response_is_stored(store: Kept) {
    assert!(!store.marked(1, b"key"));
    lead(&store, 1).refuse();
    assert!(store.marked(1, b"key") && !store.marked(1, b"other"));
    put(&store, 1, b"body");
    assert!(!store.marked(1, b"key"));
}

fn an_old_fill_takes_no_new_followers_and_stores_nothing_over_a_later_one(store: Kept) {
    runtime(true).block_on(async {
        let local = Local::new(store.clone());
        let old = lead(&store, 1);
        tokio::time::advance(Duration::from_secs(4)).await;
        assert_eq!(role(&store, 1), "follow");
        tokio::time::advance(Duration::from_secs(1)).await;
        let new = lead(&store, 1);
        assert!(finish(new, b"head", b"new"));
        assert!(!finish(old, b"head", b"old"));
        assert_eq!(get(&local, 1).unwrap().bytes(), "new");

        // Nor when the later response is gone again.
        store.invalidate(1);
        let old = lead(&store, 1);
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(finish(lead(&store, 1), b"head", b"new"));
        store.remove(&get(&local, 1).unwrap());
        assert!(!finish(old, b"head", b"old"));
        assert!(get(&local, 1).is_none());
    });
}

fn an_old_fill_that_ends_first_is_stored_until_the_later_one_ends(store: Kept) {
    runtime(true).block_on(async {
        let local = Local::new(store.clone());
        let old = lead(&store, 1);
        tokio::time::advance(Duration::from_secs(5)).await;
        let new = lead(&store, 1);
        assert!(finish(old, b"head", b"old"));
        assert_eq!(get(&local, 1).unwrap().bytes(), "old");
        assert!(finish(new, b"head", b"new"));
        assert_eq!(get(&local, 1).unwrap().bytes(), "new");
        assert_eq!(store.stats().objects, 1);
    });
}

/// As when each use of the object needs an answer of the origin.
fn an_object_is_validated_by_as_many_at_once_as_fills_are_allowed(store: Kept) {
    let local = Local::new(store.clone());
    put(&store, 1, b"body");
    let stale = get(&local, 1).unwrap();
    let lead = || store.validate(1, b"key", 0, &stale, every);
    let mut guards: Vec<_> = (0..16)
        .map(|_| match lead() {
            Role::Lead(guard) => guard,
            other => panic!("not a leader but {}", name(&other)),
        })
        .collect();
    assert_eq!(name(&lead()), "alone");
    let freshen = |guard: FillGuard<u32>, head: &[u8]| guard.freshen(&stale, head, 8, every);
    assert!(freshen(guards.remove(8), b"new"));
    assert!(!freshen(guards.remove(0), b"old"), "asked earlier");
    assert_eq!(get(&local, 1).unwrap().head(), b"new");
    assert_eq!(name(&lead()), "again", "it was replaced");
}

fn a_marked_key_has_one_leader_and_no_followers(store: Kept) {
    runtime(true).block_on(async {
        let guard = lead(&store, 1);
        let follower = follow(&store, 1);
        guard.refuse();
        let deadline = Instant::now() + Duration::from_secs(3);
        assert_eq!(follower.wait(deadline, every).await, Ended::Alone);

        let guard = lead(&store, 1);
        assert_eq!(role(&store, 1), "alone");
        drop(guard);
        tokio::time::advance(Duration::from_secs(120)).await;
        let guard = lead(&store, 1);
        assert_eq!(role(&store, 1), "follow", "the mark has ended");
        guard.refuse();

        // Storing a response ends it too.
        put(&store, 1, b"body");
        store.invalidate(1);
        let _guard = lead(&store, 1);
        assert_eq!(role(&store, 1), "follow");
    });
}

#[tokio::test]
async fn a_failure_is_told_and_leaves_no_mark() {
    let store = store();
    let guard = lead(&store, 1);
    let follower = follow(&store, 1);
    guard.fail();
    let deadline = Instant::now() + Duration::from_secs(5);
    assert_eq!(follower.wait(deadline, every).await, Ended::Failed);
    let _next = lead(&store, 1);
    assert_eq!(role(&store, 1), "follow");
}

fn marks_take_a_fixed_room(store: Kept) {
    // More than all shards have room for.
    for uri in 0..10_000 {
        lead(&store, uri).refuse();
    }
    let _guard = lead(&store, 9_999);
    assert_eq!(role(&store, 9_999), "alone", "the latest marks are there");
    let first = (0..100).filter(|&uri| {
        let _guard = lead(&store, uri);
        role(&store, uri) == "follow"
    });
    assert!(first.count() > 0, "earlier ones have made way");
}

fn copies_in_flight_are_bounded(store: Kept) {
    let half = store.largest() / 2;
    let mut first = lead(&store, 1);
    assert!(first.head(b"head", 0, Some(half)));
    assert!(first.push(&vec![0; half]));
    let mut second = lead(&store, 2);
    assert!(second.head(b"head", 0, None));
    let piece = [0; 50_000];
    let pushed = (0..).take_while(|_| second.push(&piece)).count() * piece.len();
    assert!(pushed < half && pushed > half / 2, "{pushed}");
    assert!(store.copies.load(Relaxed) <= store.largest());
    assert!(!second.push(b"more"), "it stays refused");
    assert_eq!(store.stats().no_room, 1);

    drop((first, second));
    assert_eq!(store.copies.load(Relaxed), 0);
    let mut all = lead(&store, 4);
    let most = store.largest() - 3;
    assert!(all.head(b"", 0, Some(most)));
    assert!(all.push(&vec![0; most]));
    assert_eq!(role(&store, 5), "alone", "no room for another copy");
}

/// A client that reads a large body slowly has a copy of what it was sent, no more.
fn a_copy_takes_room_as_it_grows(store: Kept) {
    let large = store.largest() / 2;
    let mut slow: Vec<_> = (0..8).map(|uri| lead(&store, uri)).collect();
    for guard in &mut slow {
        assert!(guard.head(b"head", 0, Some(large)));
        assert!(guard.push(b"the start of it"));
    }
    put(&store, 16, &vec![0; large / 2]);
    drop(slow);
    assert_eq!(store.copies.load(Relaxed), 0);
}

/// The key and the head count too.
fn a_response_that_can_never_fit_is_refused_by_its_head(store: Kept) {
    let most = store.largest() - b"keyhead".len();
    let mut guard = lead(&store, 1);
    assert!(guard.head(b"head", 0, Some(most)));
    drop(guard);
    assert!(!store.marked(1, b"key"));
    let mut guard = lead(&store, 1);
    assert!(!guard.head(b"head", 0, Some(most + 1)));
    drop(guard);
    assert!(store.marked(1, b"key"));
    assert_eq!(store.stats().no_room, 0);

    // One of unknown length that has grown past it.
    let mut guard = lead(&store, 2);
    assert!(guard.head(b"head", 0, None));
    let piece = [0; 50_000];
    let pushed = (0..).take_while(|_| guard.push(&piece)).count() * piece.len();
    assert!(pushed < store.largest());
    drop(guard);
    assert!(store.marked(2, b"key"));
}

fn a_body_shorter_or_longer_than_announced_is_not_stored(store: Kept) {
    for body in ["shor", "longer"] {
        let mut guard = lead(&store, 1);
        assert!(guard.head(b"head", 0, Some(5)));
        assert!(guard.push(body.as_bytes()));
        assert!(!publish(guard, every));
    }
    assert!(!publish(lead(&store, 1), every), "nor one without a head");
    assert_eq!(store.stats().objects, 0);
}

fn an_invalidation_removes_every_variant_and_the_fills_in_flight(store: Kept) {
    let local = Local::new(store.clone());
    for variant in [1, 2] {
        let mut guard = lead_as(&store, 1, b"key", starts(variant));
        assert!(guard.head(&[variant], 0, None));
        assert!(publish(guard, starts(variant)));
    }
    let stale = get(&local, 1).unwrap();
    let Role::Lead(revalidating) = store.fill(1, b"key", 0, Some(&stale), every, every) else {
        panic!("a stale object is no answer");
    };
    let missing = lead_as(&store, 1, b"other", every);
    store.invalidate(1);
    assert!(get(&local, 1).is_none());
    assert!(!revalidating.freshen(&stale, b"head", 1, every));
    let after = lead(&store, 1);
    assert!(!finish(missing, b"head", b"body"));
    assert!(finish(after, b"head", b"after"), "a later fill is not hit");
    assert_eq!(get(&local, 1).unwrap().bytes(), "after");
    assert_eq!(store.stats().objects, 1);
}

fn a_purge_removes_what_it_picks_and_the_fills_in_flight(store: Kept) {
    let local = Local::new(store.clone());
    // Under one hash too, and in more shards than one.
    for uri in 0..100 {
        for (key, variant) in [(b"key", 1), (b"key", 2), (b"oth", 1)] {
            let mut guard = lead_as(&store, uri, key, starts(variant));
            assert!(guard.head(&[variant], 0, None));
            assert!(publish(guard, starts(variant)));
        }
    }
    let found = |uri, key: &[u8]| local.lookup(uri, key, every);
    let stale = found(1, b"key").unwrap();
    let Role::Lead(revalidating) = store.fill(1, b"key", 0, Some(&stale), every, every) else {
        panic!("a stale object is no answer");
    };
    let by_key = lead(&store, 1000);
    let by_asked = lead_as(&store, 1000, b"asked", every);
    by_asked.asked(b"this".to_vec());
    let spared = lead_as(&store, 1000, b"spared", every);
    spared.asked(b"that".to_vec());

    let purged = store.purge(Arc::new(|key, url, about| {
        assert_eq!(url, 0);
        key == b"key" || matches!(about, About::Asked(b"this"))
    }));
    assert_eq!(purged, Some(200));
    assert_eq!(store.stats().objects, 100);
    for uri in 0..100 {
        assert!(found(uri, b"key").is_none());
        assert!(found(uri, b"oth").is_some());
    }
    let after = lead(&store, 1000);
    assert!(!revalidating.freshen(&stale, b"head", 1, every));
    assert!(!finish(by_key, b"head", b"body"));
    assert!(!finish(by_asked, b"head", b"body"));
    assert!(finish(spared, b"head", b"body"));
    assert!(finish(after, b"head", b"after"), "a later fill is not hit");
    assert_eq!(get(&local, 1000).unwrap().bytes(), "after");

    let heads = store.purge(Arc::new(|_, _, about| {
        matches!(about, About::Head([2, ..]))
    }));
    assert_eq!(heads, Some(0));
    assert_eq!(store.purge(Arc::new(|_, _, _| true)), Some(102));
    assert_eq!(store.stats().objects, 0);
}

/// The count is unsigned: an object taken off it before it was added would show as 2^64 - 1.
#[test]
fn an_object_is_counted_before_it_can_be_removed() {
    let store = store();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Relaxed) {
                store.invalidate(1);
                assert!(store.stats().objects <= 1);
            }
        });
        for _ in 0..50_000 {
            if let Role::Lead(guard) = store.fill(1, b"key", 0, None, every, every) {
                finish(guard, b"head", b"body");
            }
        }
        done.store(true, Relaxed);
    });
}

fn a_freshened_object_has_a_new_head_over_the_same_body(store: Kept) {
    let local = Local::new(store.clone());
    put(&store, 1, b"body");
    let stale = get(&local, 1).unwrap();
    let revalidate = |stale: &Object<u32>| match store.fill(1, b"key", 0, Some(stale), every, every)
    {
        Role::Lead(guard) => guard,
        other => panic!("not the leader but {}", name(&other)),
    };
    assert!(revalidate(&stale).freshen(&stale, b"fresher", 8, every));
    let fresh = get(&local, 1).unwrap();
    assert_eq!((fresh.head(), *fresh.meta()), (&b"fresher"[..], 8));
    assert!(fresh.slot.body == stale.slot.body, "the same place");
    assert_eq!(
        stale.head(),
        b"head",
        "a response being sent keeps its head"
    );
    assert_eq!(store.stats().objects, 1);

    // The old object names nothing any more.
    store.remove(&stale);
    assert!(get(&local, 1).is_some());
    store.remove(&fresh);
    assert!(get(&local, 1).is_none());
    assert_eq!(store.stats().objects, 0);
    assert!(!lead(&store, 1).freshen(&fresh, b"head", 9, every));
}

fn a_body_keeps_its_name_and_no_other_gets_it(store: Kept) {
    let local = Local::new(store.clone());
    let mut names = std::collections::HashSet::new();
    for uri in 0..40 {
        // Those of one segment and those that have one for themselves.
        let len = [1, 700, SEGMENT / 4 + 1][uri as usize % 3];
        put(&store, uri, &vec![b'a'; len]);
        let object = get(&local, uri).unwrap();
        assert!(names.insert(object.body_name()));
        let Role::Lead(guard) = store.fill(uri, b"key", 0, Some(&object), every, every) else {
            panic!("not the leader");
        };
        assert!(guard.freshen(&object, b"fresher", 8, every));
        let fresh = get(&local, uri).unwrap();
        assert_eq!(fresh.body_name(), object.body_name());
        store.remove(&fresh);
    }
}

#[test]
fn eviction_moves_what_was_used_and_drops_the_rest() {
    let store = store();
    let local = Local::new(store.clone());
    for uri in 0..100 {
        put(&store, uri, &[uri as u8; 10_000]);
    }
    let used: Vec<_> = (0..100).step_by(10).collect();
    for &uri in &used {
        get(&local, uri).unwrap();
    }
    let segments = store.segments.count();
    evict_round(&store);
    local.sweep();
    for uri in 0..25 {
        let body = get(&local, uri).map(|o| o.bytes());
        let kept = used.contains(&uri).then(|| vec![uri as u8; 10_000]);
        assert_eq!(body.as_deref(), kept.as_deref(), "{uri}");
    }
    assert!(segments >= 3 && store.stats().evictions >= 60);
    let left = store.stats().objects + store.stats().evictions;
    assert_eq!(left, 100);
}

#[test]
fn a_used_object_with_a_segment_of_its_own_stays_where_it_is() {
    let store = store();
    let local = Local::new(store.clone());
    let body = vec![1; SEGMENT];
    put(&store, 1, &body);
    put(&store, 2, &body);
    let at = get(&local, 1).unwrap().bytes().as_ptr();
    // The turn of the first comes before that of the second, which was not used.
    store.evict();
    assert!(get(&local, 2).is_none());
    assert_eq!(get(&local, 1).unwrap().bytes().as_ptr(), at);
    // Looking at it there counts again, and without another look it goes.
    put(&store, 3, &body);
    store.evict();
    assert_eq!(get(&local, 1).unwrap().bytes().as_ptr(), at);
    assert!(get(&local, 3).is_none());
    store.evict();
    assert!(get(&local, 1).is_none());
}

#[test]
fn a_slot_that_changed_while_its_object_was_copied_is_right() {
    let store = store();
    let local = Local::new(store.clone());
    let parts = |uri| {
        let object = get(&local, uri).unwrap();
        (object.slot.record.clone(), object.slot.body.clone())
    };

    // Invalidated meanwhile: it stays gone, also with another in its place.
    put(&store, 1, b"old");
    let (record, body) = parts(1);
    let segment = record.segment.clone();
    store.invalidate(1);
    store.relocate(&segment, 1, record.clone(), body.clone());
    assert!(get(&local, 1).is_none());
    put(&store, 1, b"new");
    store.relocate(&segment, 1, record, body);
    assert_eq!(get(&local, 1).unwrap().bytes(), "new");

    // Freshened meanwhile: the new head stays, and the body moves.
    put(&store, 2, b"body");
    let (record, body) = parts(2);
    let stale = get(&local, 2).unwrap();
    let Role::Lead(guard) = store.fill(2, b"key", 0, Some(&stale), every, every) else {
        panic!("a stale object is no answer");
    };
    assert!(guard.freshen(&stale, b"fresher", 8, every));
    store.relocate(&segment, 2, record, body.clone());
    let fresh = get(&local, 2).unwrap();
    assert_eq!(fresh.head(), b"fresher");
    assert_eq!(fresh.bytes(), "body");
    assert!(fresh.slot.body != body);
}

#[test]
fn an_object_that_finds_no_room_to_move_to_goes_alone() {
    let store = store();
    let local = Local::new(store.clone());
    for key in [b"a", b"b"] {
        assert!(finish(lead_as(&store, 1, key, every), b"head", key));
    }
    let a = local.lookup(1, b"a", every).unwrap();
    let segment = a.slot.record.segment.clone();
    drop(store.segments.retire_all());
    store.relocate(&segment, 1, a.slot.record.clone(), a.slot.body.clone());
    assert!(local.lookup(1, b"a", every).is_none());
    assert_eq!(local.lookup(1, b"b", every).unwrap().bytes(), "b");
    assert_eq!(store.stats().evictions, 1);
}

#[test]
fn nothing_is_added_to_a_retired_segment() {
    let store = store();
    let local = Local::new(store.clone());
    put(&store, 1, b"body");
    let object = get(&local, 1).unwrap();
    object.slot.body.segment.retire();
    // Its segment is still the open one.
    assert!(!finish(lead(&store, 2), b"head", b"body"));
    let guard = match store.fill(1, b"key", 0, Some(&object), every, every) {
        Role::Lead(guard) => guard,
        other => panic!("not the leader but {}", name(&other)),
    };
    assert!(!guard.freshen(&object, b"fresher", 8, every));
    assert_eq!(get(&local, 1).unwrap().head(), b"head");
}

#[test]
fn a_large_body_counts_as_a_reader_while_any_of_it_lives() {
    let store = store_of(8, WIDE);
    let local = Local::new(store.clone());
    put(&store, 1, &[1; SMALL_BODY + 1]);
    put(&store, 2, &[2; SMALL_BODY]);
    let object = get(&local, 1).unwrap();
    let segment = object.slot.body.segment.clone();
    let readers = || segment.readers.load(Relaxed);
    let small = get(&local, 2).unwrap().bytes();
    assert_eq!(readers(), 0, "neither the object nor a small body");
    let body = object.bytes();
    let end = body.slice(SMALL_BODY..);
    drop((object, body));
    assert_eq!(readers(), 1);
    drop(end);
    assert_eq!(readers(), 0);
    drop(small);
}

#[test]
fn a_slow_reader_neither_stops_eviction_nor_pushes_the_rest_out() {
    let store = store_of(8, WIDE);
    let local = Local::new(store.clone());
    let large = vec![9; SMALL_BODY + 1];
    put(&store, 0, &large);
    let slow = get(&local, 0).unwrap().bytes();
    local.sweep();
    // Several times the budget.
    for uri in 1..400 {
        put(&store, uri, &[uri as u8; 100_000]);
        local.sweep();
    }
    assert_eq!(slow, large);
    assert_eq!(
        get(&local, 0).unwrap().bytes(),
        large,
        "still served to all"
    );
    let kept = (1..400).filter(|&uri| get(&local, uri).is_some()).count();
    assert!(kept * 100_000 > 4 * WIDE, "{kept} objects are left");
}

#[test]
fn clients_that_stall_on_small_bodies_do_not_empty_the_cache() {
    let store = store();
    let local = Local::new(store.clone());
    let mut stalled = Vec::new();
    for uri in 0..1000 {
        // Room or not: what counts is what is left.
        finish(lead(&store, uri), b"head", &[uri as u8; 20_000]);
        if let Some(object) = get(&local, uri) {
            stalled.push((uri, object.bytes()));
        }
        local.sweep();
        if store.stats().no_room > 0 {
            break;
        }
        if store.segments.pool.free() < SEGMENT {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert!(store.stats().no_room > 0, "their memory does not come back");
    std::thread::sleep(Duration::from_millis(200));
    assert!(store.stats().objects as usize * 20_000 > 16 * SEGMENT);
    for (uri, body) in &stalled {
        assert!(body.iter().all(|&b| b == *uri as u8));
    }
    drop(stalled);
    local.sweep();
    settle(&store);
    put(&store, 5000, b"body");
}

#[test]
fn without_ready_memory_a_response_is_not_stored_and_is_counted() {
    let store = store_of(8, SEGMENT);
    let local = Local::new(store.clone());
    // Nothing more becomes ready.
    store.segments.pool.stop();
    let stored = (0..100)
        .take_while(|&uri| finish(lead(&store, uri), b"head", &[1; 10_000]))
        .count();
    assert_eq!(stored, 0);
    assert_eq!(store.stats().no_room, 1);
    assert!(get(&local, 0).is_none());
}

#[test]
fn a_budget_is_kept_when_it_is_no_multiple_of_the_segment() {
    let budget = 9 * SEGMENT + SEGMENT / 2 + 12_345;
    let store = Store::with_segment(budget, SEGMENT, None, None).unwrap();
    let local = Local::new(store.clone());
    for uri in 0..300 {
        put(&store, uri, &[uri as u8; 30_000]);
        local.sweep();
        assert!(store.stats().bytes <= budget);
    }
    assert!(store.stats().bytes > budget - super::region::GRAIN);
    assert!(store.stats().evictions > 0);
}

/// The first response may come as soon as the store is there.
#[test]
fn a_new_store_has_its_first_segment_ready() {
    for _ in 0..20 {
        let store = Store::<u32>::new(Store::<u32>::MIN_BUDGET, None).unwrap();
        assert!(store.segments.pool.free() >= MIB);
    }
}

#[test]
fn a_budget_under_the_minimum_is_refused() {
    let least = Store::<u32>::MIN_BUDGET;
    assert!(Store::<u32>::new(least - 1, None).is_err());
    let store = Store::<u32>::new(least, None).unwrap();
    settle(&store);
    let body = vec![1; store.largest() - b"keyhead".len()];
    let mut guard = lead(&store, 1);
    assert!(guard.head(b"head", 0, Some(body.len())));
    settle(&store);
    assert!(guard.push(&body) && publish(guard, every));
    let local = Local::new(store.clone());
    assert_eq!(get(&local, 1).unwrap().bytes(), body);
}

#[test]
fn a_clear_empties_the_store_and_gives_its_memory_back() {
    let store = store();
    let local = Local::new(store.clone());
    for uri in 0..50 {
        put(&store, uri, &[1; 20_000]);
    }
    let in_flight = lead(&store, 100);
    let sending = get(&local, 1).unwrap().bytes();
    store.clear();
    assert!((0..50).all(|uri| get(&local, uri).is_none()));
    assert!(!finish(in_flight, b"head", b"body"));
    assert_eq!(store.stats().objects, 0);
    assert_eq!(sending, vec![1; 20_000]);
    drop(sending);
    local.sweep();
    let start = std::time::Instant::now();
    while store.stats().bytes > 0 {
        assert!(start.elapsed() < Duration::from_secs(20));
        std::thread::yield_now();
    }
    let guard = lead(&store, 1);
    settle(&store);
    assert!(finish(guard, b"head", b"body"), "and it goes on");
}

#[test]
fn a_shutdown_joins_the_thread_and_bodies_outlive_the_store() {
    let store = store();
    let local = Local::new(store.clone());
    put(&store, 1, &[3; 100_000]);
    let body = get(&local, 1).unwrap().bytes();
    let in_flight = lead(&store, 2);
    store.shutdown();
    assert!(store.thread().is_none());
    assert!(get(&local, 1).is_none());
    assert!(!finish(in_flight, b"head", b"body"));
    assert_eq!(name(&store.fill(1, b"key", 0, None, every, every)), "alone");
    store.shutdown();
    drop((local, store));
    assert_eq!(body, vec![3; 100_000]);
}

#[test]
fn a_store_without_a_reference_is_gone_with_its_thread() {
    let store = store();
    put(&store, 1, b"body");
    let thread = store.thread().take().unwrap();
    drop(store);
    thread.join().unwrap();
}

#[test]
fn a_page_kept_for_nobody_is_dropped_after_an_eviction() {
    runtime(false).block_on(async {
        let store = store();
        let local = Local::new(store.clone());
        put(&store, 1, &[1; SEGMENT]);
        get(&local, 1).unwrap();
        let keeping = local.keep();
        tokio::pin!(keeping);
        let mut poll = async || {
            let short = Duration::from_millis(20);
            tokio::time::timeout(short, &mut keeping).await.is_ok()
        };
        assert!(!poll().await);
        assert_eq!(local.pages(), 1);
        store.invalidate(1);
        store.evict();
        assert!(!poll().await);
        assert_eq!(local.pages(), 0);
        store.shutdown();
        assert!(poll().await, "it ends with the store");
    });
}

#[test]
fn a_core_keeps_a_bounded_number_of_pages() {
    let store = store();
    let local = Local::new(store.clone());
    for uri in 0..10_000 {
        put(&store, uri, b"body");
        get(&local, uri).unwrap();
        assert!(local.pages() <= 4096);
    }
    assert!(local.pages() > 3000);
}

#[test]
fn a_fill_joins_only_what_may_answer() {
    let shard: Shard<u32> = Shard::new();
    let key: Arc<[u8]> = b"key"[..].into();
    let mut index = shard.lock();
    let mut fills = Vec::new();
    for variant in 0..16 {
        let Joined::Lead(_, state) = index.join(1, &key, 0, Some(&starts(variant)), true) else {
            panic!("no head answers this one");
        };
        let head = Head {
            bytes: [variant].into(),
            meta: 0,
        };
        state.send_replace(super::fill::State::Head(Arc::new(head)));
        fills.push(state);
    }
    let more = index.join(1, &key, 0, Some(&starts(16)), true);
    assert!(matches!(more, Joined::Alone), "as many fills as variants");
    let same = index.join(1, &key, 0, Some(&starts(3)), true);
    assert!(matches!(same, Joined::Follow(_)));
}
