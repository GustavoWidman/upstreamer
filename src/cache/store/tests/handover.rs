//! A store in memory that goes to another process.

use super::super::disk::saved::{FORMAT, Token};
use super::super::handover::{harness::hear, stream};
use super::disk::{STOP, eventually, get_url, has, pattern, put_url};
use super::*;
use proptest::prelude::*;
use std::io::{BufRead, Read, Write};
use std::os::unix::net::UnixStream;

const GRACE: Duration = Duration::from_secs(10);
/// The magic, the format and the number of objects.
const FIRST: usize = 28;

/// The store of a process that takes over, before anything has arrived.
fn next() -> Arc<Store<u32>> {
    next_of(32)
}

fn next_of(segments: usize) -> Arc<Store<u32>> {
    let inbound = Some(Inbound::new(&Ear::new(), true));
    let store = Store::with_segment(segments * SEGMENT, SEGMENT, None, inbound).unwrap();
    settle(&store);
    store
}

/// What the process of `store` hears the one before with.
fn ear(store: &Store<u32>) -> &Arc<Ear<u32>> {
    &store.inbound.as_ref().unwrap().ear
}

/// Waits until the process of `store` has heard all that the one before says.
fn hear_out(store: &Store<u32>) {
    let until = std::time::Instant::now() + STOP;
    assert!(ear(store).wait_for_end(until).is_some());
}

/// Stores a body once there is memory for it.
fn keep(store: &Arc<Store<u32>>, url: &str, head: &[u8], body: &[u8]) {
    eventually("it is stored", || put_url(store, url, head, body));
}

/// Calls `hook` with the number of each write before it is done.
struct Hooked<F> {
    bytes: Vec<u8>,
    writes: usize,
    hook: F,
}

impl<F: FnMut(usize)> Write for Hooked<F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        (self.hook)(self.writes);
        self.writes += 1;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Hands `store` over without the thread that sends it.
fn begin_to_send(store: &Store<u32>) -> Arc<Outbound> {
    let out = Outbound::new();
    store.tell_by(out.clone());
    store.send(GRACE);
    out
}

/// Everything that a store says when it is handed over, with a `hook` as in [`Hooked`], and the
/// number of writes that took.
fn said_with(store: &Arc<Store<u32>>, hook: impl FnMut(usize)) -> (Vec<u8>, usize) {
    let out = begin_to_send(store);
    out.end(true);
    let mut to = Hooked {
        bytes: Vec::new(),
        writes: 0,
        hook,
    };
    stream(store.clone(), &out, &mut to, true).unwrap();
    (to.bytes, to.writes)
}

fn said(store: &Arc<Store<u32>>) -> Vec<u8> {
    said_with(store, |_| ()).0
}

/// A stream that calls `hook` when whoever reads it needs the byte `at`.
struct Halting<'a, F: FnOnce()> {
    bytes: &'a [u8],
    at: usize,
    hook: Option<F>,
}

impl<F: FnOnce()> Read for Halting<'_, F> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let read = self.fill_buf()?.read(into)?;
        self.consume(read);
        Ok(read)
    }
}

impl<F: FnOnce()> BufRead for Halting<'_, F> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.at == 0
            && let Some(hook) = self.hook.take()
        {
            hook();
        }
        let end = if self.hook.is_some() {
            self.at
        } else {
            self.bytes.len()
        };
        Ok(&self.bytes[..end.min(self.bytes.len())])
    }
    fn consume(&mut self, read: usize) {
        self.bytes = &self.bytes[read..];
        self.at = self.at.saturating_sub(read);
    }
}

/// Hands `store` over to `next` as two processes do.
fn hand_over(store: &Arc<Store<u32>>, next: &Arc<Store<u32>>) {
    let (socket, theirs) = UnixStream::pair().unwrap();
    ear(next).listen(theirs).unwrap();
    prepare(store, socket);
    store.send(GRACE);
}

fn prepare(store: &Arc<Store<u32>>, socket: UnixStream) {
    let format = FORMAT;
    store.prepare(Heir { socket, format }).unwrap();
}

#[test]
fn what_is_stored_goes_to_the_next_process_and_its_memory_to_the_system() {
    let store = store();
    let local = Local::new(store.clone());
    let lengths = [0, 1, 5000, SMALL_BODY + 1, 2 * SEGMENT + 3, 700_000];
    let url = |i: usize| format!("/{i}");
    for (i, &len) in lengths.iter().enumerate() {
        keep(&store, &url(i), b"a", &pattern(i as u64, len));
    }
    // Two variants, the one stored first with a head from later on.
    keep(&store, "/both", b"b", b"other");
    keep(&store, "/both", b"a1", b"old");
    let uri = store.hash(b"/both");
    let stale = local.lookup(uri, b"/both", starts(b'a')).unwrap();
    let key = b"/both";
    let Role::Lead(guard) = store.validate(uri, key, 0, &stale, starts(b'a')) else {
        panic!("not the leader");
    };
    assert!(guard.freshen(&stale, b"a2", 7, starts(b'a')));

    let next = next();
    let there = Local::new(next.clone());
    hand_over(&store, &next);
    assert!(!has(&local, "/1"), "at once");
    assert_eq!(role(&store, 1), "alone");
    store.leave(STOP);
    eventually("all has come", || next.stats().objects == 8);
    for (i, &len) in lengths.iter().enumerate() {
        let (head, body) = get_url(&there, &url(i), b'a').unwrap();
        assert_eq!((&*head, &*body), (&b"a"[..], &*pattern(i as u64, len)));
    }
    let both = |variant| get_url(&there, "/both", variant).unwrap();
    assert_eq!(both(b'a'), (b"a2".to_vec(), b"old"[..].into()));
    assert_eq!(both(b'b'), (b"b".to_vec(), b"other"[..].into()));

    assert_eq!(store.stats().objects, 0);
    // The body that is still read is all that is left.
    assert!(store.stats().bytes <= SEGMENT, "{}", store.stats().bytes);
    assert_eq!(stale.bytes(), b"old"[..]);
    assert_eq!(next.stats().evictions, 0);
    assert_eq!(next.stats().no_room, 0);
}

/// The old one is a quarter of a second's work; what it holds must not wait for the end of it.
#[test]
fn a_segment_goes_back_once_it_is_sent() {
    let store = store();
    for i in 0..60 {
        keep(&store, &format!("/{i}"), b"a", &pattern(i, 100_000));
    }
    let (before, mut held) = (store.stats().bytes, Vec::new());
    let watched = store.clone();
    said_with(&store, |write| {
        if write % 40 == 39 {
            std::thread::sleep(Duration::from_millis(20));
            held.push(watched.stats().bytes);
        }
    });
    assert!(
        held.len() >= 4 && held.is_sorted_by(|a, b| a >= b),
        "{held:?}"
    );
    assert!(held[held.len() - 1] < before / 3, "{held:?} of {before}");
}

#[test]
fn the_order_of_eviction_goes_along() {
    let store = store();
    let local = Local::new(store.clone());
    for i in 0..60 {
        keep(&store, &format!("/{i}"), b"a", &pattern(i, 50_000));
    }
    for i in [3, 5] {
        assert!(has(&local, &format!("/{i}")));
    }
    // It has room for the younger ones.
    let next = next_of(8);
    hear(&next, &*said(&store));
    let there = Local::new(next.clone());
    let left: Vec<_> = (0..60).filter(|i| has(&there, &format!("/{i}"))).collect();
    let (used, rest) = left.split_at(2);
    assert_eq!(used, [3, 5], "{left:?}");
    assert!(rest.len() >= 15, "{left:?}");
    assert!(
        rest.is_sorted() && rest[0] > 10 && *rest.last().unwrap() == 59,
        "{left:?}"
    );
    assert_eq!(next.stats().no_room, 0);
}

#[test]
fn what_is_too_large_for_the_next_store_is_left_out() {
    let store = store();
    keep(&store, "/small", b"a", b"body");
    keep(&store, "/large", b"a", &pattern(1, 300_000));
    keep(&store, "/last", b"a", b"body");
    let next = next_of(8);
    assert!(next.largest() < 300_000);
    hear(&next, &*said(&store));
    let there = Local::new(next.clone());
    assert!(has(&there, "/small") && !has(&there, "/large") && has(&there, "/last"));
}

/// Four responses: two of a URL that changes, and one before and after them.
fn few() -> Arc<Store<u32>> {
    let store = store();
    keep(&store, "/before", b"a", b"body");
    keep(&store, "/changed", b"a", b"body");
    keep(&store, "/changed", b"b", b"body");
    keep(&store, "/after", b"a", b"body");
    store
}

/// Whether `store` has what it should of [`few`] when the URL has changed.
fn has_the_rest(store: &Arc<Store<u32>>) -> bool {
    let local = Local::new(store.clone());
    let changed = b"ab".map(|variant| get_url(&local, "/changed", variant));
    changed == [None, None] && has(&local, "/before") && has(&local, "/after")
}

#[test]
fn a_change_in_the_old_process_is_not_lost_whenever_it_comes() {
    let (_, writes) = said_with(&few(), |_| ());
    for at in 0..writes {
        let store = few();
        let same = store.clone();
        let (bytes, _) = said_with(&store, |write| {
            if write == at {
                same.changed(b"/changed");
            }
        });
        let next = next();
        hear(&next, &*bytes);
        // What it changes after the last word is too late, and comes from no request.
        assert!(has_the_rest(&next) || at == writes - 1, "{at} of {writes}");
    }
}

#[test]
fn a_change_in_the_new_process_holds_for_what_arrives_after_it() {
    let bytes = said(&few());
    for at in 0..=bytes.len() {
        let next = next();
        let same = next.clone();
        let stream = Halting {
            bytes: &bytes,
            at,
            hook: Some(|| same.changed(b"/changed")),
        };
        hear(&next, stream);
        if at == bytes.len() {
            next.changed(b"/changed");
        }
        assert!(has_the_rest(&next), "{at}");
        // What the origin answers from then on is stored.
        assert!(put_url(&next, "/changed", b"a", b"new"));
    }
}

#[test]
fn a_purge_in_the_new_process_holds_for_what_arrives_after_it() {
    let bytes = said(&few());
    for at in 0..=bytes.len() {
        let next = next();
        let same = next.clone();
        let purge = move || same.purge(Arc::new(|key, _, _| key == b"/changed"));
        let mut before = None;
        if at == bytes.len() {
            hear(&next, &*bytes);
            assert_eq!(purge(), Some(2));
        } else {
            let hook = Some(|| before = purge());
            let bytes = &bytes;
            hear(&next, Halting { bytes, at, hook });
            assert!(before.is_some_and(|count| count <= 2), "{at}");
        }
        assert!(has_the_rest(&next), "{at}");
        assert!(put_url(&next, "/changed", b"a", b"new"));
    }
}

#[test]
fn what_only_this_process_can_find_stays_here() {
    let store = few();
    keep(&store, "here: a copy", b"a", b"body");
    let bytes = said(&store);
    assert_eq!(bytes[FIRST - 8], 4);
    let next = next();
    hear(&next, &*bytes);
    assert_eq!(next.stats().objects, 4);
}

#[test]
fn a_change_told_by_the_old_process_ends_a_fill_of_the_new_one() {
    let (store, next) = (store(), next());
    keep(&store, "/a", b"a", b"body");
    hand_over(&store, &next);
    let there = Local::new(next.clone());
    eventually("it has come", || has(&there, "/a"));
    let mut guard = lead_as(&next, next.hash(b"/b"), b"/b", every);
    assert!(guard.head(b"a", 7, Some(3)));
    store.changed(b"/b");
    store.changed(b"/a");
    eventually("the change is heard", || !has(&there, "/a"));
    assert!(!(guard.push(b"old") && publish(guard, every)));
    store.leave(STOP);
}

#[test]
fn a_store_in_memory_that_has_handed_over_stores_nothing_more() {
    let (store, next) = (store(), next());
    let mut guard = lead(&store, store.hash(b"key"));
    assert!(guard.head(b"head", 7, Some(4)) && guard.push(b"body"));
    let bytes = said(&store);
    assert!(!publish(guard, every));
    hear(&next, &*bytes);
    assert_eq!((store.stats().objects, next.stats().objects), (0, 0));
    assert_eq!(store.stats().bytes, 0);
}

/// Whatever the origin has answered the new process with is later than what still arrives.
#[test]
fn what_the_new_process_has_asked_for_does_not_arrive() {
    let old = few();
    for url in ["/evicted", "/removed", "/refused"] {
        keep(&old, url, b"a", b"old");
    }
    let next = next_of(8);
    let there = Local::new(next.clone());
    keep(&next, "/evicted", b"a", b"new");
    for i in 0..60 {
        keep(&next, &format!("/{i}"), b"a", &pattern(i, 50_000));
    }
    assert!(!has(&there, "/evicted"));
    for url in ["/changed", "/removed"] {
        keep(&next, url, b"a", b"new");
    }
    let uri = next.hash(b"/removed");
    next.remove(&there.lookup(uri, b"/removed", every).unwrap());
    // Its answer may not be stored.
    let guard = lead_as(&next, next.hash(b"/refused"), b"/refused", every);
    guard.outdate();
    guard.refuse();
    hear(&next, &*said(&old));
    for url in ["/evicted", "/removed", "/refused"] {
        assert!(!has(&there, url), "{url}");
    }
    assert!(has(&there, "/before") && has(&there, "/after"));
    // Nor does one with another Vary join the later one: the request for that may have been one
    // that both would answer.
    assert_eq!(&*get_url(&there, "/changed", b'a').unwrap().1, b"new");
    assert_eq!(get_url(&there, "/changed", b'b'), None);
}

/// A hit takes the lock of its shard when the epoch has changed.
#[test]
fn arriving_responses_do_not_disturb_the_pages_of_other_urls() {
    let next = next();
    keep(&next, "/own", b"a", b"body");
    let epochs = |store: &Store<u32>| -> Vec<u64> {
        store.shards.iter().map(|shard| shard.epoch()).collect()
    };
    let before = epochs(&next);
    let old = store();
    for i in 0..500 {
        keep(&old, &format!("/{i}"), b"a", b"body");
    }
    hear(&next, &*said(&old));
    assert_eq!(next.stats().objects, 501);
    assert_eq!(epochs(&next), before);
    let there = Local::new(next.clone());
    assert!((0..500).all(|i| has(&there, &format!("/{i}"))));
}

/// Nobody knows what the old process had still to say.
#[test]
fn a_stream_that_is_cut_leaves_an_empty_store() {
    let bytes = said(&few());
    for len in 0..bytes.len() {
        let next = next();
        keep(&next, "/own", b"a", b"body");
        hear(&next, &bytes[..len]);
        assert_eq!(next.stats().objects, 0, "{len}");
        // From then on it is a store like any other.
        assert!(put_url(&next, "/before", b"a", b"new"));
    }
}

#[test]
fn more_than_was_announced_is_refused() {
    let mut bytes = said(&few());
    bytes[FIRST - 8] = 3;
    let next = next();
    hear(&next, &*bytes);
    assert_eq!(next.stats().objects, 0);
}

/// It is told what changes all the same: it has asked the origin for pages of its own.
#[test]
fn a_process_of_another_format_is_told_of_changes_alone() {
    let store = few();
    let out = begin_to_send(&store);
    store.changed(b"/changed");
    out.end(true);
    let mut bytes = Vec::new();
    stream(store.clone(), &out, &mut bytes, false).unwrap();
    assert_eq!(store.stats().bytes, 0);
    bytes[16] += 1;
    let next = next();
    for url in ["/changed", "/own"] {
        keep(&next, url, b"a", b"new");
    }
    hear(&next, &*bytes);
    let there = Local::new(next.clone());
    assert!(!has(&there, "/changed") && has(&there, "/own"));
    assert_eq!(next.stats().objects, 1);
}

#[test]
fn too_many_changes_to_tell_empty_the_next_store() {
    let (store, next) = (few(), next());
    let out = begin_to_send(&store);
    for i in 0..17 {
        store.changed(&[i; 64 * 1024]);
    }
    out.end(true);
    let mut bytes = Vec::new();
    stream(store, &out, &mut bytes, true).unwrap();
    assert!(bytes.len() < 1000, "{}", bytes.len());
    keep(&next, "/own", b"a", b"body");
    hear(&next, &*bytes);
    assert_eq!(next.stats().objects, 0);
}

#[test]
fn too_many_changes_to_note_refuse_what_arrives() {
    let next = next();
    for uri in 0..100_000 {
        next.invalidate(uri);
    }
    keep(&next, "/own", b"a", b"body");
    hear(&next, &*said(&few()));
    assert_eq!(next.stats().objects, 1);
}

#[test]
fn a_store_that_is_cleared_meanwhile_stays_empty() {
    let bytes = said(&few());
    let next = next();
    let same = next.clone();
    let stream = Halting {
        bytes: &bytes,
        at: bytes.len() / 2,
        hook: Some(|| same.clear()),
    };
    hear(&next, stream);
    assert_eq!(next.stats().objects, 0);
}

/// The second of three processes passes on what the first still changes.
#[test]
fn a_change_goes_from_process_to_process() {
    let (first, second, third) = (few(), next(), next());
    hand_over(&first, &second);
    eventually("all has come", || second.stats().objects == 4);
    hand_over(&second, &third);
    let there = Local::new(third.clone());
    eventually("all has come", || {
        has(&there, "/before") && has(&there, "/changed")
    });
    first.changed(b"/changed");
    eventually("the change is heard", || has_the_rest(&third));
    // The second waits for the first, whatever that still says.
    let waits = std::thread::spawn({
        let second = second.clone();
        move || second.leave(STOP)
    });
    std::thread::sleep(Duration::from_millis(100));
    assert!(!waits.is_finished());
    first.changed(b"/before");
    first.leave(STOP);
    waits.join().unwrap();
    eventually("the last change is heard", || !has(&there, "/before"));
    std::thread::sleep(Duration::from_millis(50));
    assert!(has(&there, "/after"));
}

#[test]
fn a_process_that_dies_leaves_nothing_to_the_ones_after_it() {
    let (second, third) = (next(), next());
    let (mut socket, theirs) = UnixStream::pair().unwrap();
    ear(&second).listen(theirs).unwrap();
    let bytes = said(&few());
    socket.write_all(&bytes[..bytes.len() - 1]).unwrap();
    eventually("all has come", || second.stats().objects == 4);
    hand_over(&second, &third);
    eventually("all has come", || third.stats().objects == 4);
    drop(socket);
    eventually("nothing is left", || third.stats().objects == 0);
    second.leave(STOP);
    // It is emptied once more at the end of the first process, and not after that.
    hear_out(&third);
    keep(&third, "/own", b"a", b"body");
    assert_eq!(third.stats().objects, 1);
}

#[test]
fn a_successor_that_is_gone_or_stuck_does_not_keep_the_old_process() {
    for stuck in [false, true] {
        let store = store();
        for i in 0..40 {
            keep(&store, &format!("/{i}"), b"a", &pattern(i, 100_000));
        }
        let (socket, theirs) = UnixStream::pair().unwrap();
        let theirs = stuck.then_some(theirs);
        let start = std::time::Instant::now();
        prepare(&store, socket);
        store.send(GRACE);
        store.changed(b"/1");
        store.leave(STOP);
        let most = if stuck { 8 } else { 2 };
        assert!(start.elapsed() < Duration::from_secs(most), "{stuck}");
        assert_eq!(store.stats().bytes, 0);
        // If it goes on after all, it learns that this was not everything.
        if let Some(theirs) = theirs {
            let next = next();
            keep(&next, "/own", b"a", b"body");
            ear(&next).listen(theirs).unwrap();
            eventually("it is emptied", || next.stats().objects == 0);
        }
    }
}

/// It is late with the responses then, and with nothing else.
#[test]
fn a_successor_that_was_stuck_for_a_while_hears_what_changes() {
    let (store, next) = (store(), next());
    for i in 0..40 {
        keep(&store, &format!("/{i}"), b"a", &pattern(i, 100_000));
    }
    let (socket, theirs) = UnixStream::pair().unwrap();
    prepare(&store, socket);
    store.send(GRACE);
    let out = store.teller().unwrap();
    eventually("it has waited", || out.has_stalled());
    for url in ["/own", "/kept"] {
        keep(&next, url, b"a", b"before the POST");
    }
    ear(&next).listen(theirs).unwrap();
    store.changed(b"/own");
    let there = Local::new(next.clone());
    eventually("the change is heard", || !has(&there, "/own"));
    assert!(next.stats().objects < 40);
    store.leave(STOP);
    hear_out(&next);
    assert!(has(&there, "/kept"));
}

/// The new process may serve before the old one begins to send.
#[test]
fn a_change_just_before_the_old_process_hands_over_is_told() {
    let (store, next) = (store(), next());
    let (socket, theirs) = UnixStream::pair().unwrap();
    ear(&next).listen(theirs).unwrap();
    prepare(&store, socket);
    keep(&next, "/own", b"a", b"before the POST");
    store.changed(b"/own");
    store.send(GRACE);
    store.leave(STOP);
    hear_out(&next);
    assert!(!has(&Local::new(next.clone()), "/own"));
}

#[test]
fn a_process_whose_successor_does_not_take_over_goes_on() {
    let store = few();
    let local = Local::new(store.clone());
    let (socket, mut theirs) = UnixStream::pair().unwrap();
    prepare(&store, socket);
    store.changed(b"/changed");
    store.stay();
    assert_eq!(theirs.read_to_end(&mut Vec::new()).unwrap(), 0);
    assert!(store.teller().is_none());
    assert!(has_the_rest(&store) && has(&local, "/after"));
    keep(&store, "/changed", b"a", b"new");
    // The next one does.
    let next = next();
    hand_over(&store, &next);
    store.leave(STOP);
    hear_out(&next);
    assert_eq!(next.stats().objects, 3);
}

/// No thread of the test's user can start meanwhile, so it runs alone: `--ignored`.
#[cfg(target_os = "linux")]
#[test]
#[ignore]
fn a_process_that_can_start_no_thread_does_not_hand_over() {
    let store = few();
    let (socket, _theirs) = UnixStream::pair().unwrap();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let format = FORMAT;
    // SAFETY: the calls take a limit of this function.
    let prepared = unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NPROC, &mut limit), 0);
        let none = libc::rlimit {
            rlim_cur: 1,
            ..limit
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_NPROC, &none), 0);
        let prepared = store.prepare(Heir { socket, format });
        assert_eq!(libc::setrlimit(libc::RLIMIT_NPROC, &limit), 0);
        prepared
    };
    assert!(prepared.is_err() && store.teller().is_none());
    assert!(has(&Local::new(store.clone()), "/before"));
}

/// The origin tells the old process that a response is out of date, by one that may not be stored
/// or that comes when nothing is stored there any more.
#[test]
fn what_the_origin_answers_the_old_process_with_outdates_what_was_sent() {
    let (store, next) = (few(), next());
    let local = Local::new(store.clone());
    let before = local.lookup(store.hash(b"/before"), b"/before", every);
    let lead = |url: &str| {
        lead_as(
            &store,
            store.hash(url.as_bytes()),
            url.as_bytes(),
            |_, _| false,
        )
    };
    let (mut later, refused) = (lead("/changed"), lead("/after"));
    keep(&store, "/kept", b"a", b"body");
    hand_over(&store, &next);
    let there = Local::new(next.clone());
    let urls = ["/before", "/changed", "/after", "/kept"];
    eventually("all has come", || urls.iter().all(|url| has(&there, url)));
    store.remove(&before.unwrap());
    assert!(later.head(b"a", 7, Some(3)) && later.push(b"new"));
    assert!(!publish(later, every));
    refused.outdate();
    store.leave(STOP);
    hear_out(&next);
    assert_eq!(
        urls.map(|url| has(&there, url)),
        [false, false, false, true]
    );
}

/// The new process has asked the origin for a page before it arrives, and what the origin says is not
/// stored: it may not be, there is no room for it, or its client leaves in the middle.
#[test]
fn an_answer_that_is_not_stored_outdates_what_arrived_before_it() {
    type Answer = fn(FillGuard<u32>);
    let answers: [Answer; 3] = [
        |guard| {
            guard.outdate();
            guard.refuse();
        },
        |mut guard| assert!(!guard.head(b"a", 7, Some(usize::MAX))),
        |mut guard| assert!(guard.head(b"a", 7, Some(10)) && guard.push(b"new")),
    ];
    for answer in answers {
        let (bytes, next) = (said(&few()), next());
        let there = Local::new(next.clone());
        let lead = || lead_as(&next, next.hash(b"/changed"), b"/changed", starts(b'c'));
        let guard = lead();
        hear(&next, &*bytes);
        assert!(has(&there, "/changed"));
        answer(guard);
        assert!(has_the_rest(&next));
    }
}

/// Once everything has arrived, an answer that is not stored is one about its own variant.
#[test]
fn a_later_answer_that_is_not_stored_leaves_the_variants_that_arrived() {
    let (bytes, next) = (said(&few()), next());
    hear(&next, &*bytes);
    let mut guard = lead_as(&next, next.hash(b"/changed"), b"/changed", starts(b'c'));
    assert!(guard.head(b"c", 7, Some(10)));
    drop(guard);
    assert!(has(&Local::new(next.clone()), "/changed"));
}

/// Between the byte that lets the new process serve and the end of the old one's store.
#[test]
fn a_response_that_the_old_process_stores_last_outdates_that_of_the_new_one() {
    let (store, next) = (store(), next());
    let (socket, theirs) = UnixStream::pair().unwrap();
    ear(&next).listen(theirs).unwrap();
    prepare(&store, socket);
    keep(&next, "/page", b"a", b"earlier");
    keep(&store, "/page", b"a", b"later");
    store.send(GRACE);
    store.leave(STOP);
    hear_out(&next);
    let found = get_url(&Local::new(next.clone()), "/page", b'a');
    assert!(found.is_none_or(|(_, body)| body == b"later"[..]));
}

/// Nothing arrives any more, so nothing is noted either.
#[test]
fn a_process_that_dies_in_the_middle_sends_no_more() {
    let (bytes, next) = (said(&few()), next());
    hear(&next, &bytes[..bytes.len() / 2]);
    assert!(ear(&next).has_ended() && !next.is_arriving());
}

/// A store on disk that has opened, of the process that `ear` belongs to.
fn on_disk(
    dir: &std::path::Path,
    token: Option<Token>,
    ear: Option<&Arc<Ear<u32>>>,
) -> Arc<Store<u32>> {
    let at = OnDisk {
        dir: dir.to_owned(),
        size: 8 * MIB,
        files: 1000,
        memory: 8 * MIB,
        token,
    };
    let inbound = ear.map(|ear| Inbound::new(ear, false));
    let store = Store::with_files(at, SEGMENT, inbound).unwrap();
    eventually("it opens", || store.is(Phase::Open));
    store
}

/// A store on disk of a process that still hears the one before over the socket.
fn on_disk_after_memory(dir: &std::path::Path) -> (Arc<Store<u32>>, UnixStream) {
    let ear = Ear::new();
    let (mut socket, theirs) = UnixStream::pair().unwrap();
    ear.listen(theirs).unwrap();
    let bytes = said(&store());
    // Without the last word.
    socket.write_all(&bytes[..bytes.len() - 1]).unwrap();
    (on_disk(dir, None, Some(&ear)), socket)
}

/// Of three processes the first has its cache in memory and the others on disk. The first has more
/// to tell than it can name.
#[test]
fn a_change_of_every_url_goes_through_a_process_with_its_cache_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let (second, mut socket) = on_disk_after_memory(dir.path());
    keep(&second, "/changed", b"a", b"before the POST");
    let token = Token::new();
    second.hand_over(token);
    let third = on_disk(dir.path(), Some(token), None);
    let there = Local::new(third.clone());
    assert!(has(&there, "/changed"));
    socket.write_all(b"a").unwrap();
    eventually("the change is heard", || !has(&there, "/changed"));
    socket.write_all(b"e").unwrap();
    second.leave(STOP);
}

/// Nobody would hear what the process before still changes.
#[test]
fn a_stop_leaves_nothing_on_disk_while_the_process_before_still_runs() {
    let ends: [(&[u8], bool); 2] = [(b"", false), (b"e", true)];
    for (end, kept) in ends {
        let dir = tempfile::tempdir().unwrap();
        let (store, mut socket) = on_disk_after_memory(dir.path());
        keep(&store, "/page", b"a", b"body");
        socket.write_all(end).unwrap();
        if kept {
            hear_out(&store);
        }
        store.stop(STOP);
        drop(store);
        let next = on_disk(dir.path(), None, None);
        assert_eq!(has(&Local::new(next), "/page"), kept);
    }
}

/// A reload may put another store in the place of the one that responses arrive in, in memory or on
/// disk. Nothing arrives there, but it has pages of its own that the old process still changes.
#[test]
fn a_store_that_replaces_the_first_one_hears_what_changes() {
    let (store, next) = (few(), next());
    let dir = tempfile::tempdir().unwrap();
    let hearing = Some(Inbound::new(ear(&next), false));
    let others = [
        Store::with_segment(32 * SEGMENT, SEGMENT, None, hearing).unwrap(),
        on_disk(dir.path(), None, Some(ear(&next))),
    ];
    let out = begin_to_send(&store);
    let (mut socket, theirs) = UnixStream::pair().unwrap();
    ear(&next).listen(theirs).unwrap();
    out.end(true);
    let mut bytes = Vec::new();
    stream(store, &out, &mut bytes, true).unwrap();
    socket.write_all(&bytes[..FIRST]).unwrap();
    next.shutdown();
    // Without the last word.
    socket.write_all(&bytes[FIRST..bytes.len() - 1]).unwrap();
    for other in &others {
        keep(other, "/changed", b"a", b"before the POST");
        keep(other, "/kept", b"a", b"body");
    }
    // A word of what changes, with the length of the URL.
    socket.write_all(b"c\x08\0\0\0/changed").unwrap();
    for other in &others {
        let local = Local::new(other.clone());
        eventually("the change is heard", || !has(&local, "/changed"));
        assert!(has(&local, "/kept") && !has(&local, "/before"));
    }
    drop(socket);
    for other in &others {
        eventually("nothing is left", || other.stats().objects == 0);
    }
    assert_eq!((next.stats().objects, next.stats().bytes), (0, 0));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// What the messages say is checked, whatever it is.
    #[test]
    fn a_stream_that_was_changed_is_no_panic(
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..6),
        cut in any::<prop::sample::Index>(),
    ) {
        let mut bytes = said(&few());
        for (at, change) in changes {
            let at = at.index(bytes.len());
            bytes[at] = change;
        }
        for len in [bytes.len(), cut.index(bytes.len())] {
            let next = next_of(8);
            hear(&next, &bytes[..len]);
            prop_assert!(next.stats().bytes <= 8 * SEGMENT);
        }
    }
}
