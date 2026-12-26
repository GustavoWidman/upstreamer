//! A store with its bodies on disk.

use super::super::disk::Job;
use super::super::disk::thread::Thread;
use super::*;
use std::path::Path;
use std::sync::mpsc;

/// Large enough that a body of 1 MiB is no more than an eighth of it.
const SIZE: usize = 8 * MIB;

fn open_in(dir: &Path) -> Arc<Store<u32>> {
    open_with(dir, SIZE, SEGMENT)
}

fn open_with(dir: &Path, size: usize, segment: usize) -> Arc<Store<u32>> {
    let at = OnDisk {
        dir: dir.to_owned(),
        size,
        memory: 8 * MIB,
    };
    let store = Store::with_files(at, segment).unwrap();
    settle(&store);
    store
}

fn opened(store: &Store<u32>) {
    eventually("the store opens", || store.is(Phase::Open));
}

pub(super) fn store() -> Kept {
    store_of(SIZE / SEGMENT, SEGMENT)
}

pub(super) fn store_of(segments: usize, segment: usize) -> Kept {
    let dir = tempfile::tempdir().unwrap();
    let store = open_with(dir.path(), segments * segment, segment);
    opened(&store);
    Kept {
        store,
        dir: Some(dir),
    }
}

fn eventually(what: &str, condition: impl Fn() -> bool) {
    let start = std::time::Instant::now();
    while !condition() {
        assert!(start.elapsed() < Duration::from_secs(20), "never: {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Runs `work` on the disk thread, after the jobs before it.
fn on_thread<T: Send + 'static>(
    store: &Arc<Store<u32>>,
    work: impl FnOnce(&mut Thread<u32>, &Arc<Store<u32>>) -> T + Send + 'static,
) -> T {
    let (tell, told) = mpsc::channel();
    let work = move |thread: &mut Thread<u32>, store: &Arc<Store<u32>>| {
        let _ = tell.send(work(thread, store));
    };
    let disk = store.disk.as_ref().unwrap();
    disk.ask(Job::Do(Box::new(work)));
    told.recv_timeout(Duration::from_secs(20)).unwrap()
}

/// Waits until everything asked for so far is done.
pub(super) fn flush(store: &Arc<Store<u32>>) {
    on_thread(store, |_, _| ());
}

/// Evicts the oldest file that can go.
pub(super) fn evict(store: &Arc<Store<u32>>) {
    on_thread(store, |thread, store| {
        thread.evict(store);
        while thread.moving.is_some() {
            thread.evict(store);
        }
    });
}

impl Kept {
    fn path(&self) -> &Path {
        self.dir.as_ref().unwrap().path()
    }

    /// The segments in the directory, by name.
    pub(super) fn segments(&self) -> Vec<std::path::PathBuf> {
        let entries = std::fs::read_dir(self.path()).unwrap();
        let paths = entries.map(|entry| entry.unwrap().path());
        let mut paths: Vec<_> = paths
            .filter(|path| path.extension().is_some_and(|e| e == "seg"))
            .collect();
        paths.sort();
        paths
    }
}

fn pattern(uri: u64, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u64 / 7 + uri) as u8).collect()
}

/// Looks a body up as a request does: a small one is read first.
fn body_of(local: &Local<u32>, uri: u64) -> Option<bytes::Bytes> {
    loop {
        let found = get(local, uri)?;
        if local.read(&found) {
            return Some(found.bytes());
        }
    }
}

fn put_all(store: &Arc<Store<u32>>, uris: std::ops::Range<u64>, len: usize) {
    for uri in uris {
        assert!(finish(lead(store, uri), b"head", &pattern(uri, len)));
    }
}

#[test]
fn a_small_body_is_read_once_and_a_large_one_is_sent_from_its_file() {
    let store = store();
    let local = Local::new(store.clone());
    put_all(&store, 1..2, SMALL_BODY);
    put_all(&store, 2..3, SMALL_BODY + 1);
    let small = get(&local, 1).unwrap();
    assert!(matches!(small.body(), Stored::File(..)), "not read yet");
    assert!(local.read(&small));
    let Stored::Bytes(first) = small.body() else {
        panic!("it has been read");
    };
    let again = get(&local, 1).unwrap();
    assert!(local.read(&again));
    let Stored::Bytes(second) = again.body() else {
        panic!("it has been read");
    };
    assert_eq!(first.as_ptr(), second.as_ptr());
    assert_eq!(first, pattern(1, SMALL_BODY));

    let large = get(&local, 2).unwrap();
    assert!(local.read(&large));
    let sending = large.body();
    assert!(matches!(sending, Stored::File(..)));
    let segment = large.slot.body.segment.clone();
    assert_eq!(segment.readers.load(Relaxed), 1);
    drop(sending);
    assert_eq!(segment.readers.load(Relaxed), 0);
}

#[test]
fn a_core_holds_a_bounded_amount_of_small_bodies() {
    let store = store();
    let local = Local::new(store.clone());
    let mut held = Vec::new();
    // The same few objects, whose pages are dropped in between so that each is read again.
    put_all(&store, 0..40, SMALL_BODY);
    for _ in 0..8 {
        for uri in 0..40 {
            assert_eq!(body_of(&local, uri).unwrap(), pattern(uri, SMALL_BODY));
            held.push(local.read_bytes());
        }
        store.invalidate(1_000);
    }
    assert!(held.iter().all(|&bytes| bytes <= 8 * MIB), "{held:?}");
}

/// Each file is made once, and what it held is read from it for as long as someone does.
#[test]
fn a_file_that_is_evicted_is_unlinked_and_read_to_its_end() {
    let store = store();
    let local = Local::new(store.clone());
    put_all(&store, 0..1, 200_000);
    let object = get(&local, 0).unwrap();
    let slow = object.slot.body.segment.clone();
    let (file, before) = (slow.file().unwrap().id, store.segments());
    let sending = object.body();
    drop(object);
    let mut seen = std::collections::HashSet::new();
    // Several times the size, with the first body being sent all the while.
    for uri in 1..150 {
        finish(lead(&store, uri), b"head", &pattern(uri, 200_000));
        local.sweep();
        seen.extend(store.segments());
        assert!(store.stats().bytes <= SIZE);
    }
    let Stored::File(from, at) = sending else {
        panic!("a large body");
    };
    let owned = std::fs::File::from(from.fd().try_clone_to_owned().unwrap());
    let mut bytes = vec![0; 200_000];
    owned.read_exact_at(&mut bytes, at).unwrap();
    assert!(bytes == pattern(0, 200_000));
    assert!(seen.len() > 100, "a file for each");
    assert!(
        before[0]
            .to_str()
            .unwrap()
            .contains(&format!("{file:016x}"))
    );
    assert!(store.stats().evictions > 80);
}

#[test]
fn used_objects_move_to_the_youngest_file_and_the_rest_goes() {
    let store = store();
    let local = Local::new(store.clone());
    put_all(&store, 0..100, 10_000);
    let used: Vec<_> = (0..100).step_by(10).collect();
    for &uri in &used {
        get(&local, uri).unwrap();
    }
    evict(&store);
    evict(&store);
    local.sweep();
    for uri in 0..50 {
        let kept = used.contains(&uri).then(|| pattern(uri, 10_000));
        assert_eq!(body_of(&local, uri).as_deref(), kept.as_deref(), "{uri}");
    }
    assert_eq!(store.stats().objects + store.stats().evictions, 100);
}

/// The two clocks: what has just moved in memory is not unused to the disk.
#[test]
fn an_eviction_from_memory_does_not_make_an_object_unused_on_disk() {
    let store = store();
    let local = Local::new(store.clone());
    put_all(&store, 1..2, 10_000);
    let object = get(&local, 1).unwrap();
    let (record, body) = (object.slot.record.clone(), object.slot.body.clone());
    let (memory, disk) = (record.segment.clone(), body.segment.clone());
    store.relocate(&memory, 1, record, body.clone());
    let index = store.shard(1).lock();
    let slot = &index.slots[&1][0];
    assert!(!slot.used.since(&memory) && slot.used.since(&disk));
    assert!(slot.body == body, "the body stays where it is");
}

/// A client that asks for long bodies and leaves costs nobody else a stored response.
#[test]
fn a_long_body_that_is_given_up_evicts_nothing_and_leaves_no_file() {
    let store = store();
    let local = Local::new(store.clone());
    put_all(&store, 0..60, 60_000);
    let (before, files) = (store.stats(), store.segments());
    // The longest there may be: a file of its own, written as it comes.
    let len = store.largest() - 100;
    assert!(store.disk.as_ref().unwrap().is_long(MIB));
    for _ in 0..20 {
        let mut guard = lead(&store, 1_000);
        assert!(guard.head(b"head", 7, Some(MIB - 100)));
        drop(guard);
    }
    let store_size = store.disk.as_ref().unwrap().files.size();
    store.resize(2 * store_size);
    for round in 0..20 {
        let mut guard = lead(&store, 1_000);
        assert!(guard.head(b"head", 7, Some(MIB)), "round {round}");
        assert!(guard.push(&vec![1; 300_000]));
        flush(&store);
        assert_eq!(store.segments().len(), files.len() + 1);
        drop(guard);
        flush(&store);
        flush(&store);
    }
    assert_eq!(store.stats().evictions, before.evictions);
    assert_eq!(store.stats().objects, before.objects);
    assert_eq!(store.segments(), files);
    assert!((0..60).all(|uri| get(&local, uri).is_some()));
    assert!(len < MIB);
    assert_eq!(store.disk.as_ref().unwrap().drafts(), 0);
    assert_eq!(store.copies.load(Relaxed), 0);
}

#[test]
fn a_long_body_holds_no_more_memory_than_what_is_not_written_yet() {
    let store = store();
    store.resize(4 * SIZE);
    let local = Local::new(store.clone());
    let len = 3 * MIB + 17;
    let body = pattern(3, len);
    let mut guard = lead(&store, 3);
    assert!(guard.head(b"head", 7, Some(len)));
    for piece in body.chunks(100_000) {
        assert!(guard.push(piece));
        flush(&store);
        assert!(store.copies.load(Relaxed) < 2 * 64 * 1024 + 100);
    }
    assert!(publish(guard, every));
    assert!(get(&local, 3).unwrap().bytes() == body);
    // Another one of the length that all unfinished ones may have together.
    let most = store.largest() - 7;
    let mut first = lead(&store, 4);
    assert!(first.head(b"head", 7, Some(most)));
    let mut second = lead(&store, 5);
    assert!(!second.head(b"head", 7, Some(MIB)), "their files are full");
    drop((first, second));
    assert_eq!(store.stats().no_room, 1);
    let mut third = lead(&store, 5);
    assert!(third.head(b"head", 7, Some(MIB)));
}

/// Leaves a segment that has been read or written without success to the thread.
fn break_segment(local: &Local<u32>, uri: u64) {
    let object = get(local, uri).unwrap();
    let file = object.slot.body.segment.file().unwrap();
    let path = local.store().disk.as_ref().unwrap().files.path_of(file.id);
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_len(10)
        .unwrap();
}

/// To a lookup and to the question for a role alike, or a request would go from one to the other
/// and back.
#[test]
fn an_object_that_cannot_be_read_is_absent() {
    let store = store();
    let local = Local::new(store.clone());
    put_all(&store, 1..3, 20_000);
    let errors = || store.stats().disk_errors.unwrap();
    // The thread does not get to it before the questions are asked.
    let (go, wait) = mpsc::channel::<()>();
    let disk = store.disk.as_ref().unwrap();
    disk.ask(Job::Do(Box::new(move |_, _| _ = wait.recv())));
    break_segment(&local, 1);
    let object = get(&local, 1).unwrap();
    assert!(!local.read(&object));
    assert!(get(&local, 1).is_none());
    assert_eq!(role(&store, 1), "lead");
    assert!(get(&local, 2).is_none(), "in the same file");
    assert_eq!(errors(), 1);
    go.send(()).unwrap();
    eventually("its file goes", || store.stats().objects == 0);
    drop(object);
    local.sweep();
    eventually("it is closed", || store.stats().bytes == 0);
    assert!(store.segments().is_empty());
    put_all(&store, 1..2, 20_000);
    assert_eq!(body_of(&local, 1).unwrap(), pattern(1, 20_000));
}

#[test]
fn a_file_that_cannot_be_written_out_is_not_read_again() {
    let store = store();
    let local = Local::new(store.clone());
    put_all(&store, 1..3, 20_000);
    let segment = get(&local, 1).unwrap().slot.body.segment.clone();
    segment.fail(&io::Error::from_raw_os_error(libc::EIO));
    segment.fail(&io::Error::from_raw_os_error(libc::EIO));
    assert!(get(&local, 1).is_none() && get(&local, 2).is_none());
    eventually("its objects go", || store.stats().objects == 0);
    assert_eq!(store.stats().disk_errors, Some(1), "counted once");
    // Nothing is added to it.
    put_all(&store, 3..4, 20_000);
    let next = get(&local, 3).unwrap().slot.body.segment.clone();
    assert!(!Arc::ptr_eq(&next, &segment));
}

/// What a thread that keeps nothing dirty for long leaves to lose.
#[test]
fn what_is_written_is_synced_within_seconds() {
    let store = store();
    put_all(&store, 1..2, 20_000);
    let dirty = |store: &Arc<Store<u32>>| on_thread(store, |thread, _| thread.is_dirty());
    assert!(dirty(&store));
    eventually("it is synced", || !dirty(&store));
}

/// A full file system: what is stored stays as large as it is and makes room for what is new. If
/// it does not get the room it made, it stops.
#[test]
fn a_full_disk_neither_grows_nor_empties_the_store() {
    let store = store();
    put_all(&store, 0..100, 20_000);
    let before = store.stats();
    let full = || io::Error::from_raw_os_error(libc::ENOSPC);
    let may_store = |store: &Arc<Store<u32>>| {
        on_thread(store, |thread, store| thread.make_room(store, SEGMENT))
    };
    on_thread(&store, move |thread, _| {
        let segment = thread.sealed[0].segment.clone();
        thread.blame(&segment, &full());
        assert!(!segment.has_failed(), "what it has is still good");
    });
    assert!(may_store(&store), "in the place of another");
    assert!(store.stats().bytes <= before.bytes - SEGMENT);
    let evicted = store.stats().evictions;
    assert!(evicted > before.evictions);
    on_thread(&store, move |thread, _| {
        let segment = thread.sealed[0].segment.clone();
        thread.blame(&segment, &full());
    });
    let after = store.stats();
    assert!(!may_store(&store));
    assert!(!finish(lead(&store, 1_000), b"head", &pattern(0, 100_000)));
    assert_eq!(store.stats().evictions, after.evictions);
    assert!(store.stats().no_room > 0);
    assert_eq!(store.stats().disk_errors, Some(0));
}

#[test]
fn a_smaller_size_applies_at_once() {
    let store = store();
    put_all(&store, 0..300, 20_000);
    assert!(store.stats().bytes > SIZE / 2);
    store.resize(SIZE / 4);
    eventually("the rest is evicted", || store.stats().bytes <= SIZE / 4);
    assert!(store.stats().objects > 0);
}

/// Queued bytes count until they are written.
#[test]
fn a_copy_is_given_back_when_it_is_written() {
    let store = store();
    let (go, wait) = mpsc::channel::<()>();
    let disk = store.disk.as_ref().unwrap();
    disk.ask(Job::Do(Box::new(move |_, _| _ = wait.recv())));
    let mut guard = lead(&store, 1);
    assert!(guard.head(b"head", 7, None) && guard.push(&[1; 50_000]));
    guard.publish(every);
    assert!(store.copies.load(Relaxed) >= 50_000);
    assert_eq!(role(&store, 1), "follow", "it is not stored yet");
    go.send(()).unwrap();
    flush(&store);
    assert_eq!(store.copies.load(Relaxed), 0);
    assert_eq!(role(&store, 1), "again");
}

#[test]
fn a_store_that_is_shut_down_leaves_no_segment_and_lets_the_next_in() {
    let first = store();
    let local = Local::new(first.clone());
    put_all(&first, 1..2, 200_000);
    let object = get(&local, 1).unwrap();
    let next = open_in(first.path());
    std::thread::sleep(Duration::from_millis(150));
    assert!(next.is(Phase::Loading), "the directory is the first one's");
    assert_eq!(role(&next, 1), "alone");
    first.shutdown();
    assert_eq!(role(&first, 1), "alone");
    eventually("it is empty", || get(&local, 1).is_none());
    opened(&next);
    assert!(first.segments().is_empty());
    assert_eq!(object.bytes(), pattern(1, 200_000));
    put_all(&next, 1..2, 200_000);
    drop(object);
    local.sweep();
    let disk = first.disk.as_ref().unwrap();
    assert!(disk.join(Duration::from_secs(20)));
    assert_eq!(first.segments().len(), 1);
}

/// Noted for as long as the store loads, and not a moment longer.
#[test]
fn an_invalidation_while_the_store_loads_is_not_lost() {
    let first = store();
    let next = open_in(first.path());
    assert!(next.note(7));
    first.shutdown();
    opened(&next);
    assert!(!next.note(8), "it is open");
}
