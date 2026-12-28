//! A store with its bodies on disk.

use super::super::disk::thread::Thread;
use super::super::disk::{Disk, Job};
use super::*;
use std::path::Path;
use std::sync::mpsc;

/// Large enough that a body of 1 MiB is no more than an eighth of it.
const SIZE: usize = 8 * MIB;

fn open_in(dir: &Path) -> Arc<Store<u32>> {
    open_with(dir, SIZE, SEGMENT)
}

fn open_with(dir: &Path, size: usize, segment: usize) -> Arc<Store<u32>> {
    open_at(dir, size, segment, 8 * MIB)
}

fn open_at(dir: &Path, size: usize, segment: usize, memory: usize) -> Arc<Store<u32>> {
    open(
        OnDisk {
            dir: dir.to_owned(),
            size,
            files: 1000,
            memory,
            token: None,
        },
        segment,
    )
}

fn open(at: OnDisk, segment: usize) -> Arc<Store<u32>> {
    let store = Store::with_files(at, segment, None).unwrap();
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

pub(super) fn eventually(what: &str, condition: impl Fn() -> bool) {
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

pub(super) fn pattern(uri: u64, len: usize) -> Vec<u8> {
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

/// Its pages are what keeps an evicted file open, and nobody may ask for them again.
#[test]
fn the_cores_let_go_of_a_file_as_soon_as_it_is_evicted() {
    let store = store();
    put_all(&store, 0..100, 10_000);
    let local = Local::new(store.clone());
    // There is room for these in the youngest file.
    for uri in 0..3 {
        get(&local, uri).unwrap();
    }
    let held = || store.stats().bytes / SEGMENT;
    assert_eq!(held(), 4);
    runtime(false).block_on(async {
        let moment = || tokio::time::sleep(Duration::from_millis(50));
        let evicting = async {
            moment().await;
            on_thread(&store, |thread, store| assert!(thread.evict(store)));
            // The core has looked at its pages before the objects move.
            moment().await;
            on_thread(&store, |thread, store| {
                while thread.moving.is_some() {
                    thread.evict(store);
                }
            });
            let end = Instant::now() + Duration::from_secs(5);
            while held() > 3 {
                assert!(Instant::now() < end, "it is still open");
                moment().await;
            }
        };
        tokio::select! {
            () = local.keep() => unreachable!("the store is open"),
            () = evicting => {}
        }
    });
}

/// Each long body has a file of its own, which is open as long as it is there.
#[test]
fn files_go_by_number_too() {
    let dir = tempfile::tempdir().unwrap();
    let few = |files| {
        let at = OnDisk {
            dir: dir.path().to_owned(),
            size: 64 * MIB,
            files,
            memory: 8 * MIB,
            token: None,
        };
        let store = open(at, SEGMENT);
        opened(&store);
        store
    };
    let open_files = |store: &Arc<Store<u32>>| on_thread(store, |thread, _| thread.files().open());
    let there = |store: &Arc<Store<u32>>| {
        let local = Local::new(store.clone());
        (0..30).filter(|i| has(&local, &format!("/{i}"))).collect()
    };
    let len = SEGMENT * 3;
    let store = few(16);
    for uri in 0..30 {
        assert!(put_url(
            &store,
            &format!("/{uri}"),
            b"a",
            &pattern(uri, len)
        ));
        assert!(open_files(&store) <= 16);
    }
    eventually("there is room for the next", || open_files(&store) == 15);
    let left: Vec<u64> = there(&store);
    assert_eq!(left, (15..30).collect::<Vec<_>>());
    store.stop(Duration::from_secs(20));
    drop(store);

    // The next process may have fewer. The oldest go.
    let store = few(8);
    assert!(open_files(&store) <= 8);
    eventually("there is room for the next", || open_files(&store) == 7);
    let left: Vec<u64> = there(&store);
    assert_eq!(left, (23..30).collect::<Vec<_>>());
    store.shutdown();
}

/// The file that bodies are added to is a 32nd of the size it was made for.
#[test]
fn a_file_made_for_a_larger_store_makes_way() {
    for size in [8 * MIB, 64 * MIB] {
        let dir = tempfile::tempdir().unwrap();
        let store = Kept {
            store: open_with(dir.path(), 512 * MIB, SEGMENT),
            dir: Some(dir),
        };
        opened(&store);
        put_all(&store, 0..10, 10_000);
        store.resize(size);
        eventually("something is stored again", || {
            finish(lead(&store, 10), b"head", &pattern(10, 400_000))
        });
        // More than the first file has room for.
        for uri in 100..300 {
            settle(&store);
            assert!(finish(lead(&store, uri), b"head", &pattern(uri, 100_000)));
        }
        eventually("it takes no more than it may", || {
            store.stats().bytes <= size
        });
    }
}

/// A core that has not looked at its pages yet keeps an evicted file open. To evict another for each
/// would empty the store.
#[test]
fn few_files_are_evicted_while_none_is_let_go_of() {
    let dir = tempfile::tempdir().unwrap();
    let at = OnDisk {
        dir: dir.path().to_owned(),
        size: 64 * MIB,
        files: 16,
        memory: 8 * MIB,
        token: None,
    };
    let store = open(at, SEGMENT);
    opened(&store);
    put_all(&store, 0..12, 3 * SEGMENT);
    let local = Local::new(store.clone());
    for uri in 0..12 {
        get(&local, uri).unwrap();
    }
    let gone = on_thread(&store, |thread, store| {
        while thread.evict(store) {}
        thread.files().gone().1
    });
    assert_eq!((gone, store.stats().objects), (4, 8));
    store.shutdown();
}

/// Bodies that arrive slowly hold files that nobody can evict.
#[test]
fn unfinished_bodies_take_few_of_the_files() {
    let dir = tempfile::tempdir().unwrap();
    let at = OnDisk {
        dir: dir.path().to_owned(),
        size: 256 * MIB,
        files: 32,
        memory: 8 * MIB,
        token: None,
    };
    let store = open(at, SEGMENT);
    opened(&store);
    let mut fills: Vec<_> = (0..10).map(|uri| lead(&store, uri)).collect();
    let started = fills
        .iter_mut()
        .filter_map(|fill| fill.head(b"head", 7, Some(MIB)).then_some(()));
    assert_eq!(started.count(), 4);
    drop(fills);
    store.shutdown();
}

/// A page that a core makes has the epoch that ends with the next change. So it has to be made
/// from a store that is open in that epoch.
#[test]
fn a_lookup_does_not_outlive_the_handover_it_ran_into() {
    let store = store();
    assert!(put_url(&store, "/a", b"a", b"body"));
    let shard = store.shard(store.hash(b"/a"));
    let index = shard.lock();
    let other = store.store.clone();
    let core = std::thread::spawn(move || {
        let local = Local::new(other);
        (has(&local, "/a"), has(&local, "/a"))
    });
    // It waits for the lock.
    std::thread::sleep(Duration::from_millis(100));
    store.enter(Phase::Open, Phase::HandedOver);
    shard.bump();
    drop(index);
    assert_eq!(core.join().unwrap(), (false, false));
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

/// The system may report a full disk for bytes that it took before, and drops them then as it does
/// after any other error.
#[test]
fn what_the_system_could_not_write_out_is_not_served_whatever_the_reason() {
    for errno in [libc::EIO, libc::ENOSPC] {
        let breaks = |store: &Store<u32>| {
            let files = &store.disk.as_ref().unwrap().files;
            *files.breaks.lock().unwrap() = Some(io::Error::from_raw_os_error(errno));
        };
        // At a sync.
        let store = store();
        breaks(&store);
        put_url(&store, "/a", b"a", &pattern(1, 300_000));
        eventually("its object goes", || {
            let stats = store.stats();
            (stats.objects, stats.disk_errors) == (0, Some(1))
        });
        // While more is added to the file.
        let store = store_of(8, 9 * MIB);
        let local = Local::new(store.clone());
        for url in 0..9 {
            let body = pattern(url, 900_000);
            assert!(put_url(&store, &format!("/{url}"), b"a", &body));
        }
        breaks(&store);
        assert!(!put_url(&store, "/9", b"a", &pattern(9, 900_000)));
        assert!((0..9).all(|url| !has(&local, &format!("/{url}"))));
        assert_eq!(store.stats().disk_errors, Some(1));
    }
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

/// Keeps the disk thread busy until what this returns drops.
fn hold(store: &Arc<Store<u32>>) -> mpsc::Sender<()> {
    let (go, wait) = mpsc::channel();
    let disk = store.disk.as_ref().unwrap();
    disk.ask(Job::Do(Box::new(move |_, _| _ = wait.recv())));
    go
}

/// The origin has answered: to ask it again takes less time than a slow disk may.
#[test]
fn a_response_that_waits_for_the_disk_holds_others_up_for_a_moment_only() {
    let store = store();
    let local = Local::new(store.clone());
    assert!(finish(lead(&store, 2), b"head", b"stale"));
    let stale = get(&local, 2).unwrap();
    runtime(true).block_on(async {
        for (uri, old) in [(1, None), (2, Some(&*stale))] {
            let ask = || store.fill(uri, b"key", 0, old, every, every);
            let Role::Lead(mut guard) = ask() else {
                panic!("nobody else asks");
            };
            assert!(guard.head(b"head", 7, Some(4)) && guard.push(b"body"));
            let early = follow_over(&store, uri, old);
            // Nobody would join a fill of that age whose body is still to come.
            tokio::time::sleep(Duration::from_secs(6)).await;
            let go = hold(&store);
            assert!(guard.publish(every));
            let start = Instant::now();
            let deadline = start + Duration::from_secs(5);
            let late = follow_over(&store, uri, old);
            for follow in [early, late] {
                assert_eq!(follow.wait(deadline, every).await, Ended::Alone);
                assert!(start.elapsed() < Duration::from_millis(200));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(name(&ask()), "alone");
            drop(go);
            flush(&store);
            assert_eq!(name(&ask()), "again");
        }
    });
}

#[test]
fn a_response_withdrawn_on_its_way_to_the_disk_is_not_stored() {
    let store = store();
    let local = Local::new(store.clone());
    let go = hold(&store);
    let versions = [1, 2].map(|uri| {
        let mut guard = lead(&store, uri);
        let version = guard.version();
        assert!(guard.head(b"head", 7, None) && guard.push(b"body"));
        assert!(guard.publish(every));
        version
    });
    store.withdraw(1, versions[0]);
    drop(go);
    flush(&store);
    assert!(get(&local, 1).is_none());
    let stored = get(&local, 2).unwrap();
    assert_eq!(stored.version(), versions[1]);
    // It is on its way no more.
    store.withdraw(2, versions[1]);
    assert!(get(&local, 2).is_some());
}

fn follow_over(store: &Arc<Store<u32>>, uri: u64, old: Option<&Object<u32>>) -> Follow<u32> {
    match store.fill(uri, b"key", 0, old, every, every) {
        Role::Follow(follow) => follow,
        other => panic!("no follower but {}", name(&other)),
    }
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

// ---- From one process to the next ----

pub(super) const STOP: Duration = Duration::from_secs(20);

/// Stores `body` for a URL, which is the whole key.
pub(super) fn put_url(store: &Arc<Store<u32>>, url: &str, head: &[u8], body: &[u8]) -> bool {
    let variant = head[0];
    let (uri, local) = (store.hash(url.as_bytes()), Local::new(store.clone()));
    let stale = local.lookup(uri, url.as_bytes(), starts(variant));
    let role = store.fill(
        uri,
        url.as_bytes(),
        0,
        stale.as_deref(),
        starts(variant),
        starts(variant),
    );
    let Role::Lead(mut guard) = role else {
        panic!("not the leader but {}", name(&role));
    };
    guard.head(head, 7, Some(body.len())) && guard.push(body) && publish(guard, starts(variant))
}

/// The head and the body of the variant stored for a URL.
pub(super) fn get_url(
    local: &Local<u32>,
    url: &str,
    variant: u8,
) -> Option<(Vec<u8>, bytes::Bytes)> {
    let uri = local.store().hash(url.as_bytes());
    let found = local.lookup(uri, url.as_bytes(), starts(variant))?;
    assert!(local.read(&found));
    assert_eq!(*found.meta(), 7);
    Some((found.head().to_vec(), found.bytes()))
}

fn index_of(dir: &Path) -> std::path::PathBuf {
    dir.join("index")
}

/// Ends the store as a stop of the process does, and opens the next one.
fn restart(kept: &mut Kept) -> Local<u32> {
    kept.store.stop(STOP);
    assert!(index_of(kept.path()).exists());
    kept.store = open_in(kept.path());
    opened(&kept.store);
    Local::new(kept.store.clone())
}

#[test]
fn a_restart_keeps_what_is_stored() {
    let mut store = store();
    let bodies = [0, 1, 20_000, SMALL_BODY, 100_000, 300_000, 900_000];
    for (i, &len) in bodies.iter().enumerate() {
        let url = format!("/{len}");
        assert!(put_url(&store, &url, b"a", &pattern(i as u64, len)));
        assert!(put_url(&store, &url, b"b", &pattern(i as u64 + 100, len)));
    }
    let before = store.stats();
    for _ in 0..2 {
        let local = restart(&mut store);
        assert_eq!(store.stats().objects, before.objects);
        for (i, &len) in bodies.iter().enumerate() {
            for (variant, seed) in [(b'a', 0), (b'b', 100)] {
                let found = get_url(&local, &format!("/{len}"), variant);
                let (head, body) = found.expect("it is still there");
                assert_eq!(head, [variant]);
                assert_eq!(body, pattern(i as u64 + seed, len));
            }
        }
        assert!(get_url(&local, "/0", b'c').is_none());
    }
}

/// The next store hashes URLs with another key, and counts versions in other shards.
#[test]
fn what_a_restart_kept_is_replaced_and_invalidated_like_the_rest() {
    let mut store = store();
    for round in 0..30 {
        for url in 0..20 {
            // The later rounds have the higher versions.
            assert!(put_url(&store, &format!("/{url}"), b"a", &[round; 100]));
        }
    }
    let local = restart(&mut store);
    let seen = |url: u32| get_url(&local, &format!("/{url}"), b'a').map(|(_, body)| body[0]);
    assert!((0..20).all(|url| seen(url) == Some(29)));
    for url in 0..10 {
        let url = format!("/{url}");
        let uri = store.hash(url.as_bytes());
        let stale = local.lookup(uri, url.as_bytes(), every).unwrap();
        let role = store.fill(uri, url.as_bytes(), 0, Some(&stale), every, every);
        let Role::Lead(mut guard) = role else {
            panic!("not the leader but {}", name(&role));
        };
        assert!(guard.head(b"a", 7, None) && guard.push(&[99; 100]));
        assert!(publish(guard, every));
    }
    for url in 10..15 {
        store.invalidate(store.hash(format!("/{url}").as_bytes()));
    }
    let expected = |url| match url {
        0..10 => Some(99),
        10..15 => None,
        _ => Some(29),
    };
    assert!((0..20).all(|url| seen(url) == expected(url)));
    assert_eq!(store.stats().objects, 15);
}

/// A large object that is used stays for another round, whichever process wrote it.
#[test]
fn a_file_of_one_object_is_spared_after_a_restart_too() {
    let mut store = store();
    for url in 0..4 {
        assert!(put_url(
            &store,
            &format!("/{url}"),
            b"a",
            &pattern(url, 300_000)
        ));
    }
    let local = restart(&mut store);
    get_url(&local, "/0", b'a').unwrap();
    evict(&store);
    assert!(get_url(&local, "/0", b'a').is_some());
    assert!(get_url(&local, "/1", b'a').is_none());
}

/// An index says nothing of what is done after it was written, so it is good for one start.
#[test]
fn an_index_is_gone_as_soon_as_it_is_read() {
    let mut store = store();
    assert!(put_url(&store, "/a", b"a", b"body"));
    let local = restart(&mut store);
    assert!(get_url(&local, "/a", b'a').is_some());
    assert!(!index_of(store.path()).exists());
    // A crash: the next store finds the files and nothing that names them.
    let copy = tempfile::tempdir().unwrap();
    for path in store.segments() {
        std::fs::copy(&path, copy.path().join(path.file_name().unwrap())).unwrap();
    }
    std::fs::write(copy.path().join("index.new"), b"half").unwrap();
    std::fs::write(copy.path().join("mine.txt"), b"kept").unwrap();
    let next = open_in(copy.path());
    opened(&next);
    assert_eq!(next.stats().objects, 0);
    assert_eq!(next.stats().bytes, 0);
    let entries = std::fs::read_dir(copy.path()).unwrap();
    let mut left: Vec<_> = entries.map(|e| e.unwrap().file_name()).collect();
    left.sort();
    assert_eq!(left, ["lock", "mine.txt"]);
}

/// Only what is known to be on the disk may be served after a power cut.
#[test]
fn an_index_names_no_file_that_was_not_synced() {
    let mut store = store();
    assert!(put_url(&store, "/a", b"a", &pattern(1, 100_000)));
    assert!(put_url(&store, "/b", b"a", &pattern(2, 100_000)));
    on_thread(&store, |thread, _| thread.sealed[0].sync());
    // No time to sync the second, though there is for an index.
    on_thread(&store, |thread, store| {
        thread.sealed[1].synced = false;
        thread.save(store, None, std::time::Instant::now());
    });
    store.store = open_in(store.path());
    opened(&store);
    let local = Local::new(store.store.clone());
    assert!(get_url(&local, "/a", b'a').is_some());
    assert!(get_url(&local, "/b", b'a').is_none());
    assert_eq!(store.segments().len(), 1);
}

#[test]
fn a_file_that_is_missing_or_cut_costs_its_own_objects() {
    let mut store = store();
    for url in 0..3 {
        assert!(put_url(
            &store,
            &format!("/{url}"),
            b"a",
            &pattern(url, 100_000)
        ));
    }
    store.stop(STOP);
    let id = |url: u64| {
        let bytes = pattern(url, 100_000);
        let mut files = store.segments().into_iter();
        files.find(|path| std::fs::read(path).unwrap() == bytes)
    };
    std::fs::remove_file(id(0).unwrap()).unwrap();
    let cut = std::fs::OpenOptions::new().write(true).open(id(1).unwrap());
    cut.unwrap().set_len(99_999).unwrap();
    store.store = open_in(store.path());
    opened(&store);
    let local = Local::new(store.store.clone());
    let found = [0, 1, 2].map(|url| get_url(&local, &format!("/{url}"), b'a').is_some());
    assert_eq!(found, [false, false, true]);
    assert_eq!(store.segments().len(), 1);
    let errors = store.stats().disk_errors;
    assert_eq!(errors, Some(1), "of the one that is there");
}

/// In a directory that others can write to, someone else could choose what is served.
#[test]
fn nothing_is_loaded_that_someone_else_could_have_written() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let writable = |path: &Path| {
        let everyone = std::fs::Permissions::from_mode(0o666);
        std::fs::set_permissions(path, everyone).unwrap();
    };
    let link = |path: &Path| {
        let there = path.with_extension("there");
        std::fs::rename(path, &there).unwrap();
        symlink(there, path).unwrap();
    };
    // Opening one waits for whoever writes to it.
    let pipe = |path: &Path| {
        std::fs::remove_file(path).unwrap();
        let path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: a system call on a string that ends in a zero.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    };
    let ways: [&dyn Fn(&Path); 3] = [&writable, &link, &pipe];
    for change in ways {
        for of_index in [true, false] {
            let mut store = store();
            assert!(put_url(&store, "/a", b"a", b"body"));
            store.stop(STOP);
            match of_index {
                true => change(&index_of(store.path())),
                false => change(&store.segments()[0]),
            }
            store.store = open_in(store.path());
            opened(&store);
            assert!(!has(&Local::new(store.clone()), "/a"));
            assert!(!index_of(store.path()).exists() && store.segments().is_empty());
        }
    }
}

/// Someone may have put it there, or it was this service's before its user got another number.
#[test]
fn what_cannot_be_opened_or_deleted_does_not_keep_a_store_from_opening() {
    // The path of a socket is short.
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let path = |name: &str| dir.path().join(name);
    let socket = |name| drop(std::os::unix::net::UnixListener::bind(path(name)).unwrap());
    let names = ["index", "gone-x", "0000000000000001.seg"];
    for kind in ["socket", "directory"] {
        for name in names {
            match kind {
                "socket" => socket(name),
                _ => std::fs::create_dir(path(name)).unwrap(),
            }
        }
        let store = open_in(dir.path());
        opened(&store);
        assert!(put_url(&store, "/a", b"a", b"body"));
        assert!(has(&Local::new(store.clone()), "/a"));
        store.shutdown();
        let left = store.disk.as_ref().unwrap().join(STOP);
        assert!(left, "the thread ends");
        for name in names {
            let _ = std::fs::remove_file(path(name));
            let _ = std::fs::remove_dir(path(name));
        }
    }
}

/// The names of its files are known to whoever can write to the directory.
#[test]
fn nothing_is_written_through_a_link() {
    let dir = tempfile::tempdir().unwrap();
    let (cache, other) = (dir.path().join("cache"), dir.path().join("other"));
    std::fs::create_dir(&cache).unwrap();
    std::os::unix::fs::symlink(&other, cache.join("lock")).unwrap();
    let store = open_in(&cache);
    eventually("it says so", || store.stats().disk_errors > Some(0));
    assert!(!other.exists() && store.is(Phase::Loading));
    store.shutdown();
    std::fs::remove_file(cache.join("lock")).unwrap();

    std::fs::write(&other, b"mine").unwrap();
    std::os::unix::fs::symlink(&other, cache.join("index.new")).unwrap();
    let store = open_in(&cache);
    opened(&store);
    std::os::unix::fs::symlink(&other, cache.join("index.new")).unwrap();
    assert!(put_url(&store, "/a", b"a", b"body"));
    store.stop(STOP);
    assert_eq!(std::fs::read(&other).unwrap(), b"mine");
    let store = open_in(&cache);
    opened(&store);
    assert!(has(&Local::new(store.clone()), "/a"));
    store.shutdown();
}

/// As the files are for a service whose user has got another number since.
#[test]
fn files_of_another_user_do_not_keep_a_store_from_opening() {
    use std::os::unix::fs::PermissionsExt;
    let mut store = store();
    assert!(put_url(&store, "/a", b"a", b"body"));
    store.stop(STOP);
    let gone = "gone-of-another";
    std::fs::write(store.path().join(gone), b"").unwrap();
    for (name, mode) in [("lock", 0o444), ("index", 0), (gone, 0)] {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(store.path().join(name), mode).unwrap();
    }
    store.store = open_in(store.path());
    opened(&store);
    assert!(put_url(&store, "/b", b"a", b"body"));
    assert!(has(&restart(&mut store), "/b"));
}

/// What is invalidated while the index is read is removed before anyone can ask for it.
#[test]
fn an_invalidation_while_the_store_loads_is_not_lost() {
    let mut store = store();
    for url in ["/a", "/b"] {
        assert!(put_url(&store, url, b"a", b"body"));
    }
    store.stop(STOP);
    // Someone has the directory for as long as it takes.
    let lock = std::fs::File::open(store.path().join("lock")).unwrap();
    lock.lock().unwrap();
    store.store = open_in(store.path());
    let hash = |url: &str| store.hash(url.as_bytes());
    store.invalidate(hash("/a"));
    assert!(store.is(Phase::Loading));
    assert_eq!(role(&store, 1), "alone");
    drop(lock);
    opened(&store);
    let local = Local::new(store.store.clone());
    assert!(get_url(&local, "/a", b'a').is_none());
    assert!(get_url(&local, "/b", b'a').is_some());
}

fn picks(url: &'static str) -> Arc<Picks> {
    Arc::new(move |key, _, _| key == url.as_bytes())
}

/// Nobody is told how many responses there were, and none of them is found.
#[test]
fn a_purge_while_the_store_loads_is_not_lost() {
    for many in [false, true] {
        let mut store = store();
        for url in ["/a", "/b", "/c"] {
            assert!(put_url(&store, url, b"a", b"body"));
        }
        store.stop(STOP);
        let lock = std::fs::File::open(store.path().join("lock")).unwrap();
        lock.lock().unwrap();
        store.store = open_in(store.path());
        for _ in 0..if many { 100 } else { 1 } {
            assert_eq!(store.purge(picks("/a")), None);
        }
        store.invalidate(store.hash(b"/b"));
        drop(lock);
        opened(&store);
        let local = Local::new(store.store.clone());
        assert!(!has(&local, "/a") && !has(&local, "/b"));
        assert_eq!(has(&local, "/c"), !many, "past the room, it is every URL");
        assert_eq!(store.purge(picks("/c")), Some(usize::from(!many)));
    }
}

/// However long the store waits, and whatever is changed meanwhile.
#[test]
fn invalidations_while_the_store_loads_take_a_bounded_room() {
    for many in [false, true] {
        let mut store = store();
        for url in ["/a", "/b"] {
            assert!(put_url(&store, url, b"a", b"body"));
        }
        store.stop(STOP);
        let lock = std::fs::File::open(store.path().join("lock")).unwrap();
        lock.lock().unwrap();
        store.store = open_in(store.path());
        for uri in 0..200_000 {
            store.changed(b"/a");
            if many {
                store.invalidate(uri);
            }
        }
        let noted = store.disk.as_ref().unwrap().noted();
        assert!(noted <= if many { 65_536 } else { 1 }, "{noted}");
        drop(lock);
        opened(&store);
        let local = Local::new(store.store.clone());
        assert!(!has(&local, "/a"));
        assert_eq!(has(&local, "/b"), !many, "past the room, it is every URL");
    }
}

/// A store that never had the directory leaves what is in it alone.
#[test]
fn a_store_that_never_opened_writes_and_deletes_nothing() {
    let store = store();
    assert!(put_url(&store, "/a", b"a", &pattern(1, 100_000)));
    let files = store.segments();
    for end in [|s: &Store<u32>| s.stop(STOP), |s: &Store<u32>| s.shutdown()] {
        let other = open_in(store.path());
        std::thread::sleep(Duration::from_millis(50));
        end(&other);
        assert!(other.disk.as_ref().unwrap().join(STOP));
        assert_eq!(store.segments(), files);
        assert!(!index_of(store.path()).exists());
    }
    let local = Local::new(store.clone());
    assert!(get_url(&local, "/a", b'a').is_some());
}

#[test]
fn less_memory_than_before_keeps_the_youngest() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Kept {
        store: open_at(dir.path(), SIZE, SEGMENT, 32 * MIB),
        dir: Some(dir),
    };
    opened(&store);
    // Twelve megabytes of heads.
    let head = [b'a'; 60_000];
    for url in 0..200 {
        // The thread that makes memory ready may be behind.
        settle(&store);
        assert!(put_url(
            &store,
            &format!("/{url}"),
            &head,
            &pattern(url, 1000)
        ));
    }
    let local = restart(&mut store);
    // It evicts what the loading left too much of.
    settle(&store);
    let there: Vec<_> = (0..200)
        .map(|url| get_url(&local, &format!("/{url}"), b'a').is_some())
        .collect();
    let first = there.iter().position(|&there| there).unwrap();
    assert!(there[first..].iter().all(|&there| there), "{there:?}");
    assert!((80..130).contains(&first), "{first}");
}

/// A stop has little time: what is queued is not worth waiting for once that is over.
#[test]
fn a_stop_is_over_in_time() {
    let mut store = store();
    assert!(put_url(&store, "/a", b"a", b"body"));
    let (go, wait) = mpsc::channel::<()>();
    let disk = store.disk.as_ref().unwrap();
    disk.ask(Job::Do(Box::new(move |_, _| _ = wait.recv())));
    let (tell, queued) = mpsc::channel();
    disk.ask(Job::Do(Box::new(move |_, _| _ = tell.send(()))));
    let start = std::time::Instant::now();
    store.stop(Duration::from_millis(200));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(!index_of(store.path()).exists());
    std::thread::sleep(Duration::from_millis(1000));
    go.send(()).unwrap();
    assert!(store.disk.as_ref().unwrap().join(STOP));
    assert!(queued.recv().is_err(), "it is dropped");
    store.store = open_in(store.path());
    opened(&store);
}

// ---- From a process to the one that takes over ----

/// The store of a process that was started with `token`.
fn succeed(dir: &Path, token: Option<Token>) -> (Arc<Store<u32>>, Local<u32>) {
    let at = OnDisk {
        dir: dir.to_owned(),
        size: SIZE,
        files: 1000,
        memory: 8 * MIB,
        token,
    };
    let store = open(at, SEGMENT);
    opened(&store);
    let local = Local::new(store.clone());
    (store, local)
}

/// Hands `store` over, and waits until it has left its index.
fn hand_over(store: &Arc<Store<u32>>) -> Token {
    let token = Token::new();
    store.hand_over(token);
    flush(store);
    assert!(store.is(Phase::HandedOver));
    token
}

pub(super) fn has(local: &Local<u32>, url: &str) -> bool {
    get_url(local, url, b'a').is_some()
}

/// The files through which a predecessor speaks.
fn tellers(dir: &Path) -> usize {
    let names = std::fs::read_dir(dir).unwrap();
    let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    names.filter(|name| name.starts_with("gone-")).count()
}

#[test]
fn a_handover_keeps_what_is_stored_for_its_successor_alone() {
    for (known, kept) in [(true, true), (false, false)] {
        let store = store();
        assert!(put_url(&store, "/small", b"a", b"body"));
        assert!(put_url(&store, "/large", b"a", &pattern(1, 300_000)));
        let token = hand_over(&store);
        assert!(index_of(store.path()).exists());
        let (next, local) = succeed(store.path(), known.then_some(token));
        assert_eq!(has(&local, "/small"), kept);
        let large = get_url(&local, "/large", b'a').map(|(_, body)| body);
        assert_eq!(large, kept.then(|| pattern(1, 300_000).into()));
        assert!(!index_of(store.path()).exists());
        assert_eq!(next.stats().objects, 2 * u64::from(kept));
        assert_eq!(store.segments().len(), 2 * usize::from(kept));
    }
}

/// The process before did not wait for the disk, and an index that a stop leaves names only what
/// is there.
#[test]
fn what_was_taken_over_is_synced_by_the_successor() {
    let store = store();
    assert!(put_url(&store, "/a", b"a", b"body"));
    let at = OnDisk {
        dir: store.path().to_owned(),
        size: SIZE,
        files: 1000,
        memory: 8 * MIB,
        token: Some(hand_over(&store)),
    };
    let (disk, ends) = Disk::new(at, SEGMENT);
    let next = Store::<u32>::with_segment(8 * MIB, MIB, Some(disk), None).unwrap();
    let disk = next.disk.as_ref().unwrap();
    let (tell, told) = mpsc::channel();
    // The first thing that the thread does once the store is open.
    disk.ask(Job::Do(Box::new(move |thread, _| {
        tell.send((thread.sealed.len(), thread.is_dirty())).unwrap();
    })));
    disk.start(&next, ends).unwrap();
    assert_eq!(told.recv_timeout(STOP).unwrap(), (1, true));
    eventually("it is on the disk", || {
        on_thread(&next, |thread, _| !thread.is_dirty())
    });
}

/// A process with a token took over from one that may have removed what an older index has.
#[test]
fn the_index_of_a_stop_is_not_for_a_successor() {
    let store = store();
    assert!(put_url(&store, "/a", b"a", b"body"));
    store.stop(STOP);
    let (_next, local) = succeed(store.path(), Some(Token::new()));
    assert!(!has(&local, "/a"));
}

#[test]
fn what_a_process_invalidates_after_its_handover_goes_from_its_successor_too() {
    let store = store();
    for url in ["/before", "/between", "/after", "/kept"] {
        assert!(put_url(&store, url, b"a", b"body"));
    }
    store.changed(b"/before");
    let token = hand_over(&store);
    store.changed(b"/between");
    flush(&store);
    let (next, local) = succeed(store.path(), Some(token));
    assert!(!has(&local, "/before"));
    assert!(!has(&local, "/between"));
    assert!(has(&local, "/after"));
    // Neither does a response that was asked for before the change stay.
    let mut old = lead(&next, next.hash(b"/after"));
    assert!(old.head(b"head", 7, Some(3)));
    store.changed(b"/after");
    eventually("the change is heard", || !has(&local, "/after"));
    assert!(!(old.push(b"old") && publish(old, every)));
    assert!(has(&local, "/kept"));

    // The last one is told before the process ends.
    store.changed(b"/kept");
    store.leave(STOP);
    eventually("the end is heard", || tellers(store.path()) == 0);
    assert!(!has(&local, "/kept"));
    // What is stored from here on lasts, and so does the index of a stop.
    assert!(put_url(&next, "/new", b"a", b"body"));
    next.stop(STOP);
    let (_last, local) = succeed(store.path(), None);
    assert!(has(&local, "/new"));
}

#[test]
fn too_many_changes_to_tell_empty_the_successor_until_the_process_ends() {
    let store = store();
    assert!(put_url(&store, "/a", b"a", b"body"));
    let token = hand_over(&store);
    let (next, local) = succeed(store.path(), Some(token));
    assert!(has(&local, "/a"));
    for _ in 0..17 {
        store.changed(&[b'x'; 64 * 1024]);
    }
    eventually("everything is gone", || !has(&local, "/a"));
    eventually("it is stored between two turns", || {
        put_url(&next, "/a", b"a", b"body")
    });
    eventually("and goes again", || !has(&local, "/a"));
    store.leave(STOP);
    eventually("the end is heard", || tellers(store.path()) == 0);
    assert!(put_url(&next, "/a", b"a", b"body"));
    std::thread::sleep(Duration::from_millis(250));
    assert!(has(&local, "/a"));
}

/// Nobody would hear what the first of three processes invalidates once the second has gone.
#[test]
fn nothing_is_left_while_the_process_before_still_runs() {
    for stops in [true, false] {
        let store = store();
        assert!(put_url(&store, "/a", b"a", &pattern(1, 100_000)));
        let token = hand_over(&store);
        let (second, local) = succeed(store.path(), Some(token));
        assert!(has(&local, "/a"));
        drop(local);
        let token = (!stops).then(|| hand_over(&second));
        if stops {
            second.stop(STOP);
        }
        assert!(!index_of(store.path()).exists());
        assert!(store.segments().is_empty());
        let (third, local) = succeed(store.path(), token);
        assert!(!has(&local, "/a"));
        assert_eq!(third.stats().objects, 0);
    }
}

/// Whatever became of the index: what the new process has asked the origin for may be older than
/// a change that an old one still answers.
#[test]
fn every_process_that_still_runs_is_heard() {
    let first = store();
    let (second, second_local) = succeed(first.path(), Some(hand_over(&first)));
    let (third, third_local) = succeed(first.path(), Some(hand_over(&second)));
    assert!(!has(&second_local, "/a"));
    for old in [&first.store, &second] {
        for url in ["/a", "/b"] {
            assert!(put_url(&third, url, b"a", b"body"));
        }
        old.changed(b"/a");
        eventually("the change is heard", || !has(&third_local, "/a"));
        assert!(has(&third_local, "/b"));
        old.leave(STOP);
        third.changed(b"/b");
    }
    eventually("both have ended", || tellers(first.path()) == 0);

    let first = store();
    let token = hand_over(&first);
    std::fs::remove_file(index_of(first.path())).unwrap();
    let (second, local) = succeed(first.path(), Some(token));
    assert!(put_url(&second, "/a", b"a", b"body"));
    first.changed(b"/a");
    eventually("the change is heard", || !has(&local, "/a"));
}

#[test]
fn a_slow_reader_of_a_process_that_handed_over_gets_its_response_whole() {
    let store = store();
    let old = Local::new(store.clone());
    for url in 0..10 {
        let url = format!("/{url}");
        assert!(put_url(&store, &url, b"a", &pattern(1, 300_000)));
    }
    let uri = store.hash(b"/3");
    let reading = old.lookup(uri, b"/3", every).unwrap();
    let before = store.segments();
    let token = hand_over(&store);
    assert!(old.lookup(uri, b"/3", every).is_none());
    let (next, local) = succeed(store.path(), Some(token));
    // The successor turns all of its files over.
    for url in 10..60 {
        let url = format!("/{url}");
        assert!(put_url(&next, &url, b"a", &pattern(2, 300_000)));
    }
    assert!(!has(&local, "/3"));
    let after = store.segments();
    assert!(before.iter().all(|path| !after.contains(path)));
    assert_eq!(reading.bytes(), pattern(1, 300_000));
}

/// The old process gives its cache up even if its disk hangs.
#[test]
fn a_store_that_hands_over_is_not_asked_any_more() {
    let store = store();
    let local = Local::new(store.clone());
    assert!(put_url(&store, "/a", b"a", b"body"));
    assert!(has(&local, "/a"));
    let go = hold(&store);
    // What is queued by then is for the successor.
    let mut guard = lead(&store, store.hash(b"/b"));
    assert!(guard.head(b"a", 7, Some(4)) && guard.push(b"body") && guard.publish(every));
    let token = Token::new();
    store.hand_over(token);
    assert!(!has(&local, "/a"));
    assert_eq!(role(&store, 1), "alone");
    drop(go);
    let (next, local) = succeed(store.path(), Some(token));
    assert!(has(&local, "/a"));
    assert_eq!(next.stats().objects, 2);
}

/// Neither what was stored, nor what the old process still waits for, from its origin or its disk.
#[test]
fn what_is_purged_before_a_handover_is_not_the_successor_s() {
    let store = store();
    for url in ["/a", "/b"] {
        assert!(put_url(&store, url, b"a", b"body"));
    }
    let fill = |url: &'static str| {
        let mut guard = lead_as(&store, store.hash(url.as_bytes()), url.as_bytes(), every);
        assert!(guard.head(b"a", 7, Some(4)) && guard.push(b"body"));
        guard
    };
    let (arriving, written) = (fill("/arriving"), fill("/written"));
    let go = hold(&store);
    assert!(written.publish(every));
    let purged = store.purge(Arc::new(|key, _, _| key != b"/b"));
    assert_eq!(purged, Some(1));
    arriving.publish(every);
    let token = Token::new();
    store.hand_over(token);
    drop(go);
    let (next, local) = succeed(store.path(), Some(token));
    assert!(has(&local, "/b"));
    assert_eq!(next.stats().objects, 1);
}

/// The new process answers for the cache before the old one has left it.
#[test]
fn a_purge_after_a_handover_is_of_what_the_successor_is_left() {
    let store = store();
    for url in ["/a", "/b"] {
        assert!(put_url(&store, url, b"a", b"body"));
    }
    let go = hold(&store);
    let token = Token::new();
    store.hand_over(token);
    let at = OnDisk {
        dir: store.path().to_owned(),
        size: SIZE,
        files: 1000,
        memory: 8 * MIB,
        token: Some(token),
    };
    let next = Store::with_files(at, SEGMENT, None).unwrap();
    assert_eq!(next.purge(picks("/a")), None);
    drop(go);
    opened(&next);
    let local = Local::new(next.clone());
    assert!(!has(&local, "/a"));
    assert!(has(&local, "/b"));
}

#[test]
fn a_store_that_has_handed_over_stores_nothing_more() {
    let store = store();
    let mut guard = lead(&store, 1);
    assert!(guard.head(b"head", 7, Some(4)) && guard.push(b"body"));
    let token = hand_over(&store);
    let (next, _local) = succeed(store.path(), Some(token));
    let files = store.segments();
    assert!(!publish(guard, every));
    flush(&store);
    assert_eq!(role(&store, 1), "alone");
    assert_eq!(next.stats().objects, 0);
    // The directory is another's.
    assert_eq!(store.segments(), files);
}

/// The old process is one of its own: this test again, with the directory in the environment.
#[test]
fn a_process_that_ends_before_it_has_told_everything_leaves_nothing() {
    const DIR: &str = "UPSTREAMER_TEST_DIR";
    const STUCK: &str = "UPSTREAMER_TEST_STUCK";
    let token: Token = "00112233445566778899aabbccddeeff"
        .to_owned()
        .try_into()
        .unwrap();
    if let Some(dir) = std::env::var_os(DIR) {
        let store = open_in(Path::new(&dir));
        opened(&store);
        for url in ["/a", "/b"] {
            assert!(put_url(&store, url, b"a", b"body"));
        }
        store.hand_over(token);
        flush(&store);
        let stuck = std::env::var_os(STUCK).map(|_| hold(&store));
        store.changed(b"/a");
        store.leave(Duration::from_millis(if stuck.is_some() {
            50
        } else {
            20_000
        }));
        std::process::exit(0);
    }
    let thread = std::thread::current();
    for stuck in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut old = std::process::Command::new(std::env::current_exe().unwrap());
        old.args(["--exact", thread.name().unwrap()]);
        old.env(DIR, dir.path());
        if stuck {
            old.env(STUCK, "1");
        }
        assert!(old.output().unwrap().status.success());
        let (_next, local) = succeed(dir.path(), Some(token));
        assert!(!has(&local, "/a"));
        assert_eq!(has(&local, "/b"), !stuck);
        assert_eq!(tellers(dir.path()), 0);
    }
}

/// The successor is waiting for it, and it is good for this boot of the system only.
#[test]
fn an_index_for_a_successor_does_not_wait_for_the_disk() {
    let store = store();
    assert!(put_url(&store, "/a", b"a", b"body"));
    let error = || io::Error::from_raw_os_error(libc::EIO);
    let left = on_thread(&store, move |thread, store| {
        *thread.files().breaks.lock().unwrap() = Some(error());
        thread.save(store, Some(Token::new()), std::time::Instant::now());
        thread.files().breaks.lock().unwrap().is_some()
    });
    assert!(left, "nothing was to be written out");
    assert!(index_of(store.path()).exists());
}

/// Its store waits for the directory, which another process has.
#[test]
fn a_process_whose_store_never_opened_tells_what_changes_too() {
    let first = store();
    let second = open_in(first.path());
    assert!(second.is(Phase::Loading));
    let token = Token::new();
    second.hand_over(token);
    eventually("it says that it still runs", || tellers(first.path()) == 1);
    first.stop(STOP);
    let (third, local) = succeed(first.path(), Some(token));
    for url in ["/a", "/b"] {
        assert!(put_url(&third, url, b"a", b"body"));
    }
    second.changed(b"/a");
    eventually("the change is heard", || !has(&local, "/a"));
    assert!(has(&local, "/b"));
    second.leave(STOP);
    eventually("its end is heard", || tellers(first.path()) == 0);
    assert!(has(&local, "/b"));
    third.shutdown();
}
