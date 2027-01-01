mod datagrams;

use super::buf::{LARGE, SMALL};
use super::{
    Fd, MIN_SPARE, Polled, Transport, cvt, drained, peek, put_ciphertext, put_sealing,
    take_ciphertext, take_sealing, total_len,
};
use crate::log::{info, warning};
use bytes::BytesMut;
pub(crate) use datagrams::{Address, Batch, Datagrams};
use epitaph::{
    BEHIND, CLOSE, DATA, END, ERROR, Event, FINISH, GIVES, INDEX, LOST, MOST_OPS, Op, Queue,
    REFUSED, RELEASE, ROOM, RUN, SEND, TROUBLE, WAKE,
};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::ops::Deref;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::Once;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;
use tokio::io::ReadBuf;

pub(crate) const POOL: u64 = 1 << 30;
/// How many turns in a row that the queue asked for may bring nothing before a lack of memory is
/// taken to be the cause. In that case the kernel asks again every millisecond.
const EMPTY_TURNS: u32 = 3;
const MOVED: usize = 16 << 20;
const EVENTS: usize = 256;
const ARENA: usize = 256 * 1024;
const GATHERED: usize = 8 * 1024;
/// The most a connection is given between two turns. The kernel says that a connection is behind
/// when a turn ends, and refuses what is 512 KiB beyond that.
const AT_ONCE: usize = 256 * 1024;
const HEAD: usize = 2048;

thread_local! {
    static CORE: RefCell<Option<Core>> = const { RefCell::new(None) };
}

struct Core {
    queue: Queue,
    slots: Vec<Slot>,
    ops: Vec<Op>,
    most_ops: usize,
    late: Vec<Op>,
    /// Whether the kernel's queues serve datagrams too.
    takes_datagrams: bool,
    arena: Box<[MaybeUninit<u8>]>,
    used: usize,
    events: Box<[Event]>,
    driver: Option<Waker>,
    is_due: bool,
    turns: u64,
    empty_turns: u32,
}

#[derive(Default)]
struct Slot {
    handle: u32,
    inbox: VecDeque<Piece>,
    since: u64,
    has_ended: bool,
    error: Option<i32>,
    send_error: Option<i32>,
    is_behind: bool,
    /// Whether it is a socket of datagrams, and how many of those are lost that nobody was told of.
    datagrams: Option<u32>,
    given: (u64, usize),
    reader: Option<Waker>,
    writer: Option<Waker>,
}

/// What an event lent. A run of datagrams starts with its label, which counts as read.
struct Piece {
    at: u64,
    len: u32,
    read: u32,
    /// The bytes, if they are no longer in the kernel's memory.
    moved: Option<Box<[u8]>>,
}

impl Piece {
    fn bytes(&self) -> &[u8] {
        // SAFETY: the kernel lends the bytes in its memory until they are released, and writes
        // nothing there before that. Moved bytes live as long as the piece does.
        unsafe {
            let from = (self.at + u64::from(self.read)) as *const u8;
            std::slice::from_raw_parts(from, (self.len - self.read) as usize)
        }
    }

    fn done(&self, from: u32) -> Op {
        match &self.moved {
            None => release(from, self.at, self.len),
            // Any op can give credit. This one only wakes its own thread, in the next turn.
            Some(_) => Op {
                code: WAKE,
                from,
                credit: self.len,
                ..Op::default()
            },
        }
    }
}

impl Slot {
    fn has_news(&self) -> bool {
        !self.inbox.is_empty() || self.has_ended || self.error.is_some()
    }

    fn poll_news(&mut self, cx: &Context<'_>) -> Poll<()> {
        if self.has_news() {
            return Poll::Ready(());
        }
        keep(&mut self.reader, cx);
        Poll::Pending
    }

    fn end(&self) -> io::Result<()> {
        self.error
            .map_or(Ok(()), |code| Err(io::Error::from_raw_os_error(code)))
    }
}

fn keep(place: &mut Option<Waker>, cx: &Context<'_>) {
    if !place.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
        *place = Some(cx.waker().clone());
    }
}

fn wake(place: &mut Option<Waker>) {
    if let Some(waker) = place.take() {
        waker.wake();
    }
}

pub(crate) struct Open;

pub(crate) fn open(index: usize, pool: u64) -> Option<Open> {
    static SAID: Once = Once::new();
    let queue = match Queue::new(pool) {
        Ok(queue) => queue,
        Err(error) => {
            SAID.call_once(|| match error.0 {
                libc::ENOSYS => info!("this kernel has no queues: connections use epoll"),
                _ => warning!("core {index}: no queue ({error}): connections use epoll"),
            });
            return None;
        }
    };
    SAID.call_once(|| info!("connections use the kernel's queues"));
    CORE.set(Some(Core {
        queue,
        slots: Vec::new(),
        ops: Vec::with_capacity(EVENTS),
        most_ops: MOST_OPS as usize,
        late: Vec::new(),
        takes_datagrams: true,
        arena: Box::new_uninit_slice(ARENA),
        used: 0,
        events: vec![Event::default(); EVENTS].into_boxed_slice(),
        driver: None,
        is_due: true,
        turns: 0,
        empty_turns: 0,
    }));
    Some(Open)
}

impl Drop for Open {
    fn drop(&mut self) {
        if let Some(mut core) = CORE.take() {
            core.turn();
        }
    }
}

pub(crate) async fn drive() {
    let fd = CORE.with_borrow(|core| {
        let queue = &core.as_ref().expect("opened before").queue;
        // SAFETY: the queue has the descriptor open.
        unsafe { BorrowedFd::borrow_raw(queue.fd()) }.try_clone_to_owned()
    });
    let fd = match fd.and_then(super::register) {
        Ok(fd) => fd,
        Err(e) => {
            warning!("no queue on this core: {e}");
            CORE.set(None);
            return;
        }
    };
    poll_fn(|cx| {
        let mut was_asked = false;
        while let Poll::Ready(ready) = fd.poll_read_ready(cx) {
            match ready {
                Ok(mut guard) => guard.clear_ready(),
                Err(_) => return Poll::Ready(()),
            }
            was_asked = true;
        }
        CORE.with_borrow_mut(|core| {
            let Some(core) = core else {
                return Poll::Ready(());
            };
            keep(&mut core.driver, cx);
            let told = core.turn();
            core.look_for_want(was_asked, told);
            core.is_due = told > 0 || !core.late.is_empty();
            if core.is_due {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        })
    })
    .await;
}

impl Core {
    fn serve(&mut self, handle: u32, datagrams: Option<u32>) -> Served {
        let index = (handle & INDEX) as usize;
        if self.slots.len() <= index {
            self.slots.resize_with(index + 1, Slot::default);
        }
        self.slots[index] = Slot {
            handle,
            datagrams,
            ..Slot::default()
        };
        self.schedule();
        Served(handle)
    }

    fn schedule(&mut self) {
        if !self.is_due {
            self.is_due = true;
            if let Some(driver) = &self.driver {
                driver.wake_by_ref();
            }
        }
    }

    fn slot(&mut self, handle: u32) -> &mut Slot {
        &mut self.slots[(handle & INDEX) as usize]
    }

    fn push(&mut self, op: Op) {
        if self.ops.len() >= self.most_ops {
            self.turn();
        }
        self.ops.push(op);
        self.schedule();
    }

    fn turn(&mut self) -> usize {
        self.turns += 1;
        let room = self.most_ops.saturating_sub(self.ops.len());
        self.ops
            .extend(self.late.drain(..room.min(self.late.len())));
        let (mut told, mut is_full) = (0, false);
        loop {
            let ops = match is_full {
                true => &[],
                false => &self.ops[..],
            };
            // SAFETY: `ops` name bytes of the arena, which stay until `used` goes back, bytes of a
            // caller that waits for this to return, and lent bytes that nobody refers to any more.
            match unsafe { self.queue.turn(ops, &mut self.events, Some(Duration::ZERO)) } {
                Ok(count) => {
                    for at in 0..count {
                        self.hear(self.events[at]);
                    }
                    told += count;
                    if !is_full {
                        break;
                    }
                    is_full = false;
                }
                Err(epitaph::Error(libc::EBUSY)) if !is_full => is_full = true,
                Err(error) => panic!("a turn failed: {error}"),
            }
        }
        self.ops.clear();
        self.used = 0;
        if !self.late.is_empty() {
            self.schedule();
        }
        told
    }

    /// The kernel fills a block again only once all that was in it was given back. So a connection
    /// whose task does not read, because its own client does not either, keeps memory from all
    /// others. Enough such connections keep all of it, and then no connection hears anything. This
    /// looks for that state and not for how much memory unread bytes have. Bytes on their way to
    /// clients share the memory, and the program does not know how much of it they have. They need
    /// no such care, because the kernel copies what is sent on when it has little left.
    ///
    /// Nobody waits for long. The kernel looks again every millisecond while something has no
    /// memory, and if it finds some for anybody, the turn is not empty. A turn may be empty for
    /// another reason, and then this copies bytes that nobody was in a hurry to read.
    fn look_for_want(&mut self, was_asked: bool, told: usize) {
        if told > 0 {
            self.empty_turns = 0;
        } else if was_asked {
            self.empty_turns += 1;
            if self.empty_turns >= EMPTY_TURNS {
                self.move_unread();
            }
        }
    }

    fn move_unread(&mut self) {
        let is_lent = |piece: &Piece| piece.moved.is_none();
        let slots = self.slots.iter().enumerate();
        let mut waiting: Vec<(u64, usize)> = slots
            .filter(|(_, slot)| slot.inbox.iter().any(is_lent))
            .map(|(index, slot)| (slot.since, index))
            .collect();
        waiting.sort_unstable();
        let mut moved = 0;
        for (_, index) in waiting {
            if moved >= MOVED {
                break;
            }
            let slot = &mut self.slots[index];
            for piece in slot.inbox.iter_mut().filter(|piece| is_lent(piece)) {
                let whole = Piece {
                    read: 0,
                    moved: None,
                    ..*piece
                };
                let bytes: Box<[u8]> = whole.bytes().into();
                moved += bytes.len();
                self.late.push(Op {
                    credit: 0,
                    ..release(slot.handle, piece.at, piece.len)
                });
                piece.at = bytes.as_ptr() as u64;
                piece.moved = Some(bytes);
            }
        }
    }

    fn next_piece(&mut self, handle: u32) -> Option<Piece> {
        let turns = self.turns;
        let slot = self.slot(handle);
        let piece = slot.inbox.pop_front()?;
        slot.since = turns;
        Some(piece)
    }

    fn hear(&mut self, event: Event) {
        let slot = self.slots.get_mut((event.handle & INDEX) as usize);
        let Some(slot) = slot.filter(|slot| slot.handle == event.handle) else {
            // The event is of a dropped connection whose CLOSE is not carried out yet. What arrived
            // for it is lent all the same.
            if matches!(event.kind, DATA | RUN) {
                let at = self.queue.address(&event);
                self.late.push(release(event.handle, at, event.credit()));
            }
            return;
        };
        match (event.kind, &mut slot.datagrams) {
            (LOST, Some(lost)) => *lost += event.value,
            // The upper half has how many datagrams the run had.
            (REFUSED, Some(lost)) => *lost += ((event.at >> 32) as u32).max(1),
            (TROUBLE, _) if event.value == libc::ECONNREFUSED as u32 => {
                slot.error = Some(libc::ECONNREFUSED);
                wake(&mut slot.reader);
            }
            (DATA | RUN, _) => {
                let at = self.queue.address(&event);
                if slot.inbox.is_empty() {
                    slot.since = self.turns;
                }
                slot.inbox.push_back(Piece {
                    at,
                    len: event.credit(),
                    read: event.credit() - event.len,
                    moved: None,
                });
                wake(&mut slot.reader);
            }
            (END, _) => {
                slot.has_ended = true;
                wake(&mut slot.reader);
            }
            (BEHIND, _) => slot.is_behind = true,
            (ROOM, _) => {
                slot.is_behind = false;
                wake(&mut slot.writer);
            }
            (ERROR, _) if event.value == libc::EPIPE as u32 => {
                slot.send_error = Some(libc::EPIPE);
                wake(&mut slot.writer);
            }
            // After a refusal bytes are missing from the stream.
            (ERROR | REFUSED, _) => {
                slot.error = Some(event.value as i32);
                wake(&mut slot.reader);
                wake(&mut slot.writer);
            }
            _ => {}
        }
    }

    fn has_room(&mut self, handle: u32) -> io::Result<bool> {
        let turns = self.turns;
        let slot = self.slot(handle);
        if slot.given.0 == turns && slot.given.1 >= AT_ONCE {
            self.turn();
            self.schedule();
        }
        let slot = self.slot(handle);
        match slot.error.or(slot.send_error) {
            Some(code) => Err(io::Error::from_raw_os_error(code)),
            None => Ok(!slot.is_behind),
        }
    }

    fn poll_room(&mut self, handle: u32, cx: &Context<'_>) -> Poll<io::Result<()>> {
        if self.has_room(handle)? {
            return Poll::Ready(Ok(()));
        }
        keep(&mut self.slot(handle).writer, cx);
        Poll::Pending
    }

    fn count_given(&mut self, handle: u32, len: usize) {
        let turns = self.turns;
        let given = &mut self.slot(handle).given;
        match given.0 == turns {
            true => given.1 += len,
            false => *given = (turns, len),
        }
    }

    fn send(&mut self, handle: u32, bufs: &[IoSlice<'_>]) -> usize {
        let total = total_len(bufs);
        if total > GATHERED {
            return self.send_at_once(handle, bufs);
        }
        if total == 0 {
            return 0;
        }
        let data = self.gather(bufs, total);
        self.count_given(handle, total);
        self.push(Op {
            code: SEND,
            handle,
            data,
            data_len: total as u32,
            ..Op::default()
        });
        total
    }

    /// Copies what the next op sends. There is room for that op.
    fn gather(&mut self, bufs: &[IoSlice<'_>], total: usize) -> u64 {
        if self.used + total > ARENA || self.ops.len() >= self.most_ops {
            self.turn();
        }
        let room = &mut self.arena[self.used..self.used + total];
        let data = room.as_ptr() as u64;
        let mut rest = room;
        for buf in bufs {
            let (place, behind) = rest.split_at_mut(buf.len());
            place.write_copy_of_slice(buf);
            rest = behind;
        }
        self.used += total;
        data
    }

    fn send_at_once(&mut self, handle: u32, bufs: &[IoSlice<'_>]) -> usize {
        let mut left = AT_ONCE;
        for buf in bufs {
            let len = buf.len().min(left);
            if len > 0 {
                self.push(Op {
                    code: SEND,
                    handle,
                    data: buf.as_ptr() as u64,
                    data_len: len as u32,
                    ..Op::default()
                });
                left -= len;
            }
        }
        self.turn();
        AT_ONCE - left
    }

    fn take(&mut self, handle: u32, room: &mut [MaybeUninit<u8>]) -> usize {
        let mut done = 0;
        while done < room.len() {
            let Some(piece) = self.slot(handle).inbox.front_mut() else {
                break;
            };
            let bytes = piece.bytes();
            let count = (room.len() - done).min(bytes.len());
            room[done..done + count].write_copy_of_slice(&bytes[..count]);
            done += count;
            piece.read += count as u32;
            if piece.read == piece.len
                && let Some(piece) = self.next_piece(handle)
            {
                self.push(piece.done(handle));
            }
        }
        let turns = self.turns;
        self.slot(handle).since = turns;
        done
    }
}

fn release(from: u32, at: u64, len: u32) -> Op {
    Op {
        code: RELEASE,
        lent: at,
        from,
        credit: len,
        ..Op::default()
    }
}

struct Served(u32);

impl Served {
    fn new(fd: BorrowedFd<'_>) -> Option<Served> {
        CORE.with_borrow_mut(|core| {
            let core = core.as_mut()?;
            let handle = core.queue.attach(fd.as_raw_fd()).ok()?;
            Some(core.serve(handle, None))
        })
    }

    fn with<R>(&self, f: impl FnOnce(&mut Core, u32) -> R) -> R {
        CORE.with_borrow_mut(|core| {
            let core = core.as_mut().expect("a queue outlives its connections");
            f(core, self.0)
        })
    }

    fn poll_room(&self, cx: &Context<'_>) -> Poll<io::Result<()>> {
        self.with(|core, handle| core.poll_room(handle, cx))
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = CORE.try_with(|core| {
            let mut core = core.borrow_mut();
            let Some(core) = core.as_mut() else { return };
            let slot = std::mem::take(core.slot(self.0));
            for piece in slot.inbox {
                if piece.moved.is_none() {
                    core.push(piece.done(self.0));
                }
            }
            core.push(Op {
                code: CLOSE,
                handle: self.0,
                ..Op::default()
            });
        });
    }
}

pub(crate) struct Lent {
    piece: Piece,
    len: usize,
    from: u32,
}

impl Deref for Lent {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.piece.bytes()[..self.len]
    }
}

impl Lent {
    pub fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        let _ = CORE.try_with(|core| {
            if let Some(core) = core.borrow_mut().as_mut() {
                core.push(self.piece.done(self.from));
            }
        });
    }
}

pub(crate) struct Queued {
    served: Served,
    fd: Fd,
}

impl Queued {
    pub async fn room(&self) -> io::Result<()> {
        let now = poll_fn(|cx| match self.served.poll_room(cx) {
            Poll::Pending if self.fd.stall != 0 => Poll::Ready(None),
            ready => ready.map(Some),
        });
        match now.await {
            Some(ready) => ready,
            None => Box::pin(drained(&self.fd, |cx| self.served.poll_room(cx))).await,
        }
    }

    async fn write_all_vectored(&self, mut bufs: &mut [IoSlice<'_>]) -> io::Result<()> {
        IoSlice::advance_slices(&mut bufs, 0);
        while !bufs.is_empty() {
            self.room().await?;
            let count = self.served.with(|core, handle| core.send(handle, bufs));
            IoSlice::advance_slices(&mut bufs, count);
        }
        Ok(())
    }

    fn poll_write(&self, cx: &Context<'_>, bufs: &[IoSlice<'_>]) -> Poll<io::Result<usize>> {
        self.served.with(|core, handle| {
            ready!(core.poll_room(handle, cx))?;
            Poll::Ready(Ok(core.send(handle, bufs)))
        })
    }

    fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        self.served
            .with(|core, handle| match core.has_room(handle)? {
                true => Ok(core.send(handle, &[IoSlice::new(buf)])),
                false => Err(io::ErrorKind::WouldBlock.into()),
            })
    }

    fn poll_readable(&self, cx: &Context<'_>) -> Poll<()> {
        self.served
            .with(|core, handle| core.slot(handle).poll_news(cx))
    }

    fn poll_read(&self, cx: &Context<'_>, room: &mut [MaybeUninit<u8>]) -> Poll<io::Result<usize>> {
        self.served.with(|core, handle| {
            ready!(core.slot(handle).poll_news(cx));
            let count = core.take(handle, room);
            if count == 0 {
                core.slot(handle).end()?;
            }
            Poll::Ready(Ok(count))
        })
    }

    async fn read(&self, buf: &mut BytesMut, most: usize) -> io::Result<usize> {
        if buf.capacity() - buf.len() < MIN_SPARE {
            buf.reserve(MIN_SPARE);
        }
        poll_fn(|cx| {
            let spare = buf.spare_capacity_mut();
            let len = spare.len().min(most);
            let count = ready!(self.poll_read(cx, &mut spare[..len]))?;
            // SAFETY: `count` bytes of the spare capacity were written.
            unsafe { buf.set_len(buf.len() + count) };
            Poll::Ready(Ok(count))
        })
        .await
    }

    async fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        poll_fn(|cx| {
            ready!(self.poll_readable(cx));
            self.served.with(|core, handle| {
                let mut done = 0;
                for buf in bufs.iter_mut() {
                    let len = buf.len();
                    // SAFETY: `take` writes nothing but initialised bytes.
                    let room =
                        unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast(), len) };
                    let count = core.take(handle, room);
                    done += count;
                    if count < len {
                        break;
                    }
                }
                if done == 0 {
                    core.slot(handle).end()?;
                }
                Poll::Ready(Ok(done))
            })
        })
        .await
    }

    async fn sendfile(
        &self,
        file: BorrowedFd<'_>,
        offset: u64,
        len: u64,
        sent: &mut u64,
    ) -> io::Result<()> {
        let mut buf = take_sealing();
        while *sent < len {
            let want = (len - *sent).min(LARGE as u64) as usize;
            let at = (offset + *sent) as libc::off_t;
            // SAFETY: the buffer has `LARGE` bytes.
            let read = unsafe { libc::pread(file.as_raw_fd(), buf.as_mut_ptr().cast(), want, at) };
            let count = match cvt(read) {
                Ok(0) => break,
                Ok(count) => count,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            self.write_all_vectored(&mut [IoSlice::new(&buf[..count])])
                .await?;
            *sent += count as u64;
        }
        put_sealing(buf);
        Ok(())
    }

    pub async fn arrived(&self) -> io::Result<bool> {
        poll_fn(|cx| self.poll_arrived(cx)).await
    }

    fn poll_arrived(&self, cx: &Context<'_>) -> Poll<io::Result<bool>> {
        self.served.with(|core, handle| {
            let slot = core.slot(handle);
            ready!(slot.poll_news(cx));
            Poll::Ready(match slot.inbox.is_empty() {
                true => slot.end().map(|()| false),
                false => Ok(true),
            })
        })
    }

    /// Sends on what has arrived for `from`, once there is room for it. Says how much that was, and
    /// how it went. Nothing is left to send once the stream has ended.
    pub fn poll_pass_on(
        &self,
        cx: &Context<'_>,
        from: &Queued,
    ) -> Poll<io::Result<(usize, io::Result<()>)>> {
        if !ready!(from.poll_arrived(cx))? {
            return Poll::Ready(Ok((0, Ok(()))));
        }
        let room = ready!(self.served.poll_room(cx));
        let lent = from.lent().expect("it has arrived");
        let len = lent.len();
        if room.is_ok() {
            self.give(lent);
        }
        Poll::Ready(Ok((len, room)))
    }

    pub fn lent(&self) -> Option<Lent> {
        self.served.with(|core, handle| {
            let piece = core.next_piece(handle)?;
            Some(Lent {
                len: piece.bytes().len(),
                piece,
                from: handle,
            })
        })
    }

    pub fn give(&self, mut lent: Lent) {
        if lent.is_empty() {
            return;
        }
        self.served.with(|core, handle| {
            core.count_given(handle, lent.len);
            let (at, len) = (lent.as_ptr() as u64, lent.len as u32);
            let given = Op {
                handle,
                from: lent.from,
                credit: lent.piece.len,
                ..Op::default()
            };
            let moved = lent.piece.moved.take();
            std::mem::forget(lent);
            if moved.is_some() {
                core.push(Op {
                    code: SEND,
                    data: at,
                    data_len: len,
                    ..given
                });
                core.turn();
                return;
            }
            let given = Op {
                code: SEND | GIVES,
                lent: at,
                lent_len: len,
                ..given
            };
            match core.ops.last_mut() {
                Some(op) if op.code == SEND && op.handle == handle && op.credit == 0 => {
                    *op = Op {
                        data: op.data,
                        data_len: op.data_len,
                        ..given
                    };
                }
                _ => core.push(given),
            }
        });
    }
}

pub(crate) enum Socket {
    Polled(Polled),
    Queued(Queued),
}

impl From<Polled> for Socket {
    fn from(socket: Polled) -> Socket {
        match Served::new(socket.fd()) {
            Some(served) => Socket::Queued(Queued {
                served,
                fd: socket.fd.into_inner(),
            }),
            None => Socket::Polled(socket),
        }
    }
}

impl Socket {
    pub fn from_fd(fd: OwnedFd) -> io::Result<Socket> {
        match Served::new(fd.as_fd()) {
            Some(served) => Ok(Socket::Queued(Queued {
                served,
                fd: Fd { fd, stall: 0 },
            })),
            None => Polled::from_fd(fd).map(Socket::Polled),
        }
    }

    pub async fn connect(addr: SocketAddr) -> io::Result<Socket> {
        Polled::connect(addr).await.map(Socket::from)
    }

    pub fn queued(&self) -> Option<&Queued> {
        match self {
            Socket::Polled(_) => None,
            Socket::Queued(queued) => Some(queued),
        }
    }

    pub fn set_write_stall(&mut self, limit: Duration) {
        match self {
            Socket::Polled(polled) => polled.set_write_stall(limit),
            Socket::Queued(queued) => queued.fd.set_stall(limit),
        }
    }

    pub async fn read(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        match self {
            Socket::Polled(polled) => polled.read(buf).await,
            Socket::Queued(queued) => queued.read(buf, usize::MAX).await,
        }
    }

    pub async fn read_head(&mut self, buf: &mut BytesMut) -> io::Result<usize> {
        match self {
            Socket::Polled(polled) => polled.read(buf).await,
            Socket::Queued(queued) if buf.is_empty() => queued.read(buf, HEAD).await,
            Socket::Queued(queued) => queued.read(buf, usize::MAX).await,
        }
    }

    pub async fn read_vectored(&mut self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        match self {
            Socket::Polled(polled) => polled.read_vectored(bufs).await,
            Socket::Queued(queued) => queued.read_vectored(bufs).await,
        }
    }

    pub async fn write_all_vectored(&mut self, bufs: &mut [IoSlice<'_>]) -> io::Result<()> {
        match self {
            Socket::Polled(polled) => polled.write_all_vectored(bufs).await,
            Socket::Queued(queued) => queued.write_all_vectored(bufs).await,
        }
    }

    pub async fn sendfile(
        &mut self,
        file: BorrowedFd<'_>,
        offset: u64,
        len: u64,
        sent: &mut u64,
    ) -> io::Result<()> {
        match self {
            Socket::Polled(polled) => polled.sendfile(file, offset, len, sent).await,
            Socket::Queued(queued) => queued.sendfile(file, offset, len, sent).await,
        }
    }

    pub fn readable(&self) -> impl Future<Output = io::Result<()>> {
        poll_fn(move |cx| match self {
            Socket::Polled(polled) => polled.fd.poll_read_ready(cx).map_ok(drop),
            Socket::Queued(queued) => queued.poll_readable(cx).map(Ok),
        })
    }

    pub fn input_pending(&self) -> bool {
        match self {
            Socket::Polled(polled) => polled.input_pending(),
            Socket::Queued(queued) => {
                let has_some = |core: &mut Core, handle| !core.slot(handle).inbox.is_empty();
                queued.served.with(has_some) || peek(queued.fd.as_fd())
            }
        }
    }

    pub fn hung_up_or_readable(&self) -> bool {
        match self {
            Socket::Polled(polled) => polled.hung_up_or_readable(),
            Socket::Queued(queued) => queued
                .served
                .with(|core, handle| core.slot(handle).has_news()),
        }
    }

    pub fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Socket::Polled(polled) => polled.try_write(buf),
            Socket::Queued(queued) => queued.try_write(buf),
        }
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        match self {
            Socket::Polled(polled) => polled.fd(),
            Socket::Queued(queued) => queued.fd.as_fd(),
        }
    }

    pub(super) fn poll_read_buf(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self {
            Socket::Polled(polled) => polled.poll_read_buf(cx, buf),
            Socket::Queued(queued) => {
                // SAFETY: nothing but initialised bytes are written there.
                let count = ready!(queued.poll_read(cx, unsafe { buf.unfilled_mut() }))?;
                // SAFETY: `count` bytes were written.
                unsafe { buf.assume_init(count) };
                buf.advance(count);
                Poll::Ready(Ok(()))
            }
        }
    }

    pub(super) fn poll_writev(
        &self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self {
            Socket::Polled(polled) => polled.poll_writev(cx, bufs),
            Socket::Queued(queued) => queued.poll_write(cx, bufs),
        }
    }

    pub fn poll_received(&self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        match self {
            Socket::Polled(polled) => polled.poll_received(cx),
            Socket::Queued(queued) => queued.served.with(|core, handle| {
                let slot = core.slot(handle);
                ready!(slot.poll_news(cx));
                Poll::Ready(Ok(slot.has_ended))
            }),
        }
    }

    pub fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut BytesMut) -> Poll<io::Result<usize>> {
        match self {
            Socket::Polled(polled) => polled.poll_recv(cx, buf),
            Socket::Queued(queued) => {
                let count = ready!(queued.poll_read(cx, buf.spare_capacity_mut()))?;
                // SAFETY: `count` bytes of the spare capacity were written.
                unsafe { buf.set_len(buf.len() + count) };
                Poll::Ready(Ok(count))
            }
        }
    }

    pub fn try_send(&self, buf: &[u8], more: bool) -> io::Result<usize> {
        match self {
            Socket::Polled(polled) => polled.try_send(buf, more),
            Socket::Queued(queued) => queued.try_write(buf),
        }
    }

    /// Hands the kernel what was sent so far, so that it can say how much of it is on its way.
    pub(super) fn send_now(&self) {
        if let Socket::Queued(queued) = self {
            queued.served.with(|core, _| {
                core.turn();
                core.schedule();
            });
        }
    }

    pub(super) fn shutdown_write(&self) -> io::Result<()> {
        match self {
            Socket::Polled(polled) => polled.shutdown_write(),
            Socket::Queued(queued) => {
                queued.served.with(|core, handle| {
                    core.push(Op {
                        code: FINISH,
                        handle,
                        ..Op::default()
                    });
                });
                Ok(())
            }
        }
    }

    /// Makes the connection one that the reactor watches, for another process to take over. What
    /// arrived so far goes to `received`.
    pub fn leave_queue(&mut self, received: &mut BytesMut) -> io::Result<()> {
        let Socket::Queued(queued) = self else {
            return Ok(());
        };
        let mut polled = Polled::from_fd(queued.fd.fd.try_clone()?)?;
        polled.fd.get_mut().stall = queued.fd.stall;
        queued.served.with(|core, handle| {
            loop {
                // Bytes that the queue took from the socket and did not report would be lost when
                // it closes.
                while core.turn() >= EVENTS {}
                while !core.slot(handle).inbox.is_empty() {
                    received.reserve(SMALL);
                    let count = core.take(handle, received.spare_capacity_mut());
                    // SAFETY: `count` bytes of the spare capacity were written.
                    unsafe { received.set_len(received.len() + count) };
                }
                if core.ops.len() < core.most_ops {
                    break;
                }
            }
            // The socket would only say that the stream has ended.
            core.slot(handle).end()
        })?;
        *self = Socket::Polled(polled);
        CORE.with_borrow_mut(|core| core.as_mut().map(Core::turn));
        Ok(())
    }
}

impl Transport {
    pub fn leave_queue(&mut self, received: &mut BytesMut) -> io::Result<()> {
        match self {
            Transport::Plain(sock) => sock.leave_queue(received),
            Transport::Tls(tls) => {
                let mut rx = tls.rx.take().unwrap_or_else(take_ciphertext);
                let left = tls.sock.leave_queue(&mut rx);
                match rx.is_empty() {
                    true => put_ciphertext(rx),
                    false => tls.rx = Some(rx),
                }
                left
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::SockRef;
    use std::io::{Seek, Write};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    pub(super) fn on_a_core(work: impl Future<Output = ()>) {
        on_a_core_with(POOL, work);
    }

    pub(super) fn on_a_core_with(pool: u64, work: impl Future<Output = ()>) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let Some(_queue) = open(0, pool) else {
            eprintln!("skipped: this kernel has no queues");
            return;
        };
        let local = tokio::task::LocalSet::new();
        local.spawn_local(drive());
        local.block_on(&runtime, work);
    }

    async fn pair() -> (Socket, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sock = Socket::connect(listener.local_addr().unwrap()).await;
        let sock = sock.unwrap();
        assert!(sock.queued().is_some(), "the queue serves it");
        (sock, listener.accept().await.unwrap().0)
    }

    pub(super) fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn writes_of_every_size_arrive_in_order() {
        on_a_core(async {
            let (mut sock, mut peer) = pair().await;
            let sent = pattern(6 << 20);
            let reader = async {
                let mut got = Vec::new();
                peer.read_to_end(&mut got).await.unwrap();
                got
            };
            let writer = async {
                let mut rest = &sent[..];
                for len in [1, 100, GATHERED, GATHERED + 1, ARENA, AT_ONCE + 1, 3 << 20].repeat(2) {
                    let (now, later) = rest.split_at(len.min(rest.len()));
                    let (a, b) = now.split_at(now.len() / 3);
                    sock.write_all_vectored(&mut [IoSlice::new(a), IoSlice::new(b)])
                        .await
                        .unwrap();
                    rest = later;
                }
                sock.write_all_vectored(&mut [IoSlice::new(rest)])
                    .await
                    .unwrap();
                sock.shutdown_write().unwrap();
            };
            let (got, ()) = tokio::join!(reader, writer);
            assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
        });
    }

    #[test]
    fn reads_get_every_byte_and_then_the_end() {
        on_a_core(async {
            let (mut sock, mut peer) = pair().await;
            let sent = pattern(2 << 20);
            let writer = async {
                peer.write_all(&sent).await.unwrap();
                peer.shutdown().await.unwrap();
            };
            let reader = async {
                let mut got = BytesMut::new();
                while sock.read_head(&mut got).await.unwrap() > 0 {}
                got
            };
            let ((), got) = tokio::join!(writer, reader);
            assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
            assert!(sock.hung_up_or_readable(), "the end stays");
            assert_eq!(sock.read(&mut BytesMut::new()).await.unwrap(), 0);
        });
    }

    async fn pass_on(from: &Socket, to: &Socket) {
        let (from, to) = (from.queued().unwrap(), to.queued().unwrap());
        while from.arrived().await.unwrap() {
            to.room().await.unwrap();
            to.give(from.lent().unwrap());
        }
    }

    async fn hear_a_request() {
        let asked = async {
            let (mut sock, mut peer) = pair().await;
            let sent = pattern(200 << 10);
            let hear = async {
                let mut got = BytesMut::new();
                while got.len() < sent.len() {
                    assert!(sock.read(&mut got).await.unwrap() > 0);
                }
                assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
            };
            let (written, ()) = tokio::join!(peer.write_all(&sent), hear);
            written.unwrap();
        };
        let heard = tokio::time::timeout(Duration::from_secs(1), asked).await;
        heard.expect("a request is heard within a second");
    }

    const SENT_AHEAD: usize = 256 << 10;

    async fn silent_clients(count: usize, len: usize) -> Vec<TcpStream> {
        let mut clients = Vec::new();
        for _ in 0..count {
            let ((from, mut origin), (to, client)) = (pair().await, pair().await);
            let sender = to.fd();
            SockRef::from(&sender)
                .set_send_buffer_size(SENT_AHEAD)
                .unwrap();
            SockRef::from(&client)
                .set_recv_buffer_size(64 << 10)
                .unwrap();
            tokio::task::spawn_local(async move {
                origin.write_all(&pattern(len)).await.unwrap();
            });
            tokio::task::spawn_local(async move { pass_on(&from, &to).await });
            clients.push(client);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        if len > SENT_AHEAD {
            CORE.with_borrow(|core| {
                let slots = core.as_ref().unwrap().slots.iter();
                let waiting = slots.filter(|slot| !slot.inbox.is_empty()).count();
                assert!(waiting > 0, "something has to wait for the clients");
            });
        }
        clients
    }

    async fn read_all(clients: Vec<TcpStream>, len: usize) {
        for mut client in clients {
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            assert!(got == pattern(len), "{} of {len} bytes", got.len());
        }
    }

    #[test]
    fn clients_that_do_not_read_leave_memory_for_others() {
        on_a_core_with(4 << 20, async {
            let clients = silent_clients(40, 2 << 20).await;
            hear_a_request().await;
            read_all(clients, 2 << 20).await;
        });
    }

    #[test]
    fn answers_on_their_way_leave_memory_for_others() {
        on_a_core_with(4 << 20, async {
            let on_their_way = silent_clients(100, 100 << 10).await;
            let clients = silent_clients(20, 2 << 20).await;
            hear_a_request().await;
            read_all(on_their_way, 100 << 10).await;
            read_all(clients, 2 << 20).await;
        });
    }

    #[test]
    fn tasks_that_do_not_read_leave_memory_for_others() {
        on_a_core_with(4 << 20, async {
            let sent = pattern(1 << 20);
            let mut socks = Vec::new();
            for _ in 0..40 {
                let (sock, mut peer) = pair().await;
                let sent = sent.clone();
                tokio::task::spawn_local(async move { peer.write_all(&sent).await.unwrap() });
                socks.push(sock);
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            hear_a_request().await;
            for mut sock in socks {
                let mut got = BytesMut::new();
                while sock.read_head(&mut got).await.unwrap() > 0 {}
                assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
            }
        });
    }

    #[test]
    fn what_arrives_for_a_dropped_connection_is_given_back() {
        on_a_core_with(1 << 20, async {
            CORE.with_borrow_mut(|core| core.as_mut().unwrap().most_ops = 1);
            for _ in 0..100 {
                let (sock, mut peer) = pair().await;
                peer.write_all(b"unread").await.unwrap();
                sock.readable().await.unwrap();
                peer.write_all(&pattern(40 << 10)).await.unwrap();
                drop(sock);
                hear_a_request().await;
            }
        });
    }

    #[test]
    fn what_one_connection_received_another_sends_on() {
        on_a_core(async {
            let ((from, mut origin), (to, mut client)) = (pair().await, pair().await);
            let sent = pattern(5 << 20);
            let writer = async {
                origin.write_all(&sent).await.unwrap();
                origin.shutdown().await.unwrap();
            };
            let relay = pass_on(&from, &to);
            let reader = async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let mut got = vec![0; sent.len()];
                client.read_exact(&mut got).await.unwrap();
                got
            };
            let ((), (), got) = tokio::join!(writer, relay, reader);
            assert!(got == sent, "the bytes, in order");
        });
    }

    #[test]
    fn a_write_gives_up_on_a_peer_that_takes_nothing() {
        on_a_core(async {
            let (mut sock, _silent) = pair().await;
            sock.set_write_stall(Duration::from_millis(300));
            let sent = pattern(64 << 20);
            let outcome = sock.write_all_vectored(&mut [IoSlice::new(&sent)]).await;
            assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::TimedOut);
        });
    }

    #[test]
    fn a_write_to_a_peer_that_is_gone_fails() {
        on_a_core(async {
            let (mut sock, peer) = pair().await;
            drop(peer);
            let sent = pattern(1 << 20);
            let write = async {
                loop {
                    let outcome = sock.write_all_vectored(&mut [IoSlice::new(&sent)]).await;
                    if let Err(error) = outcome {
                        return error;
                    }
                }
            };
            let error = tokio::time::timeout(Duration::from_secs(5), write).await;
            error.expect("the write ends");
        });
    }

    #[test]
    fn a_file_goes_out_as_far_as_it_goes() {
        on_a_core(async {
            let mut file = tempfile::tempfile().unwrap();
            let sent = pattern(300_000);
            file.write_all(&sent).unwrap();
            file.rewind().unwrap();
            let (mut sock, mut peer) = pair().await;
            let mut sent_now = 0;
            let done = sock.sendfile(file.as_fd(), 1000, 1 << 20, &mut sent_now);
            done.await.unwrap();
            assert_eq!(sent_now, 299_000);
            let mut got = vec![0; 299_000];
            peer.read_exact(&mut got).await.unwrap();
            assert!(got == sent[1000..], "the range, in order");
        });
    }

    #[test]
    fn a_connection_that_leaves_the_queue_loses_nothing() {
        on_a_core(async {
            for turns in 0..60 {
                if turns == 20 {
                    CORE.with_borrow_mut(|core| core.as_mut().unwrap().most_ops = 1);
                }
                let (mut sock, peer) = pair().await;
                let sent = pattern(400_000);
                let mut peer = peer.into_std().unwrap();
                peer.set_nonblocking(false).unwrap();
                let bytes = sent.clone();
                let writer = std::thread::spawn(move || {
                    for part in bytes.chunks(1000) {
                        peer.write_all(part).unwrap();
                    }
                });
                let mut got = BytesMut::new();
                for _ in 0..turns % 20 {
                    tokio::task::yield_now().await;
                }
                sock.leave_queue(&mut got).unwrap();
                assert!(sock.queued().is_none());
                while sock.read(&mut got).await.unwrap() > 0 {}
                writer.join().unwrap();
                assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
            }
        });
    }

    #[test]
    fn a_connection_that_failed_says_so_when_it_leaves_the_queue() {
        on_a_core(async {
            let (mut sock, peer) = pair().await;
            SockRef::from(&peer)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(peer);
            let left = sock.leave_queue(&mut BytesMut::new());
            assert_eq!(left.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        });
    }

    #[test]
    fn connections_come_and_go() {
        on_a_core(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            for round in 0..300_u32 {
                let mut sock = Socket::connect(addr).await.unwrap();
                let (mut peer, _) = listener.accept().await.unwrap();
                peer.write_all(&round.to_le_bytes()).await.unwrap();
                let mut got = BytesMut::new();
                assert_eq!(sock.read(&mut got).await.unwrap(), 4);
                assert_eq!(got[..], round.to_le_bytes());
            }
        });
    }
}
