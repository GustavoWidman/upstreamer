//! Bytes moved from one socket to another through a pipe with splice(2), never copied into
//! this process: the pages the origin's socket received are handed to the pipe and from it to
//! the client's socket, which sends them as they are (cleartext) or encrypts them into its
//! records (kernel TLS, [`crate::tls::ktls`]).
//!
//! Each core keeps a few empty pipes. A pipe is lent for one move and given back empty; one
//! that a failed move left holding bytes is closed instead.

use super::{Socket, drained, room};
use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// What a pipe holds at most: four splices of 64 KiB, the most a loopback read gives, between
/// two waits.
const PIPE_SIZE: libc::c_int = 256 * 1024;
/// Empty pipes a core keeps.
const KEPT: usize = 4;

/// A pipe and the bytes in it.
pub(crate) struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
    /// Bytes spliced in and not yet out.
    held: usize,
}

thread_local! {
    static PIPES: RefCell<Vec<Pipe>> = const { RefCell::new(Vec::new()) };
}

impl Pipe {
    /// An empty pipe from this core's pool, or a new one. `None` when the process may open no
    /// more.
    pub fn take() -> Option<Pipe> {
        if let Some(pipe) = PIPES.with(|pipes| pipes.borrow_mut().pop()) {
            return Some(pipe);
        }
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` has room for the two descriptors pipe2 writes.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return None;
        }
        // SAFETY: pipe2 returned two open descriptors that nothing else owns.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // Larger than the default 64 KiB where the per-user limit allows; the default works too.
        // SAFETY: plain fcntl on a descriptor this owns.
        unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETPIPE_SZ, PIPE_SIZE) };
        Some(Pipe {
            read,
            write,
            held: 0,
        })
    }

    /// Gives an empty pipe back to the core's pool; a pipe still holding bytes is closed.
    pub fn put(self) {
        if self.held == 0 {
            let _ = PIPES.try_with(|pipes| {
                let mut pipes = pipes.borrow_mut();
                if pipes.len() < KEPT {
                    pipes.push(self);
                }
            });
        }
    }

    pub fn held(&self) -> usize {
        self.held
    }
}

fn splice(from: RawFd, to: RawFd, len: usize, more: bool) -> io::Result<usize> {
    // SAFETY: plain syscall on two open descriptors, without offsets.
    let n = unsafe {
        libc::splice(
            from,
            std::ptr::null_mut(),
            to,
            std::ptr::null_mut(),
            len,
            libc::SPLICE_F_MOVE
                | libc::SPLICE_F_NONBLOCK
                | if more { libc::SPLICE_F_MORE } else { 0 },
        )
    };
    super::cvt(n)
}

impl Socket {
    /// Moves up to `max` received bytes into `pipe`, waiting for some to arrive. `Ok(0)` is
    /// EOF. Read readiness is cleared only by a splice that finds nothing: a short one may have
    /// stopped at the pipe's last slot with bytes left on the socket, which no new edge would
    /// announce.
    pub async fn splice_in(&mut self, pipe: &mut Pipe, max: usize) -> io::Result<usize> {
        loop {
            let mut guard = poll_fn(|cx| self.fd.poll_read_ready(cx)).await?;
            match splice(
                guard.get_inner().as_raw_fd(),
                pipe.write.as_raw_fd(),
                max,
                false,
            ) {
                Ok(n) => {
                    pipe.held += n;
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Moves up to `max` received bytes into `pipe` if some are there now. `None` when
    /// nothing is: read readiness is cleared.
    pub fn try_splice_in(&mut self, pipe: &mut Pipe, max: usize) -> io::Result<Option<usize>> {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            let mut guard = match self.fd.poll_read_ready(&mut cx) {
                std::task::Poll::Ready(ready) => ready?,
                std::task::Poll::Pending => return Ok(None),
            };
            match splice(
                guard.get_inner().as_raw_fd(),
                pipe.write.as_raw_fd(),
                max,
                false,
            ) {
                Ok(n) => {
                    pipe.held += n;
                    return Ok(Some(n));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    guard.clear_ready();
                    return Ok(None);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Sends everything `pipe` holds, waiting for room as [`Socket::write_all_vectored`] does.
    /// With `more`, the socket is told more follows (SPLICE_F_MORE): kernel TLS keeps its last
    /// record open and TCP holds a partial segment until the next send.
    pub async fn splice_out(&mut self, pipe: &mut Pipe, more: bool) -> io::Result<()> {
        while pipe.held > 0 {
            let len = pipe.held;
            let mut guard = match room(&self.fd).await {
                Some(ready) => ready?,
                None => Box::pin(drained(&self.fd)).await?,
            };
            match splice(
                pipe.read.as_raw_fd(),
                guard.get_inner().as_raw_fd(),
                len,
                more,
            ) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    pipe.held -= n;
                    // A short splice means the send buffer is full.
                    if n < len {
                        guard.clear_ready();
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Clears read readiness when the kernel holds nothing to read, as a short read would: a
    /// connection pooled with readiness left over looks like one its peer closed. Bytes or an
    /// end of stream waiting keep it.
    pub fn clear_if_drained(&self) {
        let mut byte = 0u8;
        // SAFETY: one byte into a local, from a socket this owns; MSG_PEEK leaves it queued.
        let peeked = unsafe {
            libc::recv(
                self.fd.get_ref().as_raw_fd(),
                (&raw mut byte).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if peeked < 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            if let std::task::Poll::Ready(Ok(mut guard)) = self.fd.poll_read_ready(&mut cx) {
                guard.clear_ready();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Socket;
    use std::io::{Read, Write};

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// A MiB from one connection to another through a pipe, every byte in order, and the
    /// source's readiness cleared once it is drained.
    #[test]
    fn a_mib_moves_from_socket_to_socket() {
        let payload: Vec<u8> = (0..1u32 << 20).map(|i| (i * 7 + i / 4093) as u8).collect();
        let expected = payload.clone();
        let from = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let to = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (from_addr, to_addr) = (from.local_addr().unwrap(), to.local_addr().unwrap());
        let writer = std::thread::spawn(move || {
            let (mut peer, _) = from.accept().unwrap();
            peer.write_all(&payload).unwrap();
            peer
        });
        let reader = std::thread::spawn(move || {
            let (mut peer, _) = to.accept().unwrap();
            let mut got = vec![0u8; 1 << 20];
            peer.read_exact(&mut got).unwrap();
            got
        });
        runtime().block_on(async {
            let mut src = Socket::connect(from_addr).await.unwrap();
            let mut dst = Socket::connect(to_addr).await.unwrap();
            let mut pipe = Pipe::take().unwrap();
            let mut left = 1usize << 20;
            while left > 0 {
                let n = src.splice_in(&mut pipe, left).await.unwrap();
                assert!(n > 0);
                left -= n;
                dst.splice_out(&mut pipe, left > 0).await.unwrap();
                assert_eq!(pipe.held(), 0);
            }
            let _peer = writer.join().unwrap();
            src.clear_if_drained();
            assert!(!src.hung_up_or_readable(), "drained and still open");
            pipe.put();
        });
        assert!(reader.join().unwrap() == expected, "every byte, in order");
    }
}
