//! Moves bytes from one socket to another inside the kernel, through a pipe.

use super::Socket;
use bytes::BytesMut;
use std::io;
use std::task::{Context, Poll};

#[cfg(target_os = "linux")]
pub(crate) use linux::{Pipe, Pipes, unsupported};
#[cfg(not(target_os = "linux"))]
pub(crate) use none::{Pipe, Pipes, unsupported};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::spare::Spare;
    use std::cell::{Cell, RefCell};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::task::ready;
    use std::time::{Duration, Instant};

    /// What a pipe holds. Half as much costs a third more CPU per byte, and the kernel lets the
    /// processes of one user have 64 MiB in pipes (`pipe-user-pages-soft`).
    const SIZE: usize = 256 * 1024;
    const KEEP: usize = 16;
    const RETRY: Duration = Duration::from_secs(10);

    pub(crate) struct Pipe {
        read: OwnedFd,
        write: OwnedFd,
        held: usize,
    }

    impl Pipe {
        fn new() -> io::Result<Pipe> {
            let mut fds = [0; 2];
            // SAFETY: pipe2 writes two descriptors, which nothing else owns.
            let (read, write) = unsafe {
                if libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) != 0 {
                    return Err(io::Error::last_os_error());
                }
                (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
            };
            // SAFETY: F_SETPIPE_SZ takes an int and touches no memory of ours.
            let set =
                unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETPIPE_SZ, SIZE as libc::c_int) };
            if set < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Pipe {
                read,
                write,
                held: 0,
            })
        }

        pub fn held(&self) -> usize {
            self.held
        }

        /// Reads what the pipe holds into `buf`, leaving the pipe empty.
        pub fn empty_into(&mut self, buf: &mut BytesMut) -> io::Result<()> {
            buf.reserve(self.held);
            while self.held > 0 {
                let spare = buf.spare_capacity_mut();
                let n = crate::net::sys_read(
                    self.read.as_raw_fd(),
                    spare.as_mut_ptr().cast(),
                    self.held.min(spare.len()),
                )?;
                // SAFETY: the kernel initialised `n` bytes of the spare capacity.
                unsafe { buf.set_len(buf.len() + n) };
                self.held -= n;
            }
            Ok(())
        }
    }

    /// The pipes of one core. A connection has one only while bytes are in it.
    #[derive(Default)]
    pub(crate) struct Pipes {
        spare: RefCell<Spare<Pipe>>,
        refused: Cell<Option<Instant>>,
    }

    impl Pipes {
        /// `None` while the kernel gives none, as past the limits of descriptors or pipe memory.
        pub fn take(&self) -> Option<Pipe> {
            if let Some(pipe) = self.spare.borrow_mut().pop() {
                return Some(pipe);
            }
            if self.refused.get().is_some_and(|at| at.elapsed() < RETRY) {
                return None;
            }
            match Pipe::new() {
                Ok(pipe) => Some(pipe),
                Err(_) => {
                    self.refuse();
                    None
                }
            }
        }

        pub fn put(&self, pipe: Pipe) {
            let mut spare = self.spare.borrow_mut();
            if pipe.held == 0 && spare.len() < KEEP {
                spare.push(pipe);
            }
        }

        /// Leaves the core without pipes for a while.
        pub fn refuse(&self) {
            self.spare.borrow_mut().drain();
            self.refused.set(Some(Instant::now()));
        }

        pub fn trim(&self) -> usize {
            self.spare.borrow_mut().trim_with(drop)
        }
    }

    /// Whether `error` says that the system cannot splice, rather than that a socket failed.
    pub(crate) fn unsupported(error: &io::Error) -> bool {
        matches!(
            error.raw_os_error(),
            Some(libc::EINVAL | libc::ENOSYS | libc::EPERM)
        )
    }

    fn splice(from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
        // SAFETY: null offsets, and no memory of ours is touched.
        super::super::cvt(unsafe {
            libc::splice(
                from,
                std::ptr::null_mut(),
                to,
                std::ptr::null_mut(),
                len,
                libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE,
            )
        })
    }

    impl Socket {
        /// Moves received bytes into the empty `pipe` and says how many. After 0 only a read can
        /// tell why: nothing has come, the stream has ended, or an urgent byte is next, which
        /// `splice` never passes.
        pub fn fill(&self, pipe: &mut Pipe) -> io::Result<usize> {
            loop {
                match splice(self.fd().as_raw_fd(), pipe.write.as_raw_fd(), SIZE) {
                    Ok(n) => {
                        pipe.held += n;
                        return Ok(n);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(0),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
        }

        /// Sends what `pipe` holds.
        pub fn poll_empty(&self, cx: &mut Context<'_>, pipe: &mut Pipe) -> Poll<io::Result<()>> {
            while pipe.held > 0 {
                let mut guard = ready!(self.fd.poll_write_ready(cx))?;
                let sock = guard.get_inner().as_raw_fd();
                match splice(pipe.read.as_raw_fd(), sock, pipe.held) {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(n) => pipe.held -= n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            Poll::Ready(Ok(()))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_pipe_that_holds_bytes_is_not_kept() {
            let pipes = Pipes::default();
            let mut pipe = pipes.take().unwrap();
            pipe.held = 1;
            pipes.put(pipe);
            assert!(pipes.spare.borrow().is_empty());
            pipes.put(pipes.take().unwrap());
            assert_eq!(pipes.spare.borrow().len(), 1);
        }

        #[test]
        fn after_a_refusal_only_pipes_that_were_in_use_are_taken() {
            let pipes = Pipes::default();
            let pipe = pipes.take().unwrap();
            pipes.put(pipes.take().unwrap());
            pipes.refuse();
            assert!(pipes.take().is_none());
            pipes.put(pipe);
            assert!(pipes.take().is_some());
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod none {
    use super::*;

    pub(crate) enum Pipe {}

    impl Pipe {
        pub fn held(&self) -> usize {
            match *self {}
        }

        pub fn empty_into(&mut self, _: &mut BytesMut) -> io::Result<()> {
            match *self {}
        }
    }

    #[derive(Default)]
    pub(crate) struct Pipes;

    impl Pipes {
        pub fn take(&self) -> Option<Pipe> {
            None
        }

        pub fn put(&self, pipe: Pipe) {
            match pipe {}
        }

        pub fn refuse(&self) {}

        pub fn trim(&self) -> usize {
            0
        }
    }

    pub(crate) fn unsupported(_: &io::Error) -> bool {
        false
    }

    impl Socket {
        pub fn fill(&self, pipe: &mut Pipe) -> io::Result<usize> {
            match *pipe {}
        }

        pub fn poll_empty(&self, _: &mut Context<'_>, pipe: &mut Pipe) -> Poll<io::Result<()>> {
            match *pipe {}
        }
    }
}
