//! How many files and sockets the process may have open.

use crate::log::debug;
use std::io;
#[cfg(any(target_os = "linux", target_os = "epitaph"))]
use std::os::fd::FromRawFd;

/// The limit in force. None: the system does not say.
pub(crate) fn limit() -> Option<u64> {
    read().ok().map(|limit| limit.rlim_cur)
}

/// Raises the limit to the most that this process may set. The usual one is made for programs that
/// call `select`, and each connection takes a descriptor or two.
pub(crate) fn raise() {
    if let Err(e) = try_raise() {
        debug!("the limit of open files stays as it is: {e}");
    }
}

fn try_raise() -> io::Result<()> {
    let mut limit = read()?;
    let most = most(limit.rlim_max);
    if limit.rlim_cur >= most {
        return Ok(());
    }
    limit.rlim_cur = most;
    // SAFETY: reads the struct it is given.
    match unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The descriptors the table has room for from the start: 512 KiB of kernel memory.
#[cfg(any(target_os = "linux", target_os = "epitaph"))]
const ROOM: libc::rlim_t = 1 << 16;

/// Makes the process's table of descriptors large while it has one thread. The kernel doubles a
/// full table, and in a process with several threads it then waits until no CPU can still be
/// reading the old one. That takes up to a tenth of a second, in which every core that accepts or
/// dials a connection stands still, and it comes when connections pile up.
pub(crate) fn make_room() {
    #[cfg(any(target_os = "linux", target_os = "epitaph"))]
    if let Err(e) = try_make_room() {
        debug!("the table of open files grows as it fills: {e}");
    }
}

/// A descriptor at the end of the table has the kernel allocate all of it, and closing the
/// descriptor does not shrink it.
#[cfg(any(target_os = "linux", target_os = "epitaph"))]
fn try_make_room() -> io::Result<()> {
    let last = read()?.rlim_cur.min(ROOM) as libc::c_int - 1;
    // SAFETY: takes numbers. The standard library sees to it that descriptor 0 is open.
    let fd = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, last) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor was made above, and nothing else has it.
    drop(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) });
    Ok(())
}

fn read() -> io::Result<libc::rlimit> {
    // SAFETY: a struct of two numbers, which getrlimit writes.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        match libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) {
            0 => Ok(limit),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn most(hard: libc::rlim_t) -> libc::rlim_t {
    hard
}

/// The hard limit may be infinite there, and no process may set one over what the kernel allows.
#[cfg(target_os = "macos")]
fn most(hard: libc::rlim_t) -> libc::rlim_t {
    let mut most: libc::c_int = 0;
    let mut len = size_of_val(&most);
    // SAFETY: writes at most `len` bytes, which `most` has.
    let done = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut most).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    match done {
        0 => hard.min(most as libc::rlim_t),
        _ => hard,
    }
}
