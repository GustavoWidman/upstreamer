//! How many files and sockets the process may have open.

use crate::log::debug;
use std::io;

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
