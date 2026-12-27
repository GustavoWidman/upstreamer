//! What the operating system provides: CPU pinning, the process's CPU time, a timer precise
//! to microseconds, and source-address binding that leaves port choice to connect().

use std::net::SocketAddr;
use std::time::Instant;

/// Pins the calling thread to one CPU. Linux only; elsewhere threads stay unpinned.
pub fn pin(cpu: usize) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cpu;
    Ok(())
}

/// Makes the process's table of descriptors large while it has one thread. Linux doubles a full
/// table, and in a process with several threads each doubling stops every thread that opens a
/// socket for milliseconds, up to a tenth of a second on a busy machine.
pub fn make_room() {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
        let last = limit.rlim_cur.min(1 << 16) as libc::c_int - 1;
        let fd = libc::fcntl(0, libc::F_DUPFD_CLOEXEC, last);
        assert!(fd >= 0, "fcntl: {}", std::io::Error::last_os_error());
        libc::close(fd);
    }
}

pub struct Usage {
    pub cpu_s: f64,
    pub user_s: f64,
    pub system_s: f64,
    pub max_rss_bytes: u64,
    /// Context switches: waits (the thread blocked or went idle) and preemptions.
    pub voluntary_switches: i64,
    pub involuntary_switches: i64,
}

/// CPU time and context switches of every thread of this process.
pub fn usage() -> Usage {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let secs = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    // Linux reports kilobytes, macOS bytes.
    let rss_unit = if cfg!(target_os = "linux") { 1024 } else { 1 };
    Usage {
        cpu_s: secs(ru.ru_utime) + secs(ru.ru_stime),
        user_s: secs(ru.ru_utime),
        system_s: secs(ru.ru_stime),
        max_rss_bytes: ru.ru_maxrss as u64 * rss_unit,
        voluntary_switches: ru.ru_nvcsw as i64,
        involuntary_switches: ru.ru_nivcsw as i64,
    }
}

pub struct ThreadUsage {
    pub cpu_us: u64,
    pub voluntary: i64,
    pub involuntary: i64,
}

/// CPU time and context switches of the calling thread. Linux only; elsewhere zero.
pub fn thread_usage() -> ThreadUsage {
    #[cfg(target_os = "linux")]
    {
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut ru) };
        let us = |t: libc::timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
        ThreadUsage {
            cpu_us: us(ru.ru_utime) + us(ru.ru_stime),
            voluntary: ru.ru_nvcsw as i64,
            involuntary: ru.ru_nivcsw as i64,
        }
    }
    #[cfg(not(target_os = "linux"))]
    ThreadUsage {
        cpu_us: 0,
        voluntary: 0,
        involuntary: 0,
    }
}

/// Sleeps until an instant. On Linux a timerfd armed with an absolute CLOCK_MONOTONIC time
/// wakes the runtime within microseconds; tokio's own timer wheel has millisecond ticks, which
/// would show as a millisecond of send lag on every session start. Elsewhere it is tokio's.
pub struct Timer {
    #[cfg(target_os = "linux")]
    fd: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    #[cfg(target_os = "linux")]
    base: (Instant, i128),
}

impl Timer {
    pub fn new() -> std::io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::FromRawFd;
            let fd = unsafe {
                libc::timerfd_create(
                    libc::CLOCK_MONOTONIC,
                    libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
            let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
            let now = Instant::now();
            unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
            let ns = ts.tv_sec as i128 * 1_000_000_000 + ts.tv_nsec as i128;
            Ok(Timer {
                fd: tokio::io::unix::AsyncFd::new(fd)?,
                base: (now, ns),
            })
        }
        #[cfg(not(target_os = "linux"))]
        Ok(Timer {})
    }

    pub async fn until(&self, at: Instant) {
        if at <= Instant::now() {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let ns = self.base.1 + (at - self.base.0).as_nanos() as i128;
            let spec = libc::itimerspec {
                it_interval: libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: libc::timespec {
                    tv_sec: (ns / 1_000_000_000) as _,
                    tv_nsec: (ns % 1_000_000_000) as _,
                },
            };
            let raw = self.fd.as_raw_fd();
            if unsafe {
                libc::timerfd_settime(raw, libc::TFD_TIMER_ABSTIME, &spec, std::ptr::null_mut())
            } != 0
            {
                tokio::time::sleep_until(at.into()).await;
                return;
            }
            loop {
                let Ok(mut guard) = self.fd.readable().await else {
                    tokio::time::sleep_until(at.into()).await;
                    return;
                };
                let mut expirations = 0u64;
                let n = unsafe {
                    libc::read(raw, &mut expirations as *mut u64 as *mut libc::c_void, 8)
                };
                if n == 8 {
                    return;
                }
                guard.clear_ready();
            }
        }
        #[cfg(not(target_os = "linux"))]
        tokio::time::sleep_until(at.into()).await;
    }
}

/// The receive buffer every UDP socket asks for, of which the kernel grants up to
/// net.core.rmem_max without an error. Its default, 212,992 bytes, holds under a hundred
/// full-size datagrams, less than one flight of a fast server.
const UDP_RECEIVE_BUFFER: usize = 4 << 20;

/// How many bytes a peer may have on the way to one UDP socket for the socket to hold them all
/// while nobody reads it. TCP never lets a sender have more in flight than the receiver has room
/// for; a QUIC client that grants more than this drops what a fast server sends, and the
/// server's loss recovery is measured instead of the server.
///
/// Linux charges the buffer for a datagram's memory and not its bytes: about 2,300 for one of
/// 1,200 to 1,472 bytes and 1,000 for a small one. Full-size datagrams fill it when it holds 52
/// to 64% of its size, so three eighths leave room for small ones between them.
pub fn udp_window(target: SocketAddr) -> std::io::Result<u64> {
    let granted = socket(target, None, socket2::Type::DGRAM)?.recv_buffer_size()?;
    Ok(granted as u64 * 3 / 8)
}

/// A socket of the target's family, bound to `source` when one is given. On Linux the bind
/// takes no port (IP_BIND_ADDRESS_NO_PORT), so connect() picks one per destination as it does
/// for an unbound socket, and many connections share each source address.
pub fn socket(
    target: SocketAddr,
    source: Option<std::net::IpAddr>,
    kind: socket2::Type,
) -> std::io::Result<socket2::Socket> {
    let protocol = if kind == socket2::Type::STREAM {
        socket2::Protocol::TCP
    } else {
        socket2::Protocol::UDP
    };
    let s = socket2::Socket::new(socket2::Domain::for_address(target), kind, Some(protocol))?;
    s.set_nonblocking(true)?;
    if kind == socket2::Type::DGRAM {
        s.set_recv_buffer_size(UDP_RECEIVE_BUFFER)?;
    }
    if let Some(ip) = source {
        #[cfg(target_os = "linux")]
        if kind == socket2::Type::STREAM && ip.is_ipv4() {
            let one: libc::c_int = 1;
            use std::os::fd::AsRawFd;
            unsafe {
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_BIND_ADDRESS_NO_PORT,
                    &one as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        s.bind(&SocketAddr::new(ip, 0).into())?;
    }
    Ok(s)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// A sender that fills the window with datagrams of `bytes` before anyone reads loses none.
    fn held(bytes: usize) {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sock = socket(peer.local_addr().unwrap(), None, socket2::Type::DGRAM).unwrap();
        sock.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        let to = sock.local_addr().unwrap().as_socket().unwrap();
        let datagrams = udp_window(to).unwrap() as usize / bytes;
        assert!(datagrams > 50, "a window of {datagrams} datagrams");
        for _ in 0..datagrams {
            peer.send_to(&vec![0; bytes], to).unwrap();
        }
        let mut buf = [std::mem::MaybeUninit::uninit(); 2048];
        let got = std::iter::from_fn(|| sock.recv(&mut buf).ok()).count();
        assert_eq!(got, datagrams);
    }

    #[test]
    fn a_socket_holds_its_window() {
        // QUIC's smallest full datagram and the largest on a path of 1,500 bytes.
        held(1200);
        held(1472);
    }
}
