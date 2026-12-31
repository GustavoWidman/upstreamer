//! Runs of datagrams of one size, sent and received with one call each. The kernel cuts a run into
//! datagrams as it leaves (`UDP_SEGMENT`) and hands a socket with `UDP_GRO` those that arrived
//! together from one sender as a run again.

use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsFd, AsRawFd};

use socket2::{SockAddr, SockRef};

/// The most datagrams every kernel with `UDP_SEGMENT` takes in a run.
pub const MAX_DATAGRAMS: usize = 64;
/// The most bytes in a run: what one IPv4 datagram could hold.
pub const MAX_BYTES: usize = 65_507;

const BUFFER_BYTES: usize = 4 << 20;

/// Room for one control message of up to eight bytes, aligned as the kernel wants it.
#[repr(align(8))]
struct Control([u8; 32]);

/// Lets `socket` receive runs, and gives it room for as many as the system allows.
pub fn prepare(socket: &impl AsFd) -> io::Result<()> {
    SockRef::from(socket).set_recv_buffer_size(BUFFER_BYTES)?;
    SockRef::from(socket).set_send_buffer_size(BUFFER_BYTES)?;
    let on: libc::c_int = 1;
    let set = unsafe {
        libc::setsockopt(
            socket.as_fd().as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_GRO,
            (&raw const on).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if set < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Sends `run` as datagrams of `each` bytes, the last as short as what is left, to `to` or to the
/// address the socket is connected to.
pub fn send(socket: impl AsFd, to: Option<&SockAddr>, run: &[u8], each: usize) -> io::Result<()> {
    let mut part = libc::iovec { iov_base: run.as_ptr().cast_mut().cast(), iov_len: run.len() };
    let mut control = Control([0; 32]);
    let sent = unsafe {
        let mut message: libc::msghdr = zeroed();
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        if let Some(to) = to {
            message.msg_name = to.as_ptr().cast_mut().cast();
            message.msg_namelen = to.len();
        }
        if run.len() > each {
            message.msg_control = control.0.as_mut_ptr().cast();
            message.msg_controllen = libc::CMSG_SPACE(size_of::<u16>() as u32) as _;
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_UDP;
            (*header).cmsg_type = libc::UDP_SEGMENT;
            (*header).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as u32) as _;
            libc::CMSG_DATA(header).cast::<u16>().write_unaligned(each as u16);
        }
        libc::sendmsg(socket.as_fd().as_raw_fd(), &message, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
    };
    if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// A run in the buffer it was received into.
pub struct Received {
    pub len: usize,
    /// The size of each datagram; the last may be shorter.
    pub each: usize,
    pub from: SockAddr,
}

/// Receives the next run into `buffer`; fails with `WouldBlock` when none is there.
pub fn receive(socket: impl AsFd, buffer: &mut [u8]) -> io::Result<Received> {
    let mut part = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
    let mut control = Control([0; 32]);
    let ((len, each), from) = unsafe {
        SockAddr::try_init(|name, name_len| {
            let mut message: libc::msghdr = zeroed();
            message.msg_name = name.cast();
            message.msg_namelen = *name_len;
            message.msg_iov = &mut part;
            message.msg_iovlen = 1;
            message.msg_control = control.0.as_mut_ptr().cast();
            message.msg_controllen = control.0.len() as _;
            let len = libc::recvmsg(socket.as_fd().as_raw_fd(), &mut message, libc::MSG_DONTWAIT);
            if len < 0 {
                return Err(io::Error::last_os_error());
            }
            *name_len = message.msg_namelen;
            let mut each = len as usize;
            let mut header = libc::CMSG_FIRSTHDR(&message);
            while !header.is_null() {
                if (*header).cmsg_level == libc::SOL_UDP && (*header).cmsg_type == libc::UDP_GRO {
                    each = libc::CMSG_DATA(header).cast::<libc::c_int>().read_unaligned() as usize;
                }
                header = libc::CMSG_NXTHDR(&message, header);
            }
            Ok((len as usize, each))
        })?
    };
    Ok(Received { len, each, from })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    fn socket() -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        prepare(&socket).unwrap();
        socket
    }

    #[test]
    fn a_run_arrives_whole_and_can_be_answered() {
        let (a, b) = (socket(), socket());
        a.connect(b.local_addr().unwrap()).unwrap();
        let run: Vec<u8> = (0..16 * 1400 + 9).map(|i| i as u8).collect();
        send(&a, None, &run, 1400).unwrap();
        let mut buffer = vec![0; 1 << 16];
        let got = receive(&b, &mut buffer).unwrap();
        assert_eq!((got.len, got.each), (run.len(), 1400));
        assert_eq!(buffer[..got.len], run);
        send(&b, Some(&got.from), &buffer[..1400], 1400).unwrap();
        let back = receive(&a, &mut buffer).unwrap();
        assert_eq!((back.len, back.each), (1400, 1400));
        assert_eq!(receive(&a, &mut buffer).err().unwrap().kind(), io::ErrorKind::WouldBlock);
    }
}
