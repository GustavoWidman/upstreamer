//! The channel tunnels move on: a Unix stream socket between a core of a predecessor and a
//! core of its successor, made by the predecessor and inherited by the successor.
//!
//! The predecessor sends one tunnel at a time: the length of its message in four bytes, the
//! message ([`super::tunnel`]), and with the first of those bytes the tunnel's two sockets as
//! ancillary data. The successor answers each with one byte, and the predecessor sends the
//! next only after that, so the descriptors that arrive while a message is read are that
//! message's own.
//!
//! A stream socket carries a message of any length in the socket buffer it has. A datagram or
//! sequenced-packet socket would take a tunnel's message whole or not at all: with a tunnel's
//! buffers in it a message is past the size such a socket sends by default, and the kernel
//! would need that much memory in one piece for it.
//!
//! A message holds TLS keys. It exists in the memory of the two processes, each of which
//! zeroes its copy, and in the socket's buffer between them.

use super::tunnel::MAX_MESSAGE;
use crate::runtime::control::rights;
use std::io::{self, IoSlice};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use zeroize::Zeroizing;

/// The descriptors one message carries: the client's socket and the origin's.
pub(crate) const FDS: usize = 2;

const ACCEPTED: u8 = b'A';
const REFUSED: u8 = b'R';

/// What a successor did with a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The tunnel runs in the successor, which reads its sockets from here on.
    Accepted,
    /// The successor closed its descriptors of the tunnel without reading either socket.
    Refused,
}

/// A tunnel as it arrived: its message and the descriptors that came with it.
pub(crate) struct Offer {
    pub message: Zeroizing<Vec<u8>>,
    pub fds: Vec<OwnedFd>,
}

/// One end of a channel, on the runtime it was made on.
pub(crate) struct Channel {
    fd: AsyncFd<OwnedFd>,
}

impl Channel {
    /// The two ends of a new channel, neither inherited by a program this process starts.
    pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
        let (one, other) = std::os::unix::net::UnixStream::pair()?;
        Ok((one.into(), other.into()))
    }

    /// Whether `fd` is a socket a channel runs on.
    pub fn check(fd: BorrowedFd<'_>) -> io::Result<()> {
        let sock = socket2::SockRef::from(&fd);
        if sock.r#type()? != socket2::Type::STREAM || !sock.local_addr()?.is_unix() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a Unix stream socket",
            ));
        }
        Ok(())
    }

    /// The channel on `fd`, registered with the current runtime.
    pub fn new(fd: OwnedFd) -> io::Result<Channel> {
        socket2::SockRef::from(&fd).set_nonblocking(true)?;
        Ok(Channel {
            fd: crate::net::register(fd)?,
        })
    }

    /// A predecessor's side: sends `message` with `fds` and waits for the successor's answer.
    /// An error when the channel broke before an answer came: the successor has not read
    /// from the sockets, since it answers before it does.
    pub async fn offer(
        &mut self,
        message: &[u8],
        fds: [BorrowedFd<'_>; FDS],
    ) -> io::Result<Answer> {
        debug_assert!(message.len() <= MAX_MESSAGE);
        let header = (message.len() as u32).to_be_bytes();
        let control = rights(&fds.map(|fd| fd.as_raw_fd()));
        let total = header.len() + message.len();
        let mut sent = 0;
        while sent < total {
            let n = self
                .fd
                .async_io(Interest::WRITABLE, |fd| {
                    let bufs = [
                        IoSlice::new(&header[sent.min(header.len())..]),
                        IoSlice::new(&message[sent.saturating_sub(header.len())..]),
                    ];
                    let mut parts = socket2::MsgHdr::new().with_buffers(&bufs);
                    // The descriptors travel with the first byte.
                    if sent == 0 {
                        parts = parts.with_control(&control);
                    }
                    socket2::SockRef::from(fd).sendmsg(&parts, 0)
                })
                .await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            sent += n;
        }
        let mut answer = [0u8; 1];
        self.fill(&mut answer, &mut Vec::new(), false).await?;
        match answer[0] {
            ACCEPTED => Ok(Answer::Accepted),
            REFUSED => Ok(Answer::Refused),
            other => Err(invalid(format!("answer {other:#04x} to a tunnel"))),
        }
    }

    /// A successor's side: the next tunnel the predecessor sends. `None` once the predecessor
    /// closed the channel between two tunnels.
    pub async fn next(&mut self) -> io::Result<Option<Offer>> {
        let mut fds = Vec::new();
        let mut header = [0u8; 4];
        if !self.fill(&mut header, &mut fds, true).await? {
            return Ok(None);
        }
        let len = u32::from_be_bytes(header) as usize;
        if len > MAX_MESSAGE {
            return Err(invalid(format!("a message of {len} bytes")));
        }
        // Its final size from the start: the keys are never copied by a buffer that grows.
        let mut message = Zeroizing::new(vec![0u8; len]);
        self.fill(&mut message, &mut fds, false).await?;
        Ok(Some(Offer { message, fds }))
    }

    /// A successor's side: answers the tunnel [`Channel::next`] returned last. Called before
    /// the first read of an accepted tunnel's sockets, so a predecessor left without an
    /// answer knows that nothing was read from them.
    pub async fn answer(&mut self, answer: Answer) -> io::Result<()> {
        let byte = match answer {
            Answer::Accepted => ACCEPTED,
            Answer::Refused => REFUSED,
        };
        let sent = self
            .fd
            .async_io(Interest::WRITABLE, |fd| {
                socket2::SockRef::from(fd).send(&[byte])
            })
            .await?;
        match sent {
            1 => Ok(()),
            _ => Err(io::ErrorKind::WriteZero.into()),
        }
    }

    /// Reads until `buf` is full, adding the descriptors that arrive to `fds`. False when the
    /// stream ended before the first byte and `may_end`; an error when it ended anywhere else,
    /// or carried more descriptors than a tunnel has.
    async fn fill(
        &mut self,
        buf: &mut [u8],
        fds: &mut Vec<OwnedFd>,
        may_end: bool,
    ) -> io::Result<bool> {
        let mut filled = 0;
        while filled < buf.len() {
            let n = self
                .fd
                .async_io(Interest::READABLE, |fd| {
                    receive(fd.as_raw_fd(), &mut buf[filled..], fds)
                })
                .await?;
            if fds.len() > FDS {
                return Err(invalid(format!("{} descriptors with a tunnel", fds.len())));
            }
            if n == 0 {
                return match filled {
                    0 if may_end => Ok(false),
                    _ => Err(io::ErrorKind::UnexpectedEof.into()),
                };
            }
            filled += n;
        }
        Ok(true)
    }
}

fn invalid(what: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// One `recvmsg` into `buf`. The descriptors that came with the bytes are added to `fds`,
/// each closed when this process starts another program.
fn receive(sock: RawFd, buf: &mut [u8], fds: &mut Vec<OwnedFd>) -> io::Result<usize> {
    // Room for more descriptors than a message may carry, so that a message with too many
    // is seen as that and not as one whose descriptors were cut.
    let mut control = [0u64; 16];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    #[cfg(any(target_os = "linux", target_os = "epitaph"))]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "epitaph")))]
    let flags = 0;
    // SAFETY: the message header points at the two buffers above, with their sizes, for the
    // duration of the call; every descriptor the kernel put into the control buffer is new
    // and owned by nothing else.
    unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control) as _;
        let n = libc::recvmsg(sock, &mut message, flags);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let bytes = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let data = libc::CMSG_DATA(header).cast::<RawFd>();
                for i in 0..bytes / size_of::<RawFd>() {
                    let fd = OwnedFd::from_raw_fd(data.add(i).read_unaligned());
                    #[cfg(not(any(target_os = "linux", target_os = "epitaph")))]
                    libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
                    fds.push(fd);
                }
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
        if message.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(invalid("descriptors cut from a message".to_owned()));
        }
        Ok(n as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn channels() -> (Channel, Channel) {
        let (one, other) = Channel::pair().unwrap();
        (Channel::new(one).unwrap(), Channel::new(other).unwrap())
    }

    /// Two sockets to send, and the ends they are connected to.
    fn sockets() -> ([UnixStream; 2], [UnixStream; 2]) {
        let (a, a_peer) = UnixStream::pair().unwrap();
        let (b, b_peer) = UnixStream::pair().unwrap();
        ([a, b], [a_peer, b_peer])
    }

    /// Whether `fd` is a descriptor of the socket connected to `peer`.
    fn reaches(fd: OwnedFd, peer: &mut UnixStream, byte: u8) -> bool {
        UnixStream::from(fd).write_all(&[byte]).unwrap();
        let mut got = [0u8; 1];
        peer.read_exact(&mut got).unwrap();
        got[0] == byte
    }

    #[test]
    fn tunnels_arrive_one_by_one_each_with_its_descriptors_and_its_answer() {
        runtime().block_on(async {
            let (mut predecessor, mut successor) = channels();
            // Past what the socket's buffer holds: sent and received in pieces.
            let messages = [vec![7u8; MAX_MESSAGE], Vec::new(), b"third".to_vec()];
            let expected = messages.clone();
            let received = tokio::spawn(async move {
                let mut answers = [Answer::Accepted, Answer::Refused, Answer::Accepted].into_iter();
                let mut offers = Vec::new();
                while let Some(offer) = successor.next().await.unwrap() {
                    successor.answer(answers.next().unwrap()).await.unwrap();
                    offers.push(offer);
                }
                offers
            });
            let mut peers = Vec::new();
            let mut answers = Vec::new();
            for message in &messages {
                let (sent, connected) = sockets();
                let fds = [sent[0].as_fd(), sent[1].as_fd()];
                answers.push(predecessor.offer(message, fds).await.unwrap());
                peers.push(connected);
            }
            assert_eq!(
                answers,
                [Answer::Accepted, Answer::Refused, Answer::Accepted]
            );
            drop(predecessor);
            let offers = received.await.unwrap();
            assert_eq!(offers.len(), 3);
            for ((offer, expected), mut peers) in offers.into_iter().zip(expected).zip(peers) {
                assert!(offer.message[..] == expected[..]);
                let [client, origin]: [OwnedFd; 2] = offer.fds.try_into().unwrap();
                assert!(reaches(client, &mut peers[0], 1), "the first descriptor");
                assert!(reaches(origin, &mut peers[1], 2), "the second descriptor");
            }
        });
    }

    #[test]
    fn a_received_descriptor_is_not_inherited_by_a_program_this_process_starts() {
        runtime().block_on(async {
            let (mut predecessor, mut successor) = channels();
            let (sent, _connected) = sockets();
            let offered = tokio::spawn(async move {
                let fds = [sent[0].as_fd(), sent[1].as_fd()];
                predecessor.offer(b"tunnel", fds).await
            });
            let offer = successor.next().await.unwrap().unwrap();
            for fd in &offer.fds {
                // SAFETY: reads the flags of an open descriptor.
                let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
                assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
            }
            successor.answer(Answer::Refused).await.unwrap();
            assert_eq!(offered.await.unwrap().unwrap(), Answer::Refused);
        });
    }

    #[test]
    fn a_predecessor_whose_successor_went_away_before_it_answered_gets_an_error() {
        runtime().block_on(async {
            let (mut predecessor, mut successor) = channels();
            let (sent, _connected) = sockets();
            let gone = tokio::spawn(async move {
                let offer = successor.next().await.unwrap();
                assert!(offer.is_some());
            });
            let fds = [sent[0].as_fd(), sent[1].as_fd()];
            let answer = predecessor.offer(b"tunnel", fds).await;
            gone.await.unwrap();
            assert_eq!(answer.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);

            let (mut predecessor, successor) = channels();
            drop(successor);
            let answer = predecessor.offer(&vec![0u8; MAX_MESSAGE], fds).await;
            assert!(answer.is_err(), "nothing takes the message");
        });
    }

    /// A channel whose other end is a plain socket, to send it what no predecessor sends.
    fn raw() -> (UnixStream, Channel) {
        let (one, other) = Channel::pair().unwrap();
        (UnixStream::from(one), Channel::new(other).unwrap())
    }

    #[test]
    fn a_message_past_the_bound_or_cut_short_ends_the_channel_with_an_error() {
        runtime().block_on(async {
            let (mut predecessor, mut successor) = raw();
            let len = (MAX_MESSAGE as u32 + 1).to_be_bytes();
            predecessor.write_all(&len).unwrap();
            let error = successor.next().await.err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);

            for sent in [&[0u8, 0][..], &[0, 0, 0, 9, b'c', b'u', b't']] {
                let (mut predecessor, mut successor) = raw();
                predecessor.write_all(sent).unwrap();
                drop(predecessor);
                let error = successor.next().await.err().unwrap();
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{sent:?}");
            }

            let (predecessor, mut successor) = raw();
            drop(predecessor);
            assert!(successor.next().await.unwrap().is_none());
        });
    }

    #[test]
    fn more_descriptors_than_a_tunnel_has_end_the_channel_with_an_error() {
        runtime().block_on(async {
            let (predecessor, mut successor) = raw();
            let (sent, _connected) = sockets();
            let fds = [
                sent[0].as_raw_fd(),
                sent[1].as_raw_fd(),
                predecessor.as_raw_fd(),
            ];
            let control = rights(&fds);
            let bufs = [IoSlice::new(&[0, 0, 0, 0])];
            let parts = socket2::MsgHdr::new()
                .with_buffers(&bufs)
                .with_control(&control);
            socket2::SockRef::from(&predecessor)
                .sendmsg(&parts, 0)
                .unwrap();
            let error = successor.next().await.err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        });
    }

    #[test]
    fn an_answer_that_is_neither_is_an_error() {
        runtime().block_on(async {
            let (one, other) = Channel::pair().unwrap();
            let (mut predecessor, mut successor) =
                (Channel::new(one).unwrap(), UnixStream::from(other));
            let (sent, _connected) = sockets();
            successor.write_all(b"?").unwrap();
            let fds = [sent[0].as_fd(), sent[1].as_fd()];
            let error = predecessor.offer(b"tunnel", fds).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        });
    }

    #[test]
    fn only_a_unix_stream_socket_is_a_channel() {
        let (one, _other) = Channel::pair().unwrap();
        assert!(Channel::check(one.as_fd()).is_ok());
        let datagram = std::os::unix::net::UnixDatagram::unbound().unwrap();
        assert!(Channel::check(datagram.as_fd()).is_err());
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(Channel::check(tcp.as_fd()).is_err());
        let file = tempfile::tempfile().unwrap();
        assert!(Channel::check(file.as_fd()).is_err());
    }
}
