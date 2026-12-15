//! Which core a datagram belongs to: connection IDs that name the core that issued them, and
//! the inbox through which one core's socket passes another core the datagrams of its
//! connections.

use quinn_proto::{ConnectionId, ConnectionIdGenerator, InvalidCid};
use quinn_udp::{EcnCodepoint, RecvMeta};
use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::Waker;
use std::time::Duration;

const CID_LEN: usize = 8;
const CID_NONCE: std::ops::Range<usize> = 1..4;
const CID_TAG: std::ops::Range<usize> = 4..8;

/// The connection IDs of a core's endpoint: the core's index, a nonce, and a tag over both
/// under a key the process draws at start. The tag tells an ID issued here from any other
/// eight bytes, so no core passes on, or answers with a stateless reset, a datagram that
/// only looks like one of this process's connections.
pub(super) struct CoreCids {
    pub core: u8,
}

fn cid_tag(core: u8, nonce: &[u8]) -> [u8; 4] {
    static KEY: OnceLock<RandomState> = OnceLock::new();
    let hash = KEY.get_or_init(RandomState::new).hash_one((core, nonce));
    (hash as u32).to_le_bytes()
}

/// The core that issued `cid`, if this process did.
fn cid_core(cid: &[u8]) -> Option<u8> {
    let issued = cid.len() == CID_LEN && cid_tag(cid[0], &cid[CID_NONCE]) == cid[CID_TAG];
    issued.then(|| cid[0])
}

impl ConnectionIdGenerator for CoreCids {
    /// The nonce leaves a core 2^24 IDs, as quinn's own generator does; the endpoint asks
    /// again when it draws one in use.
    fn generate_cid(&mut self) -> ConnectionId {
        let mut cid = [0u8; CID_LEN];
        cid[0] = self.core;
        aws_lc_rs::rand::fill(&mut cid[CID_NONCE]).expect("the system gives random bytes");
        let tag = cid_tag(self.core, &cid[CID_NONCE]);
        cid[CID_TAG].copy_from_slice(&tag);
        ConnectionId::new(&cid)
    }

    fn validate(&self, cid: &ConnectionId) -> Result<(), InvalidCid> {
        match cid_core(cid) {
            Some(core) if core == self.core => Ok(()),
            _ => Err(InvalidCid),
        }
    }

    fn cid_len(&self) -> usize {
        CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// A datagram another core read for a connection of this core.
#[derive(Debug)]
pub(super) struct Datagram {
    pub addr: SocketAddr,
    pub dst_ip: Option<IpAddr>,
    pub ecn: Option<EcnCodepoint>,
    pub bytes: Vec<u8>,
}

/// Datagrams other cores read for connections of one core's socket.
#[derive(Debug, Default)]
pub(super) struct Inbox {
    /// How many wait, so the owner looks without taking the lock.
    waiting: AtomicUsize,
    state: Mutex<InboxState>,
}

#[derive(Debug, Default)]
struct InboxState {
    datagrams: VecDeque<Datagram>,
    /// The owner's driver task, woken by every datagram.
    reader: Option<Waker>,
}

/// More than a core passes on in one receive. A sender that outruns the owner loses
/// datagrams here, as it would in the socket's own buffer.
const INBOX_LIMIT: usize = 1024;

impl Inbox {
    pub(super) fn push(&self, datagram: Datagram) {
        let mut state = self.state.lock().expect("no holder of the lock panics");
        if state.datagrams.len() == INBOX_LIMIT {
            return;
        }
        state.datagrams.push_back(datagram);
        self.waiting.store(state.datagrams.len(), Ordering::Release);
        if let Some(reader) = &state.reader {
            reader.wake_by_ref();
        }
    }

    pub(super) fn set_reader(&self, reader: Option<Waker>) {
        let mut state = self.state.lock().expect("no holder of the lock panics");
        state.reader = reader;
    }

    pub(super) fn is_empty(&self) -> bool {
        self.waiting.load(Ordering::Acquire) == 0
    }

    /// Moves up to `max` datagrams to the end of `out`, the oldest first.
    pub(super) fn take(&self, out: &mut Vec<Datagram>, max: usize) {
        let mut state = self.state.lock().expect("no holder of the lock panics");
        let count = max.min(state.datagrams.len());
        out.extend(state.datagrams.drain(..count));
        self.waiting.store(state.datagrams.len(), Ordering::Release);
    }
}

/// The inbox of each core's socket, by the address the sockets share and the core.
type Inboxes = Mutex<HashMap<(SocketAddr, u8), Weak<Inbox>>>;

fn inboxes() -> &'static Inboxes {
    static INBOXES: OnceLock<Inboxes> = OnceLock::new();
    INBOXES.get_or_init(Mutex::default)
}

/// What a socket needs to pass datagrams on and to be passed them.
#[derive(Debug)]
pub(super) struct Steer {
    core: u8,
    /// The address every core's socket of this listener is bound to.
    local: SocketAddr,
    pub inbox: Arc<Inbox>,
    /// Set when the inbox had a turn, until the socket has one: datagrams that keep coming
    /// from other cores do not hold up the socket's own.
    pub socket_next: Cell<bool>,
}

impl Steer {
    pub(super) fn new(core: u8, local: SocketAddr) -> Steer {
        let inbox = Arc::new(Inbox::default());
        let mut inboxes = inboxes().lock().expect("no holder of the lock panics");
        inboxes.insert((local, core), Arc::downgrade(&inbox));
        Steer {
            core,
            local,
            inbox,
            socket_next: Cell::new(false),
        }
    }

    /// Passes `datagram` to the core its connection ID names, when that is another core of
    /// this listener. Only a packet with a short header is looked at: a long header belongs
    /// to a handshake, which stays where its first packet arrived (RFC 9000 section 9: no
    /// migration before the handshake is confirmed).
    pub(super) fn pass(&self, datagram: &[u8], meta: &RecvMeta) -> bool {
        let elsewhere =
            datagram.len() > CID_LEN && datagram[0] & 0x80 == 0 && datagram[1] != self.core;
        if !elsewhere {
            return false;
        }
        let Some(core) = cid_core(&datagram[1..=CID_LEN]) else {
            return false;
        };
        let inbox = {
            let inboxes = inboxes().lock().expect("no holder of the lock panics");
            inboxes.get(&(self.local, core)).and_then(Weak::upgrade)
        };
        let Some(inbox) = inbox else {
            return false;
        };
        inbox.push(Datagram {
            addr: meta.addr,
            dst_ip: meta.dst_ip,
            ecn: meta.ecn,
            bytes: datagram.to_vec(),
        });
        true
    }
}

impl Drop for Steer {
    fn drop(&mut self) {
        let mut inboxes = inboxes().lock().expect("no holder of the lock panics");
        let key = (self.local, self.core);
        // A socket that took this one's place has its own inbox there.
        if inboxes
            .get(&key)
            .is_some_and(|inbox| std::ptr::eq(inbox.as_ptr(), Arc::as_ptr(&self.inbox)))
        {
            inboxes.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection ID tells which core issued it, to that core's endpoint and to no other,
    /// and no longer once a bit of it has changed.
    #[test]
    fn a_connection_id_names_its_core() {
        let mut ids = CoreCids { core: 3 };
        assert_eq!(ids.cid_len(), CID_LEN);
        for _ in 0..64 {
            let cid = ids.generate_cid();
            assert_eq!(cid.len(), CID_LEN);
            assert_eq!(cid_core(&cid), Some(3));
            assert!(ids.validate(&cid).is_ok());
            assert!(CoreCids { core: 4 }.validate(&cid).is_err());
            for bit in 0..8 * CID_LEN {
                let mut other = cid.to_vec();
                other[bit / 8] ^= 1 << (bit % 8);
                assert_eq!(cid_core(&other), None, "bit {bit} of {cid}");
                assert!(ids.validate(&ConnectionId::new(&other)).is_err());
            }
        }
        assert_eq!(cid_core(&[]), None);
        assert_eq!(cid_core(&[3; CID_LEN + 1]), None);
    }

    /// A packet of `len` bytes of `mark` with a short header, for the connection `cid`.
    fn short(cid: &[u8], mark: u8, len: usize) -> Vec<u8> {
        let mut packet = vec![mark; len];
        packet[0] = 0x40;
        packet[1..=CID_LEN].copy_from_slice(cid);
        packet
    }

    /// RFC 9000 section 5.1: a connection ID keeps a change of address from delivering a
    /// connection's packets to the wrong endpoint. A packet with a short header goes to the
    /// core its connection ID names, in the order read and with the sender's address. Every
    /// other datagram stays with the socket that read it: one of the core's own, a long
    /// header, an ID no core issued, too few bytes, a core that has no socket.
    #[test]
    fn a_packet_goes_to_its_connections_core() {
        let local: SocketAddr = "127.0.0.1:44330".parse().unwrap();
        let from: SocketAddr = "192.0.2.7:4433".parse().unwrap();
        let [steer, other] = [0, 1].map(|core| Steer::new(core, local));
        let [ours, theirs, gone] = [0, 1, 2].map(|core| CoreCids { core }.generate_cid());
        let pass = |datagram: &[u8]| {
            let meta = RecvMeta {
                addr: from,
                len: datagram.len(),
                stride: datagram.len(),
                ecn: Some(EcnCodepoint::Ce),
                dst_ip: None,
            };
            steer.pass(datagram, &meta)
        };
        let [first, second] = b"ab".map(|mark| short(&theirs, mark, 40));
        assert!(!pass(&short(&ours, b'c', 40)));
        assert!(!pass(&[&[0xc0][..], &first[1..]].concat()));
        assert!(!pass(&short(&[0; CID_LEN], b'c', 40)));
        assert!(!pass(&first[..CID_LEN]));
        assert!(!pass(&short(&gone, b'c', 40)));
        assert!(other.inbox.is_empty());
        assert!(pass(&first));
        assert!(pass(&second));

        let mut out = Vec::new();
        other.inbox.take(&mut out, 8);
        assert!(other.inbox.is_empty() && steer.inbox.is_empty());
        let got: Vec<_> = out.iter().map(|d| (d.addr, d.ecn, &d.bytes)).collect();
        let ce = Some(EcnCodepoint::Ce);
        assert_eq!(got, [(from, ce, &first), (from, ce, &second)]);

        // A socket that is gone is passed nothing.
        drop(other);
        assert!(!pass(&first));
    }

    /// An inbox holds a bounded number of datagrams, drops what comes past that, and hands
    /// them out in the order they came in.
    #[test]
    fn an_inbox_holds_a_bounded_number_of_datagrams_in_order() {
        let inbox = Inbox::default();
        for i in 0..INBOX_LIMIT + 4 {
            inbox.push(Datagram {
                addr: "192.0.2.1:5000".parse().unwrap(),
                dst_ip: None,
                ecn: None,
                bytes: i.to_be_bytes().to_vec(),
            });
        }
        let mut out = Vec::new();
        inbox.take(&mut out, 10);
        assert_eq!(out.len(), 10);
        assert!(!inbox.is_empty());
        inbox.take(&mut out, usize::MAX);
        assert!(inbox.is_empty());
        let expected: Vec<_> = (0..INBOX_LIMIT).map(|i| i.to_be_bytes().to_vec()).collect();
        assert_eq!(
            out.into_iter().map(|d| d.bytes).collect::<Vec<_>>(),
            expected
        );
    }
}
