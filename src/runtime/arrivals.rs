//! Deals new connections evenly over the cores.
//!
//! The kernel picks a connection's core by a hash, and nothing leads the cores back to even: with
//! many short connections, one of two cores has nearly all of them at times. So a core that has
//! more new connections than another gives it the next one. Only new ones count. Those that stay
//! mostly rest, and a core with many of them still has time for what arrives.

use crate::plan::ListenerKey;
use std::cell::Cell;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use tokio::sync::mpsc;

/// How many ticks a connection counts as new.
const NEW_FOR: u32 = 8;

/// How many more new connections a core has than the one that it gives some. Passing one on costs
/// both cores a little.
const AHEAD: usize = 4;

pub(crate) struct Arrival {
    pub key: ListenerKey,
    pub sock: OwnedFd,
    pub remote: SocketAddr,
}

#[repr(align(64))]
struct Peer {
    new: AtomicUsize,
    /// The plan that the core has installed. A connection goes to no core with another one.
    generation: AtomicU64,
    inbox: mpsc::UnboundedSender<Arrival>,
}

/// When a connection arrived, so that it stops counting once.
#[derive(Clone, Copy)]
pub(crate) struct Since(u32);

pub(crate) struct Arrivals {
    peers: Arc<[Peer]>,
    index: usize,
    next: Cell<usize>,
    tick: Cell<u32>,
    by_tick: [Cell<usize>; NEW_FOR as usize],
}

/// A core's place among the others, for its thread to take.
pub(crate) struct Seat {
    peers: Arc<[Peer]>,
    index: usize,
    inbox: mpsc::UnboundedReceiver<Arrival>,
}

pub(crate) fn seats(cores: usize, generation: u64) -> Vec<Seat> {
    let (inboxes, peers): (Vec<_>, Vec<_>) = (0..cores)
        .map(|_| {
            let (tx, rx) = mpsc::unbounded_channel();
            let peer = Peer {
                new: AtomicUsize::new(0),
                generation: AtomicU64::new(generation),
                inbox: tx,
            };
            (rx, peer)
        })
        .unzip();
    let peers: Arc<[Peer]> = peers.into();
    let inboxes = inboxes.into_iter().enumerate();
    inboxes
        .map(|(index, inbox)| Seat {
            peers: peers.clone(),
            index,
            inbox,
        })
        .collect()
}

impl Seat {
    pub fn index(&self) -> usize {
        self.index
    }

    pub fn take(self) -> (Arrivals, mpsc::UnboundedReceiver<Arrival>) {
        let arrivals = Arrivals {
            peers: self.peers,
            index: self.index,
            next: Cell::new(self.index),
            tick: Cell::new(0),
            by_tick: Default::default(),
        };
        (arrivals, self.inbox)
    }
}

impl Arrivals {
    #[cfg(any(test, feature = "internals"))]
    pub fn alone(generation: u64) -> Arrivals {
        seats(1, generation).remove(0).take().0
    }

    pub fn index(&self) -> usize {
        self.index
    }

    fn slot(&self, tick: u32) -> &Cell<usize> {
        &self.by_tick[(tick % NEW_FOR) as usize]
    }

    fn own(&self) -> &Peer {
        &self.peers[self.index]
    }

    pub fn installed(&self, generation: u64) {
        self.own().generation.store(generation, Relaxed);
    }

    /// Gives a connection to another core, or back to the caller if it is to stay.
    pub fn deal(&self, arrival: Arrival) -> Option<Arrival> {
        let own = self.own();
        if let Some(other) = self.other()
            && own.new.load(Relaxed) >= other.new.load(Relaxed) + AHEAD
            && own.generation.load(Relaxed) == other.generation.load(Relaxed)
        {
            other.new.fetch_add(1, Relaxed);
            let Err(back) = other.inbox.send(arrival) else {
                return None;
            };
            other.new.fetch_sub(1, Relaxed);
            own.new.fetch_add(1, Relaxed);
            return Some(back.0);
        }
        own.new.fetch_add(1, Relaxed);
        Some(arrival)
    }

    /// The other cores in turn: comparing with one keeps an accept as cheap on many cores.
    fn other(&self) -> Option<&Peer> {
        let cores = self.peers.len();
        let mut next = (self.next.get() + 1) % cores;
        if next == self.index {
            next = (next + 1) % cores;
        }
        self.next.set(next);
        (next != self.index).then(|| &self.peers[next])
    }

    /// Marks a connection that `deal` counted for this core.
    pub fn arrived(&self) -> Since {
        let tick = self.tick.get();
        let now = self.slot(tick);
        now.set(now.get() + 1);
        Since(tick)
    }

    pub fn left(&self, since: Since) {
        if self.tick.get() - since.0 < NEW_FOR {
            let then = self.slot(since.0);
            then.set(then.get() - 1);
            self.own().new.fetch_sub(1, Relaxed);
        }
    }

    pub fn tick(&self) {
        let tick = self.tick.get() + 1;
        self.tick.set(tick);
        let old = self.slot(tick).take();
        self.own().new.fetch_sub(old, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::ListenerKind;

    fn arrival() -> Arrival {
        let (sock, _) = std::os::unix::net::UnixStream::pair().unwrap();
        let addr = "127.0.0.1:80".parse().unwrap();
        Arrival {
            key: ListenerKey {
                addr,
                kind: ListenerKind::Http,
            },
            sock: sock.into(),
            remote: addr,
        }
    }

    fn cores(n: usize) -> Vec<(Arrivals, mpsc::UnboundedReceiver<Arrival>)> {
        seats(n, 1).into_iter().map(Seat::take).collect()
    }

    fn new(core: &Arrivals) -> usize {
        core.own().new.load(Relaxed)
    }

    #[test]
    fn a_core_that_is_ahead_gives_its_next_connections_away() {
        let mut cores = cores(3);
        for _ in 0..60 {
            if cores[0].0.deal(arrival()).is_some() {
                cores[0].0.arrived();
            }
        }
        let counts: Vec<usize> = cores.iter().map(|(core, _)| new(core)).collect();
        assert_eq!(counts.iter().sum::<usize>(), 60);
        assert!(counts.iter().all(|&n| n + 2 * AHEAD >= 24), "{counts:?}");
        for (core, inbox) in &mut cores[1..] {
            assert_eq!(
                std::iter::from_fn(|| inbox.try_recv().ok()).count(),
                new(core)
            );
        }
    }

    #[test]
    fn a_connection_counts_until_it_ends_or_is_no_longer_new() {
        let (core, _inbox) = cores(1).remove(0);
        let [first, second] = [(); 2].map(|()| {
            core.deal(arrival()).unwrap();
            core.arrived()
        });
        core.left(first);
        assert_eq!(new(&core), 1);
        (0..NEW_FOR - 1).for_each(|_| core.tick());
        assert_eq!(new(&core), 1);
        core.tick();
        assert_eq!(new(&core), 0);
        core.left(second);
        assert_eq!(new(&core), 0);
    }

    #[test]
    fn a_connection_stays_if_the_other_core_is_gone_or_has_another_plan() {
        let mut cores = cores(2);
        let (other, mut inbox) = cores.pop().unwrap();
        let (core, _inbox) = cores.pop().unwrap();
        other.installed(2);
        assert!((0..20).all(|_| core.deal(arrival()).is_some()));
        other.installed(1);
        assert!(core.deal(arrival()).is_none());
        assert!(inbox.try_recv().is_ok());
        drop(inbox);
        assert!((0..20).all(|_| core.deal(arrival()).is_some()));
        assert_eq!((new(&core), new(&other)), (40, 1));
    }
}
