//! A store in memory goes to the process that takes over from this one.
//!
//! The old process sends its responses over a socket, and the new one stores them beside those that
//! it asks the origin for: it serves from its first moment, and nothing waits for this.
//!
//! - `wire`: the messages.
//! - `send`: the old process's thread. It sends the responses, oldest first, then stays to tell
//!   what the last requests here change.
//! - `receive`: the new process's thread.
//!
//! # What is learned meanwhile
//!
//! Whatever either process learns about a page after the new one may serve holds in the new one's
//! cache:
//!
//! - **The old process** tells from before the other one may serve. Its thread is started then, and
//!   without it there is no handover. It removes a URL's responses first, with the shard's lock, and
//!   asks second whether to tell. [`Store::prepare`](super::Store::prepare) says so first and then
//!   takes every lock once. So either the responses were gone before the new process asked the origin
//!   for anything, or the URL is told. What changes is that a request made it invalid, or that the
//!   origin gave another response, stored or not.
//! - **In the new process**, a URL is noted first and its responses are removed second, and a
//!   response that arrives is stored under the shard's lock if its URL is not noted. So either it
//!   was there to be removed, or it is refused. A URL that the old process tells is noted like one
//!   of its own, which is why it does not matter whether it comes before the response or after. A
//!   purge, which only the new process does by then, is noted by what it picks.
//! - **Of a URL that the origin has answered the new process for**, nothing that arrives is stored:
//!   it is noted with the head of the answer, unless that is an error, and what has arrived since the
//!   request began is removed. Whether the answer is stored does not matter.
//! - **A reload in the new process** may make another store, in memory or on disk, or none for a
//!   while. The [`Ear`] belongs to the process, and every store that it has meanwhile hears it. Only
//!   the first one, if it is in memory, takes responses.
//! - **A new process that takes nothing for a while** gets no more responses, and still hears what
//!   changes once it goes on.
//! - A stream that ends without saying so stands for every URL: the old process may have had more
//!   to tell.
//!
//! What a request learns that goes to the origin alone, as those do that may not share a response,
//! changes nothing here, as it changes nothing in one process.
//!
//! A process that hands over while the one before it still sends or drains goes on listening, and
//! tells its own successor what it hears. It passes on the responses that it has by then.

mod receive;
mod send;
mod wire;

#[cfg(any(test, feature = "internals"))]
pub use receive::harness;
pub(crate) use receive::{Ear, Inbound};
pub(crate) use send::Heir;
pub(super) use send::Outbound;
#[cfg(test)]
pub(super) use send::stream;

use super::disk::saved::FORMAT;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A value that threads wait for.
struct Watched<T> {
    value: Mutex<T>,
    changed: Condvar,
}

impl<T> Watched<T> {
    fn new(value: T) -> Watched<T> {
        Watched {
            value: Mutex::new(value),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, T> {
        self.value.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn change(&self, change: impl FnOnce(&mut T)) {
        change(&mut self.lock());
        self.changed.notify_all();
    }

    /// Waits while `waits` says so, and returns what there is then.
    fn wait_while(&self, waits: impl Fn(&mut T) -> bool) -> MutexGuard<'_, T> {
        let value = self.changed.wait_while(self.lock(), waits);
        value.unwrap_or_else(|e| e.into_inner())
    }

    /// Waits until `is` holds. False if it does not by `until`.
    fn wait_until(&self, until: Instant, is: impl Fn(&T) -> bool) -> bool {
        let left = until.saturating_duration_since(Instant::now());
        let waited = self
            .changed
            .wait_timeout_while(self.lock(), left, |v| !is(v));
        is(&waited.unwrap_or_else(|e| e.into_inner()).0)
    }
}

/// Stands for a format where a process takes no responses, and only hears what changes.
const CHANGES: u32 = 0;
/// How long the old process sends responses for. What it has not sent by then is lost.
pub(super) const SENDING: Duration = Duration::from_secs(60);
/// How long the new process may take nothing before the old one sends it no more responses, and only
/// waits for it with what changes.
const STALLED: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 5 });
