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

    fn wait_while(&self, waits: impl Fn(&mut T) -> bool) -> MutexGuard<'_, T> {
        let value = self.changed.wait_while(self.lock(), waits);
        value.unwrap_or_else(|e| e.into_inner())
    }

    fn wait_until(&self, until: Instant, is: impl Fn(&T) -> bool) -> bool {
        let left = until.saturating_duration_since(Instant::now());
        let waited = self
            .changed
            .wait_timeout_while(self.lock(), left, |v| !is(v));
        is(&waited.unwrap_or_else(|e| e.into_inner()).0)
    }
}

const CHANGES: u32 = 0;
pub(super) const SENDING: Duration = Duration::from_secs(60);
const STALLED: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 5 });
