//! Free lists of the per-core pools that give back what a burst left behind.
//!
//! A pool keeps its free items for the next request, up to a cap sized for a busy core. After a
//! burst (a wave of handshakes, a spike of requests) the pool sits at its cap while the core
//! serves far less, or nothing: on a core that holds only idle keep-alive connections, its
//! buffers and blocks are most of what the process keeps resident. Each free list remembers the
//! fewest items it held since its last trim. That many items were not taken in all that time,
//! so a trim, once per tick, releases them, and a steady load, which takes from the list
//! between ticks, keeps what it uses. A floor of items always stays, what one request takes from
//! the list, so the first request after a quiet spell is served without allocating.

use std::vec::Drain;

pub(crate) struct Spare<T> {
    items: Vec<T>,
    /// The fewest items held since the last trim.
    low: usize,
    /// Items a trim leaves however long they sat unused.
    floor: usize,
}

impl<T> Default for Spare<T> {
    fn default() -> Self {
        Spare::new()
    }
}

impl<T> Spare<T> {
    /// A list whose trims leave one item.
    pub const fn new() -> Self {
        Spare::keeping(1)
    }

    /// A list whose trims leave `floor` items.
    pub const fn keeping(floor: usize) -> Self {
        Spare {
            items: Vec::new(),
            low: 0,
            floor,
        }
    }

    pub fn pop(&mut self) -> Option<T> {
        let item = self.items.pop();
        self.low = self.low.min(self.items.len());
        item
    }

    pub fn push(&mut self, item: T) {
        self.items.push(item);
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Releases, through `release`, the items no pop reached since the last trim, all but
    /// its floor: the oldest, at the bottom of the list, since pushes after a pop
    /// refill it from the top. Starts the next interval from what is left, and returns how many
    /// it released.
    pub fn trim_with(&mut self, release: impl FnMut(T)) -> usize {
        let unused = self.low.min(self.items.len().saturating_sub(self.floor));
        self.items.drain(..unused).for_each(release);
        self.low = self.items.len();
        unused
    }

    /// Every item, for a pool that drops its list.
    pub fn drain(&mut self) -> Drain<'_, T> {
        self.low = 0;
        self.items.drain(..)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled(n: usize) -> Spare<usize> {
        let mut spare = Spare::new();
        for i in 0..n {
            spare.push(i);
        }
        spare.trim_with(drop);
        spare
    }

    #[test]
    fn a_list_nothing_took_from_is_released_down_to_its_floor() {
        let mut spare = Spare::new();
        for i in 0..8 {
            spare.push(i);
        }
        // Filled during the first interval, which counts from empty: nothing is unused yet.
        assert_eq!(spare.trim_with(drop), 0);
        assert_eq!(spare.trim_with(drop), 8 - 1);
        assert_eq!(spare.len(), 1);
        assert_eq!(spare.pop(), Some(7), "the newest stays");
    }

    #[test]
    fn what_a_steady_load_takes_back_is_kept() {
        let mut spare = filled(8);
        // Three items out and back, several times, between two trims.
        for _ in 0..5 {
            let taken: Vec<_> = (0..3).map(|_| spare.pop().unwrap()).collect();
            for item in taken {
                spare.push(item);
            }
        }
        let mut released = Vec::new();
        assert_eq!(spare.trim_with(|item| released.push(item)), 5);
        // The oldest go; the three the load took stay.
        assert_eq!(released, [0, 1, 2, 3, 4]);
        assert_eq!(spare.len(), 3);
        // The load goes on taking the three: nothing more goes.
        for _ in 0..3 {
            spare.pop();
        }
        for i in 0..3 {
            spare.push(i);
        }
        assert_eq!(spare.trim_with(drop), 0);
        assert_eq!(spare.len(), 3);
    }

    #[test]
    fn a_list_emptied_in_an_interval_releases_nothing() {
        let mut spare = filled(4);
        while spare.pop().is_some() {}
        for i in 0..4 {
            spare.push(i);
        }
        assert_eq!(spare.trim_with(drop), 0);
        assert_eq!(spare.trim_with(drop), 4 - 1);
    }
}
