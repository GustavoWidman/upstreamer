use std::vec::Drain;

pub(crate) struct Spare<T> {
    items: Vec<T>,
    low: usize,
    floor: usize,
}

impl<T> Default for Spare<T> {
    fn default() -> Self {
        Spare::new()
    }
}

impl<T> Spare<T> {
    pub const fn new() -> Self {
        Spare::keeping(1)
    }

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

    pub fn trim_with(&mut self, release: impl FnMut(T)) -> usize {
        let unused = self.low.min(self.items.len().saturating_sub(self.floor));
        self.items.drain(..unused).for_each(release);
        self.low = self.items.len();
        unused
    }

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
        assert_eq!(spare.trim_with(drop), 0);
        assert_eq!(spare.trim_with(drop), 8 - 1);
        assert_eq!(spare.len(), 1);
        assert_eq!(spare.pop(), Some(7), "the newest stays");
    }

    #[test]
    fn what_a_steady_load_takes_back_is_kept() {
        let mut spare = filled(8);
        for _ in 0..5 {
            let taken: Vec<_> = (0..3).map(|_| spare.pop().unwrap()).collect();
            for item in taken {
                spare.push(item);
            }
        }
        let mut released = Vec::new();
        assert_eq!(spare.trim_with(|item| released.push(item)), 5);
        assert_eq!(released, [0, 1, 2, 3, 4]);
        assert_eq!(spare.len(), 3);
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
