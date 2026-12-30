use rustls::crypto::{GetRandomFailed, SecureRandom};
use std::cell::RefCell;
use zeroize::Zeroize;

#[derive(Debug)]
pub(super) struct Drawn;

const DRAW: usize = 512;

thread_local! {
    static LEFT: RefCell<Left> = const {
        RefCell::new(Left {
            bytes: [0; DRAW],
            from: DRAW,
        })
    };
}

struct Left {
    bytes: [u8; DRAW],
    from: usize,
}

impl Drop for Left {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl Left {
    fn take(&mut self, out: &mut [u8]) -> Result<(), GetRandomFailed> {
        if out.len() > DRAW - self.from {
            self.from = DRAW;
            draw(&mut self.bytes)?;
            self.from = 0;
        }
        let end = self.from + out.len();
        let taken = &mut self.bytes[self.from..end];
        out.copy_from_slice(taken);
        taken.zeroize();
        self.from = end;
        Ok(())
    }
}

fn draw(out: &mut [u8]) -> Result<(), GetRandomFailed> {
    aws_lc_rs::rand::fill(out).map_err(|_| GetRandomFailed)
}

impl SecureRandom for Drawn {
    fn fill(&self, out: &mut [u8]) -> Result<(), GetRandomFailed> {
        if out.len() > DRAW {
            return draw(out);
        }
        LEFT.try_with(|left| left.borrow_mut().take(out))
            .unwrap_or_else(|_| draw(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn no_bytes_are_handed_out_twice_or_kept() {
        let mut seen = HashSet::new();
        for _ in 0..200 {
            for len in [32, 32, 4] {
                let mut out = vec![0; len];
                Drawn.fill(&mut out).unwrap();
                assert_ne!(out, vec![0; len]);
                assert!(len < 32 || seen.insert(out), "handed out twice");
            }
            LEFT.with_borrow(|left| {
                assert!(left.bytes[..left.from].iter().all(|&b| b == 0), "erased");
            });
        }
    }

    #[test]
    fn a_long_draw_goes_past_what_is_kept() {
        let mut out = vec![0; 3 * DRAW];
        Drawn.fill(&mut out).unwrap();
        for part in out.chunks(32) {
            assert_ne!(part, [0; 32]);
        }
    }
}
