//! Seeded random streams and the distributions a trace draws from.
//!
//! The generator is xoshiro256** seeded through SplitMix64, written out here so a seed gives
//! the same trace on every platform and with every version of every dependency.

use serde::{Deserialize, Serialize};

pub struct Rng([u64; 4]);

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// A 64-bit mix of `x`, for values that must follow from an id alone (a user's address slot).
pub fn mix(x: u64) -> u64 {
    let mut s = x;
    splitmix(&mut s)
}

impl Rng {
    /// The stream named `stream` of a seed: each attribute of a trace draws from its own, so
    /// changing one distribution leaves every other draw as it was.
    pub fn new(seed: u64, stream: &str) -> Self {
        let mut s = seed
            ^ stream.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
                (h ^ b as u64).wrapping_mul(0x100_0000_01b3)
            });
        Rng([
            splitmix(&mut s),
            splitmix(&mut s),
            splitmix(&mut s),
            splitmix(&mut s),
        ])
    }

    pub fn next_u64(&mut self) -> u64 {
        let s = &mut self.0;
        let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        result
    }

    /// Uniform on (0, 1]: never 0, so its logarithm and inverse powers are finite.
    pub fn unit(&mut self) -> f64 {
        ((self.next_u64() >> 11) + 1) as f64 / (1u64 << 53) as f64
    }

    pub fn below(&mut self, n: u64) -> u64 {
        ((self.next_u64() as u128 * n as u128) >> 64) as u64
    }

    pub fn exp(&mut self, rate: f64) -> f64 {
        -self.unit().ln() / rate
    }
}

/// A distribution given by quantile points: linear in log(1 + x) between points and from
/// (0, 0) to the first point, Pareto above the last point, capped at `cap`. The Pareto index is
/// `tail_alpha` when given, else the one the last two points imply. Published size tables stop
/// at p90, and the index their last two points imply sets the mean, which the table does not
/// constrain: `tail_alpha` fits the tail to a published mean instead.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Quantiles {
    pub quantiles: Vec<(f64, f64)>,
    pub cap: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_alpha: Option<f64>,
}

impl Quantiles {
    pub fn validate(&self, what: &str) -> Result<(), String> {
        let q = &self.quantiles;
        if q.is_empty() {
            return Err(format!("{what}: no quantiles"));
        }
        for w in q.windows(2) {
            if !(w[0].0 < w[1].0 && w[0].1 <= w[1].1) {
                return Err(format!("{what}: quantiles must increase: {w:?}"));
            }
        }
        if !(q[0].0 > 0.0 && q[q.len() - 1].0 < 1.0 && q[0].1 >= 0.0) {
            return Err(format!(
                "{what}: quantiles must lie in (0, 1) with values >= 0"
            ));
        }
        if let Some(a) = self.tail_alpha {
            if !(a > 0.0 && q[q.len() - 1].1 > 0.0) {
                return Err(format!(
                    "{what}: tail_alpha must be > 0, above a last quantile > 0"
                ));
            }
        }
        Ok(())
    }

    pub fn at(&self, u: f64) -> f64 {
        let q = &self.quantiles;
        let (last_q, last_x) = q[q.len() - 1];
        let x = if u <= last_q {
            let mut lo = (0.0, 0.0);
            let mut hi = q[0];
            for w in q.windows(2) {
                if u <= w[0].0 {
                    break;
                }
                lo = w[0];
                hi = w[1];
            }
            let f = (u - lo.0) / (hi.0 - lo.0);
            ((1.0 + lo.1).ln() + f * ((1.0 + hi.1).ln() - (1.0 + lo.1).ln())).exp() - 1.0
        } else if let Some(alpha) = self.tail_alpha {
            last_x * ((1.0 - last_q) / (1.0 - u)).powf(1.0 / alpha)
        } else if q.len() >= 2 && q[q.len() - 2].1 > 0.0 && last_x > q[q.len() - 2].1 {
            // Survival (x_last / x)^alpha past the last point, through the last two points.
            let (prev_q, prev_x) = q[q.len() - 2];
            let alpha = ((1.0 - last_q) / (1.0 - prev_q)).ln() / (prev_x / last_x).ln();
            last_x * ((1.0 - last_q) / (1.0 - u)).powf(1.0 / alpha)
        } else {
            last_x
        };
        x.clamp(0.0, self.cap)
    }

    pub fn draw(&self, rng: &mut Rng) -> u64 {
        self.at(rng.unit().min(1.0 - 1e-12)).round() as u64
    }
}

/// Requests per connection: 1 with probability `one`, else a Pareto tail from 2 with index
/// `alpha`, floored and capped at `max`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PerConnection {
    pub one: f64,
    pub alpha: f64,
    pub max: u32,
}

impl PerConnection {
    pub fn validate(&self, what: &str) -> Result<(), String> {
        if !(0.0..=1.0).contains(&self.one) || self.alpha <= 0.0 || self.max < 1 {
            return Err(format!("{what}: need 0 <= one <= 1, alpha > 0, max >= 1"));
        }
        Ok(())
    }

    pub fn draw(&self, rng: &mut Rng) -> u32 {
        if self.max == 1 || rng.unit() <= self.one {
            return 1;
        }
        let k = (2.0 / rng.unit().powf(1.0 / self.alpha)).floor();
        (k.min(self.max as f64) as u32).max(2)
    }

    /// The exact mean, which sets the session rate that gives a requested request rate.
    pub fn mean(&self) -> f64 {
        if self.max == 1 {
            return 1.0;
        }
        let tail = |k: f64| (2.0 / k).powf(self.alpha);
        let mut mean = self.one;
        for k in 2..self.max {
            mean += (1.0 - self.one) * k as f64 * (tail(k as f64) - tail(k as f64 + 1.0));
        }
        mean + (1.0 - self.one) * self.max as f64 * tail(self.max as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantiles_hit_their_points() {
        let q = Quantiles {
            quantiles: vec![(0.1, 0.0), (0.5, 8192.0), (0.9, 187392.0)],
            cap: 4e6,
            tail_alpha: None,
        };
        assert_eq!(q.at(0.1).round(), 0.0);
        assert_eq!(q.at(0.5).round(), 8192.0);
        assert_eq!(q.at(0.9).round(), 187392.0);
        assert!(q.at(0.95) > 187392.0);
        assert_eq!(q.at(1.0 - 1e-12), 4e6);
    }

    #[test]
    fn tail_alpha_sets_the_tail() {
        let mut q = Quantiles {
            quantiles: vec![(0.5, 1000.0), (0.9, 10000.0)],
            cap: 1e9,
            tail_alpha: Some(2.0),
        };
        // Survival 0.1 * (10000 / x)^2: 0.01 at x = 10000 * sqrt(10).
        assert!((q.at(0.99) - 10000.0 * 10f64.sqrt()).abs() < 1e-6);
        assert_eq!(q.at(0.5).round(), 1000.0);
        q.tail_alpha = None;
        assert!(q.at(0.99) > 10000.0 * 10f64.sqrt());
    }

    #[test]
    fn per_connection_mean_matches_draws() {
        let d = PerConnection {
            one: 0.5,
            alpha: 0.95,
            max: 700,
        };
        let mut rng = Rng::new(7, "k");
        let n = 400_000;
        let sum: u64 = (0..n).map(|_| d.draw(&mut rng) as u64).sum();
        let drawn = sum as f64 / n as f64;
        assert!(
            (drawn - d.mean()).abs() / d.mean() < 0.03,
            "{drawn} vs {}",
            d.mean()
        );
    }

    #[test]
    fn streams_are_deterministic() {
        let a: Vec<u64> = (0..4)
            .map({
                let mut r = Rng::new(1, "x");
                move |_| r.next_u64()
            })
            .collect();
        let b: Vec<u64> = (0..4)
            .map({
                let mut r = Rng::new(1, "x");
                move |_| r.next_u64()
            })
            .collect();
        let c: Vec<u64> = (0..4)
            .map({
                let mut r = Rng::new(1, "y");
                move |_| r.next_u64()
            })
            .collect();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
