use super::maglev;
use crate::plan::BalancePlan;
use crate::upstream::Select;

const MAX_SEQUENCE: u64 = 4096;

pub(super) fn select(balance: &BalancePlan, member_keys: &[u64], weights: &[u16]) -> Select {
    match balance {
        BalancePlan::RoundRobin | BalancePlan::P2c => Select::Sequence(sequence(weights)),
        BalancePlan::LeastRequests => Select::Weights,
        BalancePlan::Hash(_) => Select::Maglev {
            table: maglev::build(member_keys, weights, maglev::size(member_keys.len())),
            fallback: sequence(weights),
        },
    }
}

pub(super) fn sequence(weights: &[u16]) -> Box<[u16]> {
    let divisor = weights
        .iter()
        .filter(|&&w| w > 0)
        .fold(0u64, |g, &w| gcd(g, u64::from(w)));
    if divisor == 0 {
        return Box::new([]);
    }
    let mut scaled: Vec<u64> = weights.iter().map(|&w| u64::from(w) / divisor).collect();
    let total: u64 = scaled.iter().sum();
    if total > MAX_SEQUENCE {
        for w in scaled.iter_mut().filter(|w| **w > 0) {
            *w = (*w * MAX_SEQUENCE / total).max(1);
        }
    }
    let total: i64 = scaled.iter().sum::<u64>() as i64;
    let mut current = vec![0i64; scaled.len()];
    let mut out = Vec::with_capacity(total as usize);
    for _ in 0..total {
        let mut best = usize::MAX;
        for (i, &w) in scaled.iter().enumerate() {
            if w == 0 {
                continue;
            }
            current[i] += w as i64;
            if best == usize::MAX || current[i] > current[best] {
                best = i;
            }
        }
        current[best] -= total;
        out.push(best as u16);
    }
    out.into()
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 { a } else { gcd(b, a % b) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_weights_are_one_entry_each_in_member_order() {
        assert_eq!(&*sequence(&[1, 1, 1]), [0, 1, 2]);
        assert_eq!(&*sequence(&[7, 7]), [0, 1], "a common divisor is taken out");
    }

    #[test]
    fn uneven_weights_interleave() {
        assert_eq!(&*sequence(&[5, 1, 1]), [0, 0, 1, 0, 2, 0, 0]);
        assert_eq!(
            &*sequence(&[2, 0, 1]),
            [0, 2, 0],
            "a drained member never appears"
        );
    }

    #[test]
    fn long_periods_are_scaled_down_keeping_every_member() {
        let seq = sequence(&[1000, 999, 1]);
        assert!(seq.len() as u64 <= MAX_SEQUENCE + 2, "{}", seq.len());
        assert_eq!(seq.iter().filter(|&&i| i == 2).count(), 1);
        let first = seq.iter().filter(|&&i| i == 0).count() as f64;
        assert!((first / seq.len() as f64 - 1000.0 / 2000.0).abs() < 0.01);
    }

    #[test]
    fn nothing_to_pick_is_an_empty_sequence() {
        assert!(sequence(&[]).is_empty());
        assert!(sequence(&[0, 0]).is_empty());
    }
}
