//! Numbers as decimal text, for the paths where `write!` would cost more than the rest of the line.

pub(crate) fn push(out: &mut Vec<u8>, mut n: u64) {
    let mut digits = [0; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
}

/// Exactly `N` digits, with zeros in front. Digits beyond them are left out.
pub(crate) fn padded<const N: usize>(mut n: u32) -> [u8; N] {
    let mut digits = [0; N];
    for digit in digits.iter_mut().rev() {
        *digit = b'0' + (n % 10) as u8;
        n /= 10;
    }
    digits
}

/// Microseconds as seconds with six decimals.
pub(crate) fn push_seconds(out: &mut Vec<u8>, micros: u64) {
    push(out, micros / 1_000_000);
    out.push(b'.');
    out.extend_from_slice(&padded::<6>((micros % 1_000_000) as u32));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_read_as_the_formatter_writes_them() {
        for n in [0, 9, 10, 99, 100, 65_535, 1_234_567_890, u64::MAX] {
            let mut out = Vec::new();
            push(&mut out, n);
            assert_eq!(out, n.to_string().as_bytes());
        }
        assert_eq!(padded::<2>(7), *b"07");
        assert_eq!(padded::<4>(2026), *b"2026");
        assert_eq!(padded::<3>(12_345), *b"345");
    }

    #[test]
    fn microseconds_are_seconds_with_six_decimals() {
        for (micros, text) in [(0, "0.000000"), (42, "0.000042"), (61_500_000, "61.500000")] {
            let mut out = Vec::new();
            push_seconds(&mut out, micros);
            assert_eq!(out, text.as_bytes());
        }
    }
}
