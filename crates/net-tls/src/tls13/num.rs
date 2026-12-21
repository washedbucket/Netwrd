//! Whole numbers of any size for checking signatures: Montgomery multiplication modulo an odd number, which is
//! what RSA and the elliptic curves both come down to. Only public values pass through here (signatures, public
//! keys, certificates), so nothing is done to hide the numbers through timing.

use std::cmp::Ordering;

/// Limbs of 64 bits, least significant first. Numbers used with one modulus all have its length.
pub type Num = Vec<u64>;

pub fn from_be(bytes: &[u8], limbs: usize) -> Option<Num> {
    let bytes = &bytes[bytes.iter().take_while(|b| **b == 0).count()..];
    if bytes.len() > limbs * 8 {
        return None;
    }
    let mut out = vec![0u64; limbs];
    for (i, byte) in bytes.iter().rev().enumerate() {
        out[i / 8] |= (*byte as u64) << (8 * (i % 8));
    }
    Some(out)
}

/// The number as `length` big-endian bytes (the low ones, when it is longer).
pub fn to_be(n: &[u64], length: usize) -> Vec<u8> {
    (0..length).rev().map(|i| n.get(i / 8).map_or(0, |limb| (limb >> (8 * (i % 8))) as u8)).collect()
}

pub fn compare(a: &[u64], b: &[u64]) -> Ordering {
    a.iter().rev().cmp(b.iter().rev())
}

pub fn bits(a: &[u64]) -> usize {
    a.iter().rposition(|limb| *limb != 0).map_or(0, |top| 64 * top + 64 - a[top].leading_zeros() as usize)
}

pub fn bit(a: &[u64], index: usize) -> bool {
    a.get(index / 64).is_some_and(|limb| (limb >> (index % 64)) & 1 == 1)
}

/// a -= b, returning the borrow.
fn subtract(a: &mut [u64], b: &[u64]) -> bool {
    let mut borrow = false;
    for (x, y) in a.iter_mut().zip(b) {
        let (first, under1) = x.overflowing_sub(*y);
        let (second, under2) = first.overflowing_sub(borrow as u64);
        *x = second;
        borrow = under1 | under2;
    }
    borrow
}

#[cfg(test)]
/// a += b, returning the carry.
fn add(a: &mut [u64], b: &[u64]) -> bool {
    let mut carry = false;
    for (x, y) in a.iter_mut().zip(b) {
        let (first, over1) = x.overflowing_add(*y);
        let (second, over2) = first.overflowing_add(carry as u64);
        *x = second;
        carry = over1 | over2;
    }
    carry
}

/// a * b + c + d as (low, high); it cannot overflow.
fn mac(a: u64, b: u64, c: u64, d: u64) -> (u64, u64) {
    let t = a as u128 * b as u128 + c as u128 + d as u128;
    (t as u64, (t >> 64) as u64)
}

/// Arithmetic modulo one odd number. Values inside are in Montgomery form (times 2^(64 limbs)).
pub struct Mont {
    pub n: Num,
    n0: u64,
    rr: Num,
}

impl Mont {
    /// `None` unless the modulus is odd and more than one.
    pub fn new(modulus: &[u8]) -> Option<Mont> {
        let trimmed = &modulus[modulus.iter().take_while(|b| **b == 0).count()..];
        let n = from_be(trimmed, trimmed.len().div_ceil(8))?;
        if n.is_empty() || n[0] & 1 == 0 || bits(&n) < 2 {
            return None;
        }
        // Newton's steps double the correct low bits of the inverse of n modulo 2^64 each time.
        let mut inverse = n[0];
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inverse)));
        }
        // 2^(2 * 64 * limbs) modulo n, by doubling 1 that many times.
        let mut rr = vec![0u64; n.len()];
        rr[0] = 1;
        for _ in 0..2 * 64 * n.len() {
            let top = rr[n.len() - 1] >> 63;
            let mut carry = 0;
            for limb in rr.iter_mut() {
                (*limb, carry) = ((*limb << 1) | carry, *limb >> 63);
            }
            if top == 1 || compare(&rr, &n) != Ordering::Less {
                subtract(&mut rr, &n);
            }
        }
        Some(Mont { n0: inverse.wrapping_neg(), rr, n })
    }

    pub fn limbs(&self) -> usize {
        self.n.len()
    }

    /// The Montgomery product a * b / 2^(64 limbs) modulo n. `b` must be below n; `a` may be any number of this
    /// length.
    pub fn multiply(&self, a: &[u64], b: &[u64]) -> Num {
        let k = self.n.len();
        let mut t = vec![0u64; k + 2];
        #[allow(clippy::needless_range_loop)]
        for i in 0..k {
            let mut carry = 0;
            for j in 0..k {
                (t[j], carry) = mac(a[j], b[i], t[j], carry);
            }
            let (sum, over) = t[k].overflowing_add(carry);
            (t[k], t[k + 1]) = (sum, over as u64);
            let m = t[0].wrapping_mul(self.n0);
            let (_, mut carry) = mac(m, self.n[0], t[0], 0);
            for j in 1..k {
                (t[j - 1], carry) = mac(m, self.n[j], t[j], carry);
            }
            let (sum, over) = t[k].overflowing_add(carry);
            (t[k - 1], t[k]) = (sum, t[k + 1] + over as u64);
        }
        let over = t[k] != 0;
        t.truncate(k);
        if over || compare(&t, &self.n) != Ordering::Less {
            subtract(&mut t, &self.n);
        }
        t
    }

    /// Into Montgomery form. The value may be any number of this length; the result is reduced.
    pub fn enter(&self, a: &[u64]) -> Num {
        self.multiply(a, &self.rr)
    }

    /// Out of Montgomery form.
    pub fn leave(&self, a: &[u64]) -> Num {
        let mut one = vec![0u64; self.n.len()];
        one[0] = 1;
        self.multiply(&one, a)
    }

    pub fn one(&self) -> Num {
        self.leave(&self.rr)
    }

    #[cfg(test)]
    pub fn add(&self, a: &[u64], b: &[u64]) -> Num {
        let mut out = a.to_vec();
        if add(&mut out, b) || compare(&out, &self.n) != Ordering::Less {
            subtract(&mut out, &self.n);
        }
        out
    }

    #[cfg(test)]
    pub fn subtract(&self, a: &[u64], b: &[u64]) -> Num {
        let mut out = a.to_vec();
        if subtract(&mut out, b) {
            add(&mut out, &self.n);
        }
        out
    }

    /// base^exponent, with base and result in Montgomery form.
    pub fn power(&self, base: &[u64], exponent: &[u64]) -> Num {
        let mut out = self.one();
        for index in (0..bits(exponent)).rev() {
            out = self.multiply(&out, &out);
            if bit(exponent, index) {
                out = self.multiply(&out, base);
            }
        }
        out
    }

    #[cfg(test)]
    /// The inverse modulo a prime n, as the power n - 2 (Montgomery form in and out).
    pub fn invert(&self, a: &[u64]) -> Num {
        let mut exponent = self.n.clone();
        let mut two = vec![0u64; exponent.len()];
        two[0] = 2;
        subtract(&mut exponent, &two);
        self.power(a, &exponent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiplies_and_raises_to_powers_modulo_a_number() {
        // One limb, checked against 128-bit arithmetic: the largest prime below 2^64.
        let p = u64::MAX - 58;
        let m = Mont::new(&p.to_be_bytes()).unwrap();
        for (a, b) in [(3u64, 5u64), (p - 1, p - 1), (0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210 % p), (0, 7)] {
            let product = m.leave(&m.multiply(&m.enter(&[a]), &m.enter(&[b])));
            assert_eq!(product[0] as u128, a as u128 * b as u128 % p as u128);
        }
        // Two limbs, 2^127 - 1: Fermat's theorem and the inverse built on it.
        let p = (1u128 << 127) - 1;
        let m = Mont::new(&p.to_be_bytes()).unwrap();
        let number = |v: u128| vec![v as u64, (v >> 64) as u64];
        let value = |n: &[u64]| n[0] as u128 | (n[1] as u128) << 64;
        let a = m.enter(&number(0x1234_5678_9abc_def0_0fed_cba9_8765_4321));
        assert_eq!(value(&m.leave(&m.power(&a, &number(p - 1)))), 1);
        assert_eq!(value(&m.leave(&m.multiply(&a, &m.invert(&a)))), 1);
        assert_eq!(value(&m.leave(&m.subtract(&m.enter(&number(3)), &m.enter(&number(5))))), p - 2);
        assert_eq!(value(&m.leave(&m.add(&m.enter(&number(p - 1)), &m.enter(&number(4))))), 3);
        assert_eq!(to_be(&from_be(&[1, 2, 3], 1).unwrap(), 4), vec![0, 1, 2, 3]);
        assert!(Mont::new(&[4]).is_none() && Mont::new(&[1]).is_none() && from_be(&[1; 9], 1).is_none());
    }
}
