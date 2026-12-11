use super::{ghash_quad, reduce_wide};

#[inline]
pub fn clmul32(a: u32, b: u32) -> u64 {
    let a0 = (a & 0x1111_1111) as u64;
    let a1 = (a & 0x2222_2222) as u64;
    let a2 = (a & 0x4444_4444) as u64;
    let a3 = (a & 0x8888_8888) as u64;
    let b0 = (b & 0x1111_1111) as u64;
    let b1 = (b & 0x2222_2222) as u64;
    let b2 = (b & 0x4444_4444) as u64;
    let b3 = (b & 0x8888_8888) as u64;

    let c0 = (a0 * b0) ^ (a1 * b3) ^ (a2 * b2) ^ (a3 * b1);
    let c1 = (a0 * b1) ^ (a1 * b0) ^ (a2 * b3) ^ (a3 * b2);
    let c2 = (a0 * b2) ^ (a1 * b1) ^ (a2 * b0) ^ (a3 * b3);
    let c3 = (a0 * b3) ^ (a1 * b2) ^ (a2 * b1) ^ (a3 * b0);

    (c0 & 0x1111_1111_1111_1111)
        ^ (c1 & 0x2222_2222_2222_2222)
        ^ (c2 & 0x4444_4444_4444_4444)
        ^ (c3 & 0x8888_8888_8888_8888)
}

#[inline]
pub fn clmul64(a: u64, b: u64) -> u128 {
    let al = a as u32;
    let ah = (a >> 32) as u32;
    let bl = b as u32;
    let bh = (b >> 32) as u32;

    let lo = clmul32(al, bl) as u128;
    let hi = clmul32(ah, bh) as u128;
    let mid = (clmul32(al ^ ah, bl ^ bh) as u128) ^ lo ^ hi;

    lo ^ (mid << 32) ^ (hi << 64)
}

#[inline]
pub fn mul_wide(a: u128, b: u128) -> (u128, u128) {
    let al = a as u64;
    let ah = (a >> 64) as u64;
    let bl = b as u64;
    let bh = (b >> 64) as u64;

    let p00 = clmul64(al, bl);
    let p11 = clmul64(ah, bh);
    let mid = clmul64(al ^ ah, bl ^ bh) ^ p00 ^ p11;

    (p00 ^ (mid << 64), p11 ^ (mid >> 64))
}

#[inline]
pub fn mul(a: u128, b: u128) -> u128 {
    let (lo, hi) = mul_wide(a, b);
    reduce_wide(lo, hi)
}

pub struct Karatsuba {
    h: u128,
    powers: [u128; 4],
}

impl Karatsuba {
    pub fn new(h_be: u128) -> Self {
        let h = h_be.reverse_bits();
        let h2 = mul(h, h);
        let h3 = mul(h2, h);
        let h4 = mul(h3, h);
        Self {
            h,
            powers: [h4, h3, h2, h],
        }
    }

    pub fn ghash(&self, aad: &[u8], ct: &[u8]) -> u128 {
        ghash_quad(self.h, &self.powers, aad, ct, mul_wide)
    }
}

#[allow(dead_code)]
pub fn ghash_karatsuba(h_be: u128, aad: &[u8], ct: &[u8]) -> u128 {
    Karatsuba::new(h_be).ghash(aad, ct)
}

#[cfg(test)]
mod tests {
    use super::super::ref_mul_wide_bitwise;
    use super::*;

    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn clmul32_matches_bitwise() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..500 {
            let a = xorshift(&mut seed) as u32;
            let b = xorshift(&mut seed) as u32;
            let mut expected = 0u64;
            for i in 0..32 {
                if (b >> i) & 1 != 0 {
                    expected ^= (a as u64) << i;
                }
            }
            assert_eq!(clmul32(a, b), expected);
        }
    }

    #[test]
    fn clmul64_matches_bitwise() {
        let mut seed = 0xdead_beef_1234_5678u64;
        for _ in 0..500 {
            let a = xorshift(&mut seed);
            let b = xorshift(&mut seed);
            let mut expected = 0u128;
            for i in 0..64 {
                if (b >> i) & 1 != 0 {
                    expected ^= (a as u128) << i;
                }
            }
            assert_eq!(clmul64(a, b), expected);
        }
    }

    #[test]
    fn mul_wide_matches_bitwise() {
        let mut seed = 0x1357_9bdf_2468_ace0u64;
        for _ in 0..200 {
            let a = ((xorshift(&mut seed) as u128) << 64) | xorshift(&mut seed) as u128;
            let b = ((xorshift(&mut seed) as u128) << 64) | xorshift(&mut seed) as u128;
            assert_eq!(mul_wide(a, b), ref_mul_wide_bitwise(a, b));
        }
    }
}
