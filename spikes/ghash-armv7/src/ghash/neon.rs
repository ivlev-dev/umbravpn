#[cfg(target_arch = "arm")]
use super::reduce_wide;

#[cfg(target_arch = "arm")]
use core::arch::arm::*;

pub struct Neon {
    h: u128,
    powers: [u128; 4],
}

impl Neon {
    pub fn new(h_be: u128) -> Self {
        let h = h_be.reverse_bits();
        let h2 = self::mul(h, h);
        let h3 = self::mul(h2, h);
        let h4 = self::mul(h3, h);
        Self {
            h,
            powers: [h4, h3, h2, h],
        }
    }

    pub fn ghash(&self, aad: &[u8], ct: &[u8]) -> u128 {
        #[cfg(target_arch = "arm")]
        {
            if neon_available() {
                return unsafe { neon_ghash(self.h, &self.powers, aad, ct) };
            }
        }
        super::ghash_quad(self.h, &self.powers, aad, ct, super::karatsuba::mul_wide)
    }
}

#[allow(dead_code)]
pub fn ghash_neon(h_be: u128, aad: &[u8], ct: &[u8]) -> u128 {
    Neon::new(h_be).ghash(aad, ct)
}

#[cfg(target_arch = "arm")]
fn neon_available() -> bool {
    use std::sync::OnceLock;
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| std::arch::is_arm_feature_detected!("neon"))
}

#[cfg(not(target_arch = "arm"))]
fn mul(a: u128, b: u128) -> u128 {
    super::karatsuba::mul(a, b)
}

#[cfg(target_arch = "arm")]
fn mul(a: u128, b: u128) -> u128 {
    if neon_available() {
        unsafe { reduce_wide_neon(a, b) }
    } else {
        super::karatsuba::mul(a, b)
    }
}

#[cfg(target_arch = "arm")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn reduce_wide_neon(a: u128, b: u128) -> u128 {
    let (lo, hi) = mul_wide_p8(a, b);
    reduce_wide(lo, hi)
}

#[cfg(target_arch = "arm")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn pmul8(a: uint8x8_t, b: uint8x8_t) -> uint8x16_t {
    vreinterpretq_u8_p16(vmull_p8(vreinterpret_p8_u8(a), vreinterpret_p8_u8(b)))
}

#[cfg(target_arch = "arm")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn u64_to_v8(x: u64) -> uint8x8_t {
    vreinterpret_u8_u64(vdup_n_u64(x))
}

#[cfg(target_arch = "arm")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn clmul64_p8(a: u64, b: u64) -> u128 {
    let ad = u64_to_v8(a);
    let bd = u64_to_v8(b);

    let a1 = vext_u8::<1>(ad, ad);
    let a2 = vext_u8::<2>(ad, ad);
    let a3 = vext_u8::<3>(ad, ad);
    let b1 = vext_u8::<1>(bd, bd);
    let b2 = vext_u8::<2>(bd, bd);
    let b3 = vext_u8::<3>(bd, bd);
    let b4 = vext_u8::<4>(bd, bd);

    let f = pmul8(a1, bd);
    let e = pmul8(ad, b1);
    let l = veorq_u8(f, e);

    let h = pmul8(a2, bd);
    let g = pmul8(ad, b2);
    let m = veorq_u8(g, h);

    let j = pmul8(a3, bd);
    let i = pmul8(ad, b3);
    let n = veorq_u8(i, j);

    let k = pmul8(ad, b4);
    let d = pmul8(ad, bd);

    let k16 = u64_to_v8(0xffff);
    let k32 = u64_to_v8(0xffff_ffff);
    let k48 = u64_to_v8(0x0000_ffff_ffff_ffff);

    let l_lo = vget_low_u8(l);
    let l_hi = vget_high_u8(l);
    let t0_lo = veor_u8(veor_u8(l_lo, l_hi), vand_u8(l_hi, k48));
    let t0_hi = vand_u8(l_hi, k48);

    let m_lo = vget_low_u8(m);
    let m_hi = vget_high_u8(m);
    let t1_lo = veor_u8(veor_u8(m_lo, m_hi), vand_u8(m_hi, k32));
    let t1_hi = vand_u8(m_hi, k32);

    let n_lo = vget_low_u8(n);
    let n_hi = vget_high_u8(n);
    let t2_lo = veor_u8(veor_u8(n_lo, n_hi), vand_u8(n_hi, k16));
    let t2_hi = vand_u8(n_hi, k16);

    let k_lo = vget_low_u8(k);
    let k_hi = vget_high_u8(k);
    let t3_lo = veor_u8(k_lo, k_hi);
    let t3_hi = u64_to_v8(0);

    let t0q = vcombine_u8(t0_lo, t0_hi);
    let t1q = vcombine_u8(t1_lo, t1_hi);
    let t2q = vcombine_u8(t2_lo, t2_hi);
    let t3q = vcombine_u8(t3_lo, t3_hi);

    let t0r = vextq_u8::<15>(t0q, t0q);
    let t1r = vextq_u8::<14>(t1q, t1q);
    let t2r = vextq_u8::<13>(t2q, t2q);
    let t3r = vextq_u8::<12>(t3q, t3q);

    let rq = veorq_u8(d, veorq_u8(veorq_u8(t0r, t1r), veorq_u8(t2r, t3r)));

    let wide = vreinterpretq_u64_u8(rq);
    let lo = vgetq_lane_u64::<0>(wide);
    let hi = vgetq_lane_u64::<1>(wide);
    (lo as u128) | ((hi as u128) << 64)
}

#[cfg(target_arch = "arm")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn mul_wide_p8(a: u128, b: u128) -> (u128, u128) {
    let al = a as u64;
    let ah = (a >> 64) as u64;
    let bl = b as u64;
    let bh = (b >> 64) as u64;

    let p00 = clmul64_p8(al, bl);
    let p11 = clmul64_p8(ah, bh);
    let mid = clmul64_p8(al ^ ah, bl ^ bh) ^ p00 ^ p11;

    (p00 ^ (mid << 64), p11 ^ (mid >> 64))
}

#[cfg(target_arch = "arm")]
#[inline]
unsafe fn load_ref(block: &[u8]) -> u128 {
    debug_assert_eq!(block.len(), 16);
    u128::from_be_bytes(block.try_into().unwrap()).reverse_bits()
}

#[cfg(target_arch = "arm")]
#[target_feature(enable = "neon")]
unsafe fn neon_absorb_seq(state: &mut u128, h: u128, data: &[u8]) {
    let mut chunks = data.chunks_exact(16);
    for chunk in &mut chunks {
        let (lo, hi) = mul_wide_p8(*state ^ load_ref(chunk), h);
        *state = reduce_wide(lo, hi);
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let mut buf = [0u8; 16];
        buf[..tail.len()].copy_from_slice(tail);
        let (lo, hi) = mul_wide_p8(*state ^ load_ref(&buf), h);
        *state = reduce_wide(lo, hi);
    }
}

#[cfg(target_arch = "arm")]
#[target_feature(enable = "neon")]
unsafe fn neon_absorb_quad(state: &mut u128, powers: &[u128; 4], data: &[u8]) {
    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        let x1 = *state ^ load_ref(&chunk[0..16]);
        let x2 = load_ref(&chunk[16..32]);
        let x3 = load_ref(&chunk[32..48]);
        let x4 = load_ref(&chunk[48..64]);

        let (l1, h1) = mul_wide_p8(x1, powers[0]);
        let (l2, h2) = mul_wide_p8(x2, powers[1]);
        let (l3, h3) = mul_wide_p8(x3, powers[2]);
        let (l4, h4) = mul_wide_p8(x4, powers[3]);

        *state = reduce_wide(l1 ^ l2 ^ l3 ^ l4, h1 ^ h2 ^ h3 ^ h4);
    }

    for chunk in chunks.remainder().chunks(16) {
        let mut buf = [0u8; 16];
        buf[..chunk.len()].copy_from_slice(chunk);
        let (lo, hi) = mul_wide_p8(*state ^ load_ref(&buf), powers[3]);
        *state = reduce_wide(lo, hi);
    }
}

#[cfg(target_arch = "arm")]
#[target_feature(enable = "neon")]
unsafe fn neon_ghash(h: u128, powers: &[u128; 4], aad: &[u8], ct: &[u8]) -> u128 {
    let mut state = 0u128;
    neon_absorb_seq(&mut state, h, aad);
    neon_absorb_quad(&mut state, powers, ct);
    let lengths = ((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8);
    let (lo, hi) = mul_wide_p8(state ^ lengths.reverse_bits(), h);
    reduce_wide(lo, hi).reverse_bits()
}

#[cfg(all(test, target_arch = "arm"))]
mod tests {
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
    fn neon_selfcheck() {
        #[cfg(target_arch = "arm")]
        unsafe {
            if !neon_available() {
                return;
            }
            let mut seed = 0x0bad_c0de_f00d_1234u64;
            for _ in 0..200 {
                let a = ((xorshift(&mut seed) as u128) << 64) | xorshift(&mut seed) as u128;
                let b = ((xorshift(&mut seed) as u128) << 64) | xorshift(&mut seed) as u128;
                let (lo, hi) = mul_wide_p8(a, b);
                assert_eq!((lo, hi), super::super::ref_mul_wide_bitwise(a, b));
            }
        }
    }
}
