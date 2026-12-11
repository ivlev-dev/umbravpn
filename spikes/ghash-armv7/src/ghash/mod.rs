pub mod karatsuba;
pub mod neon;
pub mod table4;

pub const POLY: u128 = 0x87;

#[inline]
pub fn block_to_ref(block: &[u8; 16]) -> u128 {
    u128::from_be_bytes(*block).reverse_bits()
}

#[inline]
pub fn ref_xtime(mut value: u128) -> u128 {
    let overflow = value >> 127;
    value <<= 1;
    if overflow != 0 {
        value ^= POLY;
    }
    value
}

#[inline]
pub fn ref_mul_bitwise(mut a: u128, b: u128) -> u128 {
    let mut z = 0u128;
    let mut i = 0;
    while i < 128 {
        if (b >> i) & 1 != 0 {
            z ^= a;
        }
        a = ref_xtime(a);
        i += 1;
    }
    z
}

#[allow(dead_code)]
pub fn ref_mul_wide_bitwise(a: u128, b: u128) -> (u128, u128) {
    let mut lo = 0u128;
    let mut hi = 0u128;
    let mut i = 0;
    while i < 128 {
        if (b >> i) & 1 != 0 {
            let shifted_lo = a << i;
            let shifted_hi = if i == 0 { 0 } else { a >> (128 - i) };
            lo ^= shifted_lo;
            hi ^= shifted_hi;
        }
        i += 1;
    }
    (lo, hi)
}

#[inline]
pub fn reduce_wide(lo: u128, hi: u128) -> u128 {
    let folded = (hi << 7) ^ (hi << 2) ^ (hi << 1) ^ hi;
    let carry = (hi >> 121) ^ (hi >> 126) ^ (hi >> 127);
    let carry_folded = (carry << 7) ^ (carry << 2) ^ (carry << 1) ^ carry;
    lo ^ folded ^ carry_folded
}

#[inline]
fn absorb_ref_block(state: &mut u128, h: u128, block: u128) {
    *state ^= block;
    *state = ref_mul_bitwise(*state, h);
}

fn absorb_ref_data(state: &mut u128, h: u128, data: &[u8]) {
    let mut chunks = data.chunks_exact(16);
    for chunk in &mut chunks {
        let block = u128::from_be_bytes(chunk.try_into().unwrap());
        absorb_ref_block(state, h, block.reverse_bits());
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let mut buf = [0u8; 16];
        buf[..tail.len()].copy_from_slice(tail);
        absorb_ref_block(state, h, u128::from_be_bytes(buf).reverse_bits());
    }
}

pub fn ghash_ref(h_be: u128, aad: &[u8], ct: &[u8]) -> u128 {
    let h = h_be.reverse_bits();
    let mut state = 0u128;
    absorb_ref_data(&mut state, h, aad);
    absorb_ref_data(&mut state, h, ct);

    let lengths = ((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8);
    absorb_ref_block(&mut state, h, lengths.reverse_bits());

    state.reverse_bits()
}

fn absorb_quad<F>(state: &mut u128, powers: &[u128; 4], data: &[u8], mul_wide: &F)
where
    F: Fn(u128, u128) -> (u128, u128),
{
    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        let x1 = *state ^ block_to_ref(chunk[0..16].try_into().unwrap());
        let x2 = block_to_ref(chunk[16..32].try_into().unwrap());
        let x3 = block_to_ref(chunk[32..48].try_into().unwrap());
        let x4 = block_to_ref(chunk[48..64].try_into().unwrap());

        let (l1, h1) = mul_wide(x1, powers[0]);
        let (l2, h2) = mul_wide(x2, powers[1]);
        let (l3, h3) = mul_wide(x3, powers[2]);
        let (l4, h4) = mul_wide(x4, powers[3]);
        *state = reduce_wide(l1 ^ l2 ^ l3 ^ l4, h1 ^ h2 ^ h3 ^ h4);
    }

    for chunk in chunks.remainder().chunks(16) {
        let mut buf = [0u8; 16];
        buf[..chunk.len()].copy_from_slice(chunk);
        let (lo, hi) = mul_wide(*state ^ block_to_ref(&buf), powers[3]);
        *state = reduce_wide(lo, hi);
    }
}

fn absorb_seq<F>(state: &mut u128, h: u128, data: &[u8], mul_wide: &F)
where
    F: Fn(u128, u128) -> (u128, u128),
{
    let mut chunks = data.chunks_exact(16);
    for chunk in &mut chunks {
        let block = block_to_ref(chunk.try_into().unwrap());
        let (lo, hi) = mul_wide(*state ^ block, h);
        *state = reduce_wide(lo, hi);
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let mut buf = [0u8; 16];
        buf[..tail.len()].copy_from_slice(tail);
        let (lo, hi) = mul_wide(*state ^ block_to_ref(&buf), h);
        *state = reduce_wide(lo, hi);
    }
}

pub fn ghash_quad<F>(h: u128, powers: &[u128; 4], aad: &[u8], ct: &[u8], mul_wide: F) -> u128
where
    F: Fn(u128, u128) -> (u128, u128),
{
    let mut state = 0u128;
    absorb_seq(&mut state, h, aad, &mul_wide);
    absorb_quad(&mut state, powers, ct, &mul_wide);
    let lengths = ((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8);
    let (lo, hi) = mul_wide(state ^ lengths.reverse_bits(), h);
    reduce_wide(lo, hi).reverse_bits()
}

#[cfg(test)]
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
    fn reduce_matches_bitwise_product() {
        let mut seed = 0x1234_5678_9abc_def1u64;
        for _ in 0..1000 {
            let a = ((xorshift(&mut seed) as u128) << 64) | xorshift(&mut seed) as u128;
            let b = ((xorshift(&mut seed) as u128) << 64) | xorshift(&mut seed) as u128;
            let (lo, hi) = ref_mul_wide_bitwise(a, b);
            assert_eq!(reduce_wide(lo, hi), ref_mul_bitwise(a, b));
        }
    }
}
