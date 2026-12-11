use super::{block_to_ref, ref_mul_bitwise, ref_xtime};

pub struct Table4 {
    table: Box<[[[u64; 2]; 16]; 32]>,
}

impl Table4 {
    pub fn new(h_be: u128) -> Self {
        let h = h_be.reverse_bits();
        let mut table = Box::new([[[0u64; 2]; 16]; 32]);

        for v in 0..16 {
            let value = ref_mul_bitwise(v as u128, h);
            table[0][v] = [value as u64, (value >> 64) as u64];
        }
        for i in 1..32 {
            for v in 0..16 {
                let mut value = (table[i - 1][v][0] as u128) | ((table[i - 1][v][1] as u128) << 64);
                for _ in 0..4 {
                    value = ref_xtime(value);
                }
                table[i][v] = [value as u64, (value >> 64) as u64];
            }
        }

        Self { table }
    }

    #[inline]
    pub fn mul(&self, value: u128) -> u128 {
        let mut low = value as u64;
        let mut high = (value >> 64) as u64;
        let mut zl = 0u64;
        let mut zh = 0u64;

        let mut i = 0;
        while i < 16 {
            let entry = &self.table[i][(low & 0xf) as usize];
            zl ^= entry[0];
            zh ^= entry[1];
            low >>= 4;
            i += 1;
        }

        let mut i = 0;
        while i < 16 {
            let entry = &self.table[16 + i][(high & 0xf) as usize];
            zl ^= entry[0];
            zh ^= entry[1];
            high >>= 4;
            i += 1;
        }

        (zl as u128) | ((zh as u128) << 64)
    }

    pub fn ghash(&self, aad: &[u8], ct: &[u8]) -> u128 {
        let mut state = 0u128;

        absorb(aad, &mut state, |state, block| {
            *state = self.mul(*state ^ block)
        });
        absorb(ct, &mut state, |state, block| {
            *state = self.mul(*state ^ block)
        });

        let lengths = ((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8);
        state = self.mul(state ^ lengths.reverse_bits());
        state.reverse_bits()
    }
}

#[inline]
fn absorb(data: &[u8], state: &mut u128, mut update: impl FnMut(&mut u128, u128)) {
    let mut chunks = data.chunks_exact(16);
    for chunk in &mut chunks {
        let block: [u8; 16] = chunk.try_into().unwrap();
        update(state, block_to_ref(&block));
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let mut buf = [0u8; 16];
        buf[..tail.len()].copy_from_slice(tail);
        update(state, block_to_ref(&buf));
    }
}

#[allow(dead_code)]
pub fn ghash_table4(h_be: u128, aad: &[u8], ct: &[u8]) -> u128 {
    Table4::new(h_be).ghash(aad, ct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_mul_matches_bitwise() {
        let h = 0x66e9_4bd4_ef8a_2c3b_884c_fa59_ca34_2b2eu128;
        let table = Table4::new(h);
        let mut seed = 42u64;
        for _ in 0..200 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let x = ((seed as u128) << 64) | seed as u128;
            assert_eq!(table.mul(x), ref_mul_bitwise(x, h.reverse_bits()));
        }
    }
}
