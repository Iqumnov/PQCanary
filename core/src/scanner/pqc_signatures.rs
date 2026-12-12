//! Pure-Rust, `#![forbid(unsafe_code)]` NIST FIPS 204 (ML-DSA-44/65/87)
//! and NIST FIPS 205 (all 12 SLH-DSA-SHA2 / SLH-DSA-SHAKE parameter sets)
//! cryptographic signature verification engines.
//!
//! Zero external C bindings; compiles identically for native Linux/macOS/Windows and `wasm32-unknown-unknown`.

use crate::scanner::pqc_crypto::{shake256, Shake128Xof, Shake256Xof};
use sha2::{Digest, Sha256, Sha512};

// ============================================================================
// NIST FIPS 204: ML-DSA (Dilithium) Verification (ML-DSA-44, ML-DSA-65, ML-DSA-87)
// ============================================================================

pub mod mldsa {
    use super::*;

    pub const Q: i64 = 8_380_417;
    pub const D: u32 = 13;
    const ZETA: i64 = 1753;
    const INV_256_MOD_Q: i64 = 8_347_681; // 256 * 8347681 ≡ 1 (mod 8380417)

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MlDsaParams {
        pub name: &'static str,
        pub k: usize,
        pub l: usize,
        pub tau: usize,
        pub beta: i64,
        pub gamma1: i64,
        pub gamma2: i64,
        pub omega: usize,
        pub c_tilde_bytes: usize,
        pub pk_len: usize,
        pub sig_len: usize,
        pub z_bits: u32,
        pub w1_bits: u32,
    }

    pub const ML_DSA_44: MlDsaParams = MlDsaParams {
        name: "ML-DSA-44",
        k: 4,
        l: 4,
        tau: 39,
        beta: 78,
        gamma1: 1 << 17,
        gamma2: (Q - 1) / 88, // 95232
        omega: 80,
        c_tilde_bytes: 32,
        pk_len: 1312,
        sig_len: 2420,
        z_bits: 18,
        w1_bits: 6,
    };

    pub const ML_DSA_65: MlDsaParams = MlDsaParams {
        name: "ML-DSA-65",
        k: 6,
        l: 5,
        tau: 49,
        beta: 196,
        gamma1: 1 << 19,
        gamma2: (Q - 1) / 32, // 261888
        omega: 55,
        c_tilde_bytes: 48,
        pk_len: 1952,
        sig_len: 3309,
        z_bits: 20,
        w1_bits: 4,
    };

    pub const ML_DSA_87: MlDsaParams = MlDsaParams {
        name: "ML-DSA-87",
        k: 8,
        l: 7,
        tau: 60,
        beta: 120,
        gamma1: 1 << 19,
        gamma2: (Q - 1) / 32, // 261888
        omega: 75,
        c_tilde_bytes: 64,
        pk_len: 2592,
        sig_len: 4627,
        z_bits: 20,
        w1_bits: 4,
    };

    pub fn params_from_name(name: &str) -> Option<MlDsaParams> {
        let up = name.to_ascii_uppercase();
        if up.contains("87") || up.contains("DILITHIUM5") {
            Some(ML_DSA_87)
        } else if up.contains("65") || up.contains("DILITHIUM3") {
            Some(ML_DSA_65)
        } else if up.contains("44") || up.contains("DILITHIUM2") {
            Some(ML_DSA_44)
        } else {
            None
        }
    }

    #[inline]
    fn mod_q(x: i64) -> i64 {
        x.rem_euclid(Q)
    }

    fn pow_mod_q(mut base: i64, mut exp: u32) -> i64 {
        let mut acc = 1i64;
        base = mod_q(base);
        while exp > 0 {
            if (exp & 1) == 1 {
                acc = (acc * base) % Q;
            }
            base = (base * base) % Q;
            exp >>= 1;
        }
        acc
    }

    fn bit_rev_8(x: usize) -> u32 {
        let mut r = 0u32;
        for b in 0..8 {
            if ((x >> b) & 1) != 0 {
                r |= 1 << (7 - b);
            }
        }
        r
    }

    fn compute_zetas() -> [i64; 256] {
        let mut z = [0i64; 256];
        for i in 0..256 {
            z[i] = pow_mod_q(ZETA, bit_rev_8(i));
        }
        z
    }

    /// FIPS 204 Algorithm 41: NTT(w) mod q = 8380417
    pub fn ntt(poly: &[i64; 256]) -> [i64; 256] {
        let zetas = compute_zetas();
        let mut w = [0i64; 256];
        for i in 0..256 {
            w[i] = mod_q(poly[i]);
        }
        let mut m = 0usize;
        let mut len = 128usize;
        while len >= 1 {
            let mut start = 0usize;
            while start < 256 {
                m += 1;
                let z = zetas[m];
                for j in start..start + len {
                    let t = (z * w[j + len]) % Q;
                    w[j + len] = mod_q(w[j] - t);
                    w[j] = mod_q(w[j] + t);
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        w
    }

    /// FIPS 204 Algorithm 42: NTT^{-1}(w_hat) mod q = 8380417
    pub fn inv_ntt(poly: &[i64; 256]) -> [i64; 256] {
        let zetas = compute_zetas();
        let mut w = [0i64; 256];
        for i in 0..256 {
            w[i] = mod_q(poly[i]);
        }
        let mut m = 256usize;
        let mut len = 1usize;
        while len < 256 {
            let mut start = 0usize;
            while start < 256 {
                m -= 1;
                let z = mod_q(-zetas[m]);
                for j in start..start + len {
                    let t = w[j];
                    w[j] = mod_q(t + w[j + len]);
                    w[j + len] = (z * mod_q(t - w[j + len])) % Q;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for c in &mut w {
            *c = (*c * INV_256_MOD_Q) % Q;
        }
        w
    }

    fn unpack_le_bits(bytes: &[u8], bits_per_coeff: u32) -> [i64; 256] {
        let mut out = [0i64; 256];
        let mut bit_buf: u64 = 0;
        let mut bit_cnt: u32 = 0;
        let mut idx = 0usize;
        let mask: u64 = (1u64 << bits_per_coeff) - 1;
        for slot in &mut out {
            while bit_cnt < bits_per_coeff {
                bit_buf |= (bytes[idx] as u64) << bit_cnt;
                bit_cnt += 8;
                idx += 1;
            }
            *slot = (bit_buf & mask) as i64;
            bit_buf >>= bits_per_coeff;
            bit_cnt -= bits_per_coeff;
        }
        out
    }

    fn pack_le_bits(coeffs: &[i64; 256], bits_per_coeff: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 * (bits_per_coeff as usize));
        let mut bit_buf: u64 = 0;
        let mut bit_cnt: u32 = 0;
        let mask: u64 = (1u64 << bits_per_coeff) - 1;
        for &c in coeffs {
            bit_buf |= ((c as u64) & mask) << bit_cnt;
            bit_cnt += bits_per_coeff;
            while bit_cnt >= 8 {
                out.push((bit_buf & 0xFF) as u8);
                bit_buf >>= 8;
                bit_cnt -= 8;
            }
        }
        if bit_cnt > 0 {
            out.push((bit_buf & 0xFF) as u8);
        }
        out
    }

    /// FIPS 204 Algorithm 30: RejNTTPoly(rho)
    fn rej_ntt_poly(rho: &[u8; 32], s_col: u8, r_row: u8) -> [i64; 256] {
        let mut seed = [0u8; 34];
        seed[..32].copy_from_slice(rho);
        seed[32] = s_col;
        seed[33] = r_row;
        let mut xof = Shake128Xof::new(&seed);
        let mut a = [0i64; 256];
        let mut j = 0usize;
        while j < 256 {
            let b0 = xof.next_byte() as i64;
            let b1 = xof.next_byte() as i64;
            let b2 = (xof.next_byte() & 0x7F) as i64;
            let val = b0 | (b1 << 8) | (b2 << 16);
            if val < Q {
                a[j] = val;
                j += 1;
            }
        }
        a
    }

    /// FIPS 204 Algorithm 29: SampleInBall(rho, tau)
    fn sample_in_ball(c_tilde: &[u8], tau: usize) -> [i64; 256] {
        let mut xof = Shake256Xof::new(c_tilde);
        let mut sign_bytes = [0u8; 8];
        for b in &mut sign_bytes {
            *b = xof.next_byte();
        }
        let mut signs = u64::from_le_bytes(sign_bytes);
        let mut c = [0i64; 256];
        for i in (256 - tau)..256 {
            let mut j = xof.next_byte() as usize;
            while j > i {
                j = xof.next_byte() as usize;
            }
            c[i] = c[j];
            c[j] = if (signs & 1) == 1 { -1 } else { 1 };
            signs >>= 1;
        }
        c
    }

    /// FIPS 204 Algorithm 36 & Algorithm 40: Decompose & UseHint
    fn use_hint(h: u8, r: i64, gamma2: i64) -> i64 {
        let r_plus = mod_q(r);
        let two_g2 = 2 * gamma2;
        // Centered remainder r0 in (-gamma2, gamma2]
        let mut r0 = r_plus % two_g2;
        if r0 > gamma2 {
            r0 -= two_g2;
        }
        let (r1, r0_final) = if r_plus - r0 == Q - 1 {
            (0i64, r0 - 1)
        } else {
            ((r_plus - r0) / two_g2, r0)
        };
        let m = (Q - 1) / two_g2;
        if h == 1 {
            if r0_final > 0 {
                (r1 + 1).rem_euclid(m)
            } else {
                (r1 - 1).rem_euclid(m)
            }
        } else {
            r1
        }
    }

    /// FIPS 204 Algorithm 21: HintBitUnpack(y)
    fn hint_bit_unpack(y: &[u8], k: usize, omega: usize) -> Option<Vec<[u8; 256]>> {
        if y.len() != omega + k {
            return None;
        }
        let mut h = vec![[0u8; 256]; k];
        let mut index = 0usize;
        for i in 0..k {
            let limit = y[omega + i] as usize;
            if limit < index || limit > omega {
                return None;
            }
            let first = index;
            while index < limit {
                if index > first && y[index - 1] >= y[index] {
                    return None;
                }
                h[i][y[index] as usize] = 1;
                index += 1;
            }
        }
        for &pad in &y[index..omega] {
            if pad != 0 {
                return None;
            }
        }
        Some(h)
    }

    /// FIPS 204 Algorithm 8: ML-DSA.Verify_internal(pk, M', sig)
    pub fn verify_internal(p: MlDsaParams, pk: &[u8], m_prime: &[u8], sig: &[u8]) -> Result<bool, String> {
        if pk.len() != p.pk_len {
            return Err(format!("{} pk length mismatch: expected {}, got {}", p.name, p.pk_len, pk.len()));
        }
        if sig.len() != p.sig_len {
            return Err(format!("{} sig length mismatch: expected {}, got {}", p.name, p.sig_len, sig.len()));
        }

        // 1. pkDecode
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&pk[..32]);
        let mut t1 = vec![[0i64; 256]; p.k];
        for i in 0..p.k {
            t1[i] = unpack_le_bits(&pk[32 + i * 320..32 + (i + 1) * 320], 10);
        }

        // 2. sigDecode
        let c_tilde = &sig[..p.c_tilde_bytes];
        let z_poly_bytes = 32 * (p.z_bits as usize);
        let z_start = p.c_tilde_bytes;
        let mut z = vec![[0i64; 256]; p.l];
        let bound = p.gamma1 - p.beta;
        for j in 0..p.l {
            let raw = unpack_le_bits(&sig[z_start + j * z_poly_bytes..z_start + (j + 1) * z_poly_bytes], p.z_bits);
            for coeff_idx in 0..256 {
                let v = p.gamma1 - raw[coeff_idx];
                if v.abs() >= bound {
                    return Ok(false);
                }
                z[j][coeff_idx] = v;
            }
        }
        let h_start = z_start + p.l * z_poly_bytes;
        let Some(h) = hint_bit_unpack(&sig[h_start..], p.k, p.omega) else {
            return Ok(false);
        };

        // 3. tr = H(pk, 64), mu = H(tr || M', 64)
        let tr = shake256(pk, 64);
        let mut mu_in = Vec::with_capacity(64 + m_prime.len());
        mu_in.extend_from_slice(&tr);
        mu_in.extend_from_slice(m_prime);
        let mu = shake256(&mu_in, 64);

        // 4. c_hat = NTT(SampleInBall(c_tilde, tau)), z_hat = NTT(z)
        let c_hat = ntt(&sample_in_ball(c_tilde, p.tau));
        let z_hat: Vec<[i64; 256]> = z.iter().map(ntt).collect();

        // 5. w_approx = InvNTT(A_hat * z_hat - c_hat * NTT(t1 * 2^d))
        let mut w1_encoded = Vec::with_capacity(p.k * 32 * (p.w1_bits as usize));
        for i in 0..p.k {
            let mut acc = [0i64; 256];
            for j in 0..p.l {
                let a_ij = rej_ntt_poly(&rho, j as u8, i as u8);
                for coeff in 0..256 {
                    acc[coeff] = (acc[coeff] + (a_ij[coeff] * z_hat[j][coeff]) % Q) % Q;
                }
            }
            let mut t1_shifted = [0i64; 256];
            for coeff in 0..256 {
                t1_shifted[coeff] = (t1[i][coeff] << D) % Q;
            }
            let t1_hat = ntt(&t1_shifted);
            for coeff in 0..256 {
                let ct1 = (c_hat[coeff] * t1_hat[coeff]) % Q;
                acc[coeff] = mod_q(acc[coeff] - ct1);
            }
            let w_approx_i = inv_ntt(&acc);
            let mut w1_i = [0i64; 256];
            for coeff in 0..256 {
                w1_i[coeff] = use_hint(h[i][coeff], w_approx_i[coeff], p.gamma2);
            }
            w1_encoded.extend_from_slice(&pack_le_bits(&w1_i, p.w1_bits));
        }

        // 6. c_tilde' = H(mu || w1Encode(w1'), c_tilde_bytes)
        let mut c_in = Vec::with_capacity(64 + w1_encoded.len());
        c_in.extend_from_slice(&mu);
        c_in.extend_from_slice(&w1_encoded);
        let c_tilde_prime = shake256(&c_in, p.c_tilde_bytes);

        let mut diff = 0u8;
        for i in 0..p.c_tilde_bytes {
            diff |= c_tilde[i] ^ c_tilde_prime[i];
        }
        Ok(diff == 0)
    }

    /// FIPS 204 Algorithm 3: External ML-DSA.Verify(pk, M, sig, ctx) (Pure ML-DSA, domain separator 0x00)
    pub fn verify(p: MlDsaParams, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<bool, String> {
        if ctx.len() > 255 {
            return Err("FIPS 204 context string exceeds 255 bytes".to_string());
        }
        let mut m_prime = Vec::with_capacity(2 + ctx.len() + msg.len());
        m_prime.push(0x00);
        m_prime.push(ctx.len() as u8);
        m_prime.extend_from_slice(ctx);
        m_prime.extend_from_slice(msg);
        verify_internal(p, pk, &m_prime, sig)
    }
}

// ============================================================================
// NIST FIPS 205: SLH-DSA (SPHINCS+) Verification (All 12 Parameter Sets)
// ============================================================================

pub mod slhdsa {
    use super::*;

    const ADRS_WOTS_HASH: u32 = 0;
    const ADRS_WOTS_PK: u32 = 1;
    const ADRS_TREE: u32 = 2;
    const ADRS_FORS_TREE: u32 = 3;
    const ADRS_FORS_ROOTS: u32 = 4;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SlhDsaParams {
        pub name: &'static str,
        pub is_shake: bool,
        pub n: usize,
        pub h: usize,
        pub d: usize,
        pub hp: usize,
        pub a: usize,
        pub k: usize,
        pub m: usize,
        pub sig_len: usize,
    }

    impl SlhDsaParams {
        #[inline]
        pub const fn pk_len(self) -> usize {
            2 * self.n
        }
        #[inline]
        pub const fn wots_len(self) -> usize {
            2 * self.n + 3
        }
    }

    pub const ALL_SLH_PARAMS: [SlhDsaParams; 12] = [
        SlhDsaParams { name: "SLH-DSA-SHA2-128s",  is_shake: false, n: 16, h: 63, d: 7,  hp: 9, a: 12, k: 14, m: 30, sig_len: 7856  },
        SlhDsaParams { name: "SLH-DSA-SHA2-128f",  is_shake: false, n: 16, h: 66, d: 22, hp: 3, a: 6,  k: 33, m: 34, sig_len: 17088 },
        SlhDsaParams { name: "SLH-DSA-SHA2-192s",  is_shake: false, n: 24, h: 63, d: 7,  hp: 9, a: 14, k: 17, m: 39, sig_len: 16224 },
        SlhDsaParams { name: "SLH-DSA-SHA2-192f",  is_shake: false, n: 24, h: 66, d: 22, hp: 3, a: 8,  k: 33, m: 42, sig_len: 35664 },
        SlhDsaParams { name: "SLH-DSA-SHA2-256s",  is_shake: false, n: 32, h: 64, d: 8,  hp: 8, a: 14, k: 22, m: 47, sig_len: 29792 },
        SlhDsaParams { name: "SLH-DSA-SHA2-256f",  is_shake: false, n: 32, h: 68, d: 17, hp: 4, a: 9,  k: 35, m: 49, sig_len: 49856 },
        SlhDsaParams { name: "SLH-DSA-SHAKE-128s", is_shake: true,  n: 16, h: 63, d: 7,  hp: 9, a: 12, k: 14, m: 30, sig_len: 7856  },
        SlhDsaParams { name: "SLH-DSA-SHAKE-128f", is_shake: true,  n: 16, h: 66, d: 22, hp: 3, a: 6,  k: 33, m: 34, sig_len: 17088 },
        SlhDsaParams { name: "SLH-DSA-SHAKE-192s", is_shake: true,  n: 24, h: 63, d: 7,  hp: 9, a: 14, k: 17, m: 39, sig_len: 16224 },
        SlhDsaParams { name: "SLH-DSA-SHAKE-192f", is_shake: true,  n: 24, h: 66, d: 22, hp: 3, a: 8,  k: 33, m: 42, sig_len: 35664 },
        SlhDsaParams { name: "SLH-DSA-SHAKE-256s", is_shake: true,  n: 32, h: 64, d: 8,  hp: 8, a: 14, k: 22, m: 47, sig_len: 29792 },
        SlhDsaParams { name: "SLH-DSA-SHAKE-256f", is_shake: true,  n: 32, h: 68, d: 17, hp: 4, a: 9,  k: 35, m: 49, sig_len: 49856 },
    ];

    pub fn params_from_name(name: &str) -> Option<SlhDsaParams> {
        let up = name.to_ascii_uppercase().replace('_', "-");
        let is_shake = up.contains("SHAKE");
        let is_fast = up.ends_with('F') || up.contains("128F") || up.contains("192F") || up.contains("256F");
        let level = if up.contains("256") {
            256
        } else if up.contains("192") {
            192
        } else if up.contains("128") {
            128
        } else {
            return None;
        };
        ALL_SLH_PARAMS.iter().copied().find(|p| {
            p.is_shake == is_shake
                && p.n * 8 == level
                && p.name.ends_with(if is_fast { 'f' } else { 's' })
        })
    }

    #[derive(Clone, Copy)]
    struct Adrs([u8; 32]);

    impl Adrs {
        fn new() -> Self {
            Self([0u8; 32])
        }
        fn set_layer_address(&mut self, layer: u32) {
            self.0[0..4].copy_from_slice(&layer.to_be_bytes());
        }
        fn set_tree_address(&mut self, tree: u64) {
            self.0[4..8].fill(0);
            self.0[8..16].copy_from_slice(&tree.to_be_bytes());
        }
        fn set_type_and_clear(&mut self, ty: u32) {
            self.0[16..20].copy_from_slice(&ty.to_be_bytes());
            self.0[20..32].fill(0);
        }
        fn set_key_pair_address(&mut self, kp: u32) {
            self.0[20..24].copy_from_slice(&kp.to_be_bytes());
        }
        fn key_pair_address(&self) -> u32 {
            u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]])
        }
        fn set_chain_address(&mut self, chain: u32) {
            self.0[24..28].copy_from_slice(&chain.to_be_bytes());
        }
        fn set_tree_height(&mut self, height: u32) {
            self.0[24..28].copy_from_slice(&height.to_be_bytes());
        }
        fn set_hash_address(&mut self, hash: u32) {
            self.0[28..32].copy_from_slice(&hash.to_be_bytes());
        }
        fn set_tree_index(&mut self, idx: u32) {
            self.0[28..32].copy_from_slice(&idx.to_be_bytes());
        }
        fn tree_index(&self) -> u32 {
            u32::from_be_bytes([self.0[28], self.0[29], self.0[30], self.0[31]])
        }
        fn compressed(&self) -> [u8; 22] {
            let mut c = [0u8; 22];
            c[0] = self.0[3];
            c[1..9].copy_from_slice(&self.0[8..16]);
            c[9] = self.0[19];
            c[10..22].copy_from_slice(&self.0[20..32]);
            c
        }
    }

    fn mgf1_sha256(seed: &[u8], out_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(out_len);
        let mut counter = 0u32;
        while out.len() < out_len {
            let mut h = Sha256::new();
            h.update(seed);
            h.update(counter.to_be_bytes());
            let d = h.finalize();
            let take = (out_len - out.len()).min(d.len());
            out.extend_from_slice(&d[..take]);
            counter += 1;
        }
        out
    }

    fn mgf1_sha512(seed: &[u8], out_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(out_len);
        let mut counter = 0u32;
        while out.len() < out_len {
            let mut h = Sha512::new();
            h.update(seed);
            h.update(counter.to_be_bytes());
            let d = h.finalize();
            let take = (out_len - out.len()).min(d.len());
            out.extend_from_slice(&d[..take]);
            counter += 1;
        }
        out
    }

    fn h_msg(p: SlhDsaParams, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8]) -> Vec<u8> {
        if p.is_shake {
            let mut buf = Vec::with_capacity(r.len() + pk_seed.len() + pk_root.len() + msg.len());
            buf.extend_from_slice(r);
            buf.extend_from_slice(pk_seed);
            buf.extend_from_slice(pk_root);
            buf.extend_from_slice(msg);
            shake256(&buf, p.m)
        } else if p.n == 16 {
            let mut h = Sha256::new();
            h.update(r);
            h.update(pk_seed);
            h.update(pk_root);
            h.update(msg);
            let inner = h.finalize();
            let mut seed = Vec::with_capacity(r.len() + pk_seed.len() + inner.len());
            seed.extend_from_slice(r);
            seed.extend_from_slice(pk_seed);
            seed.extend_from_slice(&inner);
            mgf1_sha256(&seed, p.m)
        } else {
            let mut h = Sha512::new();
            h.update(r);
            h.update(pk_seed);
            h.update(pk_root);
            h.update(msg);
            let inner = h.finalize();
            let mut seed = Vec::with_capacity(r.len() + pk_seed.len() + inner.len());
            seed.extend_from_slice(r);
            seed.extend_from_slice(pk_seed);
            seed.extend_from_slice(&inner);
            mgf1_sha512(&seed, p.m)
        }
    }

    fn tweak_f(p: SlhDsaParams, pk_seed: &[u8], adrs: &Adrs, m1: &[u8]) -> Vec<u8> {
        if p.is_shake {
            let mut buf = Vec::with_capacity(pk_seed.len() + 32 + m1.len());
            buf.extend_from_slice(pk_seed);
            buf.extend_from_slice(&adrs.0);
            buf.extend_from_slice(m1);
            shake256(&buf, p.n)
        } else {
            let mut h = Sha256::new();
            h.update(pk_seed);
            h.update(&[0u8; 64][..64 - p.n]);
            h.update(adrs.compressed());
            h.update(m1);
            h.finalize()[..p.n].to_vec()
        }
    }

    fn tweak_tl(p: SlhDsaParams, pk_seed: &[u8], adrs: &Adrs, m: &[u8]) -> Vec<u8> {
        if p.is_shake {
            let mut buf = Vec::with_capacity(pk_seed.len() + 32 + m.len());
            buf.extend_from_slice(pk_seed);
            buf.extend_from_slice(&adrs.0);
            buf.extend_from_slice(m);
            shake256(&buf, p.n)
        } else if p.n == 16 {
            let mut h = Sha256::new();
            h.update(pk_seed);
            h.update([0u8; 48]);
            h.update(adrs.compressed());
            h.update(m);
            h.finalize()[..p.n].to_vec()
        } else {
            let mut h = Sha512::new();
            h.update(pk_seed);
            h.update(&[0u8; 128][..128 - p.n]);
            h.update(adrs.compressed());
            h.update(m);
            h.finalize()[..p.n].to_vec()
        }
    }

    /// FIPS 205 Algorithm 4: base_2^b(X, b, out_len)
    fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
        let mut out = Vec::with_capacity(out_len);
        let mut inp = 0usize;
        let mut bits = 0usize;
        let mut total: u64 = 0;
        let mask: u64 = (1u64 << b) - 1;
        for _ in 0..out_len {
            while bits < b {
                total = (total << 8) | (x[inp] as u64);
                inp += 1;
                bits += 8;
            }
            bits -= b;
            out.push(((total >> bits) & mask) as u32);
        }
        out
    }

    fn wots_chain(p: SlhDsaParams, x: &[u8], start: u32, steps: u32, pk_seed: &[u8], adrs: &mut Adrs) -> Vec<u8> {
        let mut tmp = x.to_vec();
        for j in start..start + steps {
            adrs.set_hash_address(j);
            tmp = tweak_f(p, pk_seed, adrs, &tmp);
        }
        tmp
    }

    /// FIPS 205 Algorithm 8: wots_pkFromSig
    fn wots_pk_from_sig(p: SlhDsaParams, sig: &[u8], msg: &[u8], pk_seed: &[u8], adrs: &mut Adrs) -> Vec<u8> {
        let len1 = 2 * p.n;
        let mut digits = base_2b(msg, 4, len1);
        let mut csum: u32 = 0;
        for &d in &digits {
            csum += 15 - d;
        }
        // len2 = 3, lg_w = 4 -> 12-bit checksum in big-endian nibbles
        digits.push((csum >> 8) & 0xF);
        digits.push((csum >> 4) & 0xF);
        digits.push(csum & 0xF);

        let wots_len = p.wots_len();
        let mut tmp = Vec::with_capacity(wots_len * p.n);
        for (i, &digit) in digits.iter().enumerate() {
            adrs.set_chain_address(i as u32);
            let chain_out = wots_chain(p, &sig[i * p.n..(i + 1) * p.n], digit, 15 - digit, pk_seed, adrs);
            tmp.extend_from_slice(&chain_out);
        }
        let mut pk_adrs = *adrs;
        pk_adrs.set_type_and_clear(ADRS_WOTS_PK);
        pk_adrs.set_key_pair_address(adrs.key_pair_address());
        tweak_tl(p, pk_seed, &pk_adrs, &tmp)
    }

    /// FIPS 205 Algorithm 17: fors_pkFromSig
    fn fors_pk_from_sig(p: SlhDsaParams, sig_fors: &[u8], md: &[u8], pk_seed: &[u8], adrs: &mut Adrs) -> Vec<u8> {
        let indices = base_2b(md, p.a, p.k);
        let tree_sig_bytes = (p.a + 1) * p.n;
        let mut roots = Vec::with_capacity(p.k * p.n);
        for (i, &idx) in indices.iter().enumerate() {
            let chunk = &sig_fors[i * tree_sig_bytes..(i + 1) * tree_sig_bytes];
            let sk = &chunk[..p.n];
            adrs.set_tree_height(0);
            adrs.set_tree_index(((i as u32) << p.a) + idx);
            let mut node = tweak_f(p, pk_seed, adrs, sk);
            for j in 0..p.a {
                let auth_j = &chunk[(j + 1) * p.n..(j + 2) * p.n];
                adrs.set_tree_height((j + 1) as u32);
                let mut pair = Vec::with_capacity(2 * p.n);
                if ((idx >> j) & 1) == 0 {
                    adrs.set_tree_index(adrs.tree_index() >> 1);
                    pair.extend_from_slice(&node);
                    pair.extend_from_slice(auth_j);
                } else {
                    adrs.set_tree_index((adrs.tree_index().saturating_sub(1)) >> 1);
                    pair.extend_from_slice(auth_j);
                    pair.extend_from_slice(&node);
                }
                node = tweak_tl(p, pk_seed, adrs, &pair);
            }
            roots.extend_from_slice(&node);
        }
        let mut pk_adrs = *adrs;
        pk_adrs.set_type_and_clear(ADRS_FORS_ROOTS);
        pk_adrs.set_key_pair_address(adrs.key_pair_address());
        tweak_tl(p, pk_seed, &pk_adrs, &roots)
    }

    /// FIPS 205 Algorithm 11 & 13: xmss_pkFromSig & ht_verify
    fn ht_verify(
        p: SlhDsaParams,
        msg: &[u8],
        sig_ht: &[u8],
        pk_seed: &[u8],
        mut idx_tree: u64,
        mut idx_leaf: u32,
        pk_root: &[u8],
    ) -> bool {
        let mut adrs = Adrs::new();
        let wots_sig_bytes = p.wots_len() * p.n;
        let xmss_sig_bytes = (p.wots_len() + p.hp) * p.n;
        let mut node = msg.to_vec();

        for j in 0..p.d {
            let xmss_sig = &sig_ht[j * xmss_sig_bytes..(j + 1) * xmss_sig_bytes];
            let sig_wots = &xmss_sig[..wots_sig_bytes];
            let auth = &xmss_sig[wots_sig_bytes..];

            adrs.set_layer_address(j as u32);
            adrs.set_tree_address(idx_tree);
            adrs.set_type_and_clear(ADRS_WOTS_HASH);
            adrs.set_key_pair_address(idx_leaf);
            node = wots_pk_from_sig(p, sig_wots, &node, pk_seed, &mut adrs);

            adrs.set_type_and_clear(ADRS_TREE);
            adrs.set_tree_index(idx_leaf);
            for k in 0..p.hp {
                let auth_k = &auth[k * p.n..(k + 1) * p.n];
                adrs.set_tree_height((k + 1) as u32);
                let mut pair = Vec::with_capacity(2 * p.n);
                if ((idx_leaf >> k) & 1) == 0 {
                    adrs.set_tree_index(adrs.tree_index() >> 1);
                    pair.extend_from_slice(&node);
                    pair.extend_from_slice(auth_k);
                } else {
                    adrs.set_tree_index((adrs.tree_index().saturating_sub(1)) >> 1);
                    pair.extend_from_slice(auth_k);
                    pair.extend_from_slice(&node);
                }
                node = tweak_tl(p, pk_seed, &adrs, &pair);
            }

            let leaf_mask = (1u64 << p.hp) - 1;
            idx_leaf = (idx_tree & leaf_mask) as u32;
            idx_tree >>= p.hp;
        }

        let mut diff = 0u8;
        for i in 0..p.n {
            diff |= node[i] ^ pk_root[i];
        }
        diff == 0
    }

    fn be_bytes_to_u64(bytes: &[u8]) -> u64 {
        let mut v = 0u64;
        for &b in bytes {
            v = (v << 8) | (b as u64);
        }
        v
    }

    /// FIPS 205 Algorithm 20: slh_verify_internal(M', SIG, PK)
    pub fn verify_internal(p: SlhDsaParams, pk: &[u8], m_prime: &[u8], sig: &[u8]) -> Result<bool, String> {
        if pk.len() != p.pk_len() {
            return Err(format!("{} pk length mismatch: expected {}, got {}", p.name, p.pk_len(), pk.len()));
        }
        if sig.len() != p.sig_len {
            return Err(format!("{} sig length mismatch: expected {}, got {}", p.name, p.sig_len, sig.len()));
        }

        let pk_seed = &pk[..p.n];
        let pk_root = &pk[p.n..2 * p.n];
        let r = &sig[..p.n];
        let fors_bytes = p.k * (1 + p.a) * p.n;
        let sig_fors = &sig[p.n..p.n + fors_bytes];
        let sig_ht = &sig[p.n + fors_bytes..];

        let digest = h_msg(p, r, pk_seed, pk_root, m_prime);
        let md_len = (p.k * p.a).div_ceil(8);
        let tree_bits = p.h - p.hp;
        let tree_len = tree_bits.div_ceil(8);
        let leaf_len = p.hp.div_ceil(8);

        let md = &digest[..md_len];
        let tree_mask = if tree_bits >= 64 { u64::MAX } else { (1u64 << tree_bits) - 1 };
        let idx_tree = be_bytes_to_u64(&digest[md_len..md_len + tree_len]) & tree_mask;
        let idx_leaf = (be_bytes_to_u64(&digest[md_len + tree_len..md_len + tree_len + leaf_len]) as u32)
            & ((1u32 << p.hp) - 1);

        let mut adrs = Adrs::new();
        adrs.set_tree_address(idx_tree);
        adrs.set_type_and_clear(ADRS_FORS_TREE);
        adrs.set_key_pair_address(idx_leaf);

        let pk_fors = fors_pk_from_sig(p, sig_fors, md, pk_seed, &mut adrs);
        Ok(ht_verify(p, &pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root))
    }

    /// FIPS 205 Algorithm 24: External slh_verify(M, SIG, ctx, PK) (Pure SLH-DSA, domain separator 0x00)
    pub fn verify(p: SlhDsaParams, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<bool, String> {
        if ctx.len() > 255 {
            return Err("FIPS 205 context string exceeds 255 bytes".to_string());
        }
        let mut m_prime = Vec::with_capacity(2 + ctx.len() + msg.len());
        m_prime.push(0x00);
        m_prime.push(ctx.len() as u8);
        m_prime.extend_from_slice(ctx);
        m_prime.extend_from_slice(msg);
        verify_internal(p, pk, &m_prime, sig)
    }
}

