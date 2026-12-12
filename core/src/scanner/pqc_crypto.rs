//! Pure-Rust, `#![forbid(unsafe_code)]` NIST FIPS 202 (Keccak / SHA3 / SHAKE)
//! and NIST FIPS 203 (ML-KEM NTT, K-PKE, ML-KEM-768 KeyGen / Encaps / Decaps & Key Modulus Checks).
//!
//! Provides real cryptographic primitive execution for ACVP KAT self-verification,
//! ACVP test-vector mathematical validation, and constant-time timing benchmarks
//! without any external C bindings or uncached third-party crates.

pub const MLKEM_Q: i32 = 3329;

// ============================================================================
// NIST FIPS 202: Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808A, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808B, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008A, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000A,
    0x0000_0000_8000_808B, 0x8000_0000_0000_008B, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800A, 0x8000_0000_8000_000A,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

pub fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        // Rho and Pi
        let mut cur = state[1];
        let mut x = 1usize;
        let mut y = 0usize;
        for t in 0..24u32 {
            let rot = (((t + 1) * (t + 2)) / 2) % 64;
            let next_x = y;
            let next_y = (2 * x + 3 * y) % 5;
            let idx = next_x + 5 * next_y;
            let tmp = state[idx];
            state[idx] = cur.rotate_left(rot);
            cur = tmp;
            x = next_x;
            y = next_y;
        }

        // Chi
        for y in 0..5 {
            let row = 5 * y;
            let t = [state[row], state[row + 1], state[row + 2], state[row + 3], state[row + 4]];
            for x in 0..5 {
                state[row + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }

        // Iota
        state[0] ^= rc;
    }
}

fn keccak_sponge(rate_bytes: usize, domain_sep: u8, input: &[u8], out_len: usize) -> Vec<u8> {
    let mut state = [0u64; 25];
    let mut block = [0u8; 168]; // max rate = SHAKE128 (168 bytes)

    let mut offset = 0usize;
    while offset + rate_bytes <= input.len() {
        for (i, chunk) in input[offset..offset + rate_bytes].as_chunks::<8>().0.iter().enumerate() {
            state[i] ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600(&mut state);
        offset += rate_bytes;
    }

    let rem = input.len() - offset;
    block[..rate_bytes].fill(0);
    block[..rem].copy_from_slice(&input[offset..]);
    block[rem] ^= domain_sep;
    block[rate_bytes - 1] ^= 0x80;
    for (i, chunk) in block[..rate_bytes].as_chunks::<8>().0.iter().enumerate() {
        state[i] ^= u64::from_le_bytes(*chunk);
    }
    keccak_f1600(&mut state);

    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        for word in state.iter().take(rate_bytes / 8) {
            let bytes = word.to_le_bytes();
            let take = (out_len - out.len()).min(8);
            out.extend_from_slice(&bytes[..take]);
            if out.len() == out_len {
                break;
            }
        }
        if out.len() < out_len {
            keccak_f1600(&mut state);
        }
    }
    out
}

pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    let v = keccak_sponge(136, 0x06, input, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    let v = keccak_sponge(72, 0x06, input, 64);
    let mut out = [0u8; 64];
    out.copy_from_slice(&v);
    out
}

pub fn shake128(input: &[u8], out_len: usize) -> Vec<u8> {
    keccak_sponge(168, 0x1F, input, out_len)
}

pub fn shake256(input: &[u8], out_len: usize) -> Vec<u8> {
    keccak_sponge(136, 0x1F, input, out_len)
}

/// Streaming XOF for SampleNTT (FIPS 203 Algorithm 7)
pub struct Shake128Xof {
    state: [u64; 25],
    pos: usize,
}

impl Shake128Xof {
    pub fn new(seed: &[u8]) -> Self {
        let mut state = [0u64; 25];
        let rate = 168usize;
        let mut offset = 0usize;
        while offset + rate <= seed.len() {
            for (i, chunk) in seed[offset..offset + rate].as_chunks::<8>().0.iter().enumerate() {
                state[i] ^= u64::from_le_bytes(*chunk);
            }
            keccak_f1600(&mut state);
            offset += rate;
        }
        let mut block = [0u8; 168];
        let rem = seed.len() - offset;
        block[..rem].copy_from_slice(&seed[offset..]);
        block[rem] ^= 0x1F;
        block[rate - 1] ^= 0x80;
        for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            state[i] ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600(&mut state);
        Self { state, pos: 0 }
    }

    pub fn next_byte(&mut self) -> u8 {
        if self.pos >= 168 {
            keccak_f1600(&mut self.state);
            self.pos = 0;
        }
        let word = self.state[self.pos / 8];
        let b = ((word >> ((self.pos % 8) * 8)) & 0xFF) as u8;
        self.pos += 1;
        b
    }
}

/// Streaming NIST FIPS 202 SHAKE256 XOF (rate = 136 bytes)
pub struct Shake256Xof {
    state: [u64; 25],
    pos: usize,
}

impl Shake256Xof {
    pub fn new(seed: &[u8]) -> Self {
        let mut state = [0u64; 25];
        let rate = 136usize;
        let mut offset = 0usize;
        while offset + rate <= seed.len() {
            for (i, chunk) in seed[offset..offset + rate].as_chunks::<8>().0.iter().enumerate() {
                state[i] ^= u64::from_le_bytes(*chunk);
            }
            keccak_f1600(&mut state);
            offset += rate;
        }
        let mut block = [0u8; 136];
        let rem = seed.len() - offset;
        block[..rem].copy_from_slice(&seed[offset..]);
        block[rem] ^= 0x1F;
        block[rate - 1] ^= 0x80;
        for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            state[i] ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600(&mut state);
        Self { state, pos: 0 }
    }

    pub fn next_byte(&mut self) -> u8 {
        if self.pos >= 136 {
            keccak_f1600(&mut self.state);
            self.pos = 0;
        }
        let word = self.state[self.pos / 8];
        let b = ((word >> ((self.pos % 8) * 8)) & 0xFF) as u8;
        self.pos += 1;
        b
    }
}

// ============================================================================
// NIST FIPS 203: ML-KEM Arithmetic, NTT, K-PKE & ML-KEM-768
// ============================================================================

#[inline]
pub fn barrett_reduce_q(a: i32) -> i16 {
    // Constant-time, division-free Barrett reduction mod q = 3329 for all i32 inputs.
    // BARRETT_V = round(2^36 / 3329) = 20_642_679 bounds r in [-508, 3836] for every a: i32,
    // which two branchless conditional adjustments reduce canonically into [0, 3328].
    const BARRETT_V: i64 = 20_642_679;
    let q_hat = ((a as i64) * BARRETT_V) >> 36;
    let mut r = (a as i64) - q_hat * (MLKEM_Q as i64);
    let neg_mask = r >> 63;
    r += (MLKEM_Q as i64) & neg_mask;
    let diff = r - (MLKEM_Q as i64);
    let under_mask = diff >> 63;
    r = diff + ((MLKEM_Q as i64) & under_mask);
    r as i16
}

fn pow_mod_q(mut base: i32, mut exp: usize) -> i32 {
    let mut acc = 1i32;
    base = barrett_reduce_q(base) as i32;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = barrett_reduce_q(acc * base) as i32;
        }
        base = barrett_reduce_q(base * base) as i32;
        exp >>= 1;
    }
    acc
}

fn bitrev7(v: usize) -> usize {
    ((v & 0x01) << 6)
        | ((v & 0x02) << 4)
        | ((v & 0x04) << 2)
        | (v & 0x08)
        | ((v & 0x10) >> 2)
        | ((v & 0x20) >> 4)
        | ((v & 0x40) >> 6)
}

/// FIPS 203 Algorithm 9: Forward NTT (standard domain)
pub fn ntt(f: &[i16; 256]) -> [i16; 256] {
    let mut r = *f;
    let mut k = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = pow_mod_q(17, bitrev7(k));
            k += 1;
            for j in start..start + len {
                let t = barrett_reduce_q(zeta * r[j + len] as i32) as i32;
                r[j + len] = barrett_reduce_q(r[j] as i32 - t);
                r[j] = barrett_reduce_q(r[j] as i32 + t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
    r
}

/// FIPS 203 Algorithm 10: Inverse NTT (standard domain, factor 3303 = 128^-1 mod 3329)
pub fn inv_ntt(f_hat: &[i16; 256]) -> [i16; 256] {
    let mut r = *f_hat;
    let mut k = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < 256 {
            let zeta = pow_mod_q(17, bitrev7(k));
            k = k.saturating_sub(1);
            for j in start..start + len {
                let t = r[j] as i32;
                r[j] = barrett_reduce_q(t + r[j + len] as i32);
                let diff = barrett_reduce_q(r[j + len] as i32 - t) as i32;
                r[j + len] = barrett_reduce_q(zeta * diff);
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in &mut r {
        *c = barrett_reduce_q((*c as i32) * 3303);
    }
    r
}

/// FIPS 203 Algorithm 11 & 12: Multiplication of two polynomials in NTT domain
pub fn multiply_ntts(f: &[i16; 256], g: &[i16; 256]) -> [i16; 256] {
    let mut h = [0i16; 256];
    for i in 0..128 {
        let gamma = pow_mod_q(17, 2 * bitrev7(i) + 1);
        let a0 = f[2 * i] as i32;
        let a1 = f[2 * i + 1] as i32;
        let b0 = g[2 * i] as i32;
        let b1 = g[2 * i + 1] as i32;
        let a1_b1 = barrett_reduce_q(a1 * b1) as i32;
        h[2 * i] = barrett_reduce_q(a0 * b0 + a1_b1 * gamma);
        h[2 * i + 1] = barrett_reduce_q(a0 * b1 + a1 * b0);
    }
    h
}

pub fn poly_add(a: &[i16; 256], b: &[i16; 256]) -> [i16; 256] {
    let mut out = [0i16; 256];
    for i in 0..256 {
        out[i] = barrett_reduce_q(a[i] as i32 + b[i] as i32);
    }
    out
}

pub fn poly_sub(a: &[i16; 256], b: &[i16; 256]) -> [i16; 256] {
    let mut out = [0i16; 256];
    for i in 0..256 {
        out[i] = barrett_reduce_q(a[i] as i32 - b[i] as i32);
    }
    out
}

/// Validates FIPS 203 12-bit packed public encapsulation key polynomial coefficients (< q = 3329)
pub fn validate_mlkem_ek_modulus(ek: &[u8], k: usize) -> Result<(), String> {
    let expected_t_bytes = 384 * k;
    if ek.len() != expected_t_bytes + 32 {
        return Err(format!("Invalid ML-KEM encapsulation key length: expected {}, got {}", expected_t_bytes + 32, ek.len()));
    }
    for (idx, chunk) in ek[..expected_t_bytes].as_chunks::<3>().0.iter().enumerate() {
        let d0 = (chunk[0] as u16) | (((chunk[1] & 0x0F) as u16) << 8);
        let d1 = ((chunk[1] >> 4) as u16) | ((chunk[2] as u16) << 4);
        if d0 >= MLKEM_Q as u16 || d1 >= MLKEM_Q as u16 {
            return Err(format!(
                "FIPS 203 Section 7.2 ek modulus check failed at pair {}: coeffs ({}, {}) must be < {}",
                idx, d0, d1, MLKEM_Q
            ));
        }
    }
    Ok(())
}

pub fn byte_encode_12(f: &[i16; 256]) -> [u8; 384] {
    let mut out = [0u8; 384];
    for i in 0..128 {
        let c0 = barrett_reduce_q(f[2 * i] as i32) as u16;
        let c1 = barrett_reduce_q(f[2 * i + 1] as i32) as u16;
        out[3 * i] = (c0 & 0xFF) as u8;
        out[3 * i + 1] = (((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4)) as u8;
        out[3 * i + 2] = ((c1 >> 4) & 0xFF) as u8;
    }
    out
}

pub fn byte_decode_12_checked(b: &[u8]) -> Result<[i16; 256], String> {
    if b.len() != 384 {
        return Err(format!("Expected 384 bytes for ByteDecode_12, got {}", b.len()));
    }
    let mut f = [0i16; 256];
    for i in 0..128 {
        let d0 = (b[3 * i] as i32) | (((b[3 * i + 1] & 0x0F) as i32) << 8);
        let d1 = ((b[3 * i + 1] >> 4) as i32) | ((b[3 * i + 2] as i32) << 4);
        if d0 >= MLKEM_Q || d1 >= MLKEM_Q {
            return Err(format!("FIPS 203 modulus check failed: coeff >= {}", MLKEM_Q));
        }
        f[2 * i] = d0 as i16;
        f[2 * i + 1] = d1 as i16;
    }
    Ok(f)
}

fn encode_bits(vals: &[u32; 256], d: usize) -> Vec<u8> {
    let total_bytes = 32 * d;
    let mut out = vec![0u8; total_bytes];
    let mut bit_idx = 0usize;
    for &v in vals {
        for j in 0..d {
            if ((v >> j) & 1) == 1 {
                out[bit_idx / 8] |= 1u8 << (bit_idx % 8);
            }
            bit_idx += 1;
        }
    }
    out
}

fn decode_bits(bytes: &[u8], d: usize) -> [u32; 256] {
    let mut vals = [0u32; 256];
    let mut bit_idx = 0usize;
    for v in &mut vals {
        let mut acc = 0u32;
        for j in 0..d {
            let b = bytes.get(bit_idx / 8).copied().unwrap_or(0);
            if ((b >> (bit_idx % 8)) & 1) == 1 {
                acc |= 1u32 << j;
            }
            bit_idx += 1;
        }
        *v = acc;
    }
    vals
}

/// Constant-time, division-free FIPS 203 Compress_d(x) (avoids KyberSlash timing leaks).
/// Exact for all x in [0, 3328] and d in 1..=11 via M = ceil(2^35 / 3329) = 10_321_340.
#[inline]
pub fn compress_d(x: i16, d: u32) -> u32 {
    debug_assert!((1..=12).contains(&d), "FIPS 203 Compress_d requires d in 1..=12");
    let d_clamped = d.clamp(1, 12);
    const COMPRESS_MUL: u64 = 10_321_340; // ceil(2^35 / 3329)
    let x_u = barrett_reduce_q(x as i32) as u64;
    let num = (x_u << d_clamped) + 1664;
    let mask = (1u64 << d_clamped) - 1;
    (((num * COMPRESS_MUL) >> 35) & mask) as u32
}

#[inline]
fn decompress_d(y: u32, d: u32) -> i16 {
    let num = (y as u64) * (MLKEM_Q as u64) + (1u64 << (d - 1));
    (num >> d) as i16
}

fn sample_ntt(rho: &[u8; 32], i_idx: u8, j_idx: u8) -> [i16; 256] {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = i_idx;
    seed[33] = j_idx;
    let mut xof = Shake128Xof::new(&seed);
    let mut a = [0i16; 256];
    let mut cnt = 0usize;
    while cnt < 256 {
        let b0 = xof.next_byte();
        let b1 = xof.next_byte();
        let b2 = xof.next_byte();
        let d1 = (b0 as i32) + 256 * ((b1 & 0x0F) as i32);
        let d2 = ((b1 >> 4) as i32) + 16 * (b2 as i32);
        if d1 < MLKEM_Q {
            a[cnt] = d1 as i16;
            cnt += 1;
        }
        if d2 < MLKEM_Q && cnt < 256 {
            a[cnt] = d2 as i16;
            cnt += 1;
        }
    }
    a
}

fn prf_cbd(sigma: &[u8; 32], n: u8, eta: usize) -> [i16; 256] {
    let mut seed = [0u8; 33];
    seed[..32].copy_from_slice(sigma);
    seed[32] = n;
    let bytes = shake256(&seed, 64 * eta);
    let mut f = [0i16; 256];
    for i in 0..256 {
        let mut x = 0i32;
        let mut y = 0i32;
        for j in 0..eta {
            let bit_idx_a = 2 * i * eta + j;
            let bit_idx_b = 2 * i * eta + eta + j;
            let bit_a = (bytes[bit_idx_a / 8] >> (bit_idx_a % 8)) & 1;
            let bit_b = (bytes[bit_idx_b / 8] >> (bit_idx_b % 8)) & 1;
            x += bit_a as i32;
            y += bit_b as i32;
        }
        f[i] = barrett_reduce_q(x - y);
    }
    f
}

/// Parameterized NIST FIPS 203 ML-KEM engine supporting all three official parameter sets:
/// ML-KEM-512 (`k=2, eta1=3, eta2=2, du=10, dv=4`),
/// ML-KEM-768 (`k=3, eta1=2, eta2=2, du=10, dv=4`), and
/// ML-KEM-1024 (`k=4, eta1=2, eta2=2, du=11, dv=5`).
pub mod mlkem {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MlKemParams {
        pub name: &'static str,
        pub k: usize,
        pub eta1: usize,
        pub eta2: usize,
        pub du: u32,
        pub dv: u32,
        pub ek_len: usize,
        pub dk_len: usize,
        pub ct_len: usize,
    }

    pub const ML_KEM_512: MlKemParams = MlKemParams {
        name: "ML-KEM-512",
        k: 2,
        eta1: 3,
        eta2: 2,
        du: 10,
        dv: 4,
        ek_len: 800,
        dk_len: 1632,
        ct_len: 768,
    };

    pub const ML_KEM_768: MlKemParams = MlKemParams {
        name: "ML-KEM-768",
        k: 3,
        eta1: 2,
        eta2: 2,
        du: 10,
        dv: 4,
        ek_len: 1184,
        dk_len: 2400,
        ct_len: 1088,
    };

    pub const ML_KEM_1024: MlKemParams = MlKemParams {
        name: "ML-KEM-1024",
        k: 4,
        eta1: 2,
        eta2: 2,
        du: 11,
        dv: 5,
        ek_len: 1568,
        dk_len: 3168,
        ct_len: 1568,
    };

    pub fn params_from_name(name: &str) -> Option<MlKemParams> {
        let up = name.to_ascii_uppercase();
        if up.contains("1024") {
            Some(ML_KEM_1024)
        } else if up.contains("768") {
            Some(ML_KEM_768)
        } else if up.contains("512") {
            Some(ML_KEM_512)
        } else {
            None
        }
    }

    fn kpke_keygen(p: MlKemParams, d: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let mut g_in = [0u8; 33];
        g_in[..32].copy_from_slice(d);
        g_in[32] = p.k as u8;
        let g = sha3_512(&g_in);
        let mut rho = [0u8; 32];
        let mut sigma = [0u8; 32];
        rho.copy_from_slice(&g[..32]);
        sigma.copy_from_slice(&g[32..64]);

        let mut a_hat = vec![vec![[0i16; 256]; p.k]; p.k];
        for i in 0..p.k {
            for j in 0..p.k {
                a_hat[i][j] = sample_ntt(&rho, j as u8, i as u8);
            }
        }

        let mut s_hat = vec![[0i16; 256]; p.k];
        let mut e_hat = vec![[0i16; 256]; p.k];
        for i in 0..p.k {
            s_hat[i] = ntt(&prf_cbd(&sigma, i as u8, p.eta1));
            e_hat[i] = ntt(&prf_cbd(&sigma, (p.k + i) as u8, p.eta1));
        }

        let mut t_hat = vec![[0i16; 256]; p.k];
        for i in 0..p.k {
            let mut acc = e_hat[i];
            for j in 0..p.k {
                let prod = multiply_ntts(&a_hat[i][j], &s_hat[j]);
                acc = poly_add(&acc, &prod);
            }
            t_hat[i] = acc;
        }

        let mut ek_pke = vec![0u8; p.ek_len];
        let mut dk_pke = vec![0u8; 384 * p.k];
        for i in 0..p.k {
            ek_pke[i * 384..(i + 1) * 384].copy_from_slice(&byte_encode_12(&t_hat[i]));
            dk_pke[i * 384..(i + 1) * 384].copy_from_slice(&byte_encode_12(&s_hat[i]));
        }
        ek_pke[384 * p.k..].copy_from_slice(&rho);
        (ek_pke, dk_pke)
    }

    fn kpke_encrypt(p: MlKemParams, ek_pke: &[u8], m: &[u8; 32], r: &[u8; 32]) -> Result<Vec<u8>, String> {
        if ek_pke.len() != p.ek_len {
            return Err(format!("{} ek length mismatch: expected {}, got {}", p.name, p.ek_len, ek_pke.len()));
        }
        let mut t_hat = vec![[0i16; 256]; p.k];
        for i in 0..p.k {
            t_hat[i] = byte_decode_12_checked(&ek_pke[i * 384..(i + 1) * 384])?;
        }
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&ek_pke[384 * p.k..]);

        let mut r_hat = vec![[0i16; 256]; p.k];
        let mut e1 = vec![[0i16; 256]; p.k];
        for i in 0..p.k {
            r_hat[i] = ntt(&prf_cbd(r, i as u8, p.eta1));
            e1[i] = prf_cbd(r, (p.k + i) as u8, p.eta2);
        }
        let e2 = prf_cbd(r, (2 * p.k) as u8, p.eta2);

        let mut u = vec![[0i16; 256]; p.k];
        for i in 0..p.k {
            let mut acc = [0i16; 256];
            for j in 0..p.k {
                let a_ji = sample_ntt(&rho, i as u8, j as u8);
                acc = poly_add(&acc, &multiply_ntts(&a_ji, &r_hat[j]));
            }
            u[i] = poly_add(&inv_ntt(&acc), &e1[i]);
        }

        let mut tr_acc = [0i16; 256];
        for j in 0..p.k {
            tr_acc = poly_add(&tr_acc, &multiply_ntts(&t_hat[j], &r_hat[j]));
        }
        let m_bits = decode_bits(m, 1);
        let mut mu = [0i16; 256];
        for i in 0..256 {
            mu[i] = decompress_d(m_bits[i], 1);
        }
        let v = poly_add(&poly_add(&inv_ntt(&tr_acc), &e2), &mu);

        let c1_poly_bytes = 32 * (p.du as usize);
        let c2_bytes = 32 * (p.dv as usize);
        let mut ct = vec![0u8; p.ct_len];
        for i in 0..p.k {
            let mut u_comp = [0u32; 256];
            for c in 0..256 {
                u_comp[c] = compress_d(u[i][c], p.du);
            }
            let enc = encode_bits(&u_comp, p.du as usize);
            ct[i * c1_poly_bytes..(i + 1) * c1_poly_bytes].copy_from_slice(&enc);
        }
        let mut v_comp = [0u32; 256];
        for c in 0..256 {
            v_comp[c] = compress_d(v[c], p.dv);
        }
        let c1_total = p.k * c1_poly_bytes;
        ct[c1_total..c1_total + c2_bytes].copy_from_slice(&encode_bits(&v_comp, p.dv as usize));
        Ok(ct)
    }

    fn kpke_decrypt(p: MlKemParams, dk_pke: &[u8], ct: &[u8]) -> Result<[u8; 32], String> {
        let c1_poly_bytes = 32 * (p.du as usize);
        let c1_total = p.k * c1_poly_bytes;
        let mut u = vec![[0i16; 256]; p.k];
        for i in 0..p.k {
            let dec = decode_bits(&ct[i * c1_poly_bytes..(i + 1) * c1_poly_bytes], p.du as usize);
            for c in 0..256 {
                u[i][c] = decompress_d(dec[c], p.du);
            }
        }
        let v_dec = decode_bits(&ct[c1_total..p.ct_len], p.dv as usize);
        let mut v = [0i16; 256];
        for c in 0..256 {
            v[c] = decompress_d(v_dec[c], p.dv);
        }

        let mut acc = [0i16; 256];
        for i in 0..p.k {
            let s_hat_i = byte_decode_12_checked(&dk_pke[i * 384..(i + 1) * 384])?;
            let u_hat_i = ntt(&u[i]);
            acc = poly_add(&acc, &multiply_ntts(&s_hat_i, &u_hat_i));
        }
        let w = poly_sub(&v, &inv_ntt(&acc));
        let mut m_comp = [0u32; 256];
        for c in 0..256 {
            m_comp[c] = compress_d(w[c], 1);
        }
        let m_bytes = encode_bits(&m_comp, 1);
        let mut out = [0u8; 32];
        out.copy_from_slice(&m_bytes[..32]);
        Ok(out)
    }

    /// FIPS 203 Algorithm 16: ML-KEM.KeyGen_internal(d, z) for any FIPS 203 parameter set
    pub fn keygen_internal(p: MlKemParams, d: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let (ek, dk_pke) = kpke_keygen(p, d);
        let h_ek = sha3_256(&ek);
        let dk_pke_len = 384 * p.k;
        let mut dk = vec![0u8; p.dk_len];
        dk[..dk_pke_len].copy_from_slice(&dk_pke);
        dk[dk_pke_len..dk_pke_len + p.ek_len].copy_from_slice(&ek);
        dk[dk_pke_len + p.ek_len..dk_pke_len + p.ek_len + 32].copy_from_slice(&h_ek);
        dk[dk_pke_len + p.ek_len + 32..].copy_from_slice(z);
        (ek, dk)
    }

    /// FIPS 203 Algorithm 17: ML-KEM.Encaps_internal(ek, m) for any FIPS 203 parameter set
    pub fn encaps_internal(p: MlKemParams, ek: &[u8], m: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32]), String> {
        validate_mlkem_ek_modulus(ek, p.k)?;
        let h_ek = sha3_256(ek);
        let mut g_in = [0u8; 64];
        g_in[..32].copy_from_slice(m);
        g_in[32..64].copy_from_slice(&h_ek);
        let kr = sha3_512(&g_in);
        let mut k_ss = [0u8; 32];
        let mut r = [0u8; 32];
        k_ss.copy_from_slice(&kr[..32]);
        r.copy_from_slice(&kr[32..64]);
        let ct = kpke_encrypt(p, ek, m, &r)?;
        Ok((ct, k_ss))
    }

    /// FIPS 203 Algorithm 18: ML-KEM.Decaps_internal(dk, ct) with Section 7.3 validation
    /// and constant-time implicit rejection for any FIPS 203 parameter set.
    pub fn decaps_internal(p: MlKemParams, dk: &[u8], ct: &[u8]) -> Result<[u8; 32], String> {
        if dk.len() != p.dk_len {
            return Err(format!("{} dk length mismatch: expected {}, got {}", p.name, p.dk_len, dk.len()));
        }
        if ct.len() != p.ct_len {
            return Err(format!("{} ct length mismatch: expected {}, got {}", p.name, p.ct_len, ct.len()));
        }
        let dk_pke_len = 384 * p.k;
        let dk_pke = &dk[..dk_pke_len];
        let ek_pke = &dk[dk_pke_len..dk_pke_len + p.ek_len];
        let h_ek = &dk[dk_pke_len + p.ek_len..dk_pke_len + p.ek_len + 32];
        let z = &dk[dk_pke_len + p.ek_len + 32..];

        validate_mlkem_ek_modulus(ek_pke, p.k)?;
        let expected_h = sha3_256(ek_pke);
        let mut h_diff = 0u8;
        for i in 0..32 {
            h_diff |= expected_h[i] ^ h_ek[i];
        }
        if h_diff != 0 {
            return Err(format!("{} FIPS 203 Section 7.3 decapsulation key hash check failed: SHA3-256(ek) != h", p.name));
        }

        let m_prime = kpke_decrypt(p, dk_pke, ct)?;
        let mut g_in = [0u8; 64];
        g_in[..32].copy_from_slice(&m_prime);
        g_in[32..64].copy_from_slice(h_ek);
        let kr = sha3_512(&g_in);
        let mut r_prime = [0u8; 32];
        r_prime.copy_from_slice(&kr[32..64]);

        let c_prime = kpke_encrypt(p, ek_pke, &m_prime, &r_prime)?;

        let mut j_in = Vec::with_capacity(32 + p.ct_len);
        j_in.extend_from_slice(z);
        j_in.extend_from_slice(ct);
        let k_bar = shake256(&j_in, 32);

        let mut diff = 0u8;
        for i in 0..p.ct_len {
            diff |= ct[i] ^ c_prime[i];
        }
        let mask = (((diff as u16) | ((diff as u16).wrapping_neg())) >> 8) as u8;

        let mut ss = [0u8; 32];
        for i in 0..32 {
            ss[i] = (kr[i] & !mask) | (k_bar[i] & mask);
        }
        Ok(ss)
    }
}

/// Typed NIST FIPS 203 ML-KEM-512 (`k=2, eta1=3, eta2=2, du=10, dv=4`)
pub mod mlkem512 {
    use super::mlkem::{self, ML_KEM_512};

    pub const K: usize = 2;
    pub const EK_LEN: usize = 800;
    pub const DK_LEN: usize = 1632;
    pub const CT_LEN: usize = 768;

    pub fn keygen_internal(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_LEN], [u8; DK_LEN]) {
        let (ek_v, dk_v) = mlkem::keygen_internal(ML_KEM_512, d, z);
        let mut ek = [0u8; EK_LEN];
        let mut dk = [0u8; DK_LEN];
        ek.copy_from_slice(&ek_v);
        dk.copy_from_slice(&dk_v);
        (ek, dk)
    }

    pub fn encaps_internal(ek: &[u8; EK_LEN], m: &[u8; 32]) -> Result<([u8; CT_LEN], [u8; 32]), String> {
        let (ct_v, ss) = mlkem::encaps_internal(ML_KEM_512, ek, m)?;
        let mut ct = [0u8; CT_LEN];
        ct.copy_from_slice(&ct_v);
        Ok((ct, ss))
    }

    pub fn decaps_internal(dk: &[u8; DK_LEN], ct: &[u8; CT_LEN]) -> Result<[u8; 32], String> {
        mlkem::decaps_internal(ML_KEM_512, dk, ct)
    }
}

/// Typed NIST FIPS 203 ML-KEM-768 (`k=3, eta1=2, eta2=2, du=10, dv=4`)
pub mod mlkem768 {
    use super::mlkem::{self, ML_KEM_768};

    pub const K: usize = 3;
    pub const EK_LEN: usize = 1184;
    pub const DK_LEN: usize = 2400;
    pub const CT_LEN: usize = 1088;

    /// FIPS 203 Algorithm 16: ML-KEM.KeyGen_internal(d, z)
    pub fn keygen_internal(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_LEN], [u8; DK_LEN]) {
        let (ek_v, dk_v) = mlkem::keygen_internal(ML_KEM_768, d, z);
        let mut ek = [0u8; EK_LEN];
        let mut dk = [0u8; DK_LEN];
        ek.copy_from_slice(&ek_v);
        dk.copy_from_slice(&dk_v);
        (ek, dk)
    }

    /// FIPS 203 Algorithm 17: ML-KEM.Encaps_internal(ek, m)
    pub fn encaps_internal(ek: &[u8; EK_LEN], m: &[u8; 32]) -> Result<([u8; CT_LEN], [u8; 32]), String> {
        let (ct_v, ss) = mlkem::encaps_internal(ML_KEM_768, ek, m)?;
        let mut ct = [0u8; CT_LEN];
        ct.copy_from_slice(&ct_v);
        Ok((ct, ss))
    }

    /// FIPS 203 Algorithm 18: ML-KEM.Decaps_internal(dk, c) with Section 7.3 validation
    /// and constant-time implicit rejection.
    pub fn decaps_internal(dk: &[u8; DK_LEN], ct: &[u8; CT_LEN]) -> Result<[u8; 32], String> {
        mlkem::decaps_internal(ML_KEM_768, dk, ct)
    }
}

/// Typed NIST FIPS 203 ML-KEM-1024 (`k=4, eta1=2, eta2=2, du=11, dv=5`)
pub mod mlkem1024 {
    use super::mlkem::{self, ML_KEM_1024};

    pub const K: usize = 4;
    pub const EK_LEN: usize = 1568;
    pub const DK_LEN: usize = 3168;
    pub const CT_LEN: usize = 1568;

    pub fn keygen_internal(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_LEN], [u8; DK_LEN]) {
        let (ek_v, dk_v) = mlkem::keygen_internal(ML_KEM_1024, d, z);
        let mut ek = [0u8; EK_LEN];
        let mut dk = [0u8; DK_LEN];
        ek.copy_from_slice(&ek_v);
        dk.copy_from_slice(&dk_v);
        (ek, dk)
    }

    pub fn encaps_internal(ek: &[u8; EK_LEN], m: &[u8; 32]) -> Result<([u8; CT_LEN], [u8; 32]), String> {
        let (ct_v, ss) = mlkem::encaps_internal(ML_KEM_1024, ek, m)?;
        let mut ct = [0u8; CT_LEN];
        ct.copy_from_slice(&ct_v);
        Ok((ct, ss))
    }

    pub fn decaps_internal(dk: &[u8; DK_LEN], ct: &[u8; CT_LEN]) -> Result<[u8; 32], String> {
        mlkem::decaps_internal(ML_KEM_1024, dk, ct)
    }
}

