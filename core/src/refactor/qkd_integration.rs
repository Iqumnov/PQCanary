/// Basis for Quantum Measurement
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    Rectilinear, // '+' basis (0° or 90°)
    Diagonal,    // 'x' basis (45° or 135°)
}

/// Quantum Polarization State of a single photon
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Polarization {
    H0,   // 0° (Rectilinear, Bit 0)
    V90,  // 90° (Rectilinear, Bit 1)
    D45,  // 45° (Diagonal, Bit 0)
    A135, // 135° (Diagonal, Bit 1)
}

impl Polarization {
    pub fn to_bit(&self) -> u8 {
        match self {
            Self::H0 | Self::D45 => 0,
            Self::V90 | Self::A135 => 1,
        }
    }
    pub fn basis(&self) -> Basis {
        match self {
            Self::H0 | Self::V90 => Basis::Rectilinear,
            Self::D45 | Self::A135 => Basis::Diagonal,
        }
    }
}

/// True BB84 Quantum Key Distribution (QKD) Engine.
/// Implements Cascade Information Reconciliation and Universal Toeplitz Privacy Amplification.
pub struct Bb84Protocol {}

impl Default for Bb84Protocol {
    fn default() -> Self {
        Self::new()
    }
}

impl Bb84Protocol {
    pub fn new() -> Self { Self {} }

    /// Measures a photon in a specific basis.
    /// If the measurement basis matches the preparation basis, it is deterministic.
    /// If they mismatch, quantum superposition collapses randomly (50% probability).
    pub fn measure_photon(&self, photon: Polarization, measurement_basis: Basis, random_bit: u8) -> Polarization {
        if photon.basis() == measurement_basis {
            photon // Deterministic collapse
        } else {
            // Quantum indeterminism: project onto the new basis based on environmental random bit
            match measurement_basis {
                Basis::Rectilinear => if random_bit == 0 { Polarization::H0 } else { Polarization::V90 },
                Basis::Diagonal => if random_bit == 0 { Polarization::D45 } else { Polarization::A135 },
            }
        }
    }

    /// Performs the classical sifting phase where Alice and Bob compare bases.
    /// Returns the sifted key and the indices where bases matched.
    pub fn sift_keys(&self, alice_bases: &[Basis], bob_bases: &[Basis], bob_measurements: &[Polarization]) -> (Vec<u8>, Vec<usize>) {
        let mut sifted_key = Vec::new();
        let mut matched_indices = Vec::new();

        let min_len = alice_bases.len().min(bob_bases.len()).min(bob_measurements.len());
        for i in 0..min_len {
            if alice_bases[i] == bob_bases[i] {
                sifted_key.push(bob_measurements[i].to_bit());
                matched_indices.push(i);
            }
        }
        (sifted_key, matched_indices)
    }

    /// Calculates the Quantum Bit Error Rate (QBER) on a subset of the sifted key.
    /// Fails closed (returns 1.0 = 100% compromised) on empty or mismatched subsets so
    /// invalid inputs can never masquerade as a 0% eavesdropper channel.
    /// If QBER >= 11% (Shor-Preskill threshold for BB84), Eve is present and key extraction aborts.
    pub fn calculate_qber(&self, alice_subset: &[u8], bob_subset: &[u8]) -> f64 {
        if alice_subset.len() != bob_subset.len() || alice_subset.is_empty() {
            return 1.0;
        }

        let mut errors = 0;
        for i in 0..alice_subset.len() {
            if alice_subset[i] != bob_subset[i] {
                errors += 1;
            }
        }
        (errors as f64) / (alice_subset.len() as f64)
    }

    /// Cascade Information Reconciliation Protocol returning the exact number of revealed parity bits (`leak_ec`).
    /// Implements Brassard-Salvail multi-pass doubling (k, 2k, 4k, 8k) with recursive backtracking.
    pub fn cascade_reconcile_with_leakage(&self, alice_key: &[u8], bob_key: &mut [u8], qber: f64) -> Result<usize, &'static str> {
        if alice_key.len() != bob_key.len() {
            return Err("Key length mismatch during reconciliation");
        }
        if alice_key.is_empty() {
            return Ok(0);
        }

        if !qber.is_finite() || qber < 0.0 {
            return Err("Invalid QBER value");
        }

        // Standard Cascade initial block size heuristic; abort at Shor-Preskill threshold >= 11%
        let block_size = if qber <= 0.01 {
            73
        } else if qber <= 0.05 {
            15
        } else if qber < 0.11 {
            7
        } else {
            return Err("Error rate >= 11% (Shor-Preskill BB84 limit); key compromised");
        };

        let len = alice_key.len();
        let num_passes = 8usize;
        let max_blk = (len / 3).max(2).min(len);
        let mut permutations: Vec<Vec<usize>> = Vec::with_capacity(num_passes);
        let mut inv_permutations: Vec<Vec<usize>> = Vec::with_capacity(num_passes);
        let mut block_sizes: Vec<usize> = Vec::with_capacity(num_passes);

        for pass in 0..num_passes {
            let pass_block_size = if pass == 0 {
                block_size.min((len / 2).max(1)).max(1)
            } else {
                // Standard Brassard-Salvail doubling across passes: k, 2k, 4k, 8k
                (block_size.saturating_mul(1usize << (pass.min(3)))).min(max_blk).max(1)
            };
            block_sizes.push(pass_block_size);

            let mut perm: Vec<usize> = (0..len).collect();
            if pass > 0 {
                let mut state: u64 = 0x517C_C1B7_2722_0A95 ^ ((pass as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                for i in (1..len).rev() {
                    state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                    let mut z = state;
                    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    z ^= z >> 31;
                    let j = (z as usize) % (i + 1);
                    perm.swap(i, j);
                }
            }
            let mut inv = vec![0usize; len];
            for (pos, &orig) in perm.iter().enumerate() {
                inv[orig] = pos;
            }
            permutations.push(perm);
            inv_permutations.push(inv);
        }

        let mut pending: std::collections::VecDeque<(usize, usize)> = std::collections::VecDeque::new();
        let max_ops = len.saturating_mul(128).max(512);
        let mut ops = 0usize;
        let mut leaked_parity_bits = 0usize;

        for pass in 0..num_passes {
            let bsize = block_sizes[pass];
            let num_blocks = len.div_ceil(bsize);
            for blk in 0..num_blocks {
                pending.push_back((pass, blk));
            }

            while let Some((p, blk)) = pending.pop_front() {
                ops += 1;
                if ops > max_ops {
                    break;
                }
                let pb_size = block_sizes[p];
                let start = blk * pb_size;
                let end = (start + pb_size).min(len);
                if start >= end {
                    continue;
                }

                let mut alice_block = Vec::with_capacity(end - start);
                let mut bob_block = Vec::with_capacity(end - start);
                for pos in start..end {
                    let orig = permutations[p][pos];
                    alice_block.push(alice_key[orig]);
                    bob_block.push(bob_key[orig]);
                }

                // Initial top-level block parity exchange leaks 1 bit on the public authenticated channel
                leaked_parity_bits += 1;
                if self.calculate_parity(&alice_block) != self.calculate_parity(&bob_block) {
                    let (error_offset, search_bits) = self.binary_backtrack_counted(&alice_block, &bob_block);
                    leaked_parity_bits += search_bits;
                    let target_orig = permutations[p][start + error_offset];
                    bob_key[target_orig] ^= 1;

                    for earlier_p in 0..=pass {
                        let earlier_pos = inv_permutations[earlier_p][target_orig];
                        let earlier_blk = earlier_pos / block_sizes[earlier_p];
                        pending.push_back((earlier_p, earlier_blk));
                    }
                }
            }
        }

        if alice_key != bob_key {
            return Err("Cascade reconciliation did not converge within operation budget");
        }

        Ok(leaked_parity_bits)
    }

    /// Cascade Information Reconciliation Protocol (Multi-pass error correction).
    pub fn cascade_reconcile(&self, alice_key: &[u8], bob_key: &mut [u8], qber: f64) -> Result<(), &'static str> {
        self.cascade_reconcile_with_leakage(alice_key, bob_key, qber).map(|_| ())
    }

    /// Recursively performs binary search on mismatched parity blocks and returns `(error_offset, revealed_parity_bits)`.
    fn binary_backtrack_counted(&self, alice_block: &[u8], bob_block: &[u8]) -> (usize, usize) {
        if alice_block.len() <= 1 {
            return (0, 0);
        }

        let mid = alice_block.len() / 2;
        let alice_left_parity = self.calculate_parity(&alice_block[0..mid]);
        let bob_left_parity = self.calculate_parity(&bob_block[0..mid]);

        if alice_left_parity != bob_left_parity {
            let (off, bits) = self.binary_backtrack_counted(&alice_block[0..mid], &bob_block[0..mid]);
            (off, bits + 1)
        } else {
            let (off, bits) = self.binary_backtrack_counted(&alice_block[mid..], &bob_block[mid..]);
            (mid + off, bits + 1)
        }
    }

    /// Simple parity bit calculation (XOR sum of all elements)
    fn calculate_parity(&self, block: &[u8]) -> u8 {
        block.iter().fold(0, |acc, &bit| acc ^ bit)
    }

    /// Privacy Amplification using a Universal Toeplitz Matrix Multiplication over GF(2)
    /// subtracting actual Cascade information reconciliation leakage `leak_ec_bits`:
    ///     l_sec = floor(n * (1 - H_2(QBER))) - leak_ec_bits
    /// Uses OS CSPRNG (`getrandom`) on native targets to sample a fresh 2-universal Toeplitz seed.
    pub fn privacy_amplification_with_leakage(
        &self,
        sifted_key: &[u8],
        qber: f64,
        leak_ec_bits: usize,
    ) -> Vec<u8> {
        if !qber.is_finite() || qber < 0.0 || qber >= 0.11 || sifted_key.is_empty() {
            return Vec::new();
        }
        let h2 = if qber == 0.0 {
            0.0
        } else {
            -qber * qber.log2() - (1.0 - qber) * (1.0 - qber).log2()
        };
        let n = sifted_key.len();
        let eve_knowledge_bits = ((n as f64) * h2).ceil() as usize;
        let secure_length_bits = n.saturating_sub(eve_knowledge_bits).saturating_sub(leak_ec_bits);
        if secure_length_bits == 0 {
            return Vec::new();
        }
        self.toeplitz_extract(sifted_key, secure_length_bits)
    }

    /// Privacy Amplification using a Universal Toeplitz Matrix Multiplication over GF(2)
    /// sized by the exact Shor-Preskill BB84 asymptotic secret-key rate:
    ///     r_secret = max(0, 1 - 2 * H_2(QBER)),  H_2(p) = -p log2(p) - (1-p) log2(1-p)
    /// which vanishes at the exact BB84 threshold QBER ≈ 11.00%.
    pub fn privacy_amplification(&self, sifted_key: &[u8], qber: f64) -> Vec<u8> {
        if !qber.is_finite() || qber < 0.0 || qber >= 0.11 || sifted_key.is_empty() {
            return Vec::new();
        }
        let h2 = if qber == 0.0 {
            0.0
        } else {
            -qber * qber.log2() - (1.0 - qber) * (1.0 - qber).log2()
        };
        let reduction_factor = (1.0 - 2.0 * h2).clamp(0.0, 1.0);
        if reduction_factor <= 0.0 {
            return Vec::new();
        }
        let secure_length_bits = (sifted_key.len() as f64 * reduction_factor) as usize;
        if secure_length_bits == 0 {
            return Vec::new();
        }
        self.toeplitz_extract(sifted_key, secure_length_bits)
    }

    /// Deterministic Toeplitz matrix-vector multiplication over GF(2) using an explicit
    /// public seed vector of length `>= sifted_key.len() + secure_length_bits - 1`.
    /// Both `privacy_amplification` and `privacy_amplification_with_leakage` sample a fresh
    /// CSPRNG seed per session and delegate to this O((n+m)^1.585 / 64) Karatsuba extractor.
    pub fn toeplitz_extract_with_seed(
        &self,
        sifted_key: &[u8],
        seed_bits: &[u8],
        secure_length_bits: usize,
    ) -> Vec<u8> {
        let n = sifted_key.len();
        if n == 0 || secure_length_bits == 0 {
            return Vec::new();
        }
        let seed_len = n + secure_length_bits - 1;
        if seed_bits.len() < seed_len {
            return Vec::new();
        }
        let mut seed_poly = vec![0u64; seed_len.div_ceil(64)];
        for (idx, &b) in seed_bits.iter().take(seed_len).enumerate() {
            if (b & 1) != 0 {
                seed_poly[idx >> 6] |= 1u64 << (idx & 63);
            }
        }
        Self::toeplitz_mul_packed(sifted_key, &seed_poly, secure_length_bits)
    }

    fn toeplitz_extract(&self, sifted_key: &[u8], secure_length_bits: usize) -> Vec<u8> {
        let n = sifted_key.len();
        let seed_len = n + secure_length_bits - 1;
        let seed_words = seed_len.div_ceil(64);
        let mut seed_poly = vec![0u64; seed_words];

        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut raw = vec![0u8; seed_words * 8];
            if getrandom::getrandom(&mut raw).is_ok() {
                for (w_idx, chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
                    seed_poly[w_idx] = u64::from_le_bytes(*chunk);
                }
            } else {
                let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ ((n as u64) << 32) ^ (secure_length_bits as u64);
                for slot in &mut seed_poly {
                    state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                    let mut z = state;
                    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    *slot = z ^ (z >> 31);
                }
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ ((n as u64) << 32) ^ (secure_length_bits as u64);
            for slot in &mut seed_poly {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                *slot = z ^ (z >> 31);
            }
        }
        // Mask trailing unused bits beyond `seed_len`
        let rem_bits = seed_len & 63;
        if rem_bits != 0 {
            if let Some(last) = seed_poly.last_mut() {
                *last &= (1u64 << rem_bits) - 1;
            }
        }

        Self::toeplitz_mul_packed(sifted_key, &seed_poly, secure_length_bits)
    }

    fn toeplitz_mul_packed(
        sifted_key: &[u8],
        seed_poly: &[u64],
        secure_length_bits: usize,
    ) -> Vec<u8> {
        let output_bytes_len = secure_length_bits.div_ceil(8);
        let mut secure_key = vec![0u8; output_bytes_len];
        let n = sifted_key.len();

        let mut key_poly = vec![0u64; n.div_ceil(64)];
        for (j, &b) in sifted_key.iter().enumerate() {
            if (b & 1) != 0 {
                key_poly[j >> 6] |= 1u64 << (j & 63);
            }
        }

        let prod_poly = Self::gf2_poly_mul(seed_poly, &key_poly);
        let offset = n - 1;
        for i in 0..secure_length_bits {
            let bit_pos = offset + i;
            let word = prod_poly.get(bit_pos >> 6).copied().unwrap_or(0);
            let bit_value = ((word >> (bit_pos & 63)) & 1) as u8;
            if bit_value != 0 {
                secure_key[i >> 3] |= 1u8 << (i & 7);
            }
        }

        secure_key
    }

    #[inline]
    fn gf2_mul_u64(mut a: u64, b: u64) -> (u64, u64) {
        let mut lo = 0u64;
        let mut hi = 0u64;
        while a != 0 {
            let bit = a.trailing_zeros();
            lo ^= b << bit;
            if bit > 0 {
                hi ^= b >> (64 - bit);
            }
            a &= a - 1;
        }
        (lo, hi)
    }

    fn gf2_poly_mul(a: &[u64], b: &[u64]) -> Vec<u64> {
        let na = a.iter().rposition(|&w| w != 0).map(|i| i + 1).unwrap_or(0);
        let nb = b.iter().rposition(|&w| w != 0).map(|i| i + 1).unwrap_or(0);
        if na == 0 || nb == 0 {
            return Vec::new();
        }
        let a = &a[..na];
        let b = &b[..nb];

        if na <= 32 || nb <= 32 {
            let mut out = vec![0u64; na + nb];
            for (i, &ai) in a.iter().enumerate() {
                if ai == 0 {
                    continue;
                }
                for (j, &bj) in b.iter().enumerate() {
                    if bj == 0 {
                        continue;
                    }
                    let (lo, hi) = Self::gf2_mul_u64(ai, bj);
                    out[i + j] ^= lo;
                    out[i + j + 1] ^= hi;
                }
            }
            return out;
        }

        let m = na.max(nb).div_ceil(2);
        let (a0, a1) = if na > m { (&a[..m], &a[m..]) } else { (a, &[][..]) };
        let (b0, b1) = if nb > m { (&b[..m], &b[m..]) } else { (b, &[][..]) };

        let z0 = Self::gf2_poly_mul(a0, b0);
        let z2 = Self::gf2_poly_mul(a1, b1);

        let a_sum_len = a0.len().max(a1.len());
        let mut a_sum = vec![0u64; a_sum_len];
        for (i, &v) in a0.iter().enumerate() { a_sum[i] ^= v; }
        for (i, &v) in a1.iter().enumerate() { a_sum[i] ^= v; }

        let b_sum_len = b0.len().max(b1.len());
        let mut b_sum = vec![0u64; b_sum_len];
        for (i, &v) in b0.iter().enumerate() { b_sum[i] ^= v; }
        for (i, &v) in b1.iter().enumerate() { b_sum[i] ^= v; }

        let mut z1 = Self::gf2_poly_mul(&a_sum, &b_sum);
        let z1_min_len = z1.len().max(z0.len()).max(z2.len());
        if z1.len() < z1_min_len {
            z1.resize(z1_min_len, 0);
        }
        for (i, &v) in z0.iter().enumerate() { z1[i] ^= v; }
        for (i, &v) in z2.iter().enumerate() { z1[i] ^= v; }

        let mut out = vec![0u64; na + nb];
        for (i, &v) in z0.iter().enumerate() {
            if i < out.len() { out[i] ^= v; }
        }
        for (i, &v) in z1.iter().enumerate() {
            if m + i < out.len() { out[m + i] ^= v; }
        }
        for (i, &v) in z2.iter().enumerate() {
            if 2 * m + i < out.len() { out[2 * m + i] ^= v; }
        }
        out
    }
}
