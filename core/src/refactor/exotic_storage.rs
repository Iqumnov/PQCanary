use std::fmt;

/// Errors that can occur during Reed-Solomon Encoding/Decoding
#[derive(Debug, PartialEq, Eq)]
pub enum ReedSolomonError {
    MessageTooLong { length: usize, max: usize },
    InvalidParityCount { count: usize },
    CodewordTooShort { length: usize, min: usize },
    TooManyErrors { detected: usize, max_correctable: usize },
}

impl fmt::Display for ReedSolomonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MessageTooLong { length, max } => {
                write!(f, "Message length {} exceeds max capacity {}", length, max)
            }
            Self::InvalidParityCount { count } => {
                write!(f, "Invalid parity symbol count: {}", count)
            }
            Self::CodewordTooShort { length, min } => {
                write!(f, "Codeword length {} shorter than minimum {}", length, min)
            }
            Self::TooManyErrors { detected, max_correctable } => {
                write!(
                    f,
                    "Uncorrectable Reed-Solomon errors: detected {} (max correctable {})",
                    detected, max_correctable
                )
            }
        }
    }
}

const GF_SIZE: usize = 256;
// Primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D), where α = 2 has full order 255
// as required by rs_generator_poly roots α^0..α^{nsym-1}.
const GF_POLYNOMIAL: usize = 0x11D;

/// Mathematical Engine for Galois Field GF(2^8)
pub struct GaloisField {
    exp: [u8; GF_SIZE * 2],
    log: [u8; GF_SIZE],
}

impl Default for GaloisField {
    fn default() -> Self {
        Self::new()
    }
}

impl GaloisField {
    /// Initializes the exponential and logarithmic lookup tables for GF(2^8)
    pub fn new() -> Self {
        let mut exp = [0u8; GF_SIZE * 2];
        let mut log = [0u8; GF_SIZE];

        let mut x = 1;
        for (i, slot) in exp.iter_mut().enumerate().take(255) {
            *slot = x as u8;
            log[x] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= GF_POLYNOMIAL;
            }
        }
        for i in 255..(GF_SIZE * 2) {
            exp[i] = exp[i - 255];
        }

        Self { exp, log }
    }

    #[inline(always)]
    pub fn add(&self, x: u8, y: u8) -> u8 {
        x ^ y // Addition is XOR in Galois Field
    }

    #[inline(always)]
    #[allow(dead_code)]
    pub fn sub(&self, x: u8, y: u8) -> u8 {
        x ^ y // Subtraction is also XOR
    }

    #[inline(always)]
    pub fn mul(&self, x: u8, y: u8) -> u8 {
        if x == 0 || y == 0 {
            0
        } else {
            self.exp[self.log[x as usize] as usize + self.log[y as usize] as usize]
        }
    }

    #[inline(always)]
    #[allow(dead_code)]
    pub fn div(&self, x: u8, y: u8) -> u8 {
        if y == 0 {
            // In a strict math context, division by zero is undefined
            return 0;
        }
        if x == 0 {
            0
        } else {
            let log_x = self.log[x as usize] as isize;
            let log_y = self.log[y as usize] as isize;
            let mut diff = log_x - log_y;
            if diff < 0 {
                diff += 255;
            }
            self.exp[diff as usize]
        }
    }

    #[inline(always)]
    pub fn power(&self, x: u8, p: usize) -> u8 {
        if p == 0 {
            1
        } else if x == 0 {
            0
        } else {
            self.exp[((self.log[x as usize] as usize) * (p % 255)) % 255]
        }
    }
}

/// Classical Forward Error Correction (FEC) Codec for Exotic Archival Storage (DNA/Holographic).
/// Implements a Reed-Solomon RS(255, 223) block error-correction codec over GF(2^8) to recover
/// byte-level synthesis/sequencing erasures and substitutions (note: classical block FEC, not QEC).
pub struct ExoticStorageQec {
    gf: GaloisField,
}

impl Default for ExoticStorageQec {
    fn default() -> Self {
        Self::new()
    }
}

impl ExoticStorageQec {
    pub fn new() -> Self {
        Self {
            gf: GaloisField::new(),
        }
    }

    /// Multiplies two polynomials over GF(2^8)
    fn poly_mul(&self, p: &[u8], q: &[u8]) -> Vec<u8> {
        if p.is_empty() || q.is_empty() {
            return Vec::new();
        }
        let mut result = vec![0u8; p.len() + q.len() - 1];
        for (j, &yj) in q.iter().enumerate() {
            for (i, &xi) in p.iter().enumerate() {
                result[i + j] = self.gf.add(result[i + j], self.gf.mul(xi, yj));
            }
        }
        result
    }

    /// Generates the Reed-Solomon generator polynomial for `nsym` parity symbols
    fn rs_generator_poly(&self, nsym: usize) -> Vec<u8> {
        let mut g = vec![1u8];
        for i in 0..nsym {
            // Multiply by (x - α^i) => As polynomial array: [1, α^i]
            let root = self.gf.power(2, i);
            g = self.poly_mul(&g, &[1, root]);
        }
        g
    }

    /// Systematic Reed-Solomon Encoder
    /// Appends `nsym` parity bytes to the input `message`.
    /// For standard DNA synthesis protection (RS-255,223), `nsym` = 32.
    pub fn encode_reed_solomon(&self, message: &[u8], nsym: usize) -> Result<Vec<u8>, ReedSolomonError> {
        if nsym == 0 || nsym >= 255 {
            return Err(ReedSolomonError::InvalidParityCount { count: nsym });
        }
        
        let max_len = 255 - nsym;
        if message.len() > max_len {
            return Err(ReedSolomonError::MessageTooLong { 
                length: message.len(), 
                max: max_len 
            });
        }
        
        let gen = self.rs_generator_poly(nsym);
        
        // Prepare the polynomial division array: Message followed by `nsym` zeros
        let mut msg_out = vec![0u8; message.len() + nsym];
        msg_out[..message.len()].copy_from_slice(message);

        // Polynomial Long Division using GF(2^8) arithmetic
        for i in 0..message.len() {
            let coef = msg_out[i];
            if coef != 0 {
                // Subtract (XOR) the generator polynomial scaled by the coefficient
                for j in 0..gen.len() {
                    msg_out[i + j] = self.gf.add(msg_out[i + j], self.gf.mul(gen[j], coef));
                }
            }
        }

        // The parity is the remainder located at the end of msg_out.
        // We systematically concatenate the original message with the parity.
        let mut encoded = message.to_vec();
        encoded.extend_from_slice(&msg_out[message.len()..]);
        
        Ok(encoded)
    }

    /// Evaluates polynomial `poly[0] + poly[1]*x + ...` (ascending degree) at `x` in GF(2^8).
    fn poly_eval_asc(&self, poly: &[u8], x: u8) -> u8 {
        let mut acc = 0u8;
        for &coeff in poly.iter().rev() {
            acc = self.gf.add(self.gf.mul(acc, x), coeff);
        }
        acc
    }

    /// Computes all `nsym` syndromes S_k = R(α^k) using descending-degree Horner evaluation.
    fn calc_syndromes(&self, msg: &[u8], nsym: usize) -> Vec<u8> {
        let mut synd = Vec::with_capacity(nsym);
        for k in 0..nsym {
            let root = self.gf.power(2, k);
            let mut acc = 0u8;
            for &byte in msg {
                acc = self.gf.add(self.gf.mul(acc, root), byte);
            }
            synd.push(acc);
        }
        synd
    }

    /// Full GF(2^8) Reed-Solomon Decoder using Syndromes -> Berlekamp-Massey -> Chien Search -> Forney.
    /// Corrects up to `nsym / 2` arbitrary byte errors anywhere in the message or parity block
    /// and verifies zero residual syndrome before returning the recovered message slice.
    pub fn decode_reed_solomon(&self, received: &[u8], nsym: usize) -> Result<Vec<u8>, ReedSolomonError> {
        if nsym == 0 || nsym >= 255 {
            return Err(ReedSolomonError::InvalidParityCount { count: nsym });
        }
        if received.len() < nsym {
            return Err(ReedSolomonError::CodewordTooShort {
                length: received.len(),
                min: nsym,
            });
        }
        if received.len() > 255 {
            return Err(ReedSolomonError::MessageTooLong {
                length: received.len() - nsym,
                max: 255 - nsym,
            });
        }

        let msg_len = received.len() - nsym;
        let syndromes = self.calc_syndromes(received, nsym);
        if syndromes.iter().all(|&s| s == 0) {
            return Ok(received[..msg_len].to_vec());
        }

        // Berlekamp-Massey for error locator polynomial Λ(x) = 1 + Λ_1 x + ... + Λ_L x^L
        let mut c_poly = vec![1u8];
        let mut b_poly = vec![1u8];
        let mut l: usize = 0;
        let mut m: usize = 1;
        let mut b: u8 = 1;

        for n in 0..nsym {
            let mut discrepancy = syndromes[n];
            for i in 1..=l {
                if i < c_poly.len() {
                    discrepancy = self.gf.add(
                        discrepancy,
                        self.gf.mul(c_poly[i], syndromes[n - i]),
                    );
                }
            }
            if discrepancy == 0 {
                m += 1;
            } else if 2 * l <= n {
                let t_poly = c_poly.clone();
                let factor = self.gf.div(discrepancy, b);
                let needed = b_poly.len() + m;
                if c_poly.len() < needed {
                    c_poly.resize(needed, 0);
                }
                for (j, &bj) in b_poly.iter().enumerate() {
                    c_poly[j + m] = self.gf.add(c_poly[j + m], self.gf.mul(factor, bj));
                }
                l = n + 1 - l;
                b_poly = t_poly;
                b = discrepancy;
                m = 1;
            } else {
                let factor = self.gf.div(discrepancy, b);
                let needed = b_poly.len() + m;
                if c_poly.len() < needed {
                    c_poly.resize(needed, 0);
                }
                for (j, &bj) in b_poly.iter().enumerate() {
                    c_poly[j + m] = self.gf.add(c_poly[j + m], self.gf.mul(factor, bj));
                }
                m += 1;
            }
        }

        while c_poly.len() > 1 && *c_poly.last().unwrap_or(&0) == 0 {
            c_poly.pop();
        }
        let err_count = c_poly.len().saturating_sub(1);
        if err_count > nsym / 2 {
            return Err(ReedSolomonError::TooManyErrors {
                detected: err_count,
                max_correctable: nsym / 2,
            });
        }

        // Chien search: position i in 0..N corresponds to polynomial power exp = N - 1 - i,
        // so X_i = α^{exp}, root is X_i^{-1} = α^{(255 - exp % 255) % 255}.
        let n_total = received.len();
        let mut error_positions = Vec::with_capacity(err_count);
        for i in 0..n_total {
            let power = (n_total - 1 - i) % 255;
            let inv_x = self.gf.power(2, (255 - power) % 255);
            if self.poly_eval_asc(&c_poly, inv_x) == 0 {
                error_positions.push((i, power));
            }
        }

        if error_positions.len() != err_count {
            return Err(ReedSolomonError::TooManyErrors {
                detected: err_count,
                max_correctable: nsym / 2,
            });
        }

        // Error evaluator Ω(x) = (S(x) * Λ(x)) mod x^nsym
        let prod = self.poly_mul(&syndromes, &c_poly);
        let omega = &prod[..prod.len().min(nsym)];

        // Formal derivative Λ'(x) in GF(2^8): only odd degrees survive
        let mut lambda_prime = vec![0u8; c_poly.len().saturating_sub(1)];
        for i in (1..c_poly.len()).step_by(2) {
            lambda_prime[i - 1] = c_poly[i];
        }

        // Forney magnitude recovery for FCR b=0: e_i = X_i * Ω(X_i^{-1}) / Λ'(X_i^{-1})
        let mut corrected = received.to_vec();
        for (pos, power) in error_positions {
            let x_i = self.gf.power(2, power);
            let inv_x = self.gf.power(2, (255 - power) % 255);
            let num = self.gf.mul(x_i, self.poly_eval_asc(omega, inv_x));
            let den = self.poly_eval_asc(&lambda_prime, inv_x);
            if den == 0 {
                return Err(ReedSolomonError::TooManyErrors {
                    detected: err_count,
                    max_correctable: nsym / 2,
                });
            }
            let magnitude = self.gf.div(num, den);
            corrected[pos] = self.gf.add(corrected[pos], magnitude);
        }

        // Final syndrome verification prevents silent miscorrection above bounded distance
        let residual = self.calc_syndromes(&corrected, nsym);
        if residual.iter().any(|&s| s != 0) {
            return Err(ReedSolomonError::TooManyErrors {
                detected: nsym / 2 + 1,
                max_correctable: nsym / 2,
            });
        }

        Ok(corrected[..msg_len].to_vec())
    }
}
