//! IETF PLANTS Merkle Tree Certificate (MTC) & RFC 6962 Cryptographic Proof Verifier
//!
//! Performs real SHA-256 domain-separated Merkle inclusion proof and Landmark append-only
//! consistency proof verification for hash-based post-quantum WebPKI (`draft-ietf-plants-merkle-tree-certs`,
//! RFC 6962 §2.1). Works identically on native CLI and `wasm32-unknown-unknown` with `#![forbid(unsafe_code)]`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtcInclusionProof {
    /// Subject / DNS name or certificate label for audit reporting
    pub subject: String,
    /// Hex-encoded raw TBSCertificate / MTC log entry bytes
    pub entry_hex: String,
    /// 0-based leaf index within the Landmark Merkle tree
    pub leaf_index: u64,
    /// Total number of leaves in the Landmark Merkle tree
    pub tree_size: u64,
    /// Ordered SHA-256 sibling hashes (hex) from leaf to root
    pub audit_path_hex: Vec<String>,
    /// Trusted Landmark root hash (32-byte hex)
    pub landmark_root_hex: String,
    /// Optional Landmark validity window (Unix epoch seconds)
    #[serde(default)]
    pub landmark_not_before_unix: Option<u64>,
    #[serde(default)]
    pub landmark_not_after_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtcConsistencyProof {
    pub first_tree_size: u64,
    pub second_tree_size: u64,
    pub first_root_hex: String,
    pub second_root_hex: String,
    pub consistency_path_hex: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtcVerificationResult {
    pub subject: String,
    pub verified: bool,
    pub computed_root_hex: String,
    pub expected_root_hex: String,
    pub leaf_hash_hex: String,
    pub leaf_index: u64,
    pub tree_size: u64,
    pub proof_depth: usize,
    pub landmark_window_valid: bool,
    pub standard: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtcConsistencyResult {
    pub verified: bool,
    pub first_tree_size: u64,
    pub second_tree_size: u64,
    pub computed_first_root_hex: String,
    pub computed_second_root_hex: String,
    pub details: String,
}

pub struct MtcVerifier;

impl MtcVerifier {
    /// RFC 6962 / IETF PLANTS domain-separated leaf hash: SHA-256(0x00 || leaf_entry)
    pub fn hash_leaf(entry: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0x00u8]);
        h.update(entry);
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    /// RFC 6962 / IETF PLANTS domain-separated interior node hash: SHA-256(0x01 || left || right)
    pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0x01u8]);
        h.update(left);
        h.update(right);
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{:02x}", b);
        }
        s
    }

    fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
        let clean: String = hex.trim().strip_prefix("0x").unwrap_or(hex.trim())
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if !clean.len().is_multiple_of(2) {
            return Err("Invalid odd-length hex string".to_string());
        }
        let mut out = Vec::with_capacity(clean.len() / 2);
        for chunk in clean.as_bytes().as_chunks::<2>().0 {
            if !chunk[0].is_ascii_hexdigit() || !chunk[1].is_ascii_hexdigit() {
                return Err("Non-hexadecimal character in hex string".to_string());
            }
            let s = std::str::from_utf8(chunk).map_err(|_| "Non-ASCII hex".to_string())?;
            let b = u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex byte '{}'", s))?;
            out.push(b);
        }
        Ok(out)
    }

    fn decode_hash32(hex: &str, label: &str) -> Result<[u8; 32], String> {
        let bytes = Self::hex_decode(hex)?;
        if bytes.len() != 32 {
            return Err(format!("{} must be 32 bytes (64 hex chars), got {} bytes", label, bytes.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }

    /// Computes exact RFC 6962 / PLANTS Merkle Tree Root for a slice of raw entries
    pub fn compute_tree_root(entries: &[&[u8]]) -> [u8; 32] {
        if entries.is_empty() {
            let d = Sha256::digest([]);
            let mut out = [0u8; 32];
            out.copy_from_slice(&d);
            return out;
        }
        Self::mth_recursive(entries)
    }

    fn largest_power_of_two_less_than(n: usize) -> usize {
        if n <= 1 {
            return 0;
        }
        1usize << ((usize::BITS - 1) - (n - 1).leading_zeros())
    }

    fn mth_recursive(entries: &[&[u8]]) -> [u8; 32] {
        let n = entries.len();
        if n == 1 {
            return Self::hash_leaf(entries[0]);
        }
        let k = Self::largest_power_of_two_less_than(n);
        let left = Self::mth_recursive(&entries[..k]);
        let right = Self::mth_recursive(&entries[k..]);
        Self::hash_node(&left, &right)
    }

    /// Generates an authentic RFC 6962 / PLANTS Merkle inclusion proof for `leaf_index` in `entries`
    pub fn generate_inclusion_proof(
        subject: &str,
        entries: &[&[u8]],
        leaf_index: usize,
        landmark_not_before_unix: Option<u64>,
        landmark_not_after_unix: Option<u64>,
    ) -> Result<MtcInclusionProof, String> {
        if entries.is_empty() || leaf_index >= entries.len() {
            return Err("leaf_index out of bounds for Merkle tree".to_string());
        }
        let root = Self::compute_tree_root(entries);
        let mut path = Vec::new();
        Self::build_audit_path(entries, leaf_index, &mut path);
        Ok(MtcInclusionProof {
            subject: subject.to_string(),
            entry_hex: Self::hex_encode(entries[leaf_index]),
            leaf_index: leaf_index as u64,
            tree_size: entries.len() as u64,
            audit_path_hex: path.iter().map(|h| Self::hex_encode(h)).collect(),
            landmark_root_hex: Self::hex_encode(&root),
            landmark_not_before_unix,
            landmark_not_after_unix,
        })
    }

    fn build_audit_path(entries: &[&[u8]], m: usize, out: &mut Vec<[u8; 32]>) {
        let n = entries.len();
        if n <= 1 {
            return;
        }
        let k = Self::largest_power_of_two_less_than(n);
        if m < k {
            Self::build_audit_path(&entries[..k], m, out);
            out.push(Self::mth_recursive(&entries[k..]));
        } else {
            Self::build_audit_path(&entries[k..], m - k, out);
            out.push(Self::mth_recursive(&entries[..k]));
        }
    }

    /// Generates an authentic RFC 6962 §2.1.2 append-only consistency proof from `first_size` to `entries.len()`
    pub fn generate_consistency_proof(entries: &[&[u8]], first_size: usize) -> Result<MtcConsistencyProof, String> {
        let second_size = entries.len();
        if first_size == 0 || first_size > second_size {
            return Err("Invalid consistency proof tree sizes".to_string());
        }
        let first_root = Self::compute_tree_root(&entries[..first_size]);
        let second_root = Self::compute_tree_root(entries);
        let mut path = Vec::new();
        if first_size < second_size {
            Self::subproof(first_size, entries, true, &mut path);
        }
        Ok(MtcConsistencyProof {
            first_tree_size: first_size as u64,
            second_tree_size: second_size as u64,
            first_root_hex: Self::hex_encode(&first_root),
            second_root_hex: Self::hex_encode(&second_root),
            consistency_path_hex: path.iter().map(|h| Self::hex_encode(h)).collect(),
        })
    }

    fn subproof(m: usize, entries: &[&[u8]], b: bool, out: &mut Vec<[u8; 32]>) {
        let n = entries.len();
        if m == n {
            if !b {
                out.push(Self::mth_recursive(entries));
            }
            return;
        }
        let k = Self::largest_power_of_two_less_than(n);
        if m <= k {
            Self::subproof(m, &entries[..k], b, out);
            out.push(Self::mth_recursive(&entries[k..]));
        } else {
            Self::subproof(m - k, &entries[k..], false, out);
            out.push(Self::mth_recursive(&entries[..k]));
        }
    }

    /// Cryptographically verifies an IETF PLANTS / RFC 6962 Merkle Tree Certificate inclusion proof.
    pub fn verify_inclusion_proof(proof: &MtcInclusionProof) -> Result<MtcVerificationResult, String> {
        if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
            return Err(format!(
                "Invalid MTC inclusion coordinates: leaf_index={} >= tree_size={}",
                proof.leaf_index, proof.tree_size
            ));
        }

        if proof.audit_path_hex.len() > 64 {
            return Err(format!(
                "Invalid MTC inclusion proof: audit_path_hex length {} exceeds maximum RFC 6962 tree height 64",
                proof.audit_path_hex.len()
            ));
        }
        let entry_bytes = Self::hex_decode(&proof.entry_hex)?;
        let expected_root = Self::decode_hash32(&proof.landmark_root_hex, "landmark_root_hex")?;
        let mut path = Vec::with_capacity(proof.audit_path_hex.len());
        for (i, h_hex) in proof.audit_path_hex.iter().enumerate() {
            path.push(Self::decode_hash32(h_hex, &format!("audit_path[{}]", i))?);
        }

        let leaf_hash = Self::hash_leaf(&entry_bytes);
        let mut fn_idx = proof.leaf_index;
        let mut sn_idx = proof.tree_size - 1;
        let mut r = leaf_hash;

        for p in &path {
            if sn_idx == 0 {
                return Err("Audit path contains superfluous hashes beyond tree root".to_string());
            }
            if (fn_idx & 1) == 1 || fn_idx == sn_idx {
                r = Self::hash_node(p, &r);
                while (fn_idx & 1) == 0 && fn_idx != 0 {
                    fn_idx >>= 1;
                    sn_idx >>= 1;
                }
            } else {
                r = Self::hash_node(&r, p);
            }
            fn_idx >>= 1;
            sn_idx >>= 1;
        }

        if sn_idx != 0 {
            return Err("Audit path truncated before reaching Merkle tree root".to_string());
        }

        // Constant-time root comparison
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= r[i] ^ expected_root[i];
        }
        let root_match = diff == 0;

        let now = crate::current_unix_secs();
        let after_start = proof.landmark_not_before_unix.is_none_or(|nb| now >= nb);
        let before_end = proof.landmark_not_after_unix.is_none_or(|na| now <= na);
        let window_valid = after_start && before_end;
        let verified = root_match && window_valid;

        let details = if verified {
            format!(
                "Verified IETF PLANTS MTC SHA-256 Merkle inclusion proof (leaf {}/{}, depth {}, Landmark window valid).",
                proof.leaf_index, proof.tree_size, path.len()
            )
        } else if !root_match {
            "CRYPTOGRAPHIC FAILURE: Recomputed Merkle root does NOT match trusted Landmark root hash.".to_string()
        } else {
            "EXPIRED/NOT-YET-VALID LANDMARK: Merkle inclusion proof matched hash, but Landmark validity window is outside current UTC time.".to_string()
        };

        Ok(MtcVerificationResult {
            subject: proof.subject.clone(),
            verified,
            computed_root_hex: Self::hex_encode(&r),
            expected_root_hex: Self::hex_encode(&expected_root),
            leaf_hash_hex: Self::hex_encode(&leaf_hash),
            leaf_index: proof.leaf_index,
            tree_size: proof.tree_size,
            proof_depth: path.len(),
            landmark_window_valid: window_valid,
            standard: "IETF PLANTS draft-ietf-plants-merkle-tree-certs / RFC 6962 §2.1".to_string(),
            details,
        })
    }

    /// Cryptographically verifies an RFC 6962 §2.1.2 / PLANTS Landmark append-only Merkle consistency proof.
    pub fn verify_consistency_proof(proof: &MtcConsistencyProof) -> Result<MtcConsistencyResult, String> {
        if proof.first_tree_size == 0 || proof.first_tree_size > proof.second_tree_size {
            return Err("Invalid consistency tree sizes: require 0 < first_tree_size <= second_tree_size".to_string());
        }
        let first_root = Self::decode_hash32(&proof.first_root_hex, "first_root_hex")?;
        let second_root = Self::decode_hash32(&proof.second_root_hex, "second_root_hex")?;

        if proof.first_tree_size == proof.second_tree_size {
            let eq = first_root == second_root && proof.consistency_path_hex.is_empty();
            return Ok(MtcConsistencyResult {
                verified: eq,
                first_tree_size: proof.first_tree_size,
                second_tree_size: proof.second_tree_size,
                computed_first_root_hex: Self::hex_encode(&first_root),
                computed_second_root_hex: Self::hex_encode(&second_root),
                details: if eq {
                    "Identical Landmark tree sizes and root hashes verified.".to_string()
                } else {
                    "Consistency failure: equal tree sizes had differing roots or non-empty proof path.".to_string()
                },
            });
        }

        if proof.consistency_path_hex.len() > 64 {
            return Err(format!(
                "Invalid MTC consistency proof: consistency_path_hex length {} exceeds maximum RFC 6962 tree height 64",
                proof.consistency_path_hex.len()
            ));
        }
        let mut path = Vec::with_capacity(proof.consistency_path_hex.len());
        for (i, h_hex) in proof.consistency_path_hex.iter().enumerate() {
            path.push(Self::decode_hash32(h_hex, &format!("consistency_path[{}]", i))?);
        }
        if path.is_empty() {
            return Err("Non-trivial consistency proof cannot be empty".to_string());
        }

        let mut fn_idx = proof.first_tree_size - 1;
        let mut sn_idx = proof.second_tree_size - 1;
        while (fn_idx & 1) == 1 {
            fn_idx >>= 1;
            sn_idx >>= 1;
        }

        let is_pow2_first = proof.first_tree_size.is_power_of_two();
        let (mut fr, mut sr, start_idx) = if is_pow2_first {
            (first_root, first_root, 0usize)
        } else {
            (path[0], path[0], 1usize)
        };

        for c in &path[start_idx..] {
            if sn_idx == 0 {
                return Err("Consistency proof contains superfluous hashes".to_string());
            }
            if (fn_idx & 1) == 1 || fn_idx == sn_idx {
                fr = Self::hash_node(c, &fr);
                sr = Self::hash_node(c, &sr);
                while (fn_idx & 1) == 0 && fn_idx != 0 {
                    fn_idx >>= 1;
                    sn_idx >>= 1;
                }
            } else {
                sr = Self::hash_node(&sr, c);
            }
            fn_idx >>= 1;
            sn_idx >>= 1;
        }

        let verified = sn_idx == 0 && fr == first_root && sr == second_root;
        Ok(MtcConsistencyResult {
            verified,
            first_tree_size: proof.first_tree_size,
            second_tree_size: proof.second_tree_size,
            computed_first_root_hex: Self::hex_encode(&fr),
            computed_second_root_hex: Self::hex_encode(&sr),
            details: if verified {
                format!(
                    "Verified RFC 6962 / PLANTS append-only consistency proof ({} -> {} leaves).",
                    proof.first_tree_size, proof.second_tree_size
                )
            } else {
                "CONSISTENCY FAILURE: Landmark Merkle tree is NOT an append-only extension of the prior Landmark.".to_string()
            },
        })
    }
}

