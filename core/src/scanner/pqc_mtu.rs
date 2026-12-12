//! Post-Quantum Cryptographic Network MTU & Packet Fragmentation Risk Analyzer
//!
//! Models TCP/IP packet fragmentation, handshake latency, and middlebox drop risk
//! caused by large post-quantum public keys and signatures (FIPS 203 ML-KEM, FIPS 204 ML-DSA,
//! FIPS 205 SLH-DSA, and hybrid groups) exceeding standard 1,500-byte MTUs.

use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcAlgorithmSpec {
    pub name: String,
    pub standard: String,
    pub primitive_type: String, // "KEM", "Signature", "Hybrid"
    pub public_key_bytes: usize,
    pub ciphertext_or_signature_bytes: usize,
    pub classical_equivalent_bytes: usize,
    pub expansion_factor: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtuAnalysisResult {
    pub algorithm: String,
    pub mtu_bytes: usize,
    pub ip_version: String,
    pub max_segment_size_bytes: usize, // MTU minus IP & TCP headers
    pub key_exchange_bytes: usize,
    pub signature_bytes: usize,
    pub full_handshake_payload_bytes: usize,
    pub packets_required: usize,
    pub is_fragmented: bool,
    pub fragmentation_risk_level: String, // "LOW", "MODERATE", "HIGH", "CRITICAL"
    pub middlebox_drop_probability_percent: f64,
    pub latency_multiplier: f64,
    pub mitigations: Vec<String>,
}

pub struct PqcMtuAnalyzer;

impl PqcMtuAnalyzer {
    /// Catalog of Post-Quantum & Classical primitive sizes (in bytes)
    pub fn get_algorithm_spec(algo: &str) -> Option<PqcAlgorithmSpec> {
        let norm = algo
            .to_uppercase()
            .replace(['-', '_', ' '], "")
            .replace("SHAKE", "")
            .replace("SHA2", "");
        match norm.as_str() {
            // NIST FIPS 203 (ML-KEM / Kyber)
            "MLKEM512" | "KYBER512" => Some(PqcAlgorithmSpec {
                name: "ML-KEM-512".to_string(),
                standard: "NIST FIPS 203".to_string(),
                primitive_type: "KEM".to_string(),
                public_key_bytes: 800,
                ciphertext_or_signature_bytes: 768,
                classical_equivalent_bytes: 32,
                expansion_factor: 25.0,
            }),
            "MLKEM768" | "KYBER768" => Some(PqcAlgorithmSpec {
                name: "ML-KEM-768".to_string(),
                standard: "NIST FIPS 203".to_string(),
                primitive_type: "KEM".to_string(),
                public_key_bytes: 1184,
                ciphertext_or_signature_bytes: 1088,
                classical_equivalent_bytes: 32,
                expansion_factor: 37.0,
            }),
            "MLKEM1024" | "KYBER1024" => Some(PqcAlgorithmSpec {
                name: "ML-KEM-1024".to_string(),
                standard: "NIST FIPS 203".to_string(),
                primitive_type: "KEM".to_string(),
                public_key_bytes: 1568,
                ciphertext_or_signature_bytes: 1568,
                classical_equivalent_bytes: 32,
                expansion_factor: 49.0,
            }),

            // NIST FIPS 204 (ML-DSA / Dilithium)
            "MLDSA44" | "DILITHIUM2" => Some(PqcAlgorithmSpec {
                name: "ML-DSA-44".to_string(),
                standard: "NIST FIPS 204".to_string(),
                primitive_type: "Signature".to_string(),
                public_key_bytes: 1312,
                ciphertext_or_signature_bytes: 2420,
                classical_equivalent_bytes: 64,
                expansion_factor: 37.8,
            }),
            "MLDSA65" | "DILITHIUM3" => Some(PqcAlgorithmSpec {
                name: "ML-DSA-65".to_string(),
                standard: "NIST FIPS 204".to_string(),
                primitive_type: "Signature".to_string(),
                public_key_bytes: 1952,
                ciphertext_or_signature_bytes: 3309,
                classical_equivalent_bytes: 64,
                expansion_factor: 51.7,
            }),
            "MLDSA87" | "DILITHIUM5" => Some(PqcAlgorithmSpec {
                name: "ML-DSA-87".to_string(),
                standard: "NIST FIPS 204".to_string(),
                primitive_type: "Signature".to_string(),
                public_key_bytes: 2592,
                ciphertext_or_signature_bytes: 4627,
                classical_equivalent_bytes: 96,
                expansion_factor: 48.2,
            }),

            // NIST FIPS 205 (SLH-DSA / SPHINCS+ — all 6 security/speed profiles)
            "SLHDSA128S" | "SPHINCS128S" => Some(PqcAlgorithmSpec {
                name: "SLH-DSA-128s".to_string(),
                standard: "NIST FIPS 205".to_string(),
                primitive_type: "Signature".to_string(),
                public_key_bytes: 32,
                ciphertext_or_signature_bytes: 7856,
                classical_equivalent_bytes: 64,
                expansion_factor: 122.7,
            }),
            "SLHDSA128F" | "SPHINCS128F" => Some(PqcAlgorithmSpec {
                name: "SLH-DSA-128f".to_string(),
                standard: "NIST FIPS 205".to_string(),
                primitive_type: "Signature".to_string(),
                public_key_bytes: 32,
                ciphertext_or_signature_bytes: 17088,
                classical_equivalent_bytes: 64,
                expansion_factor: 267.0,
            }),
            "SLHDSA192S" | "SPHINCS192S" => Some(PqcAlgorithmSpec {
                name: "SLH-DSA-192s".to_string(),
                standard: "NIST FIPS 205".to_string(),
                primitive_type: "Signature".to_string(),
                public_key_bytes: 48,
                ciphertext_or_signature_bytes: 16224,
                classical_equivalent_bytes: 96,
                expansion_factor: 169.0,
            }),
            "SLHDSA192F" | "SPHINCS192F" => Some(PqcAlgorithmSpec {
                name: "SLH-DSA-192f".to_string(),
                standard: "NIST FIPS 205".to_string(),
                primitive_type: "Signature".to_string(),
                public_key_bytes: 48,
                ciphertext_or_signature_bytes: 35664,
                classical_equivalent_bytes: 96,
                expansion_factor: 371.5,
            }),
            "SLHDSA256S" | "SPHINCS256S" => Some(PqcAlgorithmSpec {
                name: "SLH-DSA-256s".to_string(),
                standard: "NIST FIPS 205".to_string(),
                primitive_type: "Signature".to_string(),
                public_key_bytes: 64,
                ciphertext_or_signature_bytes: 29792,
                classical_equivalent_bytes: 128,
                expansion_factor: 232.8,
            }),
            "SLHDSA256F" | "SPHINCS256F" => Some(PqcAlgorithmSpec {
                name: "SLH-DSA-256f".to_string(),
                standard: "NIST FIPS 205".to_string(),
                primitive_type: "Signature".to_string(),
                public_key_bytes: 64,
                ciphertext_or_signature_bytes: 49856,
                classical_equivalent_bytes: 128,
                expansion_factor: 389.5,
            }),

            // Draft FIPS 206 (FN-DSA / Falcon padded signatures)
            "FNDSA512" | "FALCON512" => Some(PqcAlgorithmSpec {
                name: "FN-DSA-512".to_string(),
                standard: "Draft FIPS 206".to_string(),
                primitive_type: "Signature".to_string(),
                public_key_bytes: 897,
                ciphertext_or_signature_bytes: 666,
                classical_equivalent_bytes: 64,
                expansion_factor: 10.4,
            }),
            "FNDSA1024" | "FALCON1024" => Some(PqcAlgorithmSpec {
                name: "FN-DSA-1024".to_string(),
                standard: "Draft FIPS 206".to_string(),
                primitive_type: "Signature".to_string(),
                public_key_bytes: 1793,
                ciphertext_or_signature_bytes: 1280,
                classical_equivalent_bytes: 96,
                expansion_factor: 13.3,
            }),

            // Draft FIPS 207 (HQC backup code-based KEM, NIST 2025/2026 spec)
            "HQC128" => Some(PqcAlgorithmSpec {
                name: "HQC-128".to_string(),
                standard: "Draft FIPS 207".to_string(),
                primitive_type: "KEM".to_string(),
                public_key_bytes: 2249,
                ciphertext_or_signature_bytes: 4433,
                classical_equivalent_bytes: 32,
                expansion_factor: 70.3,
            }),
            "HQC192" => Some(PqcAlgorithmSpec {
                name: "HQC-192".to_string(),
                standard: "Draft FIPS 207".to_string(),
                primitive_type: "KEM".to_string(),
                public_key_bytes: 4522,
                ciphertext_or_signature_bytes: 8978,
                classical_equivalent_bytes: 32,
                expansion_factor: 141.3,
            }),
            "HQC256" => Some(PqcAlgorithmSpec {
                name: "HQC-256".to_string(),
                standard: "Draft FIPS 207".to_string(),
                primitive_type: "KEM".to_string(),
                public_key_bytes: 7245,
                ciphertext_or_signature_bytes: 14421,
                classical_equivalent_bytes: 32,
                expansion_factor: 226.4,
            }),

            // Hybrid Key Exchange Groups (IETF TLS 1.3 Hybrid)
            "X25519MLKEM768" | "HYBRIDKEM" => Some(PqcAlgorithmSpec {
                name: "X25519 + ML-KEM-768".to_string(),
                standard: "IETF Hybrid TLS 1.3".to_string(),
                primitive_type: "Hybrid".to_string(),
                public_key_bytes: 1216, // 32 + 1184
                ciphertext_or_signature_bytes: 1120, // 32 + 1088
                classical_equivalent_bytes: 32,
                expansion_factor: 38.0,
            }),
            "SECP256R1MLKEM768" | "P256MLKEM768" => Some(PqcAlgorithmSpec {
                name: "SecP256r1 + ML-KEM-768".to_string(),
                standard: "IETF Hybrid TLS 1.3".to_string(),
                primitive_type: "Hybrid".to_string(),
                public_key_bytes: 1249, // 65 + 1184
                ciphertext_or_signature_bytes: 1153, // 65 + 1088
                classical_equivalent_bytes: 65,
                expansion_factor: 19.2,
            }),
            "SECP384R1MLKEM1024" | "P384MLKEM1024" => Some(PqcAlgorithmSpec {
                name: "SecP384r1 + ML-KEM-1024".to_string(),
                standard: "IETF Hybrid TLS 1.3".to_string(),
                primitive_type: "Hybrid".to_string(),
                public_key_bytes: 1665, // 97 + 1568
                ciphertext_or_signature_bytes: 1665, // 97 + 1568
                classical_equivalent_bytes: 97,
                expansion_factor: 17.2,
            }),

            // Classical Baselines
            "RSA2048" => Some(PqcAlgorithmSpec {
                name: "RSA-2048".to_string(),
                standard: "PKCS #1 v2.2".to_string(),
                primitive_type: "Classical".to_string(),
                public_key_bytes: 256,
                ciphertext_or_signature_bytes: 256,
                classical_equivalent_bytes: 256,
                expansion_factor: 1.0,
            }),
            "ECDSA256" | "P256" => Some(PqcAlgorithmSpec {
                name: "ECDSA secp256r1".to_string(),
                standard: "SEC 2".to_string(),
                primitive_type: "Classical".to_string(),
                public_key_bytes: 65,
                ciphertext_or_signature_bytes: 64,
                classical_equivalent_bytes: 64,
                expansion_factor: 1.0,
            }),
            _ => None,
        }
    }

    /// Evaluates fragmentation risk given an algorithm, MTU size, and IP version
    pub fn analyze(algo: &str, mtu: Option<usize>, is_ipv6: bool) -> MtuAnalysisResult {
        let spec = Self::get_algorithm_spec(algo).unwrap_or_else(|| PqcAlgorithmSpec {
            name: algo.to_string(),
            standard: "Custom Cryptographic Profile".to_string(),
            primitive_type: "Asymmetric".to_string(),
            public_key_bytes: 1184, // default to ML-KEM-768 dimensions
            ciphertext_or_signature_bytes: 1088,
            classical_equivalent_bytes: 32,
            expansion_factor: 37.0,
        });

        // RFC 8200 mandates minimum 1280 B MTU for IPv6; RFC 791 mandates 576 B for IPv4.
        let min_mtu = if is_ipv6 { 1280 } else { 576 };
        let mtu_bytes = mtu.unwrap_or(1500).max(min_mtu);
        let ip_header_bytes = if is_ipv6 { 40 } else { 20 };
        let tcp_header_bytes = 32; // 20 standard + 12 options (timestamps/SACK)
        let tls_record_overhead = 5;

        let mss = mtu_bytes.saturating_sub(ip_header_bytes + tcp_header_bytes);
        let effective_mss = mss.saturating_sub(tls_record_overhead).max(1);

        // Distinguish KEM/Hybrid key-exchange flights from Signature certificate-chain flights:
        // - KEM / Hybrid: ClientHello (ek + ~280 B TLS extensions) + ServerHello (ct + ~180 B framing)
        // - Signature / Classical: Certificate + CertificateVerify flight (X.509 ASN.1 ~850 B + pk + sig)
        let (key_exchange, sig, full_handshake_bytes) = match spec.primitive_type.as_str() {
            "KEM" | "Hybrid" => {
                let kex_total = spec.public_key_bytes + spec.ciphertext_or_signature_bytes;
                let tls_framing = 460; // ClientHello + ServerHello fixed headers & extensions
                (spec.public_key_bytes, spec.ciphertext_or_signature_bytes, kex_total + tls_framing)
            }
            "Signature" => {
                let cert_asn1_overhead = 850; // Base X.509 DER framing + extensions
                let kex_share = 32; // Classical X25519 key share baseline
                (kex_share, spec.ciphertext_or_signature_bytes, kex_share + cert_asn1_overhead + spec.public_key_bytes + spec.ciphertext_or_signature_bytes)
            }
            _ => {
                let cert_asn1_overhead = 850;
                (spec.public_key_bytes, spec.ciphertext_or_signature_bytes, spec.public_key_bytes + spec.ciphertext_or_signature_bytes + cert_asn1_overhead)
            }
        };

        let packets_required = full_handshake_bytes.div_ceil(effective_mss);
        let is_fragmented = packets_required > 1;

        // Middlebox drop risk & RFC 6928 initcwnd=10 RTT latency multiplier
        let extra_rtts = packets_required.saturating_sub(1) / 10;
        let (risk_level, drop_prob, base_latency_mult) = match packets_required {
            1 => ("LOW", 0.05, 1.0),
            2 => ("MODERATE", 1.80, 1.15),
            3..=5 => ("HIGH", 8.40, 1.35),
            _ => ("CRITICAL", 24.50, 1.85),
        };
        let latency_mult = ((base_latency_mult + extra_rtts as f64) * 100.0).round() / 100.0;

        let mut mitigations = Vec::new();
        if is_fragmented {
            mitigations.push(format!("Payload ({} B) exceeds MSS ({} B). TCP segmentation into {} packets required.",
                full_handshake_bytes, effective_mss, packets_required));
        }
        if packets_required >= 3 {
            mitigations.push("Enable RFC 8879 TLS Certificate Compression (zlib/brotli/zstd) on edge reverse proxies to reduce certificate chain byte overhead.".to_string());
            mitigations.push("Configure TCP MSS Clamping on border firewalls and VPN concentrators to avoid MTU black-hole drops.".to_string());
        }
        if spec.name.contains("SLH-DSA") {
            mitigations.push("Avoid stateless hash-based SLH-DSA for interactive TLS handshakes; reserve for offline firmware and code signing due to severe MTU packet bloat.".to_string());
        }
        if mitigations.is_empty() {
            mitigations.push("Handshake payload fits inside a single standard Ethernet frame. Zero packet fragmentation risk.".to_string());
        }

        MtuAnalysisResult {
            algorithm: spec.name,
            mtu_bytes,
            ip_version: if is_ipv6 { "IPv6".to_string() } else { "IPv4".to_string() },
            max_segment_size_bytes: effective_mss,
            key_exchange_bytes: key_exchange,
            signature_bytes: sig,
            full_handshake_payload_bytes: full_handshake_bytes,
            packets_required,
            is_fragmented,
            fragmentation_risk_level: risk_level.to_string(),
            middlebox_drop_probability_percent: drop_prob,
            latency_multiplier: latency_mult,
            mitigations,
        }
    }

    /// Formats report as clean Markdown
    pub fn format_markdown(res: &MtuAnalysisResult) -> String {
        let mut out = String::new();
        out.push_str("# Post-Quantum Network MTU & Fragmentation Analysis\n\n");
        out.push_str(&format!("- **Algorithm**: `{}`\n", res.algorithm));
        out.push_str(&format!("- **Target MTU**: `{} bytes` ({})\n", res.mtu_bytes, res.ip_version));
        out.push_str(&format!("- **Effective MSS**: `{} bytes`\n", res.max_segment_size_bytes));
        out.push_str(&format!("- **Total Handshake Payload**: `{} bytes`\n", res.full_handshake_payload_bytes));
        out.push_str(&format!("- **Packets Required**: `{}` ({})\n", res.packets_required, if res.is_fragmented { "FRAGMENTED" } else { "SINGLE PACKET" }));
        out.push_str(&format!("- **Fragmentation Risk Level**: `{}`\n", res.fragmentation_risk_level));
        out.push_str(&format!("- **Middlebox Drop Probability**: `{:.1}%`\n", res.middlebox_drop_probability_percent));
        out.push_str(&format!("- **Estimated Latency Multiplier**: `{:.2}x`\n\n", res.latency_multiplier));

        out.push_str("### Mitigations & Best Practices\n");
        for m in &res.mitigations {
            out.push_str(&format!("- {}\n", m));
        }

        out
    }
}
