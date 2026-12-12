//! Hybrid & Dual-Key X.509 Composite Certificate Chain Validator
//!
//! Inspects ITU-T X.509 v3 certificates and certificate chains for compliance with
//! IETF RFC 10073 ("Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA)
//! for Use in X.509 Public Key Infrastructure"), RFC 10082 (CMS), RFC 9881/9909/9935,
//! RFC 9802 (HSS/XMSS), IETF PLANTS Merkle Tree Certificates (MTC), and Catalyst extensions.

use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeKeyComponent {
    pub role: String,
    pub algorithm: String,
    pub key_size_bits: usize,
    pub fips_standard: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeCertDetails {
    pub subject: String,
    pub issuer: String,
    pub serial_number: String,
    pub composite_oid: String,
    pub components: Vec<CompositeKeyComponent>,
    pub has_dual_signature: bool,
    pub has_catalyst_extension: bool,
    #[serde(rename = "is_rfc10073_compliant", alias = "is_rfc9758_compliant")]
    pub is_rfc10073_compliant: bool,
    pub path_validation_status: String,
    pub validity_not_after: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeCertReport {
    pub target_file_or_endpoint: String,
    pub certificates_evaluated: usize,
    pub overall_composite_readiness: String,
    pub certificates: Vec<CompositeCertDetails>,
    pub recommendations: Vec<String>,
}

pub struct CompositeCertValidator;

impl CompositeCertValidator {
    /// Evaluates certificate PEM/DER or structural descriptor
    pub fn audit_certificate(target_name: &str, raw_pem: &str) -> CompositeCertReport {
        let trimmed = raw_pem.trim();
        let has_pem_block = trimmed.contains("-----BEGIN CERTIFICATE-----");
        let is_rfc10073_oid = (37..=54).any(|arc| trimmed.contains(&format!("1.3.6.1.5.5.7.6.{}", arc)));
        let is_legacy_ibm_composite_oid = trimmed.contains("1.3.6.1.4.1.2.267.1.6");
        let is_cert_or_pem = has_pem_block
            || is_rfc10073_oid
            || is_legacy_ibm_composite_oid
            || trimmed.contains("1.3.6.1.4.1.44363.47.0")
            || trimmed.contains("1.2.840.113549.1.9.16.3.17")
            || trimmed.contains("1.3.6.1.5.5.7.6.34");

        if trimmed.is_empty() || !is_cert_or_pem {
            return CompositeCertReport {
                target_file_or_endpoint: target_name.to_string(),
                certificates_evaluated: 0,
                overall_composite_readiness: "NO_CERTIFICATE_DETECTED".to_string(),
                certificates: Vec::new(),
                recommendations: vec!["Provide valid Base64 PEM/DER X.509 certificate blocks or RFC 10073 OID descriptors for validation.".to_string()],
            };
        }

        let mut certs = Vec::new();
        if has_pem_block {
            // Decode real ASN.1 DER blocks when PEM certificates are supplied
            let blocks = Self::extract_pem_blocks(trimmed);
            for block in blocks {
                if let Some(parsed) = crate::scanner::certificate_scanner::CertificateScanner::parse_der_bytes(&block) {
                    let is_composite_sig = parsed.signature_oid.starts_with("1.3.6.1.5.5.7.6.")
                        && parsed.signature_oid["1.3.6.1.5.5.7.6.".len()..]
                            .parse::<u32>()
                            .is_ok_and(|n| (37..=54).contains(&n))
                        || parsed.public_key_algorithm.contains("Composite");
                    // Detect ITU-T X.509 Catalyst extensions in decoded DER bytes:
                    // 2.5.29.72 (subjectAltPublicKeyInfo = 06 03 55 1d 48),
                    // 2.5.29.73 (altSignatureAlgorithm = 06 03 55 1d 49),
                    // 2.5.29.74 (altSignatureValue = 06 03 55 1d 4a)
                    let has_catalyst = block.windows(5).any(|w| {
                        w == [0x06, 0x03, 0x55, 0x1d, 0x48]
                            || w == [0x06, 0x03, 0x55, 0x1d, 0x49]
                            || w == [0x06, 0x03, 0x55, 0x1d, 0x4a]
                    });
                    let components = vec![CompositeKeyComponent {
                        role: if is_composite_sig {
                            "Composite (Dual PQ + Classical)".to_string()
                        } else if parsed.is_quantum_safe {
                            "Primary (Standalone Post-Quantum)".to_string()
                        } else {
                            "Single-Key (Classical Only)".to_string()
                        },
                        algorithm: parsed.public_key_algorithm.clone(),
                        key_size_bits: parsed.key_size_bits,
                        fips_standard: if parsed.public_key_algorithm.contains("Merkle Tree") {
                            "IETF PLANTS draft-ietf-plants-merkle-tree-certs".to_string()
                        } else if is_composite_sig {
                            "IETF RFC 10073 / RFC 10082 (Composite ML-DSA)".to_string()
                        } else if parsed.public_key_algorithm.contains("SLH-DSA") {
                            "NIST FIPS 205 / IETF RFC 9909 (Hash-Based)".to_string()
                        } else if parsed.public_key_algorithm.contains("LMS") || parsed.public_key_algorithm.contains("XMSS") {
                            "NIST SP 800-208 / IETF RFC 9802 (Hash-Based)".to_string()
                        } else if parsed.public_key_algorithm.contains("ML-KEM") {
                            "NIST FIPS 203 / IETF RFC 9935".to_string()
                        } else if parsed.is_quantum_safe {
                            "NIST FIPS 204 / IETF RFC 9881".to_string()
                        } else {
                            "Legacy NIST SP 800-131A".to_string()
                        },
                    }];
                    certs.push(CompositeCertDetails {
                        subject: parsed.subject,
                        issuer: parsed.issuer,
                        serial_number: Self::sha256_colon_id(&block),
                        composite_oid: parsed.signature_oid,
                        components,
                        has_dual_signature: is_composite_sig || has_catalyst,
                        has_catalyst_extension: has_catalyst,
                        is_rfc10073_compliant: is_composite_sig,
                        path_validation_status: if parsed.is_expired {
                            "EXPIRED_CERTIFICATE".to_string()
                        } else if is_composite_sig {
                            "RFC10073_COMPOSITE_OID_MATCHED".to_string()
                        } else if parsed.is_quantum_safe {
                            "POST_QUANTUM_SINGLE_KEY".to_string()
                        } else {
                            "VULNERABLE_SINGLE_CLASSICAL_KEY".to_string()
                        },
                        validity_not_after: parsed.expiration_str,
                    });
                }
            }
        }

        if certs.is_empty() && (is_rfc10073_oid || is_legacy_ibm_composite_oid) {
            let (oid_label, is_std_comp) = if let Some((oid_str, classical_alg, classical_bits, pq_alg, pq_bits)) = Self::lookup_rfc10073_oid(trimmed) {
                (format!("{} ({} + {})", oid_str, pq_alg, classical_alg), (true, pq_alg, classical_alg, classical_bits, pq_bits))
            } else {
                (
                    "1.3.6.1.4.1.2.267.1.6 (Pre-standard Prototype OID — migrate to RFC 10073)".to_string(),
                    (false, "Dilithium3 / ML-DSA-65 (Prototype)", "RSA-3072", 3072usize, 15616usize),
                )
            };
            certs.push(CompositeCertDetails {
                subject: format!("CN={}", target_name),
                issuer: "OID Structural Descriptor (ASN.1 DER PEM absent)".to_string(),
                serial_number: Self::sha256_colon_id(trimmed.as_bytes()),
                composite_oid: oid_label,
                components: vec![
                    CompositeKeyComponent {
                        role: "Component-1 (Classical)".to_string(),
                        algorithm: is_std_comp.2.to_string(),
                        key_size_bits: is_std_comp.3,
                        fips_standard: "NIST SP 800-56B / SP 800-186".to_string(),
                    },
                    CompositeKeyComponent {
                        role: "Component-2 (Post-Quantum)".to_string(),
                        algorithm: is_std_comp.1.to_string(),
                        key_size_bits: is_std_comp.4,
                        fips_standard: "NIST FIPS 204 / IETF RFC 10073".to_string(),
                    },
                ],
                has_dual_signature: true,
                has_catalyst_extension: trimmed.contains("altSignature") || trimmed.contains("2.5.29.72") || trimmed.contains("2.5.29.73"),
                is_rfc10073_compliant: is_std_comp.0,
                path_validation_status: if is_std_comp.0 {
                    "DESCRIPTOR_MATCHED_RFC10073".to_string()
                } else {
                    "LEGACY_PROTOTYPE_COMPOSITE_OID".to_string()
                },
                validity_not_after: "Unparsed (no X.509 PEM block)".to_string(),
            });
        }

        if certs.is_empty() {
            return CompositeCertReport {
                target_file_or_endpoint: target_name.to_string(),
                certificates_evaluated: 0,
                overall_composite_readiness: "UNPARSED_INVALID_CERTIFICATE".to_string(),
                certificates: Vec::new(),
                recommendations: vec!["Supplied payload contained no valid ASN.1 DER X.509 certificate block to inspect.".to_string()],
            };
        }

        let any_expired = certs.iter().any(|c| c.path_validation_status == "EXPIRED_CERTIFICATE");
        let is_composite_result = certs.iter().any(|c| c.is_rfc10073_compliant || c.has_dual_signature);
        let is_pqc_single = !is_composite_result && certs.iter().all(|c| c.path_validation_status == "POST_QUANTUM_SINGLE_KEY");
        let readiness = if any_expired {
            "EXPIRED_CERTIFICATE_REJECTED".to_string()
        } else if is_composite_result && certs.iter().any(|c| c.is_rfc10073_compliant) {
            "RFC_10073_COMPOSITE_CERTIFIED".to_string()
        } else if is_composite_result {
            "PROTOTYPE_COMPOSITE_UPGRADE_REQUIRED".to_string()
        } else if is_pqc_single {
            "POST_QUANTUM_SINGLE_KEY".to_string()
        } else {
            "CLASSICAL_SINGLE_KEY_OBSOLETE".to_string()
        };

        let mut recommendations = Vec::new();
        if readiness == "RFC_10073_COMPOSITE_CERTIFIED" {
            recommendations.push("Certificate uses finalized IETF RFC 10073 composite ML-DSA + classical PKIX OIDs.".to_string());
            recommendations.push("Enforce dual-component signature verification across trust anchors.".to_string());
        } else if readiness == "PROTOTYPE_COMPOSITE_UPGRADE_REQUIRED" {
            recommendations.push("Migrate legacy prototype OID (1.3.6.1.4.1.2.267.*) to finalized IETF RFC 10073 OIDs (1.3.6.1.5.5.7.6.37..54).".to_string());
        } else if is_pqc_single {
            recommendations.push("Certificate uses standalone PQC (RFC 9881/9909/9935 or MTC); pair with RFC 10073 composite fallback if legacy validator compatibility is needed.".to_string());
        } else {
            recommendations.push("Re-issue certificate using IETF RFC 10073 composite OIDs (e.g. 1.3.6.1.5.5.7.6.45 id-MLDSA65-ECDSA-P256-SHA512), RFC 9909 SLH-DSA, or IETF PLANTS MTC.".to_string());
        }

        CompositeCertReport {
            target_file_or_endpoint: target_name.to_string(),
            certificates_evaluated: certs.len(),
            overall_composite_readiness: readiness,
            certificates: certs,
            recommendations,
        }
    }

    fn lookup_rfc10073_oid(text: &str) -> Option<(&'static str, &'static str, usize, &'static str, usize)> {
        const TABLE: &[(&str, &str, usize, &str, usize)] = &[
            ("1.3.6.1.5.5.7.6.37", "RSA-2048-PSS-SHA256", 2048, "ML-DSA-44", 10496),
            ("1.3.6.1.5.5.7.6.38", "RSA-2048-PKCS15-SHA256", 2048, "ML-DSA-44", 10496),
            ("1.3.6.1.5.5.7.6.39", "Ed25519-SHA512", 256, "ML-DSA-44", 10496),
            ("1.3.6.1.5.5.7.6.40", "ECDSA-P256-SHA256", 256, "ML-DSA-44", 10496),
            ("1.3.6.1.5.5.7.6.41", "RSA-3072-PSS-SHA512", 3072, "ML-DSA-65", 15616),
            ("1.3.6.1.5.5.7.6.42", "RSA-3072-PKCS15-SHA512", 3072, "ML-DSA-65", 15616),
            ("1.3.6.1.5.5.7.6.43", "RSA-4096-PSS-SHA512", 4096, "ML-DSA-65", 15616),
            ("1.3.6.1.5.5.7.6.44", "RSA-4096-PKCS15-SHA512", 4096, "ML-DSA-65", 15616),
            ("1.3.6.1.5.5.7.6.45", "ECDSA-P256-SHA512", 256, "ML-DSA-65", 15616),
            ("1.3.6.1.5.5.7.6.46", "ECDSA-P384-SHA512", 384, "ML-DSA-65", 15616),
            ("1.3.6.1.5.5.7.6.47", "ECDSA-brainpoolP256r1-SHA512", 256, "ML-DSA-65", 15616),
            ("1.3.6.1.5.5.7.6.48", "Ed25519-SHA512", 256, "ML-DSA-65", 15616),
            ("1.3.6.1.5.5.7.6.49", "ECDSA-P384-SHA512", 384, "ML-DSA-87", 20736),
            ("1.3.6.1.5.5.7.6.50", "ECDSA-brainpoolP384r1-SHA512", 384, "ML-DSA-87", 20736),
            ("1.3.6.1.5.5.7.6.51", "Ed448-SHAKE256", 448, "ML-DSA-87", 20736),
            ("1.3.6.1.5.5.7.6.52", "RSA-3072-PSS-SHA512", 3072, "ML-DSA-87", 20736),
            ("1.3.6.1.5.5.7.6.53", "RSA-4096-PSS-SHA512", 4096, "ML-DSA-87", 20736),
            ("1.3.6.1.5.5.7.6.54", "ECDSA-P521-SHA512", 521, "ML-DSA-87", 20736),
        ];
        TABLE.iter().copied().find(|(oid, _, _, _, _)| text.contains(oid))
    }

    fn sha256_colon_id(data: &[u8]) -> String {
        use sha2::{Sha256, Digest};
        let hash = Sha256::digest(data);
        hash[..6].iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(":")
    }

    fn extract_pem_blocks(text: &str) -> Vec<Vec<u8>> {
        let mut blocks = Vec::new();
        let mut in_cert = false;
        let mut b64 = String::new();
        for line in text.lines() {
            let t = line.trim();
            if t == "-----BEGIN CERTIFICATE-----" {
                in_cert = true;
                b64.clear();
            } else if t == "-----END CERTIFICATE-----" {
                in_cert = false;
                if let Some(decoded) = crate::scanner::certificate_scanner::CertificateScanner::decode_base64(&b64) {
                    if !decoded.is_empty() {
                        blocks.push(decoded);
                    }
                }
                b64.clear();
            } else if in_cert {
                b64.push_str(t);
            }
        }
        blocks
    }

    /// Formats the composite certificate report as readable Markdown
    pub fn format_markdown(report: &CompositeCertReport) -> String {
        let esc = |s: &str| s.replace('|', "\\|").replace('`', "'").replace(['\r', '\n'], " ");
        let mut md = String::new();
        md.push_str("# Hybrid & Dual-Key X.509 Composite Certificate Report\n\n");
        md.push_str(&format!("* **Target:** `{}`\n", esc(&report.target_file_or_endpoint)));
        md.push_str(&format!("* **Composite Posture:** `{}`\n", esc(&report.overall_composite_readiness)));
        md.push_str(&format!("* **Certificates Inspected:** {}\n\n", report.certificates_evaluated));

        for c in &report.certificates {
            md.push_str(&format!("### Subject: {}\n", esc(&c.subject)));
            md.push_str(&format!("* **Issuer:** {}\n", esc(&c.issuer)));
            md.push_str(&format!("* **Composite OID:** `{}`\n", esc(&c.composite_oid)));
            md.push_str(&format!("* **Dual Signature Attached:** {}\n", c.has_dual_signature));
            md.push_str(&format!("* **RFC 10073 Conformance:** {}\n", c.is_rfc10073_compliant));
            md.push_str(&format!("* **Chain Trust Status:** `{}`\n\n", esc(&c.path_validation_status)));

            md.push_str("| Component Role | Algorithm | Key Size | Standard |\n");
            md.push_str("| :--- | :--- | :--- | :--- |\n");
            for comp in &c.components {
                md.push_str(&format!("| {} | `{}` | {} bits | {} |\n",
                    esc(&comp.role), esc(&comp.algorithm), comp.key_size_bits, esc(&comp.fips_standard)
                ));
            }
            md.push('\n');
        }

        md.push_str("### Recommendations\n");
        for r in &report.recommendations {
            md.push_str(&format!("* {}\n", r));
        }
        md
    }
}
