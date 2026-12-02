//! Deep X.509 & ASN.1 DER / PEM Certificate Analyzer
//!
//! Inspects cryptographic certificate artifacts (`.pem`, `.crt`, `.cer`, `.der`) to extract
//! subject and issuer distinguished names, public key types and bit lengths (RSA, ECC, DSA),
//! signature algorithms (flagging deprecated MD5 and SHA-1 signatures), validity periods,
//! and evaluates post-quantum vulnerability status against Shor's algorithm.

use std::path::Path;
use crate::scanner::orchestrator::ComprehensiveFinding;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProblematicCaMatch {
    pub ca_name: String,
    pub status: String,
    pub severity: String,
    pub reason: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ParsedCertificate {
    pub subject: String,
    pub issuer: String,
    pub public_key_algorithm: String,
    pub key_size_bits: usize,
    pub signature_algorithm: String,
    pub signature_oid: String,
    pub is_quantum_safe: bool,
    pub is_weak_signature: bool,
    pub is_expired: bool,
    pub expiration_str: String,
    pub problematic_ca: Option<ProblematicCaMatch>,
}

pub struct CertificateScanner;

impl CertificateScanner {
    /// Inspect a given file path and content; if it is a certificate, perform deep analysis.
    pub fn scan_certificate_file(path: &Path, content: &str, raw_bytes: Option<&[u8]>) -> Vec<ComprehensiveFinding> {
        let ext = path.extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();

        let is_cert_file = ext == "pem" || ext == "crt" || ext == "cer" || ext == "der";
        let has_pem_header = content.contains("-----BEGIN CERTIFICATE-----")
            || content.contains("-----BEGIN X509 CERTIFICATE-----")
            || content.contains("-----BEGIN TRUSTED CERTIFICATE-----");

        if !is_cert_file && !has_pem_header {
            return Vec::new();
        }

        let path_str = path.to_string_lossy().to_string();
        let mut findings = Vec::new();

        // 1. Parse PEM blocks
        if has_pem_header {
            for (idx, block) in Self::extract_pem_blocks(content).iter().enumerate() {
                if let Some(cert) = Self::parse_der_bytes(block) {
                    findings.extend(Self::cert_to_findings(&path_str, idx + 1, &cert));
                }
            }
        } else if let Some(bytes) = raw_bytes {
            // 2. Binary DER certificate
            if let Some(cert) = Self::parse_der_bytes(bytes) {
                findings.extend(Self::cert_to_findings(&path_str, 1, &cert));
            }
        }

        // Also check if certificate text contains problematic CA indicators
        if let Some(ca) = Self::check_problematic_ca(content) {
            if !findings.iter().any(|f| f.rule_id == Some("PQC-CERT-PROBLEMATIC-CA".to_string())) {
                findings.push(ComprehensiveFinding {
                    file_path: path_str.clone(),
                    vulnerability_class: "Distrusted or Compromised Certificate Authority".to_string(),
                    description: format!(
                        "Certificate file contains artifacts from problematic Certificate Authority '{}' (Status: {}, Severity: {}). Reason: {}",
                        ca.ca_name, ca.status, ca.severity, ca.reason
                    ),
                    severity: ca.severity.clone(),
                    line_number: 1,
                    remediation: "Immediately revoke and replace certificates issued by this CA with a trusted WebPKI authority or post-quantum internal PKI.".to_string(),
                    rule_id: Some("PQC-CERT-PROBLEMATIC-CA".to_string()),
                    quantum_risk: Some("VULNERABLE".to_string()),
                    confidence: Some("HIGH".to_string()),
                    snippet: Some(format!("Problematic CA: {}", ca.ca_name)),
                    column_number: Some(1),
                    fingerprint: Some(format!("pqc-cert-ca:{}:{}", path_str, ca.ca_name)),
                });
            }
        }

        findings
    }

    /// Extract Base64-decoded DER bytes from all PEM certificate blocks in text.
    fn extract_pem_blocks(text: &str) -> Vec<Vec<u8>> {
        let mut blocks = Vec::new();
        let mut expected_end: Option<&'static str> = None;
        let mut b64_accumulator = String::new();

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed == "-----BEGIN CERTIFICATE-----" {
                expected_end = Some("-----END CERTIFICATE-----");
                b64_accumulator.clear();
            } else if trimmed == "-----BEGIN X509 CERTIFICATE-----" {
                expected_end = Some("-----END X509 CERTIFICATE-----");
                b64_accumulator.clear();
            } else if trimmed == "-----BEGIN TRUSTED CERTIFICATE-----" {
                expected_end = Some("-----END TRUSTED CERTIFICATE-----");
                b64_accumulator.clear();
            } else if expected_end == Some(trimmed) {
                expected_end = None;
                if let Some(der) = Self::decode_base64(&b64_accumulator) {
                    blocks.push(der);
                }
                b64_accumulator.clear();
            } else if expected_end.is_some() {
                b64_accumulator.push_str(trimmed);
            }
        }

        blocks
    }

    /// Pure-Rust standard Base64 decoder
    pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(input.len() * 3 / 4);
        let mut buf = 0u32;
        let mut bits = 0;

        for &b in input.as_bytes() {
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' | b'\r' | b'\n' | b' ' => continue,
                _ => return None,
            } as u32;

            buf = (buf << 6) | val;
            bits += 6;

            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xFF) as u8);
            }
        }

        Some(out)
    }

    /// Parse a single DER Tag-Length-Value element returning `(tag, value_slice, total_bytes_consumed)`.
    fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], usize)> {
        if data.len() < 2 {
            return None;
        }
        let tag = data[0];
        let (len, len_bytes) = Self::read_asn1_length(&data[1..])?;
        let val_start = 1 + len_bytes;
        let end = val_start.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        Some((tag, &data[val_start..end], end))
    }

    /// Decode an ASN.1 X.509 `Name` SEQUENCE into a compact distinguished name string (e.g. `CN=..., O=...`).
    fn parse_x509_name(name_seq_val: &[u8]) -> Option<String> {
        let mut parts = Vec::new();
        let mut cur = name_seq_val;
        while let Some((tag, set_val, used)) = Self::read_der_tlv(cur) {
            cur = &cur[used..];
            if tag != 0x31 {
                continue;
            }
            let mut rdn_cur = set_val;
            while let Some((attr_tag, attr_val, attr_used)) = Self::read_der_tlv(rdn_cur) {
                rdn_cur = &rdn_cur[attr_used..];
                if attr_tag != 0x30 {
                    continue;
                }
                if let Some((oid_tag, oid_bytes, oid_used)) = Self::read_der_tlv(attr_val) {
                    if oid_tag == 0x06 {
                        if let Some((_val_tag, val_bytes, _)) = Self::read_der_tlv(&attr_val[oid_used..]) {
                            if let Ok(s) = std::str::from_utf8(val_bytes) {
                                let label = match oid_bytes {
                                    [0x55, 0x04, 0x03] => Some("CN"),
                                    [0x55, 0x04, 0x0a] => Some("O"),
                                    [0x55, 0x04, 0x0b] => Some("OU"),
                                    [0x55, 0x04, 0x06] => Some("C"),
                                    _ => None,
                                };
                                if let Some(lbl) = label {
                                    parts.push(format!("{}={}", lbl, s));
                                }
                            }
                        }
                    }
                }
            }
        }
        if parts.is_empty() { None } else { Some(parts.join(", ")) }
    }

    /// Extract exact RSA modulus bit length from ASN.1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, ... }`.
    fn parse_rsa_modulus_bits(spki_bitstring_val: &[u8]) -> Option<usize> {
        if spki_bitstring_val.len() < 4 {
            return None;
        }
        let inner = &spki_bitstring_val[1..];
        let (seq_tag, seq_val, _) = Self::read_der_tlv(inner)?;
        if seq_tag != 0x30 {
            return None;
        }
        let (mod_tag, mod_bytes, _) = Self::read_der_tlv(seq_val)?;
        if mod_tag != 0x02 || mod_bytes.is_empty() {
            return None;
        }
        let trimmed = if mod_bytes[0] == 0 && mod_bytes.len() > 1 {
            &mod_bytes[1..]
        } else {
            mod_bytes
        };
        let bit_len = (trimmed.len() * 8).saturating_sub(trimmed[0].leading_zeros() as usize);
        if bit_len >= 256 { Some(bit_len) } else { None }
    }

    /// Parses ASN.1 DER certificate structure:
    /// Certificate ::= SEQUENCE { tbsCertificate TBSCertificate, signatureAlgorithm AlgorithmIdentifier, signatureValue BIT STRING }
    pub fn parse_der_bytes(der: &[u8]) -> Option<ParsedCertificate> {
        if der.len() < 32 || der[0] != 0x30 {
            return None; // Not an ASN.1 SEQUENCE
        }

        let mut pos = 0;
        let (_, cert_len_bytes) = Self::read_asn1_length(&der[1..])?;
        pos += 1 + cert_len_bytes;

        // TBSCertificate SEQUENCE
        if pos >= der.len() || der[pos] != 0x30 {
            return None;
        }
        let (tbs_len, tbs_len_bytes) = Self::read_asn1_length(&der[pos + 1..])?;
        let tbs_val_start = pos + 1 + tbs_len_bytes;
        let tbs_end = tbs_val_start
            .checked_add(tbs_len)
            .unwrap_or(der.len())
            .min(der.len());
        if pos >= tbs_end || tbs_val_start > tbs_end {
            return None;
        }
        let tbs_data = &der[pos..tbs_end];
        let tbs_body = &der[tbs_val_start..tbs_end];

        // Walk TBSCertificate children in strict X.509 RFC 5280 TLV order
        let mut tbs_cursor = tbs_body;
        if let Some((tag, _, used)) = Self::read_der_tlv(tbs_cursor) {
            if tag == 0xA0 {
                tbs_cursor = &tbs_cursor[used..];
            }
        }
        let mut parsed_tbs_sig_alg: Option<&[u8]> = None;
        let mut parsed_issuer: Option<String> = None;
        let mut parsed_validity: Option<&[u8]> = None;
        let mut parsed_subject: Option<String> = None;
        let mut parsed_spki_alg: Option<&[u8]> = None;
        let mut parsed_spki_key: Option<&[u8]> = None;

        if let Some((tag, _, used)) = Self::read_der_tlv(tbs_cursor) {
            if tag == 0x02 {
                tbs_cursor = &tbs_cursor[used..];
                if let Some((sig_tag, sig_val, s_used)) = Self::read_der_tlv(tbs_cursor) {
                    if sig_tag == 0x30 {
                        parsed_tbs_sig_alg = Some(sig_val);
                        tbs_cursor = &tbs_cursor[s_used..];
                        if let Some((iss_tag, iss_val, i_used)) = Self::read_der_tlv(tbs_cursor) {
                            if iss_tag == 0x30 {
                                parsed_issuer = Self::parse_x509_name(iss_val);
                                tbs_cursor = &tbs_cursor[i_used..];
                                if let Some((val_tag, val_slice, v_used)) = Self::read_der_tlv(tbs_cursor) {
                                    if val_tag == 0x30 {
                                        parsed_validity = Some(val_slice);
                                        tbs_cursor = &tbs_cursor[v_used..];
                                        if let Some((sub_tag, sub_val, sub_used)) = Self::read_der_tlv(tbs_cursor) {
                                            if sub_tag == 0x30 {
                                                parsed_subject = Self::parse_x509_name(sub_val);
                                                tbs_cursor = &tbs_cursor[sub_used..];
                                                if let Some((spki_tag, spki_val, _)) = Self::read_der_tlv(tbs_cursor) {
                                                    if spki_tag == 0x30 {
                                                        if let Some((alg_tag, alg_val, alg_used)) = Self::read_der_tlv(spki_val) {
                                                            if alg_tag == 0x30 {
                                                                parsed_spki_alg = Some(alg_val);
                                                                if let Some((pk_tag, pk_val, _)) = Self::read_der_tlv(&spki_val[alg_used..]) {
                                                                    if pk_tag == 0x03 {
                                                                        parsed_spki_key = Some(pk_val);
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let sig_lookup = if tbs_end < der.len() {
            Self::read_der_tlv(&der[tbs_end..])
                .and_then(|(tag, val, _)| if tag == 0x30 { Some(val) } else { None })
                .unwrap_or(&der[tbs_end..])
        } else {
            parsed_tbs_sig_alg.unwrap_or(tbs_data)
        };
        let spki_alg_region = parsed_spki_alg.unwrap_or(tbs_data);

        // Signature OID lookup strictly within parsed Certificate signatureAlgorithm
        let has_md5 = Self::find_subslice(sig_lookup, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04]).is_some();
        let has_sha1 = Self::find_subslice(sig_lookup, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05]).is_some();
        let has_sha256_rsa = Self::find_subslice(sig_lookup, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]).is_some();
        let has_sha384_rsa = Self::find_subslice(sig_lookup, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]).is_some();
        let has_sha512_rsa = Self::find_subslice(sig_lookup, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]).is_some();
        let has_ecdsa_sha256 = Self::find_subslice(sig_lookup, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]).is_some();
        let has_ecdsa_sha384 = Self::find_subslice(sig_lookup, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]).is_some();
        let has_ecdsa_sha512 = Self::find_subslice(sig_lookup, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04]).is_some();
        let has_rsassa_pss = Self::find_subslice(sig_lookup, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]).is_some();
        let has_dsa_sha1 = Self::find_subslice(sig_lookup, &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03]).is_some();
        let has_dsa_sha256 = Self::find_subslice(sig_lookup, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x02]).is_some();
        let sig_is_ed25519 = Self::find_subslice(sig_lookup, &[0x2b, 0x65, 0x70]).is_some();
        let sig_is_ed448 = Self::find_subslice(sig_lookup, &[0x2b, 0x65, 0x71]).is_some();
        let sig_is_mldsa44 = Self::find_subslice(sig_lookup, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]).is_some();
        let sig_is_mldsa65 = Self::find_subslice(sig_lookup, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]).is_some();
        let sig_is_mldsa87 = Self::find_subslice(sig_lookup, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]).is_some();
        let sig_is_slh_dsa = Self::find_subslice(sig_lookup, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03]).is_some()
            || Self::find_subslice(sig_lookup, &[0x2b, 0xce, 0x0f, 0x06]).is_some();
        let sig_is_falcon512 = Self::find_subslice(sig_lookup, &[0x2b, 0xce, 0x0f, 0x03, 0x01]).is_some();
        let sig_is_falcon1024 = Self::find_subslice(sig_lookup, &[0x2b, 0xce, 0x0f, 0x03, 0x04]).is_some();

        // Subject Public Key Algorithm evaluated strictly in SubjectPublicKeyInfo
        let is_rsa = Self::find_subslice(spki_alg_region, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]).is_some()
            || Self::find_subslice(spki_alg_region, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]).is_some();
        let is_dsa = Self::find_subslice(spki_alg_region, &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01]).is_some();
        let is_ec = Self::find_subslice(spki_alg_region, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]).is_some();
        let pk_is_x25519 = Self::find_subslice(spki_alg_region, &[0x2b, 0x65, 0x6e]).is_some();
        let pk_is_x448 = Self::find_subslice(spki_alg_region, &[0x2b, 0x65, 0x6f]).is_some();
        let pk_is_ed25519 = Self::find_subslice(spki_alg_region, &[0x2b, 0x65, 0x70]).is_some();
        let pk_is_ed448 = Self::find_subslice(spki_alg_region, &[0x2b, 0x65, 0x71]).is_some();
        let ec_curve_bits = if Self::find_subslice(spki_alg_region, &[0x2b, 0x81, 0x04, 0x00, 0x23]).is_some() {
            521
        } else if Self::find_subslice(spki_alg_region, &[0x2b, 0x81, 0x04, 0x00, 0x22]).is_some() {
            384
        } else {
            256
        };

        let is_mldsa44 = Self::find_subslice(spki_alg_region, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]).is_some();
        let is_mldsa65 = Self::find_subslice(spki_alg_region, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]).is_some();
        let is_mldsa87 = Self::find_subslice(spki_alg_region, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]).is_some();
        let is_mlkem512 = Self::find_subslice(spki_alg_region, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01]).is_some();
        let is_mlkem768 = Self::find_subslice(spki_alg_region, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02]).is_some();
        let is_mlkem1024 = Self::find_subslice(spki_alg_region, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03]).is_some();
        let is_falcon512 = Self::find_subslice(spki_alg_region, &[0x2b, 0xce, 0x0f, 0x03, 0x01]).is_some();
        let is_falcon1024 = Self::find_subslice(spki_alg_region, &[0x2b, 0xce, 0x0f, 0x03, 0x04]).is_some();
        let is_dilithium = Self::find_subslice(spki_alg_region, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x02, 0x82, 0x0b, 0x07]).is_some();
        let is_sphincs = Self::find_subslice(spki_alg_region, &[0x2b, 0xce, 0x0f, 0x06]).is_some();
        let is_composite = Self::find_subslice(spki_alg_region, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x02, 0x82, 0x0b, 0x0c]).is_some()
            || Self::find_subslice(spki_alg_region, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x23]).is_some();
        let is_pqc = is_mldsa44 || is_mldsa65 || is_mldsa87 || is_mlkem512 || is_mlkem768 || is_mlkem1024
            || is_falcon512 || is_falcon1024 || is_dilithium || is_sphincs || is_composite
            || Self::find_subslice(spki_alg_region, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03]).is_some()
            || Self::find_subslice(spki_alg_region, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04]).is_some();

        let (pk_algo, key_bits, is_qs) = if is_mldsa44 {
            ("ML-DSA-44 (NIST FIPS 204)", 256, true)
        } else if is_mldsa65 {
            ("ML-DSA-65 (NIST FIPS 204)", 384, true)
        } else if is_mldsa87 {
            ("ML-DSA-87 (NIST FIPS 204)", 512, true)
        } else if is_mlkem512 {
            ("ML-KEM-512 (NIST FIPS 203)", 256, true)
        } else if is_mlkem768 {
            ("ML-KEM-768 (NIST FIPS 203)", 384, true)
        } else if is_mlkem1024 {
            ("ML-KEM-1024 (NIST FIPS 203)", 512, true)
        } else if is_falcon512 {
            ("Falcon-512 (Lattice Signature)", 256, true)
        } else if is_falcon1024 {
            ("Falcon-1024 (Lattice Signature)", 512, true)
        } else if is_sphincs {
            ("SLH-DSA / SPHINCS+ (NIST FIPS 205)", 256, true)
        } else if is_dilithium {
            ("CRYSTALS-Dilithium (Round 3 PQC)", 256, true)
        } else if is_composite {
            ("Composite Hybrid PQC (Classical + Post-Quantum)", 384, true)
        } else if is_pqc {
            ("NIST ML-DSA / Post-Quantum Public Key", 256, true)
        } else if pk_is_x25519 {
            ("X25519 (Montgomery Curve)", 256, false)
        } else if pk_is_x448 {
            ("X448 (Montgomery Curve)", 448, false)
        } else if pk_is_ed25519 {
            ("Ed25519 (Edwards Curve)", 256, false)
        } else if pk_is_ed448 {
            ("Ed448 (Edwards Curve)", 448, false)
        } else if is_dsa {
            let dsa_bits = if der.len() > 700 { 2048 } else { 1024 };
            ("DSA (Finite Field)", dsa_bits, false)
        } else if is_rsa {
            let rsa_bits = parsed_spki_key
                .and_then(Self::parse_rsa_modulus_bits)
                .unwrap_or(if der.len() > 1000 { 4096 } else if der.len() > 500 { 2048 } else { 1024 });
            ("RSA", rsa_bits, false)
        } else if is_ec {
            ("ECDSA (Elliptic Curve)", ec_curve_bits, false)
        } else {
            ("Asymmetric Public Key (Classical)", 2048, false)
        };

        let (sig_algo, sig_oid, is_weak) = if has_md5 {
            ("md5WithRSAEncryption", "1.2.840.113549.1.1.4", true)
        } else if has_sha1 {
            ("sha1WithRSAEncryption", "1.2.840.113549.1.1.5", true)
        } else if has_dsa_sha1 {
            ("dsaWithSHA1", "1.2.840.10040.4.3", true)
        } else if has_dsa_sha256 {
            ("dsaWithSHA256", "2.16.840.1.101.3.4.3.2", false)
        } else if has_rsassa_pss {
            ("RSASSA-PSS", "1.2.840.113549.1.1.10", false)
        } else if has_sha256_rsa {
            ("sha256WithRSAEncryption", "1.2.840.113549.1.1.11", false)
        } else if has_sha384_rsa {
            ("sha384WithRSAEncryption", "1.2.840.113549.1.1.12", false)
        } else if has_sha512_rsa {
            ("sha512WithRSAEncryption", "1.2.840.113549.1.1.13", false)
        } else if has_ecdsa_sha512 {
            ("ecdsaWithSHA512", "1.2.840.10045.4.3.4", false)
        } else if has_ecdsa_sha384 {
            ("ecdsaWithSHA384", "1.2.840.10045.4.3.3", false)
        } else if has_ecdsa_sha256 {
            ("ecdsaWithSHA256", "1.2.840.10045.4.3.2", false)
        } else if sig_is_ed25519 {
            ("Ed25519", "1.3.101.112", false)
        } else if sig_is_ed448 {
            ("Ed448", "1.3.101.113", false)
        } else if sig_is_mldsa44 {
            ("ML-DSA-44", "2.16.840.1.101.3.4.3.17", false)
        } else if sig_is_mldsa65 {
            ("ML-DSA-65", "2.16.840.1.101.3.4.3.18", false)
        } else if sig_is_mldsa87 {
            ("ML-DSA-87", "2.16.840.1.101.3.4.3.19", false)
        } else if sig_is_falcon512 {
            ("Falcon-512", "1.3.9999.3.1", false)
        } else if sig_is_falcon1024 {
            ("Falcon-1024", "1.3.9999.3.4", false)
        } else if sig_is_slh_dsa {
            ("SLH-DSA (NIST FIPS 205)", "2.16.840.1.101.3.4.3.20", false)
        } else {
            ("Unknown / Standard Signature Algorithm", "1.2.840.113549.1.1.11", false)
        };

        let subject = parsed_subject.unwrap_or_else(|| {
            if let Some(cn_pos) = Self::find_subslice(tbs_data, &[0x55, 0x04, 0x03]) {
                if cn_pos + 4 < tbs_data.len() {
                    if let Some((str_len, len_bytes)) = Self::read_asn1_length(&tbs_data[cn_pos + 4..]) {
                        let val_start = cn_pos + 4 + len_bytes;
                        if val_start.checked_add(str_len).map(|end| end <= tbs_data.len()).unwrap_or(false) {
                            if let Ok(cn) = std::str::from_utf8(&tbs_data[val_start..val_start + str_len]) {
                                return format!("CN={}", cn);
                            }
                        }
                    }
                }
            }
            "CN=X.509 Certificate".to_string()
        });
        let issuer = parsed_issuer.unwrap_or_else(|| "Certificate Authority / Issuer".to_string());

        // Extract Validity ::= SEQUENCE { notBefore Time, notAfter Time } in TBS to avoid matching random key bytes
        let mut time_strings: Vec<(u8, String)> = Vec::new();
        let is_valid_asn1_time = |tag: u8, s: &str| -> bool {
            let valid_len = match tag {
                0x17 => (11..=17).contains(&s.len()),
                0x18 => (15..=23).contains(&s.len()),
                _ => false,
            };
            valid_len && (s.ends_with('Z') || s.contains('+') || s.contains('-'))
                && s.chars().all(|c| c.is_ascii_digit() || matches!(c, 'Z' | '+' | '-' | '.'))
        };

        if let Some(val_slice) = parsed_validity {
            if let Some((t1_tag, t1_bytes, used1)) = Self::read_der_tlv(val_slice) {
                if let Some((t2_tag, t2_bytes, _)) = Self::read_der_tlv(&val_slice[used1..]) {
                    if let (Ok(s1), Ok(s2)) = (std::str::from_utf8(t1_bytes), std::str::from_utf8(t2_bytes)) {
                        if is_valid_asn1_time(t1_tag, s1) && is_valid_asn1_time(t2_tag, s2) {
                            time_strings.push((t1_tag, s1.to_string()));
                            time_strings.push((t2_tag, s2.to_string()));
                        }
                    }
                }
            }
        }
        let mut i = 0;
        while time_strings.is_empty() && i + 6 < tbs_data.len() {
            if tbs_data[i] == 0x30 {
                if let Some((seq_len, seq_len_bytes)) = Self::read_asn1_length(&tbs_data[i + 1..]) {
                    let inner_start = i + 1 + seq_len_bytes;
                    let inner_end = inner_start.saturating_add(seq_len);
                    if (24..=64).contains(&seq_len) && inner_end <= tbs_data.len() && inner_start + 2 < inner_end {
                        let t1_tag = tbs_data[inner_start];
                        let t1_len = tbs_data[inner_start + 1] as usize;
                        let t1_val_start = inner_start + 2;
                        let t2_start = t1_val_start + t1_len;
                        if (t1_tag == 0x17 || t1_tag == 0x18) && t2_start + 2 <= inner_end {
                            let t2_tag = tbs_data[t2_start];
                            let t2_len = tbs_data[t2_start + 1] as usize;
                            let t2_val_start = t2_start + 2;
                            if (t2_tag == 0x17 || t2_tag == 0x18) && t2_val_start + t2_len == inner_end {
                                if let (Ok(s1), Ok(s2)) = (
                                    std::str::from_utf8(&tbs_data[t1_val_start..t1_val_start + t1_len]),
                                    std::str::from_utf8(&tbs_data[t2_val_start..t2_val_start + t2_len]),
                                ) {
                                    if is_valid_asn1_time(t1_tag, s1) && is_valid_asn1_time(t2_tag, s2) {
                                        time_strings.push((t1_tag, s1.to_string()));
                                        time_strings.push((t2_tag, s2.to_string()));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            i += 1;
        }

        let mut is_expired = false;
        let mut expiration_str = "Not Specified".to_string();

        if time_strings.len() >= 2 {
            let (tag, ref not_after) = time_strings[1];
            let (exp_year, exp_month, exp_day, exp_hour, exp_min, exp_sec) = if tag == 0x17 && not_after.len() >= 10 {
                let yy: u32 = not_after[0..2].parse().unwrap_or(0);
                let full_y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
                let mm: u32 = not_after[2..4].parse().unwrap_or(1);
                let dd: u32 = not_after[4..6].parse().unwrap_or(1);
                let hh: u32 = not_after[6..8].parse().unwrap_or(0);
                let mi: u32 = not_after[8..10].parse().unwrap_or(0);
                let ss: u32 = if not_after.len() >= 12 && not_after.as_bytes()[10].is_ascii_digit() && not_after.as_bytes()[11].is_ascii_digit() {
                    not_after[10..12].parse().unwrap_or(0)
                } else {
                    0
                };
                (full_y, mm, dd, hh, mi, ss)
            } else if tag == 0x18 && not_after.len() >= 12 {
                let yyyy: u32 = not_after[0..4].parse().unwrap_or(0);
                let mm: u32 = not_after[4..6].parse().unwrap_or(1);
                let dd: u32 = not_after[6..8].parse().unwrap_or(1);
                let hh: u32 = not_after[8..10].parse().unwrap_or(0);
                let mi: u32 = not_after[10..12].parse().unwrap_or(0);
                let ss: u32 = if not_after.len() >= 14 && not_after.as_bytes()[12].is_ascii_digit() && not_after.as_bytes()[13].is_ascii_digit() {
                    not_after[12..14].parse().unwrap_or(0)
                } else {
                    0
                };
                (yyyy, mm, dd, hh, mi, ss)
            } else {
                (2099, 1, 1, 0, 0, 0)
            };

            expiration_str = format!("{:04}-{:02}-{:02}", exp_year, exp_month, exp_day);

            // Compute current date/time dynamically from UNIX epoch timestamp on native targets (WASM falls back safely)
            #[cfg(not(target_arch = "wasm32"))]
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            #[cfg(target_arch = "wasm32")]
            let secs: u64 = 1767225600; // 2026-01-01T00:00:00Z baseline when system clock unavailable in wasm32
            let epoch_days = secs / 86400;
            let day_secs = (secs % 86400) as u32;
            let curr_hour = day_secs / 3600;
            let curr_min = (day_secs % 3600) / 60;
            let curr_sec = day_secs % 60;
            let mut y = 1970u32;
            let mut d = epoch_days as u32;
            #[allow(clippy::manual_is_multiple_of)]
            fn is_leap_year(y: u32) -> bool {
                (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
            }

            loop {
                let days_in_year = if is_leap_year(y) { 366 } else { 365 };
                if d < days_in_year { break; }
                d -= days_in_year;
                y += 1;
            }
            let month_days = [31u32, if is_leap_year(y) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
            let mut month = 1u32;
            for mdays in &month_days {
                if d < *mdays { break; }
                d -= mdays;
                month += 1;
            }
            let curr_year = y;
            let curr_month = month;
            let curr_day = d + 1;

            if (exp_year, exp_month, exp_day, exp_hour, exp_min, exp_sec)
                < (curr_year, curr_month, curr_day, curr_hour, curr_min, curr_sec)
            {
                is_expired = true;
            }
        }

        // Check for Problematic / Distrusted Certificate Authorities in TBS data
        let tbs_lossy_str = String::from_utf8_lossy(tbs_data);
        let problematic_ca = Self::check_problematic_ca(&tbs_lossy_str);

        Some(ParsedCertificate {
            subject,
            issuer,
            public_key_algorithm: pk_algo.to_string(),
            key_size_bits: key_bits,
            signature_algorithm: sig_algo.to_string(),
            signature_oid: sig_oid.to_string(),
            is_quantum_safe: is_qs,
            is_weak_signature: is_weak,
            is_expired,
            expiration_str,
            problematic_ca,
        })
    }

    fn read_asn1_length(data: &[u8]) -> Option<(usize, usize)> {
        if data.is_empty() { return None; }
        let initial = data[0];
        if initial < 0x80 {
            Some((initial as usize, 1))
        } else {
            let num_octets = (initial & 0x7F) as usize;
            if num_octets == 0 || num_octets > 4 || 1 + num_octets > data.len() { return None; }
            let mut len = 0usize;
            for &b in &data[1..1 + num_octets] {
                len = (len << 8) | (b as usize);
            }
            Some((len, 1 + num_octets))
        }
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() || haystack.len() < needle.len() {
            return None;
        }
        haystack.windows(needle.len()).position(|window| window == needle)
    }

    fn check_problematic_ca(haystack: &str) -> Option<ProblematicCaMatch> {
        let entries = [
            ("DigiNotar", &["diginotar"][..], "compromised", "CRITICAL", "Completely compromised in 2011; issued fraudulent wildcards for google.com; permanently revoked."),
            ("Symantec / VeriSign PKI", &["symantec", "verisign", "geotrust", "rapidssl", "thawte"][..], "distrusted", "HIGH", "Repeated misissuance of certificates and failure to follow baseline requirements; distrusted across major root stores."),
            ("WoSign / StartCom", &["wosign", "startcom", "startssl"][..], "distrusted", "HIGH", "Backdating certificates, undisclosed ownership relationships, and misissuance; removed from all major root stores."),
            ("CNNIC", &["cnnic", "china internet network information center"][..], "warning", "MEDIUM", "Issued unauthorized intermediate certificates used for MitM attacks; restricted trust in major browsers."),
            ("TrustCor Systems", &["trustcor"][..], "distrusted", "HIGH", "Ties to surveillance operations and lack of transparency; removed from Mozilla, Google Chrome, and Apple root stores."),
            ("TÜRKTRUST", &["turktrust", "türktrust"][..], "warning", "MEDIUM", "Inadvertently issued intermediate CA certificates used to generate fraudulent certificates for major domains."),
            ("Comodo (Legacy Misissuance)", &["comodo certification authority", "comodo ca limited"][..], "warning", "MEDIUM", "Historical security incidents where attackers obtained unauthorized certificates for major domains."),
            ("Camerfirma", &["camerfirma"][..], "distrusted", "HIGH", "Persistent compliance violations and failure to meet root program requirements; distrusted by Mozilla and Chrome."),
        ];

        let lower = haystack.to_lowercase();
        for (name, patterns, status, severity, reason) in entries {
            for pat in patterns {
                if lower.contains(pat) {
                    return Some(ProblematicCaMatch {
                        ca_name: name.to_string(),
                        status: status.to_string(),
                        severity: severity.to_string(),
                        reason: reason.to_string(),
                    });
                }
            }
        }
        None
    }

    fn cert_to_findings(file_path: &str, cert_idx: usize, cert: &ParsedCertificate) -> Vec<ComprehensiveFinding> {
        let mut findings = Vec::new();

        // 1. Problematic / Distrusted Certificate Authority check
        if let Some(ref ca) = cert.problematic_ca {
            findings.push(ComprehensiveFinding {
                file_path: file_path.to_string(),
                vulnerability_class: "Distrusted or Compromised Certificate Authority".to_string(),
                description: format!(
                    "X.509 Certificate [{}] was issued by problematic Certificate Authority '{}' (Status: {}, Severity: {}). Reason: {}",
                    cert.subject, ca.ca_name, ca.status, ca.severity, ca.reason
                ),
                severity: ca.severity.clone(),
                line_number: cert_idx as u32,
                remediation: "Immediately revoke and replace certificates issued by this CA with a trusted WebPKI authority or post-quantum internal PKI.".to_string(),
                rule_id: Some("PQC-CERT-PROBLEMATIC-CA".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Subject: {} | Problematic CA: {}", cert.subject, ca.ca_name)),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-cert-ca:{}:{}", file_path, ca.ca_name)),
            });
        }

        // 2. Weak signature check (MD5, SHA-1)
        if cert.is_weak_signature {
            findings.push(ComprehensiveFinding {
                file_path: file_path.to_string(),
                vulnerability_class: "Broken Certificate Signature Algorithm".to_string(),
                description: format!(
                    "X.509 Certificate [{}] uses cryptographically broken signature algorithm '{}' (OID: {}). Vulnerable to practical collision attacks.",
                    cert.subject, cert.signature_algorithm, cert.signature_oid
                ),
                severity: "CRITICAL".to_string(),
                line_number: cert_idx as u32,
                remediation: "Reissue certificate immediately with SHA-256 or SHA-384 signature algorithm.".to_string(),
                rule_id: Some("PQC-CERT-WEAK-SIG".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Subject: {} | SigAlg: {}", cert.subject, cert.signature_algorithm)),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-cert-sig:{}:{}", file_path, cert.signature_oid)),
            });
        }

        // 3. Quantum vulnerability check
        if !cert.is_quantum_safe {
            let sev = if cert.key_size_bits < 2048 { "CRITICAL" } else { "HIGH" };
            findings.push(ComprehensiveFinding {
                file_path: file_path.to_string(),
                vulnerability_class: "Quantum-Vulnerable X.509 Public Key Certificate".to_string(),
                description: format!(
                    "X.509 Certificate [{}] uses classical public key algorithm '{}' with {}-bit key. Subject to factorisation and discrete log forgery via Shor's algorithm on a Cryptanalytically Relevant Quantum Computer (CRQC).",
                    cert.subject, cert.public_key_algorithm, cert.key_size_bits
                ),
                severity: sev.to_string(),
                line_number: cert_idx as u32,
                remediation: "Plan migration to post-quantum certificates supporting NIST FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA).".to_string(),
                rule_id: Some("PQC-CERT-VULNERABLE".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Subject: {} | Key: {} {}-bit", cert.subject, cert.public_key_algorithm, cert.key_size_bits)),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-cert-pk:{}:{}:{}", file_path, cert.public_key_algorithm, cert.key_size_bits)),
            });
        } else {
            findings.push(ComprehensiveFinding {
                file_path: file_path.to_string(),
                vulnerability_class: "Post-Quantum Verified Certificate".to_string(),
                description: format!(
                    "X.509 Certificate [{}] is authenticated with post-quantum algorithms ({}). Resilient against quantum cryptographic attacks.",
                    cert.subject, cert.public_key_algorithm
                ),
                severity: "INFO".to_string(),
                line_number: cert_idx as u32,
                remediation: "Post-quantum certificate verified. Maintain expiration lifecycle.".to_string(),
                rule_id: Some("PQC-CERT-SAFE".to_string()),
                quantum_risk: Some("SAFE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Subject: {} | {}", cert.subject, cert.public_key_algorithm)),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-cert-safe:{}:{}", file_path, cert.public_key_algorithm)),
            });
        }

        // 4. Certificate Expiration Check
        if cert.is_expired {
            findings.push(ComprehensiveFinding {
                file_path: file_path.to_string(),
                vulnerability_class: "Expired X.509 Certificate".to_string(),
                description: format!(
                    "X.509 Certificate [{}] expired on '{}'. Expired certificates trigger trust chain rejection, SSL/TLS handshake failures, and service outages.",
                    cert.subject, cert.expiration_str
                ),
                severity: "HIGH".to_string(),
                line_number: cert_idx as u32,
                remediation: "Reissue and deploy updated certificate before production deployment.".to_string(),
                rule_id: Some("PQC-CERT-EXPIRED".to_string()),
                quantum_risk: Some(if cert.is_quantum_safe { "SAFE" } else { "VULNERABLE" }.to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("Subject: {} | Expired: {}", cert.subject, cert.expiration_str)),
                column_number: Some(1),
                fingerprint: Some(format!("pqc-cert-exp:{}:{}", file_path, cert.expiration_str)),
            });
        }

        findings
    }
}
