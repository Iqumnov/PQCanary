//! Pure-Rust Enterprise Keystore & Credential Container Scanner (`#![forbid(unsafe_code)]`)
//!
//! Unpacks and audits cryptographic material inside real enterprise keystore containers
//! (WASM & native compatible, zero external crypto/OpenSSL subprocess required):
//! - **Java KeyStore (`.jks` magic `0xFEEDFEED` & `.jceks` magic `0xCECECECE`)**: Extracts
//!   cleartext X.509 certificate chains from both `PrivateKeyEntry` and `TrustedCertEntry`
//!   slots without needing the keystore password, auditing every cert via `CertificateScanner`.
//! - **PKCS#12 / PFX (`.p12`, `.pfx`)**: Inspects ASN.1 DER container OIDs for weak MAC
//!   digests (MD5/SHA-1) and weak PBES1/RC2/RC4/3DES bag encryption, plus audits any
//!   unencrypted embedded X.509 `certBag` certificates.
//! - **PKCS#7 / CMS Bundles (`.p7b`, `.p7c`, `.spc`, DER or PEM)**: Extracts all embedded
//!   X.509 certificates from `SignedData` and audits each certificate.
//! - **OpenSSH Keys (`*.pub`, `authorized_keys`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`)**:
//!   Parses OpenSSH wire format & `openssh-key-v1` private keys (extracting exact RSA bit-size,
//!   broken DSA, quantum-vulnerable ECDSA/Ed25519, and unencrypted `ciphername == "none"` keys).
//! - **Kubernetes TLS Secrets (`kind: Secret`, `type: kubernetes.io/tls` YAML)**: Decodes
//!   Base64 `tls.crt` / `ca.crt` entries and audits every embedded X.509 certificate.

use serde::{Deserialize, Serialize};
use std::path::Path;
use crate::scanner::certificate_scanner::CertificateScanner;
use crate::scanner::orchestrator::ComprehensiveFinding;
use crate::scanner::patterns::compute_finding_fingerprint;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystoreEntrySummary {
    pub container_format: String,
    pub alias_or_label: String,
    pub algorithm: String,
    pub key_size_bits: usize,
    pub is_quantum_safe: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystoreAuditReport {
    pub path: String,
    pub container_format: String,
    pub entries_inspected: usize,
    pub entries: Vec<KeystoreEntrySummary>,
    pub findings: Vec<ComprehensiveFinding>,
}

pub struct KeystoreScanner;

impl KeystoreScanner {
    /// Inspects a binary keystore (`.jks`, `.jceks`, `.p12`, `.pfx`, `.p7b`, `.p7c`, `.spc`).
    pub fn scan_binary_keystore(path: &str, bytes: &[u8]) -> KeystoreAuditReport {
        if bytes.len() >= 4 {
            let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if magic == 0xFEED_FEED || magic == 0xCECE_CECE {
                return Self::scan_jks(path, bytes, magic == 0xCECE_CECE);
            }
        }

        let low = path.to_ascii_lowercase();
        if low.ends_with(".p7b") || low.ends_with(".p7c") || low.ends_with(".spc")
            || bytes.starts_with(b"-----BEGIN PKCS7-----")
        {
            return Self::scan_pkcs7(path, bytes);
        }
        if low.ends_with(".p12") || low.ends_with(".pfx") || Self::looks_like_pkcs12_der(bytes) {
            return Self::scan_pkcs12(path, bytes);
        }
        if Self::looks_like_pkcs7_der(bytes) {
            return Self::scan_pkcs7(path, bytes);
        }

        // Fall back to text-based SSH / K8s secret inspection if UTF-8
        if let Ok(text) = std::str::from_utf8(bytes) {
            return Self::scan_text_keystore(Path::new(path), text);
        }

        KeystoreAuditReport {
            path: path.to_string(),
            container_format: "Unknown Binary".to_string(),
            entries_inspected: 0,
            entries: Vec::new(),
            findings: Vec::new(),
        }
    }

    /// Inspects text-based credential stores: OpenSSH public/private keys, `authorized_keys`,
    /// PEM PKCS#7 bundles, and Kubernetes `type: kubernetes.io/tls` Secrets.
    pub fn scan_text_keystore(path: &Path, content: &str) -> KeystoreAuditReport {
        let path_str = path.to_string_lossy().to_string();
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if content.contains("-----BEGIN PKCS7-----") {
            return Self::scan_pkcs7(&path_str, content.as_bytes());
        }

        if content.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
            return Self::scan_openssh_private_key(&path_str, content);
        }

        let is_ssh_pub = ext == "pub"
            || fname == "authorized_keys"
            || fname == "authorized_keys2"
            || fname.starts_with("id_rsa")
            || fname.starts_with("id_dsa")
            || fname.starts_with("id_ecdsa")
            || fname.starts_with("id_ed25519");
        if is_ssh_pub {
            return Self::scan_openssh_public_keys(&path_str, content);
        }

        if matches!(ext.as_str(), "yaml" | "yml")
            && content.contains("kind:")
            && content.contains("Secret")
            && (content.contains("kubernetes.io/tls") || content.contains("tls.crt:"))
        {
            return Self::scan_k8s_tls_secret(&path_str, content);
        }

        KeystoreAuditReport {
            path: path_str,
            container_format: "None".to_string(),
            entries_inspected: 0,
            entries: Vec::new(),
            findings: Vec::new(),
        }
    }

    // ─── 1. Java KeyStore (JKS 0xFEEDFEED / JCEKS 0xCECECECE) ───────────────

    fn scan_jks(path: &str, bytes: &[u8], is_jceks: bool) -> KeystoreAuditReport {
        let fmt = if is_jceks { "Java JCEKS KeyStore" } else { "Java JKS KeyStore" };
        let mut entries = Vec::new();
        let mut findings = Vec::new();
        let mut r = KsReader::new(bytes);

        let Ok(_magic) = r.u32() else {
            return Self::empty_report(path, fmt);
        };
        let Ok(version) = r.u32() else {
            return Self::empty_report(path, fmt);
        };
        let Ok(count) = r.u32() else {
            return Self::empty_report(path, fmt);
        };

        // Flag legacy JKS v1 or SHA-1/MD5 integrity MAC inherent to legacy JKS format
        if !is_jceks {
            let fp = compute_finding_fingerprint(path, "PQC-KEYSTORE-JKS-LEGACY", "jks-format");
            findings.push(ComprehensiveFinding {
                file_path: path.to_string(),
                vulnerability_class: "Legacy Java KeyStore (JKS) Format".to_string(),
                description: format!(
                    "KeyStore '{}' uses proprietary legacy JKS v{} format (SHA-1 integrity MAC and weak XOR/MD5 private key obfuscation, {} entry/entries).",
                    path, version, count
                ),
                severity: "MEDIUM".to_string(),
                line_number: 1,
                remediation: "Migrate Java KeyStore from legacy JKS to PKCS#12 with AES-256-GCM + SHA-256/SHA-384 PBES2 (`keytool -importkeystore -deststoretype PKCS12`) and plan ML-DSA/ML-KEM certificates.".to_string(),
                rule_id: Some("PQC-KEYSTORE-JKS-LEGACY".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("JKS v{} ({} entries)", version, count)),
                column_number: Some(1),
                fingerprint: Some(fp),
            });
        }

        let safe_count = (count as usize).min(1024);
        let mut cert_idx = 0usize;
        for _ in 0..safe_count {
            let Ok(tag) = r.u32() else { break };
            let Ok(alias) = r.utf8_u16() else { break };
            let Ok(_timestamp) = r.u64() else { break };

            match tag {
                1 => {
                    // PrivateKeyEntry: encrypted PrivateKeyInfo blob + cleartext certificate chain
                    let Ok(key_len) = r.u32() else { break };
                    if r.slice(key_len as usize).is_err() {
                        break;
                    }
                    let Ok(chain_len) = r.u32() else { break };
                    let safe_chain = (chain_len as usize).min(32);
                    for chain_pos in 0..safe_chain {
                        if version >= 2 && r.utf8_u16().is_err() {
                            break;
                        }
                        let Ok(cert_len) = r.u32() else { break };
                        let Ok(cert_der) = r.slice(cert_len as usize) else { break };
                        cert_idx += 1;
                        if let Some(parsed) = CertificateScanner::parse_der_bytes(cert_der) {
                            entries.push(KeystoreEntrySummary {
                                container_format: fmt.to_string(),
                                alias_or_label: format!("{}[chain:{}]", alias, chain_pos),
                                algorithm: parsed.public_key_algorithm.clone(),
                                key_size_bits: parsed.key_size_bits,
                                is_quantum_safe: parsed.is_quantum_safe,
                                detail: format!("Subject: {} | Sig: {}", parsed.subject, parsed.signature_algorithm),
                            });
                            let label = format!("{}#jks:{}[{}]", path, alias, chain_pos);
                            findings.extend(CertificateScanner::cert_to_findings(&label, cert_idx, &parsed));
                        }
                    }
                }
                2 => {
                    // TrustedCertEntry: cleartext X.509 certificate
                    if version >= 2 && r.utf8_u16().is_err() {
                        break;
                    }
                    let Ok(cert_len) = r.u32() else { break };
                    let Ok(cert_der) = r.slice(cert_len as usize) else { break };
                    cert_idx += 1;
                    if let Some(parsed) = CertificateScanner::parse_der_bytes(cert_der) {
                        entries.push(KeystoreEntrySummary {
                            container_format: fmt.to_string(),
                            alias_or_label: alias.clone(),
                            algorithm: parsed.public_key_algorithm.clone(),
                            key_size_bits: parsed.key_size_bits,
                            is_quantum_safe: parsed.is_quantum_safe,
                            detail: format!("TrustedCert Subject: {} | Sig: {}", parsed.subject, parsed.signature_algorithm),
                        });
                        let label = format!("{}#jks:{}", path, alias);
                        findings.extend(CertificateScanner::cert_to_findings(&label, cert_idx, &parsed));
                    }
                }
                _ => {
                    // JCEKS SecretKeyEntry (tag 3) uses Java Serialization stream; stop scanning safely
                    break;
                }
            }
        }

        KeystoreAuditReport {
            path: path.to_string(),
            container_format: fmt.to_string(),
            entries_inspected: entries.len(),
            entries,
            findings,
        }
    }

    // ─── 2. PKCS#12 / PFX Container Scanner ─────────────────────────────────

    fn looks_like_pkcs12_der(bytes: &[u8]) -> bool {
        // DER SEQUENCE + INTEGER 3 (PFX version 3) + pkcs-7 data OID (1.2.840.113549.1.7.1)
        const PKCS7_DATA_OID: [u8; 11] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
        bytes.len() > 24
            && bytes[0] == 0x30
            && bytes.windows(PKCS7_DATA_OID.len()).any(|w| w == PKCS7_DATA_OID)
            && bytes.windows(3).take(16).any(|w| w == [0x02, 0x01, 0x03])
    }

    fn scan_pkcs12(path: &str, bytes: &[u8]) -> KeystoreAuditReport {
        let fmt = "PKCS#12 / PFX KeyStore";
        let mut entries = Vec::new();
        let mut findings = Vec::new();

        // Check weak PKCS#12 MAC & PBES1 cipher OIDs embedded in the ASN.1 PFX structure
        let weak_oids: &[(&[u8], &str, &str, &str)] = &[
            (
                &[0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x06],
                "pbeWithSHA1And40BitRC2-CBC",
                "CRITICAL",
                "Legacy 40-bit RC2 PKCS#12 bag encryption is trivially broken. Re-export with OpenSSL 3 `-certpbe AES-256-CBC -keypbe AES-256-CBC -macalg sha256`.",
            ),
            (
                &[0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x03],
                "pbeWithSHA1And3-KeyTripleDES-CBC",
                "HIGH",
                "Legacy 3DES-CBC PKCS#12 bag encryption (Sweet32 / NIST SP 800-131A disallowed). Re-export using PBES2 AES-256-CBC/GCM with SHA-256/384 MAC.",
            ),
            (
                &[0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x01],
                "pbeWithSHA1And128BitRC4",
                "CRITICAL",
                "Broken RC4 PKCS#12 bag encryption. Re-export using PBES2 AES-256 with SHA-256/384 MAC.",
            ),
            (
                &[0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x02],
                "pbeWithSHA1And40BitRC4",
                "CRITICAL",
                "Broken 40-bit RC4 PKCS#12 bag encryption. Re-export immediately using PBES2 AES-256.",
            ),
            (
                &[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A],
                "SHA-1 (PKCS#12 MacData / PBE)",
                "HIGH",
                "PKCS#12 container uses deprecated SHA-1 MAC/PBE digest. Re-export with `-macalg sha256` or `-macalg sha384`.",
            ),
            (
                &[0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05],
                "MD5 (PKCS#12 MacData / PBE)",
                "CRITICAL",
                "PKCS#12 container uses broken MD5 digest. Re-export immediately with SHA-256/SHA-384 PBES2.",
            ),
        ];

        for (oid_tlv, name, sev, rem) in weak_oids {
            if bytes.windows(oid_tlv.len()).any(|w| w == *oid_tlv) {
                entries.push(KeystoreEntrySummary {
                    container_format: fmt.to_string(),
                    alias_or_label: "PFX-Protection".to_string(),
                    algorithm: (*name).to_string(),
                    key_size_bits: 0,
                    is_quantum_safe: false,
                    detail: format!("Detected weak PKCS#12 container OID: {}", name),
                });
                let fp = compute_finding_fingerprint(path, "PQC-KEYSTORE-PKCS12-WEAK-PBE", name);
                findings.push(ComprehensiveFinding {
                    file_path: path.to_string(),
                    vulnerability_class: "Weak PKCS#12 / PFX Container Protection".to_string(),
                    description: format!("PKCS#12 keystore '{}' uses weak protection primitive `{}`.", path, name),
                    severity: (*sev).to_string(),
                    line_number: 1,
                    remediation: (*rem).to_string(),
                    rule_id: Some("PQC-KEYSTORE-PKCS12-WEAK-PBE".to_string()),
                    quantum_risk: Some("VULNERABLE".to_string()),
                    confidence: Some("HIGH".to_string()),
                    snippet: Some((*name).to_string()),
                    column_number: Some(1),
                    fingerprint: Some(fp),
                });
            }
        }

        // Extract any unencrypted X.509 certBag (`1.2.840.113549.1.9.22.1` x509Certificate)
        const X509_CERT_BAG_OID: [u8; 12] = [0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x16, 0x01];
        let mut search = 0usize;
        let mut cert_idx = 0usize;
        while search + X509_CERT_BAG_OID.len() < bytes.len() && cert_idx < 32 {
            let Some(rel) = bytes[search..].windows(X509_CERT_BAG_OID.len()).position(|w| w == X509_CERT_BAG_OID) else {
                break;
            };
            let pos = search + rel + X509_CERT_BAG_OID.len();
            search = pos;
            // Expect [0] EXPLICIT (0xA0) -> OCTET STRING (0x04) containing DER X.509 Certificate
            if let Some((0xA0, inner, _)) = Self::read_der_tlv(bytes, pos) {
                if let Some((0x04, cert_der, _)) = Self::read_der_tlv(inner, 0) {
                    if let Some(parsed) = CertificateScanner::parse_der_bytes(cert_der) {
                        cert_idx += 1;
                        entries.push(KeystoreEntrySummary {
                            container_format: fmt.to_string(),
                            alias_or_label: format!("certBag[{}]", cert_idx),
                            algorithm: parsed.public_key_algorithm.clone(),
                            key_size_bits: parsed.key_size_bits,
                            is_quantum_safe: parsed.is_quantum_safe,
                            detail: format!("Subject: {} | Sig: {}", parsed.subject, parsed.signature_algorithm),
                        });
                        let label = format!("{}#p12:cert[{}]", path, cert_idx);
                        findings.extend(CertificateScanner::cert_to_findings(&label, cert_idx, &parsed));
                    }
                }
            }
        }

        KeystoreAuditReport {
            path: path.to_string(),
            container_format: fmt.to_string(),
            entries_inspected: entries.len(),
            entries,
            findings,
        }
    }

    // ─── 3. PKCS#7 / CMS Certificate Bundle Scanner (`.p7b` / `.p7c`) ────────

    fn looks_like_pkcs7_der(bytes: &[u8]) -> bool {
        const PKCS7_SIGNED_DATA_OID: [u8; 11] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
        bytes.len() > 24
            && bytes[0] == 0x30
            && bytes.windows(PKCS7_SIGNED_DATA_OID.len()).any(|w| w == PKCS7_SIGNED_DATA_OID)
    }

    fn scan_pkcs7(path: &str, raw: &[u8]) -> KeystoreAuditReport {
        let fmt = "PKCS#7 / CMS Certificate Bundle";
        let decoded_buf;
        let der = if let Ok(txt) = std::str::from_utf8(raw) {
            if txt.contains("-----BEGIN PKCS7-----") {
                let b64: String = txt
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.starts_with("-----"))
                    .collect();
                match CertificateScanner::decode_base64(&b64) {
                    Some(d) => {
                        decoded_buf = d;
                        decoded_buf.as_slice()
                    }
                    None => raw,
                }
            } else {
                raw
            }
        } else {
            raw
        };

        let mut entries = Vec::new();
        let mut findings = Vec::new();

        // Walk ContentInfo -> [0] SignedData -> SEQUENCE -> skip version, digestAlgs, contentInfo -> [0] certificates
        if let Some((0x30, ci_val, _)) = Self::read_der_tlv(der, 0) {
            if let Some((_, _, after_oid)) = Self::read_der_tlv(ci_val, 0) {
                if let Some((0xA0, wrapped_sd, _)) = Self::read_der_tlv(ci_val, after_oid) {
                    if let Some((0x30, sd_val, _)) = Self::read_der_tlv(wrapped_sd, 0) {
                        let mut cur = 0usize;
                        let mut cert_idx = 0usize;
                        while cur < sd_val.len() {
                            let Some((tag, val, next)) = Self::read_der_tlv(sd_val, cur) else { break };
                            if tag == 0xA0 {
                                // [0] IMPLICIT CertificateSet: sequence of DER X.509 certificates
                                let mut cpos = 0usize;
                                while cpos < val.len() && cert_idx < 64 {
                                    let Some((ctag, _, cnext)) = Self::read_der_tlv(val, cpos) else { break };
                                    if ctag == 0x30 {
                                        let cert_der = &val[cpos..cnext];
                                        if let Some(parsed) = CertificateScanner::parse_der_bytes(cert_der) {
                                            cert_idx += 1;
                                            entries.push(KeystoreEntrySummary {
                                                container_format: fmt.to_string(),
                                                alias_or_label: format!("pkcs7-cert[{}]", cert_idx),
                                                algorithm: parsed.public_key_algorithm.clone(),
                                                key_size_bits: parsed.key_size_bits,
                                                is_quantum_safe: parsed.is_quantum_safe,
                                                detail: format!("Subject: {} | Sig: {}", parsed.subject, parsed.signature_algorithm),
                                            });
                                            let label = format!("{}#p7b:cert[{}]", path, cert_idx);
                                            findings.extend(CertificateScanner::cert_to_findings(&label, cert_idx, &parsed));
                                        }
                                    }
                                    cpos = cnext;
                                }
                                break;
                            }
                            cur = next;
                        }
                    }
                }
            }
        }

        KeystoreAuditReport {
            path: path.to_string(),
            container_format: fmt.to_string(),
            entries_inspected: entries.len(),
            entries,
            findings,
        }
    }

    // ─── 4. OpenSSH Public Keys (`*.pub`, `authorized_keys`) & Private Keys ──

    fn scan_openssh_public_keys(path: &str, content: &str) -> KeystoreAuditReport {
        let fmt = "OpenSSH Public Key Store";
        let mut entries = Vec::new();
        let mut findings = Vec::new();

        for (line_idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            // Handle optional authorized_keys leading options by finding the first ssh-*/ecdsa-*/sk-* token
            let Some(kpos) = parts.iter().position(|tok| {
                tok.starts_with("ssh-") || tok.starts_with("ecdsa-sha2-") || tok.starts_with("sk-")
            }) else {
                continue;
            };
            let key_type = parts[kpos];
            let b64_blob = parts.get(kpos + 1).copied().unwrap_or("");
            let comment = parts.get(kpos + 2).copied().unwrap_or("ssh-key");
            let line_no = (line_idx + 1) as u32;

            let mut bits = Self::default_ssh_key_bits(key_type);
            if key_type == "ssh-rsa" {
                if let Some(wire) = CertificateScanner::decode_base64(b64_blob) {
                    if let Some(rsa_bits) = Self::parse_ssh_rsa_wire_bits(&wire) {
                        bits = rsa_bits;
                    }
                }
            }
            Self::evaluate_ssh_key(path, fmt, comment, key_type, bits, line_no, None, &mut entries, &mut findings);
        }

        KeystoreAuditReport {
            path: path.to_string(),
            container_format: fmt.to_string(),
            entries_inspected: entries.len(),
            entries,
            findings,
        }
    }

    fn scan_openssh_private_key(path: &str, content: &str) -> KeystoreAuditReport {
        let fmt = "OpenSSH Private Key";
        let mut entries = Vec::new();
        let mut findings = Vec::new();

        let b64: String = content
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let Some(wire) = CertificateScanner::decode_base64(&b64) else {
            return Self::empty_report(path, fmt);
        };
        const AUTH_MAGIC: &[u8] = b"openssh-key-v1\0";
        if !wire.starts_with(AUTH_MAGIC) {
            return Self::empty_report(path, fmt);
        }
        let mut r = KsReader::new(&wire[AUTH_MAGIC.len()..]);
        let Ok(ciphername) = r.ssh_str() else { return Self::empty_report(path, fmt) };
        let Ok(kdfname) = r.ssh_str() else { return Self::empty_report(path, fmt) };
        let Ok(_kdfopts) = r.ssh_bytes() else { return Self::empty_report(path, fmt) };
        let Ok(num_keys) = r.u32() else { return Self::empty_report(path, fmt) };

        if ciphername == "none" || kdfname == "none" {
            let fp = compute_finding_fingerprint(path, "PQC-SSH-UNENCRYPTED-KEY", "cipher-none");
            findings.push(ComprehensiveFinding {
                file_path: path.to_string(),
                vulnerability_class: "Unencrypted OpenSSH Private Key at Rest".to_string(),
                description: format!("OpenSSH private key '{}' is stored with cipher='{}' (no passphrase protection).", path, ciphername),
                severity: "HIGH".to_string(),
                line_number: 1,
                remediation: "Encrypt private key with `ssh-keygen -p -o -a 100` or migrate to hardware-backed FIDO2/HSM keys.".to_string(),
                rule_id: Some("PQC-SSH-UNENCRYPTED-KEY".to_string()),
                quantum_risk: Some("VULNERABLE".to_string()),
                confidence: Some("HIGH".to_string()),
                snippet: Some(format!("openssh-key-v1 cipher={} kdf={}", ciphername, kdfname)),
                column_number: Some(1),
                fingerprint: Some(fp),
            });
        }

        for k_idx in 0..(num_keys as usize).min(16) {
            let Ok(pub_blob) = r.ssh_bytes() else { break };
            let mut pr = KsReader::new(pub_blob);
            let Ok(key_type) = pr.ssh_str() else { continue };
            let mut bits = Self::default_ssh_key_bits(&key_type);
            if key_type == "ssh-rsa" {
                if let Some(rsa_bits) = Self::parse_ssh_rsa_wire_bits(pub_blob) {
                    bits = rsa_bits;
                }
            }
            Self::evaluate_ssh_key(
                path,
                fmt,
                &format!("private-key[{}]", k_idx),
                &key_type,
                bits,
                1,
                Some(&ciphername),
                &mut entries,
                &mut findings,
            );
        }

        KeystoreAuditReport {
            path: path.to_string(),
            container_format: fmt.to_string(),
            entries_inspected: entries.len(),
            entries,
            findings,
        }
    }

    fn parse_ssh_rsa_wire_bits(wire: &[u8]) -> Option<usize> {
        let mut r = KsReader::new(wire);
        let ktype = r.ssh_str().ok()?;
        if ktype != "ssh-rsa" {
            return None;
        }
        let _e = r.ssh_bytes().ok()?;
        let n = r.ssh_bytes().ok()?;
        // Strip leading sign-extension zero bytes from SSH mpint modulus
        let trimmed = n.iter().skip_while(|&&b| b == 0).copied().collect::<Vec<u8>>();
        if trimmed.is_empty() {
            return None;
        }
        let lead_bits = 8 - trimmed[0].leading_zeros() as usize;
        Some((trimmed.len() - 1) * 8 + lead_bits)
    }

    fn default_ssh_key_bits(key_type: &str) -> usize {
        match key_type {
            "ssh-dss" => 1024,
            "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => 256,
            "ecdsa-sha2-nistp384" => 384,
            "ecdsa-sha2-nistp521" => 521,
            "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => 256,
            _ => 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_ssh_key(
        path: &str,
        fmt: &str,
        label: &str,
        key_type: &str,
        bits: usize,
        line_no: u32,
        cipher: Option<&str>,
        entries: &mut Vec<KeystoreEntrySummary>,
        findings: &mut Vec<ComprehensiveFinding>,
    ) {
        let is_pqc = key_type.contains("ml-dsa") || key_type.contains("slh-dsa") || key_type.contains("dilithium");
        entries.push(KeystoreEntrySummary {
            container_format: fmt.to_string(),
            alias_or_label: label.to_string(),
            algorithm: key_type.to_string(),
            key_size_bits: bits,
            is_quantum_safe: is_pqc,
            detail: cipher.map(|c| format!("cipher={}", c)).unwrap_or_else(|| "public-key".to_string()),
        });
        if is_pqc {
            return;
        }

        let (sev, rule_id, desc, rem) = if key_type == "ssh-dss" {
            (
                "CRITICAL",
                "PQC-SSH-KEY-BROKEN-DSA",
                format!("SSH key '{}' uses broken 1024-bit DSA (`ssh-dss`, removed in OpenSSH 10).", label),
                "Delete `ssh-dss` key immediately and re-issue Ed25519/hardware-backed key while preparing for PQ SSH user auth.",
            )
        } else if key_type == "ssh-rsa" && bits > 0 && bits < 2048 {
            (
                "CRITICAL",
                "PQC-SSH-KEY-WEAK-RSA",
                format!("SSH RSA key '{}' is only {}-bit (classically factorable & quantum-broken).", label, bits),
                "Immediately revoke this sub-2048-bit RSA SSH key and replace with >= 3072-bit RSA / Ed25519 + hybrid PQC SSH KEX (mlkem768x25519-sha256).",
            )
        } else {
            (
                "MEDIUM",
                "PQC-SSH-KEY-QUANTUM-VULN",
                format!("SSH authentication key '{}' uses classical `{}` ({}-bit), vulnerable to Shor's algorithm forgery.", label, key_type, bits),
                "Enable OpenSSH hybrid post-quantum KEX (`mlkem768x25519-sha256`, RFC 10042) immediately and track key rotation for NIST FIPS 204 ML-DSA SSH host/user certs.",
            )
        };
        let fp = compute_finding_fingerprint(path, rule_id, &format!("{}:{}:{}", label, key_type, bits));
        findings.push(ComprehensiveFinding {
            file_path: path.to_string(),
            vulnerability_class: "Quantum-Vulnerable OpenSSH Key Material".to_string(),
            description: desc,
            severity: sev.to_string(),
            line_number: line_no,
            remediation: rem.to_string(),
            rule_id: Some(rule_id.to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: Some(format!("{} ({}-bit) {}", key_type, bits, label)),
            column_number: Some(1),
            fingerprint: Some(fp),
        });
    }

    // ─── 5. Kubernetes TLS Secret YAML Scanner ──────────────────────────────

    fn scan_k8s_tls_secret(path: &str, content: &str) -> KeystoreAuditReport {
        let fmt = "Kubernetes TLS Secret";
        let mut entries = Vec::new();
        let mut findings = Vec::new();
        let mut cert_idx = 0usize;

        for (line_idx, raw_line) in content.lines().enumerate() {
            let trimmed = raw_line.trim();
            let b64_val = trimmed
                .strip_prefix("tls.crt:")
                .or_else(|| trimmed.strip_prefix("\"tls.crt\":"))
                .or_else(|| trimmed.strip_prefix("ca.crt:"))
                .or_else(|| trimmed.strip_prefix("\"ca.crt\":"));
            let Some(val) = b64_val else { continue };
            let clean = val.trim().trim_matches('"').trim_matches('\'');
            let Some(decoded_pem_bytes) = CertificateScanner::decode_base64(clean) else { continue };
            let Ok(pem_str) = std::str::from_utf8(&decoded_pem_bytes) else { continue };

            let secret_label = format!("{}#k8s-secret:L{}", path, line_idx + 1);
            let sub_findings = CertificateScanner::scan_certificate_file(Path::new(&secret_label), pem_str, None);
            if !sub_findings.is_empty() {
                cert_idx += 1;
                entries.push(KeystoreEntrySummary {
                    container_format: fmt.to_string(),
                    alias_or_label: format!("tls.crt@L{}", line_idx + 1),
                    algorithm: "X.509-in-K8s-Secret".to_string(),
                    key_size_bits: 0,
                    is_quantum_safe: false,
                    detail: format!("Extracted {} finding(s) from Base64 Kubernetes TLS Secret", sub_findings.len()),
                });
                findings.extend(sub_findings);
            }
        }

        let _ = cert_idx;
        KeystoreAuditReport {
            path: path.to_string(),
            container_format: fmt.to_string(),
            entries_inspected: entries.len(),
            entries,
            findings,
        }
    }

    // ─── Minimal Safe ASN.1 DER TLV Helper ──────────────────────────────────

    fn read_der_tlv(data: &[u8], pos: usize) -> Option<(u8, &[u8], usize)> {
        if pos + 2 > data.len() {
            return None;
        }
        let tag = data[pos];
        let first_len = data[pos + 1];
        let (len, val_start) = if (first_len & 0x80) == 0 {
            (first_len as usize, pos + 2)
        } else {
            let num_octets = (first_len & 0x7F) as usize;
            if num_octets == 0 || num_octets > 4 || pos + 2 + num_octets > data.len() {
                return None;
            }
            let mut l = 0usize;
            for &b in &data[pos + 2..pos + 2 + num_octets] {
                l = (l << 8) | (b as usize);
            }
            (l, pos + 2 + num_octets)
        };
        let end = val_start.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        Some((tag, &data[val_start..end], end))
    }

    fn empty_report(path: &str, fmt: &str) -> KeystoreAuditReport {
        KeystoreAuditReport {
            path: path.to_string(),
            container_format: fmt.to_string(),
            entries_inspected: 0,
            entries: Vec::new(),
            findings: Vec::new(),
        }
    }
}

struct KsReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> KsReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn slice(&mut self, len: usize) -> Result<&'a [u8], ()> {
        let end = self.pos.checked_add(len).ok_or(())?;
        if end > self.data.len() {
            return Err(());
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u16(&mut self) -> Result<u16, ()> {
        let s = self.slice(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Result<u32, ()> {
        let s = self.slice(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Result<u64, ()> {
        let s = self.slice(8)?;
        Ok(u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }

    fn utf8_u16(&mut self) -> Result<String, ()> {
        let len = self.u16()? as usize;
        let raw = self.slice(len)?;
        Ok(String::from_utf8_lossy(raw).into_owned())
    }

    fn ssh_bytes(&mut self) -> Result<&'a [u8], ()> {
        let len = self.u32()? as usize;
        self.slice(len)
    }

    fn ssh_str(&mut self) -> Result<String, ()> {
        let raw = self.ssh_bytes()?;
        Ok(String::from_utf8_lossy(raw).into_owned())
    }
}

