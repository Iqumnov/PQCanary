//! CycloneDX 1.7 (ECMA-424 2nd Edition) Cryptographic Bill of Materials (CBOM) Exporter
//! Compliant with OWASP CycloneDX 1.7 / ECMA-424 Specification for Cryptographic Assets.
//!
//! Includes standards mapping (NIST IR 8547, SP 800-53 SC-13, SP 800-227, ISO/IEC 27001 A.8.24, CNSA 2.0),
//! RFC 9881/9909/9935/10073 Object Identifiers (OIDs), and OPA-style policy compliance auditing.

use serde::{Serialize, Deserialize};
use crate::scanner::orchestrator::ComprehensiveFinding;

fn default_schema() -> String {
    "http://cyclonedx.org/schema/bom-1.7.schema.json".to_string()
}

fn default_exec_env() -> String {
    "software-plain-ram".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BomProperty {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycloneDxCbom {
    #[serde(rename = "$schema", default = "default_schema")]
    pub schema: String,
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    #[serde(rename = "serialNumber")]
    pub serial_number: String,
    pub version: u32,
    pub metadata: CbomMetadata,
    pub components: Vec<CbomComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbomMetadata {
    pub timestamp: String,
    pub tools: Vec<CbomTool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbomTool {
    pub vendor: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbomComponent {
    pub r#type: String, // "cryptographic-asset"
    pub name: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    #[serde(rename = "cryptoProperties")]
    pub crypto_properties: CryptoProperties,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<BomProperty>,
}

impl CbomComponent {
    pub fn property_value(&self, key: &str) -> Option<&str> {
        self.properties.iter().find(|p| p.name == key).map(|p| p.value.as_str())
    }

    pub fn quantum_refinement(&self) -> String {
        if let Some(v) = self.property_value("pqcanary:quantumRefinement") {
            return v.to_string();
        }
        if !self.crypto_properties.algorithm_properties.quantum_refinement.is_empty() {
            return self.crypto_properties.algorithm_properties.quantum_refinement.clone();
        }
        match self.crypto_properties.algorithm_properties.nist_quantum_security_level {
            1..=5 => "post-quantum-safe".to_string(),
            _ => {
                if self.crypto_properties.algorithm_properties.classical_security_level == 0 {
                    "classically-broken".to_string()
                } else {
                    "quantum-vulnerable".to_string()
                }
            }
        }
    }

    pub fn execution_location(&self) -> String {
        if let Some(v) = self.property_value("pqcanary:location") {
            return v.to_string();
        }
        if !self.crypto_properties.algorithm_properties.execution_location.is_empty() {
            return self.crypto_properties.algorithm_properties.execution_location.clone();
        }
        "-".to_string()
    }

    pub fn standards(&self) -> Vec<String> {
        if let Some(v) = self.property_value("pqcanary:standards") {
            return v.split("; ").filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
        }
        self.crypto_properties.standards.clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoProperties {
    #[serde(rename = "assetType")]
    pub asset_type: String, // "algorithm", "certificate", "related-crypto-material", "protocol"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    #[serde(default, skip_serializing)]
    pub standards: Vec<String>,
    #[serde(rename = "algorithmProperties")]
    pub algorithm_properties: AlgorithmProperties,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlgorithmProperties {
    pub primitive: String,
    #[serde(rename = "algorithmFamily", default, skip_serializing_if = "Option::is_none")]
    pub algorithm_family: Option<String>,
    #[serde(rename = "parameterSetIdentifier", default, skip_serializing_if = "Option::is_none")]
    pub parameter_set_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(rename = "cryptoFunctions", default, skip_serializing_if = "Vec::is_empty")]
    pub crypto_functions: Vec<String>,
    #[serde(rename = "classicalSecurityLevel")]
    pub classical_security_level: u32,
    #[serde(rename = "nistQuantumSecurityLevel")]
    pub nist_quantum_security_level: u8,
    #[serde(rename = "executionEnvironment", default = "default_exec_env")]
    pub execution_environment: String,
    #[serde(rename = "quantumRefinement", default, skip_serializing)]
    pub quantum_refinement: String,
    #[serde(rename = "executionLocation", default, skip_serializing)]
    pub execution_location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEvaluationReport {
    pub total_assets: usize,
    pub compliant_assets: usize,
    pub non_compliant_assets: usize,
    pub compliance_rate_percent: f64,
    pub status: String, // "PASSED", "WARNING", "FAILED"
    pub violations: Vec<PolicyViolation>,
    #[serde(default)]
    pub has_non_lattice_diversity: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyViolation {
    pub bom_ref: String,
    pub asset_name: String,
    pub rule: String,
    pub reason: String,
    pub location: String,
}

pub struct CbomGenerator;

impl CbomGenerator {
    /// Convert a set of PQCanary security findings into a CycloneDX 1.7 (ECMA-424) CBOM document.
    pub fn generate_cbom(findings: &[ComprehensiveFinding], target_path: &str) -> CycloneDxCbom {
        let secs = crate::current_unix_secs();
        let timestamp = crate::current_iso8601_utc();
        use sha2::{Sha256, Digest};
        let mut hasher = Sha256::new();
        hasher.update(secs.to_be_bytes());
        hasher.update((findings.len() as u64).to_be_bytes());
        hasher.update(target_path.as_bytes());
        for f in findings.iter().take(64) {
            hasher.update(f.file_path.as_bytes());
            hasher.update(f.line_number.to_be_bytes());
            if let Some(ref r) = f.rule_id {
                hasher.update(r.as_bytes());
            }
        }
        let hash = hasher.finalize();
        let mut uuid_bytes = [0u8; 16];
        uuid_bytes.copy_from_slice(&hash[0..16]);
        uuid_bytes[6] = (uuid_bytes[6] & 0x0f) | 0x40; // Version 4
        uuid_bytes[8] = (uuid_bytes[8] & 0x3f) | 0x80; // Variant 1
        let serial = format!(
            "urn:uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            uuid_bytes[0], uuid_bytes[1], uuid_bytes[2], uuid_bytes[3],
            uuid_bytes[4], uuid_bytes[5],
            uuid_bytes[6], uuid_bytes[7],
            uuid_bytes[8], uuid_bytes[9],
            uuid_bytes[10], uuid_bytes[11], uuid_bytes[12], uuid_bytes[13], uuid_bytes[14], uuid_bytes[15]
        );

        let mut components = Vec::with_capacity(findings.len());
        let mut ref_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();

        for finding in findings {
            let rule_id = finding.rule_id.as_deref().unwrap_or("");
            let q_risk = finding.quantum_risk.as_deref().unwrap_or("").trim().to_ascii_uppercase();
            let rule_upper = rule_id.to_ascii_uppercase();
            let r_norm = rule_upper.replace(['-', '_'], "");
            let desc_upper = finding.description.to_ascii_uppercase();
            let class_upper = finding.vulnerability_class.to_ascii_uppercase();
            let combined = format!("{} {} {}", r_norm, desc_upper.replace(['-', '_'], ""), class_upper);

            let is_impl_flaw = r_norm.contains("KYBERSLASH")
                || r_norm.contains("FALCONFLOAT")
                || r_norm.contains("IMPLICITREJECT")
                || r_norm.contains("DECAPFAILURE")
                || r_norm.contains("DOWNCHECK")
                || r_norm.contains("TERRAPIN")
                || r_norm.contains("STATEFULHASH")
                || (q_risk == "VULNERABLE" && (combined.contains("MLKEM") || combined.contains("KYBER") || combined.contains("MLDSA") || combined.contains("DILITHIUM") || combined.contains("FALCON") || combined.contains("DOWNGRADE")));

            type CbomAssetTuple<'a> = (
                &'a str,
                u8,
                u32,
                &'a str,
                &'a str,
                Option<&'a str>,
                Option<&'a str>,
                Vec<String>,
                Option<String>,
                Vec<String>,
            );
            let (quantum_status, nist_level, classical_bits, prim, family, param_set, mode_opt, funcs, oid, standards): CbomAssetTuple<'_> = if is_impl_flaw {
                (
                    "quantum-vulnerable",
                    0,
                    0,
                    "other",
                    "Implementation-Flaw",
                    None,
                    None,
                    vec!["other".to_string()],
                    None,
                    vec!["CWE-208".to_string(), "NIST SP 800-53 SC-13".to_string()],
                )
            } else if r_norm.contains("KEY") && (class_upper.contains("SECRET") || r_norm.starts_with("KEY")) {
                (
                    "classically-broken",
                    0,
                    0,
                    "other",
                    "Exposed-Key-Material",
                    None,
                    None,
                    vec!["keygen".to_string()],
                    None,
                    vec!["CWE-798".to_string(), "NIST SP 800-53 IA-7".to_string()],
                )
            } else if r_norm.contains("ECB")
                || (combined.contains("AES") && combined.contains("128") && q_risk != "SAFE")
            {
                let is_ecb = r_norm.contains("ECB");
                let is_gcm = combined.contains("GCM");
                (
                    if is_ecb { "classically-broken" } else { "partial" },
                    if is_ecb { 0 } else { 1 },
                    if is_ecb { 0 } else { 128 },
                    if is_gcm { "ae" } else { "block-cipher" },
                    "AES",
                    Some("128"),
                    Some(if is_ecb { "ecb" } else if is_gcm { "gcm" } else { "cbc" }),
                    vec!["encrypt".to_string(), "decrypt".to_string()],
                    Some(if is_ecb {
                        "2.16.840.1.101.3.4.1.1".to_string()
                    } else if is_gcm {
                        "2.16.840.1.101.3.4.1.6".to_string()
                    } else {
                        "2.16.840.1.101.3.4.1.2".to_string()
                    }),
                    vec!["NIST SP 800-38A".to_string(), "CWE-327".to_string()],
                )
            } else if r_norm.contains("HYBRIDKEM") || r_norm.contains("HYBRIDSIG") || q_risk == "HYBRID" {
                let (prim_h, fam_h, param_h, fn_h, oid_h, std_h) = if r_norm.contains("SIG") {
                    (
                        "signature",
                        "Composite-ML-DSA",
                        Some("ML-DSA-65-ECDSA-P256"),
                        vec!["sign".to_string(), "verify".to_string()],
                        Some("1.3.6.1.5.5.7.6.45".to_string()),
                        vec!["IETF RFC 10073".to_string(), "NIST FIPS 204".to_string()],
                    )
                } else {
                    (
                        "kem",
                        "X25519MLKEM768",
                        Some("768"),
                        vec!["encapsulate".to_string(), "decapsulate".to_string()],
                        Some("2.16.840.1.101.3.4.4.2".to_string()),
                        vec!["IETF RFC 10024".to_string(), "NIST FIPS 203".to_string()],
                    )
                };
                (
                    "hybrid",
                    3,
                    192,
                    prim_h,
                    fam_h,
                    param_h,
                    None,
                    fn_h,
                    oid_h,
                    std_h,
                )
            } else if r_norm.contains("MLKEM") || r_norm.contains("KYBER") || r_norm.contains("FIPS203") {
                let (lvl, c_bits, p_id, kem_oid) = if combined.contains("512") {
                    (1u8, 128u32, "512", "2.16.840.1.101.3.4.4.1")
                } else if combined.contains("1024") {
                    (5u8, 256u32, "1024", "2.16.840.1.101.3.4.4.3")
                } else {
                    (3u8, 192u32, "768", "2.16.840.1.101.3.4.4.2")
                };
                (
                    "post-quantum-safe",
                    lvl,
                    c_bits,
                    "kem",
                    "ML-KEM",
                    Some(p_id),
                    None,
                    vec!["keygen".to_string(), "encapsulate".to_string(), "decapsulate".to_string()],
                    Some(kem_oid.to_string()),
                    vec!["NIST FIPS 203".to_string(), "IETF RFC 9935".to_string(), "NIST SP 800-53 SC-13".to_string(), "CNSA 2.0".to_string()],
                )
            } else if r_norm.contains("MLDSA") || r_norm.contains("DILITHIUM") || r_norm.contains("FIPS204") {
                let (lvl, c_bits, p_id, dsa_oid) = if combined.contains("44") {
                    (2u8, 128u32, "44", "2.16.840.1.101.3.4.3.17")
                } else if combined.contains("87") {
                    (5u8, 256u32, "87", "2.16.840.1.101.3.4.3.19")
                } else {
                    (3u8, 192u32, "65", "2.16.840.1.101.3.4.3.18")
                };
                (
                    "post-quantum-safe",
                    lvl,
                    c_bits,
                    "signature",
                    "ML-DSA",
                    Some(p_id),
                    None,
                    vec!["keygen".to_string(), "sign".to_string(), "verify".to_string()],
                    Some(dsa_oid.to_string()),
                    vec!["NIST FIPS 204".to_string(), "IETF RFC 9881".to_string(), "NIST SP 800-53 SC-13".to_string(), "CNSA 2.0".to_string()],
                )
            } else if r_norm.contains("MTCPROOF") || r_norm.contains("MERKLETREECERT") || (r_norm.contains("MTC") && combined.contains("MERKLE")) {
                (
                    "post-quantum-safe",
                    3,
                    192,
                    "signature",
                    "Merkle-Tree-Certificate",
                    Some("MTCProof"),
                    None,
                    vec!["verify".to_string()],
                    Some("1.3.6.1.4.1.44363.47.0".to_string()),
                    vec!["IETF PLANTS MTC".to_string(), "Hash-Based WebPKI".to_string()],
                )
            } else if r_norm.contains("SLHDSA") || r_norm.contains("SPHINCS") || r_norm.contains("FIPS205") {
                let is_shake = combined.contains("SHAKE");
                let (lvl, c_bits, p_id, oid_s) = if combined.contains("256") {
                    (5u8, 256u32, "256", if is_shake { "2.16.840.1.101.3.4.3.30" } else { "2.16.840.1.101.3.4.3.24" })
                } else if combined.contains("192") {
                    (3u8, 192u32, "192", if is_shake { "2.16.840.1.101.3.4.3.28" } else { "2.16.840.1.101.3.4.3.22" })
                } else {
                    (1u8, 128u32, "128", if is_shake { "2.16.840.1.101.3.4.3.26" } else { "2.16.840.1.101.3.4.3.20" })
                };
                (
                    "post-quantum-safe",
                    lvl,
                    c_bits,
                    "signature",
                    "SLH-DSA",
                    Some(p_id),
                    None,
                    vec!["keygen".to_string(), "sign".to_string(), "verify".to_string()],
                    Some(oid_s.to_string()),
                    vec!["NIST FIPS 205".to_string(), "IETF RFC 9909".to_string(), "NIST SP 800-53 SC-13".to_string()],
                )
            } else if r_norm.contains("FALCON") || r_norm.contains("FNDSA") {
                let is_1024 = combined.contains("1024");
                (
                    "post-quantum-safe",
                    if is_1024 { 5 } else { 1 },
                    if is_1024 { 256 } else { 128 },
                    "signature",
                    "FN-DSA",
                    Some(if is_1024 { "1024" } else { "512" }),
                    None,
                    vec!["keygen".to_string(), "sign".to_string(), "verify".to_string()],
                    Some(if is_1024 { "1.3.9999.3.4" } else { "1.3.9999.3.1" }.to_string()),
                    vec!["NIST FIPS 206 (Draft)".to_string(), "NIST SP 800-53 SC-13".to_string()],
                )
            } else if r_norm.contains("LMS") {
                (
                    "post-quantum-safe",
                    5,
                    256,
                    "signature",
                    "LMS-HSS",
                    Some("H25"),
                    None,
                    vec!["sign".to_string(), "verify".to_string()],
                    Some("1.2.840.113549.1.9.16.3.17".to_string()),
                    vec!["NIST SP 800-208".to_string(), "RFC 8554".to_string(), "RFC 9802".to_string()],
                )
            } else if r_norm.contains("XMSS") {
                (
                    "post-quantum-safe",
                    5,
                    256,
                    "signature",
                    "XMSS",
                    Some("SHA2_10_256"),
                    None,
                    vec!["sign".to_string(), "verify".to_string()],
                    Some("1.3.6.1.5.5.7.6.34".to_string()),
                    vec!["NIST SP 800-208".to_string(), "RFC 8391".to_string(), "RFC 9802".to_string()],
                )
            } else if r_norm.contains("BIKE") {
                ("post-quantum-safe", 1, 128, "kem", "BIKE", Some("L1"), None, vec!["encapsulate".to_string(), "decapsulate".to_string()], None, vec!["NIST Round 4 Alternate".to_string(), "QC-MDPC".to_string()])
            } else if r_norm.contains("HQC") {
                ("post-quantum-safe", 1, 128, "kem", "HQC", Some("128"), None, vec!["encapsulate".to_string(), "decapsulate".to_string()], None, vec!["NIST Selected Code-Based Backup KEM (Draft FIPS 207)".to_string(), "Hamming Quasi-Cyclic".to_string()])
            } else if r_norm.contains("MCELIECE") {
                ("post-quantum-safe", 5, 256, "kem", "Classic-McEliece", Some("6960119"), None, vec!["encapsulate".to_string(), "decapsulate".to_string()], None, vec!["NIST Round 4 Alternate".to_string(), "Classic McEliece Goppa".to_string()])
            } else if r_norm.contains("FRODO") {
                ("post-quantum-safe", 3, 192, "kem", "FrodoKEM", Some("976"), None, vec!["encapsulate".to_string(), "decapsulate".to_string()], None, vec!["ISO/IEC 18033-2 (Draft)".to_string(), "Conservative Plain-LWE".to_string()])
            } else if r_norm.contains("NTRU") || r_norm.contains("SNTRUP") {
                ("post-quantum-safe", 3, 192, "kem", "sntrup761", Some("761"), None, vec!["encapsulate".to_string(), "decapsulate".to_string()], None, vec!["OpenSSH Hybrid PQC".to_string(), "sntrup761".to_string()])
            } else if q_risk != "SAFE" && q_risk != "HYBRID" && (r_norm.contains("RS256") || r_norm.contains("ES256") || r_norm.contains("CERTSIGALG") || r_norm.contains("DSA001") || (r_norm.contains("DSA") && q_risk == "VULNERABLE")) {
                let is_ec = r_norm.contains("ES") || combined.contains("ECDSA");
                let is_classic_dsa = !is_ec && (r_norm.contains("DSA001") || (r_norm.contains("DSA") && !r_norm.contains("RSA")));
                let (fam, param, oid_s) = if is_ec {
                    ("ECDSA", "P-256", "1.2.840.10045.4.3.2")
                } else if is_classic_dsa {
                    ("DSA", "2048", "1.2.840.10040.4.1")
                } else {
                    ("RSA", "2048", "1.2.840.113549.1.1.11")
                };
                (
                    "quantum-vulnerable",
                    0,
                    128,
                    "signature",
                    fam,
                    Some(param),
                    None,
                    vec!["sign".to_string(), "verify".to_string()],
                    Some(oid_s.to_string()),
                    vec!["NIST SP 800-53 SC-13 (Transition Required)".to_string()],
                )
            } else if q_risk != "SAFE" && q_risk != "HYBRID" && (r_norm.contains("DH001") || r_norm.contains("DIFFIE") || r_norm.contains("ECDH") || r_norm.contains("X25519") || r_norm.contains("KEX")) {
                let (fam_k, param_k, oid_k) = if r_norm.contains("X25519") {
                    ("X25519", "25519", "1.3.101.110")
                } else if r_norm.contains("ECDH") || combined.contains("ECDH") {
                    ("ECDH", "P-256", "1.2.840.10045.2.1")
                } else {
                    ("DH", "2048", "1.2.840.113549.1.3.1")
                };
                (
                    "quantum-vulnerable",
                    0,
                    128,
                    "key-agree",
                    fam_k,
                    Some(param_k),
                    None,
                    vec!["keyderive".to_string()],
                    Some(oid_k.to_string()),
                    vec!["NIST SP 800-53 SC-13 (Transition Required)".to_string()],
                )
            } else if q_risk != "SAFE" && q_risk != "HYBRID" && r_norm.contains("RSA") {
                (
                    "quantum-vulnerable",
                    0,
                    112,
                    "pke",
                    "RSA",
                    Some("2048"),
                    None,
                    vec!["encrypt".to_string(), "decrypt".to_string(), "sign".to_string()],
                    Some("1.2.840.113549.1.1.1".to_string()),
                    vec!["NIST SP 800-53 SC-13 (Transition Required)".to_string(), "NIST IR 8547".to_string(), "ISO/IEC 27001 A.8.24".to_string(), "PCI DSS v4.0.1 Req 12.3.3".to_string()],
                )
            } else if q_risk != "SAFE" && q_risk != "HYBRID" && (r_norm.contains("ECC") || r_norm.contains("ECDSA")) {
                (
                    "quantum-vulnerable",
                    0,
                    128,
                    "key-agree",
                    "ECC",
                    Some("P-256"),
                    None,
                    vec!["sign".to_string(), "keyderive".to_string()],
                    Some("1.2.840.10045.2.1".to_string()),
                    vec!["NIST SP 800-53 SC-13 (Transition Required)".to_string(), "PCI DSS v4.0.1 Req 12.3.3".to_string()],
                )
            } else if q_risk != "SAFE" && q_risk != "HYBRID" && r_norm.contains("ED25519") {
                ("quantum-vulnerable", 0, 128, "signature", "EdDSA", Some("Ed25519"), None, vec!["sign".to_string(), "verify".to_string()], Some("1.3.101.112".to_string()), vec!["RFC 8032".to_string(), "NIST SP 800-53 SC-13 (Transition Required)".to_string()])
            } else if r_norm.contains("MD5") {
                ("classically-broken", 0, 0, "hash", "MD5", Some("128"), None, vec!["digest".to_string()], Some("1.2.840.113549.2.5".to_string()), vec!["NIST SP 800-131A (Disallowed)".to_string(), "PCI DSS v4.0.1 Req 12.3.3".to_string()])
            } else if r_norm.contains("SHA224") {
                ("partial", 1, 112, "hash", "SHA-224", Some("224"), None, vec!["digest".to_string()], Some("2.16.840.1.101.3.4.2.4".to_string()), vec!["NIST FIPS 180-4 (Legacy 112-bit collision; prefer SHA-256/384)".to_string()])
            } else if r_norm.contains("SHA1") || r_norm.contains("RIPEMD") {
                let (fam_h, oid_h) = if r_norm.contains("RIPEMD") {
                    ("RIPEMD-160", "1.3.36.3.2.1")
                } else {
                    ("SHA-1", "1.3.14.3.2.26")
                };
                ("classically-broken", 0, 0, "hash", fam_h, None, None, vec!["digest".to_string()], Some(oid_h.to_string()), vec!["NIST SP 800-131A (Disallowed)".to_string(), "PCI DSS v4.0.1 Req 12.3.3".to_string()])
            } else if r_norm.contains("3DES") || r_norm.contains("DESEDE3") {
                ("classically-broken", 0, 0, "block-cipher", "3DES", Some("168"), Some("cbc"), vec!["encrypt".to_string(), "decrypt".to_string()], Some("1.2.840.113549.3.7".to_string()), vec!["NIST SP 800-131A (Disallowed)".to_string(), "CWE-327".to_string()])
            } else if r_norm.contains("DES") || r_norm.contains("RC4") || r_norm.contains("RC2") || r_norm.contains("BLOWFISH") {
                let (fam_c, prim_c, oid_s) = if r_norm.contains("DES") {
                    ("DES", "block-cipher", Some("1.3.14.3.2.7".to_string()))
                } else if r_norm.contains("RC4") {
                    ("RC4", "stream-cipher", Some("1.2.840.113549.3.4".to_string()))
                } else {
                    ("Legacy-Block-Cipher", "block-cipher", None)
                };
                ("classically-broken", 0, 0, prim_c, fam_c, None, None, vec!["encrypt".to_string(), "decrypt".to_string()], oid_s, vec!["NIST SP 800-131A (Disallowed)".to_string(), "CWE-327".to_string()])
            } else if r_norm.contains("AES") {
                let is_safe_aes = q_risk == "SAFE" || combined.contains("256");
                (
                    if is_safe_aes { "post-quantum-safe" } else { "partial" },
                    1,
                    if is_safe_aes { 256 } else { 128 },
                    if is_safe_aes { "ae" } else { "block-cipher" },
                    "AES",
                    Some(if is_safe_aes { "256" } else { "128" }),
                    Some(if is_safe_aes { "gcm" } else { "cbc" }),
                    vec!["encrypt".to_string(), "decrypt".to_string()],
                    Some(if is_safe_aes { "2.16.840.1.101.3.4.1.46" } else { "2.16.840.1.101.3.4.1.2" }.to_string()),
                    vec!["NIST FIPS 197".to_string(), "NIST SP 800-53 SC-13".to_string()],
                )
            } else if r_norm.contains("CHACHA") {
                ("post-quantum-safe", 1, 256, "ae", "ChaCha20-Poly1305", Some("256"), Some("stream"), vec!["encrypt".to_string(), "decrypt".to_string()], Some("1.2.840.113549.1.9.16.3.18".to_string()), vec!["RFC 8439".to_string(), "NIST SP 800-53 SC-13".to_string()])
            } else if r_norm.contains("SHA256") || r_norm.contains("SHA384") || r_norm.contains("SHA512") || r_norm.contains("SHA2") || r_norm.contains("HMAC") || r_norm.contains("SHA3") || r_norm.contains("SHAKE") {
                let is_mac = r_norm.contains("HMAC");
                let is_shake = r_norm.contains("SHAKE");
                let is_sha3 = r_norm.contains("SHA3");
                let (hash_lvl, c_bits, p_id, hash_oid) = if is_mac {
                    if combined.contains("512") {
                        (5u8, 512u32, "512", "1.2.840.113549.2.11")
                    } else if combined.contains("384") {
                        (4u8, 384u32, "384", "1.2.840.113549.2.10")
                    } else {
                        (3u8, 256u32, "256", "1.2.840.113549.2.9")
                    }
                } else if is_shake {
                    if combined.contains("128") {
                        (1u8, 128u32, "128", "2.16.840.1.101.3.4.2.11")
                    } else {
                        (3u8, 256u32, "256", "2.16.840.1.101.3.4.2.12")
                    }
                } else if is_sha3 {
                    if combined.contains("512") {
                        (5u8, 512u32, "512", "2.16.840.1.101.3.4.2.10")
                    } else if combined.contains("384") {
                        (4u8, 384u32, "384", "2.16.840.1.101.3.4.2.9")
                    } else {
                        (2u8, 256u32, "256", "2.16.840.1.101.3.4.2.8")
                    }
                } else if combined.contains("512") {
                    (5u8, 512u32, "512", "2.16.840.1.101.3.4.2.3")
                } else if combined.contains("384") {
                    (4u8, 384u32, "384", "2.16.840.1.101.3.4.2.2")
                } else {
                    (2u8, 256u32, "256", "2.16.840.1.101.3.4.2.1")
                };
                ("post-quantum-safe", hash_lvl, c_bits, if is_mac { "mac" } else { "hash" }, if is_mac { "HMAC" } else if is_shake { "SHAKE" } else if is_sha3 { "SHA-3" } else { "SHA-2" }, Some(p_id), None, vec![if is_mac { "tag" } else { "digest" }.to_string()], Some(hash_oid.to_string()), vec!["NIST FIPS 180-4".to_string(), "NIST FIPS 202".to_string()])
            } else {
                match finding.vulnerability_class.as_str() {
                    "Hardcoded Cryptographic Secret" | "Key Material & Secrets" | "Secrets & Credentials" => (
                        "classically-broken",
                        0,
                        0,
                        "other",
                        "Secret-Material",
                        None,
                        None,
                        vec!["other".to_string()],
                        None,
                        vec!["CWE-798".to_string(), "NIST SP 800-53 IA-7".to_string()],
                    ),
                    "Weak Cryptographic Hash" | "Weak Symmetric Cipher" | "Hash Functions" => (
                        "classically-broken",
                        0,
                        0,
                        "hash",
                        "Weak-Hash",
                        None,
                        None,
                        vec!["digest".to_string()],
                        None,
                        vec!["NIST SP 800-131A".to_string()],
                    ),
                    _ => {
                        let sev_upper = finding.severity.to_uppercase();
                        let is_impl_vuln = matches!(sev_upper.as_str(), "CRITICAL" | "HIGH");
                        let status = if is_impl_vuln {
                            "classically-broken"
                        } else {
                            match q_risk.as_str() {
                                "SAFE" => "post-quantum-safe",
                                "HYBRID" => "hybrid",
                                "PARTIAL" => "partial",
                                _ => "quantum-vulnerable",
                            }
                        };
                        let nist = if status == "post-quantum-safe" { 3 } else if status == "hybrid" { 2 } else { 0 };
                        let fallback_prim = if status == "quantum-vulnerable" { "pke" } else { "other" };
                        let c_bits = if status == "classically-broken" { 0 } else { 128 };
                        (status, nist, c_bits, fallback_prim, finding.vulnerability_class.as_str(), None, None, vec!["other".to_string()], None, vec!["NIST SP 800-53 SC-13".to_string()])
                    }
                }
            };

            let asset_type = if r_norm.contains("KEY") && (class_upper.contains("SECRET") || r_norm.starts_with("KEY")) {
                "related-crypto-material"
            } else if r_norm.contains("CERT") {
                "certificate"
            } else {
                "algorithm"
            };

            let norm_path = finding.file_path.replace('\\', "/");
            let base_ref = format!("crypto:{}:L{}", norm_path, finding.line_number);
            let occ = ref_counts.entry(base_ref.clone()).or_insert(0);
            *occ += 1;
            let bom_ref = if *occ == 1 {
                base_ref
            } else {
                format!("{}:{}", base_ref, *occ)
            };
            let exec_loc = format!("{}:L{}", norm_path, finding.line_number);

            components.push(CbomComponent {
                r#type: "cryptographic-asset".to_string(),
                name: finding.vulnerability_class.clone(),
                bom_ref,
                crypto_properties: CryptoProperties {
                    asset_type: asset_type.to_string(),
                    oid,
                    standards: Vec::new(),
                    algorithm_properties: AlgorithmProperties {
                        primitive: prim.to_string(),
                        algorithm_family: Some(family.to_string()),
                        parameter_set_identifier: param_set.map(|s| s.to_string()),
                        mode: mode_opt.map(|s| s.to_string()),
                        crypto_functions: funcs,
                        classical_security_level: classical_bits,
                        nist_quantum_security_level: nist_level,
                        execution_environment: default_exec_env(),
                        quantum_refinement: String::new(),
                        execution_location: String::new(),
                    },
                },
                properties: vec![
                    BomProperty { name: "pqcanary:quantumRefinement".to_string(), value: quantum_status.to_string() },
                    BomProperty { name: "pqcanary:standards".to_string(), value: standards.join("; ") },
                    BomProperty { name: "pqcanary:location".to_string(), value: exec_loc },
                ],
            });
        }

        CycloneDxCbom {
            schema: default_schema(),
            bom_format: "CycloneDX".to_string(),
            spec_version: "1.7".to_string(),
            serial_number: serial,
            version: 1,
            metadata: CbomMetadata {
                timestamp,
                tools: vec![CbomTool {
                    vendor: "PQCanary (Matvei Igumnov)".to_string(),
                    name: "PQCanary Post-Quantum Security Scanner".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }],
            },
            components,
        }
    }

    /// Evaluates cryptographic assets against NIST SP 800-53 SC-13 & post-quantum security policies.
    /// Emulates Open Policy Agent (OPA) / CBOMKit enterprise compliance gates.
    pub fn evaluate_quantum_policy(cbom: &CycloneDxCbom) -> PolicyEvaluationReport {
        let total_assets = cbom.components.len();
        let mut violations = Vec::new();
        let mut compliant_assets = 0;

        for comp in &cbom.components {
            let props = &comp.crypto_properties.algorithm_properties;
            let refinement = comp.quantum_refinement();
            let loc = comp.execution_location();
            let mut is_compliant = true;

            // Policy Rule 1: Asymmetric algorithms must have NIST quantum level >= 1 or be post-quantum safe
            if (props.primitive == "pke" || props.primitive == "key-agree" || props.primitive == "keyagree" || props.primitive == "kem" || props.primitive == "signature" || props.primitive == "public-key")
                && (refinement == "quantum-vulnerable" || props.nist_quantum_security_level == 0) {
                    violations.push(PolicyViolation {
                        bom_ref: comp.bom_ref.clone(),
                        asset_name: comp.name.clone(),
                        rule: "NIST_SP_800_53_SC13_QUANTUM_SAFE".to_string(),
                        reason: format!(
                            "Asymmetric asset '{}' is classified as '{}' with NIST quantum level {}. Must migrate to NIST FIPS 203/204/205.",
                            comp.name, refinement, props.nist_quantum_security_level
                        ),
                        location: loc.clone(),
                    });
                    is_compliant = false;
                }

            // Policy Rule 2: Classically broken primitives are strictly forbidden
            if refinement == "classically-broken" {
                violations.push(PolicyViolation {
                    bom_ref: comp.bom_ref.clone(),
                    asset_name: comp.name.clone(),
                    rule: "CLASSICAL_BROKEN_DISALLOWED".to_string(),
                    reason: format!(
                        "Asset '{}' uses a classically broken cryptographic algorithm or exposed secret key.",
                        comp.name
                    ),
                    location: loc,
                });
                is_compliant = false;
            }

            if is_compliant {
                compliant_assets += 1;
            }
        }

        let non_compliant_assets = total_assets - compliant_assets;
        let compliance_rate_percent = if total_assets == 0 {
            0.0
        } else {
            (compliant_assets as f64 / total_assets as f64) * 100.0
        };

        let status = if total_assets == 0 {
            "NO_ASSETS_FOUND".to_string()
        } else if violations.is_empty() {
            "PASSED".to_string()
        } else if compliance_rate_percent >= 75.0 {
            "WARNING".to_string()
        } else {
            "FAILED".to_string()
        };

        let has_lattice_pqc = cbom.components.iter().any(|c| {
            let n = c.name.to_ascii_uppercase();
            let s = c.standards().join(" ").to_ascii_uppercase();
            let p = c.crypto_properties.algorithm_properties.primitive.as_str();
            (p == "kem" || p == "signature" || p == "key-agree" || p == "keyagree" || p == "pke" || p == "public-key")
                && (n.contains("ML-KEM") || n.contains("ML-DSA") || n.contains("KYBER") || n.contains("DILITHIUM") || n.contains("FALCON") || n.contains("FN-DSA") || s.contains("FIPS 203") || s.contains("FIPS 204"))
        });
        let has_non_lattice_diversity = cbom.components.iter().any(|c| {
            let n = c.name.to_ascii_uppercase();
            let s = c.standards().join(" ").to_ascii_uppercase();
            let oid = c.crypto_properties.oid.as_deref().unwrap_or("");
            n.contains("SLH-DSA") || n.contains("SPHINCS") || n.contains("LMS") || n.contains("XMSS")
                || n.contains("MERKLE") || n.contains("HQC") || n.contains("BIKE") || n.contains("MCELIECE")
                || s.contains("FIPS 205") || s.contains("SP 800-208") || s.contains("PLANTS MTC")
                || s.contains("HAMMING QUASI-CYCLIC")
                || oid == "1.3.6.1.4.1.44363.47.0"
                || oid == "1.2.840.113549.1.9.16.3.17"
                || oid == "1.3.6.1.5.5.7.6.34"
                || oid
                    .strip_prefix("2.16.840.1.101.3.4.3.")
                    .and_then(|arc| arc.parse::<u32>().ok())
                    .is_some_and(|arc| (20..=31).contains(&arc))
        });
        let mut advisories = Vec::new();
        if total_assets == 0 {
            advisories.push("NO CRYPTOGRAPHIC ASSETS IN CBOM: Inventory empty — verification cannot pass blindly.".to_string());
        } else if has_lattice_pqc && !has_non_lattice_diversity {
            advisories.push(
                "LATTICE-MONOCULTURE ADVISORY (Dec 2026 NSA/NIST/Cloudflare Guidance): PQC asymmetric inventory relies solely on structured lattices without hash-based (FIPS 205 SLH-DSA, SP 800-208 LMS/XMSS, IETF PLANTS MTC) or code-based (HQC) diversity."
                    .to_string(),
            );
        }

        PolicyEvaluationReport {
            total_assets,
            compliant_assets,
            non_compliant_assets,
            compliance_rate_percent,
            status,
            violations,
            has_non_lattice_diversity,
            advisories,
        }
    }

    /// Export CBOM document as pretty JSON string.
    pub fn to_json(cbom: &CycloneDxCbom) -> String {
        serde_json::to_string_pretty(cbom).unwrap_or_else(|_| "{}".to_string())
    }

    /// Export CBOM document as a GitHub-Flavored Markdown table report.
    pub fn to_markdown_table(cbom: &CycloneDxCbom) -> String {
        let mut md = String::new();
        md.push_str("# Cryptographic Bill of Materials (CBOM)\n\n");
        md.push_str(&format!("**Format**: OWASP CycloneDX v{} | **Serial**: `{}`\n", cbom.spec_version, cbom.serial_number));
        md.push_str(&format!("**Generated**: `{}` by PQCanary Engine v{}\n\n", cbom.metadata.timestamp, env!("CARGO_PKG_VERSION")));

        if cbom.components.is_empty() {
            md.push_str("No cryptographic vulnerabilities or insecure assets detected.\n");
            return md;
        }

        md.push_str("| # | Asset / Vulnerability Class | Execution Location | Primitive | Quantum Status | Standards | OID |\n");
        md.push_str("|---|---|---|---|---|---|---|\n");

        for (idx, comp) in cbom.components.iter().enumerate() {
            let props = &comp.crypto_properties.algorithm_properties;
            let status_badge = match comp.quantum_refinement().as_str() {
                "classically-broken" => "CRITICAL: Classically Broken",
                "quantum-vulnerable" => "HIGH: Quantum Vulnerable",
                "post-quantum-safe"  => "SAFE: Post-Quantum Safe",
                "hybrid"             => "HYBRID: Hybrid (PQC + Classical)",
                _ => "INFO: Unknown",
            };

            let comp_standards = comp.standards();
            let std_str = if comp_standards.is_empty() {
                "-".to_string()
            } else {
                comp_standards.join(", ")
            };
            let oid_str = comp.crypto_properties.oid.as_deref().unwrap_or("-");

            let comp_name = comp.name.replace('|', "\\|").replace('\n', " ");
            let exec_loc = comp.execution_location().replace('|', "\\|").replace('\n', " ");
            let prim_str = props.primitive.replace('|', "\\|").replace('\n', " ");
            let std_clean = std_str.replace('|', "\\|").replace('\n', " ");

            md.push_str(&format!(
                "| {} | `{}` | `{}` | `{}` | {} | {} | `{}` |\n",
                idx + 1,
                comp_name,
                exec_loc,
                prim_str,
                status_badge,
                std_clean,
                oid_str,
            ));
        }

        // Include policy summary
        let policy_report = Self::evaluate_quantum_policy(cbom);
        md.push_str(&format!(
            "\n### Policy Compliance Audit: **{}** ({:.1}% Compliance — {}/{} Compliant Assets)\n",
            policy_report.status,
            policy_report.compliance_rate_percent,
            policy_report.compliant_assets,
            policy_report.total_assets
        ));
        md.push_str(&format!(
            "- **Mathematical Family Diversity (Hash/Code Fallback):** {}\n\n",
            if policy_report.has_non_lattice_diversity {
                "VERIFIED (Non-lattice PQC primitives present)"
            } else {
                "NOT DETECTED (Check lattice-monoculture advisories below)"
            }
        ));
        for adv in &policy_report.advisories {
            md.push_str(&format!("> **Advisory:** {}\n\n", adv));
        }

        if !policy_report.violations.is_empty() {
            md.push_str("| Violation Rule | Asset | Location | Reason |\n");
            md.push_str("|---|---|---|---|\n");
            for v in &policy_report.violations {
                let rule_clean = v.rule.replace('|', "\\|").replace('\n', " ");
                let asset_clean = v.asset_name.replace('|', "\\|").replace('\n', " ");
                let loc_clean = v.location.replace('|', "\\|").replace('\n', " ");
                let reason_clean = v.reason.replace('|', "\\|").replace('\n', " ");
                md.push_str(&format!("| `{}` | `{}` | `{}` | {} |\n", rule_clean, asset_clean, loc_clean, reason_clean));
            }
        }

        md.push_str("\n---\n*Report generated automatically by PQCanary Post-Quantum Security Scanner.*\n");
        md
    }
}
