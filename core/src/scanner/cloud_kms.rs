//! Cloud Cryptographic Asset & KMS Quantum Auditor
//! Audits AWS KMS, Azure Key Vault, GCP Cloud KMS, and HashiCorp Vault configurations
//! for quantum vulnerabilities, CNSA 2.0 compliance, and NIST FIPS 203/204 migration paths.
//! Copyright (C) 2026 Matvei Igumnov - Apache License 2.0

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudProvider {
    AwsKms,
    AzureKeyVault,
    GcpCloudKms,
    HashiCorpVault,
}

impl CloudProvider {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AwsKms => "AWS KMS",
            Self::AzureKeyVault => "Azure Key Vault",
            Self::GcpCloudKms => "GCP Cloud KMS",
            Self::HashiCorpVault => "HashiCorp Vault",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KmsKeyAudit {
    pub key_id: String,
    pub provider: CloudProvider,
    pub key_spec: String,
    pub key_usage: String,
    pub quantum_risk: String,
    pub cnsa_2_compliant: bool,
    pub description: String,
    pub recommendation: String,
    pub remediation_snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudKmsAuditReport {
    pub total_keys_inspected: usize,
    pub quantum_safe_count: usize,
    pub vulnerable_count: usize,
    pub cnsa_2_compliance_percent: f64,
    pub overall_posture: String,
    pub keys: Vec<KmsKeyAudit>,
    pub summary: String,
}

pub struct CloudKmsAuditor;

impl CloudKmsAuditor {
    /// Audits file content specifically if KMS/Cloud cryptographic assets are detected (returns empty Vec if no matching assets)
    pub fn audit_content_matching(content: &str) -> Vec<KmsKeyAudit> {
        let mut keys = Vec::new();

        // 1. Check for AWS KMS DescribeKey or ListKeys JSON output
        if (content.contains("KeyMetadata")
            || content.contains("KeySpec")
            || content.contains("CustomerMasterKeySpec"))
            && (content.contains('{') || content.contains('['))
        {
            keys.extend(Self::audit_aws_kms(content));
        }

        // 2. Check for Azure Key Vault Key export / JWK / JWKS JSON
        if (content.contains("\"kty\"") || content.contains("keyUri"))
            && (content.contains('{') || content.contains('['))
        {
            keys.extend(Self::audit_azure_keyvault(content));
        }

        // 3. Check for GCP Cloud KMS JSON
        let has_gcp_marker = content.contains("cryptoKeyVersions")
            || content.contains("GOOGLE_SYMMETRIC_ENCRYPTION")
            || ((content.contains("\"algorithm\"") || content.contains("protectionLevel"))
                && (content.contains("ASYMMETRIC")
                    || content.contains("RSA_SIGN")
                    || content.contains("RSA_DECRYPT")
                    || content.contains("EC_SIGN")
                    || content.contains("HMAC_SHA")
                    || content.contains("PQ_SIGN")
                    || content.contains("ML_DSA")
                    || content.contains("ML_KEM")
                    || content.contains("SLH_DSA")));
        if has_gcp_marker && (content.contains('{') || content.contains('[')) {
            keys.extend(Self::audit_gcp_kms(content));
        }

        // 4. Terraform / HCL definitions (AWS, Azure, GCP, HashiCorp Vault)
        if content.contains("aws_kms_key")
            || content.contains("azurerm_key_vault_key")
            || content.contains("google_kms_crypto_key")
            || content.contains("vault_transit_secret_backend_key")
        {
            keys.extend(Self::audit_terraform_hcl(content));
        }

        keys
    }

    /// Audits raw JSON configuration exports from AWS, Azure, GCP, or Terraform
    pub fn audit_raw_content(content: &str) -> CloudKmsAuditReport {
        let keys = Self::audit_content_matching(content);
        Self::build_report_from_keys(keys)
    }

    /// Aggregates a list of inspected `KmsKeyAudit` records into a normalized `CloudKmsAuditReport`.
    pub fn build_report_from_keys(keys: Vec<KmsKeyAudit>) -> CloudKmsAuditReport {
        if keys.is_empty() {
            return CloudKmsAuditReport {
                total_keys_inspected: 0,
                quantum_safe_count: 0,
                vulnerable_count: 0,
                cnsa_2_compliance_percent: 100.0,
                overall_posture: "NO_KMS_KEYS_DETECTED".to_string(),
                keys: Vec::new(),
                summary: "Zero Cloud KMS or Terraform cryptographic key resources detected in audited target.".to_string(),
            };
        }

        let total = keys.len();
        let safe = keys.iter().filter(|k| k.quantum_risk == "SAFE" || k.quantum_risk == "HYBRID").count();
        let vulnerable = keys.iter().filter(|k| k.quantum_risk == "VULNERABLE").count();
        let cnsa_count = keys.iter().filter(|k| k.cnsa_2_compliant).count();
        let cnsa_percent = (cnsa_count as f64 / total as f64) * 100.0;

        let overall_posture = if vulnerable == 0 {
            "QUANTUM_RESILIENT".to_string()
        } else if safe > 0 {
            "TRANSITIONING".to_string()
        } else {
            "CRITICALLY_VULNERABLE".to_string()
        };

        let summary = format!(
            "Inspected {} cloud KMS cryptographic key specifications. {} quantum-resilient / hybrid keys, {} classical quantum-vulnerable keys. CNSA 2.0 Compliance: {:.1}%.",
            total, safe, vulnerable, cnsa_percent
        );

        CloudKmsAuditReport {
            total_keys_inspected: total,
            quantum_safe_count: safe,
            vulnerable_count: vulnerable,
            cnsa_2_compliance_percent: (cnsa_percent * 10.0).round() / 10.0,
            overall_posture,
            keys,
            summary,
        }
    }

    fn audit_aws_kms(content: &str) -> Vec<KmsKeyAudit> {
        let mut results = Vec::new();

        if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
            let mut meta_items: Vec<&serde_json::Value> = Vec::new();
            if let Some(meta) = val.get("KeyMetadata") {
                meta_items.push(meta);
            } else if let Some(arr) = val.get("Keys").and_then(|k| k.as_array()) {
                for item in arr {
                    if let Some(inner) = item.get("KeyMetadata") {
                        meta_items.push(inner);
                    } else {
                        meta_items.push(item);
                    }
                }
            } else if let Some(arr) = val.as_array() {
                for item in arr {
                    if let Some(inner) = item.get("KeyMetadata") {
                        meta_items.push(inner);
                    } else {
                        meta_items.push(item);
                    }
                }
            } else {
                meta_items.push(&val);
            }

            for item in meta_items {
                let has_aws_key_fields = item.get("KeySpec").is_some()
                    || item.get("CustomerMasterKeySpec").is_some()
                    || item.get("KeyId").is_some()
                    || item.get("Arn").is_some()
                    || item.get("KeyArn").is_some();
                if !has_aws_key_fields {
                    continue;
                }

                let key_id = item
                    .get("KeyId")
                    .or_else(|| item.get("Arn"))
                    .or_else(|| item.get("KeyArn"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("UNSPECIFIED_AWS_KEY_ID");

                let explicit_spec = item
                    .get("KeySpec")
                    .or_else(|| item.get("CustomerMasterKeySpec"))
                    .and_then(|v| v.as_str());
                let key_spec = explicit_spec.unwrap_or("UNKNOWN (describe-key required)");

                let key_usage = item
                    .get("KeyUsage")
                    .and_then(|v| v.as_str())
                    .unwrap_or("ENCRYPT_DECRYPT");

                let spec_upper = key_spec.to_ascii_uppercase();
                let is_pqc = spec_upper.contains("ML_DSA")
                    || spec_upper.contains("ML-DSA")
                    || spec_upper.contains("ML_KEM")
                    || spec_upper.contains("ML-KEM")
                    || spec_upper.contains("SLH_DSA")
                    || spec_upper.contains("SLH-DSA")
                    || spec_upper.contains("HYBRID");
                let is_classical_asym = !is_pqc
                    && (spec_upper.contains("RSA")
                        || spec_upper.contains("ECC")
                        || spec_upper.contains("ECDSA")
                        || spec_upper.contains("SM2")
                        || spec_upper.contains("ED25519")
                        || spec_upper.contains("DSA"));
                let is_weak_sym = spec_upper.contains("AES_128")
                    || spec_upper.contains("HMAC_224")
                    || spec_upper.contains("HMAC_SHA_1")
                    || spec_upper.contains("HMAC_SHA1");
                let is_sym_safe = !is_weak_sym
                    && (spec_upper == "SYMMETRIC_DEFAULT"
                        || spec_upper.contains("AES_256")
                        || spec_upper == "HMAC_256"
                        || spec_upper == "HMAC_384"
                        || spec_upper == "HMAC_512"
                        || spec_upper.starts_with("HMAC_SHA_256")
                        || spec_upper.starts_with("HMAC_SHA_384")
                        || spec_upper.starts_with("HMAC_SHA_512"));

                let (quantum_risk, cnsa_compliant, desc, rec, remediation) = if spec_upper.contains("RSA") {
                    (
                        "VULNERABLE".to_string(),
                        false,
                        format!("AWS KMS Key {} uses classical RSA ({}) which will be broken by Shor's algorithm.", key_id, key_spec),
                        "Migrate asymmetric signing and encryption keys to hybrid ML-KEM-768 or ML-DSA-65.".to_string(),
                        format!("aws kms create-key --key-spec SYMMETRIC_DEFAULT --description 'Migrated quantum-resilient key for {}'", key_id),
                    )
                } else if is_classical_asym {
                    (
                        "VULNERABLE".to_string(),
                        false,
                        format!("AWS KMS Key {} uses classical elliptic curve / discrete-log scheme ({}) vulnerable to Shor's algorithm.", key_id, key_spec),
                        "Transition to CNSA 2.0 compliant post-quantum algorithms (ML-DSA-87 / SLH-DSA-256).".to_string(),
                        format!("aws kms update-key-description --key-id {} --description 'DEPRECATED_QUANTUM_VULNERABLE'", key_id),
                    )
                } else if is_weak_sym {
                    (
                        "PARTIAL".to_string(),
                        false,
                        format!("AWS KMS Key {} uses sub-256-bit symmetric/MAC primitive ({}), providing <128 bits of post-quantum security under Grover's algorithm.", key_id, key_spec),
                        "Upgrade to SYMMETRIC_DEFAULT (AES-256) or HMAC_256 / HMAC_384 / HMAC_512 for >=128-bit post-quantum security.".to_string(),
                        format!("aws kms create-key --key-spec SYMMETRIC_DEFAULT --description 'Upgraded 256-bit key replacing {}'", key_id),
                    )
                } else if is_sym_safe {
                    (
                        "SAFE".to_string(),
                        true,
                        format!("AWS KMS {} (256-bit symmetric / HMAC) provides >=128 bits of post-quantum security against Grover's algorithm.", key_spec),
                        "Maintain annual key rotation and enforce TLS 1.3 hybrid key exchange for KMS API calls.".to_string(),
                        format!("aws kms enable-key-rotation --key-id {}", key_id),
                    )
                } else if is_pqc {
                    let is_cnsa_level = spec_upper.contains("87")
                        || spec_upper.contains("1024")
                        || spec_upper.contains("256");
                    (
                        "HYBRID".to_string(),
                        is_cnsa_level,
                        format!("AWS KMS Key {} ({}) provides post-quantum cryptographic protection.", key_id, key_spec),
                        if is_cnsa_level {
                            "Compliant with NIST PQC and CNSA 2.0 parameter guidelines.".to_string()
                        } else {
                            "Compliant with NIST PQC guidelines; consider Level-5 parameters (ML-DSA-87 / ML-KEM-1024) for CNSA 2.0.".to_string()
                        },
                        format!("aws kms get-key-rotation-status --key-id {}", key_id),
                    )
                } else {
                    (
                        "UNKNOWN".to_string(),
                        false,
                        format!("AWS KMS Key {} uses unrecognized or omitted KeySpec '{}' — run aws kms describe-key for manual PQC compliance review.", key_id, key_spec),
                        "Verify whether key specification meets NIST FIPS 203/204/205 or 256-bit symmetric criteria.".to_string(),
                        format!("aws kms describe-key --key-id {}", key_id),
                    )
                };

                results.push(KmsKeyAudit {
                    key_id: key_id.to_string(),
                    provider: CloudProvider::AwsKms,
                    key_spec: key_spec.to_string(),
                    key_usage: key_usage.to_string(),
                    quantum_risk,
                    cnsa_2_compliant: cnsa_compliant,
                    description: desc,
                    recommendation: rec,
                    remediation_snippet: remediation,
                });
            }
        }

        results
    }

    fn base64url_decoded_bitlen(s: &str) -> Option<u64> {
        let len = s.trim_end_matches('=').len();
        if len == 0 {
            return None;
        }
        Some(((len * 3) / 4) as u64 * 8)
    }

    fn audit_azure_keyvault(content: &str) -> Vec<KmsKeyAudit> {
        let mut results = Vec::new();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
            let mut key_objs: Vec<&serde_json::Value> = Vec::new();
            if let Some(arr) = val.get("keys").and_then(|v| v.as_array()) {
                key_objs.extend(arr.iter());
            } else if let Some(arr) = val.get("value").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(inner) = item.get("key") {
                        key_objs.push(inner);
                    } else {
                        key_objs.push(item);
                    }
                }
            } else if let Some(inner) = val.get("key") {
                key_objs.push(inner);
            } else if let Some(arr) = val.as_array() {
                for item in arr {
                    if let Some(inner) = item.get("key") {
                        key_objs.push(inner);
                    } else {
                        key_objs.push(item);
                    }
                }
            } else {
                key_objs.push(&val);
            }

            for obj in key_objs {
                let kty_opt = obj.get("kty").and_then(|v| v.as_str());
                let kid_opt = obj.get("kid").and_then(|v| v.as_str());
                if kty_opt.is_none() && kid_opt.is_none() {
                    continue;
                }
                let kty = kty_opt.unwrap_or("UNKNOWN");
                let kid = kid_opt.unwrap_or("UNSPECIFIED_AZURE_KEY_ID");
                let crv = obj.get("crv").and_then(|v| v.as_str()).unwrap_or("");
                let explicit_size = obj
                    .get("key_size")
                    .and_then(|v| v.as_u64())
                    .or_else(|| obj.get("n").and_then(|v| v.as_str()).and_then(Self::base64url_decoded_bitlen))
                    .or_else(|| obj.get("k").and_then(|v| v.as_str()).and_then(Self::base64url_decoded_bitlen));

                let kty_upper = kty.to_ascii_uppercase();
                let crv_upper = crv.to_ascii_uppercase();
                let is_pqc = kty_upper.contains("ML-")
                    || kty_upper.contains("ML_")
                    || kty_upper.contains("SLH-")
                    || kty_upper.contains("SLH_");
                let is_vulnerable = !is_pqc
                    && (kty_upper.contains("RSA")
                        || kty_upper == "EC"
                        || kty_upper.starts_with("EC-")
                        || kty_upper == "OKP"
                        || crv_upper.contains("ED25519")
                        || crv_upper.contains("ED448")
                        || crv_upper.contains("X25519")
                        || crv_upper.contains("X448")
                        || kty_upper.contains("DH")
                        || kty_upper.contains("DSA"));
                let is_sym = !is_vulnerable
                    && !is_pqc
                    && (kty_upper == "OCT"
                        || kty_upper.starts_with("OCT-")
                        || kty_upper.contains("AES"));

                let key_spec = match (explicit_size, crv.is_empty()) {
                    (Some(sz), _) => format!("{}-{}", kty, sz),
                    (None, false) => format!("{}-{}", kty, crv),
                    (None, true) => kty.to_string(),
                };

                let (quantum_risk, cnsa_2_compliant, description, recommendation) = if is_vulnerable {
                    (
                        "VULNERABLE".to_string(),
                        false,
                        format!("Azure Key Vault key '{}' uses {} which is vulnerable to Shor's algorithm.", kid, key_spec),
                        "Deploy Azure Managed HSM with AES-256 or enroll composite post-quantum keys.".to_string(),
                    )
                } else if is_pqc {
                    let cnsa = kty_upper.contains("87") || kty_upper.contains("1024") || kty_upper.contains("256");
                    (
                        "SAFE".to_string(),
                        cnsa,
                        format!("Azure Key Vault key '{}' uses post-quantum key type {}.", kid, key_spec),
                        "Verify key rotation policy and FIPS 203/204 parameter selection.".to_string(),
                    )
                } else if is_sym {
                    let strong_sym = explicit_size.map(|s| s >= 256).unwrap_or(false)
                        || kty_upper.contains("256");
                    if strong_sym {
                        (
                            "SAFE".to_string(),
                            true,
                            format!("Azure Key Vault key '{}' uses symmetric {} (>=256-bit) providing >=128-bit post-quantum security.", kid, key_spec),
                            "Maintain key rotation and Managed HSM TLS 1.3 hybrid transport security.".to_string(),
                        )
                    } else {
                        (
                            "PARTIAL".to_string(),
                            false,
                            format!("Azure Key Vault symmetric key '{}' ({}) has <256 bits or unspecified key_size, falling short of 128-bit Grover/CNSA 2.0 security.", kid, key_spec),
                            "Recreate Managed HSM symmetric key with '--kty oct-HSM --size 256'.".to_string(),
                        )
                    }
                } else {
                    (
                        "UNKNOWN".to_string(),
                        false,
                        format!("Azure Key Vault key '{}' uses unrecognized key type {} — manual PQC review required.", kid, key_spec),
                        "Inspect Azure Key Vault key attributes via 'az keyvault key show'.".to_string(),
                    )
                };

                results.push(KmsKeyAudit {
                    key_id: kid.to_string(),
                    provider: CloudProvider::AzureKeyVault,
                    key_spec,
                    key_usage: "sign, verify, wrapKey, unwrapKey".to_string(),
                    quantum_risk,
                    cnsa_2_compliant,
                    description,
                    recommendation,
                    remediation_snippet: "az keyvault key create --vault-name corp-vault --name pq-safe-key --kty oct-HSM --size 256".to_string(),
                });
            }
        }
        results
    }

    fn audit_gcp_kms(content: &str) -> Vec<KmsKeyAudit> {
        let mut results = Vec::new();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
            let mut items: Vec<&serde_json::Value> = Vec::new();
            if let Some(arr) = val.get("cryptoKeyVersions").and_then(|v| v.as_array()) {
                items.extend(arr.iter());
            } else if let Some(arr) = val.as_array() {
                items.extend(arr.iter());
            } else {
                items.push(&val);
            }

            for item in items {
                let primary = item.get("primary");
                let algo_opt = item
                    .get("algorithm")
                    .or_else(|| primary.and_then(|p| p.get("algorithm")))
                    .or_else(|| item.get("versionTemplate").and_then(|vt| vt.get("algorithm")))
                    .and_then(|v| v.as_str());
                let purpose = item.get("purpose").and_then(|v| v.as_str()).unwrap_or("");
                if algo_opt.is_none() && purpose.is_empty() {
                    continue;
                }

                let algo = algo_opt.unwrap_or(if !purpose.is_empty() { purpose } else { "UNKNOWN" });
                let name = item
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("projects/corp/locations/global/keyRings/ring/cryptoKeys/key1");
                let algo_upper = algo.to_ascii_uppercase();
                let purpose_upper = purpose.to_ascii_uppercase();

                let is_pqc = algo_upper.contains("ML_DSA")
                    || algo_upper.contains("ML-DSA")
                    || algo_upper.contains("ML_KEM")
                    || algo_upper.contains("ML-KEM")
                    || algo_upper.contains("SLH_DSA")
                    || algo_upper.contains("SLH-DSA")
                    || algo_upper.contains("PQ_SIGN");

                let is_classical_asym = !is_pqc
                    && (algo_upper.contains("ASYMMETRIC")
                        || purpose_upper.contains("ASYMMETRIC")
                        || algo_upper.contains("RSA_")
                        || algo_upper.starts_with("EC_")
                        || algo_upper.contains("ED25519")
                        || algo_upper.contains("P256")
                        || algo_upper.contains("P384"));

                let is_weak_sym = algo_upper.contains("AES_128")
                    || algo_upper == "HMAC_SHA1"
                    || algo_upper == "HMAC_SHA224";

                let is_sym_safe = !is_classical_asym
                    && !is_pqc
                    && !is_weak_sym
                    && (algo_upper == "GOOGLE_SYMMETRIC_ENCRYPTION"
                        || algo_upper.contains("AES_256")
                        || algo_upper == "HMAC_SHA256"
                        || algo_upper == "HMAC_SHA384"
                        || algo_upper == "HMAC_SHA512");

                let (quantum_risk, cnsa_2_compliant, recommendation) = if is_classical_asym {
                    (
                        "VULNERABLE".to_string(),
                        false,
                        "Upgrade asymmetric signing/decryption key to NIST FIPS 203/204/205 post-quantum scheme.".to_string(),
                    )
                } else if is_pqc {
                    let cnsa = algo_upper.contains("87") || algo_upper.contains("1024") || algo_upper.contains("256");
                    (
                        "SAFE".to_string(),
                        cnsa,
                        "Maintain automated key rotation and review CNSA 2.0 parameter level.".to_string(),
                    )
                } else if is_sym_safe {
                    (
                        "SAFE".to_string(),
                        true,
                        "Maintain automated 90-day key rotation schedule.".to_string(),
                    )
                } else if is_weak_sym {
                    (
                        "PARTIAL".to_string(),
                        false,
                        "Upgrade key algorithm to AES-256 or HMAC_SHA256/384/512 for >=128-bit post-quantum strength.".to_string(),
                    )
                } else {
                    (
                        "UNKNOWN".to_string(),
                        false,
                        "Unrecognized GCP KMS key algorithm — manual post-quantum compliance review required.".to_string(),
                    )
                };

                let key_usage = if !purpose.is_empty() {
                    purpose.to_string()
                } else if is_classical_asym || algo_upper.contains("SIGN") {
                    "ASYMMETRIC_SIGN".to_string()
                } else {
                    "ENCRYPT_DECRYPT".to_string()
                };

                results.push(KmsKeyAudit {
                    key_id: name.to_string(),
                    provider: CloudProvider::GcpCloudKms,
                    key_spec: algo.to_string(),
                    key_usage,
                    quantum_risk,
                    cnsa_2_compliant,
                    description: format!("GCP Cloud KMS key '{}' algorithm: {}", name, algo),
                    recommendation,
                    remediation_snippet: "gcloud kms keys update key1 --keyring=ring --location=global --rotation-period=7776000s".to_string(),
                });
            }
        }
        results
    }

    fn strip_hcl_comments(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0;
        let mut in_string = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_string {
                out.push(b as char);
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    out.push(bytes[i] as char);
                } else if b == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if b == b'"' {
                in_string = true;
                out.push('"');
                i += 1;
                continue;
            }
            if b == b'#' || (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/') {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
            out.push(b as char);
            i += 1;
        }
        out
    }

    fn extract_hcl_resources(content: &str) -> Vec<(String, String, String)> {
        let clean = Self::strip_hcl_comments(content);
        let mut resources = Vec::new();
        let bytes = clean.as_bytes();
        let mut search_from = 0usize;

        while let Some(rel_idx) = clean[search_from..].find("resource") {
            let start = search_from + rel_idx;
            let prev_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_';
            if !prev_ok {
                search_from = start + 8;
                continue;
            }
            let after_kw = &clean[start + 8..];
            if !after_kw.starts_with(char::is_whitespace) {
                search_from = start + 8;
                continue;
            }
            let Some(brace_rel) = after_kw.find('{') else {
                break;
            };
            let header = after_kw[..brace_rel].trim();
            let parts: Vec<&str> = header
                .split('"')
                .enumerate()
                .filter(|(idx, _)| idx % 2 == 1)
                .map(|(_, s)| s)
                .collect();
            if parts.len() < 2 {
                search_from = start + 8 + brace_rel + 1;
                continue;
            }
            let rtype = parts[0].to_string();
            let rname = parts[1].to_string();
            let body_start = start + 8 + brace_rel + 1;

            let mut depth = 1i32;
            let mut in_string = false;
            let mut idx = body_start;
            while idx < bytes.len() && depth > 0 {
                let b = bytes[idx];
                if in_string {
                    if b == b'\\' && idx + 1 < bytes.len() {
                        idx += 2;
                        continue;
                    }
                    if b == b'"' {
                        in_string = false;
                    }
                } else {
                    match b {
                        b'"' => in_string = true,
                        b'{' => depth += 1,
                        b'}' => depth -= 1,
                        _ => {}
                    }
                }
                idx += 1;
            }
            let body_end = if depth == 0 { idx - 1 } else { bytes.len() };
            resources.push((rtype, rname, clean[body_start..body_end].to_string()));
            search_from = idx;
        }
        resources
    }

    fn hcl_attr_value<'a>(body: &'a str, key: &str) -> Option<&'a str> {
        for line in body.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix(key) {
                let rest_trim = rest.trim_start();
                if let Some(after_eq) = rest_trim.strip_prefix('=') {
                    let val = after_eq.trim().trim_matches('"');
                    return Some(val);
                }
            }
        }
        None
    }

    fn audit_terraform_hcl(content: &str) -> Vec<KmsKeyAudit> {
        let mut results = Vec::new();
        for (rtype, rname, body) in Self::extract_hcl_resources(content) {
            match rtype.as_str() {
                "aws_kms_key" => {
                    let has_rotation = Self::hcl_attr_value(&body, "enable_key_rotation")
                        .map(|v| v.eq_ignore_ascii_case("true"))
                        .unwrap_or(false);
                    let spec = Self::hcl_attr_value(&body, "customer_master_key_spec")
                        .or_else(|| Self::hcl_attr_value(&body, "key_spec"))
                        .unwrap_or("SYMMETRIC_DEFAULT");
                    let spec_upper = spec.to_ascii_uppercase();
                    let is_pqc = spec_upper.contains("ML_DSA")
                        || spec_upper.contains("ML_KEM")
                        || spec_upper.contains("SLH_DSA");
                    let is_asymmetric = !is_pqc
                        && (spec_upper.contains("RSA")
                            || spec_upper.contains("ECC")
                            || spec_upper.contains("SM2")
                            || spec_upper.contains("DSA"));
                    let is_weak_hmac = spec_upper.contains("HMAC_224");
                    let key_id = format!("terraform:resource.aws_kms_key.{}", rname);

                    if is_asymmetric {
                        results.push(KmsKeyAudit {
                            key_id,
                            provider: CloudProvider::AwsKms,
                            key_spec: spec.to_string(),
                            key_usage: "SIGN_VERIFY".to_string(),
                            quantum_risk: "VULNERABLE".to_string(),
                            cnsa_2_compliant: false,
                            description: "Terraform AWS KMS key is configured with classical asymmetric spec vulnerable to Shor's algorithm.".to_string(),
                            recommendation: "Migrate key to SYMMETRIC_DEFAULT (AES-256) or enroll hybrid ML-KEM/ML-DSA credentials.".to_string(),
                            remediation_snippet: "customer_master_key_spec = \"SYMMETRIC_DEFAULT\"\nenable_key_rotation      = true".to_string(),
                        });
                    } else if is_weak_hmac {
                        results.push(KmsKeyAudit {
                            key_id,
                            provider: CloudProvider::AwsKms,
                            key_spec: spec.to_string(),
                            key_usage: "GENERATE_VERIFY_MAC".to_string(),
                            quantum_risk: "PARTIAL".to_string(),
                            cnsa_2_compliant: false,
                            description: "Terraform AWS KMS HMAC_224 key provides <128 bits of post-quantum strength.".to_string(),
                            recommendation: "Upgrade key_spec to HMAC_256 or SYMMETRIC_DEFAULT.".to_string(),
                            remediation_snippet: "customer_master_key_spec = \"HMAC_256\"".to_string(),
                        });
                    } else {
                        results.push(KmsKeyAudit {
                            key_id,
                            provider: CloudProvider::AwsKms,
                            key_spec: spec.to_string(),
                            key_usage: "ENCRYPT_DECRYPT".to_string(),
                            quantum_risk: if has_rotation || is_pqc { "SAFE".to_string() } else { "PARTIAL".to_string() },
                            cnsa_2_compliant: true,
                            description: "Terraform AWS KMS Key definition evaluated for quantum agility and automatic rotation.".to_string(),
                            recommendation: if !has_rotation && !is_pqc {
                                "Add 'enable_key_rotation = true' to Terraform resource block.".to_string()
                            } else {
                                "Configuration adheres to NIST guidelines.".to_string()
                            },
                            remediation_snippet: "resource \"aws_kms_key\" \"app_kms\" {\n  description             = \"Quantum-Resilient Master Key\"\n  deletion_window_in_days = 30\n  enable_key_rotation     = true\n  customer_master_key_spec = \"SYMMETRIC_DEFAULT\"\n}".to_string(),
                        });
                    }
                }
                "azurerm_key_vault_key" => {
                    let key_type = Self::hcl_attr_value(&body, "key_type").unwrap_or("RSA");
                    let key_size: Option<u64> = Self::hcl_attr_value(&body, "key_size").and_then(|v| v.parse().ok());
                    let kty_upper = key_type.to_ascii_uppercase();
                    let is_vulnerable = kty_upper.contains("RSA")
                        || kty_upper == "EC"
                        || kty_upper.starts_with("EC-")
                        || kty_upper == "OKP";
                    let is_weak_sym = (kty_upper == "OCT" || kty_upper.starts_with("OCT-"))
                        && key_size.map(|s| s < 256).unwrap_or(false);
                    let key_id = format!("terraform:resource.azurerm_key_vault_key.{}", rname);
                    let (key_spec, risk, cnsa, rec) = if is_vulnerable {
                        (
                            format!("Classical Asymmetric ({})", key_type),
                            "VULNERABLE".to_string(),
                            false,
                            "Replace classical RSA/EC/OKP key_type with Managed HSM AES-256 (oct-HSM) or composite hybrid post-quantum certificates.".to_string(),
                        )
                    } else if is_weak_sym {
                        (
                            format!("{}-{}", key_type, key_size.unwrap_or(128)),
                            "PARTIAL".to_string(),
                            false,
                            "Increase Azure Key Vault symmetric key_size from 128/192 to 256 bits for 128-bit post-quantum security.".to_string(),
                        )
                    } else {
                        (
                            format!("{} ({})", key_type, key_size.unwrap_or(256)),
                            "SAFE".to_string(),
                            true,
                            "Azure Key Vault symmetric key configuration meets post-quantum criteria.".to_string(),
                        )
                    };
                    results.push(KmsKeyAudit {
                        key_id,
                        provider: CloudProvider::AzureKeyVault,
                        key_spec,
                        key_usage: "sign, verify, wrapKey, unwrapKey".to_string(),
                        quantum_risk: risk,
                        cnsa_2_compliant: cnsa,
                        description: "Terraform Azure Key Vault key definition evaluated for post-quantum resistance.".to_string(),
                        recommendation: rec,
                        remediation_snippet: "resource \"azurerm_key_vault_key\" \"pq_key\" {\n  name         = \"pq-symmetric-key\"\n  key_vault_id = azurerm_key_vault.vault.id\n  key_type     = \"oct-HSM\"\n  key_size     = 256\n}".to_string(),
                    });
                }
                "google_kms_crypto_key" => {
                    let has_rotation = Self::hcl_attr_value(&body, "rotation_period").is_some();
                    let purpose = Self::hcl_attr_value(&body, "purpose").unwrap_or("ENCRYPT_DECRYPT");
                    let template_algo = Self::hcl_attr_value(&body, "algorithm").unwrap_or("");
                    let algo_upper = template_algo.to_ascii_uppercase();
                    let purpose_upper = purpose.to_ascii_uppercase();
                    let is_pqc = algo_upper.contains("ML_DSA")
                        || algo_upper.contains("ML_KEM")
                        || algo_upper.contains("SLH_DSA")
                        || algo_upper.contains("PQ_SIGN");
                    let is_asymmetric = !is_pqc
                        && (purpose_upper.contains("ASYMMETRIC")
                            || algo_upper.contains("RSA_")
                            || algo_upper.starts_with("EC_"));
                    let key_id = format!("terraform:resource.google_kms_crypto_key.{}", rname);

                    results.push(KmsKeyAudit {
                        key_id,
                        provider: CloudProvider::GcpCloudKms,
                        key_spec: if !template_algo.is_empty() {
                            template_algo.to_string()
                        } else if is_asymmetric {
                            purpose.to_string()
                        } else {
                            "GOOGLE_SYMMETRIC_ENCRYPTION".to_string()
                        },
                        key_usage: purpose.to_string(),
                        quantum_risk: if is_asymmetric {
                            "VULNERABLE".to_string()
                        } else if has_rotation || is_pqc {
                            "SAFE".to_string()
                        } else {
                            "PARTIAL".to_string()
                        },
                        cnsa_2_compliant: !is_asymmetric,
                        description: "Terraform GCP Cloud KMS CryptoKey evaluated for quantum risk and automatic rotation.".to_string(),
                        recommendation: if is_asymmetric {
                            "Migrate asymmetric CryptoKey to NIST FIPS 203/204 hybrid signing architecture.".to_string()
                        } else if !has_rotation && !is_pqc {
                            "Configure 'rotation_period = \"7776000s\"' (90 days) for optimal post-quantum defense in depth.".to_string()
                        } else {
                            "GCP CryptoKey adheres to CNSA 2.0 and NIST quantum resilience guidelines.".to_string()
                        },
                        remediation_snippet: "resource \"google_kms_crypto_key\" \"pq_key\" {\n  name            = \"app-encryption-key\"\n  key_ring        = google_kms_key_ring.keyring.id\n  rotation_period = \"7776000s\"\n  purpose         = \"ENCRYPT_DECRYPT\"\n}".to_string(),
                    });
                }
                "vault_transit_secret_backend_key" => {
                    let key_type = Self::hcl_attr_value(&body, "type").unwrap_or("aes256-gcm96");
                    let kt_lower = key_type.to_ascii_lowercase();
                    let is_pqc = kt_lower.contains("ml-dsa")
                        || kt_lower.contains("ml_dsa")
                        || kt_lower.contains("slh-dsa");
                    let is_classical = !is_pqc
                        && (kt_lower.contains("rsa")
                            || kt_lower.contains("ecdsa")
                            || kt_lower.contains("ed25519"));
                    let is_weak_sym = kt_lower.contains("aes128");
                    let key_id = format!("terraform:resource.vault_transit_secret_backend_key.{}", rname);
                    let (risk, cnsa, rec) = if is_classical {
                        (
                            "VULNERABLE".to_string(),
                            false,
                            "Migrate Transit key type to 'aes256-gcm96' or 'chacha20-poly1305' for 128-bit quantum security.".to_string(),
                        )
                    } else if is_weak_sym {
                        (
                            "PARTIAL".to_string(),
                            false,
                            "Upgrade Vault Transit key type from 'aes128-gcm96' to 'aes256-gcm96'.".to_string(),
                        )
                    } else {
                        (
                            "SAFE".to_string(),
                            true,
                            "HashiCorp Vault Transit key configuration is quantum-resilient against Grover's algorithm.".to_string(),
                        )
                    };

                    results.push(KmsKeyAudit {
                        key_id,
                        provider: CloudProvider::HashiCorpVault,
                        key_spec: key_type.to_string(),
                        key_usage: if is_classical || is_pqc { "SIGN_VERIFY".to_string() } else { "ENCRYPT_DECRYPT".to_string() },
                        quantum_risk: risk,
                        cnsa_2_compliant: cnsa,
                        description: "Terraform HashiCorp Vault Transit Engine cryptographic key specification.".to_string(),
                        recommendation: rec,
                        remediation_snippet: "resource \"vault_transit_secret_backend_key\" \"key\" {\n  backend = vault_mount.transit.path\n  name    = \"pqc-safe-key\"\n  type    = \"aes256-gcm96\"\n}".to_string(),
                    });
                }
                _ => {}
            }
        }
        results
    }

    /// Classifies a live HashiCorp Vault Transit Engine key type against NIST PQC & CNSA 2.0 criteria.
    pub fn audit_vault_transit_key(mount: &str, key_name: &str, key_type: &str) -> KmsKeyAudit {
        let kt_lower = key_type.trim().to_ascii_lowercase();
        let is_pqc = kt_lower.contains("ml-dsa")
            || kt_lower.contains("ml_dsa")
            || kt_lower.contains("ml-kem")
            || kt_lower.contains("ml_kem")
            || kt_lower.contains("slh-dsa")
            || kt_lower.contains("slh_dsa");
        let is_classical = !is_pqc
            && (kt_lower.contains("rsa")
                || kt_lower.contains("ecdsa")
                || kt_lower.contains("ed25519")
                || kt_lower.contains("secp")
                || kt_lower.contains("dsa"));
        let is_weak_sym = kt_lower.contains("aes128") || kt_lower.contains("sha1");
        let is_safe_sym = !is_classical
            && !is_pqc
            && !is_weak_sym
            && (kt_lower.contains("aes256")
                || kt_lower.contains("chacha20")
                || kt_lower == "hmac");

        let (risk, cnsa, desc, rec) = if is_classical {
            (
                "VULNERABLE".to_string(),
                false,
                format!(
                    "Live HashiCorp Vault Transit key '{}/{}' uses classical asymmetric type '{}' vulnerable to Shor's algorithm.",
                    mount, key_name, key_type
                ),
                "Migrate Vault Transit signing/wrapping workflows to 'aes256-gcm96' / 'chacha20-poly1305' or PQC Transit plugin (ML-DSA / SLH-DSA).".to_string(),
            )
        } else if is_pqc {
            let is_cnsa = kt_lower.contains("87") || kt_lower.contains("1024") || kt_lower.contains("256");
            (
                "SAFE".to_string(),
                is_cnsa,
                format!("Live HashiCorp Vault Transit key '{}/{}' uses post-quantum key type '{}'.", mount, key_name, key_type),
                if is_cnsa {
                    "Compliant with NIST FIPS 203/204/205 and CNSA 2.0.".to_string()
                } else {
                    "Compliant with NIST PQC; consider Level 5 parameters for CNSA 2.0.".to_string()
                },
            )
        } else if is_weak_sym {
            (
                "PARTIAL".to_string(),
                false,
                format!("Live HashiCorp Vault Transit key '{}/{}' uses '{}' (<256-bit symmetric security under Grover's algorithm).", mount, key_name, key_type),
                "Create a replacement Transit key with type 'aes256-gcm96' or 'chacha20-poly1305' and re-wrap ciphertexts.".to_string(),
            )
        } else if is_safe_sym {
            (
                "SAFE".to_string(),
                true,
                format!("Live HashiCorp Vault Transit key '{}/{}' uses '{}' (>=128-bit post-quantum security against Grover's algorithm).", mount, key_name, key_type),
                "Maintain regular Vault Transit key rotation and TLS 1.3 hybrid transport to Vault.".to_string(),
            )
        } else {
            (
                "UNKNOWN".to_string(),
                false,
                format!("Live HashiCorp Vault Transit key '{}/{}' uses unrecognized type '{}' — verify PQC readiness manually.", mount, key_name, key_type),
                format!("Inspect key metadata via 'vault read {}/keys/{}'.", mount, key_name),
            )
        };

        KmsKeyAudit {
            key_id: format!("vault:{}/keys/{}", mount, key_name),
            provider: CloudProvider::HashiCorpVault,
            key_spec: key_type.to_string(),
            key_usage: if is_classical || is_pqc { "SIGN_VERIFY".to_string() } else { "ENCRYPT_DECRYPT".to_string() },
            quantum_risk: risk,
            cnsa_2_compliant: cnsa,
            description: desc,
            recommendation: rec,
            remediation_snippet: format!("vault write -f {}/keys/{}-pqc type=aes256-gcm96", mount, key_name),
        }
    }

    /// Queries a live HashiCorp Vault Transit Secrets Engine over SSRF-validated HTTP/HTTPS
    /// (`GET /v1/<mount>/keys?list=true` and `GET /v1/<mount>/keys/<name>` with `X-Vault-Token`).
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn audit_live_vault(
        vault_addr: &str,
        token: &str,
        mount: &str,
    ) -> Result<CloudKmsAuditReport, String> {
        let base_addr = vault_addr.trim().trim_end_matches('/');
        if base_addr.is_empty() {
            return Err("Vault address cannot be empty.".to_string());
        }
        if token.trim().is_empty() {
            return Err("Missing HashiCorp Vault token (set VAULT_TOKEN environment variable or X-Vault-Token header).".to_string());
        }
        let clean_mount = mount.trim().trim_matches('/');
        if clean_mount.is_empty()
            || clean_mount.contains("..")
            || !clean_mount.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
        {
            return Err(format!("Invalid Vault Transit mount path '{}'.", mount));
        }

        crate::api::validate_network_target_async(base_addr).await?;
        let parsed = reqwest::Url::parse(base_addr)
            .map_err(|e| format!("Invalid Vault URL '{}': {}", base_addr, e))?;
        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            return Err(format!("Unsupported Vault URL scheme '{}'.", parsed.scheme()));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| "Vault URL missing hostname.".to_string())?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if parsed.scheme() == "https" { 8200 } else { 80 });
        let addrs = crate::api::resolve_validated_addrs(&host, port).await?;

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(12))
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(&host, &addrs)
            .build()
            .map_err(|e| format!("Failed to build Vault HTTP client: {}", e))?;

        let list_url = format!("{}/v1/{}/keys?list=true", base_addr, clean_mount);
        let list_resp = client
            .get(&list_url)
            .header("X-Vault-Token", token.trim())
            .send()
            .await
            .map_err(|e| format!("Failed to query Vault Transit keys at '{}': {}", list_url, e))?;

        if !list_resp.status().is_success() {
            return Err(format!(
                "Vault Transit LIST returned HTTP {} (verify token policies for list on '{}/keys').",
                list_resp.status(),
                clean_mount
            ));
        }
        let list_json: serde_json::Value = list_resp
            .json()
            .await
            .map_err(|e| format!("Invalid JSON from Vault Transit LIST: {}", e))?;

        let key_names: Vec<String> = list_json
            .pointer("/data/keys")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .take(500)
                    .collect()
            })
            .unwrap_or_default();

        let mut audits = Vec::with_capacity(key_names.len());
        for key_name in key_names {
            let safe_key_name = !key_name.is_empty()
                && !key_name.contains("..")
                && key_name
                    .chars()
                    .all(|c| c.is_ascii_graphic() && !matches!(c, '/' | '\\' | '?' | '#' | '%'));
            if !safe_key_name {
                continue;
            }
            let key_url = format!("{}/v1/{}/keys/{}", base_addr, clean_mount, key_name);
            let resp = client
                .get(&key_url)
                .header("X-Vault-Token", token.trim())
                .send()
                .await
                .map_err(|e| format!("Failed to read Vault Transit key '{}': {}", key_name, e))?;
            if !resp.status().is_success() {
                continue;
            }
            if let Ok(key_json) = resp.json::<serde_json::Value>().await {
                let key_type = key_json
                    .pointer("/data/type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                audits.push(Self::audit_vault_transit_key(clean_mount, &key_name, key_type));
            }
        }

        Ok(Self::build_report_from_keys(audits))
    }

    /// Queries live AWS KMS, GCP Cloud KMS, or Azure Key Vault inventory using the host's
    /// authenticated official cloud CLI (`aws`, `gcloud`, or `az`) via fixed argument arrays
    /// (zero shell interpolation) and audits the returned key metadata.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn audit_live_cli_provider(
        provider: &str,
        region: Option<&str>,
        vault_or_keyring: Option<&str>,
        location: Option<&str>,
        project: Option<&str>,
    ) -> Result<CloudKmsAuditReport, String> {
        use std::process::Command;

        match provider.trim().to_ascii_lowercase().as_str() {
            "aws" => {
                let mut list_cmd = Command::new("aws");
                list_cmd.args(["kms", "list-keys", "--max-items", "200", "--output", "json"]);
                if let Some(r) = region.filter(|s| !s.trim().is_empty()) {
                    list_cmd.args(["--region", r.trim()]);
                }
                let list_out = list_cmd
                    .output()
                    .map_err(|e| format!("Failed to execute 'aws' CLI (install AWS CLI v2 and configure credentials): {}", e))?;
                if !list_out.status.success() {
                    return Err(format!(
                        "aws kms list-keys failed: {}",
                        String::from_utf8_lossy(&list_out.stderr).trim()
                    ));
                }
                let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout)
                    .map_err(|e| format!("Invalid JSON from aws kms list-keys: {}", e))?;
                let key_ids: Vec<String> = list_json
                    .get("Keys")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|k| k.get("KeyId").and_then(|id| id.as_str()).map(str::to_string))
                            .take(200)
                            .collect()
                    })
                    .unwrap_or_default();

                let mut audits = Vec::new();
                for kid in key_ids {
                    let mut desc_cmd = Command::new("aws");
                    desc_cmd.args(["kms", "describe-key", "--key-id", &kid, "--output", "json"]);
                    if let Some(r) = region.filter(|s| !s.trim().is_empty()) {
                        desc_cmd.args(["--region", r.trim()]);
                    }
                    if let Ok(out) = desc_cmd.output() {
                        if out.status.success() {
                            let body = String::from_utf8_lossy(&out.stdout);
                            audits.extend(Self::audit_content_matching(&body));
                        }
                    }
                }
                Ok(Self::build_report_from_keys(audits))
            }
            "gcp" => {
                let loc = location.filter(|s| !s.trim().is_empty()).unwrap_or("global").trim();
                let mut keyrings: Vec<String> = Vec::new();
                if let Some(kr) = vault_or_keyring.filter(|s| !s.trim().is_empty()) {
                    keyrings.push(kr.trim().to_string());
                } else {
                    let mut kr_cmd = Command::new("gcloud");
                    kr_cmd.args(["kms", "keyrings", "list", "--location", loc, "--format", "json"]);
                    if let Some(p) = project.filter(|s| !s.trim().is_empty()) {
                        kr_cmd.args(["--project", p.trim()]);
                    }
                    let out = kr_cmd
                        .output()
                        .map_err(|e| format!("Failed to execute 'gcloud' CLI (install Google Cloud SDK & run gcloud auth login): {}", e))?;
                    if !out.status.success() {
                        return Err(format!(
                            "gcloud kms keyrings list failed: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        ));
                    }
                    if let Ok(arr) = serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout) {
                        for item in arr.into_iter().take(50) {
                            if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                                if let Some(short) = name.rsplit('/').next() {
                                    keyrings.push(short.to_string());
                                }
                            }
                        }
                    }
                }

                let mut audits = Vec::new();
                for kr in keyrings {
                    let mut keys_cmd = Command::new("gcloud");
                    keys_cmd.args(["kms", "keys", "list", "--location", loc, "--keyring", &kr, "--format", "json"]);
                    if let Some(p) = project.filter(|s| !s.trim().is_empty()) {
                        keys_cmd.args(["--project", p.trim()]);
                    }
                    let out = keys_cmd
                        .output()
                        .map_err(|e| format!("Failed to execute 'gcloud kms keys list': {}", e))?;
                    if out.status.success() {
                        let body = String::from_utf8_lossy(&out.stdout);
                        audits.extend(Self::audit_content_matching(&body));
                    }
                }
                Ok(Self::build_report_from_keys(audits))
            }
            "azure" => {
                let vault = vault_or_keyring
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "Azure Key Vault live discovery requires --vault-name <VAULT_NAME>.".to_string())?
                    .trim();
                let list_out = Command::new("az")
                    .args(["keyvault", "key", "list", "--vault-name", vault, "--output", "json"])
                    .output()
                    .map_err(|e| format!("Failed to execute 'az' CLI (install Azure CLI & run az login): {}", e))?;
                if !list_out.status.success() {
                    return Err(format!(
                        "az keyvault key list failed: {}",
                        String::from_utf8_lossy(&list_out.stderr).trim()
                    ));
                }
                let list_arr: Vec<serde_json::Value> = serde_json::from_slice(&list_out.stdout)
                    .map_err(|e| format!("Invalid JSON from az keyvault key list: {}", e))?;
                let mut audits = Vec::new();
                for item in list_arr.into_iter().take(200) {
                    let name = item
                        .get("name")
                        .and_then(|v| v.as_str())
                        .or_else(|| item.get("kid").and_then(|v| v.as_str()).and_then(|k| k.rsplit('/').next()));
                    if let Some(kname) = name {
                        if let Ok(show_out) = Command::new("az")
                            .args(["keyvault", "key", "show", "--vault-name", vault, "--name", kname, "--output", "json"])
                            .output()
                        {
                            if show_out.status.success() {
                                let body = String::from_utf8_lossy(&show_out.stdout);
                                audits.extend(Self::audit_content_matching(&body));
                            }
                        }
                    }
                }
                Ok(Self::build_report_from_keys(audits))
            }
            other => Err(format!("Unsupported live Cloud KMS provider '{}'. Supported: aws, gcp, azure.", other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aws_kms_audit_detection() {
        let sample_aws = r#"{
            "KeyMetadata": {
                "KeyId": "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-123456789012",
                "KeySpec": "RSA_2048",
                "KeyUsage": "SIGN_VERIFY"
            }
        }"#;

        let report = CloudKmsAuditor::audit_raw_content(sample_aws);
        assert_eq!(report.total_keys_inspected, 1);
        assert_eq!(report.vulnerable_count, 1);
        assert_eq!(report.keys[0].quantum_risk, "VULNERABLE");
        assert!(!report.keys[0].cnsa_2_compliant);
    }

    #[test]
    fn test_terraform_kms_audit() {
        let sample_tf = r#"
        resource "aws_kms_key" "db_key" {
            description             = "Database Encryption Key"
            deletion_window_in_days = 10
            enable_key_rotation     = true
        }
        "#;

        let report = CloudKmsAuditor::audit_raw_content(sample_tf);
        assert!(!report.keys.is_empty());
        assert_eq!(report.keys[0].quantum_risk, "SAFE");
        assert!(report.keys[0].cnsa_2_compliant);
    }

    #[test]
    fn test_terraform_azure_and_vault_audit() {
        let sample_azure = r#"
        resource "azurerm_key_vault_key" "rsa_key" {
            name         = "legacy-cert-key"
            key_vault_id = "test-vault"
            key_type     = "RSA"
            key_size     = 2048
        }
        "#;
        let report = CloudKmsAuditor::audit_raw_content(sample_azure);
        assert_eq!(report.total_keys_inspected, 1);
        assert_eq!(report.vulnerable_count, 1);
        assert_eq!(report.keys[0].provider, CloudProvider::AzureKeyVault);
        assert_eq!(report.keys[0].quantum_risk, "VULNERABLE");

        let sample_vault = r#"
        resource "vault_transit_secret_backend_key" "pqc_key" {
            backend = "transit"
            name    = "safe-key"
            type    = "aes256-gcm96"
        }
        "#;
        let vault_report = CloudKmsAuditor::audit_raw_content(sample_vault);
        assert_eq!(vault_report.total_keys_inspected, 1);
        assert_eq!(vault_report.quantum_safe_count, 1);
        assert_eq!(vault_report.keys[0].provider, CloudProvider::HashiCorpVault);
        assert_eq!(vault_report.keys[0].quantum_risk, "SAFE");
    }

    #[test]
    fn test_empty_content_audit() {
        let empty_report = CloudKmsAuditor::audit_raw_content("");
        assert_eq!(empty_report.total_keys_inspected, 0);
        assert_eq!(empty_report.overall_posture, "NO_KMS_KEYS_DETECTED");
        assert!(empty_report.keys.is_empty());
    }

    #[test]
    fn test_gcp_asymmetric_and_azure_okp_and_multi_hcl() {
        let gcp_asym = r#"{"name": "projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", "algorithm": "RSA_SIGN_PSS_2048_SHA256", "purpose": "ASYMMETRIC_SIGN"}"#;
        let gcp_rep = CloudKmsAuditor::audit_raw_content(gcp_asym);
        assert_eq!(gcp_rep.total_keys_inspected, 1);
        assert_eq!(gcp_rep.vulnerable_count, 1);
        assert_eq!(gcp_rep.keys[0].quantum_risk, "VULNERABLE");

        let azure_jwks = r#"{"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1"}, {"kty": "oct", "key_size": 128, "kid": "k2"}, {"kty": "oct-HSM", "key_size": 256, "kid": "k3"}]}"#;
        let az_rep = CloudKmsAuditor::audit_raw_content(azure_jwks);
        assert_eq!(az_rep.total_keys_inspected, 3);
        assert_eq!(az_rep.keys[0].quantum_risk, "VULNERABLE");
        assert_eq!(az_rep.keys[1].quantum_risk, "PARTIAL");
        assert_eq!(az_rep.keys[2].quantum_risk, "SAFE");

        let aws_keys = r#"{"Keys": [{"KeyId": "k-unknown"}, {"KeyId": "k-hmac", "KeySpec": "HMAC_224"}, {"KeyId": "k-mldsa", "CustomerMasterKeySpec": "ML_DSA_87"}]}"#;
        let aws_rep = CloudKmsAuditor::audit_raw_content(aws_keys);
        assert_eq!(aws_rep.total_keys_inspected, 3);
        assert_eq!(aws_rep.keys[0].quantum_risk, "UNKNOWN");
        assert_eq!(aws_rep.keys[1].quantum_risk, "PARTIAL");
        assert_eq!(aws_rep.keys[2].quantum_risk, "HYBRID");
        assert!(aws_rep.keys[2].cnsa_2_compliant);

        let multi_tf = r#"
        # resource "aws_kms_key" "commented_out" { enable_key_rotation = true }
        resource "aws_kms_key" "rotated_sym" {
            enable_key_rotation = true
        }
        resource "aws_kms_key" "legacy_rsa" {
            key_spec = "RSA_3072"
        }
        "#;
        let tf_rep = CloudKmsAuditor::audit_raw_content(multi_tf);
        assert_eq!(tf_rep.total_keys_inspected, 2);
        assert_eq!(tf_rep.keys[0].quantum_risk, "SAFE");
        assert_eq!(tf_rep.keys[1].quantum_risk, "VULNERABLE");
    }
}
