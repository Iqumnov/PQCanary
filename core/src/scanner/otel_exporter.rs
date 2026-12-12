//! OpenTelemetry (OTel) Cryptographic Semantic Conventions & SOC Streaming Exporter
//!
//! Converts discovered cryptographic assets and runtime findings into OpenTelemetry
//! Cryptography Semantic Conventions (crypto.operation, crypto.algorithm, crypto.pqc.hybrid)
//! and generates compliant OTLP/JSON batches for Datadog, Splunk, and SIEM ingestion.

use serde::{Serialize, Deserialize};
use std::collections::HashMap;
use crate::scanner::orchestrator::ComprehensiveFinding;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtelCryptoRecord {
    pub timestamp_unix_nano: u64,
    pub service_name: String,
    pub operation: String,
    pub algorithm: String,
    pub is_pqc_hybrid: bool,
    pub quantum_risk: String,
    pub file_location: String,
    pub severity: String,
    pub attributes: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtelBatchPayload {
    pub service_name: String,
    pub total_records: usize,
    pub collector_endpoint: String,
    pub otlp_json: String,
    pub records: Vec<OtelCryptoRecord>,
}

pub struct OtelCryptoExporter;

impl OtelCryptoExporter {
    /// Transforms audit findings into OTLP compliant cryptographic telemetry batches
    pub fn export_from_findings(
        findings: &[ComprehensiveFinding],
        service_name: &str,
        collector_url: &str,
    ) -> OtelBatchPayload {
        let endpoint = if collector_url.is_empty() {
            "http://localhost:4318/v1/logs"
        } else {
            collector_url
        };

        let mut records = Vec::new();
        let base_timestamp = crate::current_unix_nanos();

        for (idx, f) in findings.iter().enumerate() {
            let qr = f.quantum_risk.as_deref().unwrap_or("VULNERABLE");
            let qr_upper = qr.to_ascii_uppercase();
            let rule = f.rule_id.as_deref().unwrap_or("");
            let vc_lower = f.vulnerability_class.to_ascii_lowercase();
            let desc_lower = f.description.to_ascii_lowercase();

            let is_hybrid_or_pqc = qr_upper == "HYBRID"
                || vc_lower.contains("hybrid")
                || desc_lower.contains("hybrid")
                || rule.to_ascii_uppercase().contains("HYBRID");

            let has_word = |haystack: &str, needle: &str| -> bool {
                let h = haystack.as_bytes();
                let n = needle.as_bytes();
                if n.is_empty() || h.len() < n.len() {
                    return false;
                }
                for i in 0..=h.len() - n.len() {
                    if &h[i..i + n.len()] == n {
                        let left_ok = i == 0 || !h[i - 1].is_ascii_alphanumeric();
                        let right_ok = i + n.len() == h.len() || !h[i + n.len()].is_ascii_alphanumeric();
                        if left_ok && right_ok {
                            return true;
                        }
                    }
                }
                false
            };

            let op = if vc_lower.contains("ffi") || vc_lower.contains("memory") {
                "memory_safety"
            } else if vc_lower.contains("tls") || vc_lower.contains("ssh") || vc_lower.contains("transit") {
                "transport_security"
            } else if vc_lower.contains("hash") || has_word(&desc_lower, "md5") || has_word(&desc_lower, "sha1") || desc_lower.contains("sha-") || desc_lower.contains("sha2") || desc_lower.contains("sha3") {
                "digest_hashing"
            } else if vc_lower.contains("signature") || has_word(&desc_lower, "dsa") || has_word(&desc_lower, "ecdsa") || desc_lower.contains("ml-dsa") || desc_lower.contains("slh-dsa") {
                "digital_signature"
            } else if vc_lower.contains("asymmetric") || has_word(&desc_lower, "rsa") || has_word(&desc_lower, "ecdh") || desc_lower.contains("ml-kem") {
                "key_exchange_or_asymmetric"
            } else if has_word(&vc_lower, "symmetric") || has_word(&desc_lower, "aes") || has_word(&desc_lower, "des") || desc_lower.contains("3des") || has_word(&desc_lower, "rc4") || desc_lower.contains("chacha") {
                "symmetric_encryption"
            } else {
                "key_exchange_or_asymmetric"
            };

            let mut attrs = HashMap::new();
            attrs.insert("crypto.operation".to_string(), op.to_string());
            attrs.insert("crypto.algorithm".to_string(), f.vulnerability_class.clone());
            attrs.insert("crypto.pqc.hybrid".to_string(), is_hybrid_or_pqc.to_string());
            attrs.insert("crypto.quantum_risk".to_string(), qr.to_string());
            attrs.insert("code.filepath".to_string(), f.file_path.clone());
            attrs.insert("code.lineno".to_string(), f.line_number.to_string());
            attrs.insert("security.rule_id".to_string(), f.rule_id.clone().unwrap_or_else(|| "PQC-GEN-001".to_string()));

            records.push(OtelCryptoRecord {
                timestamp_unix_nano: base_timestamp.saturating_add(idx as u64 * 1_000_000),
                service_name: service_name.to_string(),
                operation: op.to_string(),
                algorithm: f.vulnerability_class.clone(),
                is_pqc_hybrid: is_hybrid_or_pqc,
                quantum_risk: qr.to_string(),
                file_location: format!("{}:{}", f.file_path, f.line_number),
                severity: f.severity.clone(),
                attributes: attrs,
            });
        }

        // Construct standard OpenTelemetry OTLP ResourceLogs JSON
        let otlp_json = serde_json::json!({
            "resourceLogs": [
                {
                    "resource": {
                        "attributes": [
                            { "key": "service.name", "value": { "stringValue": service_name } },
                            { "key": "telemetry.sdk.name", "value": { "stringValue": "pqcanary-otel" } },
                            { "key": "telemetry.sdk.language", "value": { "stringValue": "rust" } },
                            { "key": "telemetry.sdk.version", "value": { "stringValue": env!("CARGO_PKG_VERSION") } }
                        ]
                    },
                    "scopeLogs": [
                        {
                            "scope": { "name": "io.pqcanary.cryptography" },
                            "logRecords": records.iter().map(|r| {
                                serde_json::json!({
                                    "timeUnixNano": r.timestamp_unix_nano.to_string(),
                                    "severityText": r.severity,
                                    "body": { "stringValue": format!("Cryptographic finding: {} at {}", r.algorithm, r.file_location) },
                                    "attributes": r.attributes.iter().map(|(k, v)| {
                                        serde_json::json!({ "key": k, "value": { "stringValue": v } })
                                    }).collect::<Vec<_>>()
                                })
                            }).collect::<Vec<_>>()
                        }
                    ]
                }
            ]
        }).to_string();

        OtelBatchPayload {
            service_name: service_name.to_string(),
            total_records: records.len(),
            collector_endpoint: endpoint.to_string(),
            otlp_json,
            records,
        }
    }

    /// Formats the OTLP cryptographic batch summary as readable Markdown
    pub fn format_markdown(payload: &OtelBatchPayload) -> String {
        let esc = |s: &str| s.replace('|', "\\|").replace(['\r', '\n', '`'], " ");
        let mut md = String::new();
        md.push_str("# OpenTelemetry Cryptographic Semantic Telemetry Batch\n\n");
        md.push_str(&format!("* **Service Name:** `{}`\n", esc(&payload.service_name)));
        md.push_str(&format!("* **Collector Endpoint:** `{}`\n", esc(&payload.collector_endpoint)));
        md.push_str(&format!("* **Total Cryptographic Records:** {}\n\n", payload.total_records));

        md.push_str("| Algorithm | Location | Risk Rating | Hybrid PQC | Severity |\n");
        md.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
        for r in &payload.records {
            md.push_str(&format!("| {} | `{}` | `{}` | {} | `{}` |\n",
                esc(&r.algorithm), esc(&r.file_location), esc(&r.quantum_risk), r.is_pqc_hybrid, esc(&r.severity)
            ));
        }
        md
    }
}
