//! NIST SP 800-53 OSCAL & EU DORA / PCI DSS 4.0.1 Compliance Exporter
//!
//! Generates Open Security Controls Assessment Language (OSCAL) JSON artifacts
//! and regulatory compliance matrices conforming to NIST SP 800-53 Rev 5 (SC-8, SC-12, SC-13),
//! European Union DORA Article 9, and PCI DSS 4.0.1 Requirement 3.4.

use serde::{Serialize, Deserialize};
use crate::scanner::orchestrator::ComprehensiveFinding;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlAssessment {
    pub control_id: String,
    pub title: String,
    pub framework: String, // "NIST SP 800-53 Rev 5", "EU DORA", "PCI DSS 4.0.1"
    pub status: String,    // "SATISFIED", "NON_COMPLIANT", "REMEDIATION_IN_PROGRESS"
    pub related_findings_count: usize,
    pub description: String,
    pub remediation_guidance: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OscalComplianceReport {
    pub project_name: String,
    pub generator: String,
    pub schema_version: String,
    pub timestamp_utc: String,
    pub total_controls_evaluated: usize,
    pub compliant_controls_count: usize,
    pub non_compliant_controls_count: usize,
    pub overall_audit_verdict: String, // "PASSED", "CONDITIONAL_PASS", "FAILED"
    pub assessed_controls: Vec<ControlAssessment>,
}

pub struct OscalExporter;

impl OscalExporter {
    /// ASCII word-boundary matcher so "des" does not match "description"/"modes" and "rsa" does not match "traversal".
    fn contains_word(haystack: &str, needle: &str) -> bool {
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
    }

    /// Generates structured OSCAL assessment based on cryptographic findings
    pub fn evaluate_compliance(project_name: &str, findings: &[ComprehensiveFinding]) -> OscalComplianceReport {
        let is_actionable = |f: &&ComprehensiveFinding| -> bool {
            let qr = f.quantum_risk.as_deref().unwrap_or("").to_ascii_uppercase();
            let sev = f.severity.to_ascii_uppercase();
            matches!(sev.as_str(), "CRITICAL" | "HIGH" | "MEDIUM")
                || (qr != "SAFE" && qr != "NONE" && sev != "INFO")
        };

        let sc8_violations = findings.iter().filter(|f| {
            if !is_actionable(f) { return false; }
            let vc = f.vulnerability_class.to_ascii_lowercase();
            let rule = f.rule_id.as_deref().unwrap_or("").to_ascii_lowercase();
            vc.contains("transit")
                || vc.contains("tls")
                || vc.contains("ssh")
                || vc.contains("protocol")
                || vc.contains("middleware")
                || rule.contains("tls")
                || rule.contains("ssh")
                || rule.contains("net-")
                || rule.contains("proxy")
                || rule.contains("k8s")
        }).count();

        let sc12_violations = findings.iter().filter(|f| {
            if !is_actionable(f) { return false; }
            let vc = f.vulnerability_class.to_ascii_lowercase();
            let rule = f.rule_id.as_deref().unwrap_or("").to_ascii_lowercase();
            vc.contains("key")
                || vc.contains("kms")
                || vc.contains("exchange")
                || vc.contains("certificate")
                || rule.contains("kex")
                || rule.contains("ecdh")
                || rule.contains("dh-")
                || rule.contains("secret")
        }).count();

        let sc13_violations = findings.iter().filter(|f| {
            if !is_actionable(f) { return false; }
            let vc = f.vulnerability_class.to_ascii_lowercase();
            let desc = f.description.to_ascii_lowercase();
            let rule = f.rule_id.as_deref().unwrap_or("").to_ascii_lowercase();
            vc.contains("asymmetric")
                || Self::contains_word(&vc, "rsa")
                || Self::contains_word(&vc, "ecc")
                || vc.contains("classical")
                || vc.contains("cryptograph")
                || vc.contains("semantic ast")
                || vc.contains("cve")
                || Self::contains_word(&desc, "rsa")
                || Self::contains_word(&desc, "ecdsa")
                || Self::contains_word(&desc, "ed25519")
                || rule.contains("rsa")
                || rule.contains("ecdsa")
                || rule.contains("dsa")
                || rule.contains("ecc")
                || rule.contains("asym")
        }).count();

        let dora_violations = findings.iter().filter(|f| {
            if !is_actionable(f) { return false; }
            let sev = f.severity.to_ascii_uppercase();
            sev == "CRITICAL" || sev == "HIGH"
        }).count();

        let pci_violations = findings.iter().filter(|f| {
            if !is_actionable(f) { return false; }
            let vc = f.vulnerability_class.to_ascii_lowercase();
            let desc = f.description.to_ascii_lowercase();
            let rule = f.rule_id.as_deref().unwrap_or("").to_ascii_lowercase();
            vc.contains("symmetric")
                || vc.contains("cipher")
                || vc.contains("hash")
                || Self::contains_word(&desc, "des")
                || Self::contains_word(&desc, "3des")
                || Self::contains_word(&desc, "rc4")
                || Self::contains_word(&desc, "md5")
                || desc.contains("sha-1")
                || Self::contains_word(&desc, "sha1")
                || desc.contains("aes-128")
                || rule.contains("aes")
                || Self::contains_word(&rule, "des")
                || rule.contains("3des")
                || rule.contains("rc4")
                || rule.contains("md5")
                || rule.contains("sha1")
                || rule.contains("ecb")
        }).count();

        let mut controls = Vec::new();

        controls.push(ControlAssessment {
            control_id: "SC-8".to_string(),
            title: "Transmission Confidentiality and Integrity".to_string(),
            framework: "NIST SP 800-53 Rev 5".to_string(),
            status: if sc8_violations == 0 { "SATISFIED".to_string() } else { "NON_COMPLIANT".to_string() },
            related_findings_count: sc8_violations,
            description: "Protects the confidentiality and integrity of transmitted information using quantum-resistant hybrid key exchange.".to_string(),
            remediation_guidance: "Deploy TLS 1.3 with X25519MLKEM768 named groups across all network listeners.".to_string(),
        });

        controls.push(ControlAssessment {
            control_id: "SC-12".to_string(),
            title: "Cryptographic Key Establishment and Management".to_string(),
            framework: "NIST SP 800-53 Rev 5".to_string(),
            status: if sc12_violations == 0 { "SATISFIED".to_string() } else { "NON_COMPLIANT".to_string() },
            related_findings_count: sc12_violations,
            description: "Establishes cryptographic keys using approved post-quantum key encapsulation mechanisms (NIST FIPS 203).".to_string(),
            remediation_guidance: "Transition asymmetric key exchanges to ML-KEM-768 or ML-KEM-1024.".to_string(),
        });

        controls.push(ControlAssessment {
            control_id: "SC-13".to_string(),
            title: "Cryptographic Protection (Post-Quantum Readiness)".to_string(),
            framework: "NIST SP 800-53 Rev 5".to_string(),
            status: if sc13_violations == 0 { "SATISFIED".to_string() } else { "NON_COMPLIANT".to_string() },
            related_findings_count: sc13_violations,
            description: "Employs post-quantum cryptographic primitives conforming to FIPS 203 and FIPS 204.".to_string(),
            remediation_guidance: "Deprecate RSA-2048/3072 and ECDSA in favor of ML-DSA-65 / ML-DSA-87.".to_string(),
        });

        controls.push(ControlAssessment {
            control_id: "DORA-Art-9".to_string(),
            title: "Protection and Prevention - Cryptographic Life Cycle".to_string(),
            framework: "EU Digital Operational Resilience Act (DORA)".to_string(),
            status: if dora_violations == 0 { "SATISFIED".to_string() } else { "NON_COMPLIANT".to_string() },
            related_findings_count: dora_violations,
            description: "Financial entities shall maintain continuous cryptographic inventory and migration capabilities against quantum threats.".to_string(),
            remediation_guidance: "Establish automated continuous CBOM generation and zero-downtime envelope re-encryption.".to_string(),
        });

        controls.push(ControlAssessment {
            control_id: "PCI-DSS-Req-3.4".to_string(),
            title: "Rendering PAN Unreadable with Quantum-Resilient Cryptography".to_string(),
            framework: "PCI DSS v4.0.1".to_string(),
            status: if pci_violations == 0 { "SATISFIED".to_string() } else { "NON_COMPLIANT".to_string() },
            related_findings_count: pci_violations,
            description: "Cardholder data must be protected using strong cryptography resilient to harvest-now-decrypt-later attacks.".to_string(),
            remediation_guidance: "Upgrade storage encryption from AES-128 to AES-256-GCM with post-quantum envelope key encapsulation.".to_string(),
        });

        let non_compliant = controls.iter().filter(|c| c.status != "SATISFIED").count();
        let compliant = controls.len() - non_compliant;

        let verdict = if findings.is_empty() {
            "NOT_ASSESSED".to_string()
        } else if non_compliant == 0 {
            "PASSED".to_string()
        } else if non_compliant <= 2 {
            "CONDITIONAL_PASS".to_string()
        } else {
            "FAILED".to_string()
        };

        let timestamp_utc = crate::current_iso8601_utc();

        OscalComplianceReport {
            project_name: project_name.to_string(),
            generator: format!("PQCanary Enterprise OSCAL Exporter v{}", env!("CARGO_PKG_VERSION")),
            schema_version: "1.1.2".to_string(),
            timestamp_utc,
            total_controls_evaluated: controls.len(),
            compliant_controls_count: compliant,
            non_compliant_controls_count: non_compliant,
            overall_audit_verdict: verdict,
            assessed_controls: controls,
        }
    }

    fn deterministic_uuid(tag: &str, seed: &str) -> String {
        use sha2::{Sha256, Digest};
        let mut h = Sha256::new();
        h.update(tag.as_bytes());
        h.update([0u8]);
        h.update(seed.as_bytes());
        let d = h.finalize();
        let mut b = [0u8; 16];
        b.copy_from_slice(&d[0..16]);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        )
    }

    /// Exports conforming NIST OSCAL assessment-results JSON string
    pub fn export_oscal_json(report: &OscalComplianceReport) -> String {
        let root_seed = format!("{}:{}", report.project_name, report.timestamp_utc);
        let oscal_structure = serde_json::json!({
            "assessment-results": {
                "uuid": Self::deterministic_uuid("oscal-root", &root_seed),
                "metadata": {
                    "title": format!("PQCanary Cryptographic Assessment - {}", report.project_name),
                    "published": report.timestamp_utc,
                    "last-modified": report.timestamp_utc,
                    "version": env!("CARGO_PKG_VERSION"),
                    "oscal-version": report.schema_version,
                    "remarks": report.generator
                },
                "import-ap": {
                    "href": "#pqcanary-assessment-plan"
                },
                "results": [
                    {
                        "uuid": Self::deterministic_uuid("oscal-result", &root_seed),
                        "title": "Quantum Cryptographic Readiness Evaluation",
                        "description": format!("Audited {} controls. Overall status: {}", report.total_controls_evaluated, report.overall_audit_verdict),
                        "start": report.timestamp_utc,
                        "reviewed-controls": {
                            "control-selections": [
                                {
                                    "include-controls": report.assessed_controls.iter().map(|c| {
                                        serde_json::json!({
                                            "control-id": c.control_id.to_ascii_lowercase(),
                                            "statement-ids": [format!("{}_smt", c.control_id.to_ascii_lowercase())]
                                        })
                                    }).collect::<Vec<_>>()
                                }
                            ]
                        },
                        "findings": report.assessed_controls.iter().map(|c| {
                            serde_json::json!({
                                "uuid": Self::deterministic_uuid("oscal-finding", &format!("{}:{}", root_seed, c.control_id)),
                                "target": {
                                    "type": "statement-id",
                                    "target-id": format!("{}_smt", c.control_id.to_ascii_lowercase()),
                                    "status": { "state": if c.status == "SATISFIED" { "satisfied" } else { "not-satisfied" } }
                                },
                                "title": c.title,
                                "description": c.description,
                                "remarks": c.remediation_guidance
                            })
                        }).collect::<Vec<_>>()
                    }
                ]
            }
        });

        serde_json::to_string_pretty(&oscal_structure).unwrap_or_default()
    }

    /// Formats an audit-ready compliance matrix in Markdown
    pub fn format_markdown(report: &OscalComplianceReport) -> String {
        let esc = |s: &str| {
            s.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('|', "\\|")
                .replace(['\r', '\n', '`'], " ")
        };
        let mut out = String::new();
        out.push_str("# Regulatory Compliance Matrix & OSCAL Assessment\n\n");
        out.push_str(&format!("* **Target System:** {}\n", esc(&report.project_name)));
        out.push_str(&format!("* **Overall Audit Verdict:** `{}`\n", esc(&report.overall_audit_verdict)));
        out.push_str(&format!("* **Controls Passed:** {} / {}\n\n", report.compliant_controls_count, report.total_controls_evaluated));

        out.push_str("### Evaluated Framework Controls\n\n");
        out.push_str("| Control ID | Framework | Control Title | Status | Issues | Remediation |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
        for c in &report.assessed_controls {
            out.push_str(&format!("| `{}` | {} | {} | `{}` | {} | {} |\n",
                esc(&c.control_id), esc(&c.framework), esc(&c.title), esc(&c.status), c.related_findings_count, esc(&c.remediation_guidance)
            ));
        }

        out.push_str("\n> Conforms to NIST OSCAL 1.1.2 schema for automated ingestion into Governance, Risk & Compliance (GRC) platforms.\n");
        out
    }
}
