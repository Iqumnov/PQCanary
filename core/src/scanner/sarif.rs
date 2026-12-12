//! OASIS SARIF 2.1.0 Output Generator
//!
//! Generates standard Static Analysis Results Interchange Format (SARIF) 2.1.0 JSON reports
//! compliant with GitHub Code Scanning, Azure DevOps, and GitLab SAST ingestion pipelines.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use crate::scanner::orchestrator::ComprehensiveFinding;
use crate::scanner::patterns::ALL_PATTERNS;

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifReport {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifRun {
    pub tool: SarifTool,
    pub results: Vec<SarifResult>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifDriver {
    pub name: String,
    pub version: String,
    #[serde(rename = "informationUri")]
    pub information_uri: String,
    #[serde(rename = "semanticVersion")]
    pub semantic_version: String,
    pub rules: Vec<SarifRule>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifRule {
    pub id: String,
    pub name: String,
    #[serde(rename = "shortDescription")]
    pub short_description: SarifMessage,
    #[serde(rename = "fullDescription")]
    pub full_description: SarifMessage,
    pub help: SarifHelp,
    #[serde(rename = "helpUri")]
    pub help_uri: String,
    #[serde(rename = "defaultConfiguration")]
    pub default_configuration: SarifDefaultConfig,
    pub properties: SarifRuleProperties,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifHelp {
    pub text: String,
    pub markdown: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifDefaultConfig {
    pub level: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifRuleProperties {
    pub tags: Vec<String>,
    #[serde(rename = "quantumRisk")]
    pub quantum_risk: String,
    pub category: String,
    #[serde(rename = "precision")]
    pub precision: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub level: String,
    pub message: SarifMessage,
    pub locations: Vec<SarifLocation>,
    #[serde(rename = "codeFlows", skip_serializing_if = "Option::is_none")]
    pub code_flows: Option<Vec<SarifCodeFlow>>,
    #[serde(rename = "partialFingerprints", skip_serializing_if = "Option::is_none")]
    pub partial_fingerprints: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<SarifResultProperties>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifCodeFlow {
    #[serde(rename = "threadFlows")]
    pub thread_flows: Vec<SarifThreadFlow>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifThreadFlow {
    pub locations: Vec<SarifThreadFlowLocation>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifThreadFlowLocation {
    pub location: SarifLocationWithMessage,
    #[serde(rename = "nestingLevel", skip_serializing_if = "Option::is_none")]
    pub nesting_level: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifLocationWithMessage {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
    pub message: SarifMessage,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifResultProperties {
    #[serde(rename = "severity", skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(rename = "category", skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(rename = "quantumRisk", skip_serializing_if = "Option::is_none")]
    pub quantum_risk: Option<String>,
    #[serde(rename = "confidence", skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(rename = "remediation", skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(rename = "fingerprint", skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
    pub region: SarifRegion,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
    #[serde(rename = "uriBaseId", skip_serializing_if = "Option::is_none")]
    pub uri_base_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifRegion {
    #[serde(rename = "startLine")]
    pub start_line: u32,
    #[serde(rename = "startColumn", skip_serializing_if = "Option::is_none")]
    pub start_column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<SarifSnippet>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SarifSnippet {
    pub text: String,
}

pub struct SarifGenerator;

impl SarifGenerator {
    /// Maps PQCanary severity to OASIS SARIF level:
    /// CRITICAL, HIGH -> "error"
    /// MEDIUM -> "warning"
    /// LOW, INFO -> "note"
    pub fn severity_to_sarif_level(severity: &str) -> &'static str {
        match severity.to_uppercase().as_str() {
            "CRITICAL" | "HIGH" => "error",
            "MEDIUM" => "warning",
            _ => "note",
        }
    }

    /// Generates a full SARIF 2.1.0 document from a set of findings.
    pub fn generate_sarif(findings: &[ComprehensiveFinding], base_dir: Option<&str>) -> SarifReport {
        let mut rules_map: HashMap<String, SarifRule> = HashMap::with_capacity(ALL_PATTERNS.len() + 16);
        let mut sarif_results = Vec::with_capacity(findings.len());

        // Preload standard rules from pattern catalog
        for pat in ALL_PATTERNS.iter() {
            let rule = SarifRule {
                id: pat.def.id.to_string(),
                name: pat.def.name.to_string(),
                short_description: SarifMessage {
                    text: pat.def.description.to_string(),
                },
                full_description: SarifMessage {
                    text: format!("{}. Classification: Quantum {}.", pat.def.description, pat.def.quantum_risk.as_str()),
                },
                help: SarifHelp {
                    text: pat.def.remediation.to_string(),
                    markdown: format!(
                        "### {}\n\n**Category**: {}\n**Quantum Risk**: `{}`\n**Severity**: `{}`\n\n#### Description\n{}\n\n#### Recommended Remediation\n{}\n",
                        pat.def.name, pat.def.category, pat.def.quantum_risk.as_str(), pat.def.severity,
                        pat.def.description, pat.def.remediation
                    ),
                },
                help_uri: format!(
                    "https://github.com/Iqumnov/PQCanary/blob/main/docs/engines/ast-and-pattern-matching.md#{}",
                    pat.def.id.to_lowercase()
                ),
                default_configuration: SarifDefaultConfig {
                    level: Self::severity_to_sarif_level(pat.def.severity).to_string(),
                },
                properties: SarifRuleProperties {
                    tags: pat.def.tags.iter().map(|s| s.to_string()).collect(),
                    quantum_risk: pat.def.quantum_risk.as_str().to_string(),
                    category: pat.def.category.to_string(),
                    precision: "very-high".to_string(),
                },
            };
            rules_map.insert(rule.id.clone(), rule);
        }

        for finding in findings {
            let rule_id = finding.rule_id.clone().unwrap_or_else(|| {
                // Synthesize rule ID from vulnerability class if not explicitly tagged
                format!("PQC-{}", finding.vulnerability_class.to_uppercase().replace(' ', "-"))
            });

            // If rule isn't in catalog (e.g. from Concolic, DPA, Landauer, HoTT), synthesize rule metadata
            rules_map.entry(rule_id.clone()).or_insert_with(|| {
                SarifRule {
                    id: rule_id.clone(),
                    name: finding.vulnerability_class.clone(),
                    short_description: SarifMessage {
                        text: finding.description.clone(),
                    },
                    full_description: SarifMessage {
                        text: finding.description.clone(),
                    },
                    help: SarifHelp {
                        text: finding.remediation.clone(),
                        markdown: format!(
                            "### {}\n\n**Severity**: `{}`\n\n#### Description\n{}\n\n#### Remediation\n{}\n",
                            finding.vulnerability_class, finding.severity, finding.description, finding.remediation
                        ),
                    },
                    help_uri: "https://github.com/Iqumnov/PQCanary".to_string(),
                    default_configuration: SarifDefaultConfig {
                        level: Self::severity_to_sarif_level(&finding.severity).to_string(),
                    },
                    properties: SarifRuleProperties {
                        tags: vec!["pqc".to_string(), "cryptography".to_string()],
                        quantum_risk: finding.quantum_risk.clone().unwrap_or_else(|| "VULNERABLE".to_string()),
                        category: finding.vulnerability_class.clone(),
                        precision: "high".to_string(),
                    },
                }
            });

            // Normalize path to SARIF-valid relative or file:// URI for GitHub Code Scanning
            let normalized_path = finding.file_path.replace('\\', "/");
            let encode_uri = |raw: &str| -> String {
                let mut out = String::with_capacity(raw.len());
                for ch in raw.chars() {
                    match ch {
                        ' ' => out.push_str("%20"),
                        '#' => out.push_str("%23"),
                        '?' => out.push_str("%3F"),
                        '%' => out.push_str("%25"),
                        _ => out.push(ch),
                    }
                }
                out
            };

            let (raw_uri, uri_base_id) = if let Some(base) = base_dir {
                let base_path = Path::new(base);
                let find_path = Path::new(&finding.file_path);
                if let Ok(rel) = find_path.strip_prefix(base_path) {
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    let clean_rel = rel_str.trim_start_matches('/').to_string();
                    let final_rel = if clean_rel.is_empty() {
                        find_path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| normalized_path.clone())
                    } else {
                        clean_rel
                    };
                    (final_rel, Some("%SRCROOT%".to_string()))
                } else {
                    let is_windows_abs = normalized_path.as_bytes().get(1) == Some(&b':')
                        && normalized_path.as_bytes().first().is_some_and(|c| c.is_ascii_alphabetic());
                    if is_windows_abs {
                        (format!("file:///{}", normalized_path), None)
                    } else if normalized_path.starts_with('/') {
                        (format!("file://{}", normalized_path), None)
                    } else {
                        (normalized_path, Some("%SRCROOT%".to_string()))
                    }
                }
            } else {
                let is_windows_abs = normalized_path.as_bytes().get(1) == Some(&b':')
                    && normalized_path.as_bytes().first().is_some_and(|c| c.is_ascii_alphabetic());
                if is_windows_abs {
                    (format!("file:///{}", normalized_path), None)
                } else if normalized_path.starts_with('/') {
                    (format!("file://{}", normalized_path), None)
                } else {
                    (normalized_path, Some("%SRCROOT%".to_string()))
                }
            };
            let relative_uri = encode_uri(&raw_uri);

            let level = Self::severity_to_sarif_level(&finding.severity).to_string();

            let snippet_opt = finding.snippet.as_ref().map(|s| SarifSnippet {
                text: s.clone(),
            });

            let partial_fingerprints = finding.fingerprint.as_ref().map(|fp| {
                let mut m = HashMap::new();
                m.insert("primaryLocationLineHash".to_string(), fp.clone());
                m
            });

            // Hydrate OASIS SARIF 2.1.0 structured `codeFlows` / `threadFlows` for interprocedural/IR provenance chains
            let code_flows = finding.snippet.as_deref().and_then(|snip| {
                if !snip.contains(" => ") {
                    return None;
                }
                let mut tf_locs = Vec::new();
                for (step_idx, raw_hop) in snip.split(" => ").enumerate() {
                    let hop = raw_hop.trim();
                    // Format: `<file>:<line> <detail>` (handles Windows `C:\path:12 ...` by scanning first `:<digits> `)
                    let mut parsed_loc: Option<(&str, u32, &str)> = None;
                    let bytes = hop.as_bytes();
                    for idx in 0..bytes.len() {
                        if bytes[idx] == b':' && idx > 1 {
                            let rest = &hop[idx + 1..];
                            let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
                            if digits_len > 0 {
                                let after = &rest[digits_len..];
                                if after.is_empty() || after.starts_with(' ') {
                                    if let Ok(ln) = rest[..digits_len].parse::<u32>() {
                                        parsed_loc = Some((&hop[..idx], ln.max(1), after.trim()));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if let Some((hop_file, hop_line, detail)) = parsed_loc {
                        let hop_norm = hop_file.replace('\\', "/");
                        let (hop_raw_uri, hop_base_id) = if let Some(base) = base_dir {
                            if let Ok(rel) = Path::new(hop_file).strip_prefix(Path::new(base)) {
                                let clean = rel.to_string_lossy().replace('\\', "/").trim_start_matches('/').to_string();
                                (if clean.is_empty() { hop_norm } else { clean }, Some("%SRCROOT%".to_string()))
                            } else if hop_norm.starts_with('/') {
                                (format!("file://{}", hop_norm), None)
                            } else {
                                (hop_norm, Some("%SRCROOT%".to_string()))
                            }
                        } else if hop_norm.starts_with('/') {
                            (format!("file://{}", hop_norm), None)
                        } else {
                            (hop_norm, Some("%SRCROOT%".to_string()))
                        };
                        tf_locs.push(SarifThreadFlowLocation {
                            location: SarifLocationWithMessage {
                                physical_location: SarifPhysicalLocation {
                                    artifact_location: SarifArtifactLocation {
                                        uri: encode_uri(&hop_raw_uri),
                                        uri_base_id: hop_base_id,
                                    },
                                    region: SarifRegion {
                                        start_line: hop_line,
                                        start_column: Some(1),
                                        snippet: None,
                                    },
                                },
                                message: SarifMessage {
                                    text: if detail.is_empty() {
                                        format!("Step {}: {}:{}", step_idx + 1, hop_file, hop_line)
                                    } else {
                                        detail.to_string()
                                    },
                                },
                            },
                            nesting_level: Some(if step_idx == 0 { 0 } else { 1 }),
                        });
                    }
                }
                if tf_locs.len() >= 2 {
                    Some(vec![SarifCodeFlow {
                        thread_flows: vec![SarifThreadFlow { locations: tf_locs }],
                    }])
                } else {
                    None
                }
            });

            sarif_results.push(SarifResult {
                rule_id: rule_id.clone(),
                level,
                message: SarifMessage {
                    text: finding.description.clone(),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: relative_uri,
                            uri_base_id,
                        },
                        region: SarifRegion {
                            start_line: finding.line_number.max(1),
                            start_column: finding.column_number.map(|c| c.max(1)),
                            snippet: snippet_opt,
                        },
                    },
                }],
                code_flows,
                partial_fingerprints,
                properties: Some(SarifResultProperties {
                    severity: Some(finding.severity.clone()),
                    category: Some(finding.vulnerability_class.clone()),
                    quantum_risk: finding.quantum_risk.clone(),
                    confidence: finding.confidence.clone(),
                    remediation: Some(finding.remediation.clone()),
                    fingerprint: finding.fingerprint.clone(),
                }),
            });
        }

        let mut sorted_rules: Vec<SarifRule> = rules_map.into_values().collect();
        sorted_rules.sort_by(|a, b| a.id.cmp(&b.id));

        SarifReport {
            schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json".to_string(),
            version: "2.1.0".to_string(),
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: "PQCanary".to_string(),
                        version: env!("CARGO_PKG_VERSION").to_string(),
                        information_uri: "https://github.com/Iqumnov/PQCanary".to_string(),
                        semantic_version: env!("CARGO_PKG_VERSION").to_string(),
                        rules: sorted_rules,
                    },
                },
                results: sarif_results,
            }],
        }
    }

    /// Serializes SARIF report to formatted JSON string.
    pub fn to_json(report: &SarifReport) -> String {
        serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
    }
}
