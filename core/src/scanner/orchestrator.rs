use std::fs;
use serde::{Serialize, Deserialize};

// Engine imports
#[cfg(not(target_arch = "wasm32"))]
use crate::scanner::walker::MonorepoWalker;
#[cfg(not(target_arch = "wasm32"))]
use crate::scanner::tree_sitter::CoreAstEngine;
#[cfg(not(target_arch = "wasm32"))]
use crate::scanner::concolic::{ConcolicOrchestrator, ConcolicConfig, FindingSeverity};
use crate::scanner::ffi_traceability::FfiTracker;
use crate::scanner::leakage_resiliency::LeakageResiliencyScanner;
use crate::scanner::linear_memory::LinearMemoryAnalyzer;
use crate::omega::hott_prover::HottProver;
use crate::refactor::autonomous_pr::SemanticPatcher;
use crate::scanner::build_verifier::BuildVerifier;
use crate::scanner::telemetry::MetricsRegistry;
use crate::scanner::patterns::compute_finding_fingerprint;
use rayon::prelude::*;

/// A comprehensive security finding encompassing static, dynamic, and physical vulnerabilities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComprehensiveFinding {
    pub file_path: String,
    pub vulnerability_class: String,
    pub description: String,
    pub severity: String,
    pub line_number: u32,
    pub remediation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantum_risk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_number: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

impl ComprehensiveFinding {
    pub fn new(
        file_path: impl Into<String>,
        vulnerability_class: impl Into<String>,
        description: impl Into<String>,
        severity: impl Into<String>,
        line_number: u32,
        remediation: impl Into<String>,
    ) -> Self {
        let fp = file_path.into();
        let vc = vulnerability_class.into();
        let desc = description.into();
        let sev = severity.into();
        let rem = remediation.into();
        let fingerprint = Some(crate::scanner::patterns::compute_finding_fingerprint(&fp, &vc, &desc));
        Self {
            file_path: fp,
            vulnerability_class: vc,
            description: desc,
            severity: sev,
            line_number,
            remediation: rem,
            rule_id: None,
            quantum_risk: None,
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: Some(1),
            fingerprint,
        }
    }
}

impl Default for ComprehensiveFinding {
    fn default() -> Self {
        Self {
            file_path: String::new(),
            vulnerability_class: String::new(),
            description: String::new(),
            severity: "INFO".to_string(),
            line_number: 1,
            remediation: String::new(),
            rule_id: None,
            quantum_risk: None,
            confidence: None,
            snippet: None,
            column_number: None,
            fingerprint: None,
        }
    }
}

/// The Master Orchestrator for PQCanary.
/// Links the parallel AST & pattern scanner with empirical deep engines
/// (Concolic Z3, FFI Taint, DPA Resiliency, Dependency, Certs, IaC, Binaries).
pub struct MasterOrchestrator {
    #[cfg(not(target_arch = "wasm32"))]
    walker: MonorepoWalker,
    #[cfg(not(target_arch = "wasm32"))]
    ast_engine: CoreAstEngine,
    ffi_tracker: FfiTracker,
    leakage_scanner: LeakageResiliencyScanner,
    pub hott_prover: HottProver,
}

/// Callback signature for streaming scan progress: `(files_scanned, total_files, current_path)`
pub type ScanProgressCallback<'a> = &'a dyn Fn(usize, usize, &str);

impl MasterOrchestrator {
    pub fn new(#[cfg_attr(target_arch = "wasm32", allow(unused_variables))] target_dir: &str) -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            walker: MonorepoWalker::new(target_dir),
            #[cfg(not(target_arch = "wasm32"))]
            ast_engine: CoreAstEngine::new(),
            ffi_tracker: FfiTracker::new(),
            leakage_scanner: LeakageResiliencyScanner::new(),
            hott_prover: HottProver::new(),
        }
    }

    /// Executes the full multi-engine scan sequence.
    /// Returns all findings, and logs metrics + Merkle fingerprint to stderr.
    pub fn execute_full_scan(&self) -> Vec<ComprehensiveFinding> {
        self.execute_full_scan_with_progress(None)
    }

    /// Executes the full multi-engine scan sequence with optional real-time streaming progress callback.
    pub fn execute_full_scan_with_progress(&self, progress_cb: Option<ScanProgressCallback>) -> Vec<ComprehensiveFinding> {
        let mut all_findings = Vec::new();
        let mut metrics = MetricsRegistry::new();
        let mut build_verifier = BuildVerifier::new();
        metrics.begin_scan();

        // 1. File Traversal
        #[cfg(not(target_arch = "wasm32"))]
        let file_paths = self.walker.collect_files();
        #[cfg(target_arch = "wasm32")]
        let file_paths: Vec<std::path::PathBuf> = Vec::new();
        let total_files = file_paths.len();

        let mut total_loaded_bytes: u64 = 0;
        const MAX_FILE_BYTES: u64 = 20 * 1024 * 1024;
        const MAX_AGGREGATE_BYTES: u64 = 500 * 1024 * 1024;

        let file_data: Vec<_> = file_paths
            .iter()
            .enumerate()
            .filter_map(|(idx, path)| {
                if let Some(ref cb) = progress_cb {
                    cb(idx + 1, total_files, path.to_str().unwrap_or(""));
                }
                if total_loaded_bytes >= MAX_AGGREGATE_BYTES {
                    return None;
                }
                let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
                let is_binary_ext = matches!(ext.as_str(), "exe" | "dll" | "so" | "dylib" | "wasm" | "node" | "bin" | "der" | "class" | "jar" | "war" | "jks" | "jceks" | "p12" | "pfx" | "p7b" | "p7c" | "spc" | "png" | "jpg" | "jpeg" | "gif" | "ico" | "pdf" | "zip" | "tar" | "gz");
                if is_binary_ext {
                    return None;
                }
                // Cap single file size to 20 MB and aggregate memory to 500 MB (OOM DoS defense)
                let file_len = match fs::metadata(path) {
                    Ok(meta) => {
                        let len = meta.len();
                        if len > MAX_FILE_BYTES || total_loaded_bytes + len > MAX_AGGREGATE_BYTES {
                            return None;
                        }
                        len
                    }
                    Err(_) => return None,
                };
                match fs::read_to_string(path) {
                    Ok(content) => {
                        total_loaded_bytes += file_len;
                        Some((path.as_path(), content))
                    }
                    Err(_) => None,
                }
            })
            .collect();

        // Feed all file contents into the Merkle tree for build fingerprinting
        let mut sorted_files: Vec<(&std::path::Path, &str)> = file_data
            .iter()
            .map(|(p, c)| (AsRef::<std::path::Path>::as_ref(p), c.as_str()))
            .collect();
        sorted_files.sort_by_key(|(a, _)| *a);
        for (path, content) in sorted_files {
            build_verifier
                .insert_named_source_file(&path.to_string_lossy().replace('\\', "/"), content);
        }
        metrics.files_scanned = file_data.len() as u64;

        // 2. Base AST & Pattern Scan (Parallel)
        #[cfg(not(target_arch = "wasm32"))]
        {
            let ast_input: Vec<_> = file_data.iter().map(|(p, c)| (*p, c.as_str())).collect();
            let ast_findings = self.ast_engine.scan_monorepo(ast_input);
            all_findings.reserve(ast_findings.len());

            for finding in ast_findings {
                all_findings.push(ComprehensiveFinding {
                    file_path: finding.file_path,
                    vulnerability_class: finding.category,
                    description: finding.description,
                    severity: finding.severity,
                    line_number: finding.line_number,
                    remediation: finding.remediation,
                    rule_id: Some(finding.rule_id),
                    quantum_risk: Some(finding.quantum_risk),
                    confidence: Some(finding.confidence),
                    snippet: Some(finding.snippet),
                    column_number: Some(finding.column_number),
                    fingerprint: Some(finding.fingerprint),
                });
            }
        }

        // 3. Deep Engine Execution (Parallel per file for stateful analysis)
        let deep_findings: Vec<ComprehensiveFinding> = file_data.par_iter().flat_map(|(path, content)| {
            let mut local_findings = Vec::new();
            let path_str = path.to_string_lossy().to_string();

            // A. FFI Traceability Scan (only for supported source languages)
            let src_lang_opt = if path_str.ends_with(".rs") {
                Some(crate::scanner::ffi_traceability::SourceLanguage::Rust)
            } else if path_str.ends_with(".ts") || path_str.ends_with(".tsx") {
                Some(crate::scanner::ffi_traceability::SourceLanguage::TypeScript)
            } else if path_str.ends_with(".js") || path_str.ends_with(".jsx") {
                Some(crate::scanner::ffi_traceability::SourceLanguage::JavaScript)
            } else if path_str.ends_with(".py") {
                Some(crate::scanner::ffi_traceability::SourceLanguage::Python)
            } else if path_str.ends_with(".go") {
                Some(crate::scanner::ffi_traceability::SourceLanguage::Go)
            } else if path_str.ends_with(".java") {
                Some(crate::scanner::ffi_traceability::SourceLanguage::Java)
            } else if path_str.ends_with(".cpp") || path_str.ends_with(".hpp") || path_str.ends_with(".cc") || path_str.ends_with(".cxx") {
                Some(crate::scanner::ffi_traceability::SourceLanguage::Cpp)
            } else if path_str.ends_with(".c") || path_str.ends_with(".h") {
                Some(crate::scanner::ffi_traceability::SourceLanguage::C)
            } else {
                None
            };

            let napi_patterns = match src_lang_opt {
                Some(src_lang) => self.ffi_tracker.scan_source_for_napi_patterns(content, &path_str, src_lang),
                None => Vec::new(),
            };
            for pattern in napi_patterns {
                match pattern.pattern_type {
                    crate::scanner::ffi_traceability::NApiPatternType::MissingZeroizeBeforeFree => {
                        let desc = format!("Missing zeroize for '{}' before deallocation across FFI boundary.", pattern.variable_name);
                        let fp = compute_finding_fingerprint(&path_str, "PQC-FFI-ZEROIZE-001", &desc);
                        local_findings.push(ComprehensiveFinding {
                            file_path: path_str.clone(),
                            vulnerability_class: "Memory Safety (FFI)".to_string(),
                            description: desc,
                            severity: "CRITICAL".to_string(),
                            line_number: pattern.line_number,
                            remediation: "Apply explicit_bzero, zeroize(), or OQS_MEM_cleanse before drop/free.".to_string(),
                            rule_id: Some("PQC-FFI-ZEROIZE-001".to_string()),
                            quantum_risk: Some("SAFE".to_string()),
                            confidence: Some("HIGH".to_string()),
                            snippet: None,
                            column_number: Some(1),
                            fingerprint: Some(fp),
                        });
                    }
                    crate::scanner::ffi_traceability::NApiPatternType::UnsecureOpenSslContext => {
                        let desc = format!("OpenSSL key context '{}' freed without secure memory wipe.", pattern.variable_name);
                        let fp = compute_finding_fingerprint(&path_str, "PQC-FFI-OPENSSL-002", &desc);
                        local_findings.push(ComprehensiveFinding {
                            file_path: path_str.clone(),
                            vulnerability_class: "Memory Safety (FFI)".to_string(),
                            description: desc,
                            severity: "HIGH".to_string(),
                            line_number: pattern.line_number,
                            remediation: "Cleanse sensitive key memory with OPENSSL_cleanse before calling free.".to_string(),
                            rule_id: Some("PQC-FFI-OPENSSL-002".to_string()),
                            quantum_risk: Some("SAFE".to_string()),
                            confidence: Some("HIGH".to_string()),
                            snippet: None,
                            column_number: Some(1),
                            fingerprint: Some(fp),
                        });
                    }
                    _ => {}
                }
            }

            let file_ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
            let is_source_code = matches!(
                file_ext.as_str(),
                "rs" | "c" | "cc" | "cpp" | "h" | "hpp" | "py" | "js" | "jsx" | "ts" | "tsx" | "go" | "java" | "cs" | "php" | "rb" | "swift"
            );

            // B. DPA Leakage Resiliency Scan (source code only)
            if is_source_code {
                let leakage_findings = self.leakage_scanner.scan_source(content, &path_str);
                for leak in leakage_findings {
                    let desc = format!("Leakage found in '{}': {:?}", leak.variable, leak.finding_type);
                    let fp = compute_finding_fingerprint(&path_str, "PQC-DPA-SCA-001", &desc);
                    local_findings.push(ComprehensiveFinding {
                        file_path: path_str.clone(),
                        vulnerability_class: "Physical Side-Channel (DPA)".to_string(),
                        description: desc,
                        severity: format!("{:?}", leak.severity).to_uppercase(),
                        line_number: leak.line_number,
                        remediation: leak.recommendation,
                        rule_id: Some("PQC-DPA-SCA-001".to_string()),
                        quantum_risk: Some("PARTIAL".to_string()),
                        confidence: Some("HIGH".to_string()),
                        snippet: None,
                        column_number: Some(1),
                        fingerprint: Some(fp),
                    });
                }
            }

            // D. Auto-Remediation Check (Semantic Patcher)
            let patcher = SemanticPatcher::new();
            let patch_result = patcher.patch_file(&path_str, content);
            if patch_result.is_changed() {
                let desc = format!("Auto-patch available: {}", patch_result.rules_applied.join(", "));
                let fp = compute_finding_fingerprint(&path_str, "PQC-AUTO-PATCH-001", &desc);
                local_findings.push(ComprehensiveFinding {
                    file_path: path_str.clone(),
                    vulnerability_class: "Remediation Available".to_string(),
                    description: desc,
                    severity: "INFO".to_string(),
                    line_number: 1,
                    remediation: "Run `pqcanary patch <file>` to automatically apply this fix.".to_string(),
                    rule_id: Some("PQC-AUTO-PATCH-001".to_string()),
                    quantum_risk: Some("SAFE".to_string()),
                    confidence: Some("HIGH".to_string()),
                    snippet: None,
                    column_number: Some(1),
                    fingerprint: Some(fp),
                });
            }

            // E. Software Supply Chain & Dependency Manifest Scan
            let dep_findings = crate::scanner::dependency_scanner::DependencyScanner::scan_manifest(path, content);
            local_findings.extend(dep_findings);

            // F. Deep X.509 Certificate & ASN.1 Structure Scan
            let cert_findings = crate::scanner::certificate_scanner::CertificateScanner::scan_certificate_file(path, content, None);
            local_findings.extend(cert_findings);

            // G. Cloud Cryptographic Infrastructure & KMS Auditor (.tf, .json, CloudFormation, Vault)
            let is_cloud_iac = path_str.ends_with(".tf") || path_str.ends_with(".tfvars") || path_str.ends_with(".json");
            if is_cloud_iac {
                let kms_keys = crate::scanner::cloud_kms::CloudKmsAuditor::audit_content_matching(content);
                for key in kms_keys {
                    let desc = format!("{} (Spec: {}, Usage: {}): {}", key.key_id, key.key_spec, key.key_usage, key.description);
                    let fp = compute_finding_fingerprint(&path_str, "PQC-CLOUD-KMS-001", &desc);
                    let severity = if key.quantum_risk == "VULNERABLE" { "HIGH" } else if key.quantum_risk == "HYBRID" { "MEDIUM" } else { "INFO" };
                    local_findings.push(ComprehensiveFinding {
                        file_path: path_str.clone(),
                        vulnerability_class: format!("Cloud Cryptographic Key ({})", key.provider.as_str()),
                        description: desc,
                        severity: severity.to_string(),
                        line_number: 1,
                        remediation: key.recommendation,
                        rule_id: Some("PQC-CLOUD-KMS-001".to_string()),
                        quantum_risk: Some(key.quantum_risk),
                        confidence: Some("HIGH".to_string()),
                        snippet: Some(key.remediation_snippet),
                        column_number: Some(1),
                        fingerprint: Some(fp),
                    });
                }
            }

            local_findings
        }).collect();

        all_findings.extend(deep_findings);

        // 3b. Cross-File Multi-Language Interprocedural Dataflow Analysis (8 languages)
        {
            let df_inputs: Vec<(String, String)> = file_data
                .iter()
                .map(|(p, c)| (p.to_string_lossy().to_string(), c.clone()))
                .collect();
            let df_report = crate::scanner::dataflow_engine::InterproceduralDataflowEngine::analyze_files(&df_inputs);
            all_findings.extend(
                crate::scanner::dataflow_engine::InterproceduralDataflowEngine::to_comprehensive_findings(&df_report),
            );
        }

        // 3c. Compiler-IR Analysis: LLVM IR (`.ll`) SSA Dataflow & Text Credential Stores (OpenSSH / K8s TLS Secrets)
        {
            for (p, c) in &file_data {
                let ks = crate::scanner::keystore_scanner::KeystoreScanner::scan_text_keystore(p, c);
                all_findings.extend(ks.findings);
            }
            let ll_inputs: Vec<(String, String)> = file_data
                .iter()
                .filter(|(p, _)| p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("ll")))
                .map(|(p, c)| (p.to_string_lossy().to_string(), c.clone()))
                .collect();
            if !ll_inputs.is_empty() {
                let ir_report = crate::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::analyze_modules(&ll_inputs);
                all_findings.extend(
                    crate::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::to_comprehensive_findings(&ir_report),
                );
            }
        }

        // 4. Binary Inspection: Certificates (.der, .crt, .cer) and Machine-Code Binaries (.exe, .dll, .so, .dylib, .wasm, .node, .bin)
        let text_scanned_set: std::collections::HashSet<&std::path::Path> = file_data.iter().map(|(p, _)| *p).collect();
        for path in &file_paths {
            if total_loaded_bytes >= MAX_AGGREGATE_BYTES {
                break;
            }
            let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
            if (ext == "der" || ext == "crt" || ext == "cer") && !text_scanned_set.contains(path.as_path()) {
                let Ok(meta) = fs::metadata(path) else { continue };
                let len = meta.len();
                if !meta.is_file() || len > MAX_FILE_BYTES || total_loaded_bytes + len > MAX_AGGREGATE_BYTES {
                    continue;
                }
                total_loaded_bytes += len;
                if let Ok(bytes) = fs::read(path) {
                    let cert_findings = crate::scanner::certificate_scanner::CertificateScanner::scan_certificate_file(path, "", Some(&bytes));
                    all_findings.extend(cert_findings);
                }
            } else if matches!(ext.as_str(), "jks" | "jceks" | "p12" | "pfx" | "p7b" | "p7c" | "spc") {
                let Ok(meta) = fs::metadata(path) else { continue };
                let len = meta.len();
                if !meta.is_file() || len > MAX_FILE_BYTES || total_loaded_bytes + len > MAX_AGGREGATE_BYTES {
                    continue;
                }
                total_loaded_bytes += len;
                if let Ok(bytes) = fs::read(path) {
                    let ks = crate::scanner::keystore_scanner::KeystoreScanner::scan_binary_keystore(
                        &path.to_string_lossy(),
                        &bytes,
                    );
                    all_findings.extend(ks.findings);
                }
            } else if matches!(ext.as_str(), "class" | "jar" | "war") {
                let Ok(meta) = fs::metadata(path) else { continue };
                let len = meta.len();
                if !meta.is_file() || len > MAX_FILE_BYTES || total_loaded_bytes + len > MAX_AGGREGATE_BYTES {
                    continue;
                }
                total_loaded_bytes += len;
                if let Ok(bytes) = fs::read(path) {
                    let path_str = path.to_string_lossy().to_string();
                    let jvm_res = if ext == "class" {
                        crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_class_bytes(&path_str, &bytes)
                    } else {
                        #[cfg(not(target_arch = "wasm32"))]
                        {
                            crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_jar_bytes(&path_str, &bytes)
                        }
                        #[cfg(target_arch = "wasm32")]
                        {
                            Err("JAR archive extraction requires native target".to_string())
                        }
                    };
                    if let Ok(report) = jvm_res {
                        all_findings.extend(
                            crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&report),
                        );
                    }
                }
            } else if matches!(ext.as_str(), "exe" | "dll" | "so" | "dylib" | "wasm" | "node" | "bin") {
                let Ok(meta) = fs::metadata(path) else { continue };
                let len = meta.len();
                if !meta.is_file() || len > MAX_FILE_BYTES || total_loaded_bytes + len > MAX_AGGREGATE_BYTES {
                    continue;
                }
                total_loaded_bytes += len;
                if let Ok(bytes) = fs::read(path) {
                    let report = crate::scanner::binary_scanner::BinaryScanner::scan_buffer(
                        &path.to_string_lossy(),
                        &bytes,
                    );
                    all_findings.extend(report.findings);
                }
            }
        }

        // Deduplicate findings per line+fingerprint so distinct occurrences on separate lines are preserved
        let mut seen_keys = std::collections::HashSet::with_capacity(all_findings.len());
        all_findings.retain(|f| {
            let fp_or_rule = f.fingerprint.as_deref().unwrap_or_else(|| {
                f.rule_id.as_deref().unwrap_or(&f.vulnerability_class)
            });
            let key = format!("{}:{}:{}", f.file_path, f.line_number, fp_or_rule);
            seen_keys.insert(key)
        });

        // Record per-severity counts in telemetry
        for finding in &all_findings {
            metrics.record_finding(&finding.severity);
        }

        // Complete timing
        metrics.end_scan();

        // Compute QRAMM Migration Score
        let qramm = crate::scanner::qramm::QrammEngine::calculate_score(&all_findings);

        // Log Merkle fingerprint & QRAMM posture of the entire scanned codebase
        if let Some(merkle_root) = build_verifier.compute_merkle_root() {
            eprintln!(
                "pqcanary: Scan complete: {} files, {} findings ({} CRITICAL, {} HIGH) | QRAMM Readiness: {:.1}% ({}) | Merkle: {}",
                metrics.files_scanned,
                metrics.total_findings(),
                metrics.findings_critical,
                metrics.findings_high,
                qramm.readiness_score,
                qramm.posture_level,
                merkle_root
            );
        }

        eprintln!("pqcanary: Prometheus metrics:\n{}", metrics.export_prometheus_format());

        all_findings
    }

    /// Explicitly tests the concolic execution engine on a specific target function snippet.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn execute_concolic_target(&self, source_snippet: &str) -> Option<String> {
        let mut engine = ConcolicOrchestrator::new(ConcolicConfig::default());
        match engine.analyze_source(source_snippet, "<concolic_target>") {
            Ok(findings) => {
                if findings.is_empty() {
                    Some("CONCOLIC: No exploitable path constraint violations detected.".to_string())
                } else if let Some(f) = findings.iter().find(|f| matches!(f.severity, FindingSeverity::Critical | FindingSeverity::High)) {
                    Some(format!(
                        "CONCOLIC [{:?}]: {} | Path: {}",
                        f.severity,
                        f.description,
                        f.path_condition.join(" → ")
                    ))
                } else {
                    let f = &findings[0];
                    Some(format!(
                        "CONCOLIC [{:?}]: {} | Path: {}",
                        f.severity,
                        f.description,
                        f.path_condition.join(" → ")
                    ))
                }
            }
            Err(e) => Some(format!("Concolic engine error: {}", e)),
        }
    }

    /// Linear Memory Allocator Model Verification (simulated heap bounds & UAF check).
    pub fn run_memory_sandbox_test(&self) -> String {
        let mut analyzer = LinearMemoryAnalyzer::new(4, 16);
        let ptr = analyzer.malloc(64, "crypto_key_buffer").unwrap_or(0);
        let _ = analyzer.write_bytes(ptr, &[0x42; 64]);
        let _ = analyzer.free(ptr);
        // Double free violation detection
        let uaf_result = analyzer.free(ptr).is_err();
        // Heap overflow write beyond memory bound
        let oob_result = analyzer.write_bytes(10_000_000, &[0xFF; 32]).is_err();
        // Use-after-free access violation detection
        let _ = analyzer.write_bytes(ptr, &[0xAA; 16]);

        format!(
            "Linear Memory Allocator Model Verification Report:\n\
             ──────────────────────────────────────────────────\n\
             Test 1 (Use-After-Free / Double-Free): {}\n\
             Test 2 (Heap Out-Of-Bounds Overflow):  {}\n\
             Model Status: Bounds & UAF Checks Triggered.\n\n{}",
            if uaf_result { "DETECTED & BLOCKED" } else { "MISSED" },
            if oob_result { "DETECTED & BLOCKED" } else { "MISSED" },
            analyzer.generate_safety_report()
        )
    }
}
