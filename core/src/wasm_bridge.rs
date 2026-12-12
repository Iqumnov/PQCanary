use wasm_bindgen::prelude::*;
use crate::scanner::orchestrator::{MasterOrchestrator, ComprehensiveFinding};
use crate::scanner::patterns::{ALL_PATTERNS, SuppressionEngine, extract_code_snippet, compute_finding_fingerprint};
use crate::scanner::sarif::SarifGenerator;
use crate::scanner::baseline::BaselineEngine;
use crate::scanner::cbom::CbomGenerator;
use crate::refactor::cognitive_security::CognitiveSecurityAnalyzer;
#[cfg(feature = "experimental-models")]
use crate::omega::qpu_offload::QpuOffloadEngine;
use crate::omega::hott_prover::HottProver;
#[cfg(feature = "experimental-models")]
use crate::omega::thermodynamics::ThermodynamicsAnalyzer;
use crate::refactor::autonomous_pr::SemanticPatcher;
use crate::scanner::cbom_diff::CbomDiffEngine;
use crate::scanner::pqc_mtu::PqcMtuAnalyzer;
use crate::scanner::agility_scanner::AgilityScanner;
use crate::scanner::migration_sequencer::MigrationSequencer;
use crate::scanner::reencrypt_playbook::ReencryptPlaybookGenerator;
use crate::scanner::ebpf_sniffer::EbpfSniffer;
use crate::scanner::k8s_mesh::{K8sMeshEngine, K8sMeshConfig, K8sIngressPlatform};
use crate::scanner::hsm_audit::{HsmAuditor, HsmProviderType};
use crate::scanner::runtime_shim::{RuntimeShimGenerator, RuntimeShimConfig, ShimInterceptionMode};
use crate::scanner::autonomous_bot::{AutonomousBotEngine, GitWebhookPushEvent, GitPlatformProvider};
use crate::scanner::oscal_exporter::OscalExporter;
use crate::scanner::downgrade_sim::DowngradeSimulator;
use crate::scanner::acvp_kat::AcvpKatHarness;
use crate::scanner::composite_cert::CompositeCertValidator;
use crate::scanner::otel_exporter::OtelCryptoExporter;
use crate::scanner::constant_time::ConstantTimeVerifier;
use crate::scanner::cbom_attest::CbomAttestor;
use crate::scanner::hbs_state_auditor::HbsStateAuditor;
use crate::scanner::vpn_scanner::VpnScanner;
use crate::scanner::db_envelope_scanner::DbEnvelopeScanner;
use crate::scanner::watcher::WorkspaceWatcher;
use crate::scanner::kerberos_pkinit::KerberosPkinitAuditor;
use crate::scanner::binary_patcher::BinaryPatcher;
use crate::scanner::pkcs11_interrogator::Pkcs11Interrogator;
use crate::scanner::cbom_datalake::CbomDatalakeEngine;
use crate::scanner::pqc_latency_profiler::PqcLatencyProfiler;
use crate::scanner::binary_translation_validator::BinaryTranslationValidator;
use crate::scanner::dynamic_symbol_interceptor::DynamicSymbolInterceptor;
use crate::scanner::pqc_acme_enrollment::PqcAcmeEnrollmentEngine;
use crate::scanner::qrng_entropy_evaluator::QrngEntropyEvaluator;
use crate::scanner::cmvp_firmware_registry::CmvpFirmwareRegistry;
use crate::scanner::kmip_wire_protocol::KmipWireProtocol;
use crate::scanner::qramm::QrammEngine;
use crate::scanner::hndl_advisor::HndlAdvisor;
use crate::scanner::binary_scanner::BinaryScanner;
use crate::scanner::certificate_scanner::CertificateScanner;
use crate::scanner::dependency_scanner::DependencyScanner;
use crate::scanner::cloud_kms::CloudKmsAuditor;
use crate::scanner::acvp_validator::AcvpValidator;
use crate::scanner::dataflow_engine::InterproceduralDataflowEngine;
use crate::scanner::runtime_telemetry::RuntimeTelemetryEngine;
use crate::scanner::mtc_verifier::{MtcConsistencyProof, MtcInclusionProof, MtcVerifier};

/// The WebAssembly bridge exposing PQCanary core engines directly to the browser.
///
/// Compiled with: `wasm-pack build --target web --out-dir ../web/public/wasm`
///
/// Each method is exported as a JavaScript-callable function.
/// Results are serialized to JSON strings for easy consumption in Solid.js.
#[wasm_bindgen]
pub struct WasmScanner {
    target_dir: String,
}

#[wasm_bindgen]
impl WasmScanner {
    #[wasm_bindgen(constructor)]
    pub fn new(target_dir: &str) -> Self {
        Self { target_dir: target_dir.to_string() }
    }

    /// Execute the full PQCanary scan on the target directory (for Node/WASI).
    /// Returns a JSON array of ComprehensiveFinding objects.
    #[wasm_bindgen]
    pub fn execute_scan(&self) -> String {
        let orchestrator = MasterOrchestrator::new(&self.target_dir);
        let results = orchestrator.execute_full_scan();
        serde_json::to_string(&results).unwrap_or_else(|_| "[]".to_string())
    }

    /// Scan an in-memory source code string directly in the browser using the 199-rule pattern engine.
    /// Honors inline suppressions (// pqcanary:ignore) and calculates cryptographic fingerprints.
    #[wasm_bindgen]
    pub fn scan_source(source_code: &str, file_name: &str) -> String {
        let mut findings = Vec::new();
        let lines: Vec<&str> = source_code.lines().collect();

        for pat in ALL_PATTERNS.iter() {
            for mat in pat.regex.find_iter(source_code) {
                let line_number = (source_code[..mat.start()].bytes().filter(|&b| b == b'\n').count() + 1) as u32;

                if SuppressionEngine::is_suppressed(&lines, line_number, pat.def.id, pat.def.category) {
                    continue;
                }

                let line_start = source_code[..mat.start()].rfind('\n').map(|idx| idx + 1).unwrap_or(0);
                let col = source_code[line_start..mat.start()].chars().count() as u32 + 1;

                let snippet = extract_code_snippet(&lines, line_number, 2);
                let line_content = lines.get((line_number as usize).saturating_sub(1)).copied().unwrap_or(pat.def.description);
                let fingerprint = compute_finding_fingerprint(file_name, pat.def.id, line_content);

                findings.push(ComprehensiveFinding {
                    file_path: file_name.to_string(),
                    vulnerability_class: pat.def.category.to_string(),
                    description: pat.def.description.to_string(),
                    severity: pat.def.severity.to_string(),
                    line_number,
                    remediation: pat.def.remediation.to_string(),
                    rule_id: Some(pat.def.id.to_string()),
                    quantum_risk: Some(pat.def.quantum_risk.as_str().to_string()),
                    confidence: Some("HIGH".to_string()),
                    snippet: Some(snippet),
                    column_number: Some(col),
                    fingerprint: Some(fingerprint),
                });
            }
        }

        serde_json::to_string(&findings).unwrap_or_else(|_| "[]".to_string())
    }

    /// Export scan findings as OASIS SARIF 2.1.0 JSON format for GitHub Code Scanning
    #[wasm_bindgen]
    pub fn export_sarif(findings_json: &str, repository_name: Option<String>) -> String {
        let findings: Vec<ComprehensiveFinding> = match serde_json::from_str(findings_json) {
            Ok(f) => f,
            Err(e) => return serde_json::json!({ "error": format!("Invalid findings_json: {}", e) }).to_string(),
        };
        let sarif = SarifGenerator::generate_sarif(&findings, repository_name.as_deref());
        serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
    }

    /// Compare current findings against a baseline report (JSON or SARIF 2.1.0) in WebAssembly
    #[wasm_bindgen]
    pub fn compare_baseline(current_json: &str, baseline_json: &str) -> String {
        let parse_findings = |raw: &str, label: &str| -> Result<Vec<ComprehensiveFinding>, String> {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(Vec::new());
            }
            BaselineEngine::parse_baseline_content(trimmed)
                .or_else(|_| serde_json::from_str::<Vec<ComprehensiveFinding>>(trimmed))
                .map_err(|e| format!("Invalid {} JSON/SARIF: {}", label, e))
        };
        let current = match parse_findings(current_json, "current") {
            Ok(v) => v,
            Err(err) => return serde_json::json!({ "error": err }).to_string(),
        };
        let baseline = match parse_findings(baseline_json, "baseline") {
            Ok(v) => v,
            Err(err) => return serde_json::json!({ "error": err }).to_string(),
        };
        let report = BaselineEngine::compare(&current, &baseline);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Export CycloneDX 1.7 (ECMA-424) Cryptographic Bill of Materials (CBOM)
    #[wasm_bindgen]
    pub fn export_cbom(findings_json: &str, target_path: &str) -> String {
        let findings: Vec<ComprehensiveFinding> = match serde_json::from_str(findings_json) {
            Ok(f) => f,
            Err(e) => return serde_json::json!({ "error": format!("Invalid findings_json: {}", e) }).to_string(),
        };
        let cbom = CbomGenerator::generate_cbom(&findings, target_path);
        serde_json::to_string_pretty(&cbom).unwrap_or_else(|_| "{}".to_string())
    }

    /// Analyze Control Flow Graph (CFG) and compute McCabe cyclomatic complexity: M = E - N + 2P
    #[wasm_bindgen]
    pub fn compute_cfg(source_code: &str) -> String {
        let analyzer = CognitiveSecurityAnalyzer::new();
        let cfg = analyzer.build_cfg(source_code);
        let cyclo = cfg.cyclomatic_complexity();
        serde_json::json!({
            "basic_blocks_count": cfg.blocks.len(),
            "edges_count": cfg.edges.len(),
            "connected_components": cfg.count_connected_components(),
            "cyclomatic_complexity": cyclo,
            "blocks": cfg.blocks,
            "edges": cfg.edges,
        }).to_string()
    }

    /// Run exact unitary statevector quantum circuit simulation directly in WebAssembly
    #[cfg(feature = "experimental-models")]
    #[wasm_bindgen]
    pub fn simulate_quantum(num_qubits: u32, target_bitstring: &str, shots: u32) -> String {
        let engine = QpuOffloadEngine::new(None);
        let report = engine.simulate_statevector(num_qubits, target_bitstring, shots);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Classify a cryptographic algorithm and return its security verdict.
    #[wasm_bindgen]
    pub fn classify_algorithm(algorithm: &str) -> String {
        let prover = HottProver::new();
        let classification = prover.classify_algorithm(algorithm);
        let safe = classification.is_safe();
        let msg = classification.severity_message();
        serde_json::json!({
            "algorithm": algorithm,
            "is_safe": safe,
            "is_post_quantum_safe": safe,
            "message": msg,
            "verdict": msg,
        }).to_string()
    }

    /// Export a Lean 4 formal proof file for the given cryptographic algorithm.
    #[wasm_bindgen]
    pub fn export_hott_proof(algorithm: &str) -> String {
        let prover = HottProver::new();
        prover.export_lean_proof(algorithm)
    }

    /// Simulate the Landauer thermodynamic limit for the given gate counts.
    #[cfg(feature = "experimental-models")]
    #[wasm_bindgen]
    pub fn simulate_thermodynamics(total_gates: usize, erased_bits: usize) -> String {
        let analyzer = ThermodynamicsAnalyzer::at_room_temperature();
        let report = analyzer.simulate_landauer_limit(total_gates, erased_bits);
        serde_json::json!({
            "temperature_kelvin": report.temperature_kelvin,
            "landauer_limit_joules": report.landauer_limit_joules,
            "total_dissipation_joules": report.total_dissipation_joules,
            "total_dissipation_femtojoules": report.total_dissipation_femtojoules,
            "irreversible_fraction": report.irreversible_fraction,
            "thermal_side_channel_risk": report.thermal_side_channel_risk,
        }).to_string()
    }

    /// Apply automated cryptographic remediation patches to the given source code.
    #[wasm_bindgen]
    pub fn generate_patch(file_path: &str, source: &str) -> String {
        let patcher = SemanticPatcher::new();
        let result = patcher.patch_file(file_path, source);
        serde_json::json!({
            "changed": result.is_changed(),
            "rules_applied": result.rules_applied,
            "unified_diff": result.unified_diff,
            "patched_source": result.patched_source,
        }).to_string()
    }

    /// Compare two CycloneDX 1.7 CBOM documents and compute cryptographic drift
    #[wasm_bindgen]
    pub fn diff_cbom(base_json: &str, target_json: &str) -> String {
        match CbomDiffEngine::diff_json_strings(base_json, target_json) {
            Ok(report) => serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
            Err(err) => serde_json::json!({ "error": err, "status": "ERROR" }).to_string(),
        }
    }

    /// Analyze network MTU and TCP packet fragmentation risk for a cryptographic algorithm
    #[wasm_bindgen]
    pub fn analyze_pqc_mtu(algorithm: &str, mtu: Option<usize>, is_ipv6: bool) -> String {
        let res = PqcMtuAnalyzer::analyze(algorithm, mtu, is_ipv6);
        serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string())
    }

    /// Audit cryptographic agility (NIST CSWP 39 / SP 800-227) on source code directly in WebAssembly
    #[wasm_bindgen]
    pub fn audit_crypto_agility(source_code: &str, file_name: &str) -> String {
        let findings = AgilityScanner::audit_source(file_name, source_code);
        let report = AgilityScanner::evaluate_report(findings);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Generate an asset-dependency topological migration roadmap (CNSA 2.0 / OMB M-23-02)
    #[wasm_bindgen]
    pub fn generate_migration_roadmap(project_name: &str, findings_json: &str) -> String {
        let findings: Vec<ComprehensiveFinding> = serde_json::from_str(findings_json).unwrap_or_default();
        let roadmap = MigrationSequencer::sequence_from_findings(project_name, &findings);
        serde_json::to_string(&roadmap).unwrap_or_else(|_| "{}".to_string())
    }

    /// Generate 3-phase zero-downtime envelope re-encryption playbook for Cloud KMS
    #[wasm_bindgen]
    pub fn generate_reencrypt_playbook(provider: &str, resource_name: &str) -> String {
        let playbook = ReencryptPlaybookGenerator::generate(provider, resource_name);
        serde_json::to_string(&playbook).unwrap_or_else(|_| "{}".to_string())
    }

    /// Passive eBPF wire telemetry: parse TLS handshake hex payload
    #[wasm_bindgen]
    pub fn analyze_ebpf_handshake(payload_hex: &str, src: &str, dst: &str) -> String {
        let bytes = match decode_hex_strict(payload_hex) {
            Ok(b) => b,
            Err(e) => return serde_json::json!({ "error": e }).to_string(),
        };
        match EbpfSniffer::parse_handshake_bytes(&bytes, src, dst) {
            Ok(res) => serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string()),
            Err(e) => serde_json::json!({ "error": e }).to_string(),
        }
    }

    /// Generate C source code for eBPF kernel Traffic Control (TC) socket filter
    #[wasm_bindgen]
    pub fn generate_ebpf_kernel_probe() -> String {
        EbpfSniffer::generate_bpf_c_source()
    }

    /// Generate Kubernetes service mesh & ingress PQC remediation manifest (Istio, Traefik, NGINX)
    #[wasm_bindgen]
    pub fn generate_k8s_mesh_remediation(platform: &str, name: &str, namespace: &str, hybrid_group: &str) -> String {
        let p = match platform.to_lowercase().as_str() {
            "traefik" => K8sIngressPlatform::TraefikTLSOption,
            "nginx" => K8sIngressPlatform::NginxIngress,
            "gateway" | "gatewayapi" => K8sIngressPlatform::GatewayApi,
            _ => K8sIngressPlatform::IstioEnvoyFilter,
        };
        let cfg = K8sMeshConfig {
            platform: p,
            namespace: if namespace.is_empty() { "istio-system".to_string() } else { namespace.to_string() },
            name: if name.is_empty() { "pqc-hybrid-tls-enforce".to_string() } else { name.to_string() },
            workload_selector: "istio=ingressgateway".to_string(),
            hybrid_group: if hybrid_group.is_empty() { "X25519MLKEM768".to_string() } else { hybrid_group.to_string() },
            min_tls_version: "TLSv1_3".to_string(),
        };
        let res = K8sMeshEngine::generate(&cfg);
        serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string())
    }

    /// Audit Hardware Security Module (HSM) PKCS#11 v3.2 / KMIP tokens
    #[wasm_bindgen]
    pub fn audit_hsm_device(provider: &str, label: &str, firmware: &str, keys_stored: usize, has_ml_kem: bool, has_ml_dsa: bool) -> String {
        let prov = match provider.to_lowercase().as_str() {
            "thales" | "luna" => HsmProviderType::ThalesLuna7,
            "entrust" | "nshield" => HsmProviderType::EntrustNshield,
            "aws" | "cloudhsm" => HsmProviderType::AwsCloudHsm,
            "yubikey" => HsmProviderType::YubiKeyPqc,
            "kmip" => HsmProviderType::OasisKmip3,
            _ => HsmProviderType::Pkcs11V3,
        };
        let res = HsmAuditor::audit_hsm(prov, label, firmware, keys_stored, has_ml_kem, has_ml_dsa);
        serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string())
    }

    /// Generate dynamic runtime cryptographic interception C shim (LD_PRELOAD / Detours)
    #[wasm_bindgen]
    pub fn generate_runtime_interceptor_shim(mode: &str, log_path: &str, force_hybrid: &str) -> String {
        let m = match mode.trim().to_ascii_lowercase().as_str() {
            "enforce" | "active" | "active_enforcement" | "activeenforcementandpqcupgrade" => {
                ShimInterceptionMode::ActiveEnforcementAndPqcUpgrade
            }
            "audit" | "log" | "monitor" | "auditandlogonly" | "" => {
                ShimInterceptionMode::AuditAndLogOnly
            }
            _ => ShimInterceptionMode::AuditAndLogOnly,
        };
        let cfg = RuntimeShimConfig {
            mode: m,
            log_output_path: if log_path.is_empty() { "/var/log/pqcanary_runtime.log".to_string() } else { log_path.to_string() },
            force_hybrid_group: if force_hybrid.is_empty() { "X25519MLKEM768:X25519".to_string() } else { force_hybrid.to_string() },
            emit_udp_telemetry: true,
            udp_collector_endpoint: "127.0.0.1:9099".to_string(),
        };
        let c_code = RuntimeShimGenerator::generate_linux_c_shim(&cfg);
        serde_json::json!({
            "c_source": c_code,
            "instructions": RuntimeShimGenerator::format_markdown(&cfg)
        }).to_string()
    }

    /// Synthesize autonomous Pull Request with unified diff patches and Lean 4 formal proofs
    #[wasm_bindgen]
    pub fn generate_autonomous_remediation_pr(repo_name: &str, branch: &str, commit_sha: &str, author: &str, findings_json: &str) -> String {
        let findings: Vec<ComprehensiveFinding> = serde_json::from_str(findings_json).unwrap_or_default();
        let mut modified_files: Vec<String> = Vec::new();
        for f in &findings {
            if !f.file_path.is_empty() && !modified_files.contains(&f.file_path) {
                modified_files.push(f.file_path.clone());
            }
        }
        let evt = GitWebhookPushEvent {
            provider: GitPlatformProvider::GitHub,
            repository_name: repo_name.to_string(),
            default_branch: if branch.is_empty() { "main".to_string() } else { branch.to_string() },
            commit_sha: if commit_sha.is_empty() { "HEAD".to_string() } else { commit_sha.to_string() },
            author_name: if author.is_empty() { "unknown".to_string() } else { author.to_string() },
            modified_files,
        };
        match AutonomousBotEngine::process_event(&evt, &findings) {
            Some(pr) => serde_json::to_string(&pr).unwrap_or_else(|_| "{}".to_string()),
            None => serde_json::json!({ "status": "NO_ACTIONABLE_VULNERABILITIES" }).to_string(),
        }
    }

    /// Export NIST SP 800-53 OSCAL assessment JSON & EU DORA compliance matrix
    #[wasm_bindgen]
    pub fn export_oscal_compliance_report(project_name: &str, findings_json: &str) -> String {
        let findings: Vec<ComprehensiveFinding> = serde_json::from_str(findings_json).unwrap_or_default();
        let report = OscalExporter::evaluate_compliance(project_name, &findings);
        let oscal_json = OscalExporter::export_oscal_json(&report);
        let md = OscalExporter::format_markdown(&report);
        serde_json::json!({
            "report": report,
            "oscal_json": oscal_json,
            "markdown": md
        }).to_string()
    }

    /// Simulate active quantum downgrade attacks against target endpoint (RFC 8446 / CNSA 2.0)
    #[wasm_bindgen]
    pub fn simulate_quantum_downgrade(target: &str, enforce_cnsa: bool) -> String {
        let report = DowngradeSimulator::simulate(target, enforce_cnsa);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Verify implementation against NIST CAVP / ACVP Known-Answer-Test vectors (FIPS 203/204/205)
    #[wasm_bindgen]
    pub fn verify_acvp_kat_vectors(library_name: &str, target_algo: &str) -> String {
        let algo = if target_algo.is_empty() { None } else { Some(target_algo) };
        let report = AcvpKatHarness::verify_vectors(library_name, algo);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Inspect and validate Hybrid & Dual-Key X.509 Composite Certificate (RFC 10073)
    #[wasm_bindgen]
    pub fn validate_composite_certificate(target_name: &str, raw_pem: &str) -> String {
        let report = CompositeCertValidator::audit_certificate(target_name, raw_pem);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Export OpenTelemetry Cryptographic Semantic telemetry batch for SIEM / SOC streaming
    #[wasm_bindgen]
    pub fn export_otel_cryptography(findings_json: &str, service_name: &str, endpoint: &str) -> String {
        let findings: Vec<ComprehensiveFinding> = serde_json::from_str(findings_json).unwrap_or_default();
        let payload = OtelCryptoExporter::export_from_findings(&findings, service_name, endpoint);
        serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
    }

    /// Empirically verify constant-time execution and detect KyberSlash timing leaks (Welch's t-test)
    #[wasm_bindgen]
    pub fn verify_constant_time_execution(target_name: &str, samples: usize) -> String {
        let report = ConstantTimeVerifier::audit_library(target_name, samples);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Generate in-toto SLSA Provenance v1.0 and Sigstore Cosign DSSE attestation for CBOM
    #[wasm_bindgen]
    pub fn attest_cbom_provenance(cbom_json: &str, project_name: &str, signer_id: &str) -> String {
        let envelope = CbomAttestor::attest_cbom(cbom_json, project_name, signer_id);
        serde_json::to_string(&envelope).unwrap_or_else(|_| "{}".to_string())
    }

    /// Audit Stateful Hash-Based Signatures (RFC 8554 LMS / RFC 8391 XMSS) and snapshot reuse hazards
    #[wasm_bindgen]
    pub fn audit_hbs_state(target_name: &str, content: &str) -> String {
        let report = HbsStateAuditor::audit_state_and_config(target_name, content);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Audit WireGuard, strongSwan / IPSec, and OpenVPN configurations for post-quantum tunnel readiness
    #[wasm_bindgen]
    pub fn audit_vpn_config(filename: &str, content: &str) -> String {
        let report = VpnScanner::audit_config(filename, content);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Audit database ORM / schema column-level envelope encryption (CSFLE) and synthesize migration plan
    #[wasm_bindgen]
    pub fn audit_db_envelope(filename: &str, content: &str) -> String {
        let plan = DbEnvelopeScanner::audit_schema_or_orm(filename, content);
        serde_json::to_string(&plan).unwrap_or_else(|_| "{}".to_string())
    }

    /// Continuous filesystem watch delta evaluation (supports array or { previous, current })
    #[wasm_bindgen]
    pub fn evaluate_watch_delta(root: &str, findings_json: &str) -> String {
        let mut snapshot = WorkspaceWatcher::initialize_snapshot(root);
        let delta = if let Ok(obj) = serde_json::from_str::<serde_json::Value>(findings_json) {
            if let Some(prev_val) = obj.get("previous") {
                let prev: Vec<ComprehensiveFinding> =
                    serde_json::from_value(prev_val.clone()).unwrap_or_default();
                let curr: Vec<ComprehensiveFinding> = obj
                    .get("current")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                snapshot.active_findings = prev;
                WorkspaceWatcher::evaluate_cycle(&mut snapshot, &curr)
            } else {
                let findings: Vec<ComprehensiveFinding> =
                    serde_json::from_str(findings_json).unwrap_or_default();
                WorkspaceWatcher::evaluate_cycle(&mut snapshot, &findings)
            }
        } else {
            WorkspaceWatcher::evaluate_cycle(&mut snapshot, &[])
        };
        serde_json::to_string(&delta).unwrap_or_else(|_| "{}".to_string())
    }

    /// Audit MIT / Heimdal Kerberos krb5.conf and Active Directory PKINIT configurations
    #[wasm_bindgen]
    pub fn audit_kerberos_pkinit(target_name: &str, content: &str) -> String {
        let report = KerberosPkinitAuditor::audit_config(target_name, content);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Inspect and patch 64-bit PE / ELF binary import tables (IAT/GOT)
    #[wasm_bindgen]
    pub fn patch_binary_imports(filename: &str, binary_hex: &str, orig_sym: &str, repl_sym: &str) -> String {
        let bytes = match decode_hex_strict(binary_hex) {
            Ok(b) => b,
            Err(e) => return serde_json::json!({ "error": e }).to_string(),
        };
        let custom_rule = if orig_sym.is_empty() { None } else { Some((orig_sym, repl_sym)) };
        let (result, patched_bytes) = BinaryPatcher::patch_binary(filename, &bytes, custom_rule);
        let patched_hex = patched_bytes.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        serde_json::json!({
            "result": result,
            "patched_binary_hex": patched_hex
        }).to_string()
    }

    /// Interrogate physical HSM PKCS#11 module mechanisms and hardware enforcement
    #[wasm_bindgen]
    pub fn interrogate_pkcs11(path_or_desc: &str, content: &str) -> String {
        let report = Pkcs11Interrogator::interrogate_module(path_or_desc, content.as_bytes());
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Generate enterprise fleet CBOM data lake DDL schemas and analytics queries
    #[wasm_bindgen]
    pub fn plan_cbom_datalake(repository_id: &str, cbom_json: &str) -> String {
        let plan = CbomDatalakeEngine::plan_datalake_integration(repository_id, cbom_json);
        serde_json::to_string(&plan).unwrap_or_else(|_| "{}".to_string())
    }

    /// Profile post-quantum TLS 1.3 / SSH handshake latency inflation and wire overhead
    #[wasm_bindgen]
    pub fn profile_pqc_handshake(target: &str, samples: usize, base_rtt_ms: f64) -> String {
        let report = PqcLatencyProfiler::profile_endpoint(target, samples, if base_rtt_ms > 0.0 { Some(base_rtt_ms) } else { None });
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Formally verify binary translation equivalence using SMT-LIB2 and Lean 4
    #[wasm_bindgen]
    pub fn validate_binary_translation(orig_name: &str, orig_hex: &str, patched_name: &str, patched_hex: &str) -> String {
        let orig_bytes = match decode_hex_strict(orig_hex) {
            Ok(b) => b,
            Err(e) => return serde_json::json!({ "error": format!("Invalid original binary hex: {}", e) }).to_string(),
        };
        let patched_bytes = match decode_hex_strict(patched_hex) {
            Ok(b) => b,
            Err(e) => return serde_json::json!({ "error": format!("Invalid patched binary hex: {}", e) }).to_string(),
        };
        let report = BinaryTranslationValidator::validate_translation(orig_name, &orig_bytes, patched_name, &patched_bytes);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Audit dynamic symbol resolution loader calls (dlsym / GetProcAddress)
    #[wasm_bindgen]
    pub fn audit_dynamic_symbols(target_name: &str, content: &str) -> String {
        let report = DynamicSymbolInterceptor::audit_source(target_name, content);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Plan automated post-quantum ACME RFC 8555 & EST RFC 7030 certificate enrollment
    #[wasm_bindgen]
    pub fn plan_pqc_acme_enrollment(domain: &str, pqc_algo: &str, acme_directory: &str, challenge_type: &str) -> String {
        let plan = PqcAcmeEnrollmentEngine::plan_enrollment(domain, pqc_algo, acme_directory, challenge_type);
        serde_json::to_string(&plan).unwrap_or_else(|_| "{}".to_string())
    }

    /// Evaluate physical noise source min-entropy conforming to NIST SP 800-90B
    #[wasm_bindgen]
    pub fn evaluate_qrng_entropy(source_name: &str, sample_hex: &str) -> String {
        let bytes = match decode_hex_strict(sample_hex) {
            Ok(b) => b,
            Err(e) => return serde_json::json!({ "error": e }).to_string(),
        };
        let report = QrngEntropyEvaluator::evaluate_sample(source_name, &bytes);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Attest cryptographic hardware token against NIST CMVP FIPS 140-3 certificate database
    #[wasm_bindgen]
    pub fn attest_cmvp_firmware(module_query: &str, firmware_version: &str) -> String {
        let report = CmvpFirmwareRegistry::attest_module(module_query, firmware_version);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Encode and decode OASIS KMIP 2.1 / 3.0 TTLV binary wire protocol frames
    #[wasm_bindgen]
    pub fn process_kmip_wire_frame(algorithm: &str, length_bits: u32) -> String {
        let wire = KmipWireProtocol::encode_create_key_pair_request(algorithm, length_bits);
        let decoded = KmipWireProtocol::decode_response_frame(&wire);
        serde_json::to_string(&decoded).unwrap_or_else(|_| "{}".to_string())
    }

    /// Compute QRAMM (Quantum Readiness Assessment & Migration Maturity) score from findings JSON
    #[wasm_bindgen]
    pub fn calculate_qramm(findings_json: &str) -> String {
        let findings: Vec<ComprehensiveFinding> = serde_json::from_str(findings_json).unwrap_or_default();
        let score = QrammEngine::calculate_score(&findings);
        serde_json::to_string(&score).unwrap_or_else(|_| "{}".to_string())
    }

    /// Evaluate CycloneDX 1.7 CBOM JSON against CNSA 2.0 / NIST SP 800-131A / FIPS 203-205 policy gates
    #[wasm_bindgen]
    pub fn audit_cbom_policy(cbom_json: &str) -> String {
        match serde_json::from_str::<crate::scanner::cbom::CycloneDxCbom>(cbom_json) {
            Ok(cbom) => {
                let eval = CbomGenerator::evaluate_quantum_policy(&cbom);
                serde_json::to_string(&eval).unwrap_or_else(|_| "{}".to_string())
            }
            Err(e) => serde_json::json!({ "error": format!("Invalid CycloneDX CBOM JSON: {}", e) }).to_string(),
        }
    }

    /// Evaluate Harvest-Now-Decrypt-Later (Mosca X + Y > Z) risk horizon directly in WebAssembly
    #[wasm_bindgen]
    pub fn evaluate_hndl_risk(migration_years: f32, shelf_life_years: f32, crqc_horizon_years: f32) -> String {
        let report = HndlAdvisor::evaluate_risk(
            if migration_years >= 0.0 && migration_years.is_finite() { Some(migration_years) } else { None },
            if shelf_life_years >= 0.0 && shelf_life_years.is_finite() { Some(shelf_life_years) } else { None },
            if crqc_horizon_years >= 0.0 && crqc_horizon_years.is_finite() { Some(crqc_horizon_years) } else { None },
        );
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Inspect an ELF / PE / Mach-O binary buffer (hex-encoded) for embedded crypto constants & symbols
    #[wasm_bindgen]
    pub fn scan_binary_buffer(filename: &str, binary_hex: &str) -> String {
        let bytes = match decode_hex_strict(binary_hex) {
            Ok(b) => b,
            Err(e) => return serde_json::json!({ "error": e }).to_string(),
        };
        let report = BinaryScanner::scan_buffer(filename, &bytes);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Audit an X.509 PEM certificate directly in WebAssembly
    #[wasm_bindgen]
    pub fn scan_certificate_pem(filename: &str, pem_content: &str) -> String {
        let path = std::path::Path::new(filename);
        let findings = CertificateScanner::scan_certificate_file(path, pem_content, None);
        serde_json::to_string(&findings).unwrap_or_else(|_| "[]".to_string())
    }

    /// Scan a dependency manifest (Cargo.toml, package.json, go.mod, pom.xml, requirements.txt, etc.)
    #[wasm_bindgen]
    pub fn scan_dependency_manifest(filename: &str, manifest_content: &str) -> String {
        let path = std::path::Path::new(filename);
        let findings = DependencyScanner::scan_manifest(path, manifest_content);
        serde_json::to_string(&findings).unwrap_or_else(|_| "[]".to_string())
    }

    /// Audit cloud KMS IaC/JSON/YAML definitions (AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault)
    #[wasm_bindgen]
    pub fn audit_cloud_kms(config_content: &str) -> String {
        let report = CloudKmsAuditor::audit_raw_content(config_content);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Validate a NIST ACVP JSON test vector package (FIPS 203/204/205, Draft FIPS 206/207, SP 800-208)
    #[wasm_bindgen]
    pub fn validate_acvp_package(acvp_json: &str) -> String {
        match AcvpValidator::validate_package(acvp_json) {
            Ok(report) => serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()),
            Err(e) => serde_json::json!({ "error": e }).to_string(),
        }
    }

    /// Run 8-language cross-file interprocedural cryptographic dataflow analysis in WebAssembly.
    /// Accepts a JSON array of `{"path":"...","content":"..."}` objects.
    #[wasm_bindgen]
    pub fn analyze_dataflow(files_json: &str) -> String {
        #[derive(serde::Deserialize)]
        struct InputFile {
            path: String,
            content: String,
        }
        let parsed: Vec<InputFile> = match serde_json::from_str(files_json) {
            Ok(v) => v,
            Err(e) => return serde_json::json!({ "error": format!("Invalid files JSON array: {}", e) }).to_string(),
        };
        let pairs: Vec<(String, String)> = parsed.into_iter().map(|f| (f.path, f.content)).collect();
        let report = InterproceduralDataflowEngine::analyze_files(&pairs);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Ingest live runtime cryptographic JSONL telemetry (C LD_PRELOAD, JVM, eBPF) directly in WebAssembly
    #[wasm_bindgen]
    pub fn ingest_runtime_telemetry(jsonl: &str) -> String {
        let report = RuntimeTelemetryEngine::ingest_jsonl(jsonl);
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    }

    /// Verify an IETF PLANTS Merkle Tree Certificate (MTC) RFC 6962 inclusion proof & Landmark validity window
    #[wasm_bindgen]
    pub fn verify_mtc_inclusion(proof_json: &str) -> String {
        let proof: MtcInclusionProof = match serde_json::from_str(proof_json) {
            Ok(p) => p,
            Err(e) => return serde_json::json!({ "error": format!("Invalid MTC inclusion proof JSON: {}", e) }).to_string(),
        };
        match MtcVerifier::verify_inclusion_proof(&proof) {
            Ok(res) => serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string()),
            Err(e) => serde_json::json!({ "error": e }).to_string(),
        }
    }

    /// Verify an RFC 6962 / IETF PLANTS MTC Landmark append-only consistency proof
    #[wasm_bindgen]
    pub fn verify_mtc_consistency(proof_json: &str) -> String {
        let proof: MtcConsistencyProof = match serde_json::from_str(proof_json) {
            Ok(p) => p,
            Err(e) => return serde_json::json!({ "error": format!("Invalid MTC consistency proof JSON: {}", e) }).to_string(),
        };
        match MtcVerifier::verify_consistency_proof(&proof) {
            Ok(res) => serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string()),
            Err(e) => serde_json::json!({ "error": e }).to_string(),
        }
    }

    /// Execute the real Linear Memory Allocator safety verifier (UAF, double-free, OOB guard checks) directly in WASM
    #[wasm_bindgen]
    pub fn run_memory_sandbox() -> String {
        MasterOrchestrator::new("").run_memory_sandbox_test()
    }

    /// Evaluate external empirical cycle/ns timing traces (JSON or CSV) via Dudect Welch's t-test directly in WASM
    #[wasm_bindgen]
    pub fn evaluate_constant_time_samples(routine_name: &str, samples_text: &str) -> String {
        match ConstantTimeVerifier::evaluate_samples_from_text(routine_name, samples_text) {
            Ok(eval) => serde_json::to_string(&eval).unwrap_or_else(|_| "{}".to_string()),
            Err(e) => serde_json::json!({ "error": e }).to_string(),
        }
    }

    /// Analyze textual LLVM IR (`.ll`) SSA dataflow directly in WebAssembly
    #[wasm_bindgen]
    pub fn analyze_llvm_ir(ir_file: &str, ir_source: &str) -> String {
        let rep = crate::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::analyze_ir(ir_file, ir_source);
        serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
    }

    /// Analyze a compiled JVM `.class` bytecode buffer (hex-encoded) directly in WebAssembly
    #[wasm_bindgen]
    pub fn analyze_jvm_class_hex(class_path: &str, class_hex: &str) -> String {
        let bytes = match decode_hex_strict(class_hex) {
            Ok(b) => b,
            Err(e) => return serde_json::json!({ "error": e }).to_string(),
        };
        match crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_class_bytes(class_path, &bytes) {
            Ok(rep) => serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string()),
            Err(e) => serde_json::json!({ "error": e }).to_string(),
        }
    }

    /// Audit binary enterprise keystores (JKS, JCEKS, PKCS#12/PFX, PKCS#7) hex-encoded directly in WebAssembly
    #[wasm_bindgen]
    pub fn scan_keystore_hex(path: &str, keystore_hex: &str) -> String {
        let bytes = match decode_hex_strict(keystore_hex) {
            Ok(b) => b,
            Err(e) => return serde_json::json!({ "error": e }).to_string(),
        };
        let rep = crate::scanner::keystore_scanner::KeystoreScanner::scan_binary_keystore(path, &bytes);
        serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
    }
}

fn decode_hex_strict(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    let no_prefix = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let clean: String = no_prefix
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if !clean.len().is_multiple_of(2) {
        return Err(format!(
            "Hex payload has odd nibble count ({} hex characters)",
            clean.len()
        ));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for (idx, chunk) in clean.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        if !chunk[0].is_ascii_hexdigit() || !chunk[1].is_ascii_hexdigit() {
            return Err(format!("Invalid non-hexadecimal byte at byte offset {}", idx));
        }
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| format!("Invalid UTF-8 byte in hex at byte index {}", idx))?;
        let byte = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("Invalid hexadecimal byte '{}' at byte offset {}", pair, idx))?;
        out.push(byte);
    }
    Ok(out)
}


