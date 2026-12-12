#![forbid(unsafe_code)]

use pqcanary_core::scanner::orchestrator::{MasterOrchestrator, ComprehensiveFinding};

/// Execute the full multi-engine scan on the given directory.
/// Returns a serialized list of ComprehensiveFinding (JSON-compatible via Serde).
struct TauriTempRepoGuard(std::path::PathBuf);

impl Drop for TauriTempRepoGuard {
    fn drop(&mut self) {
        pqcanary_core::scanner::git_cloner::GitRepositoryFetcher::cleanup_temp_dir(&self.0);
    }
}

/// Execute the full multi-engine scan on a local directory OR a remote GitHub/Git repository.
/// Returns a serialized list of ComprehensiveFinding (JSON-compatible via Serde).
#[tauri::command]
async fn execute_scan(target_dir: String) -> Result<Vec<ComprehensiveFinding>, String> {
    let target = target_dir.trim().to_string();
    if pqcanary_core::scanner::git_cloner::GitRepositoryFetcher::is_git_repository_url(&target) {
        let fetcher = pqcanary_core::scanner::git_cloner::GitRepositoryFetcher::new();
        let cloned_path = fetcher.fetch_repository(&target).await
            .map_err(|e| format!("Remote Git fetch failed for '{}': {}", target, e))?;

        tauri::async_runtime::spawn_blocking(move || {
            let _cleanup_guard = TauriTempRepoGuard(cloned_path.clone());
            let path_str = cloned_path.to_string_lossy().into_owned();
            let orchestrator = MasterOrchestrator::new(&path_str);
            let mut results = orchestrator.execute_full_scan();
            for f in &mut results {
                if let Ok(rel) = std::path::Path::new(&f.file_path).strip_prefix(&cloned_path) {
                    f.file_path = rel.to_string_lossy().to_string();
                }
            }
            results
        })
        .await
        .map_err(|e| format!("Scan task panicked: {}", e))
    } else if pqcanary_core::api::is_likely_web_url_or_domain(&target) {
        Ok(pqcanary_core::api::audit_remote_url(&target).await)
    } else {
        let safe_dir = pqcanary_core::api::validate_existing_local_path(&target)
            .map_err(|e| e.description)?;
        tauri::async_runtime::spawn_blocking(move || MasterOrchestrator::new(&safe_dir).execute_full_scan())
            .await
            .map_err(|e| format!("Scan task panicked: {}", e))
    }
}

/// Export scan findings as an OASIS SARIF 2.1.0 JSON document for GitHub Code Scanning
#[tauri::command]
async fn export_sarif(findings: Vec<ComprehensiveFinding>, repository: Option<String>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use pqcanary_core::scanner::sarif::SarifGenerator;
        let sarif = SarifGenerator::generate_sarif(&findings, repository.as_deref());
        serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("SARIF export task panicked: {}", e))?
}

/// Compare current findings against a baseline report (JSON or SARIF 2.1.0)
#[tauri::command]
async fn compare_baseline(
    findings: Vec<ComprehensiveFinding>,
    baseline_content: String,
) -> Result<pqcanary_core::scanner::baseline::BaselineComparisonReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use pqcanary_core::scanner::baseline::BaselineEngine;
        let baseline_findings = BaselineEngine::parse_baseline_content(&baseline_content)?;
        Ok(BaselineEngine::compare(&findings, &baseline_findings))
    })
    .await
    .map_err(|e| format!("Baseline compare task panicked: {}", e))?
}

/// Export CycloneDX 1.7 Cryptographic Bill of Materials (CBOM)
#[tauri::command]
async fn export_cbom(findings: Vec<ComprehensiveFinding>, target: Option<String>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use pqcanary_core::scanner::cbom::CbomGenerator;
        let cbom = CbomGenerator::generate_cbom(&findings, target.as_deref().unwrap_or("workspace"));
        serde_json::to_string_pretty(&cbom).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("CBOM export task panicked: {}", e))?
}

/// Diff two CycloneDX 1.7 CBOM JSON strings for semantic cryptographic drift/downgrade regressions
#[tauri::command]
async fn diff_cbom(
    base_json: String,
    target_json: String,
) -> Result<pqcanary_core::scanner::cbom_diff::CbomDriftReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        pqcanary_core::scanner::cbom_diff::CbomDiffEngine::diff_json_strings(&base_json, &target_json)
    })
    .await
    .map_err(|e| format!("CBOM diff task panicked: {}", e))?
}

/// Execute exact unitary statevector quantum circuit simulation
#[tauri::command]
async fn simulate_quantum_circuit(
    num_qubits: u32,
    target_state: Option<String>,
    shots: Option<u32>,
) -> Result<pqcanary_core::omega::qpu_offload::QuantumSimulationReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use pqcanary_core::omega::qpu_offload::QpuOffloadEngine;
        let engine = QpuOffloadEngine::new(None);
        let target = target_state.unwrap_or_else(|| "101".to_string());
        engine.simulate_statevector(num_qubits, &target, shots.unwrap_or(1024))
    })
    .await
    .map_err(|e| format!("Simulation task panicked: {}", e))
}

/// Analyze explicit Control Flow Graph (CFG) and compute McCabe complexity
#[tauri::command]
async fn analyze_cfg_graph(source_code: String) -> Result<pqcanary_core::refactor::cognitive_security::ControlFlowGraph, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use pqcanary_core::refactor::cognitive_security::CognitiveSecurityAnalyzer;
        let analyzer = CognitiveSecurityAnalyzer::new();
        analyzer.build_cfg(&source_code)
    })
    .await
    .map_err(|e| format!("CFG analysis task panicked: {}", e))
}

/// Runs the concolic symbolic execution engine on a specific source code snippet.
/// Returns the first provable vulnerability as a string, or None if safe.
/// Note: Requires `z3` to be installed and on PATH. Returns an error string gracefully if absent.
#[tauri::command]
async fn test_concolic(snippet: String) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let orchestrator = MasterOrchestrator::new(".");
        match orchestrator.execute_concolic_target(&snippet) {
            Some(msg) if msg.contains("No exploitable") => Ok(None),
            Some(msg) if msg.starts_with("Concolic engine error:") => Err(msg),
            other => Ok(other),
        }
    })
    .await
    .map_err(|e| format!("Concolic task panicked: {}", e))?
}

/// Runs the formal WebAssembly linear memory sandbox test, demonstrating
/// detection of heap overflows and use-after-free bugs.
#[tauri::command]
async fn run_memory_sandbox() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let orchestrator = MasterOrchestrator::new(".");
        orchestrator.run_memory_sandbox_test()
    })
    .await
    .map_err(|e| format!("Memory sandbox task panicked: {}", e))
}

/// Computes Halstead software metrics and McCabe cyclomatic complexity for a code snippet.
/// These metrics mathematically quantify how difficult code is to understand and audit.
#[tauri::command]
async fn test_cognitive_security(snippet: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use pqcanary_core::refactor::cognitive_security::CognitiveSecurityAnalyzer;
        let analyzer = CognitiveSecurityAnalyzer::new();
        let metrics = analyzer.analyze_halstead(&snippet);
        let cyclo = analyzer.compute_cyclomatic_complexity(&snippet);
        let cfg = analyzer.build_cfg(&snippet);

        format!(
            "Control Flow Graph & Cognitive Security:\n\
             ─────────────────────────────────────────\n\
             CFG Basic Blocks (N):    {}\n\
             CFG Edges (E):           {}\n\
             Connected Components (P):{}\n\
             McCabe Complexity (M):   {} (M = E - N + 2P)\n\
             \n\
             Halstead Complexity Metrics:\n\
             ─────────────────────────────\n\
             Vocabulary (n):    {}\n\
             Length (N):        {}\n\
             Volume (V):        {:.2}\n\
             Difficulty (D):    {:.2}\n\
             Effort (E):        {:.2}\n\
             Time to program:   {:.1} seconds\n\
             Estimated bugs (B):{:.4}\n\
             \n\
             Security Evaluation:\n\
             {}",
            cfg.blocks.len(), cfg.edges.len(), cfg.count_connected_components(), cyclo,
            metrics.vocabulary(), metrics.length(),
            metrics.volume(), metrics.difficulty(), metrics.effort(),
            metrics.time_required(), metrics.delivered_bugs(),
            if cyclo > 20 { "RISK: Cyclomatic complexity > 20. High audit burden." }
            else if cyclo > 10 { "WARNING: Cyclomatic complexity > 10. Consider refactoring." }
            else { "ACCEPTABLE: Cyclomatic complexity within safe bounds." }
        )
    })
    .await
    .map_err(|e| format!("Cognitive security task panicked: {}", e))
}

/// Simulates the Landauer thermodynamic limit for configured or default circuit parameters.
/// Determines whether the thermal dissipation is detectable via IR side-channel attacks.
#[tauri::command]
fn test_thermodynamics(
    temperature_kelvin: Option<f64>,
    gates: Option<usize>,
    erased: Option<usize>,
) -> Result<String, String> {
    use pqcanary_core::omega::thermodynamics::ThermodynamicsAnalyzer;
    let temp = temperature_kelvin.unwrap_or(300.0);
    let total_gates = gates.unwrap_or(10_000);
    let erased_bits = erased.unwrap_or(4_000);
    let analyzer = ThermodynamicsAnalyzer::new(temp);
    let report = analyzer.simulate_landauer_limit(total_gates, erased_bits);
    Ok(format!(
        "Thermodynamic Security Profile (Landauer Limit):\n\
         ─────────────────────────────────────────────────\n\
         Temperature:              {:.1} K ({:.1} °C)\n\
         Landauer limit (per bit): {:.3e} J/bit\n\
         Total heat dissipation:   {:.3e} J ({:.4} fJ)\n\
         Irreversible gate ratio:  {:.1}%\n\
         Thermal SCA risk:         {}",
        report.temperature_kelvin,
        report.temperature_kelvin - 273.15,
        report.landauer_limit_joules,
        report.total_dissipation_joules,
        report.total_dissipation_femtojoules,
        report.irreversible_fraction * 100.0,
        if report.thermal_side_channel_risk {
            "YES — dissipation detectable by IR camera / Peltier sensor (>1 fJ)"
        } else {
            "NO  — dissipation below detectable threshold"
        }
    ))
}

/// Classify a cryptographic algorithm and export its Lean 4 formal proof obligations.
#[tauri::command]
fn classify_algorithm(algorithm: String) -> Result<String, String> {
    use pqcanary_core::omega::hott_prover::HottProver;
    let prover = HottProver::new();
    let classification = prover.classify_algorithm(&algorithm);
    Ok(classification.severity_message())
}

/// Export the full Lean 4 formal proof file for a cryptographic algorithm.
#[tauri::command]
fn export_hott_proof(algorithm: String) -> Result<String, String> {
    use pqcanary_core::omega::hott_prover::HottProver;
    let prover = HottProver::new();
    Ok(prover.export_lean_proof(&algorithm))
}

/// Generate a unified diff patch applying automated cryptographic remediation rules
/// to a provided source file.
#[tauri::command]
async fn generate_patch(file_path: String, source: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use pqcanary_core::refactor::autonomous_pr::SemanticPatcher;
        let patcher = SemanticPatcher::new();
        let result = patcher.patch_file(&file_path, &source);
        if result.is_changed() {
            format!(
                "Rules applied:\n{}\n\nDiff:\n{}",
                result.rules_applied.join("\n"),
                result.unified_diff
            )
        } else {
            "No vulnerable patterns detected. Source is already compliant.".to_string()
        }
    })
    .await
    .map_err(|e| format!("Patch generation task panicked: {}", e))
}

/// Probe a live network endpoint (TLS 1.3, STARTTLS smtp/imap/pop3/postgres/ldap, or bounded IPv4 CIDR /24..=/32).
#[tauri::command]
async fn probe_tls(
    target: String,
    port: Option<u16>,
    starttls: Option<String>,
    concurrency: Option<usize>,
) -> Result<serde_json::Value, String> {
    use pqcanary_core::scanner::network_tls::{NetworkTlsProbe, StartTlsProtocol};
    let starttls_proto = match starttls.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(StartTlsProtocol::parse(raw)?),
        None => None,
    };
    let is_cidr = target
        .trim()
        .split_once('/')
        .is_some_and(|(lhs, rhs)| lhs.parse::<std::net::Ipv4Addr>().is_ok() && rhs.parse::<u32>().is_ok());
    if is_cidr {
        let p = port
            .or_else(|| starttls_proto.map(|pr| pr.default_port()))
            .unwrap_or(443);
        let rep = NetworkTlsProbe::sweep_cidr(target.trim(), p, starttls_proto, concurrency.unwrap_or(8)).await?;
        return serde_json::to_value(&rep).map_err(|e| e.to_string());
    }
    pqcanary_core::api::validate_network_target_async(&target).await?;
    let (host, parsed_port) = NetworkTlsProbe::parse_target(&target);
    let explicit_port = target.trim().rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        && target.trim().parse::<std::net::Ipv6Addr>().is_err();
    let p = port.unwrap_or_else(|| {
        if explicit_port {
            parsed_port
        } else if let Some(proto) = starttls_proto {
            proto.default_port()
        } else {
            parsed_port
        }
    });
    let res = match starttls_proto {
        Some(proto) => NetworkTlsProbe::probe_starttls(&host, p, proto).await,
        None => NetworkTlsProbe::probe_endpoint(&host, p).await,
    }
    .map_err(|e| format!("TLS probe failed: {}", e))?;
    serde_json::to_value(&res).map_err(|e| e.to_string())
}

/// Probe a live SSH server over TCP for Post-Quantum hybrid key exchange (sntrup761 / mlkem768).
#[tauri::command]
async fn probe_ssh(target: String, port: Option<u16>) -> Result<pqcanary_core::scanner::network_ssh::SshProbeResult, String> {
    pqcanary_core::api::validate_network_target_async(&target).await?;
    use pqcanary_core::scanner::network_ssh::NetworkSshProbe;
    let (host, parsed_port) = NetworkSshProbe::parse_target(&target);
    let p = port.unwrap_or(parsed_port);
    NetworkSshProbe::probe_endpoint(&host, p).await
        .map_err(|e| format!("SSH probe failed: {}", e))
}

/// Export scan findings as standalone HTML dashboard.
#[tauri::command]
async fn export_html_report(findings: Vec<ComprehensiveFinding>, target: Option<String>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use pqcanary_core::scanner::reporters::HtmlReporter;
        HtmlReporter::generate(&findings, target.as_deref().unwrap_or("Workspace"))
    })
    .await
    .map_err(|e| format!("HTML export task panicked: {}", e))
}

/// Export scan findings as GitHub PR Markdown comment table.
#[tauri::command]
async fn export_markdown_report(findings: Vec<ComprehensiveFinding>, target: Option<String>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use pqcanary_core::scanner::reporters::MarkdownReporter;
        MarkdownReporter::generate(&findings, target.as_deref().unwrap_or("Workspace"))
    })
    .await
    .map_err(|e| format!("Markdown export task panicked: {}", e))
}

/// Export scan findings as RFC 4180 CSV spreadsheet.
#[tauri::command]
async fn export_csv_report(findings: Vec<ComprehensiveFinding>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use pqcanary_core::scanner::reporters::CsvReporter;
        CsvReporter::generate(&findings)
    })
    .await
    .map_err(|e| format!("CSV export task panicked: {}", e))
}

/// Evaluate CycloneDX 1.7 CBOM against OPA / NIST SP 800-53 SC-13 policies.
#[tauri::command]
async fn audit_cbom_policy(findings: Vec<ComprehensiveFinding>, target: Option<String>) -> Result<pqcanary_core::scanner::cbom::PolicyEvaluationReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use pqcanary_core::scanner::cbom::CbomGenerator;
        let cbom = CbomGenerator::generate_cbom(&findings, target.as_deref().unwrap_or("Workspace"));
        CbomGenerator::evaluate_quantum_policy(&cbom)
    })
    .await
    .map_err(|e| format!("CBOM audit task panicked: {}", e))
}

/// Compute QRAMM post-quantum readiness scorecard and practice distribution.
#[tauri::command]
async fn calculate_qramm(findings: Vec<ComprehensiveFinding>) -> Result<pqcanary_core::scanner::qramm::QrammScore, String> {
    tauri::async_runtime::spawn_blocking(move || {
        pqcanary_core::scanner::qramm::QrammEngine::calculate_score(&findings)
    })
    .await
    .map_err(|e| format!("QRAMM task panicked: {}", e))
}

#[tauri::command]
async fn audit_host_cryptography() -> Result<pqcanary_core::scanner::os_crypto::HostCryptoAuditReport, String> {
    tauri::async_runtime::spawn_blocking(pqcanary_core::scanner::os_crypto::OsCryptoAuditor::audit_host)
        .await
        .map_err(|e| format!("Host audit task panicked: {}", e))
}

/// Disassemble compiled native binary (.exe, .dll, ELF) and scan machine-code crypto constants
#[tauri::command]
async fn scan_binary_file(
    file_name: String,
    file_path: Option<String>,
    base64_content: Option<String>,
) -> Result<pqcanary_core::scanner::binary_scanner::BinaryInspectionReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if let Some(ref b64) = base64_content {
            let bytes = pqcanary_core::api::decode_strict_base64(b64)?;
            return Ok(pqcanary_core::scanner::binary_scanner::BinaryScanner::scan_buffer(&file_name, &bytes));
        }
        if let Some(ref p) = file_path {
            use std::io::Read;
            let safe_path = pqcanary_core::api::validate_existing_local_path(p)
                .map_err(|e| e.description)?;
            let path_obj = std::path::Path::new(&safe_path);
            if !path_obj.is_file() {
                return Err(format!("Target '{}' is not a regular file.", safe_path));
            }
            let file = std::fs::File::open(&safe_path)
                .map_err(|e| format!("Failed to open binary '{}': {}", safe_path, e))?;
            let mut bytes = Vec::new();
            file.take(50 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| format!("Failed to read binary '{}': {}", safe_path, e))?;
            if bytes.is_empty() {
                return Err("Target binary file is empty.".to_string());
            }
            if bytes.len() > 50 * 1024 * 1024 {
                return Err("Binary exceeds 50 MiB desktop inspection limit.".to_string());
            }
            let resolved_name = path_obj
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .filter(|n| !n.is_empty())
                .unwrap_or(file_name);
            return Ok(pqcanary_core::scanner::binary_scanner::BinaryScanner::scan_buffer(&resolved_name, &bytes));
        }
        Err("No valid binary path or base64 payload provided for disassembly.".to_string())
    })
    .await
    .map_err(|e| format!("Binary scan task panicked: {}", e))?
}

/// Evaluate Mosca's Theorem (X + Y > Z) HNDL risk and generate migration playbooks
#[tauri::command]
fn evaluate_hndl_risk(migration_years: Option<f32>, shelf_life_years: Option<f32>, crqc_horizon_years: Option<f32>) -> Result<pqcanary_core::scanner::hndl_advisor::HndlEvaluationReport, String> {
    Ok(pqcanary_core::scanner::hndl_advisor::HndlAdvisor::evaluate_risk(migration_years, shelf_life_years, crqc_horizon_years))
}

/// Audit live running OS processes for active cryptographic library handles
#[tauri::command]
async fn audit_runtime_processes() -> Result<pqcanary_core::scanner::runtime_tracer::RuntimeProcessAuditReport, String> {
    tauri::async_runtime::spawn_blocking(pqcanary_core::scanner::runtime_tracer::RuntimeProcessAuditor::audit_system_processes)
        .await
        .map_err(|e| format!("Runtime audit task panicked: {}", e))
}

/// Query the 199 built-in cryptographic rule catalog with optional filters.
#[tauri::command]
async fn get_rules(
    category: Option<String>,
    severity: Option<String>,
    quantum_risk: Option<String>,
) -> Result<Vec<pqcanary_core::scanner::patterns::PatternDefinition>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let defs = pqcanary_core::scanner::patterns::get_all_pattern_definitions();
        defs.into_iter().filter(|d| {
            if let Some(ref cat) = category {
                let trimmed = cat.trim();
                if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("all")
                    && !d.category.to_lowercase().contains(&trimmed.to_lowercase())
                {
                    return false;
                }
            }
            if let Some(ref sev) = severity {
                let trimmed = sev.trim();
                if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("all")
                    && !d.severity.eq_ignore_ascii_case(trimmed)
                {
                    return false;
                }
            }
            if let Some(ref qr) = quantum_risk {
                let trimmed = qr.trim();
                if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("all")
                    && !d.quantum_risk.as_str().eq_ignore_ascii_case(trimmed)
                {
                    return false;
                }
            }
            true
        }).collect()
    })
    .await
    .map_err(|e| format!("Rule lookup task panicked: {}", e))
}

/// Audit cloud KMS key specifications and Terraform infrastructure
#[tauri::command]
async fn audit_cloud_kms(content: String) -> Result<pqcanary_core::scanner::cloud_kms::CloudKmsAuditReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_raw_content(&content)
    })
    .await
    .map_err(|e| format!("Cloud KMS audit task panicked: {}", e))
}

/// Retrieve distributed PQMesh fleet summary
#[tauri::command]
async fn get_mesh_summary() -> Result<pqcanary_core::scanner::mesh::FleetMeshSummary, String> {
    Ok(pqcanary_core::scanner::mesh::FleetMeshBus::get_summary().await)
}

/// Broadcast a security alert across all connected operational mediums in the mesh
#[tauri::command]
async fn broadcast_mesh_event(title: String, details: String, severity: Option<String>) -> Result<(), String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    let evt = pqcanary_core::scanner::mesh::MeshEvent {
        event_id: pqcanary_core::scanner::mesh::FleetMeshBus::next_event_id("desktop"),
        timestamp_epoch: now,
        source_node_id: "tauri-desktop-local".to_string(),
        source_medium: pqcanary_core::scanner::mesh::OperationalMedium::TauriDesktop,
        event_type: pqcanary_core::scanner::mesh::MeshEventType::DirectCommand,
        title,
        details,
        severity: severity.unwrap_or_else(|| "INFO".to_string()),
        payload_json: None,
    };
    pqcanary_core::scanner::mesh::FleetMeshBus::broadcast_event(evt).await;
    Ok(())
}

/// Live SSRF-validated TCP/TLS 1.3 post-quantum downgrade probe directly from native Desktop app
#[tauri::command]
async fn probe_downgrade_live(
    target: String,
) -> Result<pqcanary_core::scanner::downgrade_sim::DowngradeSimulationReport, String> {
    pqcanary_core::scanner::downgrade_sim::DowngradeSimulator::probe_downgrade_live(&target).await
}

/// Live 3-suite TLS 1.3 PQC handshake latency profiler directly from native Desktop app
#[tauri::command]
async fn profile_pqc_latency_live(
    target: String,
    samples: Option<usize>,
) -> Result<pqcanary_core::scanner::pqc_latency_profiler::PqcLatencyProfileReport, String> {
    let n = samples.unwrap_or(5).clamp(3, 50);
    pqcanary_core::scanner::pqc_latency_profiler::PqcLatencyProfiler::profile_endpoint_live(&target, n).await
}

/// Empirical Dudect Welch's t-test over real FIPS 203/204 primitives directly in native Desktop app
#[tauri::command]
async fn verify_constant_time_live(
    routine: String,
    samples: Option<usize>,
) -> Result<pqcanary_core::scanner::constant_time::ConstantTimeReport, String> {
    let n = samples.unwrap_or(500).clamp(30, 10_000);
    tauri::async_runtime::spawn_blocking(move || {
        pqcanary_core::scanner::constant_time::ConstantTimeVerifier::audit_library(&routine, n)
    })
    .await
    .map_err(|e| format!("Constant-time verification task panicked: {}", e))
}

/// 8-language cross-file CHA/flow-sensitive/reflection cryptographic dataflow engine
#[tauri::command]
async fn analyze_dataflow(
    files: Vec<(String, String)>,
) -> Result<pqcanary_core::scanner::dataflow_engine::DataflowAuditReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        pqcanary_core::scanner::dataflow_engine::InterproceduralDataflowEngine::analyze_files(&files)
    })
    .await
    .map_err(|e| format!("Dataflow analysis task panicked: {}", e))
}

/// Ingest live runtime cryptographic JSONL telemetry from C LD_PRELOAD, JVM, eBPF, or Windows DLL agents
#[tauri::command]
async fn ingest_runtime_telemetry(
    jsonl: String,
) -> Result<pqcanary_core::scanner::runtime_telemetry::RuntimeTelemetryReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        pqcanary_core::scanner::runtime_telemetry::RuntimeTelemetryEngine::ingest_jsonl(&jsonl)
    })
    .await
    .map_err(|e| format!("Runtime telemetry ingestion task panicked: {}", e))
}

/// Verify an IETF PLANTS Merkle Tree Certificate (MTC) RFC 6962 inclusion proof
#[tauri::command]
async fn verify_mtc_inclusion(
    proof_json: String,
) -> Result<pqcanary_core::scanner::mtc_verifier::MtcVerificationResult, String> {
    let proof: pqcanary_core::scanner::mtc_verifier::MtcInclusionProof =
        serde_json::from_str(&proof_json).map_err(|e| format!("Invalid MTC proof JSON: {}", e))?;
    pqcanary_core::scanner::mtc_verifier::MtcVerifier::verify_inclusion_proof(&proof)
}

/// Unpack and audit enterprise keystores (.jks, .jceks, .p12, .pfx, .p7b, OpenSSH, K8s TLS Secrets)
#[tauri::command]
async fn scan_keystore(
    file_name: Option<String>,
    file_path: Option<String>,
    base64_content: Option<String>,
    text_content: Option<String>,
) -> Result<pqcanary_core::scanner::keystore_scanner::KeystoreAuditReport, String> {
    if let Some(b64) = base64_content {
        let fname = file_name.unwrap_or_else(|| "keystore.jks".to_string());
        let bytes = pqcanary_core::api::decode_strict_base64(&b64)?;
        return tauri::async_runtime::spawn_blocking(move || {
            pqcanary_core::scanner::keystore_scanner::KeystoreScanner::scan_binary_keystore(&fname, &bytes)
        })
        .await
        .map_err(|e| format!("Keystore scan task panicked: {}", e));
    }
    if let Some(txt) = text_content {
        let fname = file_name.unwrap_or_else(|| "authorized_keys".to_string());
        return tauri::async_runtime::spawn_blocking(move || {
            pqcanary_core::scanner::keystore_scanner::KeystoreScanner::scan_text_keystore(std::path::Path::new(&fname), &txt)
        })
        .await
        .map_err(|e| format!("Keystore scan task panicked: {}", e));
    }
    if let Some(p) = file_path {
        let safe = pqcanary_core::api::validate_existing_local_path(&p).map_err(|e| e.description)?;
        return tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
            let meta = std::fs::metadata(&safe).map_err(|e| e.to_string())?;
            if meta.len() > 50 * 1024 * 1024 {
                return Err("Keystore file exceeds 50 MiB limit.".to_string());
            }
            let bytes = std::fs::read(&safe).map_err(|e| e.to_string())?;
            Ok(pqcanary_core::scanner::keystore_scanner::KeystoreScanner::scan_binary_keystore(&safe, &bytes))
        })
        .await
        .map_err(|e| format!("Keystore scan task panicked: {}", e))?;
    }
    Err("Provide base64_content, text_content, or file_path.".to_string())
}

/// Analyze compiler-emitted LLVM IR (.ll SSA) or compiled JVM bytecode (.class / .jar / .war)
#[tauri::command]
async fn analyze_compiler_ir(
    file_name: Option<String>,
    ir_source: Option<String>,
    file_path: Option<String>,
) -> Result<serde_json::Value, String> {
    if let Some(src) = ir_source {
        let fname = file_name.unwrap_or_else(|| "module.ll".to_string());
        return tauri::async_runtime::spawn_blocking(move || {
            let rep = pqcanary_core::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::analyze_ir(&fname, &src);
            let findings = pqcanary_core::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::to_comprehensive_findings(&rep);
            serde_json::json!({ "kind": "llvm_ir", "report": rep, "findings": findings })
        })
        .await
        .map_err(|e| format!("LLVM IR analysis task panicked: {}", e));
    }
    if let Some(p) = file_path {
        let safe = pqcanary_core::api::validate_existing_local_path(&p).map_err(|e| e.description)?;
        return tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, String> {
            let meta = std::fs::metadata(&safe).map_err(|e| e.to_string())?;
            if meta.len() > 50 * 1024 * 1024 {
                return Err("Artifact exceeds 50 MiB limit.".to_string());
            }
            let ext = std::path::Path::new(&safe)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "ll" {
                let src = std::fs::read_to_string(&safe).map_err(|e| e.to_string())?;
                let rep = pqcanary_core::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::analyze_ir(&safe, &src);
                let findings = pqcanary_core::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::to_comprehensive_findings(&rep);
                Ok(serde_json::json!({ "kind": "llvm_ir", "report": rep, "findings": findings }))
            } else if ext == "class" {
                let bytes = std::fs::read(&safe).map_err(|e| e.to_string())?;
                let rep = pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_class_bytes(&safe, &bytes)?;
                let findings = pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep);
                Ok(serde_json::json!({ "kind": "jvm_class", "report": rep, "findings": findings }))
            } else if ext == "jar" || ext == "war" {
                let bytes = std::fs::read(&safe).map_err(|e| e.to_string())?;
                let rep = pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_jar_bytes(&safe, &bytes)?;
                let findings = pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep);
                Ok(serde_json::json!({ "kind": "jvm_jar", "report": rep, "findings": findings }))
            } else {
                Err("Unsupported artifact extension; expected .ll, .class, .jar, or .war.".to_string())
            }
        })
        .await
        .map_err(|e| format!("Compiler-IR task panicked: {}", e))?;
    }
    Err("Provide ir_source or file_path.".to_string())
}

/// SSRF-validated live HashiCorp Vault Transit Engine key audit (reads VAULT_TOKEN from host env if token omitted)
#[tauri::command]
async fn audit_live_vault(
    vault_addr: String,
    mount: Option<String>,
    token: Option<String>,
) -> Result<pqcanary_core::scanner::cloud_kms::CloudKmsAuditReport, String> {
    let tok = token
        .filter(|t| !t.trim().is_empty())
        .or_else(|| std::env::var("VAULT_TOKEN").ok())
        .unwrap_or_default();
    let m = mount.as_deref().unwrap_or("transit");
    pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_live_vault(&vault_addr, &tok, m).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if let Err(e) = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            execute_scan,
            export_sarif,
            compare_baseline,
            export_cbom,
            diff_cbom,
            simulate_quantum_circuit,
            analyze_cfg_graph,
            test_concolic,
            run_memory_sandbox,
            test_cognitive_security,
            test_thermodynamics,
            classify_algorithm,
            export_hott_proof,
            generate_patch,
            probe_tls,
            probe_ssh,
            probe_downgrade_live,
            profile_pqc_latency_live,
            verify_constant_time_live,
            analyze_dataflow,
            ingest_runtime_telemetry,
            verify_mtc_inclusion,
            scan_keystore,
            analyze_compiler_ir,
            audit_live_vault,
            export_html_report,
            export_markdown_report,
            export_csv_report,
            audit_cbom_policy,
            calculate_qramm,
            audit_host_cryptography,
            scan_binary_file,
            evaluate_hndl_risk,
            audit_runtime_processes,
            get_rules,
            audit_cloud_kms,
            get_mesh_summary,
            broadcast_mesh_event,
        ])
        .run(tauri::generate_context!())
    {
        eprintln!("Error while running PQCanary Tauri application: {}", e);
    }
}
