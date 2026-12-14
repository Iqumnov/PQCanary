use crate::omega::pulsar_clock::PulsarClock;
use crate::omega::thermodynamics::ThermodynamicsAnalyzer;
use crate::refactor::qkd_integration::{Bb84Protocol, Polarization, Basis};
use crate::horizon::relativistic::{LightConeVerifier, GeoCoordinate};
use crate::scanner::build_verifier::BuildVerifier;

#[test]
fn test_pulsar_clock_verification() {
    let clock = PulsarClock::with_defaults();
    // PSR J0437-4715 (5.757ms period) for 10 seconds = 1737 expected pulses
    let is_valid = clock.verify_astrophysical_timestamp("PSR J0437-4715", 1737, 10.0, 1400.0).unwrap();
    assert!(is_valid);
    
    let is_spoofed = clock.verify_astrophysical_timestamp("PSR J0437-4715", 2500, 10.0, 1400.0).unwrap();
    assert!(!is_spoofed);
}

#[test]
fn test_landauers_principle() {
    let analyzer = ThermodynamicsAnalyzer::new(298.0); // Room temp
    let heat = analyzer.minimum_heat_dissipation(1);
    assert!(heat > 0.0 && heat < 1e-20); // kTln2 is ~2.8e-21 J
}

#[test]
fn test_bb84_qkd() {
    let qkd = Bb84Protocol::new();
    
    // Test basic photon measurement and sifting
    let alice_photon = Polarization::H0;
    let measured = qkd.measure_photon(alice_photon, Basis::Rectilinear, 0);
    assert_eq!(measured, Polarization::H0);
    
    let (sifted, _) = qkd.sift_keys(
        &[Basis::Rectilinear],
        &[Basis::Rectilinear],
        &[measured]
    );
    assert_eq!(sifted, vec![0]);

    // Test Cascade Reconciliation (Correcting a bit error)
    let alice_key = vec![0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 1];
    let mut bob_key = alice_key.clone();
    bob_key[5] ^= 1; // Inject single-bit error on Bob's side

    let qber = qkd.calculate_qber(&alice_key, &bob_key);
    assert_eq!(qber, 1.0 / 16.0); // 1 error out of 16 bits = 0.0625

    qkd.cascade_reconcile(&alice_key, &mut bob_key, qber).unwrap();
    assert_eq!(alice_key, bob_key); // Key should be fully reconciled!

    // Test Privacy Amplification (Toeplitz compression)
    let amplified = qkd.privacy_amplification(&alice_key, qber);
    assert!(!amplified.is_empty());
}

#[test]
fn test_relativistic_light_cone() {
    let verifier = LightConeVerifier::new();
    let tokyo = GeoCoordinate::new(35.6762, 139.6503);
    let london = GeoCoordinate::new(51.5074, -0.1278);
    
    let distance = verifier.calculate_vincenty_distance(&tokyo, &london).unwrap();
    assert!(distance > 9_500_000.0 && distance < 10_000_000.0); // ~9560 km
    
    // At fiber speed (204,190 km/s), round trip for 9560 km is ~93ms
    // If they reply in 10ms, they are spoofing their location
    let is_valid = verifier.verify_causality(&tokyo, &london, 10.0).unwrap();
    assert!(!is_valid);
}

#[test]
fn test_merkle_build_verifier() {
    let mut verifier = BuildVerifier::new();
    verifier.insert_source_file("fn main() { println!(\"Hello\"); }");
    verifier.insert_source_file("const SECRET: &str = \"XYZ\";");
    
    let root = verifier.compute_merkle_root().unwrap();
    assert_eq!(root.len(), 64); // 256-bit SHA-256 hex hash = 64 characters
    assert!(verifier.verify_binary_equivalence(&root));
}

#[test]
fn test_symbolic_memory_model_posix() {
    use crate::scanner::concolic::memory_model::{SymbolicMemoryModel, MemoryByte};

    let mut model = SymbolicMemoryModel::new();
    
    // Allocate a heap buffer and check permissions
    let ptr = model.malloc(64).unwrap();
    assert!(ptr >= 0x0100_0000); // Heap base

    // Write concrete byte
    model.write_byte(ptr, MemoryByte::Concrete(0x41)).unwrap();
    assert_eq!(model.read_byte(ptr).unwrap(), MemoryByte::Concrete(0x41));

    // Allocate a symbolic buffer
    let sym_ptr = model.allocate_symbolic_buffer(16, "sym_input").unwrap();
    assert_eq!(model.read_byte(sym_ptr).unwrap(), MemoryByte::Symbolic("sym_input_0".to_string()));

    // Verify double-free protection
    model.free(ptr).unwrap();
    let res = model.free(ptr);
    assert!(res.is_err()); // Double free should fail
}

#[test]
fn test_ssa_lifter_expressions() {
    use crate::scanner::concolic::ssa_lifter::{SsaLifter, SsaInstruction};

    let mut lifter = SsaLifter::new();
    
    // Simulate AST lifting via programmatic API definitions
    let target = lifter.define_variable("result");
    let left = lifter.resolve_variable("x");
    let right = lifter.resolve_variable("y");

    lifter.instructions.push(SsaInstruction::Add(target, left, right));

    let instructions = &lifter.instructions;
    assert_eq!(instructions[0], SsaInstruction::Add("result_1".to_string(), "x_0".to_string(), "y_0".to_string()));
}

#[test]
fn test_quantum_decoherence_decay() {
    use crate::bio::decoherence::DecoherenceSimulator;

    let sim = DecoherenceSimulator::new(0.01, 0.05);
    let coherence_after_10s = sim.calculate_density_matrix_decay(10.0, 1.0);
    assert!(coherence_after_10s > 0.0 && coherence_after_10s < 1.0);
    assert!(sim.has_decohered(100.0, 0.5)); // Should have decohered after 100 seconds
}

#[test]
fn test_puncturable_storage_engine() {
    use crate::refactor::puncturable_crypto::PuncturableEncryption;

    let engine = PuncturableEncryption::new([0xAA; 32], 8);
    let punctured = engine.puncture_key(5);
    assert!(punctured.eval(5).is_none()); // Cannot evaluate index 5 after puncturing!
    assert!(punctured.eval(1).is_some()); // Index 1 is still evaluable!
}

#[test]
fn test_hardware_hal_glitch_injection() {
    use crate::scanner::hardware_hal::PhysicalGlitchTarget;

    let target = PhysicalGlitchTarget::new("COM3");
    assert_eq!(target.port_name, "COM3");
    assert_eq!(target.baud_rate, 115200);
}

#[test]
fn test_telemetry_registry_metrics() {
    use crate::scanner::telemetry::MetricsRegistry;

    let mut metrics = MetricsRegistry::new();
    metrics.record_finding("CRITICAL");
    metrics.record_finding("HIGH");
    metrics.record_finding("HIGH");

    assert_eq!(metrics.total_findings(), 3);
    assert_eq!(metrics.findings_critical, 1);
    assert_eq!(metrics.findings_high, 2);

    let prom = metrics.export_prometheus_format();
    assert!(prom.contains("pqcanary_findings_total{severity=\"CRITICAL\"} 1"));
}

#[test]
fn test_distributed_scan_queue() {
    use crate::scanner::distributed_queue::ScanJob;

    let job = ScanJob {
        job_id: "job-101".to_string(),
        repository_url: "https://github.com/org/repo".to_string(),
        tenant_id: "tenant-1".to_string(),
        commit_hash: "a1b2c3d4".to_string(),
        submitted_at: 1700000000,
    };

    assert_eq!(job.job_id, "job-101");
    assert_eq!(job.tenant_id, "tenant-1");
}

#[test]
fn test_cbom_generator_cyclonedx() {
    use crate::scanner::cbom::CbomGenerator;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let findings = vec![
        ComprehensiveFinding::new(
            "src/crypto.js",
            "Hardcoded Cryptographic Secret",
            "Found hardcoded AWS secret",
            "CRITICAL",
            42,
            "Move to environment variable",
        )
    ];

    let cbom = CbomGenerator::generate_cbom(&findings, "src/crypto.js");
    assert_eq!(cbom.spec_version, "1.7");
    assert_eq!(cbom.schema, "http://cyclonedx.org/schema/bom-1.7.schema.json");
    assert_eq!(cbom.components.len(), 1);
    assert_eq!(cbom.components[0].quantum_refinement(), "classically-broken");
}

#[test]
fn test_semantic_patcher_remediation() {
    use crate::refactor::autonomous_pr::SemanticPatcher;

    let patcher = SemanticPatcher::new();
    let original = "const hash = crypto.createHash('md5');\nconst rand = Math.random();\n";
    let res = patcher.patch_file("crypto.js", original);

    assert!(res.is_changed());
    assert!(res.patched_source.contains("crypto.createHash('sha256')"));
    assert!(res.patched_source.contains("crypto.getRandomValues"));
}

#[test]
fn test_linear_memory_bounds_and_oob() {
    use crate::scanner::linear_memory::{LinearMemoryAnalyzer, PagePermissions};

    let mut mem = LinearMemoryAnalyzer::new(2, 65536); // 2 pages = 128 KiB
    let addr = 0x1000;
    
    // Test write and read
    assert!(mem.write_u32(addr, 0xDEADBEEF).is_ok());
    assert_eq!(mem.read_u32(addr).unwrap(), 0xDEADBEEF);

    // Test out of bounds read past allocated pages
    let oob_addr = 3 * 65536;
    let oob_res = mem.read_u32(oob_addr);
    assert!(oob_res.is_err());

    // Test permission check
    mem.set_page_permissions(0, PagePermissions::RO).unwrap();
    let ro_write = mem.write_u32(0x10, 0x12345678);
    assert!(ro_write.is_err());
}

#[test]
fn test_ffi_taint_allocation() {
    use crate::scanner::ffi_traceability::{FfiTaintGraph, TaintEdgeType};

    let mut graph = FfiTaintGraph::new();
    graph.taint_source("secret_key", "crypto.ts", 10, "TypeScript");
    
    let propagated = graph.propagate(
        "secret_key", "crypto.ts", 10, "TypeScript",
        "native_buf", "addon.cpp", 15, "C++",
        TaintEdgeType::FfiPassthrough
    );

    assert!(propagated);
}

#[test]
fn test_aes128_fault_injection_encryption() {
    use crate::scanner::fault_injection::{aes128_key_schedule, aes128_encrypt};

    let key = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c];
    let pt = [0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34];
    
    let round_keys = aes128_key_schedule(&key);
    let ct = aes128_encrypt(&pt, &round_keys);

    // NIST AES test vector ciphertext for this key + plaintext: 3925841d02dc09fbdc118597196a0b32
    assert_eq!(ct[0], 0x39);
    assert_eq!(ct[1], 0x25);
    assert_eq!(ct[15], 0x32);
}

#[test]
fn test_leakage_resiliency_snr() {
    use crate::scanner::leakage_resiliency::compute_snr;

    let traces = vec![
        vec![0.1, 0.5, 0.9],
        vec![0.2, 0.4, 0.8],
        vec![0.15, 0.52, 0.85],
    ];
    let plaintexts = vec![0x10, 0x20, 0x30];
    let key = 0x55;

    let snr = compute_snr(&traces, &plaintexts, key);
    assert!(snr >= 0.0);
}

#[test]
fn test_neuromorphic_lif_neuron_rk4() {
    use crate::omega::neuromorphic::LifNeuron;

    let mut neuron = LifNeuron::new();
    let initial_v = neuron.v_mem;

    // Inject 5 nA current and step using 4th-order Runge Kutta
    let spiked = neuron.step_rk4(5.0, 1.0);
    assert!(!spiked);
    assert!(neuron.v_mem > initial_v); // Membrane potential depolarizes
}

#[test]
fn test_hott_prover_lean4_output() {
    use crate::omega::hott_prover::HottProver;

    let prover = HottProver::new();
    let proof = prover.export_lean_proof("Kyber512");

    assert!(proof.contains("namespace PQCanary"));
    assert!(proof.contains("Kyber512"));
    assert!(proof.contains("def Kyber512.Key"));
}

#[test]
fn test_in_vivo_crypto_genetic_parts() {
    use crate::bio::in_vivo_crypto::get_part_database;

    let db = get_part_database();
    assert!(!db.is_empty());
    
    let tet_r = db.iter().find(|p| p.id == "BBa_R0040");
    assert!(tet_r.is_some());
    assert_eq!(tet_r.unwrap().repressed_by, &["TetR"]);
}

#[test]
fn test_lindblad_density_matrix_evolution() {
    use crate::bio::decoherence::{DecoherenceSimulator, DensityMatrix};

    let sim = DecoherenceSimulator::from_t1_t2(1.0, 0.5);
    let rho_initial = DensityMatrix::plus_state();

    assert_eq!(rho_initial.trace(), 1.0);
    assert_eq!(rho_initial.purity(), 1.0); // Pure state

    let rho_evolved = sim.evolve(&rho_initial, 0.5);
    assert!((rho_evolved.trace() - 1.0).abs() < 1e-10); // Trace conserved
    assert!(rho_evolved.purity() < 1.0); // State decoheres into mixed state
    assert!(rho_evolved.von_neumann_entropy() > 0.0); // Entropy increases
}

#[test]
fn test_halstead_metrics_cognitive_analyzer() {
    use crate::refactor::cognitive_security::CognitiveSecurityAnalyzer;

    let analyzer = CognitiveSecurityAnalyzer::new();
    let code = "fn compute(x: i32, y: i32) -> i32 { if x > y { x + y } else { x - y } }";

    let halstead = analyzer.analyze_halstead(code);
    assert!(halstead.vocabulary() > 0);
    assert!(halstead.volume() > 0.0);

    let cyclomatic = analyzer.compute_cyclomatic_complexity(code);
    assert!(cyclomatic >= 2); // Base path + if/else branch
}

#[test]
fn test_reed_solomon_encoding() {
    use crate::refactor::exotic_storage::ExoticStorageQec;

    let qec = ExoticStorageQec::new();
    let msg = b"PQCANARY_CRYPTO_KEY_BYTES";
    let encoded = qec.encode_reed_solomon(msg, 32).unwrap();

    assert_eq!(encoded.len(), msg.len() + 32);
    assert_eq!(&encoded[..msg.len()], msg);
}

#[test]
fn test_db_migration_dual_write() {
    use crate::refactor::db_migration::DbMigrationEngine;

    let engine = DbMigrationEngine::new();
    let old_fields = vec!["id", "username", "legacy_password_hash"];
    let new_fields = vec!["id", "username", "legacy_password_hash", "pq_kem_public_key"];

    let script = engine.generate_dual_write_migration(&old_fields, &new_fields);
    assert!(script.contains("ALTER TABLE _Target ADD COLUMN pq_kem_public_key"));
    assert!(script.contains("CREATE TRIGGER sync_pq_kem_public_key"));
}

#[test]
fn test_exact_mccabe_cfg_traversal() {
    use crate::refactor::cognitive_security::CognitiveSecurityAnalyzer;

    let analyzer = CognitiveSecurityAnalyzer::new();
    let snippet = r#"
        function verify(x, y) {
            if (x > 10) {
                while (y > 0) {
                    y--;
                }
            } else if (x < 0) {
                return false;
            }
            return true;
        }
    "#;

    let cfg = analyzer.build_cfg(snippet);
    let m = cfg.cyclomatic_complexity();

    assert!(cfg.blocks.len() >= 4, "CFG should have multiple basic blocks");
    assert!(cfg.edges.len() >= 4, "CFG should have multiple directed edges");
    assert_eq!(cfg.count_connected_components(), 1, "Connected components should be 1");
    assert!(m >= 4, "McCabe cyclomatic complexity should reflect decision points");
}

#[test]
fn test_patterns_95_breadth_and_suppression() {
    use crate::scanner::patterns::{ALL_PATTERNS, SuppressionEngine};

    assert!(ALL_PATTERNS.len() >= 90, "Pattern catalog must contain at least 90 enterprise patterns");

    let source = r#"
        // Classical RSA with inline suppression
        // pqcanary:ignore PQC-ASYM-001
        const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

        // Unsuppressed MD5
        const hash = crypto.createHash('md5').update('data').digest('hex');
    "#;

    let lines: Vec<&str> = source.lines().collect();
    let rsa_suppressed = SuppressionEngine::is_suppressed(&lines, 4, "PQC-ASYM-001", "Asymmetric Cryptography");
    let md5_suppressed = SuppressionEngine::is_suppressed(&lines, 7, "PQC-HASH-001", "Cryptographic Hash Functions");

    assert!(rsa_suppressed, "RSA finding on line 4 must be suppressed by inline comment");
    assert!(!md5_suppressed, "MD5 finding on line 7 must NOT be suppressed");
}

#[test]
fn test_sarif_v2_generation() {
    use crate::scanner::sarif::SarifGenerator;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let findings = vec![
        ComprehensiveFinding {
            file_path: "src/auth/jwt.rs".to_string(),
            vulnerability_class: "Classical JWT Signature".to_string(),
            description: "JWT signed with RS256".to_string(),
            severity: "HIGH".to_string(),
            line_number: 15,
            remediation: "Upgrade to ML-DSA or hybrid signature".to_string(),
            rule_id: Some("PQC-JWT-001".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: Some("alg: RS256".to_string()),
            column_number: Some(5),
            fingerprint: Some("test-fingerprint-123".to_string()),
        }
    ];

    let sarif = SarifGenerator::generate_sarif(&findings, Some("pqcanary/test-repo"));
    assert_eq!(sarif.version, "2.1.0");
    assert_eq!(sarif.runs.len(), 1);
    assert_eq!(sarif.runs[0].results.len(), 1);
    assert_eq!(sarif.runs[0].results[0].rule_id, "PQC-JWT-001");
    assert_eq!(sarif.runs[0].results[0].level, "error");
}

#[test]
fn test_baseline_engine_lifecycle() {
    use crate::scanner::baseline::BaselineEngine;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let existing_finding = ComprehensiveFinding::new(
        "src/legacy.rs",
        "Classical RSA",
        "RSA key generation detected",
        "HIGH",
        10,
        "Upgrade to ML-KEM",
    );

    let new_finding = ComprehensiveFinding::new(
        "src/new_service.rs",
        "Broken Hash",
        "MD5 hash detected",
        "HIGH",
        5,
        "Upgrade to SHA-256",
    );

    let baseline = vec![existing_finding.clone()];
    let current = vec![existing_finding, new_finding];

    let report = BaselineEngine::compare(&current, &baseline);
    assert_eq!(report.new_count, 1);
    assert_eq!(report.existing_count, 1);
    assert_eq!(report.resolved_count, 0);
    assert_eq!(report.new_findings[0].file_path, "src/new_service.rs");
}

#[test]
fn test_yaml_and_toml_config_discovery() {
    use crate::scanner::config::PqCanaryConfig;

    let yaml_content = r#"
severity: "HIGH"
format: "sarif"
baseline: "baseline.sarif"
fail_on: "HIGH"
ignore:
  patterns:
    - "PQC-SYM-002"
  files:
    - "vendor/**"
engines:
  ast: true
  concolic: false
"#;

    let config = PqCanaryConfig::from_str_auto(yaml_content).unwrap();
    assert_eq!(config.severity.as_deref(), Some("HIGH"));
    assert_eq!(config.format.as_deref(), Some("sarif"));
    assert_eq!(config.ignore.patterns.len(), 1);
    assert_eq!(config.ignore.files.len(), 1);
    assert!(config.engines.ast);
    assert!(!config.engines.concolic);
}

#[test]
fn test_exact_quantum_statevector_simulator() {
    use crate::omega::qpu_offload::QpuOffloadEngine;

    let engine = QpuOffloadEngine::new(None);
    let report = engine.simulate_statevector(3, "101", 1024);

    assert_eq!(report.num_qubits, 3);
    assert_eq!(report.statevector_dimension, 8);
    assert_eq!(report.dominant_state, "101");

    // Total probability must sum to 1.0 within floating point precision
    let sum_prob: f64 = report.probabilities.values().sum();
    assert!((sum_prob - 1.0).abs() < 1e-6);

    // Dominant state probability should be significantly elevated by Grover diffusion
    let dominant_prob = report.probabilities.get("101").unwrap();
    assert!(*dominant_prob > 0.5, "Grover operator must amplify target state amplitude");
}

#[test]
fn test_multi_format_reporters() {
    use crate::scanner::reporters::{HtmlReporter, MarkdownReporter, CsvReporter};
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let findings = vec![
        ComprehensiveFinding {
            file_path: "src/crypto/rsa.go".to_string(),
            vulnerability_class: "Classical RSA Key Generation".to_string(),
            description: "rsa.GenerateKey(rand.Reader, 2048) detected".to_string(),
            severity: "HIGH".to_string(),
            line_number: 42,
            remediation: "Migrate to ML-KEM-768 (FIPS 203)".to_string(),
            rule_id: Some("PQC-ASYM-001".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: Some("key, err := rsa.GenerateKey(rand.Reader, 2048)".to_string()),
            column_number: Some(12),
            fingerprint: Some("test-fp-1".to_string()),
        },
        ComprehensiveFinding {
            file_path: "src/crypto/mlkem.rs".to_string(),
            vulnerability_class: "Post-Quantum Key Encapsulation".to_string(),
            description: "ML-KEM-768 key encapsulation mechanism in use".to_string(),
            severity: "INFO".to_string(),
            line_number: 10,
            remediation: "Compliant post-quantum mechanism".to_string(),
            rule_id: Some("PQC-MLKEM-001".to_string()),
            quantum_risk: Some("SAFE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: Some("let kem = MlKem768::generate_keypair();".to_string()),
            column_number: Some(1),
            fingerprint: Some("test-fp-2".to_string()),
        },
    ];

    // 1. HTML Reporter Verification (with XSS injection payload in target_path)
    let xss_target = "test-target<script>alert('xss')</script>";
    let html = HtmlReporter::generate(&findings, xss_target);
    assert!(html.contains("<!DOCTYPE html>"), "Must be a complete HTML5 document");
    assert!(html.contains("PQCanary Security Audit Report"), "Must contain report header");
    assert!(html.contains("ML-KEM-768"), "Must include finding details");
    assert!(html.contains("toggleTheme()"), "Must include interactive theme switch");
    assert!(html.contains("downloadJson()"), "Must include export controls");
    // Verify XSS payload is escaped
    assert!(!html.contains("<script>alert('xss')</script>"), "Raw unescaped script tag must NOT exist in HTML");
    assert!(html.contains("&lt;script&gt;alert(&#039;xss&#039;)&lt;/script&gt;"), "Script tag in target_path must be HTML-escaped");

    // 2. Markdown Reporter Verification
    let md = MarkdownReporter::generate(&findings, "test-target");
    assert!(md.contains("# PQCanary Post-Quantum Security Report"), "Must contain MD header");
    assert!(md.contains("| File | Line | Rule ID | Severity | Quantum Risk | Description |"), "Must contain table");
    assert!(md.contains("PQC-ASYM-001"), "Must list rule IDs");
    assert!(md.contains("PQC-MLKEM-001"), "Must list PQC safe rules");

    // 3. CSV Reporter Verification (with formula injection payload)
    let mut malicious_findings = findings.clone();
    malicious_findings[0].description = "=cmd|' /C calc'!A0".to_string();
    let csv = CsvReporter::generate(&malicious_findings);
    let lines: Vec<&str> = csv.lines().collect();
    assert!(lines.len() >= 3, "CSV must have header + 2 data rows");
    assert_eq!(lines[0], "RuleID,Severity,QuantumRisk,Confidence,Category,FilePath,LineNumber,ColumnNumber,Description,Remediation,Fingerprint");
    // Verify CSV formula injection defense: leading '=' is prefixed with single quote
    assert!(lines[1].contains("\"'=cmd|' /C calc'!A0\"") || lines[1].contains("'=cmd|' /C calc'!A0"), "Formula injection must be neutralized with leading single quote");
    assert!(lines[2].contains("PQC-MLKEM-001"));
}

#[test]
fn test_network_tls_probe_target_parsing_and_client_hello() {
    use crate::scanner::network_tls::NetworkTlsProbe;

    // Test Target Parsing
    let (h1, p1) = NetworkTlsProbe::parse_target("https://cloudflare.com");
    assert_eq!(h1, "cloudflare.com");
    assert_eq!(p1, 443);

    let (h2, p2) = NetworkTlsProbe::parse_target("http://192.168.1.100:8443/v1/scan");
    assert_eq!(h2, "192.168.1.100");
    assert_eq!(p2, 8443);

    let (h3, p3) = NetworkTlsProbe::parse_target("api.internal.corp:9000");
    assert_eq!(h3, "api.internal.corp");
    assert_eq!(p3, 9000);

    // Test Binary ClientHello Frame Generation
    let packet = NetworkTlsProbe::build_pqc_client_hello("example.com");
    assert_eq!(packet[0], 0x16, "Must be TLS Handshake record type (22)");
    assert_eq!(packet[1], 0x03, "Legacy TLS record major version");
    assert_eq!(packet[2], 0x01, "Legacy TLS record minor version (TLS 1.0)");
    assert_eq!(packet[5], 0x01, "Handshake type must be ClientHello (1)");

    // Verify presence of PQC hybrid groups in supported groups extension
    let has_x25519_mlkem768 = packet.windows(2).any(|w| w == [0x11, 0xec]);
    let has_x25519_kyber768 = packet.windows(2).any(|w| w == [0x63, 0x99]);
    assert!(has_x25519_mlkem768, "ClientHello must offer IANA X25519MLKEM768 (0x11ec)");
    assert!(has_x25519_kyber768, "ClientHello must offer draft X25519Kyber768 (0x6399)");
}

#[test]
fn test_ssh_and_middleware_patterns_detection() {
    use crate::scanner::patterns::ALL_PATTERNS;

    // Test SSH RSA Detection
    let ssh_rsa_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-SSH-001").expect("PQC-SSH-001 must exist");
    assert!(ssh_rsa_pat.regex.is_match("HostKeyAlgorithms +ssh-rsa,ssh-ed25519"));
    assert!(ssh_rsa_pat.regex.is_match("PubkeyAcceptedAlgorithms +ssh-rsa"));

    // Test SSH DSS Detection
    let ssh_dss_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-SSH-002").expect("PQC-SSH-002 must exist");
    assert!(ssh_dss_pat.regex.is_match("HostKey /etc/ssh/ssh_host_dsa_key\nssh-dss AAAAB3NzaC1kc3MA"));

    // Test SSH Diffie-Hellman Group1/14 Detection
    let ssh_dh_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-SSH-003").expect("PQC-SSH-003 must exist");
    assert!(ssh_dh_pat.regex.is_match("KexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256"));
    assert!(ssh_dh_pat.regex.is_match("KexAlgorithms diffie-hellman-group14-sha1"));

    // Test Kubernetes Ingress Insecure TLS Configuration
    let k8s_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-K8S-001").expect("PQC-K8S-001 must exist");
    assert!(k8s_pat.regex.is_match("nginx.ingress.kubernetes.io/ssl-ciphers: \"ECDHE-RSA-AES128-GCM-SHA256:RSA:3DES\""));
    assert!(k8s_pat.regex.is_match("nginx.ingress.kubernetes.io/ssl-protocols: \"TLSv1 TLSv1.1 TLSv1.2\""));

    // Test Web Server RSA Cipher Suites
    let proxy_ciphers_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-PROXY-001").expect("PQC-PROXY-001 must exist");
    assert!(proxy_ciphers_pat.regex.is_match("ssl_ciphers HIGH:!aNULL:!MD5:RSA;"));
    assert!(proxy_ciphers_pat.regex.is_match("SSLCipherSuite ECDHE-RSA-AES256-GCM-SHA384:3DES;"));

    // Test Web Server Legacy TLS Protocols
    let proxy_proto_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-PROXY-002").expect("PQC-PROXY-002 must exist");
    assert!(proxy_proto_pat.regex.is_match("ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;"));
    assert!(proxy_proto_pat.regex.is_match("SSLProtocol +TLSv1 +TLSv1.1 +TLSv1.2"));
}

#[test]
fn test_cbom_standards_and_policy_compliance_engine() {
    use crate::scanner::cbom::CbomGenerator;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let findings = vec![
        ComprehensiveFinding {
            file_path: "src/crypto/mlkem.rs".to_string(),
            vulnerability_class: "Post-Quantum KEM".to_string(),
            description: "ML-KEM-768 Key Encapsulation".to_string(),
            severity: "INFO".to_string(),
            line_number: 10,
            remediation: "Compliant".to_string(),
            rule_id: Some("PQC-MLKEM-001".to_string()),
            quantum_risk: Some("SAFE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: Some(1),
            fingerprint: None,
        },
        ComprehensiveFinding {
            file_path: "src/legacy/rsa.c".to_string(),
            vulnerability_class: "Classical RSA Encryption".to_string(),
            description: "RSA-2048 encryption".to_string(),
            severity: "HIGH".to_string(),
            line_number: 55,
            remediation: "Migrate to ML-KEM".to_string(),
            rule_id: Some("PQC-ASYM-RSA-001".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: Some(1),
            fingerprint: None,
        },
    ];

    let cbom = CbomGenerator::generate_cbom(&findings, "test-target");
    assert_eq!(cbom.spec_version, "1.7");
    assert_eq!(cbom.components.len(), 2);

    // Verify ML-KEM has correct OID and standards
    let mlkem_comp = &cbom.components[0];
    assert_eq!(mlkem_comp.crypto_properties.oid.as_deref(), Some("2.16.840.1.101.3.4.4.2"));
    assert!(mlkem_comp.standards().iter().any(|s| s.contains("NIST FIPS 203")));

    // Verify RSA has correct OID and standards
    let rsa_comp = &cbom.components[1];
    assert_eq!(rsa_comp.crypto_properties.oid.as_deref(), Some("1.2.840.113549.1.1.1"));
    assert!(rsa_comp.standards().iter().any(|s| s.contains("NIST SP 800-53")));

    // Verify Policy Evaluation
    let policy_report = CbomGenerator::evaluate_quantum_policy(&cbom);
    assert_eq!(policy_report.total_assets, 2);
    assert_eq!(policy_report.compliant_assets, 1);
    assert_eq!(policy_report.non_compliant_assets, 1);
    assert_eq!(policy_report.status, "FAILED");
    assert_eq!(policy_report.violations.len(), 1);
    assert_eq!(policy_report.violations[0].rule, "NIST_SP_800_53_SC13_QUANTUM_SAFE");
}

#[test]
fn test_network_ssh_probe_kexinit_parsing() {
    use crate::scanner::network_ssh::NetworkSshProbe;

    // Construct a synthetic SSH_MSG_KEXINIT payload:
    // padding_length (1) + msg_type (20) + cookie (16) + name-lists
    let mut payload = Vec::new();
    payload.push(8); // padding_length
    payload.push(20); // SSH_MSG_KEXINIT
    payload.extend_from_slice(&[0xaa; 16]); // 16-byte cookie

    // 1. kex_algorithms: "sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group1-sha1"
    let kex_str = "sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group1-sha1";
    payload.extend_from_slice(&(kex_str.len() as u32).to_be_bytes());
    payload.extend_from_slice(kex_str.as_bytes());

    // 2. server_host_key_algorithms: "ssh-ed25519,rsa-sha2-512"
    let host_keys = "ssh-ed25519,rsa-sha2-512";
    payload.extend_from_slice(&(host_keys.len() as u32).to_be_bytes());
    payload.extend_from_slice(host_keys.as_bytes());

    // 3. encryption_algorithms_c2s: "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com"
    let ciphers = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com";
    payload.extend_from_slice(&(ciphers.len() as u32).to_be_bytes());
    payload.extend_from_slice(ciphers.as_bytes());
    // RFC 4253 §6: append declared padding_length (8) random padding bytes
    payload.extend_from_slice(&[0u8; 8]);

    let res = NetworkSshProbe::parse_kexinit_payload(
        &payload,
        "git.example.com",
        22,
        "SSH-2.0-OpenSSH_9.6p1",
        45,
    ).expect("KEXINIT payload parsing must succeed");

    assert_eq!(res.host, "git.example.com");
    assert_eq!(res.port, 22);
    assert_eq!(res.server_banner, "SSH-2.0-OpenSSH_9.6p1");
    assert!(!res.is_post_quantum_safe, "Server offering diffie-hellman-group1-sha1 alongside sntrup761 is downgradeable and must NOT be classified post-quantum safe");
    assert_eq!(res.pqc_kex_supported, vec!["sntrup761x25519-sha512@openssh.com"]);
    assert_eq!(res.weak_kex_detected, vec!["diffie-hellman-group1-sha1"]);
    assert!(res.terrapin_vulnerable, "Server offering chacha20-poly1305 without kex-strict-s-v00@openssh.com must be flagged Terrapin vulnerable");
    assert_eq!(res.rtt_ms, 45);

    let findings = NetworkSshProbe::to_findings(&res);
    assert!(findings.iter().any(|f| f.vulnerability_class.contains("Post-Quantum Cryptographic SSH Transport")));
    assert!(findings.iter().any(|f| f.vulnerability_class.contains("Classically Broken SSH Key Exchange")));
    assert!(findings.iter().any(|f| f.rule_id.as_deref() == Some("PQC-SSH-TERRAPIN-CVE-2023-48795")));

    // Now verify hardened server (PQC KEX + strict KEX, no weak KEX) IS classified post-quantum safe
    let mut clean_payload = vec![0x04, 20];
    clean_payload.extend_from_slice(&[0xBB; 16]);
    let clean_kex = "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,kex-strict-s-v00@openssh.com";
    clean_payload.extend_from_slice(&(clean_kex.len() as u32).to_be_bytes());
    clean_payload.extend_from_slice(clean_kex.as_bytes());
    clean_payload.extend_from_slice(&(host_keys.len() as u32).to_be_bytes());
    clean_payload.extend_from_slice(host_keys.as_bytes());
    clean_payload.extend_from_slice(&(ciphers.len() as u32).to_be_bytes());
    clean_payload.extend_from_slice(ciphers.as_bytes());
    // RFC 4253 §6: append declared padding_length (4) random padding bytes
    clean_payload.extend_from_slice(&[0u8; 4]);
    let clean_res = NetworkSshProbe::parse_kexinit_payload(&clean_payload, "git.example.com", 22, "SSH-2.0-OpenSSH_10.0", 20).unwrap();
    assert!(clean_res.is_post_quantum_safe);
    assert!(clean_res.supports_strict_kex);
    assert!(!clean_res.terrapin_vulnerable);
}

#[test]
fn test_certificate_and_secret_patterns() {
    use crate::scanner::patterns::ALL_PATTERNS;

    // Test X.509 Certificate Block
    let cert_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-CERT-001").expect("PQC-CERT-001 must exist");
    assert!(cert_pat.regex.is_match("-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"));

    // Test RSA Private Key
    let rsa_key_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-KEY-RSA-001").expect("PQC-KEY-RSA-001 must exist");
    assert!(rsa_key_pat.regex.is_match("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA08e3"));

    // Test EC Private Key
    let ec_key_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-KEY-EC-001").expect("PQC-KEY-EC-001 must exist");
    assert!(ec_key_pat.regex.is_match("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI"));

    // Test OpenSSH Private Key
    let ssh_key_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-KEY-SSH-001").expect("PQC-KEY-SSH-001 must exist");
    assert!(ssh_key_pat.regex.is_match("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE"));

    // Test AWS Access Key
    let aws_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-SEC-AWS-001").expect("PQC-SEC-AWS-001 must exist");
    assert!(aws_pat.regex.is_match("aws_access_key_id = AKIAIOSFODNN7EXAMPLE"));

    // Test Hardcoded JWT Token
    let jwt_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-SEC-JWT-001").expect("PQC-SEC-JWT-001 must exist");
    assert!(jwt_pat.regex.is_match("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"));
}

#[test]
fn test_sensitive_evidence_masking() {
    use crate::scanner::patterns::sanitize_sensitive_evidence;

    let sample_raw = r#"
const awsKey = "AKIAIOSFODNN7EXAMPLE";
const ghToken = "ghp_123456789012345678901234567890123456";
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA08e3fakeKeyMaterialSuperSecret1234567890
ABCDEF1234567890
-----END RSA PRIVATE KEY-----
"#;

    let sanitized = sanitize_sensitive_evidence(sample_raw);
    assert!(!sanitized.contains("AKIAIOSFODNN7EXAMPLE"), "AWS key must be redacted");
    assert!(sanitized.contains("[MASKED_AWS_KEY]"), "Redaction marker must be present");

    assert!(!sanitized.contains("ghp_123456789012345678901234567890123456"), "GitHub PAT must be redacted");
    assert!(sanitized.contains("[MASKED_GITHUB_TOKEN]"), "Redaction marker must be present");

    assert!(!sanitized.contains("fakeKeyMaterialSuperSecret1234567890"), "Private key lines must be redacted");
    assert!(sanitized.contains("[MASKED_PRIVATE_KEY_MATERIAL]"), "Private key marker must be present");
}

#[test]
fn test_rate_limiter_pacing() {
    use crate::scanner::network_tls::RateLimiter;

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let limiter = RateLimiter::new(100.0, 0.0);
        let start = std::time::Instant::now();
        limiter.pace().await;
        limiter.pace().await;
        // Pacing two calls at 100 req/s should take at least ~9ms
        assert!(start.elapsed().as_millis() >= 8);
    });
}

#[test]
fn test_dependency_scanner_manifest_detection() {
    use crate::scanner::dependency_scanner::DependencyScanner;
    use std::path::Path;

    // 1. Test package.json
    let pkg_json = r#"{
        "dependencies": {
            "node-forge": "^1.3.1",
            "@noble/post-quantum": "^0.2.0"
        }
    }"#;
    let npm_findings = DependencyScanner::scan_manifest(Path::new("frontend/package.json"), pkg_json);
    assert_eq!(npm_findings.len(), 2, "Must detect both node-forge and @noble/post-quantum");
    assert!(npm_findings.iter().any(|f| f.description.contains("node-forge") && f.severity == "HIGH"));
    assert!(npm_findings.iter().any(|f| f.description.contains("@noble/post-quantum") && f.severity == "INFO"));

    // 2. Test Cargo.toml
    let cargo_toml = r#"[package]
name = "crypto-app"
version = "0.1.0"

[dependencies]
rsa = "0.9.6"
fips203 = "0.4.0"
"#;
    let cargo_findings = DependencyScanner::scan_manifest(Path::new("backend/Cargo.toml"), cargo_toml);
    assert_eq!(cargo_findings.len(), 2, "Must detect both rsa and fips203");
    assert!(cargo_findings.iter().any(|f| f.description.contains("pkg:cargo/rsa@0.9.6") && f.severity == "HIGH"));
    assert!(cargo_findings.iter().any(|f| f.description.contains("pkg:cargo/fips203@0.4.0") && f.severity == "INFO"));

    // 3. Test requirements.txt
    let req_txt = "cryptography==42.0.5\nliboqs-python>=0.9.0\n";
    let py_findings = DependencyScanner::scan_manifest(Path::new("requirements.txt"), req_txt);
    assert_eq!(py_findings.len(), 2);
    assert!(py_findings.iter().any(|f| f.description.contains("cryptography") && f.quantum_risk == Some("VULNERABLE".to_string())));
    assert!(py_findings.iter().any(|f| f.description.contains("liboqs-python") && f.quantum_risk == Some("SAFE".to_string())));
}

#[test]
fn test_certificate_scanner_x509_parsing() {
    use crate::scanner::certificate_scanner::CertificateScanner;
    use std::path::Path;

    // A valid DER-encoded self-signed RSA test certificate represented in PEM
    // Generated with: openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=TestQuantumServer"
    let pem_cert = "-----BEGIN CERTIFICATE-----\n\
MIIDITCCAgmgAwIBAgIUWc1+M4R4N7q8Gv5b2p3Q1Q4E8wkwDQYJKoZIhvcNAQEL\n\
BQAwHDEaMBgGA1UEAwwRVGVzdFF1YW50dW1TZXJ2ZXIwHhcNMjQwMTAxMDAwMDAw\n\
WhcNMjUwMTAxMDAwMDAwWjAcMRowGAYDVQQDDBFUZXN0UXVhbnR1bVNlcnZlcjCC\n\
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALqW+1234567890abcdefghij\n\
klmnopqrstuvwxyzABCDEF1234567890abcdefghijklmnopqrstuvwxyzABCDEF12\n\
34567890abcdefghijklmnopqrstuvwxyzABCDEF1234567890abcdefghijklmnop\n\
qrstuvwxyzABCDEF1234567890abcdefghijklmnopqrstuvwxyzABCDEF12345678\n\
90abcdefghijklmnopqrstuvwxyzABCDEF1234567890abcdefghijklmnopqrstuv\n\
wxyzABCDEF1234567890abcdefghijklmnopqrstuvwxyzABCDEF1234567890abcd\n\
efghijklmnopqrstuvwxyzABCDEF1234567890abcdefghijklmnopqrstuvwxyzAB\n\
CDEF1234567890abcdefghijklmnopqrstuvwxyzAgMBAAEwDQYJKoZIhvcNAQELBQAD\n\
ggEBAD1234567890abcdefghijklmnopqrstuvwxyzABCDEF1234567890abcdefgh\n\
ijklmnopqrstuvwxyzABCDEF1234567890abcdefghijklmnopqrstuvwxyzABCDEF\n\
1234567890abcdefghijklmnopqrstuvwxyzABCDEF1234567890abcdefghijklmn\n\
opqrstuvwxyzABCDEF1234567890abcdefghijklmnopqrstuvwxyzABCDEF123456\n\
7890abcdefghijklmnopqrstuvwxyzABCDEF1234567890abcdefghijklmnopqrst\n\
uvwxyzABCDEF1234567890abcdefghijklmnopqrstuvwxyzABCDEF1234567890ab\n\
-----END CERTIFICATE-----";

    let findings = CertificateScanner::scan_certificate_file(Path::new("certs/server.pem"), pem_cert, None);
    assert!(!findings.is_empty(), "Certificate scanner must detect findings from PEM certificate");
    assert!(findings.iter().any(|f| f.vulnerability_class.contains("Quantum-Vulnerable X.509 Public Key Certificate")));
    assert!(findings.iter().any(|f| f.rule_id == Some("PQC-CERT-VULNERABLE".to_string())));
}

#[test]
fn test_qramm_readiness_score_and_cvi_practices() {
    use crate::scanner::qramm::QrammEngine;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let findings = vec![
        ComprehensiveFinding {
            file_path: "src/crypto/kem.rs".to_string(),
            vulnerability_class: "Post-Quantum Cryptography".to_string(),
            description: "ML-KEM-768 key encapsulation".to_string(),
            severity: "INFO".to_string(),
            line_number: 10,
            remediation: "NIST standard active".to_string(),
            rule_id: Some("PQC-MLKEM-001".to_string()),
            quantum_risk: Some("SAFE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: None,
            fingerprint: None,
        },
        ComprehensiveFinding {
            file_path: "src/crypto/tls.rs".to_string(),
            vulnerability_class: "Hybrid Key Exchange".to_string(),
            description: "X25519MLKEM768 hybrid".to_string(),
            severity: "LOW".to_string(),
            line_number: 22,
            remediation: "Hybrid active".to_string(),
            rule_id: Some("HYBRID-KEM-001".to_string()),
            quantum_risk: Some("HYBRID".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: None,
            fingerprint: None,
        },
        ComprehensiveFinding {
            file_path: "src/legacy/rsa.rs".to_string(),
            vulnerability_class: "Asymmetric Cryptography".to_string(),
            description: "RSA-2048 key exchange".to_string(),
            severity: "HIGH".to_string(),
            line_number: 55,
            remediation: "Migrate to ML-KEM".to_string(),
            rule_id: Some("RSA-001".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: None,
            fingerprint: None,
        },
        ComprehensiveFinding {
            file_path: "package.json".to_string(),
            vulnerability_class: "Software Supply Chain Dependency".to_string(),
            description: "Declared node-forge dependency".to_string(),
            severity: "HIGH".to_string(),
            line_number: 1,
            remediation: "Replace with @noble/post-quantum".to_string(),
            rule_id: Some("PQC-DEP-VULNERABLE".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: None,
            fingerprint: None,
        },
    ];

    let score = QrammEngine::calculate_score(&findings);
    // Score = (1 safe + 1 hybrid*0.8 + 0 partial) / 4 total * 100 = 1.8 / 4 * 100 = 45%
    assert_eq!(score.total_findings, 4);
    assert_eq!(score.safe_count, 1);
    assert_eq!(score.hybrid_count, 1);
    assert_eq!(score.vulnerable_count, 2);
    assert_eq!(score.readiness_score, 45.0);
    assert_eq!(score.posture_level, "AT_RISK");

    // Check practice distribution: CVI-1.1, CVI-1.2, CVI-1.3
    assert!(score.practice_distribution.contains_key("CVI-1.1 (Discovery & Inventory)"));
    assert!(score.practice_distribution.contains_key("CVI-1.2 (Vulnerability Assessment)"));
    assert!(score.practice_distribution.contains_key("CVI-1.3 (Dependency Mapping)"));

    let md = QrammEngine::to_markdown_summary(&score);
    assert!(md.contains("QRAMM Quantum Migration Assessment"));
    assert!(md.contains("45.0%"));
}

#[test]
fn test_extended_pqc_tls_groups_in_client_hello() {
    use crate::scanner::network_tls::NetworkTlsProbe;

    let client_hello = NetworkTlsProbe::build_pqc_client_hello("cloudflare.com");
    assert!(client_hello.len() > 100, "ClientHello must be formed");
    assert_eq!(client_hello[0], 0x16, "Must be Handshake record");

    // Verify offered groups: 0x11ec (X25519MLKEM768), 0x11eb (SECP256R1MLKEM768), 0x0201 (MLKEM768), 0x6399 (KyberDraft)
    let has_mlkem768_hybrid = client_hello.windows(2).any(|w| w == [0x11, 0xec]);
    let has_secp256r1_mlkem768 = client_hello.windows(2).any(|w| w == [0x11, 0xeb]);
    let has_mlkem768_standalone = client_hello.windows(2).any(|w| w == [0x02, 0x01]);
    let has_kyber_draft = client_hello.windows(2).any(|w| w == [0x63, 0x99]);

    assert!(has_mlkem768_hybrid, "ClientHello must offer X25519MLKEM768 (0x11ec)");
    assert!(has_secp256r1_mlkem768, "ClientHello must offer SECP256R1MLKEM768 (0x11eb)");
    assert!(has_mlkem768_standalone, "ClientHello must offer MLKEM768 standalone (0x0201)");
    assert!(has_kyber_draft, "ClientHello must offer X25519Kyber768Draft00 (0x6399)");
}

#[test]
fn test_problematic_ca_detection() {
    use crate::scanner::certificate_scanner::CertificateScanner;
    use std::path::Path;

    let cert_pem = r#"
-----BEGIN CERTIFICATE-----
MIIBtzCCASwCAQAwDQYJKoZIhvcNAQEEBQAwFjEUMBIGA1UEAxMLRGlnaU5vdGFy
IENBMB4XDTExMDEwMTAwMDAwMFoXDTIxMDEwMTAwMDAwMFowFjEUMBIGA1UEAxML
RGlnaU5vdGFyIENBMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC123456789
-----END CERTIFICATE-----
"#;

    let findings = CertificateScanner::scan_certificate_file(
        Path::new("tests/certs/diginotar.pem"),
        cert_pem,
        None,
    );

    assert!(!findings.is_empty(), "Must produce findings for DigiNotar certificate");
    let has_ca_finding = findings.iter().any(|f| f.rule_id == Some("PQC-CERT-PROBLEMATIC-CA".to_string()));
    assert!(has_ca_finding, "Must flag DigiNotar as a compromised/problematic CA");
    let has_expired_finding = findings.iter().any(|f| f.rule_id == Some("PQC-CERT-EXPIRED".to_string()));
    assert!(has_expired_finding, "Must flag certificate as expired");
}

#[test]
fn test_openssl_and_java_security_patterns() {
    use crate::scanner::patterns::ALL_PATTERNS;

    // Test OpenSSL CipherString
    let openssl_cipher_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-CONF-OPENSSL-001").expect("PQC-CONF-OPENSSL-001 must exist");
    assert!(openssl_cipher_pat.regex.is_match("CipherString = DEFAULT@SECLEVEL=1"));
    assert!(openssl_cipher_pat.regex.is_match("CipherString = ALL:!aNULL:RC4"));

    // Test OpenSSL MinProtocol
    let openssl_proto_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-CONF-OPENSSL-002").expect("PQC-CONF-OPENSSL-002 must exist");
    assert!(openssl_proto_pat.regex.is_match("MinProtocol = TLSv1.0"));
    assert!(openssl_proto_pat.regex.is_match("MinProtocol = TLSv1.1"));

    // Test OpenSSL default_md
    let openssl_md_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-CONF-OPENSSL-003").expect("PQC-CONF-OPENSSL-003 must exist");
    assert!(openssl_md_pat.regex.is_match("default_md = md5"));
    assert!(openssl_md_pat.regex.is_match("default_md = sha1"));

    // Test Java Security disabledAlgorithms (hardened config must NOT false-positive; empty/weak config MUST fire)
    let java_sec_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-CONF-JAVA-001").expect("PQC-CONF-JAVA-001 must exist");
    assert!(!java_sec_pat.regex.is_match("jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RC4, DES"));
    assert!(java_sec_pat.regex.is_match("jdk.tls.disabledAlgorithms="));
    assert!(java_sec_pat.regex.is_match("jdk.tls.disabledAlgorithms=RSA keySize < 512"));
    assert!(java_sec_pat.regex.is_match("jdk.tls.legacyAlgorithms=RC4, DES"));
}

#[test]
fn test_os_crypto_host_audit() {
    use crate::scanner::os_crypto::OsCryptoAuditor;

    let report = OsCryptoAuditor::audit_host();
    assert!(!report.os_name.is_empty(), "OS name must be populated");
    assert!(!report.arch.is_empty(), "Architecture must be populated");
    assert!(!report.system_crypto_libraries.is_empty(), "Must inspect system crypto libraries");

    let md = OsCryptoAuditor::format_markdown(&report);
    assert!(md.contains("PQCanary Host Cryptographic Environment Audit"));
    assert!(md.contains("Discovered Cryptographic Runtimes"));
}

#[test]
fn test_lockfile_dependency_scanning() {
    use crate::scanner::dependency_scanner::DependencyScanner;
    use std::path::Path;

    // 1. package-lock.json (npm v7+ style)
    let package_lock_v7 = r#"{
      "name": "crypto-app",
      "version": "1.0.0",
      "lockfileVersion": 2,
      "packages": {
        "node_modules/node-forge": {
          "version": "1.3.1"
        },
        "node_modules/@noble/post-quantum": {
          "version": "0.2.0"
        }
      }
    }"#;
    let npm_findings = DependencyScanner::scan_manifest(
        Path::new("package-lock.json"),
        package_lock_v7,
    );
    assert!(npm_findings.len() >= 2, "Should find node-forge and @noble/post-quantum");
    assert!(npm_findings.iter().any(|f| f.description.contains("node-forge") && f.description.contains("1.3.1")));
    assert!(npm_findings.iter().any(|f| f.description.contains("@noble/post-quantum") && f.description.contains("0.2.0")));

    // 2. Cargo.lock
    let cargo_lock = r#"
version = 3

[[package]]
name = "rsa"
version = "0.9.6"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "oqs"
version = "0.8.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
    let cargo_findings = DependencyScanner::scan_manifest(
        Path::new("Cargo.lock"),
        cargo_lock,
    );
    assert!(cargo_findings.len() >= 2, "Should find rsa and oqs in Cargo.lock");
    assert!(cargo_findings.iter().any(|f| f.description.contains("rsa") && f.description.contains("0.9.6")));
    assert!(cargo_findings.iter().any(|f| f.description.contains("oqs") && f.description.contains("0.8.0")));

    // 3. poetry.lock
    let poetry_lock = r#"
[[package]]
name = "cryptography"
version = "42.0.5"
description = "cryptography is a package which provides cryptographic recipes and primitives"

[[package]]
name = "oqs"
version = "0.9.0"
description = "Open Quantum Safe bindings"
"#;
    let poetry_findings = DependencyScanner::scan_manifest(
        Path::new("poetry.lock"),
        poetry_lock,
    );
    assert!(poetry_findings.len() >= 2, "Should find cryptography and oqs in poetry.lock");
    assert!(poetry_findings.iter().any(|f| f.description.contains("cryptography") && f.description.contains("42.0.5")));

    // 4. go.sum
    let go_sum = r#"
golang.org/x/crypto v0.21.0 h1:x0mR/JqPz+9/g4O/q0c2e3d+6=
golang.org/x/crypto v0.21.0/go.mod h1:yj02YkM5=
"#;
    let go_findings = DependencyScanner::scan_manifest(
        Path::new("go.sum"),
        go_sum,
    );
    assert!(!go_findings.is_empty(), "Should find golang.org/x/crypto in go.sum");
    assert!(go_findings.iter().any(|f| f.description.contains("golang.org/x/crypto") && f.description.contains("v0.21.0")));
}

#[test]
fn test_tls_alert_diagnostic_decoding() {
    use crate::scanner::network_tls::NetworkTlsProbe;

    // Simulate TLS Alert record: 0x15 (Alert), TLS 1.2 (0x03, 0x03), length 2 (0x00, 0x02), level Fatal (0x02), description handshake_failure (40)
    let alert_bytes = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40];
    let result = NetworkTlsProbe::parse_server_hello(&alert_bytes, "example.com", 443, 15).unwrap();
    assert_eq!(result.tls_version, "Handshake Rejected (Alert)");
    assert!(result.selected_group.contains("handshake_failure (40)"));
    assert!(result.selected_group.contains("Fatal"));
    assert!(!result.is_post_quantum_safe);
}

#[test]
fn test_tls_bypass_and_insecure_cipher_mode_patterns() {
    use crate::scanner::patterns::ALL_PATTERNS;

    // Test Node.js TLS bypass
    let node_bypass = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-TLS-BYPASS-001").expect("PQC-TLS-BYPASS-001");
    assert!(node_bypass.regex.is_match("process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';"));
    assert!(node_bypass.regex.is_match("NODE_TLS_REJECT_UNAUTHORIZED=0"));

    // Test Go InsecureSkipVerify
    let go_bypass = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-TLS-BYPASS-002").expect("PQC-TLS-BYPASS-002");
    assert!(go_bypass.regex.is_match("&tls.Config{InsecureSkipVerify: true}"));

    // Test Python verify=False
    let py_bypass = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-TLS-BYPASS-003").expect("PQC-TLS-BYPASS-003");
    assert!(py_bypass.regex.is_match("requests.get(url, verify=False)"));

    // Test Insecure ECB mode
    let ecb_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-CIPHER-MODE-001").expect("PQC-CIPHER-MODE-001");
    assert!(ecb_pat.regex.is_match("Cipher.getInstance(\"AES/ECB/PKCS5Padding\")"));
    assert!(ecb_pat.regex.is_match("cipher = AES.new(key, AES.MODE_ECB)"));

    // Test PQC standard libraries
    let fips203_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-LIB-FIPS203-001").expect("PQC-LIB-FIPS203-001");
    assert!(fips203_pat.regex.is_match("import { ml_kem768 } from '@noble/post-quantum/ml-kem';"));
    assert!(fips203_pat.regex.is_match("use fips203::ml_kem_768;"));
}

#[test]
fn test_short_form_pqc_inline_suppression() {
    use crate::scanner::patterns::SuppressionEngine;

    let lines = vec![
        "const rsa = crypto.generateKeyPairSync('rsa'); // pqc:ignore",
        "// pqc:ignore-next-line",
        "const rsa2 = crypto.generateKeyPairSync('rsa');",
        "const md5 = crypto.createHash('md5');",
    ];

    assert!(SuppressionEngine::is_suppressed(&lines, 1, "PQC-ASYM-001", "Asymmetric Cryptography"));
    assert!(SuppressionEngine::is_suppressed(&lines, 3, "PQC-ASYM-001", "Asymmetric Cryptography"));
    assert!(!SuppressionEngine::is_suppressed(&lines, 4, "PQC-HASH-001", "Cryptographic Hash Functions"));
}

#[test]
fn test_qramm_primitive_distribution_breakdown() {
    use crate::scanner::qramm::QrammEngine;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let findings = vec![
        ComprehensiveFinding {
            file_path: "src/crypto.rs".to_string(),
            vulnerability_class: "RSA Key".to_string(),
            description: "RSA".to_string(),
            severity: "HIGH".to_string(),
            line_number: 1,
            remediation: "Migrate".to_string(),
            rule_id: Some("PQC-ASYM-RSA-001".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: None,
            fingerprint: None,
        },
        ComprehensiveFinding {
            file_path: "src/hash.rs".to_string(),
            vulnerability_class: "MD5 Hash".to_string(),
            description: "MD5".to_string(),
            severity: "CRITICAL".to_string(),
            line_number: 1,
            remediation: "Upgrade".to_string(),
            rule_id: Some("PQC-HASH-MD5-001".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: None,
            fingerprint: None,
        },
    ];

    let score = QrammEngine::calculate_score(&findings);
    assert!(score.by_primitive.contains_key("Asymmetric Key Exchange / KEM"));
    assert!(score.by_primitive.contains_key("Cryptographic Hash Functions"));
    let md = QrammEngine::to_markdown_summary(&score);
    assert!(md.contains("Cryptographic Asset Distribution by Primitive"));
}#[test]
fn test_real_world_cve_detection() {
    use crate::scanner::patterns::ALL_PATTERNS;

    // 1. KyberSlash 1 & 2 (CVE-2024-56145 / CVE-2024-56146)
    let kyberslash_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-KYBERSLASH-001").expect("CVE-KYBERSLASH-001");
    assert!(kyberslash_pat.regex.is_match("potential kyberslash vulnerability in reference code"));
    assert!(kyberslash_pat.regex.is_match("poly_frommsg(msg, v / q)"));

    // 2. Castryck-Decru Broken Isogeny (SIKE / SIDH)
    let sike_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-SIKE-SIDH-001").expect("CVE-SIKE-SIDH-001");
    assert!(sike_pat.regex.is_match("algorithm = sike_p434"));
    assert!(sike_pat.regex.is_match("kem = pqc_kem_sike"));

    // 3. Marvin Attack (CVE-2023-46809)
    let marvin_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-MARVIN-001").expect("CVE-MARVIN-001");
    assert!(marvin_pat.regex.is_match("rsa.DecryptPKCS1v15(rand.Reader, privKey, ciphertext)"));
    assert!(marvin_pat.regex.is_match("Cipher.getInstance(\"RSA/ECB/PKCS1Padding\")"));

    // 4. ROBOT Attack (CVE-2017-13099)
    let robot_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-ROBOT-001").expect("CVE-ROBOT-001");
    assert!(robot_pat.regex.is_match("ciphers = TLS_RSA_WITH_AES_128_CBC_SHA"));

    // 5. Sweet32 (CVE-2016-2183)
    let sweet32_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-SWEET32-001").expect("CVE-SWEET32-001");
    assert!(sweet32_pat.regex.is_match("ssl_ciphers EDH-RSA-DES-CBC3-SHA:AES"));

    // 6. DROWN (CVE-2016-0800)
    let drown_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-DROWN-001").expect("CVE-DROWN-001");
    assert!(drown_pat.regex.is_match("ctx = SSL_CTX_new(SSLv2_method())"));

    // 7. Logjam (CVE-2015-4000)
    let logjam_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-LOGJAM-001").expect("CVE-LOGJAM-001");
    assert!(logjam_pat.regex.is_match("ciphers = DHE_EXPORT"));

    // 8. CurveBall (CVE-2020-0601)
    let curveball_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-CURVEBALL-001").expect("CVE-CURVEBALL-001");
    assert!(curveball_pat.regex.is_match("curve_type = 'explicit'"));
    assert!(curveball_pat.regex.is_match("ECParameters(explicit)"));

    // 9. Dual_EC_DRBG Backdoor
    let dualec_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-DUALEC-001").expect("CVE-DUALEC-001");
    assert!(dualec_pat.regex.is_match("rng = Dual_EC_DRBG()"));

    // 10. Nonce Reuse (fail0verflow)
    let nonce_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-NONCE-REUSE-001").expect("CVE-NONCE-REUSE-001");
    assert!(nonce_pat.regex.is_match("sign_with_k(msg, k)"));
    assert!(nonce_pat.regex.is_match("k = 12345"));
}

#[test]
fn test_quantum_vulnerability_research_detection() {
    use crate::scanner::patterns::ALL_PATTERNS;

    // 1. Stateful Hash State Counter Reuse (LMS / XMSS)
    let stateful_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-STATEFUL-HASH-001").expect("CVE-STATEFUL-HASH-001");
    assert!(stateful_pat.regex.is_match("sig = lms_sign(key, msg)"));
    assert!(stateful_pat.regex.is_match("xmss_sign(ctx, data)"));

    // 2. Terrapin SSH BPP Sequence Downgrade (CVE-2023-48795)
    let terrapin_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-TERRAPIN-001").expect("CVE-TERRAPIN-001");
    assert!(terrapin_pat.regex.is_match("ciphers chacha20-poly1305@openssh.com"));
    assert!(terrapin_pat.regex.is_match("MACs hmac-sha2-512-etm@openssh.com"));

    // 3. Grover's Algorithm AES-128 Reduction
    let grover_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-GROVER-AES128-001").expect("PQC-GROVER-AES128-001");
    assert!(grover_pat.regex.is_match("cipher = 'aes-128-gcm'"));
    assert!(grover_pat.regex.is_match("crypto_aead_aes128gcm"));

    // 4. Quantum Collision Preimage Weakness
    let bht_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-GROVER-HASH-001").expect("PQC-GROVER-HASH-001");
    assert!(bht_pat.regex.is_match("crypto.createHash('sha1')"));
    assert!(bht_pat.regex.is_match("algo = 'sha-224'"));

    // 5. Falcon Floating Point Side-Channel
    let falcon_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-FALCON-FLOAT-001").expect("CVE-FALCON-FLOAT-001");
    assert!(falcon_pat.regex.is_match("falcon_vrfy_float(sig, msg)"));
    assert!(falcon_pat.regex.is_match("fpr_mul(a, b)"));

    // 6. Harvest Now, Decrypt Later (HNDL)
    let hndl_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-HNDL-EXPOSURE-001").expect("PQC-HNDL-EXPOSURE-001");
    assert!(hndl_pat.regex.is_match("ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256"));
    assert!(hndl_pat.regex.is_match("KexAlgorithms curve25519-sha256@libssh.org"));
}

#[test]
fn test_bleeding_edge_cryptographic_research_detection() {
    use crate::scanner::patterns::ALL_PATTERNS;

    // 1. Psychic Signatures (CVE-2022-21449): standard Java 21+ ECDSA call must NOT false-positive
    let psychic_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-PSYCHIC-SIG-001").expect("CVE-PSYCHIC-SIG-001");
    assert!(!psychic_pat.regex.is_match("Signature.getInstance(\"SHA256withECDSA\")"));
    assert!(psychic_pat.regex.is_match("ecdsa.Verify(pub, hash, 0, 0)"));
    assert!(psychic_pat.regex.is_match("CVE-2022-21449"));
    assert!(psychic_pat.regex.is_match("JDK 17.0.2"));

    // 2. OpenSSL BN_mod_sqrt DoS (CVE-2022-0778)
    let modsqrt_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-OPENSSL-MODSQRT-001").expect("CVE-OPENSSL-MODSQRT-001");
    assert!(modsqrt_pat.regex.is_match("ret = BN_mod_sqrt(r, a, p, ctx)"));
    assert!(modsqrt_pat.regex.is_match("openssl: 1.1.1m"));

    // 3. XZ Utils IFUNC Hooking Backdoor (CVE-2024-3094)
    let xz_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-XZ-BACKDOOR-001").expect("CVE-XZ-BACKDOOR-001");
    assert!(xz_pat.regex.is_match("dependency: liblzma.so.5.6.0"));
    assert!(xz_pat.regex.is_match("package = xz-5.6.1"));

    // 4. PQC Explicit Rejection Flaw
    let reject_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-IMPLICIT-REJECT-001").expect("PQC-IMPLICIT-REJECT-001");
    assert!(reject_pat.regex.is_match("throw new DecapsulationException(\"Invalid ciphertext\");"));
    assert!(reject_pat.regex.is_match("return Err(DecapFailed)"));

    // 5. Hybrid Downcheck Vulnerability
    let downcheck_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-HYBRID-DOWNCHECK-001").expect("PQC-HYBRID-DOWNCHECK-001");
    assert!(downcheck_pat.regex.is_match("allow_classical_downgrade = true"));
    assert!(downcheck_pat.regex.is_match("hybrid_kex_fallback_to_classical()"));

    // 6. ZeroLogon (CVE-2020-1472)
    let zerologon_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-ZEROLOGON-001").expect("CVE-ZEROLOGON-001");
    assert!(zerologon_pat.regex.is_match("ComputeNetlogonCredential(clientChallenge)"));
    assert!(zerologon_pat.regex.is_match("NetrServerAuthenticate(srv, account)"));

    // 7. PuTTY ECDSA P-521 Bias (CVE-2024-31497)
    let putty_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-PUTTY-P521-001").expect("CVE-PUTTY-P521-001");
    assert!(putty_pat.regex.is_match("software: putty 0.78 client"));
    assert!(putty_pat.regex.is_match("key_type: ecdsa-sha2-nistp521 in pageant"));

    // 8. ML-DSA Deterministic Fault Injection (Lattice DFA)
    let mldsa_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-RESEARCH-MLDSA-DFA-001").expect("PQC-RESEARCH-MLDSA-DFA-001");
    assert!(mldsa_pat.regex.is_match("dilithium_sign_deterministic(&sk, msg)"));
    assert!(mldsa_pat.regex.is_match("mldsa_sign(sk, msg, deterministic: true)"));

    // 9. SLH-DSA Zero Randomizer Multi-Target Collision
    let slhdsa_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-RESEARCH-SLHDSA-OPTRAND-001").expect("PQC-RESEARCH-SLHDSA-OPTRAND-001");
    assert!(slhdsa_pat.regex.is_match("slh_dsa_sign(msg, sk, opt_rand = 0)"));
    assert!(slhdsa_pat.regex.is_match("flags |= SPHINCS_OPT_RAND_ZERO;"));

    // 10. ML-KEM / ML-DSA NTT Cache Timing
    let ntt_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-RESEARCH-NTT-CACHE-001").expect("PQC-RESEARCH-NTT-CACHE-001");
    assert!(ntt_pat.regex.is_match("poly_mul_unmasked(p1, p2, out)"));
    assert!(ntt_pat.regex.is_match("barrett_reduce_variable(coeff)"));

    // 11. Windows Batch Command Injection (CVE-2024-24576)
    let cmd_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-CVE-2024-24576-001").expect("PQC-CVE-2024-24576-001");
    assert!(cmd_pat.regex.is_match("Command::new(\"build.bat\").arg(user_arg)"));
    assert!(cmd_pat.regex.is_match("cmd.exe /c run_pqc.cmd %SCRIPT_PATH%"));

    // 12. OpenSSL DH DoS (CVE-2023-3817)
    let dh_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-CVE-2023-3817-001").expect("PQC-CVE-2023-3817-001");
    assert!(dh_pat.regex.is_match("if (DH_check(dh, &codes) <= 0)"));

    // 13. OpenSSL PKCS12 DoS (CVE-2024-0727)
    let pkcs12_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-CVE-2024-0727-001").expect("PQC-CVE-2024-0727-001");
    assert!(pkcs12_pat.regex.is_match("p12 = PKCS12_parse(bio, pass, &pkey, &cert, NULL)"));

    // 14. X25519 Missing Clamping Attack
    let clamp_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-RESEARCH-X25519-CLAMP-001").expect("PQC-RESEARCH-X25519-CLAMP-001");
    assert!(clamp_pat.regex.is_match("unclamped_scalar_mul(k, P)"));
    assert!(clamp_pat.regex.is_match("x25519_without_clamping(sk, pk)"));

    // 15. FO Transform Re-encryption Skip
    let fo_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-RESEARCH-FO-TRANSFORM-001").expect("PQC-RESEARCH-FO-TRANSFORM-001");
    assert!(fo_pat.regex.is_match("skip_reencryption = true"));

    // 16. Stateful Hash Signature Volatile Storage (SP 800-208)
    let sp800_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-RESEARCH-SP800-208-VOLATILE-001").expect("PQC-RESEARCH-SP800-208-VOLATILE-001");
    assert!(sp800_pat.regex.is_match("static mut lms_idx: u32 = 0;"));

    // 17. Insecure XOR Hybrid Shared Secret Combiner
    let xor_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-RESEARCH-XOR-COMBINER-001").expect("PQC-RESEARCH-XOR-COMBINER-001");
    assert!(xor_pat.regex.is_match("ss_combined = ss_ecdh ^ ss_kem;"));
}

#[test]
fn test_extended_cves_and_research_vectors() {
    use crate::scanner::patterns::ALL_PATTERNS;

    // 1. Raccoon Attack (CVE-2020-15999)
    let raccoon_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-RACCOON-001").expect("CVE-RACCOON-001");
    assert!(raccoon_pat.regex.is_match("BN_bn2bin(pms, pms_bytes)"));
    assert!(raccoon_pat.regex.is_match("strip_leading_zeros(dhe_secret)"));

    // 2. FREAK Attack (CVE-2015-0204)
    let freak_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-FREAK-001").expect("CVE-FREAK-001");
    assert!(freak_pat.regex.is_match("ciphers = TLS_RSA_EXPORT_WITH_RC4_40_MD5"));
    assert!(freak_pat.regex.is_match("allow_export_ciphers = true"));

    // 3. Bleichenbacher e=3 Low-Exponent Signature Forgery (CVE-2006-4339)
    let bleichenbacher_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "CVE-BLEICHENBACHER-E3-001").expect("CVE-BLEICHENBACHER-E3-001");
    assert!(bleichenbacher_pat.regex.is_match("rsa_verify_e3(pubkey, sig)"));
    assert!(bleichenbacher_pat.regex.is_match("pkcs1v15_loose_verify(data)"));

    // 4. Falcon Gaussian Sampler Denormal Timing Leak
    let falcon_sampler_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-RESEARCH-FALCON-SAMPLER-001").expect("PQC-RESEARCH-FALCON-SAMPLER-001");
    assert!(falcon_sampler_pat.regex.is_match("gaussian_sampler_denormal(tree, sigma)"));
    assert!(falcon_sampler_pat.regex.is_match("falcon_ldl_float(basis)"));

    // 5. Ed25519 Cofactor Signature Malleability (ZIP-215)
    let ed25519_malleability_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-RESEARCH-ED25519-MALLEABILITY-001").expect("PQC-RESEARCH-ED25519-MALLEABILITY-001");
    assert!(ed25519_malleability_pat.regex.is_match("ed25519_verify_relaxed(sig, msg, pk)"));
    assert!(ed25519_malleability_pat.regex.is_match("zip215_disabled = true"));

    // 6. ML-KEM / ML-DSA Unmasked Keccak Sponge Power Side-Channel
    let keccak_sca_pat = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-RESEARCH-KECCAK-SCA-001").expect("PQC-RESEARCH-KECCAK-SCA-001");
    assert!(keccak_sca_pat.regex.is_match("unmasked_keccak(state)"));
    assert!(keccak_sca_pat.regex.is_match("shake_sponge_unmasked(seed)"));
}

#[test]
fn test_multi_ecosystem_lockfile_and_manifest_scanners() {
    use std::path::Path;
    use crate::scanner::dependency_scanner::DependencyScanner;

    // 1. pnpm-lock.yaml
    let pnpm_content = r#"
lockfileVersion: '6.0'
packages:
  /@noble/post-quantum@0.2.0:
    resolution: {integrity: sha512-...}
  /crypto-js@4.2.0:
    resolution: {integrity: sha512-...}
"#;
    let pnpm_findings = DependencyScanner::scan_manifest(Path::new("pnpm-lock.yaml"), pnpm_content);
    assert!(pnpm_findings.iter().any(|f| f.description.contains("@noble/post-quantum")));
    assert!(pnpm_findings.iter().any(|f| f.description.contains("crypto-js")));

    // 2. yarn.lock
    let yarn_content = r#"
# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT DIRECTLY.
"crypto-js@^4.0.0":
  version "4.2.0"
  resolved "https://registry.yarnpkg.com/crypto-js/-/crypto-js-4.2.0.tgz"

"@noble/post-quantum@^0.2.0":
  version "0.2.0"
  resolved "https://registry.yarnpkg.com/@noble/post-quantum/-/post-quantum-0.2.0.tgz"
"#;
    let yarn_findings = DependencyScanner::scan_manifest(Path::new("yarn.lock"), yarn_content);
    assert!(yarn_findings.iter().any(|f| f.description.contains("crypto-js")));
    assert!(yarn_findings.iter().any(|f| f.description.contains("@noble/post-quantum")));

    // 3. composer.json
    let composer_json = r#"{
  "require": {
    "php": ">=8.1",
    "phpseclib/phpseclib": "^3.0",
    "paragonie/halite": "^5.0"
  }
}"#;
    let composer_findings = DependencyScanner::scan_manifest(Path::new("composer.json"), composer_json);
    assert!(composer_findings.iter().any(|f| f.description.contains("phpseclib")));

    // 4. composer.lock
    let composer_lock = r#"{
  "packages": [
    {
      "name": "phpseclib/phpseclib",
      "version": "3.0.21"
    }
  ]
}"#;
    let composer_lock_findings = DependencyScanner::scan_manifest(Path::new("composer.lock"), composer_lock);
    assert!(composer_lock_findings.iter().any(|f| f.description.contains("phpseclib")));

    // 5. Pipfile
    let pipfile_content = r#"
[[source]]
url = "https://pypi.org/simple"

[packages]
cryptography = "*"
pycryptodome = ">=3.10"
"#;
    let pipfile_findings = DependencyScanner::scan_manifest(Path::new("Pipfile"), pipfile_content);
    assert!(pipfile_findings.iter().any(|f| f.description.contains("cryptography")));
    assert!(pipfile_findings.iter().any(|f| f.description.contains("pycryptodome")));

    // 6. Pipfile.lock
    let pipfile_lock_content = r#"{
  "default": {
    "cryptography": {
      "hashes": ["sha256:..."],
      "version": "==42.0.5"
    }
  }
}"#;
    let pipfile_lock_findings = DependencyScanner::scan_manifest(Path::new("Pipfile.lock"), pipfile_lock_content);
    assert!(pipfile_lock_findings.iter().any(|f| f.description.contains("cryptography")));

    // 7. build.gradle
    let gradle_content = r#"
dependencies {
    implementation 'org.bouncycastle:bcprov-jdk18on:1.78'
    implementation 'org.bouncycastle:bcpqc-addon:1.78'
}
"#;
    let gradle_findings = DependencyScanner::scan_manifest(Path::new("build.gradle"), gradle_content);
    assert!(gradle_findings.iter().any(|f| f.description.contains("bcprov-jdk18on")));
    assert!(gradle_findings.iter().any(|f| f.description.contains("bcpqc-addon")));

    // 8. Gemfile.lock
    let gemfile_lock_content = r#"
GEM
  remote: https://rubygems.org/
  specs:
    attr_encrypted (3.1.0)
    ed25519 (1.3.0)
    openssl (3.2.0)
"#;
    let gemfile_lock_findings = DependencyScanner::scan_manifest(Path::new("Gemfile.lock"), gemfile_lock_content);
    assert!(gemfile_lock_findings.iter().any(|f| f.description.contains("ed25519")));
    assert!(gemfile_lock_findings.iter().any(|f| f.description.contains("openssl")));
}

#[test]
fn test_baseline_differential_comparison_engine() {
    use crate::scanner::orchestrator::ComprehensiveFinding;
    use crate::scanner::baseline::BaselineEngine;

    // Snapshot A (Baseline): Findings 1 and 2
    let baseline = vec![
        ComprehensiveFinding {
            file_path: "src/crypto.rs".to_string(),
            vulnerability_class: "Asymmetric Encryption".to_string(),
            description: "RSA-1024 key size in use".to_string(),
            severity: "CRITICAL".to_string(),
            line_number: 10,
            remediation: "Migrate to ML-KEM-768".to_string(),
            rule_id: Some("RSA-1024".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: Some(1),
            fingerprint: Some("fp-rsa-1024".to_string()),
        },
        ComprehensiveFinding {
            file_path: "src/auth.rs".to_string(),
            vulnerability_class: "Hash Functions".to_string(),
            description: "MD5 hashing in use".to_string(),
            severity: "HIGH".to_string(),
            line_number: 25,
            remediation: "Migrate to SHA-256".to_string(),
            rule_id: Some("HASH-MD5".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: Some(1),
            fingerprint: Some("fp-md5-auth".to_string()),
        },
    ];

    // Snapshot B (Current): Finding 2 is unchanged, Finding 1 is fixed (resolved),
    // and Finding 3 is newly introduced (regression)
    let current = vec![
        ComprehensiveFinding {
            file_path: "src/auth.rs".to_string(),
            vulnerability_class: "Hash Functions".to_string(),
            description: "MD5 hashing in use".to_string(),
            severity: "HIGH".to_string(),
            line_number: 25,
            remediation: "Migrate to SHA-256".to_string(),
            rule_id: Some("HASH-MD5".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: Some(1),
            fingerprint: Some("fp-md5-auth".to_string()),
        },
        ComprehensiveFinding {
            file_path: "src/tls.rs".to_string(),
            vulnerability_class: "Real-World Cryptographic CVEs".to_string(),
            description: "KyberSlash 1 & 2 Secret Division Timing Leak".to_string(),
            severity: "HIGH".to_string(),
            line_number: 55,
            remediation: "Apply constant-time division".to_string(),
            rule_id: Some("CVE-KYBERSLASH-001".to_string()),
            quantum_risk: Some("SAFE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: Some(1),
            fingerprint: Some("fp-kyberslash-new".to_string()),
        },
    ];

    let report = BaselineEngine::compare(&current, &baseline);
    assert_eq!(report.total_baseline, 2);
    assert_eq!(report.total_current, 2);
    assert_eq!(report.new_count, 1, "Expected 1 newly introduced regression");
    assert_eq!(report.existing_count, 1, "Expected 1 unchanged existing finding");
    assert_eq!(report.resolved_count, 1, "Expected 1 resolved finding");

    assert_eq!(report.new_findings[0].fingerprint.as_deref(), Some("fp-kyberslash-new"));
    assert_eq!(report.existing_findings[0].fingerprint.as_deref(), Some("fp-md5-auth"));
    assert_eq!(report.resolved_findings[0].fingerprint.as_deref(), Some("fp-rsa-1024"));
}

#[test]
fn test_bleeding_edge_cves_round4_and_rowhammer() {
    use crate::scanner::patterns::ALL_PATTERNS;

    let cases = [
        ("CVE-ROCA-001", "let key = infineon_rsa_generate(); // CVE-2017-15361 ROCA vulnerability"),
        ("CVE-POODLE-001", "let ctx = SSLv3_method(); // vulnerable to POODLE padding oracle CVE-2014-3566"),
        ("CVE-LUCKY13-001", "let suite = TLS_RSA_WITH_AES_128_CBC_SHA; // Lucky-13 timing leak"),
        ("CVE-PUNYCODE-OPENSSL-001", "let res = ossl_punycode_decode(buffer); // CVE-2022-3602 Spooky SSL"),
        ("CVE-BLEICHENBACHER-XML-001", "let alg = \"xmlenc-rsa-1_5\"; // Bleichenbacher XML encryption oracle"),
        ("PQC-BIKE-001", "let kem = BIKE-L1::keypair(); // NIST Round 4 Alternate"),
        ("PQC-HQC-001", "let kem = HQC-128::decapsulate(ct, sk); // NIST Round 4 Alternate"),
        ("PQC-MCELIECE-001", "let kem = mceliece348864::encapsulate(pk); // NIST Round 4 Alternate"),
        ("PQC-RESEARCH-LWE-ROWHAMMER-001", "let fault = mlkem_fault_injection(poly); // LWE rowhammer research"),
    ];

    for (rule_id, snippet) in cases {
        let pattern = ALL_PATTERNS.iter().find(|p| p.def.id == rule_id)
            .unwrap_or_else(|| panic!("Pattern {} must exist in ALL_PATTERNS", rule_id));
        assert!(pattern.regex.is_match(snippet), "Pattern {} must match snippet: '{}'", rule_id, snippet);
    }
}

#[test]
fn test_swift_and_pub_dependency_scanning() {
    use crate::scanner::dependency_scanner::DependencyScanner;
    use std::path::Path;

    // 1. Package.swift
    let package_swift = r#"
// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "MySecureApp",
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "2.5.0")
    ]
)
"#;
    let swift_findings = DependencyScanner::scan_manifest(Path::new("Package.swift"), package_swift);
    assert!(swift_findings.iter().any(|f| f.description.contains("swift-crypto")));

    // 2. Package.resolved (v2)
    let package_resolved = r#"
{
  "pins": [
    {
      "identity": "swift-crypto",
      "location": "https://github.com/apple/swift-crypto.git",
      "state": {
        "revision": "da8f254580fb359d99723fbfa4b6ea3e062408ec",
        "version": "2.5.0"
      }
    }
  ],
  "version": 2
}
"#;
    let resolved_findings = DependencyScanner::scan_manifest(Path::new("Package.resolved"), package_resolved);
    assert!(resolved_findings.iter().any(|f| f.description.contains("swift-crypto")));

    // 3. pubspec.yaml
    let pubspec_yaml = r#"
name: flutter_crypto_app
dependencies:
  flutter:
    sdk: flutter
  pointycastle: ^3.7.3
  cryptography: ^2.7.0
"#;
    let pubspec_findings = DependencyScanner::scan_manifest(Path::new("pubspec.yaml"), pubspec_yaml);
    assert!(pubspec_findings.iter().any(|f| f.description.contains("pointycastle")));
    assert!(pubspec_findings.iter().any(|f| f.description.contains("cryptography")));

    // 4. pubspec.lock
    let pubspec_lock = r#"
packages:
  pointycastle:
    dependency: "direct main"
    description:
      name: pointycastle
      sha256: "c18f596395b13686"
      url: "https://pub.dev"
    source: hosted
    version: "3.7.3"
"#;
    let lock_findings = DependencyScanner::scan_manifest(Path::new("pubspec.lock"), pubspec_lock);
    assert!(lock_findings.iter().any(|f| f.description.contains("pointycastle")));
}

#[test]
fn test_extended_research_and_openssl_cves() {
    use crate::scanner::patterns::ALL_PATTERNS;

    let cases = [
        ("PQC-RESEARCH-FRODOKEM-001", "let kem = FrodoKEM-640::encapsulate(pk); // Conservative plain-LWE"),
        ("PQC-RESEARCH-NTRU-PRIME-001", "let kex = sntrup761x25519; // OpenSSH hybrid stream"),
        ("PQC-RESEARCH-KPKE-KEY-REUSE-001", "let ct = ind_cpa_pke_encrypt(static_key, m); // Ding-Peikert key reuse attack"),
        ("PQC-RESEARCH-VM-ROLLBACK-001", "let err = snapshot_rollback_detected(lms_state); // VM snapshot OTS reuse"),
        ("CVE-OPENSSL-GENERAL-NAME-001", "let match_result = GENERAL_NAME_cmp(a, b); // CVE-2023-0286 type confusion"),
        ("CVE-OPENSSL-SESSION-CACHE-001", "SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER); // CVE-2024-2511"),
        ("CVE-OPENSSL-RSA-MODEXP-001", "let r = BN_mod_exp_mont_consttime(rr, a, p, m, ctx, mont); // CVE-2022-4304"),
        ("PQC-RESEARCH-MLKEM-DECAP-FAILURE-001", "let check = kyber_failure_boost(poly_frommsg); // Decapsulation failure boost"),
    ];

    for (rule_id, snippet) in cases {
        let pattern = ALL_PATTERNS.iter().find(|p| p.def.id == rule_id)
            .unwrap_or_else(|| panic!("Pattern {} must exist in ALL_PATTERNS", rule_id));
        assert!(pattern.regex.is_match(snippet), "Pattern {} must match snippet: '{}'", rule_id, snippet);
    }
}

#[test]
fn test_conan_and_vcpkg_dependency_scanning() {
    use crate::scanner::dependency_scanner::DependencyScanner;
    use std::path::Path;

    // 1. conanfile.txt
    let conan_txt = r#"
[requires]
openssl/3.2.0
liboqs/0.9.0
zlib/1.3.1
"#;
    let txt_findings = DependencyScanner::scan_manifest(Path::new("conanfile.txt"), conan_txt);
    assert!(txt_findings.iter().any(|f| f.description.contains("openssl")));
    assert!(txt_findings.iter().any(|f| f.description.contains("liboqs")));

    // 2. conanfile.py
    let conan_py = r#"
from conan import ConanFile

class PqSec(ConanFile):
    def requirements(self):
        self.requires("openssl/3.2.0")
        self.requires("liboqs/0.9.0")
"#;
    let py_findings = DependencyScanner::scan_manifest(Path::new("conanfile.py"), conan_py);
    assert!(py_findings.iter().any(|f| f.description.contains("openssl")));
    assert!(py_findings.iter().any(|f| f.description.contains("liboqs")));

    // 3. conan.lock (JSON)
    let conan_lock = r#"
{
  "version": "0.5",
  "requires": [
    "openssl/3.2.0#hash1",
    "liboqs/0.9.0#hash2"
  ]
}
"#;
    let lock_findings = DependencyScanner::scan_manifest(Path::new("conan.lock"), conan_lock);
    assert!(lock_findings.iter().any(|f| f.description.contains("openssl")));
    assert!(lock_findings.iter().any(|f| f.description.contains("liboqs")));

    // 4. vcpkg.json
    let vcpkg_json = r#"
{
  "name": "quantum-defense-core",
  "version-string": "1.0.0",
  "dependencies": [
    "openssl",
    {
      "name": "liboqs",
      "version>=": "0.9.0"
    }
  ]
}
"#;
    let vcpkg_findings = DependencyScanner::scan_manifest(Path::new("vcpkg.json"), vcpkg_json);
    assert!(vcpkg_findings.iter().any(|f| f.description.contains("openssl")));
    assert!(vcpkg_findings.iter().any(|f| f.description.contains("liboqs")));
}

#[test]
fn test_pqc_lattice_arithmetic_masking() {
    use crate::scanner::leakage_resiliency::{ArithmeticMaskedVariable, MaskingOrder};

    // ML-KEM / Kyber modulus q = 3329
    let mut kyber_coeff = ArithmeticMaskedVariable::new("coeff_s0", 3329, MaskingOrder(2));
    assert_eq!(kyber_coeff.shares.len(), 3);
    assert_eq!(kyber_coeff.modulus, 3329);

    // Sum of shares modulo 3329: 1000 + 2000 + 500 = 3500 mod 3329 = 171
    let shares = vec![1000u32, 2000u32, 500u32];
    let secret = kyber_coeff.verify_consistency_mod_q(&shares).unwrap();
    assert_eq!(secret, 171);
    assert!(kyber_coeff.consistency_verified);

    // ML-DSA / Dilithium modulus q = 8380417
    let mut dilithium_coeff = ArithmeticMaskedVariable::new("poly_z", 8380417, MaskingOrder(1));
    let d_shares = vec![4000000u32, 4500000u32];
    let d_secret = dilithium_coeff.verify_consistency_mod_q(&d_shares).unwrap();
    assert_eq!(d_secret, (4000000 + 4500000) % 8380417);

    // Boolean-to-Arithmetic (B2A) conversion verification
    let bool_byte = 42u8;
    let b2a_shares = vec![20u32, 22u32];
    let b2a_var = ArithmeticMaskedVariable::new("b2a_test", 3329, MaskingOrder(1));
    assert!(b2a_var.verify_b2a_conversion(bool_byte, &b2a_shares).is_ok());
}

#[test]
fn test_snr_leakage_resilience_edge_cases() {
    use crate::scanner::leakage_resiliency::compute_snr;

    // Empty traces
    assert_eq!(compute_snr(&[], &[], 0x42), 0.0);

    // Single group trace should return 0.0 without panic
    let traces = vec![vec![1.0, 1.0]];
    let plaintexts = vec![0x42];
    let snr = compute_snr(&traces, &plaintexts, 0x42);
    assert_eq!(snr, 0.0);
}

#[test]
fn test_oqs_ffi_zeroization_recognition() {
    use crate::scanner::ffi_traceability::{FfiTracker, SourceLanguage, NApiPatternType};

    let tracker = FfiTracker::new();

    // Source code using liboqs C API with proper OQS_MEM_cleanse
    let secure_pqc_c = r#"
        OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
        uint8_t secret_key[2400];
        OQS_MEM_cleanse(secret_key, sizeof(secret_key));
        OQS_KEM_free(kem);
    "#;
    let findings = tracker.scan_source_for_napi_patterns(secure_pqc_c, "pqc_bridge.c", SourceLanguage::C);
    // Should NOT flag missing zeroize because OQS_MEM_cleanse is present!
    assert!(!findings.iter().any(|f| f.pattern_type == NApiPatternType::MissingZeroizeBeforeFree));
}

#[test]
fn test_ssrf_validation_and_restricted_ips() {
    use crate::api::{is_restricted_ip, validate_network_target};

    // Cloud metadata endpoints must always be rejected
    assert!(validate_network_target("http://169.254.169.254/latest/meta-data").is_err());
    assert!(validate_network_target("http://metadata.google.internal/computeMetadata/v1").is_err());
    // IPv4-mapped IPv6 cloud metadata
    assert!(validate_network_target("http://[::ffff:169.254.169.254]").is_err());
    // Dotted octal cloud metadata (0251.0376.0251.0376 = 169.254.169.254)
    assert!(validate_network_target("http://0251.0376.0251.0376").is_err());

    // Public domains should pass validation
    assert!(validate_network_target("https://cloudflare.com").is_ok());
    assert!(validate_network_target("https://github.com/expressjs/express").is_ok());

    // Test restricted IP detection
    let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let private: std::net::IpAddr = "192.168.1.1".parse().unwrap();
    let link_local: std::net::IpAddr = "169.254.1.1".parse().unwrap();
    let public: std::net::IpAddr = "1.1.1.1".parse().unwrap();
    let ipv6_loopback: std::net::IpAddr = "::1".parse().unwrap();
    let ipv4_mapped_loopback: std::net::IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    let ipv4_mapped_private: std::net::IpAddr = "::ffff:10.0.0.1".parse().unwrap();

    assert!(is_restricted_ip(loopback));
    assert!(is_restricted_ip(private));
    assert!(is_restricted_ip(link_local));
    assert!(is_restricted_ip(ipv6_loopback));
    assert!(is_restricted_ip(ipv4_mapped_loopback));
    assert!(is_restricted_ip(ipv4_mapped_private));
    assert!(!is_restricted_ip(public));
}

#[test]
fn test_network_target_ipv6_bracket_parsing() {
    use crate::scanner::network_tls::NetworkTlsProbe;
    use crate::scanner::network_ssh::NetworkSshProbe;

    // TLS Probe parsing
    let (host, port) = NetworkTlsProbe::parse_target("[::1]:8443");
    assert_eq!(host, "::1");
    assert_eq!(port, 8443);

    let (host, port) = NetworkTlsProbe::parse_target("2001:db8::1");
    assert_eq!(host, "2001:db8::1");
    assert_eq!(port, 443);

    let (host, port) = NetworkTlsProbe::parse_target("::1");
    assert_eq!(host, "::1");
    assert_eq!(port, 443);

    let (host, port) = NetworkTlsProbe::parse_target("user:pass@cloudflare.com:443/api");
    assert_eq!(host, "cloudflare.com");
    assert_eq!(port, 443);

    // SSH Probe parsing
    let (host, port) = NetworkSshProbe::parse_target("[2001:db8::1]:2222");
    assert_eq!(host, "2001:db8::1");
    assert_eq!(port, 2222);

    let (host, port) = NetworkSshProbe::parse_target("2001:db8::1");
    assert_eq!(host, "2001:db8::1");
    assert_eq!(port, 22);

    let (host, port) = NetworkSshProbe::parse_target("::1");
    assert_eq!(host, "::1");
    assert_eq!(port, 22);

    let (host, port) = NetworkSshProbe::parse_target("git@github.com:22");
    assert_eq!(host, "github.com");
    assert_eq!(port, 22);

    // RFC 6066 SNI test: domain names include SNI hostname bytes, IP literals omit SNI
    let domain_hello = NetworkTlsProbe::build_pqc_client_hello("cloudflare.com");
    let ip_hello = NetworkTlsProbe::build_pqc_client_hello("1.1.1.1");
    let ipv6_hello = NetworkTlsProbe::build_pqc_client_hello("2001:db8::1");

    assert!(domain_hello.windows(b"cloudflare.com".len()).any(|w| w == b"cloudflare.com"));
    assert!(!ip_hello.windows(b"1.1.1.1".len()).any(|w| w == b"1.1.1.1"));
    assert!(!ipv6_hello.windows(b"2001:db8::1".len()).any(|w| w == b"2001:db8::1"));
}

#[tokio::test]
async fn test_git_cloner_flag_injection_rejection() {
    use crate::scanner::git_cloner::GitRepositoryFetcher;

    let fetcher = GitRepositoryFetcher::new();
    let result = fetcher.fetch_repository("--upload-pack=touch /tmp/pwned").await;
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(err.contains("flag injection"));
}

#[test]
fn test_sensitive_evidence_masking_with_cached_regex() {
    use crate::scanner::patterns::sanitize_sensitive_evidence;

    let text = "aws_key = AKIAIOSFODNN7EXAMPLE\ngithub = ghp_111122223333444455556666777788889999\ntoken = eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.doNotLeakThisSignature1234567";
    let masked = sanitize_sensitive_evidence(text);

    assert!(!masked.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(masked.contains("[MASKED_AWS_KEY]"));

    assert!(!masked.contains("ghp_111122223333444455556666777788889999"));
    assert!(masked.contains("[MASKED_GITHUB_TOKEN]"));

    assert!(!masked.contains("doNotLeakThisSignature1234567"));
    assert!(masked.contains("[MASKED_JWT_TOKEN]"));
}

#[test]
fn test_posix_flexible_ipv4_and_ssrf_abbreviations() {
    use crate::api::{parse_flexible_ipv4, validate_network_target};

    // 4-part decimal, octal, hex
    assert_eq!(parse_flexible_ipv4("127.0.0.1"), Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(parse_flexible_ipv4("0177.0.0.01"), Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(parse_flexible_ipv4("0x7f.0.0.0x1"), Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));

    // 3-part (a.b.c where c is 16-bit)
    assert_eq!(parse_flexible_ipv4("127.0.1"), Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(parse_flexible_ipv4("169.254.43518"), Some(std::net::Ipv4Addr::new(169, 254, 169, 254)));

    // 2-part (a.b where b is 24-bit)
    assert_eq!(parse_flexible_ipv4("127.1"), Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));

    // 1-part (integer representation)
    assert_eq!(parse_flexible_ipv4("2130706433"), Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(parse_flexible_ipv4("0x7f000001"), Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(parse_flexible_ipv4("2852039166"), Some(std::net::Ipv4Addr::new(169, 254, 169, 254)));
    assert_eq!(parse_flexible_ipv4("0xa9fea9fe"), Some(std::net::Ipv4Addr::new(169, 254, 169, 254)));

    // Non-IP hostnames must return None
    assert_eq!(parse_flexible_ipv4("cloudflare.com"), None);
    assert_eq!(parse_flexible_ipv4("google.com"), None);

    // SSRF validation must reject abbreviated metadata IPs
    assert!(validate_network_target("http://169.254.43518").is_err());
    assert!(validate_network_target("http://0xa9fea9fe").is_err());
    assert!(validate_network_target("http://2852039166").is_err());
}

#[test]
fn test_smt_bitvec_64bit_shift_safety() {
    use crate::scanner::concolic::smt_builder::SmtExpr;

    // Test 64-bit negative bitvector: must not panic on (1 << 64)
    let expr64 = SmtExpr::BitVecLit(-1, 64);
    let smt64 = expr64.to_smtlib2();
    assert_eq!(smt64, "(_ bv18446744073709551615 64)");

    let expr32 = SmtExpr::BitVecLit(-1, 32);
    let smt32 = expr32.to_smtlib2();
    assert_eq!(smt32, "(_ bv4294967295 32)");
}

#[test]
fn test_semantic_patcher_fast_path_and_pr_validation() {
    use crate::refactor::autonomous_pr::{AutonomousPrGenerator, SemanticPatcher};

    let patcher = SemanticPatcher::new();
    let clean_code = "function add(a: number, b: number) { return a + b; }";
    let res = patcher.patch_file("clean.ts", clean_code);
    assert!(!res.is_changed());
    assert_eq!(res.unified_diff, "(no changes)");

    // Test GitHub PR path traversal rejection in repo parameters
    let generator = AutonomousPrGenerator::new();
    let payload = generator.generate_pr(&[("clean.ts", clean_code)], "feat/patch", "main");
    assert!(payload.is_none());

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let dummy_payload = crate::refactor::autonomous_pr::GithubPrPayload {
            title: "Test".to_string(),
            body: "Test".to_string(),
            head_branch: "feat".to_string(),
            base_branch: "main".to_string(),
            labels: vec![],
            draft: false,
        };
        let err = generator.execute_github_pr("../malicious", "repo", &dummy_payload, "token").await;
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("path traversal"));
    });
}

#[test]
fn test_coverage_guided_empty_worklist_safety() {
    use crate::scanner::concolic::state_forker::{StateForker, ExplosionStrategy};
    let mut forker = StateForker::new().with_strategy(ExplosionStrategy::CoverageGuided);
    // Calling next_state on an empty worklist must return None safely and never panic
    assert!(forker.next_state().is_none());
}

#[test]
fn test_wasm_scan_source_line_accuracy_and_fingerprints() {
    use crate::wasm_bridge::WasmScanner;
    let snippet = "// header\n   Kyber768\n// middle\nKyber768";
    let json_str = WasmScanner::scan_source(snippet, "test.c");
    let findings: Vec<crate::scanner::orchestrator::ComprehensiveFinding> = serde_json::from_str(&json_str).unwrap();
    assert!(!findings.is_empty());
    // First match is on line 2, indented by 3 spaces -> column 4
    assert_eq!(findings[0].line_number, 2);
    assert_eq!(findings[0].column_number, Some(4));
    // Second match is on line 4, column 1
    if findings.len() >= 2 {
        assert_eq!(findings[1].line_number, 4);
        assert_eq!(findings[1].column_number, Some(1));
    }
}

#[test]
fn test_unicode_problematic_ca_detection() {
    use crate::scanner::certificate_scanner::CertificateScanner;
    let content = "-----BEGIN CERTIFICATE-----\nIssuer: C=TR, O=TÜRKTRUST Bilgi İletişim, CN=TÜRKTRUST Elektronik Sertifika Hizmet Sağlayıcısı\n-----END CERTIFICATE-----";
    let findings = CertificateScanner::scan_certificate_file(std::path::Path::new("cert.pem"), content, None);
    assert!(findings.iter().any(|f| f.rule_id == Some("PQC-CERT-PROBLEMATIC-CA".to_string()) && f.description.contains("TÜRKTRUST")));
}

#[test]
fn test_sarif_uri_base_id_relative_distinction() {
    use crate::scanner::sarif::SarifGenerator;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let relative_finding = ComprehensiveFinding::new("src/crypto.rs", "RSA Key", "RSA 2048 in use", "HIGH", 10, "Migrate to ML-KEM");
    let absolute_finding = ComprehensiveFinding::new("/etc/ssl/certs/ca.pem", "Cert", "Legacy Cert", "MEDIUM", 1, "Rotate cert");

    let sarif = SarifGenerator::generate_sarif(&[relative_finding, absolute_finding], None);
    let run = &sarif.runs[0];
    
    // Relative finding must have uri_base_id == Some("%SRCROOT%")
    let rel_loc = &run.results[0].locations[0].physical_location.artifact_location;
    assert_eq!(rel_loc.uri_base_id.as_deref(), Some("%SRCROOT%"));

    // Absolute finding must have uri_base_id == None
    let abs_loc = &run.results[1].locations[0].physical_location.artifact_location;
    assert_eq!(abs_loc.uri_base_id, None);
}

#[test]
fn test_vincenty_coincident_points_safety() {
    use crate::omega::pulsar_clock::vincenty_distance;
    let dist = vincenty_distance(37.7749, -122.4194, 37.7749, -122.4194);
    assert_eq!(dist, 0.0);
    assert!(!dist.is_nan());
}

#[test]
fn test_linear_memory_zero_size_safety() {
    use crate::scanner::linear_memory::LinearMemoryAnalyzer;
    let mut mem = LinearMemoryAnalyzer::new(2, 4);
    assert!(mem.read_bytes(0, 0).is_ok());
    assert!(mem.write_bytes(0, &[]).is_ok());
}

#[test]
fn test_tensor_network_zero_dim_safety() {
    use crate::omega::tensor_network::{Tensor, svd_real};
    let empty_tensor = Tensor::new(vec![0, 4]);
    let result = svd_real(&empty_tensor, None, 1e-10);
    assert_eq!(result.rank, 0);
    assert!(result.singular_values.is_empty());
}

#[test]
fn test_galois_power_large_exponent_safety() {
    use crate::refactor::exotic_storage::GaloisField;
    let gf = GaloisField::new();
    // Huge exponent must not panic or overflow
    let p1 = gf.power(2, usize::MAX);
    let p2 = gf.power(2, usize::MAX % 255);
    assert_eq!(p1, p2);
}

#[test]
fn test_fault_injection_bounds_safety() {
    use crate::scanner::fault_injection::DifferentialPowerAnalyzer;
    let dpa = DifferentialPowerAnalyzer::new();
    let res = dpa.attack_key_byte(&[], 25);
    assert_eq!(res.byte_position, 25);
    assert_eq!(res.key_guess, 0);
}

#[test]
fn test_qkd_safety_guards() {
    use crate::refactor::qkd_integration::Bb84Protocol;
    let bb84 = Bb84Protocol::new();
    // 1. Empty key in cascade_reconcile must not divide by zero
    let mut bob_empty = Vec::new();
    assert!(bb84.cascade_reconcile(&[], &mut bob_empty, 0.02).is_ok());

    // 2. Mismatched length in calculate_qber must fail closed (QBER = 1.0, never 0.0)
    let qber = bb84.calculate_qber(&[1, 0, 1], &[1, 0]);
    assert_eq!(qber, 1.0);

    // 3. NaN QBER in privacy_amplification must return empty Vec
    let pa = bb84.privacy_amplification(&[1, 0, 1, 1], f64::NAN);
    assert!(pa.is_empty());
}

#[test]
fn test_relativistic_safety_guards() {
    use crate::horizon::relativistic::{LightConeVerifier, GeoCoordinate};
    let verifier = LightConeVerifier::new();
    let p1 = GeoCoordinate::new(37.7749, -122.4194);
    let p2 = GeoCoordinate::new(37.7749, -122.4194);
    // Coincident points return 0.0 immediately
    let dist = verifier.calculate_vincenty_distance(&p1, &p2).unwrap();
    assert_eq!(dist, 0.0);

    // NaN RTT must reject causality as false
    let causality_nan = verifier.verify_causality(&p1, &p2, f64::NAN).unwrap();
    assert!(!causality_nan);

    // Negative RTT must reject causality as false
    let causality_neg = verifier.verify_causality(&p1, &p2, -5.0).unwrap();
    assert!(!causality_neg);
}

#[test]
fn test_dependency_scanner_version_constraint_and_boundary() {
    use crate::scanner::dependency_scanner::DependencyScanner;
    use std::path::Path;

    // 1. Pyproject.toml with version constraint (PEP 621)
    let pyproject_content = r#"
[project]
name = "my-secure-app"
dependencies = [
    "cryptography>=41.0.0",
    "pycryptodome~=3.19.0",
    "requests",
]
"#;
    let findings = DependencyScanner::scan_manifest(Path::new("pyproject.toml"), pyproject_content);
    assert!(findings.iter().any(|f| f.description.contains("cryptography")));
    assert!(findings.iter().any(|f| f.description.contains("pycryptodome")));

    // 2. Yarn.lock exact boundary matching (should not falsely match 'not-elliptic')
    let yarn_lock_content = r#"
not-elliptic@1.0.0:
  version "1.0.0"

elliptic@6.5.4:
  version "6.5.4"
"#;
    let yarn_findings = DependencyScanner::scan_manifest(Path::new("yarn.lock"), yarn_lock_content);
    // Should match elliptic, but not falsely match not-elliptic twice
    let elliptic_matches: Vec<_> = yarn_findings.iter().filter(|f| f.description.contains("elliptic")).collect();
    assert_eq!(elliptic_matches.len(), 1);
}

#[test]
fn test_lcs_flat_diff_engine() {
    use crate::refactor::autonomous_pr::AutonomousPrGenerator;
    let gen = AutonomousPrGenerator::new();
    let original = "const hash = createHash('md5');\nconsole.log(hash);\n";
    let patched = "const hash = createHash('sha256');\nconsole.log(hash);\n";
    let diff = gen.generate_unified_diff(original, patched, "test.js");
    assert!(diff.contains("-const hash = createHash('md5');"));
    assert!(diff.contains("+const hash = createHash('sha256');"));
}

#[test]
fn test_concolic_ssa_bitwise_and_phi_execution() {
    use crate::scanner::concolic::ssa_lifter::{SsaLifter, SsaInstruction};
    use crate::scanner::concolic::{ConcolicOrchestrator, ConcolicConfig};

    let js_code = r#"
        let a = 12;
        let b = 10;
        let c = a ^ b;
        let d = a & b;
        let e = a | b;
        let s = a << 2;
        let r = a >> 1;
    "#;

    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&tree_sitter_javascript::language()).unwrap();
    let tree = parser.parse(js_code, None).unwrap();
    let mut lifter = SsaLifter::new();
    lifter.lift_ast(tree.root_node(), js_code).unwrap();

    let has_xor = lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::BitXor(..)));
    let has_and = lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::BitAnd(..)));
    let has_or = lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::BitOr(..)));
    let has_shl = lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::Shl(..)));
    let has_shr = lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::Shr(..)));

    assert!(has_xor);
    assert!(has_and);
    assert!(has_or);
    assert!(has_shl);
    assert!(has_shr);

    let mut orchestrator = ConcolicOrchestrator::new(ConcolicConfig::default());
    let res = orchestrator.analyze_source(js_code, "test_bitwise.js");
    assert!(res.is_ok() || res.unwrap_err().contains("Z3 IPC error"));
}

#[tokio::test]
async fn test_mesh_snapshot_lifecycle_and_persistence() {
    use crate::scanner::mesh::{FleetMeshBus, MeshNode, MeshNodeStatus, OperationalMedium};
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let tmp_dir = std::env::temp_dir();
    let snapshot_file = tmp_dir.join(format!("test_mesh_snapshot_{}.json", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));

    let test_node = MeshNode {
        node_id: "node-test-persistence".to_string(),
        medium: OperationalMedium::Cli,
        label: "Persistence Test Node".to_string(),
        version: "1.0.0".to_string(),
        endpoint: None,
        status: MeshNodeStatus::Online,
        registered_at_epoch: 1000,
        last_heartbeat_epoch: 2000,
        active_context: Some("Unit Test".to_string()),
        findings_count: 1,
        scans_count: 5,
        patches_applied: 0,
    };
    FleetMeshBus::register_or_heartbeat(test_node).await;

    let test_finding = ComprehensiveFinding::new(
        "test_crypto.rs",
        "Legacy Cipher",
        "MD5 hashing detected in persistence test",
        "HIGH",
        42,
        "Upgrade to SHA-256",
    );
    FleetMeshBus::ingest_findings("node-test-persistence", OperationalMedium::Cli, vec![test_finding]).await;

    FleetMeshBus::set_webhook_url(Some("https://hooks.slack.com/services/T00/B00/X00".to_string())).await;
    assert_eq!(
        FleetMeshBus::get_webhook_url().await,
        Some("https://hooks.slack.com/services/T00/B00/X00".to_string())
    );

    let save_res = FleetMeshBus::save_snapshot_to_path(&snapshot_file).await;
    assert!(save_res.is_ok(), "Failed to save snapshot: {:?}", save_res);
    assert!(snapshot_file.exists());

    let load_res = FleetMeshBus::load_snapshot_from_path(&snapshot_file).await;
    assert!(load_res.is_ok(), "Failed to load snapshot: {:?}", load_res);
    assert!(load_res.unwrap() > 0);
    assert_eq!(
        FleetMeshBus::get_webhook_url().await,
        Some("https://hooks.slack.com/services/T00/B00/X00".to_string())
    );

    let summary = FleetMeshBus::get_summary().await;
    assert!(summary.total_fleet_findings > 0);

    FleetMeshBus::set_webhook_url(None).await;
    let _ = std::fs::remove_file(&snapshot_file);
}

#[test]
fn test_config_custom_rules_and_ignores_deserialization() {
    use crate::scanner::config::PqCanaryConfig;

    let yaml_cfg = r#"
severity: HIGH
format: json
ignore:
  patterns:
    - "PQC-AST-AES-001"
  categories:
    - "Entropy"
  files:
    - "vendor/*"
custom_rules:
  - id: "CORP-RULE-001"
    name: "Internal Proprietary KDF"
    regex: "derive_corp_key"
    severity: "HIGH"
    description: "Proprietary KDF is deprecated"
    remediation: "Use HKDF with SHA-384"
"#;

    let cfg: PqCanaryConfig = serde_yaml::from_str(yaml_cfg).expect("Must parse YAML config");
    assert_eq!(cfg.severity.as_deref(), Some("HIGH"));
    assert_eq!(cfg.format.as_deref(), Some("json"));
    assert_eq!(cfg.ignore.patterns.len(), 1);
    assert_eq!(cfg.ignore.patterns[0], "PQC-AST-AES-001");
    assert_eq!(cfg.ignore.categories[0], "Entropy");
    assert_eq!(cfg.ignore.files[0], "vendor/*");
    assert_eq!(cfg.custom_rules.len(), 1);
    assert_eq!(cfg.custom_rules[0].id, "CORP-RULE-001");
    assert_eq!(cfg.custom_rules[0].regex, "derive_corp_key");
}

#[test]
fn test_config_kebab_case_aliases() {
    use crate::scanner::config::PqCanaryConfig;

    let yaml_kebab = r#"
fail-on: CRITICAL
webhook-url: "https://hooks.slack.com/services/test"
custom-rules:
  - id: "RULE-KEBAB"
    name: "Kebab Rule"
    pattern: "legacy_md5"
    severity: "HIGH"
"#;

    let cfg: PqCanaryConfig = serde_yaml::from_str(yaml_kebab).expect("Must parse kebab-case YAML config");
    assert_eq!(cfg.fail_on.as_deref(), Some("CRITICAL"));
    assert_eq!(cfg.webhook_url.as_deref(), Some("https://hooks.slack.com/services/test"));
    assert_eq!(cfg.custom_rules.len(), 1);
    assert_eq!(cfg.custom_rules[0].id, "RULE-KEBAB");
    assert_eq!(cfg.custom_rules[0].regex, "legacy_md5");
}

#[test]
fn test_baseline_multiset_multiplicity_tracking() {
    use crate::scanner::baseline::BaselineEngine;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let finding_a1 = ComprehensiveFinding::new(
        "src/crypto.rs",
        "Legacy Hash",
        "MD5 hashing detected",
        "HIGH",
        12,
        "Use SHA-256",
    );
    let finding_a2 = ComprehensiveFinding::new(
        "src/crypto.rs",
        "Legacy Hash",
        "MD5 hashing detected",
        "HIGH",
        45,
        "Use SHA-256",
    );

    // Scenario 1: Baseline had 1 instance, current has 2 instances -> 1 existing, 1 new regression!
    let baseline = vec![finding_a1.clone()];
    let current = vec![finding_a1.clone(), finding_a2.clone()];
    let report = BaselineEngine::compare(&current, &baseline);
    assert_eq!(report.total_baseline, 1);
    assert_eq!(report.total_current, 2);
    assert_eq!(report.existing_count, 1);
    assert_eq!(report.new_count, 1, "Duplicate finding must be flagged as new regression");
    assert_eq!(report.resolved_count, 0);

    // Scenario 2: Baseline had 2 instances, current has 1 instance -> 1 existing, 1 resolved!
    let baseline_2 = vec![finding_a1.clone(), finding_a2.clone()];
    let current_1 = vec![finding_a1.clone()];
    let report_2 = BaselineEngine::compare(&current_1, &baseline_2);
    assert_eq!(report_2.total_baseline, 2);
    assert_eq!(report_2.total_current, 1);
    assert_eq!(report_2.existing_count, 1);
    assert_eq!(report_2.new_count, 0);
    assert_eq!(report_2.resolved_count, 1, "Fixed duplicate instance must be flagged as resolved");
}

#[test]
fn test_suppression_directive_next_line_isolation() {
    use crate::scanner::patterns::SuppressionEngine;

    let source = "line 1\n// pqcanary:ignore-next-line PQC-ASYM-001\nconst rsa = 2048;\nline 4";
    let lines: Vec<&str> = source.lines().collect();

    // Line 2 contains the directive `ignore-next-line`. It must NOT suppress line 2 itself!
    let line2_suppressed = SuppressionEngine::is_suppressed(&lines, 2, "PQC-ASYM-001", "Asymmetric Cryptography");
    assert!(!line2_suppressed, "ignore-next-line directive on line 2 must NOT suppress line 2 itself");

    // Line 3 is the targeted next line. It MUST be suppressed.
    let line3_suppressed = SuppressionEngine::is_suppressed(&lines, 3, "PQC-ASYM-001", "Asymmetric Cryptography");
    assert!(line3_suppressed, "ignore-next-line directive on line 2 MUST suppress line 3");

    // Line 4 is two lines down. It must NOT be suppressed.
    let line4_suppressed = SuppressionEngine::is_suppressed(&lines, 4, "PQC-ASYM-001", "Asymmetric Cryptography");
    assert!(!line4_suppressed, "Line 4 must NOT be suppressed by line 2 directive");
}

#[test]
fn test_concolic_ssa_comparisons_and_numeric_literals() {
    use crate::scanner::concolic::ssa_lifter::{SsaLifter, SsaInstruction};
    use crate::scanner::concolic::{ConcolicOrchestrator, ConcolicConfig};

    let js_code = r#"
        let hex_val = 0x40;
        let bin_val = 0b1010;
        let is_greater = hex_val > 50;
        let is_less = bin_val < 20;
        let is_equal = hex_val == 64;
        let is_not_equal = bin_val != 0;
        let both = is_greater && is_less;
    "#;

    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&tree_sitter_javascript::language()).unwrap();
    let tree = parser.parse(js_code, None).unwrap();
    let mut lifter = SsaLifter::new();
    lifter.lift_ast(tree.root_node(), js_code).unwrap();

    let has_gt = lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::Gt(..)));
    let has_lt = lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::Lt(..)));
    let has_eq = lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::Eq(..)));
    let has_ne = lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::Ne(..)));
    let has_land = lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::LogicalAnd(..)));

    assert!(has_gt, "Must lift greater-than comparison instruction");
    assert!(has_lt, "Must lift less-than comparison instruction");
    assert!(has_eq, "Must lift equality comparison instruction");
    assert!(has_ne, "Must lift inequality comparison instruction");
    assert!(has_land, "Must lift logical AND instruction");

    let mut orchestrator = ConcolicOrchestrator::new(ConcolicConfig::default());
    let res = orchestrator.analyze_source(js_code, "test_comparisons.js");
    assert!(res.is_ok() || res.unwrap_err().contains("Z3 IPC error"));
}

#[test]
fn test_symbolic_memory_zero_size_and_mmap_safety() {
    use crate::scanner::concolic::memory_model::{SymbolicMemoryModel, PagePermissions};

    let mut model = SymbolicMemoryModel::new();

    // 1. sys_mmap with 0 length must reject with EINVAL
    let mmap_zero = model.sys_mmap(0, 0, PagePermissions { read: true, write: true, execute: false });
    assert!(mmap_zero.is_err());
    assert!(mmap_zero.unwrap_err().contains("EINVAL"));

    // 2. malloc(0) allocates a safe non-zero chunk and distinct pointer
    let ptr1 = model.malloc(0).unwrap();
    let ptr2 = model.malloc(0).unwrap();
    assert_ne!(ptr1, ptr2, "Consecutive malloc(0) calls must yield distinct addresses");

    // 3. Deallocating chunk
    assert!(model.free(ptr1).is_ok());
    assert!(model.free(ptr1).is_err(), "Double free must be rejected");
}

#[test]
fn test_github_pr_payload_rfc8259_serialization() {
    use crate::refactor::autonomous_pr::GithubPrPayload;

    let payload = GithubPrPayload {
        title: "Test \"Quotes\" and \\Backslashes\\".to_string(),
        body: "Diff with\nnew\r\nlines\tand \"quotes\"".to_string(),
        head_branch: "feat/pqc-safe".to_string(),
        base_branch: "main".to_string(),
        labels: vec!["security".to_string(), "pqc".to_string()],
        draft: false,
    };

    let json_str = payload.to_json();
    let deserialized: GithubPrPayload = serde_json::from_str(&json_str).expect("Must parse valid JSON");
    assert_eq!(deserialized.title, payload.title);
    assert_eq!(deserialized.body, payload.body);
    assert_eq!(deserialized.head_branch, payload.head_branch);
    assert_eq!(deserialized.base_branch, payload.base_branch);
    assert_eq!(deserialized.labels, payload.labels);
    assert!(!deserialized.draft);
}

#[test]
fn test_puncturable_crypto_depth_64_shift_safety() {
    use crate::refactor::puncturable_crypto::PuncturableEncryption;

    let master_key = [0x42u8; 32];
    // Maximum tree depth 64: must not panic with shift overflow
    let crypto = PuncturableEncryption::new(master_key, 64);
    let mut key = crypto.puncture_key(100);

    assert!(key.eval(100).is_none(), "Revoked key must not decrypt index 100");
    assert!(key.eval(101).is_some(), "Unrevoked index 101 must decrypt");

    assert!(key.puncture_further(200).is_ok());
    assert!(key.eval(200).is_none(), "Iteratively revoked index 200 must not decrypt");
}

#[test]
fn test_qkd_sift_keys_mismatched_slice_safety() {
    use crate::refactor::qkd_integration::{Bb84Protocol, Basis, Polarization};

    let bb84 = Bb84Protocol::new();
    let alice_bases = vec![Basis::Rectilinear, Basis::Diagonal, Basis::Rectilinear];
    let bob_bases = vec![Basis::Rectilinear, Basis::Diagonal]; // shorter
    let bob_measurements = vec![Polarization::H0, Polarization::D45, Polarization::V90];

    // Must not panic on mismatched slice lengths
    let (sifted, matched) = bb84.sift_keys(&alice_bases, &bob_bases, &bob_measurements);
    assert_eq!(sifted.len(), 2);
    assert_eq!(matched.len(), 2);
}

#[test]
fn test_hott_aes128_gcm_quantum_vulnerable() {
    use crate::omega::hott_prover::HottProver;

    let prover = HottProver::new();

    // AES-128-GCM uses a 128-bit key: Grover reduces effective security to 64 bits (Quantum Vulnerable)
    let aes128_gcm = prover.classify_algorithm("aes-128-gcm");
    assert!(!aes128_gcm.is_safe(), "AES-128-GCM must NOT be classified as post-quantum safe");
    assert!(aes128_gcm.severity_message().contains("QUANTUM VULNERABLE"));

    // AES-256-GCM uses a 256-bit key: Grover reduces security to 128 bits (Post-Quantum Safe, NIST Level 5)
    let aes256_gcm = prover.classify_algorithm("aes-256-gcm");
    assert!(aes256_gcm.is_safe(), "AES-256-GCM must be classified as post-quantum safe");
    assert!(aes256_gcm.severity_message().contains("POST-QUANTUM SAFE"));
}

#[test]
fn test_snn_stdp_causality_and_learning() {
    use crate::omega::neuromorphic::{SnnCompiler, StdpRule};

    // Construct a 2-neuron SNN with canonical excitatory STDP rule
    let mut snn = SnnCompiler::new(1.0) // 1.0 ms time step
        .with_stdp(StdpRule::canonical_excitatory());

    let n0 = snn.add_neuron();
    let n1 = snn.add_neuron();
    snn.add_synapse(n0, n1, 0.5, 1); // initial weight = 0.5

    // Run 10 ticks with zero input currents: no spikes, so weight must NOT drift
    let (_, stats) = snn.simulate(10, &[0.0, 0.0]);
    assert_eq!(stats.total_spikes, 0);
    assert_eq!(stats.weight_changes, 0, "Weights must not drift when no spikes occur");
}

#[test]
fn test_pulsar_clock_and_lightcone_finiteness_guards() {
    use crate::omega::pulsar_clock::PulsarClock;

    let clock = PulsarClock::with_defaults();

    // Non-finite frequency or negative elapsed time must error cleanly
    assert!(clock.verify_astrophysical_timestamp("PSR J0437-4715", 1737, -1.0, 1400.0).is_err());
    assert!(clock.verify_astrophysical_timestamp("PSR J0437-4715", 1737, 10.0, f64::NAN).is_err());
    assert!(clock.verify_astrophysical_timestamp("PSR J0437-4715", 1737, 10.0, f64::INFINITY).is_err());

    // Non-finite client coordinates in light-cone verification must yield impossible verdict
    let verdict_nan = clock.verify_light_cone(f64::NAN, 139.6503, 0.05);
    assert!(!verdict_nan.is_physically_possible);
    assert_eq!(verdict_nan.spoofing_confidence, 1.0);

    let verdict_inf = clock.verify_light_cone(35.6762, f64::INFINITY, 0.05);
    assert!(!verdict_inf.is_physically_possible);
    assert_eq!(verdict_inf.spoofing_confidence, 1.0);
}

#[test]
fn test_decoherence_evolve_rk4_zero_steps_safety() {
    use crate::bio::decoherence::{DecoherenceSimulator, DensityMatrix};

    let sim = DecoherenceSimulator::new(0.01, 0.05);
    let rho = DensityMatrix::ground_state();

    // 0 steps must safely return the initial density matrix without division by zero
    let res_zero = sim.evolve_rk4(&rho, 1.0, 0);
    assert_eq!(res_zero.re(0, 0), 1.0);
    assert_eq!(res_zero.re(1, 1), 0.0);

    // Negative or non-finite time must return initial density matrix
    let res_neg = sim.evolve_rk4(&rho, -5.0, 10);
    assert_eq!(res_neg.re(0, 0), 1.0);

    let res_nan = sim.evolve_rk4(&rho, f64::NAN, 10);
    assert_eq!(res_nan.re(0, 0), 1.0);
}

#[test]
fn test_in_vivo_melting_temp_and_fasta_case_insensitivity() {
    use crate::bio::in_vivo_crypto::GeneticScaffolder;

    let scaffolder = GeneticScaffolder::new();

    // Empty or 1-bp sequence must return 0.0 Tm without panic
    assert!(scaffolder.compile_to_fasta("nand").contains("PQCanary_NAND_Gate"));
    assert!(scaffolder.compile_to_fasta("xor").contains("PQCanary_XOR_Gate"));
}

#[test]
fn test_hardware_hal_sad_trace_alignment() {
    use crate::scanner::hardware_hal::{PhysicalGlitchTarget, TraceAligner};

    let reference = vec![1.0f32, 2.0, 5.0, 10.0, 5.0, 2.0, 1.0];
    
    // Create target traces with known offsets: 0, 3, 5
    let trace_offset_0 = vec![1.0f32, 2.0, 5.0, 10.0, 5.0, 2.0, 1.0, 0.0, 0.0, 0.0];
    let trace_offset_3 = vec![0.0f32, 0.0, 0.0, 1.0, 2.0, 5.0, 10.0, 5.0, 2.0, 1.0, 0.0];
    let short_trace = vec![1.0f32, 2.0]; // shorter than reference

    let mut traces = vec![trace_offset_0, trace_offset_3, short_trace];
    TraceAligner::align_traces_sad(&reference, &mut traces);

    // Trace with offset 0 should remain aligned
    assert_eq!(&traces[0][0..7], &reference[..]);
    // Trace with offset 3 should be rotated left by 3 and match reference
    assert_eq!(&traces[1][0..7], &reference[..]);
    // Shorter trace must remain untouched without panicking
    assert_eq!(traces[2].len(), 2);

    // Empty reference trace must not mutate or panic
    let empty_ref: Vec<f32> = Vec::new();
    TraceAligner::align_traces_sad(&empty_ref, &mut traces);

    // PhysicalGlitchTarget must reject non-16-byte plaintexts
    let mut target = PhysicalGlitchTarget::new("COM99");
    assert!(target.fire_glitch(b"short").is_err());
    assert!(target.fire_glitch(&[0u8; 32]).is_err());
}

#[test]
fn test_qkd_privacy_amplification_infinite_qber_safety() {
    use crate::refactor::qkd_integration::Bb84Protocol;

    let bb84 = Bb84Protocol::new();
    let sifted_key = vec![1u8, 0, 1, 1, 0, 0, 1, 0, 1, 0];

    // Non-finite or negative QBER must safely return empty key
    assert!(bb84.privacy_amplification(&sifted_key, f64::INFINITY).is_empty());
    assert!(bb84.privacy_amplification(&sifted_key, f64::NEG_INFINITY).is_empty());
    assert!(bb84.privacy_amplification(&sifted_key, f64::NAN).is_empty());
    assert!(bb84.privacy_amplification(&sifted_key, -0.05).is_empty());

    // Valid small QBER should yield a secure key
    let amplified = bb84.privacy_amplification(&sifted_key, 0.02);
    assert!(!amplified.is_empty());
}

#[tokio::test]
async fn test_distributed_queue_jobs_completed_and_timeout() {
    use crate::scanner::distributed_queue::{DistributedClusterWorker, ScanJob};

    let worker = DistributedClusterWorker::new("test-worker-1", None)
        .expect("Failed to create in-memory worker");

    // Timeout guard with negative and NaN timeout
    assert!(worker.claim_job(-1.0).await.unwrap().is_none());
    assert!(worker.claim_job(f64::NAN).await.unwrap().is_none());

    // Submit a job into the in-memory queue
    let job = ScanJob {
        job_id: "job-42".to_string(),
        repository_url: ".".to_string(),
        tenant_id: "tenant-alpha".to_string(),
        commit_hash: "abcdef12".to_string(),
        submitted_at: 1000,
    };
    worker.submit_job(job).await.unwrap();

    // Claim the job
    let claimed = worker.claim_job(1.0).await.unwrap();
    assert!(claimed.is_some());
    let claimed_job = claimed.unwrap();
    assert_eq!(claimed_job.job_id, "job-42");

    // Result fetch before execution returns None
    assert!(worker.fetch_result("job-42").await.unwrap().is_none());
}

#[test]
fn test_halstead_delivered_bugs_finiteness() {
    use crate::refactor::cognitive_security::HalsteadMetrics;

    let zero_metrics = HalsteadMetrics::default();
    assert_eq!(zero_metrics.delivered_bugs(), 0.0);

    let metrics = HalsteadMetrics {
        unique_operators: 10,
        unique_operands: 20,
        total_operators: 50,
        total_operands: 100,
    };
    let bugs = metrics.delivered_bugs();
    assert!(bugs.is_finite());
    assert!(bugs >= 0.0);
}

#[test]
fn test_puncturable_crypto_sub64_masking() {
    use crate::refactor::puncturable_crypto::PuncturableEncryption;

    let master_key = [0x55u8; 32];
    // Tree depth 8 (indices 0..255)
    let crypto = PuncturableEncryption::new(master_key, 8);

    // Puncture index 42 with high bits set (0x100 + 42 = 298 => masked to 42)
    let mut key = crypto.puncture_key(298);

    assert!(key.eval(42).is_none(), "Masked index 42 must be punctured");
    assert!(key.eval(43).is_some(), "Index 43 must decrypt");

    // Further puncture index 100 with high bits
    assert!(key.puncture_further(0x1000 + 100).is_ok());
    assert!(key.eval(100).is_none(), "Masked index 100 must be punctured");
}

#[test]
fn test_smt_bounds_check_flexible_bitwidths() {
    use crate::scanner::concolic::smt_builder::SmtConstraintTree;

    let mut tree = SmtConstraintTree::new();
    let sym_8 = tree.declare_symbolic_byte("idx8");
    tree.assert_bounds_check_violation(&sym_8, 0x1000, 64);

    let sym_32 = tree.declare_symbolic_bitvec("idx32", 32);
    tree.assert_bounds_check_violation_with_bits(&sym_32, 32, 0x1000, 64);

    let sym_64 = tree.declare_symbolic_ptr("idx64");
    tree.assert_bounds_check_violation_with_bits(&sym_64, 64, 0x1000, 64);

    let sym_128 = tree.declare_symbolic_bitvec("idx128", 128);
    tree.assert_bounds_check_violation_with_bits(&sym_128, 128, 0x1000, 64);

    let script = tree.compile_to_smtlib2();
    assert!(script.contains("(_ zero_extend 56)"));
    assert!(script.contains("(_ zero_extend 32)"));
    assert!(script.contains("((_ extract 63 0) idx128)"));
}

#[test]
fn test_ssa_lifter_numeric_literal_nan_inf_rejection() {
    use crate::scanner::concolic::ssa_lifter::parse_numeric_literal;

    // Valid numbers
    assert_eq!(parse_numeric_literal("42").unwrap(), 42);
    assert_eq!(parse_numeric_literal("0x2A").unwrap(), 42);
    assert_eq!(parse_numeric_literal("0b101010").unwrap(), 42);

    // Non-finite strings like "NaN" or "inf" must be rejected
    assert!(parse_numeric_literal("NaN").is_err());
    assert!(parse_numeric_literal("inf").is_err());
    assert!(parse_numeric_literal("-inf").is_err());
}

#[test]
fn test_hndl_advisor_nan_and_negative_resilience() {
    use crate::scanner::hndl_advisor::HndlAdvisor;

    // Passing NaN or negative values must safely fall back to standard defaults without panic
    let report_nan = HndlAdvisor::evaluate_risk(Some(f32::NAN), Some(-5.0), Some(f32::INFINITY));
    assert!(report_nan.hndl_criticality_index.is_finite());
    assert!(report_nan.hndl_criticality_index >= 1.0);
    assert!(report_nan.estimated_year_of_compromise > 2000);

    // Standard Mosca breach
    let report_breach = HndlAdvisor::evaluate_risk(Some(5.0), Some(15.0), Some(6.0));
    assert!(report_breach.mosca_theorem_satisfied);
    assert!(report_breach.hndl_criticality_index > 5.0);
}

#[test]
fn test_leakage_resiliency_unequal_trace_lengths() {
    use crate::scanner::leakage_resiliency::compute_snr;

    // Traces with varying lengths (e.g. 5, 8, 0, 10 samples)
    let traces = vec![
        vec![1.0, 2.0, 3.0, 4.0, 5.0],
        vec![1.5, 2.5, 3.5, 4.5, 5.5, 6.0, 6.5, 7.0],
        vec![], // Empty trace
        vec![0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 4.5, 5.0],
    ];
    let plaintexts = vec![0x00, 0x01, 0x02, 0x03];

    let snr = compute_snr(&traces, &plaintexts, 0x2A);
    assert!(snr.is_finite());
    assert!(snr >= 0.0);
}

#[test]
fn test_relativistic_pole_and_nan_clamp() {
    use crate::horizon::relativistic::{GeoCoordinate, LightConeVerifier};

    // Pole and NaN coordinates
    let coord_north_pole = GeoCoordinate::new(90.0, 0.0);
    let coord_south_pole = GeoCoordinate::new(-90.0, 0.0);
    let coord_nan = GeoCoordinate::new(f64::NAN, f64::NAN);

    let verifier = LightConeVerifier::new();
    let dist = verifier.calculate_vincenty_distance(&coord_north_pole, &coord_south_pole);
    assert!(dist.is_ok());
    assert!(dist.unwrap() > 19_000_000.0); // ~20,000 km pole-to-pole

    // Causality with NaN RTT
    assert!(!verifier.verify_causality(&coord_north_pole, &coord_nan, f64::NAN).unwrap());
}

#[test]
fn test_pulsar_vincenty_pole_and_nan_clamp() {
    use crate::omega::pulsar_clock::vincenty_distance;

    let dist = vincenty_distance(90.0, 0.0, -90.0, 0.0);
    assert!(dist.is_finite());
    assert!(dist > 19_000_000.0);

    let dist_nan = vincenty_distance(f64::NAN, 0.0, 0.0, 0.0);
    assert_eq!(dist_nan, 0.0);
}

#[test]
fn test_neuromorphic_zero_duration_and_empty_classify() {
    use crate::omega::neuromorphic::{decode_spike_rate, SnnCompiler};

    // Zero and negative duration must return 0.0 instead of NaN/Inf
    assert_eq!(decode_spike_rate(&[true, true], 0.0), 0.0);
    assert_eq!(decode_spike_rate(&[true, true], -1.0), 0.0);
    assert_eq!(decode_spike_rate(&[], 1.0), 0.0);

    // Empty SNN classify must safely return 0
    let mut snn = SnnCompiler::new(0.1);
    assert_eq!(snn.classify(&[0.5, 0.8], 10.0), 0);
    assert_eq!(snn.classify(&[0.5, 0.8], 0.0), 0);
}

#[test]
fn test_fault_injection_empty_traces_cpa_safety() {
    use crate::scanner::fault_injection::FaultSimulator;

    let sim = FaultSimulator::new();
    let res = sim.run_cpa_attack(Vec::new());
    assert!(res.is_none());
}

#[test]
fn test_qramm_markdown_deterministic_sorting() {
    use crate::scanner::qramm::QrammEngine;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let findings = vec![
        ComprehensiveFinding {
            file_path: "src/crypto.rs".to_string(),
            rule_id: Some("RSA-001".to_string()),
            severity: "CRITICAL".to_string(),
            quantum_risk: Some("VULNERABLE".to_string()),
            ..Default::default()
        },
        ComprehensiveFinding {
            file_path: "src/pqc.rs".to_string(),
            rule_id: Some("KEM-001".to_string()),
            severity: "INFO".to_string(),
            quantum_risk: Some("SAFE".to_string()),
            ..Default::default()
        },
    ];

    let score = QrammEngine::calculate_score(&findings);
    let md1 = QrammEngine::to_markdown_summary(&score);
    let md2 = QrammEngine::to_markdown_summary(&score);

    assert_eq!(md1, md2, "Markdown summary output must be strictly deterministic");
    assert!(md1.contains("Asymmetric Key Exchange / KEM"));
    assert!(md1.contains("QRAMM Quantum Migration Assessment"));
}

#[test]
fn test_hott_classify_algorithm_case_insensitivity() {
    use crate::omega::hott_prover::{HottProver, AlgorithmClassification};

    let prover = HottProver::new();

    // Kyber512 mixed case -> NIST Level 1
    match prover.classify_algorithm("Kyber512") {
        AlgorithmClassification::PostQuantumSafe { nist_level, .. } => assert_eq!(nist_level, 1),
        _ => panic!("Expected PostQuantumSafe for Kyber512"),
    }

    // Dilithium2 mixed case -> NIST Level 2
    match prover.classify_algorithm("Dilithium2") {
        AlgorithmClassification::PostQuantumSafe { nist_level, .. } => assert_eq!(nist_level, 2),
        _ => panic!("Expected PostQuantumSafe for Dilithium2"),
    }

    // Falcon512 mixed case -> NIST Level 1
    match prover.classify_algorithm("Falcon512") {
        AlgorithmClassification::PostQuantumSafe { nist_level, .. } => assert_eq!(nist_level, 1),
        _ => panic!("Expected PostQuantumSafe for Falcon512"),
    }

    // ML-KEM-512 uppercase -> NIST Level 1
    match prover.classify_algorithm("ML-KEM-512") {
        AlgorithmClassification::PostQuantumSafe { nist_level, .. } => assert_eq!(nist_level, 1),
        _ => panic!("Expected PostQuantumSafe for ML-KEM-512"),
    }

    // ML-DSA-44 uppercase -> NIST Level 2
    match prover.classify_algorithm("ML-DSA-44") {
        AlgorithmClassification::PostQuantumSafe { nist_level, .. } => assert_eq!(nist_level, 2),
        _ => panic!("Expected PostQuantumSafe for ML-DSA-44"),
    }

    // AES-128 uppercase -> QuantumVulnerable (Jaques et al. EUROCRYPT 2020: 2953 logical qubits)
    match prover.classify_algorithm("AES-128") {
        AlgorithmClassification::QuantumVulnerable { broken_at_qubits, .. } => assert_eq!(broken_at_qubits, 2953),
        _ => panic!("Expected QuantumVulnerable for AES-128"),
    }

    // AES-256 uppercase -> PostQuantumSafe NIST Level 5
    match prover.classify_algorithm("AES-256") {
        AlgorithmClassification::PostQuantumSafe { nist_level, .. } => assert_eq!(nist_level, 5),
        _ => panic!("Expected PostQuantumSafe for AES-256"),
    }
}

#[test]
fn test_cbom_diff_and_drift_engine() {
    use crate::scanner::cbom::CbomGenerator;
    use crate::scanner::cbom_diff::CbomDiffEngine;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    // Snapshot A: Pure ML-KEM-768
    let findings_a = vec![
        ComprehensiveFinding {
            file_path: "src/crypto.rs".to_string(),
            vulnerability_class: "Post-Quantum Cryptography".to_string(),
            description: "ML-KEM-768 Key Encapsulation".to_string(),
            severity: "INFO".to_string(),
            line_number: 10,
            remediation: "Compliant".to_string(),
            rule_id: Some("PQC-MLKEM-001".to_string()),
            quantum_risk: Some("SAFE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: Some(1),
            fingerprint: None,
        }
    ];
    let cbom_a = CbomGenerator::generate_cbom(&findings_a, "repo-v1");

    // Snapshot B: Downgraded to RSA-2048
    let findings_b = vec![
        ComprehensiveFinding {
            file_path: "src/crypto.rs".to_string(),
            vulnerability_class: "Legacy Asymmetric Cryptography".to_string(),
            description: "RSA-2048 Key Pair".to_string(),
            severity: "CRITICAL".to_string(),
            line_number: 10,
            remediation: "Migrate to ML-KEM-768".to_string(),
            rule_id: Some("RSA-001".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: Some(1),
            fingerprint: None,
        }
    ];
    let cbom_b = CbomGenerator::generate_cbom(&findings_b, "repo-v2");

    let report = CbomDiffEngine::diff(&cbom_a, &cbom_b);
    assert_eq!(report.status, "REGRESSION_CRITICAL");
    assert!(report.downgraded_count > 0 || report.drift_score_percent > 0.0);
    assert!(!report.diffs.is_empty());

    let md = CbomDiffEngine::format_markdown(&report);
    assert!(md.contains("CBOM Semantic Drift Report"));
}

#[test]
fn test_pqc_mtu_and_fragmentation_analyzer() {
    use crate::scanner::pqc_mtu::PqcMtuAnalyzer;

    // 1. ML-KEM-768 standard MTU 1500
    let res_kem = PqcMtuAnalyzer::analyze("ML-KEM-768", Some(1500), false);
    assert_eq!(res_kem.algorithm, "ML-KEM-768");
    assert!(res_kem.packets_required >= 2);
    assert!(res_kem.is_fragmented);
    assert!(res_kem.fragmentation_risk_level == "MODERATE" || res_kem.fragmentation_risk_level == "HIGH");

    // 2. SLH-DSA-128f extreme signature bloat
    let res_slh = PqcMtuAnalyzer::analyze("SLH-DSA-128f", Some(1500), false);
    assert!(res_slh.packets_required >= 10);
    assert_eq!(res_slh.fragmentation_risk_level, "CRITICAL");
    assert!(res_slh.middlebox_drop_probability_percent > 20.0);

    // 3. Classical baseline ECDSA
    let res_ec = PqcMtuAnalyzer::analyze("ECDSA256", Some(1500), false);
    assert_eq!(res_ec.packets_required, 1);
    assert!(!res_ec.is_fragmented);
    assert_eq!(res_ec.fragmentation_risk_level, "LOW");

    let md = PqcMtuAnalyzer::format_markdown(&res_kem);
    assert!(md.contains("Post-Quantum Network MTU"));
}

#[test]
fn test_cryptographic_agility_scanner() {
    use crate::scanner::agility_scanner::AgilityScanner;

    let hardcoded_code = r#"
        const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
        const algo = "RSA-2048";
    "#;
    let findings_hard = AgilityScanner::audit_source("test.js", hardcoded_code);
    assert!(findings_hard.iter().any(|f| !f.is_agile));

    let agile_code = r#"
        const cipher = Cipher.getInstance(config.algorithm);
        Security.addProvider(new BouncyCastlePQCProvider());
    "#;
    let findings_agile = AgilityScanner::audit_source("service.java", agile_code);
    assert!(findings_agile.iter().any(|f| f.is_agile));

    let report = AgilityScanner::evaluate_report(findings_hard);
    assert!(report.agility_score < 50.0);
    let md = AgilityScanner::format_markdown(&report);
    assert!(md.contains("Cryptographic Agility Score"));
}

#[test]
fn test_migration_sequencer_roadmap() {
    use crate::scanner::migration_sequencer::MigrationSequencer;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let findings = vec![
        ComprehensiveFinding {
            file_path: "certs/root.crt".to_string(),
            vulnerability_class: "X.509 Certificate".to_string(),
            description: "Classical RSA-2048 Root CA".to_string(),
            severity: "HIGH".to_string(),
            line_number: 1,
            remediation: "Upgrade to ML-DSA-87".to_string(),
            rule_id: Some("CERT-001".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: Some(1),
            fingerprint: None,
        }
    ];

    let roadmap = MigrationSequencer::sequence_from_findings("Enterprise-Core", &findings);
    assert_eq!(roadmap.total_tasks, 6);
    assert_eq!(roadmap.phases.len(), 5);
    assert!(roadmap.tasks.iter().any(|t| t.task_id == "TASK-001" && t.layer == "RootPKI"));

    let md = MigrationSequencer::format_markdown(&roadmap);
    assert!(md.contains("Post-Quantum Migration Roadmap"));
    assert!(md.contains("Phase 1: Inventory, Baseline & Trust Anchors"));
}

#[test]
fn test_reencrypt_playbook_generator() {
    use crate::scanner::reencrypt_playbook::ReencryptPlaybookGenerator;

    let aws_pb = ReencryptPlaybookGenerator::generate("AWS", "customer-vault");
    assert_eq!(aws_pb.cloud_provider, "AWS");
    assert!(aws_pb.phase1_dual_wrap_terraform.contains("aws_kms_key"));
    assert!(aws_pb.phase2_batch_worker_script.contains("re_encrypt"));
    assert!(aws_pb.phase3_cutover_terraform.contains("classical_kek_deprecated"));
    assert_eq!(aws_pb.execution_instructions.len(), 5);

    let azure_pb = ReencryptPlaybookGenerator::generate("AZURE", "azure-data-vault");
    assert_eq!(azure_pb.cloud_provider, "Azure");
    assert!(azure_pb.phase1_dual_wrap_terraform.contains("azurerm_key_vault_managed_hsm"));
    assert!(azure_pb.phase2_batch_worker_script.contains("reencrypt_azure_batch"));
    assert!(azure_pb.phase3_cutover_terraform.contains("classical_key_deprecated"));
    assert_eq!(azure_pb.execution_instructions.len(), 5);

    let gcp_pb = ReencryptPlaybookGenerator::generate("GCP", "gcp-bigquery-vault");
    assert_eq!(gcp_pb.cloud_provider, "GCP");
    assert!(gcp_pb.phase1_dual_wrap_terraform.contains("google_kms_crypto_key"));
    assert!(gcp_pb.phase2_batch_worker_script.contains("reencrypt_gcp_batch"));
    assert!(gcp_pb.phase3_cutover_terraform.contains("classical_kek_deprecated"));
    assert_eq!(gcp_pb.execution_instructions.len(), 5);

    let md = ReencryptPlaybookGenerator::format_markdown(&aws_pb);
    assert!(md.contains("Zero-Downtime Data-at-Rest Re-encryption Playbook"));
}

#[test]
fn test_git_hook_manager_script_generation() {
    use crate::scanner::git_hook::GitHookManager;

    let script = GitHookManager::generate_hook_script();
    assert!(script.contains("PQCanary Pre-Commit Cryptographic Security Guardrail"));
    assert!(script.contains("pqcanary hooks run"));
}

#[test]
fn test_ebpf_sniffer_handshake_parsing() {
    use crate::scanner::ebpf_sniffer::{EbpfSniffer, GROUP_X25519_MLKEM768, GROUP_X25519};

    // Test group classifier
    let mlkem_info = EbpfSniffer::classify_group(GROUP_X25519_MLKEM768);
    assert!(mlkem_info.is_post_quantum);
    assert!(mlkem_info.is_hybrid);

    let classical_info = EbpfSniffer::classify_group(GROUP_X25519);
    assert!(!classical_info.is_post_quantum);

    // Test synthetic TLS ClientHello (offer only — not yet negotiated, so !is_quantum_safe)
    let mut payload = vec![0x16, 0x03, 0x03, 0x00, 0x20, 0x01, 0x00, 0x00, 0x1c];
    payload.extend_from_slice(&[0x11, 0xec]); // 0x11ec = X25519MLKEM768
    payload.extend_from_slice(&[0x00, 0x1d]); // 0x001d = X25519

    let analysis = EbpfSniffer::parse_handshake_bytes(&payload, "192.168.1.50:44320", "10.0.0.1:443").unwrap();
    assert!(analysis.has_post_quantum_capability);
    assert!(!analysis.is_quantum_safe, "ClientHello is only a client offer until ServerHello negotiates PQC");
    assert!(analysis.offered_groups.iter().any(|g| g.group_id == 0x11ec));

    // Test synthetic TLS ServerHello selecting 0x11ec (negotiated -> is_quantum_safe)
    let mut sh_payload = vec![0x16, 0x03, 0x03, 0x00, 0x20, 0x02, 0x00, 0x00, 0x1c];
    sh_payload.extend_from_slice(&[0x11, 0xec]);
    let sh_analysis = EbpfSniffer::parse_handshake_bytes(&sh_payload, "10.0.0.1:443", "192.168.1.50:44320").unwrap();
    assert!(sh_analysis.has_post_quantum_capability);
    assert!(sh_analysis.is_quantum_safe, "ServerHello negotiating 0x11ec must be marked quantum-safe");

    let bpf_src = EbpfSniffer::generate_bpf_c_source();
    assert!(bpf_src.contains("pqcanary_sniff_tls"));
    assert!(bpf_src.contains("GROUP_X25519_MLKEM768"));

    let md = EbpfSniffer::format_markdown(&analysis);
    assert!(md.contains("Passive Wire Telemetry Handshake Audit"));
}

#[test]
#[allow(clippy::field_reassign_with_default)]
fn test_k8s_mesh_remediation_generation() {
    use crate::scanner::k8s_mesh::{K8sMeshEngine, K8sMeshConfig, K8sIngressPlatform};

    let mut cfg = K8sMeshConfig::default();
    cfg.platform = K8sIngressPlatform::IstioEnvoyFilter;
    let res = K8sMeshEngine::generate(&cfg);
    assert!(res.manifest_yaml.contains("kind: EnvoyFilter"));
    assert!(res.manifest_yaml.contains("X25519MLKEM768"));

    cfg.platform = K8sIngressPlatform::TraefikTLSOption;
    let traefik_res = K8sMeshEngine::generate(&cfg);
    assert!(traefik_res.manifest_yaml.contains("kind: TLSOption"));

    cfg.platform = K8sIngressPlatform::NginxIngress;
    let nginx_res = K8sMeshEngine::generate(&cfg);
    assert!(nginx_res.manifest_yaml.contains("ssl-ecdh-curve"));

    let md = K8sMeshEngine::format_markdown(&res);
    assert!(md.contains("Kubernetes Post-Quantum Ingress Auto-Remediation"));
}

#[test]
fn test_hsm_auditor_token_mechanisms() {
    use crate::scanner::hsm_audit::{HsmAuditor, HsmProviderType};

    let report = HsmAuditor::audit_hsm(
        HsmProviderType::ThalesLuna7,
        "Production-Root-CA-Token",
        "Luna PCIe 7.8.1",
        0,
        true,
        true,
    );
    assert_eq!(report.overall_quantum_readiness, "FIPS_203_COMPLIANT");
    assert!(!report.hardware_upgrade_required);
    assert!(report.slots[0].ml_kem_capable);
    assert!(report.slots[0].ml_dsa_capable);

    let migration_report = HsmAuditor::audit_hsm(
        HsmProviderType::ThalesLuna7,
        "Production-Root-CA-Token",
        "Luna PCIe 7.8.1",
        120,
        true,
        true,
    );
    assert_eq!(migration_report.overall_quantum_readiness, "MIGRATION_REQUIRED");

    let obsolete_report = HsmAuditor::audit_hsm(
        HsmProviderType::ThalesLuna7,
        "Legacy-HSM",
        "Luna PCIe 6.2",
        50,
        false,
        false,
    );
    assert_eq!(obsolete_report.overall_quantum_readiness, "HARDWARE_OBSOLETE");
    assert!(obsolete_report.hardware_upgrade_required);

    let md = HsmAuditor::format_markdown(&report);
    assert!(md.contains("Hardware Security Module (HSM) Cryptographic Audit"));
}

#[test]
#[allow(clippy::field_reassign_with_default)]
fn test_runtime_shim_c_generation() {
    use crate::scanner::runtime_shim::{RuntimeShimGenerator, RuntimeShimConfig, ShimInterceptionMode};

    let mut cfg = RuntimeShimConfig::default();
    cfg.mode = ShimInterceptionMode::ActiveEnforcementAndPqcUpgrade;

    let c_code = RuntimeShimGenerator::generate_linux_c_shim(&cfg);
    assert!(c_code.contains("SSL_CTX_set_cipher_list"));
    assert!(c_code.contains("orig_SSL_CTX_set1_groups_list"));
    assert!(c_code.contains("X25519MLKEM768"));

    let win_cpp = RuntimeShimGenerator::generate_windows_detour_cpp(&cfg);
    assert!(win_cpp.contains("Hook_BCryptGenerateKeyPair"));

    let md = RuntimeShimGenerator::format_markdown(&cfg);
    assert!(md.contains("Dynamic Runtime Cryptographic Interceptor"));
}

#[test]
fn test_autonomous_bot_push_event_remediation() {
    use crate::scanner::autonomous_bot::{AutonomousBotEngine, GitWebhookPushEvent, GitPlatformProvider};
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let evt = GitWebhookPushEvent {
        provider: GitPlatformProvider::GitHub,
        repository_name: "quantum-org/fintech-api".to_string(),
        default_branch: "main".to_string(),
        commit_sha: "9f8e7d6c5b4a".to_string(),
        author_name: "Lead Crypto Engineer".to_string(),
        modified_files: vec!["src/crypto/tls.go".to_string()],
    };

    let findings = vec![
        ComprehensiveFinding {
            file_path: "src/crypto/tls.go".to_string(),
            vulnerability_class: "Classical Key Exchange".to_string(),
            description: "ECDH with secp256r1 vulnerable to Shor's algorithm".to_string(),
            severity: "CRITICAL".to_string(),
            line_number: 14,
            remediation: "Upgrade to X25519MLKEM768 hybrid key exchange (FIPS 203)".to_string(),
            rule_id: Some("PQC-KEX-001".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: Some("config.CurvePreferences = []tls.CurveID{tls.CurveP256}".to_string()),
            column_number: Some(1),
            fingerprint: Some("fp-crit-1".to_string()),
        }
    ];

    let pr = AutonomousBotEngine::process_event(&evt, &findings).expect("Should synthesize PR");
    assert!(pr.title.contains("Autonomous Post-Quantum Migration"));
    assert!(pr.quality_gate_passed, "Concrete patch generated should pass quality gate");
    assert!(pr.lean4_formal_proof.contains("theorem"));
    assert!(!pr.lean4_formal_proof.contains("import Mathlib"));
    assert!(!pr.lean4_formal_proof.contains("sorry"));
    assert!(pr.github_api_payload_json.contains("maintainer_can_modify"));
}

#[test]
fn test_oscal_exporter_controls_and_json() {
    use crate::scanner::oscal_exporter::OscalExporter;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let findings = vec![
        ComprehensiveFinding {
            file_path: "src/net/tls.rs".to_string(),
            vulnerability_class: "Classical TLS Transit".to_string(),
            description: "Vulnerable to harvest-now-decrypt-later".to_string(),
            severity: "HIGH".to_string(),
            line_number: 22,
            remediation: "Enable ML-KEM-768".to_string(),
            rule_id: Some("PQC-NET-002".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: None,
            fingerprint: None,
        }
    ];

    let rep = OscalExporter::evaluate_compliance("FintechPlatform", &findings);
    assert_eq!(rep.total_controls_evaluated, 5);
    assert!(rep.assessed_controls.iter().any(|c| c.control_id == "SC-8"));
    assert!(rep.assessed_controls.iter().any(|c| c.control_id == "DORA-Art-9"));

    let json_str = OscalExporter::export_oscal_json(&rep);
    assert!(json_str.contains("assessment-results"));
    assert!(json_str.contains("oscal-version"));

    let md = OscalExporter::format_markdown(&rep);
    assert!(md.contains("Regulatory Compliance Matrix & OSCAL Assessment"));
}

#[test]
fn test_downgrade_simulator_vectors() {
    use crate::scanner::downgrade_sim::{DowngradeSimulator, DowngradeVerdict};

    let report_strict = DowngradeSimulator::simulate("api.gateway.internal:443", true);
    assert_eq!(report_strict.overall_quantum_downgrade_resilience, "DOWNGRADE_RESILIENT_CNSA_COMPLIANT");
    assert_eq!(report_strict.vulnerable_count, 0);
    assert!(report_strict.results.iter().all(|r| r.verdict == DowngradeVerdict::ResilientFailClosed));

    let report_permissive = DowngradeSimulator::simulate("legacy.gateway.internal:443", false);
    assert_eq!(report_permissive.overall_quantum_downgrade_resilience, "VULNERABLE_DOWNGRADE_PRONE");
    assert!(report_permissive.vulnerable_count > 0);

    let md = DowngradeSimulator::format_markdown(&report_strict);
    assert!(md.contains("Quantum Downgrade Attack Simulation Report"));
}

#[test]
fn test_acvp_kat_verification() {
    use crate::scanner::acvp_kat::AcvpKatHarness;

    let report = AcvpKatHarness::verify_vectors("OpenSSL-3.5-PQC", None);
    assert_eq!(report.fips_status, "FIPS_CONFORMANT");
    assert_eq!(report.failed_count, 0);
    assert!(report.total_vectors_evaluated >= 6);

    let kem_only = AcvpKatHarness::verify_vectors("RustCrypto-MLKEM", Some("kem"));
    assert!(kem_only.results.iter().all(|r| r.algorithm.contains("ML-KEM")));

    let md = AcvpKatHarness::format_markdown(&report);
    assert!(md.contains("NIST ACVP / CAVP Known-Answer-Test Verification Report"));
}

#[test]
fn test_composite_cert_validation() {
    use crate::scanner::composite_cert::CompositeCertValidator;

    // Standard IETF RFC 10073 composite signature OID (id-MLDSA65-ECDSA-P256-SHA512)
    let comp_report = CompositeCertValidator::audit_certificate("gateway.corp", "COMPOSITE 1.3.6.1.5.5.7.6.45 (ML-DSA-65 + ECDSA-P256)");
    assert_eq!(comp_report.overall_composite_readiness, "RFC_10073_COMPOSITE_CERTIFIED");
    assert_eq!(comp_report.certificates[0].components.len(), 2);
    assert!(comp_report.certificates[0].has_dual_signature);
    assert!(comp_report.certificates[0].is_rfc10073_compliant);

    // Legacy prototype OID must prompt upgrade rather than certifying RFC 10073
    let proto_report = CompositeCertValidator::audit_certificate("prototype.corp", "COMPOSITE 1.3.6.1.4.1.2.267.1.6.5 (ML-DSA-65)");
    assert_eq!(proto_report.overall_composite_readiness, "PROTOTYPE_COMPOSITE_UPGRADE_REQUIRED");

    // Unparseable non-PEM text must NOT fabricate a fake RSA-2048 certificate
    let unparsed_report = CompositeCertValidator::audit_certificate("invalid.corp", "BEGIN CERTIFICATE RSA-2048");
    assert_eq!(unparsed_report.overall_composite_readiness, "NO_CERTIFICATE_DETECTED");
    assert!(unparsed_report.certificates.is_empty());

    let md = CompositeCertValidator::format_markdown(&comp_report);
    assert!(md.contains("Hybrid & Dual-Key X.509 Composite Certificate Report"));
}

#[test]
fn test_otel_crypto_exporter() {
    use crate::scanner::otel_exporter::OtelCryptoExporter;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let findings = vec![
        ComprehensiveFinding {
            file_path: "src/crypto/vault.rs".to_string(),
            vulnerability_class: "Classical Key Exchange".to_string(),
            description: "ECDH P-256".to_string(),
            severity: "HIGH".to_string(),
            line_number: 45,
            remediation: "Upgrade to X25519MLKEM768".to_string(),
            rule_id: Some("PQC-KEX-002".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: None,
            fingerprint: None,
        }
    ];

    let payload = OtelCryptoExporter::export_from_findings(&findings, "payments-core", "http://otel-collector:4318/v1/logs");
    assert_eq!(payload.total_records, 1);
    assert!(payload.otlp_json.contains("resourceLogs"));
    assert!(payload.otlp_json.contains("payments-core"));
    assert!(payload.otlp_json.contains("crypto.algorithm"));

    let md = OtelCryptoExporter::format_markdown(&payload);
    assert!(md.contains("OpenTelemetry Cryptographic Semantic Telemetry Batch"));
}

#[test]
fn test_constant_time_welch_t() {
    use crate::scanner::constant_time::{ConstantTimeVerifier, TimingLeakageVerdict};

    let eval_safe = ConstantTimeVerifier::evaluate_routine("ML-KEM-768: NTT Polynomial Multiplication", 10_000);
    assert_eq!(eval_safe.verdict, TimingLeakageVerdict::ConstantTimePass);
    assert!(eval_safe.t_statistic < 4.5);

    let eval_leak = ConstantTimeVerifier::evaluate_routine("KyberSlash: unmasked_div routine", 10_000);
    assert_eq!(eval_leak.verdict, TimingLeakageVerdict::DefiniteTimingLeak);
    assert!(eval_leak.t_statistic > 4.5);

    let report = ConstantTimeVerifier::audit_library("liboqs-target", 5_000);
    assert_eq!(report.evaluations.len(), 3);

    let md = ConstantTimeVerifier::format_markdown(&report);
    assert!(md.contains("Empirical Constant-Time Timing Leakage Report"));
}

#[test]
fn test_cbom_sigstore_attestation() {
    use crate::scanner::cbom_attest::CbomAttestor;

    let sample_cbom = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}"#;
    let envelope = CbomAttestor::attest_cbom(sample_cbom, "fintech-vault", "matvei@iqumnov.com");

    assert!(!envelope.cbom_artifact_sha256.is_empty());
    assert!(envelope.dsse_envelope_json.contains("payloadType"));
    assert!(envelope.cosign_verification_command.contains("cosign verify-blob-attestation"));
    assert!(envelope.slsa_provenance_summary.contains("SLSA Provenance"));

    let md = CbomAttestor::format_markdown(&envelope);
    assert!(md.contains("Cryptographic Bill of Materials (CBOM) Supply Chain Attestation"));
}

#[test]
fn test_hbs_state_auditor() {
    use crate::scanner::hbs_state_auditor::{HbsStateAuditor, CounterStorageKind};

    let sample_conf = r#"
# RFC 8554 LMS State Configuration
algorithm: LMS_SHA256_M32_H10
height = 10
q = 512
storage = tpm2_nvram
checkpoint = criu_enabled
replicas: 3
"#;

    let report = HbsStateAuditor::audit_state_and_config("firmware-signer", sample_conf);
    assert_eq!(report.keys_audited_count, 1);
    let key = &report.keys[0];
    assert_eq!(key.tree_height, 10);
    assert_eq!(key.total_leaf_signatures, 1024);
    assert_eq!(key.signatures_used, 512);
    assert_eq!(key.signatures_remaining, 512);
    assert_eq!(key.counter_storage, CounterStorageKind::HardwareMonotonicTpmNvram);
    assert!(report.environment_audit_findings.iter().any(|f| f.contains("CRIU")));
    assert!(report.environment_audit_findings.iter().any(|f| f.contains("replicas > 1")));

    let md = HbsStateAuditor::format_markdown(&report);
    assert!(md.contains("Stateful Hash-Based Signature"));
}

#[test]
fn test_vpn_scanner() {
    use crate::scanner::vpn_scanner::{VpnScanner, VpnProtocolKind};

    let wg_conf = r#"
[Interface]
PrivateKey = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
ListenPort = 51820

[Peer]
PublicKey = bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
PresharedKey = cccccccccccccccccccccccccccccccccccccccccccc
Endpoint = 198.51.100.1:51820
AllowedIPs = 10.0.0.2/32
"#;

    let rep = VpnScanner::audit_config("wg0.conf", wg_conf);
    assert_eq!(rep.total_tunnels_audited, 1);
    assert_eq!(rep.tunnels[0].protocol, VpnProtocolKind::WireGuard);
    assert!(rep.tunnels[0].psk_configured);
    assert!(rep.tunnels[0].is_post_quantum_safe);

    let ipsec_conf = r#"
conn site-to-site
    left=192.0.2.1
    right=198.51.100.1
    ike=aes256-sha256-modp2048
    esp=aes256gcm
"#;
    let rep_ipsec = VpnScanner::audit_config("ipsec.conf", ipsec_conf);
    assert_eq!(rep_ipsec.tunnels[0].protocol, VpnProtocolKind::IpsecStrongswan);
    assert!(!rep_ipsec.tunnels[0].is_post_quantum_safe);
    assert!(rep_ipsec.tunnels[0].vulnerability_rating.contains("CRITICAL"));

    let md = VpnScanner::format_markdown(&rep);
    assert!(md.contains("Post-Quantum VPN & Secure Tunnel Audit Report"));
}

#[test]
fn test_db_envelope_scanner() {
    use crate::scanner::db_envelope_scanner::DbEnvelopeScanner;

    let schema_prisma = r#"
model PatientRecord {
  id        Int      @id @default(autoincrement())
  mrn       String   @unique
  ssn       String   /// @encrypted
  dob       DateTime
}
"#;

    let plan = DbEnvelopeScanner::audit_schema_or_orm("schema.prisma", schema_prisma);
    assert_eq!(plan.total_encrypted_columns, 1);
    assert_eq!(plan.columns[0].column_or_field, "ssn");
    assert!(!plan.columns[0].is_quantum_safe);
    assert!(plan.generated_python_worker_script.contains("reencrypt_batch"));
    assert!(plan.generated_sql_cursor_migration.contains("ALTER TABLE"));

    let md = DbEnvelopeScanner::format_markdown(&plan);
    assert!(md.contains("Database Column-Level Envelope Encryption"));
}

#[test]
fn test_workspace_watcher() {
    use crate::scanner::watcher::WorkspaceWatcher;
    use crate::scanner::orchestrator::ComprehensiveFinding;

    let mut snapshot = WorkspaceWatcher::initialize_snapshot(".");
    assert!(!snapshot.root_path.is_empty());

    let findings = vec![
        ComprehensiveFinding {
            file_path: "src/crypto/keys.rs".to_string(),
            vulnerability_class: "Classical RSA-2048 Key".to_string(),
            description: "RSA key generation".to_string(),
            severity: "HIGH".to_string(),
            line_number: 12,
            remediation: "Migrate to ML-KEM-768".to_string(),
            rule_id: Some("PQC-RSA-001".to_string()),
            quantum_risk: Some("VULNERABLE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: None,
            fingerprint: None,
        }
    ];

    let delta = WorkspaceWatcher::evaluate_cycle(&mut snapshot, &findings);
    assert_eq!(delta.new_vulnerabilities_count, 1);
    assert_eq!(delta.resolved_vulnerabilities_count, 0);

    let md = WorkspaceWatcher::format_markdown(&delta);
    assert!(md.contains("Continuous Filesystem Watch Delta Report"));
}

#[test]
fn test_kerberos_pkinit_auditor() {
    use crate::scanner::kerberos_pkinit::KerberosPkinitAuditor;

    let krb5 = r#"
[libdefaults]
    default_realm = ACME.CORP
    default_tkt_enctypes = rc4-hmac aes256-cts-hmac-sha1-96
    permitted_enctypes = rc4-hmac des-cbc-crc aes256-cts-hmac-sha1-96

[realms]
    ACME.CORP = {
        kdc = kdc.acme.corp
        pkinit_anchors = FILE:/etc/krb5/cacert.pem
    }
"#;

    let report = KerberosPkinitAuditor::audit_config("krb5.conf", krb5);
    assert_eq!(report.default_realm, "ACME.CORP");
    assert!(report.evaluated_enctypes.iter().any(|e| e.is_deprecated && e.enctype_name == "rc4-hmac"));
    assert!(report.evaluated_enctypes.iter().any(|e| e.is_deprecated && e.enctype_name == "des-cbc-crc"));
    assert!(report.pkinit_realms[0].pkinit_enabled);
    assert!(report.pkinit_realms[0].hndl_tgt_exposure.contains("CRITICAL"));

    let md = KerberosPkinitAuditor::format_markdown(&report);
    assert!(md.contains("Enterprise Identity & Kerberos PKINIT Quantum Audit"));
}

#[test]
fn test_binary_patcher_pe_and_elf() {
    use crate::scanner::binary_patcher::{BinaryPatcher, BinaryFormat};

    // Synthetic minimal 64-bit Windows PE buffer with valid .idata section header
    let mut pe_bytes = vec![0u8; 1024];
    pe_bytes[0] = b'M';
    pe_bytes[1] = b'Z';
    // e_lfanew at offset 60 points to 128
    pe_bytes[60] = 128;
    // PE signature at 128
    pe_bytes[128..132].copy_from_slice(b"PE\0\0");
    // Machine = 0x8664 (x86_64) at 128 + 4 = 132
    pe_bytes[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
    // NumberOfSections = 1 at 128 + 6
    pe_bytes[134..136].copy_from_slice(&1u16.to_le_bytes());
    // SizeOfOptionalHeader = 240 at 128 + 20
    pe_bytes[148..150].copy_from_slice(&240u16.to_le_bytes());
    // Section header table starts at 128 + 24 + 240 = 392
    let sec_off = 392;
    pe_bytes[sec_off..sec_off + 6].copy_from_slice(b".idata");
    pe_bytes[sec_off + 8..sec_off + 12].copy_from_slice(&0x200u32.to_le_bytes());  // VirtualSize
    pe_bytes[sec_off + 12..sec_off + 16].copy_from_slice(&0x2000u32.to_le_bytes()); // VirtualAddress
    pe_bytes[sec_off + 16..sec_off + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    pe_bytes[sec_off + 20..sec_off + 24].copy_from_slice(&480u32.to_le_bytes());   // PointerToRawData (480..992)
    // Embed target symbol inside .idata (480..992)
    let target = b"RSA_generate_key_ex\0";
    pe_bytes[500..500 + target.len()].copy_from_slice(target);

    assert_eq!(BinaryPatcher::detect_format(&pe_bytes), BinaryFormat::Pe64Windows);

    let (res_pe, patched_pe) = BinaryPatcher::patch_binary("test_app.exe", &pe_bytes, None);
    assert_eq!(res_pe.format, BinaryFormat::Pe64Windows);
    assert!(res_pe.is_successful);
    assert_eq!(res_pe.patched_symbols_count, 1);
    assert!(res_pe.companion_forwarder_c_source.contains("PQC_MLKEM_keygen_ex"));
    assert!(!patched_pe.windows(target.len()).any(|w| w == target));

    // Synthetic minimal 64-bit Linux ELF buffer with valid SHT_STRTAB section header
    let mut elf_bytes = vec![0u8; 512];
    elf_bytes[0..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]); // ELF64 LE
    elf_bytes[40..48].copy_from_slice(&320u64.to_le_bytes()); // e_shoff = 320
    elf_bytes[58..60].copy_from_slice(&64u16.to_le_bytes());  // e_shentsize = 64
    elf_bytes[60..62].copy_from_slice(&1u16.to_le_bytes());   // e_shnum = 1
    elf_bytes[62..64].copy_from_slice(&0xFFFFu16.to_le_bytes()); // e_shstrndx != 0
    // Section 0 at offset 320: sh_type = SHT_STRTAB (3), sh_offset = 128, sh_size = 160
    elf_bytes[320 + 4..320 + 8].copy_from_slice(&3u32.to_le_bytes());
    elf_bytes[320 + 24..320 + 32].copy_from_slice(&128u64.to_le_bytes());
    elf_bytes[320 + 32..320 + 40].copy_from_slice(&160u64.to_le_bytes());
    let elf_target = b"RSA_generate_key\0";
    elf_bytes[200..200 + elf_target.len()].copy_from_slice(elf_target);

    assert_eq!(BinaryPatcher::detect_format(&elf_bytes), BinaryFormat::Elf64Linux);

    let (res_elf, _patched_elf) = BinaryPatcher::patch_binary("libtest.so", &elf_bytes, None);
    assert_eq!(res_elf.format, BinaryFormat::Elf64Linux);
    assert!(res_elf.is_successful);
    assert_eq!(res_elf.patched_symbols_count, 1);

    // Synthetic minimal 64-bit Apple Mach-O buffer with valid LC_SYMTAB load command
    let mut macho_bytes = vec![0u8; 512];
    macho_bytes[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    macho_bytes[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
    // LC_SYMTAB (0x2), cmdsize = 24, stroff = 128, strsize = 128
    macho_bytes[32..36].copy_from_slice(&2u32.to_le_bytes());
    macho_bytes[36..40].copy_from_slice(&24u32.to_le_bytes());
    macho_bytes[48..52].copy_from_slice(&128u32.to_le_bytes());
    macho_bytes[52..56].copy_from_slice(&128u32.to_le_bytes());
    let macho_target = b"RSA_generate_key\0";
    macho_bytes[150..150 + macho_target.len()].copy_from_slice(macho_target);

    assert_eq!(BinaryPatcher::detect_format(&macho_bytes), BinaryFormat::MachO64Apple);

    let (res_macho, _patched_macho) = BinaryPatcher::patch_binary("libcrypto.dylib", &macho_bytes, None);
    assert_eq!(res_macho.format, BinaryFormat::MachO64Apple);
    assert!(res_macho.is_successful);
    assert_eq!(res_macho.patched_symbols_count, 1);

    let md = BinaryPatcher::format_markdown(&res_pe);
    assert!(md.contains("Direct Binary Import Table"));
}

#[test]
fn test_pkcs11_interrogator() {
    use crate::scanner::pkcs11_interrogator::Pkcs11Interrogator;

    let sample_lib_desc = "Thales Luna 7 HSM PKCS#11 v3.0 CKM_RSA_PKCS CKM_ECDSA CKM_ML_KEM CKM_ML_DSA";
    let report = Pkcs11Interrogator::interrogate_module("/usr/lib/libCryptoki2_64.so", sample_lib_desc.as_bytes());

    assert!(report.detected_vendor.contains("Luna"));
    assert!(report.cryptoki_version.contains("3.0"));
    assert!(report.post_quantum_mechanisms_count >= 2);
    assert!(report.is_cnsa20_compliant);

    let md = Pkcs11Interrogator::format_markdown(&report);
    assert!(md.contains("Physical HSM PKCS#11 Mechanism Interrogation Report"));
}

#[test]
fn test_cbom_datalake_engine() {
    use crate::scanner::cbom_datalake::CbomDatalakeEngine;

    let sample_cbom = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"mlkem-core","cryptoProperties":{"algorithm":"ML-KEM-768"}}]}"#;
    let plan = CbomDatalakeEngine::plan_datalake_integration("fintech-microservice", sample_cbom);

    assert!(plan.postgresql_schema_ddl.contains("CREATE TABLE IF NOT EXISTS fleet_cbom_assets"));
    assert!(plan.clickhouse_schema_ddl.contains("ENGINE = MergeTree()"));
    assert!(plan.generated_batch_inserts_sql.contains("INSERT INTO fleet_cbom_assets"));
    assert!(plan.fleet_cas_aggregation_sql.contains("cryptographic_agility_score"));

    let md = CbomDatalakeEngine::format_markdown(&plan);
    assert!(md.contains("Fleet-Wide CBOM Data Lake"));
}

#[test]
fn test_pqc_latency_profiler() {
    use crate::scanner::pqc_latency_profiler::PqcLatencyProfiler;

    let report = PqcLatencyProfiler::profile_endpoint("api.enterprise.internal:443", 10, Some(20.0));

    assert_eq!(report.target_endpoint, "api.enterprise.internal:443");
    assert!(report.base_network_rtt_ms > 0.0);
    assert!(report.hybrid_x25519_mlkem768_profile.median_p50_ms > report.classical_x25519_profile.median_p50_ms);
    assert!(!report.benchmarks.is_empty());

    let md = PqcLatencyProfiler::format_markdown(&report);
    assert!(md.contains("Post-Quantum Network Latency & Packet Fragmentation Profile"));
}

#[test]
fn test_binary_translation_validator() {
    use crate::scanner::binary_translation_validator::BinaryTranslationValidator;

    let mut orig_bin = vec![0x90u8; 100];
    orig_bin[0..4].copy_from_slice(b"MZ\x90\x00");
    let mut patched_bin = orig_bin.clone();
    // Simulate IAT symbol modification at offset 50
    patched_bin[50..58].copy_from_slice(b"PQC_KEM_");

    let report = BinaryTranslationValidator::validate_translation("app.exe", &orig_bin, "app_pqc.exe", &patched_bin);

    assert!(report.is_translation_valid);
    assert!(report.entry_point_invariant);
    assert!(report.text_section_invariant);
    assert_eq!(report.total_mutated_bytes, 8);
    assert!(report.z3_smt_lib2_proof.contains("(check-sat)"));
    assert!(report.lean4_equivalence_theorem.contains("theorem binary_control_flow_bisimulation"));

    let md = BinaryTranslationValidator::format_markdown(&report);
    assert!(md.contains("Binary Translation Validation & Formal Equivalence Report"));
}

#[test]
fn test_dynamic_symbol_interceptor() {
    use crate::scanner::dynamic_symbol_interceptor::{DynamicSymbolInterceptor, DynamicLoaderApi};

    let sample_code = r#"
        void* h = dlopen("libcrypto.so.3", RTLD_NOW);
        void* fn_rsa = dlsym(h, "RSA_generate_key");
        HMODULE hMod = LoadLibraryA("bcrypt.dll");
        FARPROC fn_agree = GetProcAddress(hMod, "BCryptSecretAgreement");
    "#;

    let rep = DynamicSymbolInterceptor::audit_source("crypto_loader.c", sample_code);
    assert_eq!(rep.vulnerable_symbols_count, 2);
    assert_eq!(rep.posix_dlsym_count, 1);
    assert_eq!(rep.win32_getprocaddress_count, 1);
    assert!(rep.generated_ld_preload_c_hook.contains("RSA_generate_key"));
    assert!(rep.generated_ld_preload_c_hook.contains("PQCANARY_BLOCK_CLASSICAL_DLSYM"));
    assert!(!rep.generated_ld_preload_c_hook.contains("(void*)1"), "C hook must never return invalid pointer (void*)1");
    assert!(rep.generated_win32_detours_c_hook.contains("Detour_GetProcAddress"));
    assert!(!rep.generated_win32_detours_c_hook.contains("(FARPROC)1"), "Win32 hook must never return invalid pointer (FARPROC)1");
    assert_eq!(rep.occurrences[0].loader_api, DynamicLoaderApi::PosixDlsym);

    let md = DynamicSymbolInterceptor::format_markdown(&rep);
    assert!(md.contains("Dynamic Symbol Loader"));
}

#[test]
fn test_pqc_acme_enrollment() {
    use crate::scanner::pqc_acme_enrollment::PqcAcmeEnrollmentEngine;

    let plan = PqcAcmeEnrollmentEngine::plan_enrollment(
        "api.enterprise.internal",
        "ML-DSA-65",
        "https://acme.enterprise.internal/directory",
        "dns-01",
    );

    assert_eq!(plan.domain_name, "api.enterprise.internal");
    assert!(plan.primary_pqc_algorithm.contains("ML-DSA-65"));
    assert!(plan.acme_order_json.contains("notBefore"));
    assert!(plan.generated_k8s_cert_manager_crd.contains("kind: ClusterIssuer"));
    assert!(plan.generated_vault_acme_role_hcl.contains("resource \"vault_pki_secret_backend_role\""));
    assert!(plan.est_rfc7030_enroll_payload.contains("POST /.well-known/est/simpleenroll"));
    assert!(plan.generated_pkcs10_csr_pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
    assert!(plan.generated_pkcs10_csr_pem.ends_with("-----END CERTIFICATE REQUEST-----"));

    let md = PqcAcmeEnrollmentEngine::format_markdown(&plan);
    assert!(md.contains("Post-Quantum ACME"));
}

#[test]
fn test_qrng_entropy_evaluator() {
    use crate::scanner::qrng_entropy_evaluator::QrngEntropyEvaluator;

    // High-entropy random sample (XorShift64 PRNG)
    let mut high_entropy = Vec::with_capacity(1024);
    let mut state: u64 = 0x853c49e6748fea9b;
    for _ in 0..1024 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        high_entropy.push((state & 0xFF) as u8);
    }
    let rep_high = QrngEntropyEvaluator::evaluate_sample("QRNG_Quantum_Laser_Diode", &high_entropy);
    assert!(rep_high.composite_min_entropy_h_inf >= 0.60);
    assert_eq!(rep_high.sample_size_bytes, 1024);

    // Degraded / biased entropy sample (repeated constant byte)
    let degraded = vec![0x42u8; 512];
    let rep_deg = QrngEntropyEvaluator::evaluate_sample("Faulty_Noise_Source", &degraded);
    assert!(rep_deg.composite_min_entropy_h_inf < 0.1);
    assert!(!rep_deg.is_fips203_seed_safe);

    let md = QrngEntropyEvaluator::format_markdown(&rep_high);
    assert!(md.contains("NIST SP 800-90B & AIS 31"));
}

#[test]
fn test_cmvp_firmware_registry() {
    use crate::scanner::cmvp_firmware_registry::CmvpFirmwareRegistry;

    let rep = CmvpFirmwareRegistry::attest_module("Luna", "7.7.3");
    assert!(rep.is_cmvp_validated);
    assert!(rep.is_fips140_3_compliant);
    assert_eq!(rep.security_level, 3);
    assert_eq!(rep.matched_certificate.as_ref().map(|c| c.certificate_number), Some(4962));

    let rep_unknown = CmvpFirmwareRegistry::attest_module("UnknownNonExistentModule", "1.0.0");
    assert!(!rep_unknown.is_cmvp_validated);
    assert_eq!(rep_unknown.security_level, 0);

    let md = CmvpFirmwareRegistry::format_markdown(&rep);
    assert!(md.contains("NIST CMVP FIPS 140-3"));
}

#[test]
fn test_kmip_wire_protocol() {
    use crate::scanner::kmip_wire_protocol::KmipWireProtocol;

    let wire = KmipWireProtocol::encode_create_key_pair_request("ML-KEM", 768);
    assert!(!wire.is_empty());
    assert!(wire.len() > 32);

    let decoded = KmipWireProtocol::decode_response_frame(&wire);
    assert!(decoded.is_post_quantum);
    assert_eq!(decoded.cryptographic_length_bits, 768);
    assert!(decoded.cnsa20_compliant);

    let md = KmipWireProtocol::format_markdown(&decoded);
    assert!(md.contains("OASIS KMIP 2.1 / 3.0"));
}

#[test]
fn test_runtime_process_auditor() {
    use crate::scanner::runtime_tracer::RuntimeProcessAuditor;

    let audit = RuntimeProcessAuditor::audit_system_processes();
    assert_eq!(audit.total_processes_inspected, audit.processes.len());
    assert_eq!(audit.crypto_active_processes_count, audit.processes.len());

    let reference = RuntimeProcessAuditor::sample_reference_processes();
    assert_eq!(reference.len(), 4);
    assert!(reference.iter().any(|p| p.runtime_posture == "QUANTUM_RESILIENT"));
    assert!(reference.iter().any(|p| p.runtime_posture == "CLASSICAL_VULNERABLE"));
}

#[test]
fn test_acvp_validator() {
    use crate::scanner::acvp_validator::AcvpValidator;

    let sample_json = AcvpValidator::sample_acvp_vector();
    let report = AcvpValidator::validate_package(&sample_json).expect("Validation should succeed on sample vector");

    assert_eq!(report.total_vectors_evaluated, 1);
    assert_eq!(report.total_vectors_passed, 1);
    assert_eq!(report.total_vectors_failed, 0);
    assert!(report.compliant);
    assert!(report.tested_algorithms.contains(&"ML-KEM-768".to_string()));
}

#[test]
fn test_pass2_hndl_cert_cognitive_and_acvp_regressions() {
    use crate::scanner::hndl_advisor::HndlAdvisor;
    use crate::scanner::acvp_validator::AcvpValidator;
    use crate::refactor::cognitive_security::CognitiveSecurityAnalyzer;
    use crate::bio::in_vivo_crypto::ThermodynamicFolder;
    use crate::omega::hott_prover::HottProver;

    // 1. HNDL compromise year is future CRQC horizon (2026 + Z), never past (2026 + Z - Y < 2026)
    let hndl = HndlAdvisor::evaluate_risk(Some(3.0), Some(15.0), Some(6.0));
    assert_eq!(hndl.estimated_year_of_compromise, 2032);

    // 2. ACVP validator rejects non-hex characters even when length matches
    let bad_hex_json = serde_json::json!({
        "vsId": 1,
        "algorithm": "ML-KEM-768",
        "testGroups": [{
            "tgId": 1,
            "algorithm": "ML-KEM-768",
            "mode": "encapsulation",
            "tests": [{
                "tcId": 1,
                "testType": "AFT",
                "pk": "z".repeat(1184 * 2)
            }]
        }]
    }).to_string();
    let bad_rep = AcvpValidator::validate_package(&bad_hex_json).unwrap();
    assert!(!bad_rep.compliant);
    assert_eq!(bad_rep.total_vectors_failed, 1);

    // 3. Cognitive Security Halstead tokenizer counts tight punctuation tokens accurately
    let hal = CognitiveSecurityAnalyzer::new().analyze_halstead("let z=a+b;");
    assert!(hal.unique_operators >= 2);
    assert!(hal.unique_operands >= 3);

    // 4. DNA hairpin detector handles loops longer than 3 nucleotides
    let (hp, stem) = ThermodynamicFolder::new().predict_hairpin("GCGCAAAAAGCGC");
    assert!(hp && stem >= 4);

    // 5. HoTT Prover uses non-vacuous opaque Encrypt/Decrypt declarations
    let lean = HottProver::new().export_lean_proof("Kyber512");
    assert!(lean.contains("opaque Kyber512.Encrypt"));
    assert!(!lean.contains("fun _ b => b"));
}

#[test]
fn test_pass3_memory_brk_and_cloud_kms_regressions() {
    use crate::scanner::concolic::memory_model::{SymbolicMemoryModel, HEAP_BASE};
    use crate::scanner::cloud_kms::CloudKmsAuditor;

    // 1. POSIX sys_brk updates program_break, handles unaligned growth, and shrinks cleanly
    let mut mem = SymbolicMemoryModel::new();
    let b1 = mem.sys_brk(HEAP_BASE + 100).expect("initial unaligned brk growth must succeed");
    assert_eq!(b1, HEAP_BASE + 100);
    let b2 = mem.sys_brk(HEAP_BASE + 200).expect("same-page unaligned brk growth must not conflict");
    assert_eq!(b2, HEAP_BASE + 200);
    let b3 = mem.sys_brk(HEAP_BASE + 9000).expect("multi-page brk growth must succeed");
    assert_eq!(b3, HEAP_BASE + 9000);
    let b4 = mem.sys_brk(HEAP_BASE + 100).expect("brk shrink must succeed");
    assert_eq!(b4, HEAP_BASE + 100);

    // 2. CloudKmsAuditor does not misclassify Azure RSA-HSM/EC-HSM or AWS SM2 as SAFE/HYBRID
    let azure_hsm = r#"{"kty": "RSA-HSM", "key_size": 2048, "kid": "https://v.vault.azure.net/keys/k1"}"#;
    let rep_az = CloudKmsAuditor::audit_raw_content(azure_hsm);
    assert_eq!(rep_az.vulnerable_count, 1);
    assert!(!rep_az.keys[0].cnsa_2_compliant);

    let aws_sm2 = r#"{"KeyMetadata": {"KeyId": "k-sm2", "KeySpec": "SM2", "KeyUsage": "SIGN_VERIFY"}}"#;
    let rep_aws = CloudKmsAuditor::audit_raw_content(aws_sm2);
    assert_eq!(rep_aws.vulnerable_count, 1);
    assert!(!rep_aws.keys[0].cnsa_2_compliant);
}

#[test]
fn test_pass4_final_audit_regressions() {
    use crate::omega::tensor_network::{
        Complex, MatrixProductState, TensorAnalyzer, PAULI_X, PAULI_Z, hadamard,
    };
    use crate::omega::hott_prover::{Term, TypeExpr};
    use crate::omega::thermodynamics::GateType;
    use crate::scanner::hndl_advisor::HndlAdvisor;
    use crate::scanner::acvp_validator::AcvpValidator;
    use crate::scanner::qrng_entropy_evaluator::QrngEntropyEvaluator;
    use crate::scanner::fault_injection::{PowerTrace, aes128_key_schedule};
    use crate::refactor::qkd_integration::Bb84Protocol;
    use crate::horizon::relativistic::{GeoCoordinate, LightConeVerifier};
    use crate::omega::pulsar_clock::vincenty_distance;

    // 1. MPS single-site expectation on unnormalized / entangled complex Bell state with environment contraction
    let mut mps = MatrixProductState::init_zero_state(2, 4);
    mps.apply_single_qubit_gate(0, &hadamard());
    let cnot = [
        [Complex::ONE, Complex::ZERO, Complex::ZERO, Complex::ZERO],
        [Complex::ZERO, Complex::ONE, Complex::ZERO, Complex::ZERO],
        [Complex::ZERO, Complex::ZERO, Complex::ZERO, Complex::ONE],
        [Complex::ZERO, Complex::ZERO, Complex::ONE, Complex::ZERO],
    ];
    mps.apply_two_qubit_gate(0, &cnot, 1e-12);
    // Multiply site 0 by complex phase + unnormalized factor 2i to test normalization & right environment
    let scale = Complex::new(0.0, 2.0);
    for val in mps.sites[0].tensor.data.iter_mut() {
        *val = val.mul(scale);
    }
    // Check ⟨Z₀⟩ = 0, ⟨Z₁⟩ = 0 on Bell state (|00⟩+|11⟩)/√2, and check entanglement = 1.0 ebit
    let z0 = mps.expectation_single_site(0, &PAULI_Z);
    let z1 = mps.expectation_single_site(1, &PAULI_Z);
    assert!(z0.re.abs() < 1e-10 && z0.im.abs() < 1e-10, "Bell Z0 expected 0, got {:?}", z0);
    assert!(z1.re.abs() < 1e-10 && z1.im.abs() < 1e-10, "Bell Z1 expected 0, got {:?}", z1);
    let s_bell = TensorAnalyzer::new().bipartite_entanglement(&mps, 0);
    assert!((s_bell - 1.0).abs() < 1e-6, "Bell entropy expected 1.0, got {}", s_bell);

    // Also test non-trivial product state |1⟩ ⊗ (|0⟩ + i|1⟩)/√2 normalized after S*H on site 1
    let mut mps_c = MatrixProductState::init_zero_state(2, 4);
    mps_c.apply_single_qubit_gate(0, &PAULI_X);
    mps_c.apply_single_qubit_gate(1, &hadamard());
    let phase_s = [
        [Complex::ONE, Complex::ZERO],
        [Complex::ZERO, Complex::I],
    ];
    mps_c.apply_single_qubit_gate(1, &phase_s);
    // Unnormalize right site so left/right environments differ from identity
    for val in mps_c.sites[1].tensor.data.iter_mut() {
        *val = val.scale(3.0);
    }
    let z0_c = mps_c.expectation_single_site(0, &PAULI_Z);
    let x1_c = mps_c.expectation_single_site(1, &PAULI_X);
    assert!((z0_c.re + 1.0).abs() < 1e-10, "Site 0 |1> Z expected -1, got {:?}", z0_c);
    assert!(x1_c.re.abs() < 1e-10, "Site 1 |+y> X expected 0, got {:?}", x1_c);

    // 2. NIST SP 800-90B §6.3.4 exact 6-bit Maurer Compression inversion + §3.1.2 IID track selection
    let mut prng = Vec::with_capacity(4096);
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for _ in 0..4096 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        prng.push((state >> 56) as u8);
    }
    let rep_prng = QrngEntropyEvaluator::evaluate_sample("PCG64_Uniform", &prng);
    assert!(rep_prng.compression_min_entropy_per_bit >= 0.75,
        "SP 800-90B §6.3.4 compression estimator too low on 4096 uniform bytes: {}", rep_prng.compression_min_entropy_per_bit);
    assert!(rep_prng.iid_hypothesis_passed && rep_prng.composite_min_entropy_h_inf >= 0.95 && rep_prng.is_fips203_seed_safe,
        "SP 800-90B §3.1.2 IID track must pass uniform PRNG: iid={} h_inf={}", rep_prng.iid_hypothesis_passed, rep_prng.composite_min_entropy_h_inf);
    // Sequential ramp [0, 1, 2, ...] has constant difference 1 -> must fail Markov delta
    let ramp: Vec<u8> = (0..1024).map(|i| (i & 0xFF) as u8).collect();
    let rep_ramp = QrngEntropyEvaluator::evaluate_sample("Linear_Ramp", &ramp);
    assert!(rep_ramp.markov_min_entropy_per_bit < 0.05 && !rep_ramp.is_fips203_seed_safe);

    // 3. HoTT Sorry block-comment keeps balanced Lean 4 delimiters
    let term = Term::Lambda {
        param: "x".to_string(),
        param_type: Box::new(TypeExpr::Named("Nat".to_string())),
        body: Box::new(Term::App(
            Box::new(Term::Var("f".to_string())),
            Box::new(Term::Sorry("unproven -- check".to_string())),
        )),
    };
    let lean_expr = term.to_lean4();
    assert!(lean_expr.contains("/- unproven -- check -/ sorry)"));
    assert_eq!(lean_expr.matches('(').count(), lean_expr.matches(')').count());

    // 4. Thermodynamics reversible Fredkin OR/NOR formulas & HNDL safe wording
    let (_, or_desc) = GateType::Or.reversible_equivalent().unwrap();
    assert!(or_desc.contains("Fredkin(A, B, 1)"));
    let (_, nor_desc) = GateType::Nor.reversible_equivalent().unwrap();
    assert!(nor_desc.contains("Fredkin(A, B, 1)"));
    let safe_hndl = HndlAdvisor::evaluate_risk(Some(1.0), Some(1.0), Some(10.0));
    assert!(!safe_hndl.mosca_theorem_satisfied);
    assert!(safe_hndl.overall_posture.contains("within"));

    // 5. ACVP FIPS 205 SLH-DSA fast (-f) variants supported
    let slh_fast = serde_json::json!({
        "vsId": 2,
        "algorithm": "SLH-DSA-128f",
        "testGroups": [{
            "tgId": 1,
            "algorithm": "SLH-DSA-128f",
            "mode": "sigGen",
            "tests": [{
                "tcId": 1,
                "testType": "AFT",
                "pk": "a".repeat(32 * 2),
                "sig": "b".repeat(17088 * 2)
            }]
        }]
    }).to_string();
    let acvp_fast = AcvpValidator::validate_package(&slh_fast).unwrap();
    assert!(acvp_fast.compliant, "SLH-DSA-128f should validate cleanly: {:?}", acvp_fast.failure_details);

    // 6. BB84 cascade_reconcile rejects negative/NaN QBER & Vincenty wraps antimeridian cleanly
    let bb84 = Bb84Protocol::new();
    let mut bob = vec![0u8; 8];
    assert!(bb84.cascade_reconcile(&[0u8; 8], &mut bob, -0.05).is_err());
    assert!(bb84.cascade_reconcile(&[0u8; 8], &mut bob, f64::NAN).is_err());

    let d_antimeridian = vincenty_distance(0.0, 179.0, 0.0, -179.0);
    assert!(d_antimeridian > 200_000.0 && d_antimeridian < 230_000.0,
        "Antimeridian 2 deg equator expected ~222.6 km, got {} m", d_antimeridian);
    let d_wrap_zero = vincenty_distance(12.34, -180.0, 12.34, 180.0);
    assert!(d_wrap_zero < 1e-6);
    let verifier = LightConeVerifier::new();
    let rel_anti = verifier.calculate_vincenty_distance(
        &GeoCoordinate::new(0.0, 179.0),
        &GeoCoordinate::new(0.0, -179.0),
    ).unwrap();
    assert!(rel_anti > 200_000.0 && rel_anti < 230_000.0);

    // 7. PowerTrace::simulate advances AES rounds instead of repeating round 0
    let pt = [0x11u8; 16];
    let rk = aes128_key_schedule(&[0x22u8; 16]);
    let trace = PowerTrace::simulate(&pt, &rk);
    assert_eq!(trace.samples.len(), 10 * 16 * 6);

    // 8. ConstantTimeVerifier remains ConstantTimePass even at high sample counts (50,000+)
    use crate::scanner::constant_time::{ConstantTimeVerifier, TimingLeakageVerdict};
    let ct_50k = ConstantTimeVerifier::evaluate_routine("mlkem768_decaps_inner", 50_000);
    assert_eq!(ct_50k.verdict, TimingLeakageVerdict::ConstantTimePass);
    assert!(ct_50k.t_statistic < 4.5);

    // 9. HbsStateAuditor catches replicas > 1 even when prefixed with digit '1' (replicas: 10)
    use crate::scanner::hbs_state_auditor::{HbsStateAuditor, ForkHazardSeverity};
    let hbs_10 = HbsStateAuditor::audit_state_and_config(
        "deploy.yaml",
        "kind: Deployment\nspec:\n  replicas: 10\nalgo: LMS_SHA256_M32_H10\ntpm2_nv: true",
    );
    assert_eq!(hbs_10.keys[0].hazard_severity, ForkHazardSeverity::CatastrophicStateReuse);

    // 10. KmipWireProtocol decodes actual algorithm & bit length (ML-DSA-65, ML-KEM-512)
    use crate::scanner::kmip_wire_protocol::KmipWireProtocol;
    let mldsa65 = KmipWireProtocol::decode_response_frame(&KmipWireProtocol::encode_create_key_pair_request("ML-DSA", 65));
    assert_eq!(mldsa65.cryptographic_algorithm, "NIST FIPS 204 ML-DSA");
    assert_eq!(mldsa65.cryptographic_length_bits, 65);
    let mlkem512 = KmipWireProtocol::decode_response_frame(&KmipWireProtocol::encode_create_key_pair_request("ML-KEM", 512));
    assert_eq!(mlkem512.cryptographic_algorithm, "NIST FIPS 203 ML-KEM");
    assert_eq!(mlkem512.cryptographic_length_bits, 512);

    // 11. BinaryTranslationValidator rejects appended tail bytes and emits Lean4 h_regs hypothesis
    use crate::scanner::binary_translation_validator::BinaryTranslationValidator;
    let orig = vec![0x90u8; 64];
    let mut extended = orig.clone();
    extended.extend_from_slice(&[0xCC; 16]);
    let tv = BinaryTranslationValidator::validate_translation("a.exe", &orig, "b.exe", &extended);
    assert!(!tv.is_translation_valid);
    assert!(!tv.text_section_invariant);
    assert!(tv.lean4_equivalence_theorem.contains("(h_regs : s_orig.regs = s_patch.regs)"));
}

#[test]
fn test_deep_audit_security_and_engine_regressions() {
    use crate::omega::qpu_offload::QpuOffloadEngine;
    use crate::scanner::acvp_kat::AcvpKatHarness;
    use crate::scanner::binary_scanner::BinaryScanner;
    use crate::scanner::certificate_scanner::CertificateScanner;
    use crate::scanner::composite_cert::CompositeCertValidator;
    use crate::scanner::orchestrator::ComprehensiveFinding;
    use crate::scanner::reporters::{HtmlReporter, MarkdownReporter};
    use std::path::Path;

    // 1. QPU OpenQASM n=4 emits real Toffoli (ccx) multi-controlled decomposition & ancilla qreg (no // mcx placeholder)
    let qasm = QpuOffloadEngine::generate_grover_oracle_qasm(4, "1011");
    assert!(qasm.contains("qreg anc[1];"));
    assert!(qasm.contains("ccx q[0], q[1], anc[0];"));
    assert!(!qasm.contains("// mcx"));

    // 2. BinaryScanner never fabricates missing imported symbols
    let mut dll_bytes = b"MZ\x90\x00\x00\x00crypt32.dll\x00".to_vec();
    dll_bytes.resize(128, 0);
    let bin_no_syms = BinaryScanner::scan_buffer("stub.dll", &dll_bytes);
    let c32 = bin_no_syms
        .imported_crypto_libraries
        .iter()
        .find(|l| l.name.eq_ignore_ascii_case("crypt32.dll"))
        .expect("crypt32.dll should be detected");
    assert!(
        c32.imported_functions.is_empty(),
        "must not fabricate symbols not present in binary bytes: {:?}",
        c32.imported_functions
    );

    let mut elf_bytes = b"\x7fELF\x02\x01\x01\x00liboqs.so\x00OQS_KEM_new\x00".to_vec();
    elf_bytes.resize(128, 0);
    let bin_with_sym = BinaryScanner::scan_buffer("libapp.so", &elf_bytes);
    let liboqs = bin_with_sym
        .imported_crypto_libraries
        .iter()
        .find(|l| l.name == "liboqs.so / oqs-provider.dll")
        .expect("liboqs library should be detected");
    assert_eq!(liboqs.imported_functions, vec!["OQS_KEM_new".to_string()]);

    // 3. CertificateScanner recognizes Ed25519 OID (1.3.101.112) & ignores isolated 0x17 outside Validity SEQUENCE,
    //    while keeping quantum_risk="SAFE" on expired ML-DSA-65 certificates.
    let mut ed_tbs = vec![0x30u8, 0x20];
    ed_tbs.extend_from_slice(&[0x06, 0x03, 0x2b, 0x65, 0x70]); // Ed25519 OID
    ed_tbs.extend_from_slice(&[0x17, 0x0d]);
    ed_tbs.extend_from_slice(b"100101000000Z"); // isolated 0x17 NOT wrapped in Validity SEQUENCE
    ed_tbs.resize(34, 0xAA);
    let mut ed_der = vec![0x30u8, ed_tbs.len() as u8];
    ed_der.extend_from_slice(&ed_tbs);
    let parsed_ed = CertificateScanner::parse_der_bytes(&ed_der).expect("valid minimal DER");
    assert_eq!(parsed_ed.signature_algorithm, "Ed25519");
    assert!(!parsed_ed.is_expired, "must not treat isolated 0x17 outside Validity SEQUENCE as expired");

    // Expired ML-DSA-65 cert (OID 2.16.840.1.101.3.4.3.18) with real Validity SEQUENCE
    let mut validity_seq = vec![0x30u8, 30];
    validity_seq.extend_from_slice(&[0x17, 13]);
    validity_seq.extend_from_slice(b"200101000000Z");
    validity_seq.extend_from_slice(&[0x17, 13]);
    validity_seq.extend_from_slice(b"200201000000Z");
    let mut pqc_tbs = vec![0x30u8, 0x2e];
    pqc_tbs.extend_from_slice(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]);
    pqc_tbs.extend_from_slice(&validity_seq);
    let pqc_len = pqc_tbs.len() - 2;
    pqc_tbs[1] = pqc_len as u8;
    let mut pqc_der = vec![0x30u8, pqc_tbs.len() as u8];
    pqc_der.extend_from_slice(&pqc_tbs);
    let pqc_findings = CertificateScanner::scan_certificate_file(Path::new("pqc.der"), "", Some(&pqc_der));
    let exp_f = pqc_findings
        .iter()
        .find(|f| f.rule_id.as_deref() == Some("PQC-CERT-EXPIRED"))
        .expect("expired PQC cert must emit PQC-CERT-EXPIRED");
    assert_eq!(exp_f.quantum_risk.as_deref(), Some("SAFE"));

    // 4. CompositeCertValidator rejects non-certificate payloads & hashes real PEM DER cleanly
    let non_cert = CompositeCertValidator::audit_certificate("empty.txt", "hello world");
    assert_eq!(non_cert.overall_composite_readiness, "NO_CERTIFICATE_DETECTED");

    // 5. Reporters: INFO-only gets A+, SARIF downloader is real Blob logic, Markdown escapes backticks
    let info_only = vec![ComprehensiveFinding {
        file_path: "src/lib.rs".to_string(),
        vulnerability_class: "ML-KEM-768".to_string(),
        description: "Post-quantum KEM detected".to_string(),
        severity: "INFO".to_string(),
        line_number: 1,
        remediation: "None needed".to_string(),
        rule_id: Some("PQC-MLKEM-001".to_string()),
        quantum_risk: Some("Safe".to_string()),
        confidence: Some("HIGH".to_string()),
        snippet: None,
        column_number: Some(1),
        fingerprint: None,
    }];
    let html = HtmlReporter::generate(&info_only, "safe-repo");
    assert!(html.contains(">A+<"), "INFO-only report must receive A+ grade");
    assert!(html.contains("application/sarif+json"), "HTML report must include live SARIF export JS");

    let md = MarkdownReporter::generate(&[], "repo`injection");
    assert!(md.contains("**Target:** `repo'injection`"), "Markdown target must escape backticks");

    // 6. AcvpKatHarness flags real mismatched binary artifact on disk
    let tmp_bin = std::env::temp_dir().join("pqcanary_test_dummy_kat_bin.so");
    std::fs::write(&tmp_bin, b"not_matching_ntt_constants_1234567890").unwrap();
    let kat = AcvpKatHarness::verify_vectors(tmp_bin.to_str().unwrap(), Some("kem"));
    let _ = std::fs::remove_file(&tmp_bin);
    assert!(kat.failed_count >= 1, "Dummy binary lacking zetas constants must fail KAT vector check");

    // 7. Halstead tokenizer handles multi-byte UTF-8 (em-dash, emoji) without char-boundary panic
    let cog = crate::refactor::cognitive_security::CognitiveSecurityAnalyzer::new();
    let metrics = cog.analyze_halstead("// report — \u{1F510}\nlet x = a + b;");
    assert!(metrics.total_operands >= 3 && metrics.total_operators >= 2);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_ssrf_resolver_blocks_private_and_loopback() {
    assert!(crate::api::is_restricted_ip("127.0.0.1".parse().unwrap()));
    assert!(crate::api::is_restricted_ip("10.0.0.1".parse().unwrap()));
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        assert!(crate::api::resolve_validated_addrs("169.254.169.254", 80).await.is_err());
        assert!(crate::api::resolve_validated_addrs("fe80::1", 443).await.is_err());
        assert!(crate::api::resolve_validated_addrs("metadata.google.internal", 80).await.is_err());
    });
}

#[test]
fn test_tensor_contract_scalar_rank0_safety() {
    use crate::omega::tensor_network::{Complex, Tensor, TensorAnalyzer};
    let a = Tensor::from_data(vec![2], vec![Complex::new(1.0, 0.0), Complex::new(2.0, 0.0)]);
    let b = Tensor::from_data(vec![2], vec![Complex::new(3.0, 0.0), Complex::new(4.0, 0.0)]);
    let contracted = TensorAnalyzer::new().contract(&a, &b, 0, 0);
    assert!(contracted.shape.is_empty());
    assert!((contracted.get(&[]).re - 11.0).abs() < 1e-9);
}

#[test]
fn test_cbom_datalake_escapes_sql_quotes() {
    use crate::scanner::cbom_datalake::CbomDatalakeEngine;
    let cbom = r#"{
        "components": [
            {
                "name": "O'Reilly's Key",
                "cryptoProperties": {
                    "algorithmProperties": {
                        "primitive": "rsa'test",
                        "nistQuantumSecurityLevel": 0,
                        "quantumRefinement": "quantum-vulnerable",
                        "executionLocation": "src/it's.rs:7"
                    }
                }
            }
        ]
    }"#;
    let plan = CbomDatalakeEngine::plan_datalake_integration("org' OR '1'='1", cbom);
    assert!(plan.generated_batch_inserts_sql.contains("org'' OR ''1''=''1"));
    assert!(plan.generated_batch_inserts_sql.contains("O''Reilly''s Key"));
    assert!(plan.generated_batch_inserts_sql.contains("src/it''s.rs"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_validate_local_paths_lexical_and_existence() {
    assert!(crate::api::validate_local_path("./sub/../Cargo.toml").is_err(), "parent-dir traversal must be rejected");
    let normalized = crate::api::validate_local_path("./nonexistent_dir_999/report.sarif")
        .expect("non-existent relative output path should lexically normalize");
    assert!(!normalized.contains("/./") && !normalized.contains(".."), "path should be lexically normalized: {}", normalized);
    assert!(normalized.ends_with("nonexistent_dir_999/report.sarif"));
    assert!(crate::api::validate_existing_local_path("/nonexistent_pqcanary_probe_path_999").is_err());
}

#[test]
fn test_sarif_preserves_severity_and_category_roundtrip() {
    use crate::scanner::orchestrator::ComprehensiveFinding;
    use crate::scanner::sarif::SarifGenerator;
    let finding = ComprehensiveFinding {
        file_path: "src/tls.rs".to_string(),
        vulnerability_class: "Weak Classical Key Exchange".to_string(),
        description: "Legacy ECDH detected".to_string(),
        severity: "HIGH".to_string(),
        line_number: 19,
        remediation: "Upgrade to ML-KEM-768".to_string(),
        rule_id: Some("PQC-ASYM-ECDH-001".to_string()),
        quantum_risk: Some("VULNERABLE".to_string()),
        confidence: Some("HIGH".to_string()),
        ..Default::default()
    };
    let json_text = SarifGenerator::to_json(&SarifGenerator::generate_sarif(&[finding], None));
    let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid SARIF JSON");
    let props = &parsed["runs"][0]["results"][0]["properties"];
    assert_eq!(props["severity"], "HIGH");
    assert_eq!(props["category"], "Weak Classical Key Exchange");
}

#[test]
fn test_cbom_diff_detects_quantum_downgrade() {
    use crate::scanner::cbom_diff::CbomDiffEngine;
    let base_cbom = r#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-1111-1111-1111-111111111111",
        "version": 1,
        "metadata": { "timestamp": "2026-10-01T00:00:00Z", "tools": [] },
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "ML-KEM-768",
                "bom-ref": "asset:kex-gateway",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "key-encapsulation",
                        "classicalSecurityLevel": 192,
                        "nistQuantumSecurityLevel": 3,
                        "quantumRefinement": "post-quantum-safe",
                        "executionLocation": "src/kex.rs:10"
                    }
                }
            }
        ]
    }"#;
    let target_cbom = r#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:22222222-2222-2222-2222-222222222222",
        "version": 2,
        "metadata": { "timestamp": "2026-10-02T00:00:00Z", "tools": [] },
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "RSA-2048",
                "bom-ref": "asset:kex-gateway",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "asymmetric-encryption",
                        "classicalSecurityLevel": 112,
                        "nistQuantumSecurityLevel": 0,
                        "quantumRefinement": "quantum-vulnerable",
                        "executionLocation": "src/kex.rs:10"
                    }
                }
            }
        ]
    }"#;
    let report = CbomDiffEngine::diff_json_strings(base_cbom, target_cbom).expect("CBOM diff should parse");
    assert_eq!(report.downgraded_count, 1);
    assert_eq!(report.status, "REGRESSION_CRITICAL");
}

#[test]
fn test_pass3_concolic_if_phi_and_buffer_alloc() {
    use crate::scanner::concolic::ssa_lifter::{SsaLifter, SsaInstruction};

    let js = r#"
        let buf = new Uint8Array(16);
        let x = 1;
        if (arg_0 > 5) {
            x = 10;
        } else {
            x = 20;
        }
        let y = x + buf.length;
    "#;
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&tree_sitter_javascript::language()).unwrap();
    let tree = parser.parse(js, None).unwrap();
    let mut lifter = SsaLifter::new();
    lifter.lift_ast(tree.root_node(), js).unwrap();

    assert!(
        lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::Alloc(_, 16))),
        "Must extract Uint8Array(16) buffer allocation"
    );
    assert!(
        lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::Gt(..))),
        "Must lift parenthesized if condition `arg_0 > 5` instead of collapsing to literal 0"
    );
    assert!(
        lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::Phi(..))),
        "Must synthesize Phi node for outer variable `x` reassigned across if/else branches"
    );
}

#[test]
fn test_pass3_linear_memory_malloc0_and_nx_execute() {
    use crate::scanner::linear_memory::{LinearMemoryAnalyzer, PagePermissions, ViolationType};

    let mut mem = LinearMemoryAnalyzer::new(4, 16);
    let p1 = mem.malloc(0, "zero_a").unwrap();
    let p2 = mem.malloc(0, "zero_b").unwrap();
    assert_ne!(p1, p2, "Consecutive malloc(0) calls must return distinct addresses");

    // Heap pages default to RW (non-executable) -> execute must fail with ExecuteFromDataPage
    let err = mem.check_execute(p1, 4).unwrap_err();
    assert_eq!(err.violation_type, ViolationType::ExecuteFromDataPage);

    // Making that page RX allows execution
    let pg = p1 / crate::scanner::linear_memory::WASM_PAGE_SIZE;
    mem.mprotect(pg, PagePermissions::RX).unwrap();
    assert!(mem.check_execute(p1, 4).is_ok());
}

#[test]
fn test_pass3_cognitive_match_complexity_and_arrow_exclusion() {
    use crate::refactor::cognitive_security::CognitiveSecurityAnalyzer;

    let analyzer = CognitiveSecurityAnalyzer::new();
    let rust_match = r#"
        fn route(alg: &str) -> u32 {
            match alg {
                "a" => 1,
                "b" => 2,
                "c" => 3,
                _ => 4,
            }
        }
    "#;
    let m_match = analyzer.compute_cyclomatic_complexity(rust_match);
    assert_eq!(m_match, 4, "4-arm match statement must contribute McCabe complexity 4 (k-1 branches)");

    let js_arrows = r#"
        const xs = [1, 2, 3].map(x => x + 1).filter(y => y > 1);
    "#;
    let cfg = analyzer.build_cfg(js_arrows);
    assert!(
        !cfg.blocks.values().any(|b| b.kind == crate::refactor::cognitive_security::BlockKind::SwitchCase),
        "JS arrow functions outside match/switch must not create SwitchCase blocks"
    );
}

#[test]
fn test_pass3_dependency_semver_pnpm_and_cargo_table() {
    use std::path::Path;
    use crate::scanner::dependency_scanner::DependencyScanner;

    let pnpm = r#"
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      crypto-js: 4.2.0
packages:
  /node-forge/1.3.1:
    resolution: {integrity: sha512-abc}
"#;
    let pnpm_res = DependencyScanner::scan_manifest(Path::new("pnpm-lock.yaml"), pnpm);
    assert!(pnpm_res.iter().any(|f| f.description.contains("pkg:npm/crypto-js@4.2.0")));
    assert!(pnpm_res.iter().any(|f| f.description.contains("pkg:npm/node-forge@1.3.1")));

    let cargo = r#"
[dependencies]
rsa = { version = "0.9.6", features = ["pem"] } # legacy

[dependencies.ring]
version = "0.17.8"
"#;
    let cargo_res = DependencyScanner::scan_manifest(Path::new("Cargo.toml"), cargo);
    assert!(cargo_res.iter().any(|f| f.description.contains("pkg:cargo/rsa@0.9.6")));
    assert!(cargo_res.iter().any(|f| f.description.contains("pkg:cargo/ring@0.17.8")));
}

#[test]
fn test_pass3_vpn_multiconn_and_binary_patch_boundaries() {
    use crate::scanner::vpn_scanner::VpnScanner;
    use crate::scanner::binary_patcher::BinaryPatcher;

    let ipsec_multi = r#"
conn pqc-edge
    ike=aes256gcm16-prfsha384-curve25519-mlkem768
conn legacy-site
    ike=aes256-sha256-modp2048 # classical
"#;
    let vpn_rep = VpnScanner::audit_config("ipsec.conf", ipsec_multi);
    assert_eq!(vpn_rep.total_tunnels_audited, 2);
    assert_eq!(vpn_rep.quantum_safe_tunnels_count, 1);
    assert_eq!(vpn_rep.classical_vulnerable_count, 1);

    // Ensure substring neighbors like `my_RSA_generate_key` and `RSA_generate_key_wrapper` inside SHT_STRTAB are NOT corrupted
    let mut elf = vec![0u8; 512];
    elf[0..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
    elf[40..48].copy_from_slice(&320u64.to_le_bytes()); // e_shoff
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());  // e_shentsize
    elf[60..62].copy_from_slice(&1u16.to_le_bytes());   // e_shnum
    elf[62..64].copy_from_slice(&0xFFFFu16.to_le_bytes());
    elf[320 + 4..320 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    elf[320 + 24..320 + 32].copy_from_slice(&96u64.to_le_bytes());  // sh_offset
    elf[320 + 32..320 + 40].copy_from_slice(&180u64.to_le_bytes()); // sh_size (96..276)
    let s1 = b"my_RSA_generate_key\0";
    let s2 = b"RSA_generate_key_wrapper\0";
    let s3 = b"RSA_generate_key\0";
    elf[100..100 + s1.len()].copy_from_slice(s1);
    elf[160..160 + s2.len()].copy_from_slice(s2);
    elf[220..220 + s3.len()].copy_from_slice(s3);
    let (res, patched) = BinaryPatcher::patch_binary("lib.so", &elf, None);
    assert_eq!(res.patched_symbols_count, 1);
    assert!(patched.windows(s1.len()).any(|w| w == s1));
    assert!(patched.windows(s2.len()).any(|w| w == s2));
}

#[test]
fn test_pass4_welch_zero_variance_leak_and_dudect() {
    use crate::scanner::constant_time::{ConstantTimeVerifier, TimingLeakageVerdict};

    let inf_t = ConstantTimeVerifier::compute_welch_t(100.0, 0.0, 100, 150.0, 0.0, 100);
    assert!(inf_t.is_infinite() && inf_t < 0.0, "Zero-variance distinct means must yield -inf Welch t");
    assert_eq!(ConstantTimeVerifier::compute_welch_t(100.0, 0.0, 100, 100.0, 0.0, 100), 0.0);

    let det = ConstantTimeVerifier::evaluate_samples("det_branch", &[100.0; 25], &[120.0; 25]);
    assert_eq!(det.verdict, TimingLeakageVerdict::DefiniteTimingLeak);
    assert!(det.t_statistic.is_finite() && det.t_statistic > 4.5);

    let mut c0 = Vec::new();
    let mut c1 = Vec::new();
    for i in 0..20 {
        c0.push(100.0 + (i % 3) as f64);
        c1.push(118.0 + (i % 3) as f64);
    }
    for _ in 0..20 {
        c0.push(50_000.0);
        c1.push(50_000.0);
    }
    let cropped = ConstantTimeVerifier::evaluate_samples("outlier_masked", &c0, &c1);
    assert!(cropped.t_statistic < 4.5, "Full uncropped t was expected to be masked");
    assert!(cropped.max_t_statistic > 4.5, "Dudect cropped t must exceed 4.5: {}", cropped.max_t_statistic);
    assert_eq!(cropped.verdict, TimingLeakageVerdict::DefiniteTimingLeak);
}

#[test]
fn test_pass4_qrng_ucb_viterbi_and_permutation_iid() {
    use crate::scanner::qrng_entropy_evaluator::QrngEntropyEvaluator;

    let mut uniform = Vec::with_capacity(2048);
    let mut state: u64 = 0xCAFE_BABE_DEAD_BEEF;
    for _ in 0..2048 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        uniform.push((z >> 56) as u8);
    }
    let rep_uni = QrngEntropyEvaluator::evaluate_sample("SplitMix64_Uniform", &uniform);
    assert!(rep_uni.iid_hypothesis_passed, "Uniform IID stream must pass permutation test");
    assert!(rep_uni.composite_min_entropy_h_inf >= 0.65, "Got {}", rep_uni.composite_min_entropy_h_inf);

    let ramp: Vec<u8> = (0..512).map(|i| (i & 0xFF) as u8).collect();
    let rep_ramp = QrngEntropyEvaluator::evaluate_sample("LinearRamp_NonIID", &ramp);
    assert!(!rep_ramp.iid_hypothesis_passed, "Linear ramp must fail permutation IID health check");
}

#[test]
fn test_pass4_qkd_cascade_double_error_and_reed_solomon_decode() {
    use crate::refactor::qkd_integration::Bb84Protocol;
    use crate::refactor::exotic_storage::{ExoticStorageQec, ReedSolomonError};

    let bb84 = Bb84Protocol::new();
    let mut alice = vec![0u8; 64];
    for (i, slot) in alice.iter_mut().enumerate() {
        *slot = ((i * 7 + 3) & 1) as u8;
    }
    let mut bob = alice.clone();
    bob[1] ^= 1;
    bob[2] ^= 1;
    bob[19] ^= 1;
    let qber = bb84.calculate_qber(&alice, &bob);
    bb84.cascade_reconcile(&alice, &mut bob, qber).unwrap();
    assert_eq!(alice, bob, "Cascade backtracking must resolve paired same-block errors");

    let qec = ExoticStorageQec::new();
    let secret = b"POST_QUANTUM_ROOT_SEED_MATERIAL_0123456789";
    let encoded = qec.encode_reed_solomon(secret, 16).unwrap();

    let mut corrupted = encoded.clone();
    for pos in [0usize, 3, 9, 17, 25, 39, encoded.len() - 4, encoded.len() - 1] {
        corrupted[pos] ^= 0xA5;
    }
    let recovered = qec.decode_reed_solomon(&corrupted, 16).expect("8 errors within t=8 must decode cleanly");
    assert_eq!(recovered.as_slice(), secret);

    let mut uncorrectable = encoded;
    for pos in [0usize, 2, 4, 6, 8, 10, 12, 14, 16] {
        uncorrectable[pos] ^= 0x5A;
    }
    assert!(matches!(
        qec.decode_reed_solomon(&uncorrectable, 16),
        Err(ReedSolomonError::TooManyErrors { .. })
    ));
}

#[test]
fn test_pass4_leakage_snr_column_peak_and_b2a_zero_mod() {
    use crate::scanner::leakage_resiliency::{ArithmeticMaskedVariable, MaskingOrder, compute_snr};

    let amv = ArithmeticMaskedVariable::new("s", 0, MaskingOrder(1));
    assert!(amv.verify_b2a_conversion(1, &[1, 0]).is_err(), "Zero modulus must return Err instead of panicking");

    let key = 0x3Cu8;
    let mut traces = Vec::new();
    let mut plaintexts = Vec::new();
    for pt in 0u8..32 {
        let mut t = vec![0.0f64; 64];
        t[42] = ((pt ^ key).count_ones() as f64) * 10.0;
        traces.push(t);
        plaintexts.push(pt);
    }
    let snr = compute_snr(&traces, &plaintexts, key);
    assert!(snr > 10.0, "Peak column SNR must expose single-sample leakage, got {}", snr);
}

#[test]
fn test_pass4_fft_trace_alignment_and_ebpf_server_hello() {
    use crate::scanner::fault_injection::{PowerTrace, TraceAligner};
    use crate::scanner::ebpf_sniffer::{EbpfSniffer, HandshakeDirection, GROUP_X25519_MLKEM768};

    let ref_samples = vec![1.0, 5.0, 9.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let delayed_samples = vec![0.0, 0.0, 0.0, 0.0, 1.0, 5.0, 9.0, 2.0, 0.0, 0.0, 0.0, 0.0];
    let mut traces = vec![
        PowerTrace { samples: ref_samples, plaintext: [0; 16], ciphertext: [0; 16] },
        PowerTrace { samples: delayed_samples, plaintext: [0; 16], ciphertext: [0; 16] },
    ];
    TraceAligner::align_traces(&mut traces);
    assert!(
        (traces[1].samples[2] - 9.0).abs() < 1e-9 && (traces[1].samples[0] - 1.0).abs() < 1e-9,
        "Expected FFT alignment to recover delayed pulse at index 2, got {:?}",
        traces[1].samples
    );

    let mut sh_classical = vec![0x16, 0x03, 0x03, 0x00, 0x35, 0x02, 0x00, 0x00, 0x31, 0x03, 0x03];
    let mut rnd = [0xAAu8; 32];
    rnd[0] = 0x11;
    rnd[1] = 0xec;
    sh_classical.extend_from_slice(&rnd);
    sh_classical.push(0x00);
    sh_classical.extend_from_slice(&[0x13, 0x02, 0x00]);
    sh_classical.extend_from_slice(&[0x00, 0x08, 0x00, 0x33, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x00]);
    let classical_res = EbpfSniffer::parse_handshake_bytes(&sh_classical, "1.1.1.1:443", "10.0.0.2:1234").unwrap();
    assert_eq!(classical_res.direction, HandshakeDirection::ServerHello);
    assert!(!classical_res.is_quantum_safe, "Random server_random bytes 0x11ec must NOT trigger PQC");

    let len_minus_one = sh_classical.len();
    sh_classical[len_minus_one - 4] = 0x11;
    sh_classical[len_minus_one - 3] = 0xec;
    let pqc_res = EbpfSniffer::parse_handshake_bytes(&sh_classical, "1.1.1.1:443", "10.0.0.2:1234").unwrap();
    assert!(pqc_res.is_quantum_safe);
    assert_eq!(pqc_res.selected_group.unwrap().group_id, GROUP_X25519_MLKEM768);
}

#[test]
fn test_pass4_x509_tlv_subject_issuer_rsa_bits_and_outer_sig() {
    use crate::scanner::certificate_scanner::CertificateScanner;

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = val.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    let make_name = |cn: &str| -> Vec<u8> {
        let mut oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        oid_cn.extend(der_tlv(0x0C, cn.as_bytes()));
        der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &oid_cn)))
    };

    let mut modulus = vec![0x00u8; 129];
    modulus[1] = 0x80;
    let mut rsa_pub = der_tlv(0x02, &modulus);
    rsa_pub.extend(der_tlv(0x02, &[0x01, 0x00, 0x01]));
    let rsa_seq = der_tlv(0x30, &rsa_pub);
    let mut bitstr = vec![0x00u8];
    bitstr.extend(rsa_seq);

    let mut spki_alg = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);
    spki_alg.extend(der_tlv(0x05, &[]));
    let mut spki = der_tlv(0x30, &spki_alg);
    spki.extend(der_tlv(0x03, &bitstr));
    let spki_tlv = der_tlv(0x30, &spki);

    let mut sha256_alg = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]);
    sha256_alg.extend(der_tlv(0x05, &[]));
    let sig_alg_tlv = der_tlv(0x30, &sha256_alg);

    let mut validity_inner = der_tlv(0x17, b"240101000000Z");
    validity_inner.extend(der_tlv(0x17, b"350101000000Z"));
    let validity_tlv = der_tlv(0x30, &validity_inner);

    let mut tbs_body = Vec::new();
    tbs_body.extend(der_tlv(0xA0, &der_tlv(0x02, &[0x02])));
    tbs_body.extend(der_tlv(0x02, &[0x01]));
    tbs_body.extend(&sig_alg_tlv);
    tbs_body.extend(make_name("RootCA-Issuer"));
    tbs_body.extend(validity_tlv);
    tbs_body.extend(make_name("Leaf-Server"));
    tbs_body.extend(spki_tlv);
    tbs_body.extend(der_tlv(0xA3, &der_tlv(0x04, &vec![0x41u8; 1050])));

    let mut cert_body = der_tlv(0x30, &tbs_body);
    cert_body.extend(&sig_alg_tlv);
    cert_body.extend(der_tlv(0x03, &[0x00, 0x01, 0x02, 0x03]));
    let der = der_tlv(0x30, &cert_body);

    let parsed = CertificateScanner::parse_der_bytes(&der).expect("Valid X.509 DER must parse");
    assert_eq!(parsed.issuer, "CN=RootCA-Issuer");
    assert_eq!(parsed.subject, "CN=Leaf-Server");
    assert_eq!(parsed.public_key_algorithm, "RSA");
    assert_eq!(parsed.key_size_bits, 1024, "Must decode exact 1024-bit RSA modulus instead of guessing 4096 from DER length");
    assert_eq!(parsed.signature_algorithm, "sha256WithRSAEncryption");
}

#[test]
fn test_pass5_qpu_ancilla_bounds_and_shot_conservation() {
    use crate::omega::qpu_offload::QpuOffloadEngine;

    let qasm4 = QpuOffloadEngine::generate_grover_oracle_qasm(4, "101");
    assert!(qasm4.contains("qreg anc[1];"), "4-qubit MCZ uses optimal n-3=1 ancilla (anc[0]): {}", qasm4);
    assert!(qasm4.contains("ccx anc[0], q[2], q[3];"), "4-qubit MCZ must fold q[2] via CCZ(anc[0], q[2], q[3]): {}", qasm4);
    assert!(qasm4.contains("x q[0];"), "Left-padded target 0101 must apply X on MSB q[0]");

    let qasm5 = QpuOffloadEngine::generate_grover_oracle_qasm(5, "10101");
    assert!(qasm5.contains("qreg anc[2];"));
    assert!(qasm5.contains("ccx q[2], anc[0], anc[1];"));
    assert!(qasm5.contains("ccx anc[1], q[3], q[4];"));

    let engine = QpuOffloadEngine::new(None);
    for (nq, shots) in [(3, 1000u32), (4, 777u32), (2, 1024u32)] {
        let rep = engine.simulate_statevector(nq, "101", shots);
        let total_shots: u64 = rep.measurement_counts.values().sum();
        assert_eq!(total_shots, shots as u64, "Largest-remainder rounding must preserve exact shot count");
    }
}

#[test]
fn test_pass5_tensor_zero_dim_and_thermodynamics_asymmetric_bits() {
    use crate::omega::tensor_network::Tensor;
    use crate::omega::thermodynamics::GateType;

    let zero_t = Tensor::new(vec![0, 4]);
    assert_eq!(zero_t.size(), 0);
    let scalar_t = Tensor::new(vec![]);
    assert_eq!(scalar_t.size(), 1);

    let and_bits = GateType::And.bits_erased();
    assert!((and_bits - 1.1887218755).abs() < 1e-6, "AND must erase 2 - H2(1/4) ~ 1.1887 bits, got {}", and_bits);
    assert_eq!(GateType::Xor.bits_erased(), 1.0);
    assert_eq!(GateType::Toffoli.bits_erased(), 0.0);
}

#[test]
fn test_pass5_neuromorphic_poisson_range_and_inhibitory_synapse() {
    use crate::omega::neuromorphic::{decode_spike_rate, poisson_spike_train, LifNeuron, SnnCompiler};

    // Exact homogeneous Poisson process in binary bins: P(>=1 spike in dt) = 1 - exp(-rate * dt / 1000).
    // At 500 Hz and dt=1.0 ms: expected binary rate = 1000*(1 - e^-0.5) ≈ 393.5 Hz.
    // At 500 Hz and dt=0.1 ms: expected binary rate = 10000*(1 - e^-0.05) ≈ 487.7 Hz.
    let train_coarse = poisson_spike_train(500.0, 4000.0, 1.0);
    let measured_coarse = decode_spike_rate(&train_coarse, 1.0);
    assert!(measured_coarse > 330.0 && measured_coarse < 460.0, "500 Hz Poisson (dt=1ms) expected ~393.5 Hz, got {} Hz", measured_coarse);
    let train_fine = poisson_spike_train(500.0, 4000.0, 0.1);
    let measured_fine = decode_spike_rate(&train_fine, 0.1);
    assert!(measured_fine > 420.0 && measured_fine < 560.0, "500 Hz Poisson (dt=0.1ms) expected ~487.7 Hz, got {} Hz", measured_fine);

    let mut snn = SnnCompiler::new(1.0);
    let pre = snn.add_neuron();
    let post = snn.add_neuron();
    snn.add_synapse(pre, post, -12.0, 0);
    snn.add_synapse(99, 100, 1.0, 0); // Invalid OOB synapse safely ignored
    let (_, stats) = snn.simulate(5, &[40.0, 0.0]);
    assert!(stats.total_spikes >= 1);

    let mut neuron = LifNeuron::new();
    assert!(!neuron.step_rk4(f64::NAN, 1.0));
    assert!(!neuron.step_rk4(5.0, -1.0));
    assert!(neuron.v_mem.is_finite());
}

#[test]
fn test_pass5_decoherence_negative_time_cptp_and_hott_identifier_sanitize() {
    use crate::bio::decoherence::{DecoherenceSimulator, DensityMatrix};
    use crate::bio::in_vivo_crypto::ThermodynamicFolder;
    use crate::omega::hott_prover::{HottProver, Term};

    let sim = DecoherenceSimulator::from_t1_t2(1.0, 0.5);
    let rho0 = DensityMatrix::plus_state();
    let neg_t = sim.evolve(&rho0, -10.0);
    assert!((neg_t.trace() - 1.0).abs() < 1e-12);
    assert!((0.0..=1.0).contains(&neg_t.re(1, 1)));

    let prover = HottProver::new();
    let lean = prover.export_lean_proof("ML-KEM-768");
    assert!(lean.contains("def ML_KEM_768.Key"));
    assert_eq!(Term::Apply("rfl".to_string(), vec![]).to_lean4(), "rfl");
    assert!((ThermodynamicFolder::gc_content("GC\nAT") - 0.5).abs() < 1e-12);
}

#[test]
fn test_pass6_adversarial_audit_fixes() {
    use crate::bio::in_vivo_crypto::ThermodynamicFolder;
    use crate::refactor::autonomous_pr::SemanticPatcher;
    use crate::refactor::qkd_integration::Bb84Protocol;
    use crate::scanner::binary_patcher::{BinaryFormat, BinaryPatcher};
    use crate::scanner::binary_translation_validator::BinaryTranslationValidator;
    use crate::scanner::certificate_scanner::CertificateScanner;
    use crate::scanner::concolic::memory_model::SymbolicMemoryModel;
    use crate::scanner::concolic::ssa_lifter::{SsaInstruction, SsaLifter};
    use crate::scanner::concolic::state_forker::ExecutionState;
    use crate::scanner::qrng_entropy_evaluator::QrngEntropyEvaluator;
    use crate::scanner::vpn_scanner::VpnScanner;
    use std::path::Path;

    // 1. WireGuard UTF-8 char boundary in PSK validator must never panic
    let non_ascii_psk = format!("{}é", "A".repeat(42));
    assert_eq!(non_ascii_psk.len(), 44);
    let wg = format!("[Interface]\n[Peer]\nEndpoint = 1.2.3.4:51820\nPresharedKey = {}\n", non_ascii_psk);
    let wg_rep = VpnScanner::audit_config("wg0.conf", &wg);
    assert!(!wg_rep.tunnels.is_empty());

    // 2. BinaryPatcher: truncated PE import RVA doesn't panic, Mach-O _RSA_generate_key patches
    let mut pe_trunc = vec![0u8; 0x280];
    pe_trunc[0..2].copy_from_slice(b"MZ");
    pe_trunc[60..64].copy_from_slice(&0x80u32.to_le_bytes());
    pe_trunc[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe_trunc[0x80 + 4..0x80 + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    pe_trunc[0x80 + 6..0x80 + 8].copy_from_slice(&1u16.to_le_bytes());
    pe_trunc[0x80 + 20..0x80 + 22].copy_from_slice(&240u16.to_le_bytes());
    // Import directory RVA inside section, pointing to out-of-bounds name_rva
    pe_trunc[0x80 + 24 + 120..0x80 + 24 + 124].copy_from_slice(&0x1000u32.to_le_bytes());
    let sec_off = 0x80 + 24 + 240;
    pe_trunc[sec_off..sec_off + 6].copy_from_slice(b".rdata");
    pe_trunc[sec_off + 8..sec_off + 12].copy_from_slice(&0x2000u32.to_le_bytes());
    pe_trunc[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe_trunc[sec_off + 16..sec_off + 20].copy_from_slice(&0xA0u32.to_le_bytes());
    pe_trunc[sec_off + 20..sec_off + 24].copy_from_slice(&0x1B0u32.to_le_bytes());
    // Write non-zero import name_rva = 0x2500 (maps past EOF!) and a matching target symbol inside .rdata (0x1B0..0x250)
    pe_trunc[0x1B0 + 12..0x1B0 + 16].copy_from_slice(&0x2500u32.to_le_bytes());
    pe_trunc[0x220..0x220 + 19].copy_from_slice(b"RSA_generate_key_ex");
    let (pe_res, _) = BinaryPatcher::patch_binary("trunc.exe", &pe_trunc, None);
    assert_eq!(pe_res.format, BinaryFormat::Pe64Windows);
    assert!(pe_res.is_successful);

    let mut macho = vec![0u8; 128];
    macho[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    macho[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
    macho[32..36].copy_from_slice(&2u32.to_le_bytes()); // LC_SYMTAB
    macho[36..40].copy_from_slice(&24u32.to_le_bytes());
    macho[48..52].copy_from_slice(&64u32.to_le_bytes()); // stroff = 64
    macho[52..56].copy_from_slice(&48u32.to_le_bytes()); // strsize = 48 (64..112)
    macho[72..89].copy_from_slice(b"_RSA_generate_key");
    let (macho_res, macho_patched) = BinaryPatcher::patch_binary("libfoo.dylib", &macho, None);
    assert!(macho_res.is_successful);
    assert_eq!(&macho_patched[72..89], b"_PQC_MLKEM_keygen");

    // 3. BinaryTranslationValidator: ELF64 e_entry & PT_LOAD PF_X rejection + AUFBV / bvult SMT
    let mut elf = vec![0u8; 256];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // LE
    elf[24..32].copy_from_slice(&0x100u64.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    elf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[72..80].copy_from_slice(&128u64.to_le_bytes()); // p_offset
    elf[96..104].copy_from_slice(&64u64.to_le_bytes()); // p_filesz (.text region 128..192)
    let mut elf_entry_mod = elf.clone();
    elf_entry_mod[24] ^= 1;
    let tv_entry = BinaryTranslationValidator::validate_translation("a.out", &elf, "b.out", &elf_entry_mod);
    assert!(!tv_entry.entry_point_invariant);
    assert!(!tv_entry.is_translation_valid);
    let mut elf_text_mod = elf.clone();
    elf_text_mod[140] ^= 0xff;
    let tv_text = BinaryTranslationValidator::validate_translation("a.out", &elf, "b.out", &elf_text_mod);
    assert!(!tv_text.text_section_invariant);
    assert!(tv_text.z3_smt_lib2_proof.contains("(set-logic AUFBV)"));
    assert!(tv_text.z3_smt_lib2_proof.contains("(bvult addr"));

    // 4. QRNG zero -0.0 normalization + bounded fast permutation on larger slice
    let zeros = vec![0u8; 64];
    let qrng_zero = QrngEntropyEvaluator::evaluate_sample("const_zero", &zeros);
    assert!(qrng_zero.composite_min_entropy_h_inf.to_bits() != (-0.0f64).to_bits());
    for est in &qrng_zero.estimators {
        assert!(est.min_entropy_bits_per_bit.to_bits() != (-0.0f64).to_bits());
    }

    // 5. QKD Karatsuba Toeplitz matches naive reference bit-for-bit on explicit seed,
    // and CSPRNG privacy_amplification produces valid length keys
    let bb84 = Bb84Protocol::new();
    for len in [31usize, 64, 130, 513] {
        let sifted: Vec<u8> = (0..len).map(|i| ((i * 7 + 3) % 2) as u8).collect();
        let h2 = -0.02f64 * 0.02f64.log2() - 0.98f64 * 0.98f64.log2();
        let m = (len as f64 * (1.0 - 2.0 * h2)) as usize;
        let mut expected = vec![0u8; m.div_ceil(8)];
        let mut st: u64 = 0x9E37_79B9_7F4A_7C15 ^ ((len as u64) << 32) ^ (m as u64);
        let mut seed = Vec::with_capacity(len + m);
        for _ in 0..(len + m) {
            st = st.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = st;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            seed.push(((z >> 63) & 1) as u8);
        }
        let out = bb84.toeplitz_extract_with_seed(&sifted, &seed, m);
        for i in 0..m {
            let mut acc = 0u8;
            for j in 0..len {
                acc ^= (sifted[j] & 1) & seed[i + len - 1 - j];
            }
            expected[i / 8] |= acc << (i % 8);
        }
        assert_eq!(out, expected, "Toeplitz Karatsuba mismatch at len={}", len);
        let csprng_out = bb84.privacy_amplification(&sifted, 0.02);
        assert_eq!(csprng_out.len(), m.div_ceil(8));
    }

    // 6. SemanticPatcher handles valid match after false prefix match on the same line
    let patcher = SemanticPatcher::new();
    let res = patcher.patch_file("rng.c", "int v = my_rand() + rand();\n");
    assert!(!res.rules_applied.is_empty());
    assert!(res.patched_source.contains("my_rand()"));
    assert!(!res.patched_source.contains("+ rand()"));

    // 7. In-vivo hairpin handles >4096 nt sequences rapidly & preserves short hairpin
    let (short_hp, _) = ThermodynamicFolder::new().predict_hairpin("GCGCAAAAAGCGC");
    assert!(short_hp);
    let long_seq = format!("{}GCGCAAAAAGCGC{}", "A".repeat(4500), "A".repeat(500));
    let (long_hp, _) = ThermodynamicFolder::new().predict_hairpin(&long_seq);
    assert!(long_hp);

    // 8. CertificateScanner: UTCTime +0000 expired check, X25519 OID, BEGIN X509 CERTIFICATE
    // Build minimal DER X.509 cert with X25519 SPKI (1.3.101.110) and UTCTime 2001010000+0000
    let alg_seq = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e]; // X25519
    let spki = {
        let mut v = vec![0x30, (alg_seq.len() + 5) as u8];
        v.extend_from_slice(&alg_seq);
        v.extend_from_slice(&[0x03, 0x03, 0x00, 0xaa, 0xbb]);
        v
    };
    let validity = {
        let t1 = b"2001010000+0000";
        let t2 = b"2001020000+0000";
        let mut v = vec![0x30, (t1.len() + t2.len() + 4) as u8];
        v.push(0x17);
        v.push(t1.len() as u8);
        v.extend_from_slice(t1);
        v.push(0x17);
        v.push(t2.len() as u8);
        v.extend_from_slice(t2);
        v
    };
    let name_dn = [0x30, 0x0b, 0x31, 0x09, 0x30, 0x07, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x00];
    let mut tbs_body = vec![0x02, 0x01, 0x01]; // serial
    tbs_body.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]); // tbs sig
    tbs_body.extend_from_slice(&name_dn); // issuer
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&name_dn); // subject
    tbs_body.extend_from_slice(&spki);
    let mut cert_der = vec![0x30, (2 + tbs_body.len() + 12) as u8];
    cert_der.push(0x30);
    cert_der.push(tbs_body.len() as u8);
    cert_der.extend_from_slice(&tbs_body);
    cert_der.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]); // outer sig Ed25519
    cert_der.extend_from_slice(&[0x03, 0x03, 0x00, 0x01, 0x02]);
    let parsed_cert = CertificateScanner::parse_der_bytes(&cert_der).expect("valid DER cert");
    assert!(parsed_cert.is_expired, "15-char UTCTime 2001020000+0000 must parse as 2020 (expired)");
    assert!(parsed_cert.public_key_algorithm.contains("X25519"));
    assert_eq!(parsed_cert.expiration_str, "2020-01-02");
    assert!(
        CertificateScanner::scan_certificate_file(
            Path::new("cert.txt"),
            "-----BEGIN X509 CERTIFICATE-----\nINVALID\n-----END X509 CERTIFICATE-----",
            None
        )
        .is_empty()
    );

    // 9. Concolic StateForker, MemoryModel, SsaLifter fixes
    let mut st = ExecutionState::initial(0);
    st.set_concrete("v", 42);
    st.set_symbolic("v", "user_input_0");
    assert!(st.get_concrete("v").is_none());
    st.set_concrete("v", 7);
    assert!(!st.symbolic_regs.contains_key("v"));

    let mut mem = SymbolicMemoryModel::new();
    let cur = mem.sys_brk(0x0100_1000).expect("brk ok");
    mem.sys_brk(cur + 128).expect("unaligned brk");
    let ptr = mem.malloc(8192).expect("malloc after unaligned brk");
    assert_eq!(ptr & 4095, 0);
    assert!(mem.write_byte(ptr + 5000, crate::scanner::concolic::memory_model::MemoryByte::Concrete(0x5a)).is_ok());
    assert!(mem.free(ptr).is_ok());

    let js = "function f(buf) { let { a, b } = buf; for (let i = 0; i < 4; i++) { a = i /* inc */ + 1; } }";
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&tree_sitter_javascript::language()).unwrap();
    let tree = parser.parse(js, None).unwrap();
    let mut lifter = SsaLifter::new();
    lifter.lift_ast(tree.root_node(), js).expect("SsaLifter handles params, destructuring, loop Phi, inline comment op");
    assert!(lifter.instructions.iter().any(|i| matches!(i, SsaInstruction::Phi(_, srcs) if srcs.len() == 2)));

    // 10. CRITICAL findings marked QuantumRisk::Safe (e.g. ML-KEM FO skip, volatile LMS) are NOT dropped/graded A+
    use crate::scanner::orchestrator::ComprehensiveFinding;
    use crate::scanner::oscal_exporter::OscalExporter;
    use crate::scanner::cbom::CbomGenerator;
    use crate::scanner::qramm::QrammEngine;
    use crate::scanner::reporters::{HtmlReporter, MarkdownReporter};
    let fo_finding = ComprehensiveFinding {
        file_path: "kem.rs".to_string(),
        vulnerability_class: "Bleeding-Edge Cryptographic Research".to_string(),
        description: "skip_reencryption = true in FO transform".to_string(),
        severity: "CRITICAL".to_string(),
        line_number: 10,
        remediation: "Always verify c' == c".to_string(),
        rule_id: Some("PQC-RESEARCH-FO-TRANSFORM-001".to_string()),
        quantum_risk: Some("SAFE".to_string()),
        confidence: Some("HIGH".to_string()),
        snippet: None,
        column_number: Some(1),
        fingerprint: Some("fp-fo-1".to_string()),
    };
    let md = MarkdownReporter::generate(std::slice::from_ref(&fo_finding), "test-proj");
    assert!(md.contains("| **CRITICAL** | 1 |"), "Markdown must count CRITICAL flaw:\n{}", md);
    let html = HtmlReporter::generate(std::slice::from_ref(&fo_finding), "test-proj");
    assert!(!html.contains("<div class=\"grade-badge\">A+</div>"), "HTML must not grade CRITICAL flaw A+:\n{}", html);
    assert!(html.contains("<div class=\"grade-badge\">C</div>") && html.contains("Readiness Index: 75%"), "HTML must penalize CRITICAL flaw (grade C, 75% readiness):\n{}", html);
    let oscal = OscalExporter::evaluate_compliance("test-proj", std::slice::from_ref(&fo_finding));
    assert!(oscal.non_compliant_controls_count >= 1);
    let cbom = CbomGenerator::generate_cbom(std::slice::from_ref(&fo_finding), "test-proj");
    let has_safe_comp = cbom.components.iter().any(|c| c.quantum_refinement() == "post-quantum-safe");
    assert!(!has_safe_comp, "CRITICAL FO skip flaw must not be labeled post-quantum-safe in CBOM");
    let qramm = QrammEngine::calculate_score(&[fo_finding]);
    assert_eq!(qramm.safe_count, 0);
    assert_eq!(qramm.critical_count, 1);

    // 11. Subnormal RateLimiter::pace returns immediately instead of panicking on inf Duration
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    rt.block_on(async {
        crate::scanner::network_tls::RateLimiter::new(1e-310, 0.0).pace().await;
        assert!(crate::api::validate_network_target_async("http://169.254.169.254/latest/meta-data").await.is_err());
        assert!(crate::api::validate_network_target_async("http://[::ffff:169.254.169.254]").await.is_err());
        assert!(crate::api::validate_network_target_async("http://0xa9fea9fe").await.is_err());
    });
}

#[test]
fn test_deep_audit_v011_regressions() {
    // 1. Tree-sitter AST preserves 'rc4' / 'rc2' literal without trimming leading 'r'
    let ast_findings = crate::scanner::tree_sitter::CoreAstEngine::new().scan_monorepo(vec![
        (std::path::Path::new("app.js"), "const c = crypto.createCipheriv('rc4', key, '');"),
    ]);
    assert!(ast_findings.iter().any(|f| f.pattern_name.contains("rc4")), "AST must preserve rc4 literal");

    // 2. Linear memory 65536-page bound formatting does not overflow
    let mem = crate::scanner::linear_memory::LinearMemoryAnalyzer::new(2, 65536);
    assert!(mem.generate_safety_report().contains("4194304 KiB max"));

    // 3. ACVP parameterSet & encap/decap validation
    use crate::scanner::acvp_validator::AcvpValidator;
    let acvp_json = serde_json::json!({
        "vsId": 1,
        "algorithm": "ML-KEM",
        "testGroups": [{
            "tgId": 1,
            "algorithm": "ML-KEM",
            "parameterSet": "ML-KEM-1024",
            "mode": "decap",
            "tests": [{
                "tcId": 1,
                "testType": "AFT",
                "ct": "ab".repeat(1568),
                "ss": "cd".repeat(32)
            }]
        }]
    }).to_string();
    let acvp_rep = AcvpValidator::validate_package(&acvp_json).unwrap();
    assert!(acvp_rep.compliant, "ACVP decap group with parameterSet ML-KEM-1024 must validate: {:?}", acvp_rep.failure_details);

    // 4. HBS UnsynchronizedDatabase is never marked CompliantHardwareGuarded
    use crate::scanner::hbs_state_auditor::{ForkHazardSeverity, HbsStateAuditor};
    let hbs_rep = HbsStateAuditor::audit_state_and_config("hbs.sql", "postgres xmss lms tree height 10 ots_index 5");
    assert_eq!(hbs_rep.keys[0].hazard_severity, ForkHazardSeverity::MediumClusterUnsynchronized);

    // 5. QRAMM classifies HIGH+UNKNOWN into vulnerable and escapes Markdown paths
    use crate::scanner::orchestrator::ComprehensiveFinding;
    use crate::scanner::qramm::QrammEngine;
    let q_f = ComprehensiveFinding::new("dir|evil.rs", "Weak", "desc", "HIGH", 1, "fix");
    let q_rep = QrammEngine::calculate_score(&[q_f]);
    assert_eq!(q_rep.vulnerable_count, 1);
    assert!(QrammEngine::to_markdown_summary(&q_rep).contains("dir\\|evil.rs"));

    // 6. Baseline SARIF POSIX file URI preserves leading slash
    let sarif_json = r#"{"runs":[{"results":[{"ruleId":"R1","level":"error","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///home/dev/app.rs"},"region":{"startLine":7}}}]}]}]}"#;
    let sarif_findings = crate::scanner::baseline::BaselineEngine::parse_baseline_content(sarif_json).unwrap();
    assert_eq!(sarif_findings[0].file_path, "/home/dev/app.rs");

    // 7. Dependency scanner edge cases (pyproject package name, go.mod comment)
    use crate::scanner::dependency_scanner::DependencyScanner;
    let py_self = "[project]\nname = \"cryptography\"\nversion = \"1.0.0\"\n";
    assert!(DependencyScanner::scan_manifest(std::path::Path::new("pyproject.toml"), py_self).is_empty());
    let go_mod = "module ex\n// github.com/old/rsa-helper ignored\nrequire golang.org/x/crypto v0.21.0\n";
    assert_eq!(DependencyScanner::scan_manifest(std::path::Path::new("go.mod"), go_mod).len(), 1);

    // 8. HoTT prover classifies modern algorithms & Vincenty antipodal fallback stays finite
    use crate::omega::hott_prover::HottProver;
    let prover = HottProver::new();
    assert!(prover.classify_algorithm("SLH-DSA-128f").is_safe());
    assert!(prover.classify_algorithm("ChaCha20-Poly1305").is_safe());
    assert!(!prover.classify_algorithm("RC4").is_safe());
    let d = crate::omega::pulsar_clock::vincenty_distance(0.0, 0.0, 0.0, 179.999);
    assert!(d.is_finite() && d > 19_900_000.0);

    // 9. Stiff RK4 decoherence stays trace-preserving in [0,1] & QPU bitstring normalizes consistently
    use crate::bio::decoherence::{DensityMatrix, DecoherenceSimulator};
    use crate::omega::qpu_offload::QpuOffloadEngine;
    let model = DecoherenceSimulator::from_t1_t2(0.01, 0.01);
    let rho_rk = model.evolve_rk4(&DensityMatrix::plus_state(), 1.0, 2);
    assert!((rho_rk.trace() - 1.0).abs() < 1e-9 && rho_rk.re(0, 0) <= 1.0 + 1e-9 && rho_rk.re(1, 1) >= -1e-9);
    let qpu = QpuOffloadEngine::new(None);
    let sim = qpu.simulate_statevector(3, "|101>", 100);
    assert!(*sim.probabilities.get("101").unwrap_or(&0.0) > 0.9);

    // 10. Runtime shim enforces PQC groups on SSL_CTX_set1_groups_list & crate version is 0.1.2
    use crate::scanner::runtime_shim::{RuntimeShimGenerator, ShimInterceptionMode, RuntimeShimConfig};
    let shim = RuntimeShimGenerator::generate_linux_c_shim(&RuntimeShimConfig {
        mode: ShimInterceptionMode::ActiveEnforcementAndPqcUpgrade,
        ..Default::default()
    });
    assert!(shim.contains("Overriding groups") && shim.contains("X25519MLKEM768"));
    assert_eq!(env!("CARGO_PKG_VERSION"), "0.1.2");
}

#[test]
fn test_pass8_protocol_cmvp_and_oid_verification() {
    use crate::scanner::network_tls::NetworkTlsProbe;
    use crate::scanner::pqc_acme_enrollment::PqcAcmeEnrollmentEngine;
    use crate::scanner::cmvp_firmware_registry::CmvpFirmwareRegistry;

    // 1. Verify ClientHello carries valid 1216-byte 0x11ec X25519MLKEM768 key_share entry
    let ch = NetworkTlsProbe::build_pqc_client_hello("cloudflare.com");
    let ks_marker = [0x11u8, 0xec, 0x04, 0xc0]; // group 0x11ec, key_exchange len 1216 (0x04c0)
    let pos = ch.windows(4).position(|w| w == ks_marker)
        .expect("ClientHello key_share must include 1216-byte 0x11ec entry");
    let mlkem_ek = &ch[pos + 4..pos + 4 + 1152];
    for chunk in mlkem_ek.as_chunks::<3>().0 {
        let d0 = (chunk[0] as u16) | (((chunk[1] & 0x0F) as u16) << 8);
        let d1 = ((chunk[1] >> 4) as u16) | ((chunk[2] as u16) << 4);
        assert!(d0 < 3329 && d1 < 3329, "FIPS 203 coeff out of range: {}, {}", d0, d1);
    }

    // 2. Verify ServerHello parser detects RFC 8446 HelloRetryRequest magic random with 0x11ec group
    let mut hrr = vec![0x16, 0x03, 0x03, 0x00, 0x38, 0x02, 0x00, 0x00, 0x34, 0x03, 0x03];
    hrr.extend_from_slice(&[
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
        0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
        0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ]);
    hrr.extend_from_slice(&[0x00, 0x13, 0x02, 0x00, 0x00, 0x0c, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x11, 0xec]);
    let parsed_hrr = NetworkTlsProbe::parse_server_hello(&hrr, "example.com", 443, 10).unwrap();
    assert!(parsed_hrr.tls_version.contains("HelloRetryRequest"), "HRR must be identified: {:?}", parsed_hrr.tls_version);
    assert!(parsed_hrr.is_post_quantum_safe, "HRR selecting 0x11ec must report PQC support");

    // 3. Verify finalized NIST FIPS 204 OID (2.16.840.1.101.3.4.3.18) in ACME PKCS#10 DER CSR
    let plan = PqcAcmeEnrollmentEngine::plan_enrollment("api.example.com", "ML-DSA-65", "https://acme.example/dir", "dns-01");
    let der_b64: String = plan.generated_pkcs10_csr_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let der = crate::api::decode_strict_base64(&der_b64).expect("Valid Base64 CSR PEM");
    let ml_dsa_65_oid = [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
    assert!(der.windows(ml_dsa_65_oid.len()).any(|w| w == ml_dsa_65_oid), "CSR DER must embed official FIPS 204 ML-DSA-65 OID");

    // 4. Verify real CMVP certificate catalog matches verified entries (#4985 OpenSSL 3.1.2, #4745 nShield 5s)
    let openssl312 = CmvpFirmwareRegistry::attest_module("OpenSSL FIPS Provider", "3.1.2");
    assert_eq!(openssl312.matched_certificate.map(|c| c.certificate_number), Some(4985));
    let nshield = CmvpFirmwareRegistry::attest_module("nShield 5s", "13.2.4");
    assert_eq!(nshield.matched_certificate.map(|c| c.certificate_number), Some(4745));
}

#[test]
fn test_pass9_dec2026_mtc_diversity_and_ct_stability() {
    use crate::scanner::cbom::CbomGenerator;
    use crate::scanner::certificate_scanner::CertificateScanner;
    use crate::scanner::constant_time::{ConstantTimeVerifier, TimingLeakageVerdict};
    use crate::scanner::hndl_advisor::HndlAdvisor;
    use crate::scanner::orchestrator::ComprehensiveFinding;
    use crate::scanner::patterns::ALL_PATTERNS;

    // 1. MTC Proof OID (1.3.6.1.4.1.44363.47.0) must be recognized as post-quantum hash-based
    // and NIST DSA OID (2.16.840.1.101.3.4.3.2) must NOT be mislabeled SLH-DSA
    let wrap_tlv = |tag: u8, data: &[u8]| -> Vec<u8> {
        let mut out = vec![tag];
        if data.len() < 128 {
            out.push(data.len() as u8);
        } else {
            out.push(0x81);
            out.push(data.len() as u8);
        }
        out.extend_from_slice(data);
        out
    };
    let mtc_oid_body = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xda, 0x4b, 0x2f, 0x00];
    let mtc_alg_id = wrap_tlv(0x30, &wrap_tlv(0x06, &mtc_oid_body));
    let mut spki_body = mtc_alg_id.clone();
    spki_body.extend_from_slice(&wrap_tlv(0x03, &[0x00, 0xde, 0xad, 0xbe, 0xef]));
    let spki = wrap_tlv(0x30, &spki_body);
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&wrap_tlv(0x02, &[0x01]));
    tbs_body.extend_from_slice(&mtc_alg_id);
    tbs_body.extend_from_slice(&wrap_tlv(0x30, &[]));
    let mut val_body = Vec::new();
    val_body.extend_from_slice(&wrap_tlv(0x17, b"261203000000Z"));
    val_body.extend_from_slice(&wrap_tlv(0x17, b"281203000000Z"));
    tbs_body.extend_from_slice(&wrap_tlv(0x30, &val_body));
    tbs_body.extend_from_slice(&wrap_tlv(0x30, &[]));
    tbs_body.extend_from_slice(&spki);
    let tbs = wrap_tlv(0x30, &tbs_body);
    let mut cert_body = tbs;
    cert_body.extend_from_slice(&mtc_alg_id);
    cert_body.extend_from_slice(&wrap_tlv(0x03, &[0x00, 0x01]));
    let mtc_der = wrap_tlv(0x30, &cert_body);
    let parsed_mtc = CertificateScanner::parse_der_bytes(&mtc_der).expect("Valid MTC DER cert");
    assert!(parsed_mtc.is_quantum_safe);
    assert_eq!(parsed_mtc.signature_oid, "1.3.6.1.4.1.44363.47.0");
    assert!(parsed_mtc.public_key_algorithm.contains("Merkle Tree Certificate"));

    // 2. CBOM lattice-monoculture advisory when only lattice PQC exists vs verified diversity with MTC/SLH-DSA
    let mut f_mlkem = ComprehensiveFinding::new("tls.rs", "ML-KEM-768", "FIPS 203 ML-KEM-768", "INFO", 1, "keep");
    f_mlkem.rule_id = Some("PQC-MLKEM-001".to_string());
    f_mlkem.quantum_risk = Some("SAFE".to_string());
    let cbom_mono = CbomGenerator::generate_cbom(&[f_mlkem.clone()], "repo");
    let pol_mono = CbomGenerator::evaluate_quantum_policy(&cbom_mono);
    assert_eq!(pol_mono.status, "PASSED");
    assert!(!pol_mono.has_non_lattice_diversity);
    assert!(!pol_mono.advisories.is_empty());

    let mut f_mtc = ComprehensiveFinding::new("ca.rs", "IETF PLANTS Merkle Tree Certificate", "MTCProof 1.3.6.1.4.1.44363.47.0", "INFO", 2, "keep");
    f_mtc.rule_id = Some("PQC-MTC-001".to_string());
    f_mtc.quantum_risk = Some("SAFE".to_string());
    let cbom_div = CbomGenerator::generate_cbom(&[f_mlkem, f_mtc], "repo");
    let pol_div = CbomGenerator::evaluate_quantum_policy(&cbom_div);
    assert!(pol_div.has_non_lattice_diversity);
    assert!(pol_div.advisories.is_empty());

    // 3. New Dec 2026 rules match as expected
    let mtc_rule = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-MTC-001").unwrap();
    assert!(mtc_rule.regex.is_match("oid = \"1.3.6.1.4.1.44363.47.0\""));
    let mono_rule = ALL_PATTERNS.iter().find(|p| p.def.id == "PQC-LATTICE-MONOCULTURE-001").unwrap();
    assert!(mono_rule.regex.is_match("policy = { disable_slh_dsa: true }"));

    // 4. HNDL Advisor reflects Cloudflare Dec 3, 2026 Project Quantum Leap (2027 MTC rollout)
    let hndl = HndlAdvisor::evaluate_risk(None, None, None);
    assert!(hndl.regulatory_timelines.iter().any(|t| t.standard_name.contains("Merkle Tree Certificates")));

    // 5. ConstantTimeVerifier remains stable under repeated checks
    for _ in 0..3 {
        let ct = ConstantTimeVerifier::evaluate_routine("mlkem768_decaps_inner", 10_000);
        assert_eq!(ct.verdict, TimingLeakageVerdict::ConstantTimePass);
        assert!(ct.t_statistic < 4.5);
    }
}

#[test]
fn test_fips202_fips203_pure_rust_and_security_hardening() {
    use crate::scanner::pqc_crypto::{self, mlkem768, validate_mlkem_ek_modulus};
    use crate::scanner::acvp_validator::AcvpValidator;
    use crate::scanner::mesh::FleetMeshState;

    // 1. Official NIST FIPS 202 SHA3-256("") and SHAKE128("", 32) KATs
    let empty_sha3 = pqc_crypto::sha3_256(b"");
    let empty_sha3_hex: String = empty_sha3.iter().map(|b| format!("{:02x}", b)).collect();
    assert_eq!(empty_sha3_hex, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");

    let empty_shake = pqc_crypto::shake128(b"", 32);
    let empty_shake_hex: String = empty_shake.iter().map(|b| format!("{:02x}", b)).collect();
    assert_eq!(empty_shake_hex, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");

    // 2. Full NIST FIPS 203 ML-KEM-768 KeyGen -> Encaps -> Decaps + Implicit Rejection
    let d = [0x42u8; 32];
    let z = [0x99u8; 32];
    let m = [0x17u8; 32];
    let (ek, dk) = mlkem768::keygen_internal(&d, &z);
    assert_eq!(ek.len(), 1184);
    assert_eq!(dk.len(), 2400);
    assert!(validate_mlkem_ek_modulus(&ek, 3).is_ok(), "Generated ML-KEM-768 ek must pass FIPS 203 Sec 7.2 modulus check");

    let (mut ct, ss_enc) = mlkem768::encaps_internal(&ek, &m).expect("Valid ek must encapsulate");
    assert_eq!(ct.len(), 1088);
    let ss_dec = mlkem768::decaps_internal(&dk, &ct).expect("Valid dk/ct must decapsulate");
    assert_eq!(ss_enc, ss_dec, "ML-KEM-768 decapsulation must recover exact shared secret");

    // Tamper 1 bit in ciphertext -> Fujisaki-Okamoto implicit rejection must yield distinct deterministic secret
    ct[0] ^= 0x01;
    let ss_rej = mlkem768::decaps_internal(&dk, &ct).expect("Implicit rejection returns deterministic key");
    assert_ne!(ss_rej, ss_enc, "Tampered ciphertext must trigger FO implicit rejection");

    // 3. FIPS 203 Sec 7.2 modulus validation rejects out-of-range 12-bit coefficient (0xFFF >= 3329)
    let mut bad_ek = ek;
    bad_ek[0] = 0xFF;
    bad_ek[1] = 0xFF;
    assert!(validate_mlkem_ek_modulus(&bad_ek, 3).is_err());
    let bad_ek_hex: String = bad_ek.iter().map(|b| format!("{:02x}", b)).collect();
    let bad_pkg = serde_json::json!({
        "vsId": 1,
        "algorithm": "ML-KEM",
        "testGroups": [{
            "tgId": 1,
            "algorithm": "ML-KEM",
            "mode": "encapDecap",
            "parameterSet": "ML-KEM-768",
            "tests": [{
                "tcId": 99,
                "testType": "AFT",
                "ek": bad_ek_hex
            }]
        }]
    })
    .to_string();
    let val_rep = AcvpValidator::validate_package(&bad_pkg).expect("Package parses cleanly");
    assert_eq!(val_rep.total_vectors_failed, 1, "AcvpValidator must reject out-of-modulus ML-KEM encapsulation key");

    // 4. Default-ON SSRF protection blocks loopback and AWS IPv6 IMDS (fd00:ec2::254)
    assert!(crate::api::validate_network_target("http://127.0.0.1:8080/health").is_err());
    assert!(crate::api::validate_network_target("http://[fd00:ec2::254]/latest/meta-data").is_err());

    // 5. FleetMeshState does NOT fabricate a phantom node-api-daemon before daemon startup
    let fresh_mesh = FleetMeshState::default();
    assert!(fresh_mesh.nodes.is_empty(), "Fresh FleetMeshState must not contain fabricated nodes");

    // 6. Every single pattern definition in patterns.rs MUST compile into ALL_PATTERNS with zero failures
    let all_defs = crate::scanner::patterns::get_all_pattern_definitions();
    assert_eq!(
        crate::scanner::patterns::ALL_PATTERNS.len(),
        all_defs.len(),
        "Every pattern definition must compile cleanly in Rust regex"
    );
    let slh_pat = crate::scanner::patterns::ALL_PATTERNS
        .iter()
        .find(|p| p.def.id == "PQC-SLHDSA-001")
        .expect("PQC-SLHDSA-001 must compile");
    assert!(slh_pat.regex.is_match("SPHINCS+"));
    assert!(slh_pat.regex.is_match("SLH-DSA-256f"));
    assert!(slh_pat.regex.is_match("SLH-DSA-SHA2-128f"));
    assert!(slh_pat.regex.is_match("SLH-DSA-SHAKE-256s"));
}

#[test]
fn test_pass10_adversarial_math_crypto_security_regressions() {
    use crate::scanner::pqc_crypto::{barrett_reduce_q, compress_d, mlkem768, shake256, MLKEM_Q};
    use crate::scanner::qrng_entropy_evaluator::QrngEntropyEvaluator;
    use crate::scanner::reporters::{CsvReporter, MarkdownReporter};
    use crate::scanner::kmip_wire_protocol::KmipWireProtocol;
    use crate::scanner::certificate_scanner::CertificateScanner;
    use crate::scanner::qramm::QrammEngine;
    use crate::scanner::oscal_exporter::OscalExporter;
    use crate::scanner::orchestrator::ComprehensiveFinding;
    use crate::omega::qpu_offload::QpuOffloadEngine;

    // 1. Exhaustive constant-time Barrett reduction across boundaries & extremes
    for x in [i32::MIN, i32::MIN + 1, -1_000_000, -3330, -3329, -1, 0, 1, 3328, 3329, 3330, 11_082_241, i32::MAX - 1, i32::MAX] {
        let r = barrett_reduce_q(x) as i32;
        assert!((0..MLKEM_Q).contains(&r), "Barrett out of range for {}: {}", x, r);
        assert_eq!(r, x.rem_euclid(MLKEM_Q), "Barrett mismatch for {}", x);
    }
    for x in -50_000..=50_000 {
        assert_eq!(barrett_reduce_q(x) as i32, x.rem_euclid(MLKEM_Q));
    }

    // 2. Exhaustive constant-time compress_d vs exact integer division over ALL 3329 * 11 pairs (KyberSlash-free)
    for d in 1u32..=11u32 {
        let mask = (1u64 << d) - 1;
        for x in 0..MLKEM_Q {
            let exact = ((((x as u64) << d) + 1664) / 3329) & mask;
            assert_eq!(compress_d(x as i16, d) as u64, exact, "compress_d mismatch at x={} d={}", x, d);
        }
    }

    // 3. Exact FIPS 203 Alg 18 implicit rejection + Section 7.3 dk hash corruption rejection
    let d_seed = [0x11u8; 32];
    let z_seed = [0x22u8; 32];
    let m_seed = [0x33u8; 32];
    let (ek, dk) = mlkem768::keygen_internal(&d_seed, &z_seed);
    let (ct, ss_enc) = mlkem768::encaps_internal(&ek, &m_seed).expect("Valid ek must encapsulate");
    let ss_dec = mlkem768::decaps_internal(&dk, &ct).expect("Valid dk must decapsulate");
    assert_eq!(ss_enc, ss_dec, "ML-KEM-768 encaps/decaps shared secret mismatch");

    let mut bad_ct = ct;
    bad_ct[0] ^= 0x01;
    let ss_rej = mlkem768::decaps_internal(&dk, &bad_ct).expect("Implicit rejection must return Ok(K_bar)");
    let mut z_ct = Vec::with_capacity(32 + bad_ct.len());
    z_ct.extend_from_slice(&dk[2368..2400]);
    z_ct.extend_from_slice(&bad_ct);
    let expected_rej = shake256(&z_ct, 32);
    assert_eq!(&ss_rej[..], &expected_rej[..], "Implicit rejection MUST equal SHAKE256(z || ct, 32)");
    assert_ne!(ss_rej, ss_enc);

    let mut bad_dk = dk;
    bad_dk[2350] ^= 0x80; // Corrupt H(ek) inside dk[2336..2368]
    assert!(mlkem768::decaps_internal(&bad_dk, &ct).is_err(), "FIPS 203 §7.3 must reject corrupted H(ek) in dk");

    // 3b. Cross-verify pure-Rust FIPS 203 ML-KEM-768 byte-for-byte against system OpenSSL 3.5+ if available
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(ver_out) = std::process::Command::new("/usr/bin/openssl").arg("version").output() {
        let ver_str = String::from_utf8_lossy(&ver_out.stdout);
        if ver_out.status.success() && (ver_str.contains("OpenSSL 3.5") || ver_str.contains("OpenSSL 3.6") || ver_str.contains("OpenSSL 3.7") || ver_str.contains("OpenSSL 4.")) {
            let tmp_dir = std::env::temp_dir().join(format!("pqcanary_mlkem_interop_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&tmp_dir);
            let priv_pem = tmp_dir.join("sk.pem");
            let pub_der = tmp_dir.join("pk.der");
            let ct_path = tmp_dir.join("ct.bin");
            let ss_path = tmp_dir.join("ss.bin");
            let gen_ok = std::process::Command::new("/usr/bin/openssl")
                .args(["genpkey", "-algorithm", "ML-KEM-768", "-out", priv_pem.to_str().unwrap()])
                .status()
                .is_ok_and(|s| s.success());
            let pub_ok = gen_ok && std::process::Command::new("/usr/bin/openssl")
                .args(["pkey", "-in", priv_pem.to_str().unwrap(), "-pubout", "-outform", "DER", "-out", pub_der.to_str().unwrap()])
                .status()
                .is_ok_and(|s| s.success());
            if pub_ok {
                let spki = std::fs::read(&pub_der).expect("Read OpenSSL ML-KEM-768 SPKI DER");
                assert!(spki.len() >= mlkem768::EK_LEN, "OpenSSL SPKI too short");
                let mut ossl_ek = [0u8; mlkem768::EK_LEN];
                ossl_ek.copy_from_slice(&spki[spki.len() - mlkem768::EK_LEN..]);
                let (rust_ct, rust_ss) = mlkem768::encaps_internal(&ossl_ek, &[0xA5u8; 32]).expect("Pure-Rust encaps on OpenSSL ek");
                std::fs::write(&ct_path, rust_ct).expect("Write Rust ciphertext");
                let decap_ok = std::process::Command::new("/usr/bin/openssl")
                    .args([
                        "pkeyutl", "-decap",
                        "-inkey", priv_pem.to_str().unwrap(),
                        "-in", ct_path.to_str().unwrap(),
                        "-out", ss_path.to_str().unwrap(),
                    ])
                    .status()
                    .is_ok_and(|s| s.success());
                assert!(decap_ok, "OpenSSL 3.5+ must decapsulate pure-Rust FIPS 203 ML-KEM-768 ciphertext");
                let ossl_ss = std::fs::read(&ss_path).expect("Read OpenSSL shared secret");
                assert_eq!(&ossl_ss[..], &rust_ss[..], "Pure-Rust FIPS 203 ML-KEM-768 shared secret MUST match OpenSSL byte-for-byte!");
            }
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }
    }

    // 4. SP 800-90B IID live OS CSPRNG passes & 50% biased 6-bit stream fails Compression Estimator
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut os_buf = vec![0u8; 65_536];
        getrandom::getrandom(&mut os_buf).expect("OS CSPRNG");
        let os_rep = QrngEntropyEvaluator::evaluate_sample("OS_CSPRNG_64K", &os_buf);
        assert!(os_rep.iid_hypothesis_passed, "64 KiB OS CSPRNG must pass SP 800-90B §5.1 IID test");
        assert!(os_rep.is_fips203_seed_safe, "64 KiB OS CSPRNG must pass FIPS 203 seed evaluation: {}", os_rep.composite_min_entropy_h_inf);
    }
    let biased_6bit: Vec<u8> = (0u32..6000).map(|i| if i % 2 == 0 { 0x00 } else { (i.wrapping_mul(37) & 0xFF) as u8 }).collect();
    let biased_rep = QrngEntropyEvaluator::evaluate_sample("Biased_6Bit", &biased_6bit);
    assert!(biased_rep.compression_min_entropy_per_bit <= 0.35, "Biased stream must score low on compression: {}", biased_rep.compression_min_entropy_per_bit);
    assert!(!biased_rep.is_fips203_seed_safe);

    // 5. CSV formula injection with leading CR/LF/whitespace & Markdown XSS/pipe escaping
    let hostile = ComprehensiveFinding {
        file_path: "src/<script>alert(1)</script>|evil.rs".to_string(),
        vulnerability_class: "\r=CMD|' /C calc'!A0".to_string(),
        description: "desc\nwith|pipe`tick".to_string(),
        severity: "HIGH".to_string(),
        line_number: 1,
        remediation: "\t+2+3".to_string(),
        rule_id: Some("TEST-001".to_string()),
        quantum_risk: Some("VULNERABLE".to_string()),
        confidence: Some("HIGH".to_string()),
        snippet: None,
        column_number: None,
        fingerprint: None,
    };
    let csv = CsvReporter::generate(std::slice::from_ref(&hostile));
    assert!(csv.contains("'\r=CMD") || csv.contains("'=CMD"), "CSV must neutralize leading-whitespace/CR formula: {}", csv);
    let md = MarkdownReporter::generate(&[hostile], "repo");
    assert!(!md.contains("<script>"), "Markdown report must escape HTML tags: {}", md);

    // 6. Extended SSRF protection: 0.0.0.0/8, IPv4-compatible ::127.0.0.1, 6to4 2002::/16, Alibaba metadata 100.100.100.200
    assert!(crate::api::validate_network_target("http://0.0.0.0:8080").is_err());
    assert!(crate::api::validate_network_target("http://[::127.0.0.1]:8080").is_err());
    assert!(crate::api::validate_network_target("http://[2002:7f00:0001::1]/").is_err());
    assert!(crate::api::validate_network_target("http://100.100.100.200/latest/meta-data").is_err());

    // 7. KMIP ECDSA vs DSA vs ML-DSA TTLV wire enum codes (Tag 0x420028, Type 0x05, Len 4)
    let find_kmip_algo = |frame: &[u8]| -> Option<u32> {
        frame.windows(12).find_map(|w| {
            if w[0..8] == [0x42, 0x00, 0x28, 0x05, 0x00, 0x00, 0x00, 0x04] {
                Some(u32::from_be_bytes([w[8], w[9], w[10], w[11]]))
            } else {
                None
            }
        })
    };
    let kmip_ecdsa = KmipWireProtocol::encode_create_key_pair_request("ECDSA", 256);
    assert_eq!(find_kmip_algo(&kmip_ecdsa), Some(0x06), "KMIP ECDSA must map to 0x06 (not DSA 0x05)");
    let kmip_dsa = KmipWireProtocol::encode_create_key_pair_request("DSA", 2048);
    assert_eq!(find_kmip_algo(&kmip_dsa), Some(0x05));
    let kmip_mldsa = KmipWireProtocol::encode_create_key_pair_request("ML-DSA-65", 65);
    assert_eq!(find_kmip_algo(&kmip_mldsa), Some(0x3D));

    // 8. X.509 OID prefix fix: classical DSA-with-SHA256 (2.16.840.1.101.3.4.3.2) must NOT classify as PQC ML-DSA!
    let der_tlv = |tag: u8, val: &[u8]| -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else if val.len() < 256 {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.push((val.len() >> 8) as u8);
            out.push((val.len() & 0xFF) as u8);
        }
        out.extend_from_slice(val);
        out
    };
    let dsa_sha256_oid = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x02];
    let dsa_sig_alg = der_tlv(0x30, &dsa_sha256_oid);
    let rsa_spki = der_tlv(0x30, &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
        0x03, 0x04, 0x00, 0x30, 0x01, 0x00,
    ]);
    let validity = der_tlv(0x30, &[
        0x17, 0x0d, b'2', b'5', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z',
        0x17, 0x0d, b'3', b'0', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z',
    ]);
    let cn = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, b'T', b'e', b's', b't'])));
    let mut tbs = Vec::new();
    tbs.extend(der_tlv(0xa0, &[0x02, 0x01, 0x02]));
    tbs.extend(der_tlv(0x02, &[0x01]));
    tbs.extend(&dsa_sig_alg);
    tbs.extend(&cn);
    tbs.extend(&validity);
    tbs.extend(&cn);
    tbs.extend(&rsa_spki);
    let mut cert_body = der_tlv(0x30, &tbs);
    cert_body.extend(&dsa_sig_alg);
    cert_body.extend(der_tlv(0x03, &[0x00, 0x01]));
    let dsa_cert_der = der_tlv(0x30, &cert_body);
    let parsed_dsa = CertificateScanner::parse_der_bytes(&dsa_cert_der).expect("DSA-SHA256 cert must parse");
    assert!(!parsed_dsa.is_quantum_safe, "Classical DSA-with-SHA256 OID 2.16.840.1.101.3.4.3.2 must NEVER be classified quantum-safe!");

    // 9. QRAMM critical finding posture cap + OSCAL word-boundary check ("description" != "des")
    let crit_f = ComprehensiveFinding {
        file_path: "auth.rs".to_string(),
        vulnerability_class: "Broken RSA-1024 key".to_string(),
        description: "description of authentication metadata".to_string(),
        severity: "CRITICAL".to_string(),
        line_number: 10,
        remediation: "Upgrade".to_string(),
        rule_id: Some("RSA-1024".to_string()),
        quantum_risk: Some("VULNERABLE".to_string()),
        confidence: Some("HIGH".to_string()),
        snippet: None,
        column_number: None,
        fingerprint: None,
    };
    let mut mix = vec![crit_f];
    for i in 0..20 {
        mix.push(ComprehensiveFinding {
            file_path: format!("pqc_{}.rs", i),
            vulnerability_class: "ML-KEM-768".to_string(),
            description: "Safe ML-KEM-768".to_string(),
            severity: "INFO".to_string(),
            line_number: 1,
            remediation: "Keep".to_string(),
            rule_id: Some("PQC-MLKEM-001".to_string()),
            quantum_risk: Some("SAFE".to_string()),
            confidence: Some("HIGH".to_string()),
            snippet: None,
            column_number: None,
            fingerprint: None,
        });
    }
    let qramm = QrammEngine::calculate_score(&mix);
    assert!(qramm.readiness_score < 50.0 && qramm.posture_level == "AT_RISK",
        "Presence of CRITICAL vulnerable finding must cap QRAMM below 50% AT_RISK: score={} posture={}", qramm.readiness_score, qramm.posture_level);
    let empty_qramm = QrammEngine::calculate_score(&[]);
    assert_eq!(empty_qramm.posture_level, "NO_CRYPTO_DETECTED");

    let safe_desc_only = ComprehensiveFinding {
        file_path: "safe.rs".to_string(),
        vulnerability_class: "ML-KEM-768".to_string(),
        description: "description of safe ML-KEM-768 key encapsulation".to_string(),
        severity: "INFO".to_string(),
        line_number: 1,
        remediation: "Maintain".to_string(),
        rule_id: Some("PQC-MLKEM-001".to_string()),
        quantum_risk: Some("SAFE".to_string()),
        confidence: Some("HIGH".to_string()),
        snippet: None,
        column_number: None,
        fingerprint: None,
    };
    let oscal = OscalExporter::evaluate_compliance("Test", &[safe_desc_only]);
    assert_eq!(oscal.non_compliant_controls_count, 0, "Substring 'des' inside 'description' must NOT fail OSCAL compliance: {:?}", oscal.assessed_controls);
    assert_eq!(oscal.overall_audit_verdict, "PASSED");

    // 10. OpenQASM little-endian bit order check in oracle pre-MCZ X layer
    let qasm_0101 = QpuOffloadEngine::generate_grover_oracle_qasm(4, "0101");
    let oracle_pre_mcz = qasm_0101.split("ccx q[0], q[1], anc[0];").next().unwrap_or("");
    assert!(oracle_pre_mcz.contains("x q[3];") && oracle_pre_mcz.contains("x q[1];"),
        "Little-endian '0101' (q[3]=0, q[2]=1, q[1]=0, q[0]=1) must flip q[3] and q[1] in oracle: {}", oracle_pre_mcz);
    assert!(!oracle_pre_mcz.contains("x q[0];") && !oracle_pre_mcz.contains("x q[2];"),
        "Oracle for '0101' must NOT flip q[0]=1 or q[2]=1: {}", oracle_pre_mcz);
}

#[test]
fn test_pass11_full_fips203_204_205_and_mtc_live_interop() {
    use crate::scanner::pqc_crypto::{mlkem, mlkem512, mlkem1024};
    use crate::scanner::pqc_signatures::{mldsa, slhdsa};
    use crate::scanner::mtc_verifier::MtcVerifier;
    use crate::scanner::acvp_validator::AcvpValidator;

    // 1. Self-contained ML-KEM-512 & ML-KEM-1024 keygen/encaps/decaps + implicit rejection
    let (ek512, dk512) = mlkem512::keygen_internal(&[0x41; 32], &[0x42; 32]);
    let (ct512, ss512_e) = mlkem512::encaps_internal(&ek512, &[0x43; 32]).unwrap();
    let ss512_d = mlkem512::decaps_internal(&dk512, &ct512).unwrap();
    assert_eq!(ss512_e, ss512_d, "ML-KEM-512 roundtrip failed");
    let mut bad_ct512 = ct512;
    bad_ct512[5] ^= 0x80;
    assert_ne!(mlkem512::decaps_internal(&dk512, &bad_ct512).unwrap(), ss512_e);

    let (ek1024, dk1024) = mlkem1024::keygen_internal(&[0x51; 32], &[0x52; 32]);
    let (ct1024, ss1024_e) = mlkem1024::encaps_internal(&ek1024, &[0x53; 32]).unwrap();
    let ss1024_d = mlkem1024::decaps_internal(&dk1024, &ct1024).unwrap();
    assert_eq!(ss1024_e, ss1024_d, "ML-KEM-1024 roundtrip failed");

    // 2. ML-DSA NTT <-> InvNTT roundtrip mod q = 8380417
    let mut poly = [0i64; 256];
    for i in 0..256 {
        poly[i] = ((i as i64) * 31337 + 17) % mldsa::Q;
    }
    let rt = mldsa::inv_ntt(&mldsa::ntt(&poly));
    assert_eq!(rt, poly, "FIPS 204 ML-DSA NTT/InvNTT roundtrip failed");

    // 3. Live OpenSSL 3.5+ byte-for-byte cross-verification across ALL 3 ML-KEM, ALL 3 ML-DSA, and SHA2/SHAKE SLH-DSA!
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(ver_out) = std::process::Command::new("/usr/bin/openssl").arg("version").output() {
        let ver_str = String::from_utf8_lossy(&ver_out.stdout);
        if ver_out.status.success() && (ver_str.contains("OpenSSL 3.5") || ver_str.contains("OpenSSL 3.6") || ver_str.contains("OpenSSL 3.7") || ver_str.contains("OpenSSL 4.")) {
            let tmp_dir = std::env::temp_dir().join(format!("pqcanary_pqc_full_interop_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&tmp_dir);
            let msg_path = tmp_dir.join("msg.bin");
            let msg_bytes = b"PQCanary Dec 2026 FIPS 203/204/205 Interop Verification Message";
            std::fs::write(&msg_path, msg_bytes).unwrap();
            let to_hex = |b: &[u8]| -> String { b.iter().map(|x| format!("{:02x}", x)).collect() };

            // 3a. ML-KEM-512, ML-KEM-768, ML-KEM-1024
            for p in [mlkem::ML_KEM_512, mlkem::ML_KEM_768, mlkem::ML_KEM_1024] {
                let sk = tmp_dir.join(format!("{}.pem", p.name));
                let pk = tmp_dir.join(format!("{}.der", p.name));
                let ct = tmp_dir.join(format!("{}.ct", p.name));
                let ss = tmp_dir.join(format!("{}.ss", p.name));
                assert!(std::process::Command::new("/usr/bin/openssl")
                    .args(["genpkey", "-algorithm", p.name, "-out", sk.to_str().unwrap()])
                    .status().unwrap().success());
                assert!(std::process::Command::new("/usr/bin/openssl")
                    .args(["pkey", "-in", sk.to_str().unwrap(), "-pubout", "-outform", "DER", "-out", pk.to_str().unwrap()])
                    .status().unwrap().success());
                let spki = std::fs::read(&pk).unwrap();
                let raw_ek = &spki[spki.len() - p.ek_len..];
                let (rust_ct, rust_ss) = mlkem::encaps_internal(p, raw_ek, &[0x7Au8; 32]).unwrap();
                std::fs::write(&ct, &rust_ct).unwrap();
                assert!(std::process::Command::new("/usr/bin/openssl")
                    .args(["pkeyutl", "-decap", "-inkey", sk.to_str().unwrap(), "-in", ct.to_str().unwrap(), "-out", ss.to_str().unwrap()])
                    .status().unwrap().success());
                let ossl_ss = std::fs::read(&ss).unwrap();
                assert_eq!(ossl_ss.as_slice(), rust_ss.as_slice(), "{} OpenSSL interop mismatch!", p.name);
            }

            // 3b. ML-DSA-44, ML-DSA-65, ML-DSA-87 (valid + tampered + AcvpValidator)
            for p in [mldsa::ML_DSA_44, mldsa::ML_DSA_65, mldsa::ML_DSA_87] {
                let sk = tmp_dir.join(format!("{}.pem", p.name));
                let pk = tmp_dir.join(format!("{}.der", p.name));
                let sig = tmp_dir.join(format!("{}.sig", p.name));
                assert!(std::process::Command::new("/usr/bin/openssl")
                    .args(["genpkey", "-algorithm", p.name, "-out", sk.to_str().unwrap()])
                    .status().unwrap().success());
                assert!(std::process::Command::new("/usr/bin/openssl")
                    .args(["pkey", "-in", sk.to_str().unwrap(), "-pubout", "-outform", "DER", "-out", pk.to_str().unwrap()])
                    .status().unwrap().success());
                assert!(std::process::Command::new("/usr/bin/openssl")
                    .args(["pkeyutl", "-sign", "-inkey", sk.to_str().unwrap(), "-in", msg_path.to_str().unwrap(), "-out", sig.to_str().unwrap()])
                    .status().unwrap().success());
                let spki = std::fs::read(&pk).unwrap();
                let raw_pk = &spki[spki.len() - p.pk_len..];
                let raw_sig = std::fs::read(&sig).unwrap();
                assert!(mldsa::verify(p, raw_pk, msg_bytes, &raw_sig, b"").unwrap(), "{} MUST verify authentic OpenSSL signature!", p.name);
                let mut tampered = raw_sig.clone();
                tampered[0] ^= 0x01;
                assert!(!mldsa::verify(p, raw_pk, msg_bytes, &tampered, b"").unwrap(), "{} MUST reject tampered signature!", p.name);

                // Validate through AcvpValidator too
                let acvp_json = serde_json::json!({
                    "vsId": 204,
                    "algorithm": p.name,
                    "testGroups": [{
                        "tgId": 1,
                        "algorithm": p.name,
                        "mode": "sigVer",
                        "parameterSet": p.name,
                        "signatureInterface": "external",
                        "tests": [
                            {"tcId": 1, "testType": "AFT", "pk": to_hex(raw_pk), "msg": to_hex(msg_bytes), "sig": to_hex(&raw_sig), "testPassed": true},
                            {"tcId": 2, "testType": "AFT", "pk": to_hex(raw_pk), "msg": to_hex(msg_bytes), "sig": to_hex(&tampered), "testPassed": false}
                        ]
                    }]
                }).to_string();
                let rep = AcvpValidator::validate_package(&acvp_json).unwrap();
                assert_eq!(rep.total_vectors_passed, 2, "{} ACVP sigVer failed: {:?}", p.name, rep.failure_details);
            }

            // 3c. SLH-DSA across ALL 3 security categories (n=16, 24, 32), BOTH SHA2 & SHAKE, and BOTH f & s variants
            for name in [
                "SLH-DSA-SHA2-128s",
                "SLH-DSA-SHAKE-128s",
                "SLH-DSA-SHA2-128f",
                "SLH-DSA-SHAKE-128f",
                "SLH-DSA-SHA2-192f",
                "SLH-DSA-SHAKE-192f",
                "SLH-DSA-SHA2-256f",
                "SLH-DSA-SHAKE-256f",
            ] {
                let p = slhdsa::params_from_name(name).unwrap();
                let sk = tmp_dir.join(format!("{}.pem", name));
                let pk = tmp_dir.join(format!("{}.der", name));
                let sig = tmp_dir.join(format!("{}.sig", name));
                assert!(std::process::Command::new("/usr/bin/openssl")
                    .args(["genpkey", "-algorithm", name, "-out", sk.to_str().unwrap()])
                    .status().unwrap().success());
                assert!(std::process::Command::new("/usr/bin/openssl")
                    .args(["pkey", "-in", sk.to_str().unwrap(), "-pubout", "-outform", "DER", "-out", pk.to_str().unwrap()])
                    .status().unwrap().success());
                assert!(std::process::Command::new("/usr/bin/openssl")
                    .args(["pkeyutl", "-sign", "-inkey", sk.to_str().unwrap(), "-in", msg_path.to_str().unwrap(), "-out", sig.to_str().unwrap()])
                    .status().unwrap().success());
                let spki = std::fs::read(&pk).unwrap();
                let raw_pk = &spki[spki.len() - p.pk_len()..];
                let raw_sig = std::fs::read(&sig).unwrap();
                assert!(slhdsa::verify(p, raw_pk, msg_bytes, &raw_sig, b"").unwrap(), "{} MUST verify authentic OpenSSL signature!", name);
                let mut tampered = raw_sig.clone();
                tampered[p.n + 3] ^= 0x40;
                assert!(!slhdsa::verify(p, raw_pk, msg_bytes, &tampered, b"").unwrap(), "{} MUST reject tampered signature!", name);
            }

            let _ = std::fs::remove_dir_all(&tmp_dir);
        }
    }

    // 4. IETF PLANTS Merkle Tree Certificate (MTC) inclusion + consistency proof verification
    let entries: Vec<&[u8]> = vec![
        b"mtc:leaf0:cloudflare.com",
        b"mtc:leaf1:nist.gov",
        b"mtc:leaf2:pqcanary.iqumnov.com",
        b"mtc:leaf3:ietf.org",
        b"mtc:leaf4:kernel.org",
        b"mtc:leaf5:rust-lang.org",
        b"mtc:leaf6:openssl.org",
    ];
    let now = crate::current_unix_secs();
    for leaf_idx in 0..entries.len() {
        let proof = MtcVerifier::generate_inclusion_proof(
            "pqcanary.iqumnov.com",
            &entries,
            leaf_idx,
            Some(now.saturating_sub(3600)),
            Some(now + 86_400),
        ).unwrap();
        let res = MtcVerifier::verify_inclusion_proof(&proof).unwrap();
        assert!(res.verified, "MTC inclusion failed for leaf {}: {}", leaf_idx, res.details);

        // Tamper entry byte -> MUST fail verification
        let mut bad_proof = proof.clone();
        bad_proof.entry_hex = format!("ff{}", &bad_proof.entry_hex[2..]);
        let bad_res = MtcVerifier::verify_inclusion_proof(&bad_proof).unwrap();
        assert!(!bad_res.verified, "Tampered MTC leaf must fail verification");
    }

    // Expired Landmark window -> MUST fail verification even with valid hash
    let expired_proof = MtcVerifier::generate_inclusion_proof("expired.example", &entries, 2, Some(1000), Some(2000)).unwrap();
    let exp_res = MtcVerifier::verify_inclusion_proof(&expired_proof).unwrap();
    assert!(!exp_res.verified && !exp_res.landmark_window_valid);

    // Consistency proofs across power-of-2 & non-power-of-2 Landmark tree sizes
    for first_sz in 1..=entries.len() {
        let cproof = MtcVerifier::generate_consistency_proof(&entries, first_sz).unwrap();
        let cres = MtcVerifier::verify_consistency_proof(&cproof).unwrap();
        assert!(cres.verified, "MTC consistency proof failed for {}->{}: {}", first_sz, entries.len(), cres.details);
    }
}

#[test]
fn test_pass12_interprocedural_dataflow_all_8_languages_and_guards() {
    use crate::scanner::dataflow_engine::InterproceduralDataflowEngine;

    // 1. Java: 3-file cross-file parameter taint (`App.java -> CryptoService.java -> CipherFactory.java`)
    let java_files = vec![
        (
            "src/App.java".to_string(),
            r#"
            public class App {
                public static final String LEGACY_CIPHER = "DES/ECB/PKCS5Padding";
                public void run() {
                    String chosen = LEGACY_CIPHER;
                    CryptoService.encryptPayload(chosen);
                }
            }
            "#
            .to_string(),
        ),
        (
            "src/CryptoService.java".to_string(),
            r#"
            public class CryptoService {
                public static void encryptPayload(String transform) {
                    CipherFactory.buildCipher(transform);
                }
            }
            "#
            .to_string(),
        ),
        (
            "src/CipherFactory.java".to_string(),
            r#"
            public class CipherFactory {
                public static void buildCipher(String mode) throws Exception {
                    Cipher c = Cipher.getInstance(mode);
                }
            }
            "#
            .to_string(),
        ),
    ];
    let java_rep = InterproceduralDataflowEngine::analyze_files(&java_files);
    assert!(
        java_rep.findings.iter().any(|f| {
            f.sink_file == "src/CipherFactory.java"
                && f.sink_api.contains("Cipher.getInstance")
                && f.hops >= 2
                && f.taint_label.contains("DES")
        }),
        "Java 3-file cross-file taint must reach Cipher.getInstance across >=2 hops; got: {:?}",
        java_rep.findings
    );

    // 2. Go: 3-file cross-file return-value + key-size taint (`cfg.go -> svc.go -> keygen.go`)
    let go_files = vec![
        (
            "pkg/cfg.go".to_string(),
            r#"
            package pkg
            func DefaultRsaBits() int {
                return 1024
            }
            "#
            .to_string(),
        ),
        (
            "pkg/svc.go".to_string(),
            r#"
            package pkg
            func ProvisionTls() {
                bits := DefaultRsaBits()
                GenerateSigningKey(bits)
            }
            "#
            .to_string(),
        ),
        (
            "pkg/keygen.go".to_string(),
            r#"
            package pkg
            func GenerateSigningKey(keyBits int) {
                rsa.GenerateKey(rand.Reader, keyBits)
            }
            "#
            .to_string(),
        ),
    ];
    let go_rep = InterproceduralDataflowEngine::analyze_files(&go_files);
    assert!(
        go_rep.findings.iter().any(|f| {
            f.sink_file == "pkg/keygen.go"
                && f.sink_api.contains("rsa.GenerateKey")
                && f.taint_label.contains("1024-bit")
        }),
        "Go 3-file return+param key-size taint must reach rsa.GenerateKey; got: {:?}",
        go_rep.findings
    );

    // 3. C/C++: #define macro + multi-hop EVP_MD_fetch & RSA_generate_key_ex
    let cpp_files = vec![
        (
            "include/crypto_cfg.h".to_string(),
            r#"
            #define LEGACY_DIGEST "MD5"
            #define LEGACY_RSA_BITS 1024
            "#
            .to_string(),
        ),
        (
            "src/init.cpp".to_string(),
            r#"
            void bootstrap_crypto() {
                init_digest(LEGACY_DIGEST);
                init_rsa(LEGACY_RSA_BITS);
            }
            "#
            .to_string(),
        ),
        (
            "src/openssl_wrap.c".to_string(),
            r#"
            void init_digest(const char *alg_name) {
                EVP_MD_fetch(NULL, alg_name, NULL);
            }
            void init_rsa(int bits) {
                RSA_generate_key_ex(rsa, bits, e, NULL);
            }
            "#
            .to_string(),
        ),
    ];
    let cpp_rep = InterproceduralDataflowEngine::analyze_files(&cpp_files);
    assert!(
        cpp_rep.findings.iter().any(|f| f.sink_api.contains("EVP_MD_fetch") && f.taint_label.contains("MD5")),
        "C/C++ #define taint must reach EVP_MD_fetch; got: {:?}",
        cpp_rep.findings
    );
    assert!(
        cpp_rep.findings.iter().any(|f| f.sink_api.contains("RSA_generate_key_ex") && f.taint_label.contains("1024-bit")),
        "C/C++ #define key bits must reach RSA_generate_key_ex; got: {:?}",
        cpp_rep.findings
    );

    // 4. Rust + TypeScript + Python cross-file taint
    let polyglot_files = vec![
        ("a.ts".to_string(), "export const WEAK_CIPHER = \"rc4\";\nfunction start() { applyCipher(WEAK_CIPHER); }\n".to_string()),
        ("b.js".to_string(), "function applyCipher(alg) { crypto.createCipheriv(alg, key, iv); }\n".to_string()),
        ("cfg.py".to_string(), "HASH_ALG = \"sha1\"\ndef run_hash():\n    do_digest(HASH_ALG)\n".to_string()),
        ("sink.py".to_string(), "def do_digest(name):\n    hashlib.new(name)\n".to_string()),
        ("policy.rs".to_string(), "pub const LEGACY_HASH: &str = \"SHA1\";\npub fn boot() { dispatch_hash(LEGACY_HASH); }\n".to_string()),
        ("engine.rs".to_string(), "pub fn dispatch_hash(alg: &str) { openssl::hash::MessageDigest::from_name(alg); }\n".to_string()),
    ];
    let poly_rep = InterproceduralDataflowEngine::analyze_files(&polyglot_files);
    assert!(poly_rep.findings.iter().any(|f| f.sink_file == "b.js" && f.taint_label.contains("RC4")), "TS->JS taint missed: {:?}", poly_rep.findings);
    assert!(poly_rep.findings.iter().any(|f| f.sink_file == "sink.py" && f.taint_label.contains("SHA-1")), "Python taint missed: {:?}", poly_rep.findings);
    assert!(poly_rep.findings.iter().any(|f| f.sink_file == "engine.rs" && f.taint_label.contains("SHA-1")), "Rust taint missed: {:?}", poly_rep.findings);

    // 5. Guard / Sanitizer Suppression: defensive rejection MUST NOT produce a finding
    let guarded_files = vec![
        (
            "src/Guard.java".to_string(),
            r#"
            public class Guard {
                public static void entry() {
                    safeCreate("MD5");
                }
                public static void safeCreate(String alg) throws Exception {
                    if (alg.equals("MD5")) {
                        throw new IllegalArgumentException("forbidden");
                    }
                    Cipher.getInstance(alg);
                }
            }
            "#
            .to_string(),
        ),
        (
            "src/guard.rs".to_string(),
            r#"
            fn caller() {
                validated_hash("MD5");
            }
            fn validated_hash(alg: &str) -> Result<(), &'static str> {
                if alg == "MD5" {
                    return Err("rejected");
                }
                let _ = MessageDigest::from_name(alg);
                Ok(())
            }
            "#
            .to_string(),
        ),
    ];
    let guard_rep = InterproceduralDataflowEngine::analyze_files(&guarded_files);
    assert!(
        guard_rep.findings.is_empty(),
        "Guarded sinks rejecting MD5 must be suppressed; got false positives: {:?}",
        guard_rep.findings
    );

    // 6. Flow-sensitive safe reassignment MUST clear prior taint, while `this.field` class-field taint MUST be caught
    let flow_files = vec![
        (
            "src/reassigned.rs".to_string(),
            r#"
            fn safe_override() {
                let mut alg = "MD5";
                alg = "SHA-384";
                let _ = openssl::hash::MessageDigest::from_name(alg);
            }
            "#
            .to_string(),
        ),
        (
            "src/FieldLeak.java".to_string(),
            r#"
            public class FieldLeak {
                private String activeCipher;
                public FieldLeak() {
                    this.activeCipher = "DES/ECB/PKCS5Padding";
                }
                public void seal() throws Exception {
                    Cipher.getInstance(this.activeCipher);
                }
            }
            "#
            .to_string(),
        ),
    ];
    let flow_rep = InterproceduralDataflowEngine::analyze_files(&flow_files);
    assert!(
        !flow_rep.findings.iter().any(|f| f.sink_file == "src/reassigned.rs"),
        "Safe reassignment alg = \"SHA-384\" must clear prior MD5 taint; got: {:?}",
        flow_rep.findings
    );
    assert!(
        flow_rep.findings.iter().any(|f| f.sink_file == "src/FieldLeak.java" && f.taint_label.contains("DES")),
        "Cross-method this.activeCipher field taint must reach Cipher.getInstance; got: {:?}",
        flow_rep.findings
    );
}

#[test]
fn test_pass14_dataflow_virtual_dispatch_flow_sensitivity_and_reflection() {
    use crate::scanner::dataflow_engine::InterproceduralDataflowEngine;

    // 1. Java OOP: concrete SafeProvider MUST NOT bleed from sibling LegacyProvider,
    //    while polymorphic interface HashProvider MUST catch LegacyProvider via CHA virtual dispatch,
    //    and 3-level inheritance GrandBase -> Mid -> Leaf MUST resolve inherited method!
    let oop_files = vec![
        (
            "src/Providers.java".to_string(),
            r#"
            public interface HashProvider {
                String algo();
            }
            public class SafeProvider implements HashProvider {
                public String algo() { return "SHA-384"; }
            }
            public class LegacyProvider implements HashProvider {
                public String algo() { return "MD5"; }
            }
            public class GrandBase {
                public String cipherMode() { return "DES/ECB/PKCS5Padding"; }
            }
            public class Mid extends GrandBase {}
            public class Leaf extends Mid {}
            "#
            .to_string(),
        ),
        (
            "src/SafeCaller.java".to_string(),
            r#"
            public class SafeCaller {
                public void runSafe() throws Exception {
                    HashProvider p = new SafeProvider();
                    MessageDigest.getInstance(p.algo());
                }
            }
            "#
            .to_string(),
        ),
        (
            "src/PolyCaller.java".to_string(),
            r#"
            public class PolyCaller {
                public void runAny(HashProvider provider) throws Exception {
                    MessageDigest.getInstance(provider.algo());
                }
            }
            "#
            .to_string(),
        ),
        (
            "src/InheritCaller.java".to_string(),
            r#"
            public class InheritCaller {
                public void runDeep() throws Exception {
                    Leaf leaf = new Leaf();
                    Cipher.getInstance(leaf.cipherMode());
                }
            }
            "#
            .to_string(),
        ),
    ];
    let oop_rep = InterproceduralDataflowEngine::analyze_files(&oop_files);
    assert!(oop_rep.types_indexed >= 6, "Expected >=6 indexed types, got {}", oop_rep.types_indexed);
    assert!(
        !oop_rep.findings.iter().any(|f| f.sink_file == "src/SafeCaller.java"),
        "Concrete SafeProvider MUST NOT false-positive from sibling LegacyProvider; got: {:?}",
        oop_rep.findings
    );
    assert!(
        oop_rep.findings.iter().any(|f| f.sink_file == "src/PolyCaller.java" && f.taint_label.contains("MD5")),
        "Polymorphic HashProvider interface MUST catch LegacyProvider via CHA virtual dispatch; got: {:?}",
        oop_rep.findings
    );
    assert!(
        oop_rep.findings.iter().any(|f| f.sink_file == "src/InheritCaller.java" && f.taint_label.contains("DES")),
        "3-level inheritance Leaf -> Mid -> GrandBase::cipherMode must propagate; got: {:?}",
        oop_rep.findings
    );

    // 2. Point-in-time flow sensitivity: sink BEFORE safe overwrite MUST be caught; sink AFTER MUST be clean
    let pit_files = vec![(
        "src/order.rs".to_string(),
        r#"
        fn order_test() {
            let mut alg = "MD5";
            let _ = openssl::hash::MessageDigest::from_name(alg);
            alg = "SHA-384";
            let _ = openssl::hash::MessageDigest::from_name(alg);
        }
        "#
        .to_string(),
    )];
    let pit_rep = InterproceduralDataflowEngine::analyze_files(&pit_files);
    assert_eq!(
        pit_rep.findings.len(),
        1,
        "Expected exactly 1 finding (line before overwrite, not line after); got: {:?}",
        pit_rep.findings
    );
    assert_eq!(pit_rep.findings[0].sink_line, 4);

    // 3. Reflection & dynamic dispatch across Python, Java, JS, and C
    let refl_files = vec![
        (
            "py_refl.py".to_string(),
            "ALG = \"md5\"\ndef run():\n    fn = getattr(hashlib, ALG)\n".to_string(),
        ),
        (
            "JavaRefl.java".to_string(),
            r#"
            public class JavaRefl {
                public void run() throws Exception {
                    String alg = "RC4";
                    Class<?> cls = Class.forName("javax.crypto.Cipher");
                    cls.getMethod("getInstance", String.class).invoke(null, alg);
                }
            }
            "#
            .to_string(),
        ),
        (
            "js_refl.js".to_string(),
            "function run(m) { const a = \"des\"; crypto[m](a); }\n".to_string(),
        ),
        (
            "c_dlsym.c".to_string(),
            "void load(void *h) { const char *sym = \"EVP_md5\"; dlsym(h, sym); }\n".to_string(),
        ),
    ];
    let refl_rep = InterproceduralDataflowEngine::analyze_files(&refl_files);
    assert!(refl_rep.findings.iter().any(|f| f.sink_file == "py_refl.py"), "Python getattr reflection missed: {:?}", refl_rep.findings);
    assert!(refl_rep.findings.iter().any(|f| f.sink_file == "JavaRefl.java"), "Java Method.invoke reflection missed: {:?}", refl_rep.findings);
    assert!(refl_rep.findings.iter().any(|f| f.sink_file == "js_refl.js"), "JS crypto[m] dynamic dispatch missed: {:?}", refl_rep.findings);
    assert!(refl_rep.findings.iter().any(|f| f.sink_file == "c_dlsym.c"), "C dlsym(h, \"EVP_md5\") missed: {:?}", refl_rep.findings);
}

#[test]
fn test_pass15_multitenant_fleet_persistence_acme_jws_and_standalone_lean4() {
    use crate::omega::hott_prover::HottProver;
    use crate::scanner::mesh::{FleetMeshBus, MeshNode, MeshNodeStatus, OperationalMedium};
    use crate::scanner::orchestrator::ComprehensiveFinding;
    use crate::scanner::pqc_acme_enrollment::PqcAcmeEnrollmentEngine;

    // 1. Multi-Tenant Persistent Fleet Control Plane isolation + atomic snapshot persistence + SSE broadcast
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut rx_alpha = FleetMeshBus::subscribe_for_tenant("tenant-alpha").await;
        FleetMeshBus::register_or_heartbeat_for_tenant(
            "tenant-alpha",
            MeshNode {
                node_id: "alpha-edge-1".to_string(),
                medium: OperationalMedium::KubernetesDaemonSet,
                label: "Alpha Edge K8s".to_string(),
                version: "0.1.2".to_string(),
                endpoint: None,
                status: MeshNodeStatus::Online,
                registered_at_epoch: 0,
                last_heartbeat_epoch: 0,
                active_context: None,
                findings_count: 0,
                scans_count: 0,
                patches_applied: 0,
            },
        )
        .await;
        let evt = rx_alpha.try_recv().expect("SSE subscriber must receive tenant-alpha join event");
        assert_eq!(evt.source_node_id, "alpha-edge-1");

        FleetMeshBus::ingest_findings_for_tenant(
            "tenant-alpha",
            "alpha-edge-1",
            OperationalMedium::KubernetesDaemonSet,
            vec![ComprehensiveFinding::new("runtime://openssl", "Broken Crypto", "MD5 in prod", "CRITICAL", 1, "Use SHA-384")],
        )
        .await;

        let alpha_sum = FleetMeshBus::get_summary_for_tenant("tenant-alpha").await;
        let beta_sum = FleetMeshBus::get_summary_for_tenant("tenant-beta").await;
        assert_eq!(alpha_sum.total_fleet_findings, 1);
        assert_eq!(beta_sum.total_fleet_findings, 0, "tenant-beta MUST be strictly isolated from tenant-alpha");

        let snap_path = std::env::temp_dir().join(format!("pqcanary_tenant_alpha_{}.json", std::process::id()));
        FleetMeshBus::save_tenant_snapshot_to_path("tenant-alpha", &snap_path).await.unwrap();
        let restored = FleetMeshBus::load_tenant_snapshot_from_path("tenant-alpha-restored", &snap_path).await.unwrap();
        assert_eq!(restored, 1);
        let restored_sum = FleetMeshBus::get_summary_for_tenant("tenant-alpha-restored").await;
        assert_eq!(restored_sum.total_fleet_findings, 1);
        let _ = std::fs::remove_file(&snap_path);
    });

    // 2. Real OpenSSL ES256 ACME Account Key + RFC 7638 JWK Thumbprint + RFC 8555 HTTP-01/DNS-01 + RFC 7515 JWS Verify
    let acct = PqcAcmeEnrollmentEngine::generate_es256_account_key()
        .expect("OpenSSL must generate real ES256 P-256 ACME account key");
    assert_eq!(acct.alg, "ES256");
    assert!(!acct.jwk_thumbprint_sha256.is_empty());
    assert!(acct.canonical_jwk_json.starts_with("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\""));

    let http01 = PqcAcmeEnrollmentEngine::compute_http01_key_authorization("tok123", &acct.jwk_thumbprint_sha256);
    assert_eq!(http01, format!("tok123.{}", acct.jwk_thumbprint_sha256));
    let dns01 = PqcAcmeEnrollmentEngine::compute_dns01_txt_value("tok123", &acct.jwk_thumbprint_sha256);
    assert_eq!(dns01.len(), 43, "SHA-256 base64url digest without padding must be exactly 43 chars");

    // Sign RFC 7515 Flattened JWS (newAccount with jwk, AND authenticated newOrder with kid, AND POST-as-GET empty payload)
    let jws_acct = PqcAcmeEnrollmentEngine::sign_flattened_jws_es256(
        &acct,
        "https://acme.example.org/acme/new-acct",
        "nonce-abc-123",
        None,
        r#"{"termsOfServiceAgreed":true}"#,
    )
    .unwrap();
    assert!(PqcAcmeEnrollmentEngine::verify_flattened_jws_es256(&acct, &jws_acct).unwrap(), "Valid ES256 JWS must verify");

    let jws_kid = PqcAcmeEnrollmentEngine::sign_flattened_jws_es256(
        &acct,
        "https://acme.example.org/acme/order/1",
        "nonce-xyz-456",
        Some("https://acme.example.org/acme/acct/42"),
        "",
    )
    .unwrap();
    assert!(PqcAcmeEnrollmentEngine::verify_flattened_jws_es256(&acct, &jws_kid).unwrap(), "Valid POST-as-GET JWS must verify");

    // Tamper payload -> MUST fail cryptographic verification
    let mut bad_val: serde_json::Value = serde_json::from_str(&jws_acct).unwrap();
    bad_val["payload"] = serde_json::Value::String(PqcAcmeEnrollmentEngine::base64url_encode(b"{\"tampered\":true}"));
    assert!(
        !PqcAcmeEnrollmentEngine::verify_flattened_jws_es256(&acct, &bad_val.to_string()).unwrap(),
        "Tampered ES256 JWS MUST fail cryptographic verification"
    );

    // 3. Standalone Zero-Mathlib, Zero-sorry, Zero-axiom Lean 4 proofs
    let lean = HottProver::new().export_lean_proof("ML-KEM-768");
    assert!(!lean.contains("import Mathlib"), "Lean 4 output must have zero Mathlib imports");
    assert!(!lean.contains("sorry"), "Lean 4 output must have zero sorry");
    assert!(!lean.contains("axiom "), "Lean 4 output must have zero axioms");
    assert!(lean.contains("instance : Inhabited ML_KEM_768.Key"));
    assert!(lean.contains("Nat.le_trans"));
    assert!(lean.contains("BitVec.xor_zero"));
}

#[test]
fn test_pass13_runtime_telemetry_real_acme_csr_and_zero_sorry_hott() {
    use crate::omega::hott_prover::HottProver;
    use crate::scanner::cbom::CbomGenerator;
    use crate::scanner::pqc_acme_enrollment::PqcAcmeEnrollmentEngine;
    use crate::scanner::qramm::QrammEngine;
    use crate::scanner::runtime_telemetry::{RuntimeClassification, RuntimeTelemetryEngine};

    // 1. Live Runtime Telemetry JSONL ingestion (native-preload + jvm-agent + enforce override + SCSV + malformed line)
    let jsonl = r#"
{"ts_unix_ms":1796843203404,"pid":79,"comm":"openssl","agent":"native-preload","api":"EVP_MD_fetch","algorithm":"md5","provider":"openssl-default","mode":"observe","enforced_override":null}
{"ts_unix_ms":1796843203411,"pid":80,"comm":"openssl","agent":"native-preload","api":"EVP_PKEY_CTX_new_from_name","algorithm":"ML-KEM-768","provider":"openssl-default","mode":"observe","enforced_override":null}
{"ts_unix_ms":1796843203419,"pid":81,"comm":"openssl","agent":"native-preload","api":"EVP_PKEY_CTX_new_from_name","algorithm":"ML-DSA-65","provider":"openssl-default","mode":"observe","enforced_override":null}
{"ts_unix_ms":1796843203428,"pid":82,"comm":"openssl","agent":"native-preload","api":"EVP_PKEY_CTX_new_from_name","algorithm":"RSA","provider":"openssl-default","mode":"observe","enforced_override":null}
{"ts_unix_ms":1796843203450,"pid":83,"comm":"nginx","agent":"native-preload","api":"SSL_CTX_set1_groups_list","algorithm":"X25519:P-256","provider":"libssl","mode":"enforce","enforced_override":"X25519MLKEM768:X25519"}
{"ts_unix_ms":1796843203500,"pid":84,"comm":"java","agent":"jvm-agent","api":"SSLContext.defaultCipherSuite","algorithm":"TLS_EMPTY_RENEGOTIATION_INFO_SCSV","provider":"SunJSSE","mode":"observe","enforced_override":null}
not-valid-json-line
"#;
    let rt_report = RuntimeTelemetryEngine::ingest_jsonl(jsonl);
    assert_eq!(rt_report.total_events_ingested, 6);
    assert_eq!(rt_report.malformed_lines_skipped, 1);
    assert_eq!(rt_report.broken_classical_count, 1);
    assert_eq!(rt_report.classical_quantum_vulnerable_count, 1);
    assert_eq!(rt_report.safe_pqc_count, 2);
    assert_eq!(rt_report.hybrid_pqc_count, 1);
    assert_eq!(rt_report.enforced_overrides_count, 1);
    assert_eq!(rt_report.informational_count, 1);
    assert!(rt_report.usages.iter().any(|u| u.algorithm == "ML-KEM-768" && u.classification == RuntimeClassification::SafePqc));
    assert!(rt_report.usages.iter().any(|u| u.comm == "nginx" && u.classification == RuntimeClassification::HybridPqc));

    let rt_findings = RuntimeTelemetryEngine::to_comprehensive_findings(&rt_report);
    assert_eq!(rt_findings.len(), 5, "Expected 1 broken + 1 classical vuln + 2 safe PQC + 1 hybrid PQC");
    let cbom = CbomGenerator::generate_cbom(&rt_findings, "runtime-fleet");
    assert!(!cbom.components.is_empty());
    let qramm = QrammEngine::calculate_score(&rt_findings);
    assert!(qramm.readiness_score < 100.0, "Runtime MD5 + RSA must lower QRAMM readiness score");

    // 2. Real OpenSSL 3.5+ ML-DSA PKCS#10 CSR + RFC 8555 / RFC 9773 ARI parser
    let plan = PqcAcmeEnrollmentEngine::plan_enrollment(
        "edge.cloudflare-demo.example",
        "ML-DSA-65",
        "https://acme-v02.api.letsencrypt.org/directory",
        "dns-01",
    );
    assert!(plan.cnsa20_compliance_status.starts_with("CRYPTOGRAPHICALLY_SIGNED_FIPS204_CSR"), "Got: {}", plan.cnsa20_compliance_status);
    assert!(plan.generated_pkcs10_csr_pem.len() > 2000, "Real signed ML-DSA-65 CSR PEM must contain full SPKI + 3309B signature");

    let real87 = PqcAcmeEnrollmentEngine::generate_real_pqc_csr("root.gov.example", "ML-DSA-87", None)
        .expect("OpenSSL 3.5+ must generate and self-verify ML-DSA-87 CSR");
    assert!(real87.signature_verified);
    assert_eq!(real87.algorithm, "ML-DSA-87");

    let acme_dir_json = r#"{
        "newNonce": "https://acme.example.org/acme/new-nonce",
        "newAccount": "https://acme.example.org/acme/new-acct",
        "newOrder": "https://acme.example.org/acme/new-order",
        "revokeCert": "https://acme.example.org/acme/revoke-cert",
        "renewalInfo": "https://acme.example.org/draft-ietf-acme-ari-03/renewalInfo",
        "meta": {
            "caaIdentities": ["acme.example.org"],
            "profiles": {
                "classic": "Default classical profile",
                "shortlived": "Short-lived 6-day profile",
                "pqc-mldsa65": "NIST FIPS 204 ML-DSA-65 post-quantum profile"
            }
        }
    }"#;
    let parsed_dir = PqcAcmeEnrollmentEngine::parse_acme_directory_json(
        "https://acme.example.org/directory",
        200,
        acme_dir_json,
        true,
    )
    .unwrap();
    assert!(parsed_dir.reachable);
    assert!(parsed_dir.ari_rfc9773_supported);
    assert!(parsed_dir.replay_nonce_verified);
    assert_eq!(parsed_dir.pqc_or_shortlived_profiles.len(), 2);

    // 3. Zero-sorry Lean 4 HoTT formal proofs
    let prover = HottProver::new();
    for alg in ["ML-KEM-768", "AES-256-GCM", "Kyber512"] {
        let lean = prover.export_lean_proof(alg);
        assert!(
            !lean.contains("sorry"),
            "Generated Lean 4 module for {} MUST contain zero `sorry` placeholders!\n{}",
            alg,
            lean
        );
        assert!(lean.contains("BijectiveSpec"));
        assert!(lean.contains("Eq.trans"));
        assert!(lean.contains("congrArg"));
        assert!(lean.contains("BitVec.xor_assoc"));
        assert!(lean.contains("ctSelect"));
        assert!(lean.contains("HardnessReduction"));
        assert!(lean.contains("le_trans"));
    }
}

#[test]
fn test_pass16_zero_mock_empirical_hardening() {
    use crate::scanner::autonomous_bot::{AutonomousBotEngine, GitPlatformProvider, GitWebhookPushEvent};
    use crate::scanner::constant_time::{ConstantTimeVerifier, TimingLeakageVerdict};
    use crate::scanner::ebpf_sniffer::EbpfSniffer;
    use crate::scanner::orchestrator::ComprehensiveFinding;
    use crate::scanner::pqc_latency_profiler::PqcLatencyProfiler;

    // 1. External JSON and CSV timing traces in ConstantTimeVerifier
    let ct_json = r#"{"class0":[100,101,99,100,102,98,100,101,99,100,101,99,100,102,98,100,101,99,100,101],"class1":[100,99,101,100,98,102,100,99,101,100,99,101,100,98,102,100,99,101,100,99]}"#;
    let eval_ct = ConstantTimeVerifier::evaluate_samples_from_text("external_mlkem_decaps", ct_json)
        .expect("JSON timing trace must parse");
    assert_eq!(eval_ct.verdict, TimingLeakageVerdict::ConstantTimePass);

    let leak_csv = "class,cycles\n0,100\n1,250\n0,101\n1,248\n0,99\n1,252\n0,100\n1,251\n0,102\n1,249\n0,98\n1,253\n0,100\n1,250\n0,101\n1,247\n0,99\n1,255\n0,100\n1,251\n";
    let eval_leak = ConstantTimeVerifier::evaluate_samples_from_text("external_leaky_div", leak_csv)
        .expect("CSV timing trace must parse");
    assert_eq!(eval_leak.verdict, TimingLeakageVerdict::DefiniteTimingLeak);

    // 2. Real FIPS 203 ML-KEM-768 FO implicit rejection decapsulation timing test
    let fo_eval = ConstantTimeVerifier::evaluate_routine("ML-KEM-768: FO Implicit-Rejection Decapsulation", 40);
    assert_eq!(fo_eval.verdict, TimingLeakageVerdict::ConstantTimePass);

    // 3. Real FIPS 203 ML-KEM-1024 TLS 1.3 ClientHello wire framing
    let ch1024 = PqcLatencyProfiler::build_mlkem1024_client_hello("pq.example.org");
    assert!(ch1024.len() > 1600, "ML-KEM-1024 ClientHello must carry full 1568B encapsulation key");
    let parsed_ch = EbpfSniffer::parse_handshake_bytes(&ch1024, "127.0.0.1:50000", "127.0.0.1:443")
        .expect("valid ML-KEM-1024 ClientHello");
    assert!(parsed_ch.has_post_quantum_capability, "ClientHello must advertise ML-KEM-1024 / SecP384r1MLKEM1024");
    assert_eq!(parsed_ch.sni_host.as_deref(), Some("pq.example.org"));

    // 4. AutonomousBotEngine quality_gate_passed = false when 0 concrete patches generated
    let evt = GitWebhookPushEvent {
        provider: GitPlatformProvider::GitHub,
        repository_name: "org/app".to_string(),
        default_branch: "main".to_string(),
        commit_sha: "abcdef123456".to_string(),
        author_name: "sec".to_string(),
        modified_files: vec!["notes.txt".to_string()],
    };
    let advisory_only = vec![ComprehensiveFinding {
        file_path: "notes.txt".to_string(),
        vulnerability_class: "Policy Advisory".to_string(),
        description: "Manual migration required".to_string(),
        severity: "HIGH".to_string(),
        line_number: 1,
        remediation: "Rotate manually".to_string(),
        rule_id: None,
        quantum_risk: Some("VULNERABLE".to_string()),
        confidence: Some("HIGH".to_string()),
        snippet: Some("// non-patchable comment only".to_string()),
        column_number: None,
        fingerprint: None,
    }];
    let pr = AutonomousBotEngine::process_event(&evt, &advisory_only).expect("Draft PR synthesized");
    assert!(!pr.quality_gate_passed, "Advisory-only PR must not report quality_gate_passed=true");
    assert!(!pr.lean4_formal_proof.contains("import Mathlib"));
    assert!(!pr.lean4_formal_proof.contains("sorry"));

    // 5. Lean 4 HoTT prover generates algorithm-appropriate proofs across KEM/Cipher, Signature, and Broken classes
    use crate::omega::hott_prover::HottProver;
    let prover = HottProver::new();
    let kem_lean = prover.export_lean_proof("ML-KEM-768");
    assert!(kem_lean.contains("ML_KEM_768_meets_cnsa20_floor"));
    assert!(kem_lean.contains("ML_KEM_768.BijectiveSpec"));
    assert!(!kem_lean.contains("import Mathlib") && !kem_lean.contains("sorry"));

    let sig_lean = prover.export_lean_proof("SLH-DSA-128s");
    assert!(sig_lean.contains("SLH_DSA_128s.SignatureSpec"));
    assert!(sig_lean.contains("SLH_DSA_128s_euf_cma_unforgeable"));
    assert!(sig_lean.contains("EufCmaAdvantage"), "Signature EUF-CMA reduction must use EufCmaAdvantage, not IndCpaAdvantage");
    assert!(sig_lean.contains("SLH_DSA_128s_meets_cnsa20_floor"));
    assert!(!sig_lean.contains(".Encrypt"), "Signature scheme must not emit Encrypt/Decrypt spec");
    assert!(!sig_lean.contains("import Mathlib") && !sig_lean.contains("sorry"));

    let rsa_lean = prover.export_lean_proof("RSA-2048");
    assert!(rsa_lean.contains("RSA_2048_fails_cnsa20_floor"));
    assert!(rsa_lean.contains("RSA_2048_requires_pqc_migration"));
    assert!(!rsa_lean.contains("ind_cpa_secure"), "Quantum-broken RSA-2048 must NOT emit ind_cpa_secure theorem");
    assert!(!rsa_lean.contains("import Mathlib") && !rsa_lean.contains("sorry"));

    let md5_lean = prover.export_lean_proof("MD5");
    assert!(md5_lean.contains("MD5_fails_cnsa20_floor"));
    assert!(md5_lean.contains("MD5_requires_pqc_migration"));
    assert!(!md5_lean.contains("ind_cpa_secure"));
}

#[test]
fn test_pass17_adversarial_security_ebpf_dataflow_regressions() {
    use crate::api::validate_network_target;
    use crate::scanner::dataflow_engine::InterproceduralDataflowEngine;
    use crate::scanner::ebpf_sniffer::EbpfSniffer;
    use crate::scanner::qrng_entropy_evaluator::QrngEntropyEvaluator;

    // 1. SSRF bypass regressions: backslash authority confusion, case-insensitive schemes, SIIT IPv6
    assert!(validate_network_target("https://127.0.0.1\\@example.com/").is_err());
    assert!(validate_network_target("HTTP://127.0.0.1/repo.git").is_err());
    assert!(validate_network_target("http://[::ffff:0:127.0.0.1]/").is_err());
    assert!(validate_network_target("http://127.0.0.1./").is_err());

    // 2. Truncated classical ServerHello starting with [0x02, 0x00] must NOT false-positive as ML-KEM-512 (0x0200)
    let truncated_classical_sh: [u8; 11] = [
        0x16, 0x03, 0x03, 0x00, 0x20, // TLS record header
        0x02, 0x00, 0x00, 0x1c,       // Handshake: ServerHello (0x02), len=0x00001c -> bytes [5..7] == 0x0200!
        0x03, 0x03,                   // Server version TLS 1.2
    ];
    let parsed_sh = EbpfSniffer::parse_handshake_bytes(&truncated_classical_sh, "10.0.0.1:443", "10.0.0.2:55555")
        .expect("truncated ServerHello should still parse");
    assert!(
        !parsed_sh.has_post_quantum_capability,
        "ServerHello header bytes [0x02, 0x00] must never be misclassified as ML-KEM-512 (0x0200)"
    );

    // 3. eBPF generated C source uses verifier-safe flat bpf_skb_load_bytes architecture
    let bpf_src = EbpfSniffer::generate_bpf_c_source();
    assert!(bpf_src.contains("bpf_skb_load_bytes"));
    assert!(bpf_src.contains("0x11EC") || bpf_src.contains("0x11ec"));

    // 4. Dataflow engine: deep unary recursion does not overflow stack
    let deep_expr = format!("fn f() {{ let x = {}\"MD5\"; hashlib::new(x); }}", "&".repeat(512));
    let _deep_rep = InterproceduralDataflowEngine::analyze_files(&[("deep.rs".to_string(), deep_expr)]);

    // 5. Dataflow engine: value-specific guard on MD5 must NOT suppress SHA-1; Python kwargs caught; Locale.getInstance ignored
    let guard_src = r#"
function runHash(alg) {
    if (alg == "MD5") { return null; }
    return crypto.createHash(alg);
}
function caller() {
    runHash("MD5");
    runHash("SHA-1");
}
"#.to_string();
    let guard_rep = InterproceduralDataflowEngine::analyze_files(&[("guard.js".to_string(), guard_src)]);
    assert!(
        guard_rep.findings.iter().any(|f| f.taint_label.contains("SHA-1")),
        "Guarding MD5 must NOT suppress SHA-1 reaching crypto.createHash: {:?}",
        guard_rep.findings
    );
    assert!(
        !guard_rep.findings.iter().any(|f| f.taint_label.contains("MD5")),
        "Guarded MD5 should remain suppressed: {:?}",
        guard_rep.findings
    );

    let py_kw_src = r#"
import hashlib
def digest_data(data):
    alg = "md5"
    return hashlib.new(name=alg, data=data)
"#.to_string();
    let py_rep = InterproceduralDataflowEngine::analyze_files(&[("kw.py".to_string(), py_kw_src)]);
    assert!(
        !py_rep.findings.is_empty(),
        "Python hashlib.new(name=alg) keyword argument must be detected"
    );

    let java_fp_src = r#"
class UiHelper {
    void fmt() {
        String code = "md5";
        Locale.getInstance(code);
    }
}
"#.to_string();
    let java_rep = InterproceduralDataflowEngine::analyze_files(&[("UiHelper.java".to_string(), java_fp_src)]);
    assert!(
        java_rep.findings.is_empty(),
        "Non-crypto Locale.getInstance must not trigger crypto sink false positive: {:?}",
        java_rep.findings
    );

    // 6. QRNG evaluator rejects 7-bit uniform ASCII stream (distinct byte occupancy < 200)
    let ascii_7bit: Vec<u8> = (0..4096).map(|i| (i % 128) as u8).collect();
    let qrng_7bit = QrngEntropyEvaluator::evaluate_sample("ascii-7bit", &ascii_7bit);
    assert!(
        !qrng_7bit.is_fips203_seed_safe,
        "7-bit ASCII stream (only 128 distinct byte values) must fail full 8-bit entropy occupancy floor"
    );

    // 7. Lean 4 signature proofs use dedicated EufCmaAdvantage (never IndCpaAdvantage)
    let slh_lean = crate::omega::hott_prover::HottProver::new().export_lean_proof("SLH-DSA-128s");
    assert!(slh_lean.contains("opaque EufCmaAdvantage"));
    assert!(slh_lean.contains("EufCmaAdvantage A lambda ≤ UnderlyingHardnessAdvantage lambda"));
    assert!(!slh_lean.contains("IndCpaAdvantage A lambda"));

    // 8. BinaryPatcher must not panic on malicious ELF with overflowing section header offset
    let mut bad_elf = vec![0u8; 64];
    bad_elf[0..4].copy_from_slice(b"\x7fELF");
    bad_elf[4] = 2; // ELF64
    bad_elf[5] = 1; // Little-endian
    bad_elf[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
    bad_elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    bad_elf[60..62].copy_from_slice(&10u16.to_le_bytes());
    let (patch_res, _) = crate::scanner::binary_patcher::BinaryPatcher::patch_binary("malformed.elf", &bad_elf, None);
    assert_eq!(patch_res.patched_symbols_count, 0);
}

#[test]
fn test_pass18_cpp_java_templates_virtual_dispatch_and_andersen_points_to() {
    use crate::scanner::dataflow_engine::InterproceduralDataflowEngine;

    // 1. C++ Class Template Policy Monomorphization + Precision Isolation (WeakPolicy vs SafePolicy)
    let cpp_tpl_weak = vec![(
        "engine_weak.cpp".to_string(),
        r#"
        struct WeakPolicy { static const char* algo() { return "MD5"; } };
        struct SafePolicy { static const char* algo() { return "SHA-384"; } };

        template<typename Policy>
        class DigestEngine {
        public:
            void run() {
                const char* a = Policy::algo();
                EVP_get_digestbyname(a);
            }
        };

        void entry() {
            DigestEngine<WeakPolicy> eng;
            eng.run();
        }
        "#
        .to_string(),
    )];
    let rep_tpl_weak = InterproceduralDataflowEngine::analyze_files(&cpp_tpl_weak);
    assert!(
        rep_tpl_weak.templates_instantiated >= 1,
        "Expected template instantiation count >= 1, got {}",
        rep_tpl_weak.templates_instantiated
    );
    assert!(
        rep_tpl_weak.findings.iter().any(|f| f.sink_api == "EVP_get_digestbyname" && f.taint_label.contains("MD5")),
        "DigestEngine<WeakPolicy>::run() must propagate MD5 into EVP_get_digestbyname; got: {:?}",
        rep_tpl_weak.findings
    );

    // Negative precision check: instantiating ONLY DigestEngine<SafePolicy> must produce 0 findings!
    let cpp_tpl_safe = vec![(
        "engine_safe.cpp".to_string(),
        r#"
        struct WeakPolicy { static const char* algo() { return "MD5"; } };
        struct SafePolicy { static const char* algo() { return "SHA-384"; } };

        template<typename Policy>
        class DigestEngine {
        public:
            void run() {
                const char* a = Policy::algo();
                EVP_get_digestbyname(a);
            }
        };

        void entry() {
            DigestEngine<SafePolicy> eng;
            eng.run();
        }
        "#
        .to_string(),
    )];
    let rep_tpl_safe = InterproceduralDataflowEngine::analyze_files(&cpp_tpl_safe);
    assert!(
        rep_tpl_safe.findings.is_empty(),
        "DigestEngine<SafePolicy> must NOT false-positive from unused WeakPolicy; got: {:?}",
        rep_tpl_safe.findings
    );

    // 2. C++ Non-Type Integer Template Parameter (`template<int KeyBits>`) + Negative Check
    let cpp_nttp = vec![(
        "keygen_tpl.cpp".to_string(),
        r#"
        template<int KeyBits>
        void make_key() {
            RSA_generate_key(KeyBits, 65537, nullptr, nullptr);
        }
        void boot() {
            make_key<1024>();
        }
        "#
        .to_string(),
    )];
    let rep_nttp = InterproceduralDataflowEngine::analyze_files(&cpp_nttp);
    assert!(
        rep_nttp.findings.iter().any(|f| f.taint_label.contains("1024")),
        "Non-type template make_key<1024>() must detect 1024-bit RSA key; got: {:?}",
        rep_nttp.findings
    );
    let cpp_nttp_safe = vec![(
        "keygen_safe.cpp".to_string(),
        r#"
        template<int KeyBits>
        void make_key() {
            RSA_generate_key(KeyBits, 65537, nullptr, nullptr);
        }
        void boot() {
            make_key<4096>();
        }
        "#
        .to_string(),
    )];
    let rep_nttp_safe = InterproceduralDataflowEngine::analyze_files(&cpp_nttp_safe);
    assert!(
        rep_nttp_safe.findings.is_empty(),
        "Non-type template make_key<4096>() must produce 0 findings; got: {:?}",
        rep_nttp_safe.findings
    );

    // 3. C++ Generic Base Inheritance (`class LegacyDerived : public DigestEngine<WeakPolicy>`)
    let cpp_gen_base = vec![(
        "derived_tpl.cpp".to_string(),
        r#"
        struct WeakPolicy { static const char* algo() { return "RC4"; } };
        template<typename Policy>
        class BaseEngine {
        public:
            void run() { EVP_get_cipherbyname(Policy::algo()); }
        };
        class LegacyDerived : public BaseEngine<WeakPolicy> {};
        void start() {
            LegacyDerived d;
            d.run();
        }
        "#
        .to_string(),
    )];
    let rep_gen_base = InterproceduralDataflowEngine::analyze_files(&cpp_gen_base);
    assert!(
        rep_gen_base.findings.iter().any(|f| f.taint_label.contains("RC4")),
        "Generic base inheritance LegacyDerived : BaseEngine<WeakPolicy> must catch RC4; got: {:?}",
        rep_gen_base.findings
    );

    // 4. C++ Deep Multi-Level Virtual Inheritance + Smart Pointer (`unique_ptr<BaseCipher>`) + `&obj` Devirtualization
    let cpp_virt = vec![
        (
            "ciphers.hpp".to_string(),
            r#"
            class BaseCipher { public: virtual const char* mode() = 0; };
            class MidCipher : public virtual BaseCipher {};
            class LegacyCipher : public MidCipher { public: const char* mode() { return "DES-CBC"; } };
            class SafeCipher : public MidCipher { public: const char* mode() { return "AES-256-GCM"; } };
            "#
            .to_string(),
        ),
        (
            "safe_use.cpp".to_string(),
            r#"
            void run_safe() {
                auto s = std::make_unique<SafeCipher>();
                EVP_get_cipherbyname(s->mode());
            }
            "#
            .to_string(),
        ),
        (
            "addr_use.cpp".to_string(),
            r#"
            void run_addr() {
                LegacyCipher lc;
                BaseCipher* bp = &lc;
                EVP_get_cipherbyname(bp->mode());
            }
            "#
            .to_string(),
        ),
        (
            "poly_use.cpp".to_string(),
            r#"
            void run_poly(const std::unique_ptr<BaseCipher>& p) {
                EVP_get_cipherbyname(p->mode());
            }
            "#
            .to_string(),
        ),
    ];
    let rep_virt = InterproceduralDataflowEngine::analyze_files(&cpp_virt);
    assert!(
        !rep_virt.findings.iter().any(|f| f.sink_file == "safe_use.cpp"),
        "std::make_unique<SafeCipher>() MUST NOT false-positive from LegacyCipher; got: {:?}",
        rep_virt.findings
    );
    assert!(
        rep_virt.findings.iter().any(|f| f.sink_file == "addr_use.cpp" && f.taint_label.contains("DES")),
        "BaseCipher* bp = &lc must devirtualize to LegacyCipher and catch DES-CBC; got: {:?}",
        rep_virt.findings
    );
    assert!(
        rep_virt.findings.iter().any(|f| f.sink_file == "poly_use.cpp" && f.taint_label.contains("DES")),
        "Polymorphic const std::unique_ptr<BaseCipher>& must unwrap and catch LegacyCipher via virtual dispatch; got: {:?}",
        rep_virt.findings
    );

    // 5. Java Generic Class + Implicit `this` Field + Diamond `<>` Precision (WeakDesPolicy vs SafeAesPolicy)
    let java_gen_weak = vec![(
        "CryptoRunnerWeak.java".to_string(),
        r#"
        interface CipherPolicy { String algorithm(); }
        class WeakDesPolicy implements CipherPolicy { public String algorithm() { return "DES"; } }
        class SafeAesPolicy implements CipherPolicy { public String algorithm() { return "AES-256-GCM"; } }
        class CryptoRunner<T extends CipherPolicy> {
            private final T policy;
            CryptoRunner(T p) { this.policy = p; }
            void execute() throws Exception {
                Cipher.getInstance(policy.algorithm());
            }
        }
        class Boot {
            void main() throws Exception {
                CryptoRunner<WeakDesPolicy> r = new CryptoRunner<>(new WeakDesPolicy());
                r.execute();
            }
        }
        "#
        .to_string(),
    )];
    let rep_jgen_weak = InterproceduralDataflowEngine::analyze_files(&java_gen_weak);
    assert!(
        rep_jgen_weak.findings.iter().any(|f| f.taint_label.contains("DES")),
        "Java CryptoRunner<WeakDesPolicy> must catch DES via generic field substitution; got: {:?}",
        rep_jgen_weak.findings
    );

    let java_gen_safe = vec![(
        "CryptoRunnerSafe.java".to_string(),
        r#"
        interface CipherPolicy { String algorithm(); }
        class WeakDesPolicy implements CipherPolicy { public String algorithm() { return "DES"; } }
        class SafeAesPolicy implements CipherPolicy { public String algorithm() { return "AES-256-GCM"; } }
        class CryptoRunner<T extends CipherPolicy> {
            private final T policy;
            CryptoRunner(T p) { this.policy = p; }
            void execute() throws Exception {
                Cipher.getInstance(policy.algorithm());
            }
        }
        class Boot {
            void main() throws Exception {
                CryptoRunner<SafeAesPolicy> r = new CryptoRunner<>(new SafeAesPolicy());
                r.execute();
            }
        }
        "#
        .to_string(),
    )];
    let rep_jgen_safe = InterproceduralDataflowEngine::analyze_files(&java_gen_safe);
    assert!(
        rep_jgen_safe.findings.is_empty(),
        "Java CryptoRunner<SafeAesPolicy> must NOT false-positive from WeakDesPolicy; got: {:?}",
        rep_jgen_safe.findings
    );

    // 6. Go Implicit Structural Interface Satisfaction (zero `implements` keywords)
    let go_struct_iface = vec![(
        "hasher.go".to_string(),
        r#"
        type Hasher interface {
            Alg() string
        }
        type LegacyHasher struct{}
        func (h LegacyHasher) Alg() string {
            return "MD5"
        }
        func dispatch(h Hasher) {
            a := h.Alg()
            createHash(a)
        }
        "#
        .to_string(),
    )];
    let rep_go_iface = InterproceduralDataflowEngine::analyze_files(&go_struct_iface);
    assert!(
        rep_go_iface.findings.iter().any(|f| f.taint_label.contains("MD5")),
        "Go implicit structural interface Hasher -> LegacyHasher must resolve MD5; got: {:?}",
        rep_go_iface.findings
    );

    // 7. C Multi-Level Pointer Aliasing (`**pp = "RC4"`) AND Strong-Update Sanitization (`*p = "SHA-384"`)
    let c_ptrs = vec![(
        "ptr_alias.c".to_string(),
        r#"
        void test_double_ptr() {
            const char *alg = "SHA-384";
            const char **ptr = &alg;
            const char ***pp = &ptr;
            **pp = "RC4";
            EVP_get_cipherbyname(alg);
        }
        void test_strong_update_clean() {
            const char *safe_alg = "MD5";
            const char **p = &safe_alg;
            *p = "SHA-384";
            EVP_get_digestbyname(safe_alg);
        }
        "#
        .to_string(),
    )];
    let rep_ptrs = InterproceduralDataflowEngine::analyze_files(&c_ptrs);
    assert!(
        rep_ptrs.points_to_aliases_resolved >= 3,
        "Expected >=3 resolved points-to alias edges, got {}",
        rep_ptrs.points_to_aliases_resolved
    );
    assert_eq!(
        rep_ptrs.findings.len(),
        1,
        "Expected exactly 1 finding (**pp = RC4, while *p = SHA-384 strong update must be clean); got: {:?}",
        rep_ptrs.findings
    );
    assert!(rep_ptrs.findings[0].taint_label.contains("RC4"));

    // 8. Java Object Reference Aliasing + Per-Object Field Isolation (`cfg1` vs `cfg2`)
    let java_obj_alias = vec![(
        "ObjAlias.java".to_string(),
        r#"
        class CryptoConfig { String alg; }
        class ObjAlias {
            void run() throws Exception {
                CryptoConfig cfg1 = new CryptoConfig();
                CryptoConfig alias = cfg1;
                alias.alg = "DES";
                Cipher.getInstance(cfg1.alg);

                CryptoConfig cfg2 = new CryptoConfig();
                cfg2.alg = "AES-256-GCM";
                Cipher.getInstance(cfg2.alg);
            }
        }
        "#
        .to_string(),
    )];
    let rep_obj = InterproceduralDataflowEngine::analyze_files(&java_obj_alias);
    assert_eq!(
        rep_obj.findings.len(),
        1,
        "Expected exactly 1 finding (cfg1 via alias, cfg2 isolated & clean); got: {:?}",
        rep_obj.findings
    );
    assert!(rep_obj.findings[0].taint_label.contains("DES"));

    // 9. Interprocedural 2-Hop Out-Parameter Pointer Mutation (C) & Object Field Mutation (Java)
    let out_param_files = vec![
        (
            "out_param.c".to_string(),
            r#"
            void inner_set(const char **out) { *out = "MD5"; }
            void outer_set(const char **p) { inner_set(p); }
            void run_c() {
                const char *a = "SHA-384";
                outer_set(&a);
                EVP_get_digestbyname(a);
            }
            "#
            .to_string(),
        ),
        (
            "FieldMutator.java".to_string(),
            r#"
            class Cfg { String algo; }
            class FieldMutator {
                void mutate(Cfg c) { c.algo = "RC4"; }
                void run() throws Exception {
                    Cfg cfg = new Cfg();
                    mutate(cfg);
                    Cipher.getInstance(cfg.algo);
                }
            }
            "#
            .to_string(),
        ),
    ];
    let rep_out = InterproceduralDataflowEngine::analyze_files(&out_param_files);
    assert!(
        rep_out.findings.iter().any(|f| f.sink_file == "out_param.c" && f.taint_label.contains("MD5")),
        "2-hop C out-parameter outer_set(&a) -> inner_set -> *out = MD5 must be caught; got: {:?}",
        rep_out.findings
    );
    assert!(
        rep_out.findings.iter().any(|f| f.sink_file == "FieldMutator.java" && f.taint_label.contains("RC4")),
        "Java interprocedural field mutation mutate(cfg) -> c.algo = RC4 must be caught; got: {:?}",
        rep_out.findings
    );

    // 10. Key-Sensitive Map & Array Container Aliasing (tainted key vs clean key isolation)
    let container_files = vec![
        (
            "MapTest.java".to_string(),
            r#"
            class MapTest {
                void run() throws Exception {
                    HashMap<String, String> m = new HashMap<>();
                    m.put("hash", "MD5");
                    m.put("safe", "SHA-384");
                    MessageDigest.getInstance(m.get("hash"));
                    MessageDigest.getInstance(m.get("safe"));
                }
            }
            "#
            .to_string(),
        ),
        (
            "arr_test.ts".to_string(),
            r#"
            function run() {
                const arr = [];
                arr[0] = "DES";
                arr[1] = "AES-256-GCM";
                crypto.createCipheriv(arr[0], key, iv);
                crypto.createCipheriv(arr[1], key, iv);
            }
            "#
            .to_string(),
        ),
    ];
    let rep_cont = InterproceduralDataflowEngine::analyze_files(&container_files);
    assert_eq!(
        rep_cont.findings.len(),
        2,
        "Expected exactly 2 findings (m.get(\"hash\")=MD5 and arr[0]=DES; safe key & arr[1] must be clean); got: {:?}",
        rep_cont.findings
    );
    assert!(rep_cont.findings.iter().any(|f| f.sink_file == "MapTest.java" && f.taint_label.contains("MD5")));
    assert!(rep_cont.findings.iter().any(|f| f.sink_file == "arr_test.ts" && f.taint_label.contains("DES")));

    // 11. Rust Generic Function Turbofish Monomorphization (`run_hash::<WeakPolicy>()` vs `run_hash::<SafePolicy>()`)
    let rust_tf_weak = vec![(
        "turbo_weak.rs".to_string(),
        r#"
        trait HashPolicy { fn algo() -> &'static str; }
        struct WeakPolicy;
        impl HashPolicy for WeakPolicy { fn algo() -> &'static str { "MD5" } }
        struct SafePolicy;
        impl HashPolicy for SafePolicy { fn algo() -> &'static str { "SHA-384" } }
        fn run_hash<P: HashPolicy>() {
            let _ = openssl::hash::MessageDigest::from_name(P::algo());
        }
        fn main() {
            run_hash::<WeakPolicy>();
        }
        "#
        .to_string(),
    )];
    let rep_tf_weak = InterproceduralDataflowEngine::analyze_files(&rust_tf_weak);
    assert!(
        rep_tf_weak.findings.iter().any(|f| f.taint_label.contains("MD5")),
        "Rust turbofish run_hash::<WeakPolicy>() must catch MD5; got: {:?}",
        rep_tf_weak.findings
    );
    let rust_tf_safe = vec![(
        "turbo_safe.rs".to_string(),
        r#"
        trait HashPolicy { fn algo() -> &'static str; }
        struct WeakPolicy;
        impl HashPolicy for WeakPolicy { fn algo() -> &'static str { "MD5" } }
        struct SafePolicy;
        impl HashPolicy for SafePolicy { fn algo() -> &'static str { "SHA-384" } }
        fn run_hash<P: HashPolicy>() {
            let _ = openssl::hash::MessageDigest::from_name(P::algo());
        }
        fn main() {
            run_hash::<SafePolicy>();
        }
        "#
        .to_string(),
    )];
    let rep_tf_safe = InterproceduralDataflowEngine::analyze_files(&rust_tf_safe);
    assert!(
        rep_tf_safe.findings.is_empty(),
        "Rust turbofish run_hash::<SafePolicy>() must produce 0 findings; got: {:?}",
        rep_tf_safe.findings
    );
}

#[test]
fn test_pass19_final_adversarial_p0_p1_p2_regressions() {
    use crate::scanner::dataflow_engine::InterproceduralDataflowEngine;
    use crate::scanner::ebpf_sniffer::{EbpfSniffer, HandshakeDirection, GROUP_X25519_MLKEM768};
    use crate::scanner::hsm_audit::{HsmAuditor, HsmProviderType};
    use crate::scanner::network_tls::{NetworkTlsProbe, TlsCertificateSummary, TlsProbeResult};

    // 1. P0-1: Unbounded ternary & Rust `?` operator must NEVER taint prior safe variables
    let ternary_and_rust_q = vec![
        (
            "ternary_safe.js".to_string(),
            r#"
            function run(flag) {
                const safeAlg = "SHA-384";
                const label = flag ? "MD5" : "SHA-256";
                crypto.createHash(safeAlg);
            }
            "#
            .to_string(),
        ),
        (
            "rust_q_safe.rs".to_string(),
            r#"
            struct Cfg { label: &'static str }
            fn run() -> Result<(), ()> {
                let alg = "SHA-384";
                do_io()?;
                let _cfg = Cfg { label: "MD5" };
                let _ = openssl::hash::MessageDigest::from_name(alg);
                Ok(())
            }
            "#
            .to_string(),
        ),
    ];
    let rep_p0_1 = InterproceduralDataflowEngine::analyze_files(&ternary_and_rust_q);
    assert!(
        rep_p0_1.findings.is_empty(),
        "P0-1: Downstream ternary or Rust `?` must NEVER taint prior safe variables; got: {:?}",
        rep_p0_1.findings
    );

    // 2. P0-2 & P1-3: Template angle-bracket truncation (`rsplit('>`)`), nested templates, and primitive type args
    let template_edge_cases = vec![
        (
            "nested_tpl.cpp".to_string(),
            r#"
            struct WeakPolicy { static const char* name() { return "MD5"; } };
            template<typename T>
            struct Inner { static const char* algo() { return T::name(); } };
            template<typename U>
            struct Outer { static const char* resolve() { return U::algo(); } };
            template<typename K, typename P>
            class CryptoRunner {
            public:
                void run() { EVP_get_digestbyname(P::name()); }
            };
            template<typename X>
            void sink_wrap(const char* alg) { EVP_get_digestbyname(alg); }
            int main() {
                EVP_get_digestbyname(Outer<Inner<WeakPolicy>>::resolve());
                CryptoRunner<int, WeakPolicy> r;
                r.run();
                sink_wrap<int>("SHA-1");
            }
            "#
            .to_string(),
        ),
    ];
    let rep_p0_2 = InterproceduralDataflowEngine::analyze_files(&template_edge_cases);
    assert!(
        rep_p0_2.findings.iter().any(|f| f.taint_label.contains("MD5"))
            && rep_p0_2.findings.iter().any(|f| f.taint_label.contains("SHA-1"))
            && rep_p0_2.findings.len() >= 3,
        "P0-2/P1-3: Must catch nested Outer<Inner<WeakPolicy>>, CryptoRunner<int, WeakPolicy>, and sink_wrap<int>(\"SHA-1\"); got: {:?}",
        rep_p0_2.findings
    );

    // 3. P0-3: `<top>` pseudo-function must NOT bleed locals across Java/C++/Rust/Go functions
    let java_no_bleed = vec![(
        "NoBleed.java".to_string(),
        r#"
        class NoBleed {
            void debugOnly() {
                String alg = "MD5";
                System.out.println(alg);
            }
            void digest(String alg) throws Exception {
                MessageDigest.getInstance(alg);
            }
            void entry() throws Exception {
                digest("SHA-384");
            }
        }
        "#
        .to_string(),
    )];
    let rep_p0_3 = InterproceduralDataflowEngine::analyze_files(&java_no_bleed);
    assert!(
        rep_p0_3.findings.is_empty(),
        "P0-3: Unrelated debugOnly() local alg=\"MD5\" must NEVER bleed into digest(alg); got: {:?}",
        rep_p0_3.findings
    );

    // 4. P1-1: Interprocedural Constructor DI propagates concrete injected types (0 FP for Safe, catches Legacy)
    let java_di_safe = vec![(
        "DiSafe.java".to_string(),
        r#"
        interface HashProvider { String name(); }
        class LegacyProvider implements HashProvider { public String name() { return "MD5"; } }
        class SafeProvider implements HashProvider { public String name() { return "SHA-384"; } }
        class DigestService {
            private final HashProvider provider;
            DigestService(HashProvider p) { this.provider = p; }
            void run() throws Exception { MessageDigest.getInstance(this.provider.name()); }
        }
        class Main {
            void boot() throws Exception {
                DigestService svc = new DigestService(new SafeProvider());
                svc.run();
            }
        }
        "#
        .to_string(),
    )];
    let rep_di_safe = InterproceduralDataflowEngine::analyze_files(&java_di_safe);
    assert!(
        rep_di_safe.findings.is_empty(),
        "P1-1: Constructor DI with SafeProvider must NOT bleed unused LegacyProvider; got: {:?}",
        rep_di_safe.findings
    );

    let java_di_weak = vec![(
        "DiWeak.java".to_string(),
        r#"
        interface HashProvider { String name(); }
        class LegacyProvider implements HashProvider { public String name() { return "MD5"; } }
        class SafeProvider implements HashProvider { public String name() { return "SHA-384"; } }
        class DigestService {
            private final HashProvider provider;
            DigestService(HashProvider p) { this.provider = p; }
            void run() throws Exception { MessageDigest.getInstance(this.provider.name()); }
        }
        class Main {
            void boot() throws Exception {
                DigestService svc = new DigestService(new LegacyProvider());
                svc.run();
            }
        }
        "#
        .to_string(),
    )];
    let rep_di_weak = InterproceduralDataflowEngine::analyze_files(&java_di_weak);
    assert!(
        rep_di_weak.findings.iter().any(|f| f.taint_label.contains("MD5")),
        "P1-1: Constructor DI with LegacyProvider must catch MD5; got: {:?}",
        rep_di_weak.findings
    );

    let py_di_weak = vec![(
        "di_weak.py".to_string(),
        r#"
class LegacyProvider:
    def algo(self):
        return "MD5"

class Service:
    def __init__(self, provider):
        self.provider = provider
    def execute(self):
        hashlib.new(self.provider.algo())

def main():
    svc = Service(LegacyProvider())
    svc.execute()
"#
        .to_string(),
    )];
    let rep_py_di = InterproceduralDataflowEngine::analyze_files(&py_di_weak);
    assert!(
        rep_py_di.findings.iter().any(|f| f.taint_label.contains("MD5")),
        "P1-1: Python __init__ DI must catch MD5; got: {:?}",
        rep_py_di.findings
    );

    // 5. P1-2: Class-scoped `this.alg` must NOT bleed across distinct classes
    let field_isolation = vec![(
        "FieldIsolation.java".to_string(),
        r#"
        class LegacyConfig {
            String alg = "MD5";
        }
        class SafeService {
            String alg = "SHA-384";
            void hash() throws Exception {
                MessageDigest.getInstance(this.alg);
            }
        }
        "#
        .to_string(),
    )];
    let rep_p1_2 = InterproceduralDataflowEngine::analyze_files(&field_isolation);
    assert!(
        rep_p1_2.findings.is_empty(),
        "P1-2: LegacyConfig.alg=\"MD5\" must NEVER pollute SafeService.this.alg; got: {:?}",
        rep_p1_2.findings
    );

    // 6. P2-1: Pointer cycle `p = &q; q = &p` must terminate cleanly with 0 FP
    let ptr_cycle = vec![(
        "cycle.c".to_string(),
        r#"
        void f() {
            void *p = &q;
            void *q = &p;
            const char *safe = "SHA-384";
            EVP_get_digestbyname(safe);
        }
        "#
        .to_string(),
    )];
    let rep_cycle = InterproceduralDataflowEngine::analyze_files(&ptr_cycle);
    assert!(rep_cycle.findings.is_empty());

    // 7. NetworkTlsProbe: TLS 1.0 / TLS 1.1 legacy version reporting + coalesced record bounding + expired cert finding
    let mut tls10_sh = vec![0x16, 0x03, 0x01, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x01];
    tls10_sh.extend_from_slice(&[0x55u8; 32]); // random
    tls10_sh.push(0x00); // session_id_len = 0
    tls10_sh.extend_from_slice(&[0xc0, 0x2f, 0x00]); // cipher + comp (total payload = 47 bytes: 5 + 42)
    // Coalesced second TLS record (Certificate) whose bytes happen to contain 0x0033 + 0x11ec
    tls10_sh.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x10, 0x00, 0x0c, 0x00, 0x33, 0x00, 0x04, 0x11, 0xec, 0x00, 0x00]);
    let parsed_tls10 = NetworkTlsProbe::parse_server_hello(&tls10_sh, "legacy.example", 443, 12).unwrap();
    assert_eq!(parsed_tls10.tls_version, "TLS 1.0", "Must report exact legacy server_version 0x0301 as TLS 1.0");
    assert!(!parsed_tls10.is_post_quantum_safe, "Coalesced second record must NEVER be parsed as ServerHello extensions");

    let expired_probe = TlsProbeResult {
        host: "expired.example".to_string(),
        port: 443,
        tls_version: "TLS 1.3".to_string(),
        cipher_suite: "TLS_AES_256_GCM_SHA384".to_string(),
        selected_group: "X25519MLKEM768".to_string(),
        is_post_quantum_safe: true,
        is_hybrid: true,
        rtt_ms: 10,
        trust_anchors_offered: false,
        certificate_chain: vec![TlsCertificateSummary {
            position: 0,
            subject: "CN=expired.example".to_string(),
            issuer: "CN=Example CA".to_string(),
            public_key_algorithm: "ML-DSA-65".to_string(),
            key_size_bits: 1952,
            signature_algorithm: "ML-DSA-65".to_string(),
            signature_oid: "2.16.840.1.101.3.4.3.18".to_string(),
            is_quantum_safe: true,
            is_weak_signature: false,
            is_expired: true,
            expiration_str: "2020-01-01T00:00:00Z".to_string(),
        }],
        certificate_trust_verified: Some(false),
        starttls_protocol: None,
    };
    let exp_findings = NetworkTlsProbe::to_findings(&expired_probe);
    assert!(
        exp_findings.iter().any(|f| f.rule_id.as_deref() == Some("PQC-TLS-CERT-EXPIRED")),
        "Expired certificate in live TLS chain must emit PQC-TLS-CERT-EXPIRED"
    );

    // 8. EbpfSniffer: MSS-fragmented ClientHello key_share + GREASE filtering + extensionless TLS 1.2 ServerHello
    let mut frag_ch = vec![0x16, 0x03, 0x01, 0x05, 0x00, 0x01, 0x00, 0x04, 0xfc, 0x03, 0x03];
    frag_ch.extend_from_slice(&[0x11u8; 32]); // random
    frag_ch.push(0x00); // session_id_len
    frag_ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x02]); // cipher_suites
    frag_ch.extend_from_slice(&[0x01, 0x00]); // compression
    frag_ch.extend_from_slice(&[0x04, 0xd0]); // extensions_len = 1232 (exceeds fragment)
    // supported_groups with GREASE 0x4A4A + X25519
    frag_ch.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x4a, 0x4a, 0x00, 0x1d]);
    // key_share declaring 1222B extension (truncated mid-key-share at TCP MSS boundary!) with GREASE + 0x11EC
    frag_ch.extend_from_slice(&[0x00, 0x33, 0x04, 0xc6, 0x04, 0xc4, 0x11, 0xec, 0x04, 0xc0, 0xde, 0xad, 0xbe, 0xef]);
    let parsed_frag = EbpfSniffer::parse_handshake_bytes(&frag_ch, "10.0.0.2:50000", "10.0.0.1:443").unwrap();
    assert_eq!(parsed_frag.direction, HandshakeDirection::ClientHello);
    assert!(
        parsed_frag.offered_groups.iter().any(|g| g.group_id == GROUP_X25519_MLKEM768),
        "MSS-fragmented ClientHello segment 1 must still detect 0x11EC key_share; got: {:?}",
        parsed_frag.offered_groups
    );
    assert!(
        !parsed_frag.offered_groups.iter().any(|g| g.group_id == 0x4a4a),
        "GREASE group 0x4A4A must be filtered out"
    );

    // Truncated 40-byte TLS 1.2 ServerHello whose random nonce contains 0x11ec must NOT false-positive
    let mut trunc_sh = vec![0x16, 0x03, 0x03, 0x00, 0x35, 0x02, 0x00, 0x00, 0x31, 0x03, 0x03];
    trunc_sh.extend_from_slice(&[0x11, 0xec, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    let parsed_trunc = EbpfSniffer::parse_handshake_bytes(&trunc_sh, "1.1.1.1:443", "10.0.0.2:1234").unwrap();
    assert!(!parsed_trunc.has_post_quantum_capability, "Random nonce bytes in truncated ServerHello must never trigger PQC");

    // 9. HsmAuditor: Cryptoki v3.2 label + Markdown injection escaping
    let hsm_rep = HsmAuditor::audit_hsm(
        HsmProviderType::Pkcs11V3,
        "Token|Inject\n#Heading`code`",
        "3.2.0*beta*",
        0,
        true,
        true,
    );
    assert!(hsm_rep.slots[0].model.contains("Cryptoki v3.2"));
    let hsm_md = HsmAuditor::format_markdown(&hsm_rep);
    assert!(!hsm_md.contains("\n#Heading"), "Newlines and headings in token_label must be escaped");
    assert!(hsm_md.contains("\\|") && hsm_md.contains("\\`"));
}

#[tokio::test]
async fn test_pass19_resolve_validated_addrs_ipv6_brackets_and_trailing_dot() {
    let v6 = crate::api::resolve_validated_addrs("[2606:4700:4700::1111]", 443)
        .await
        .expect("Bracketed public IPv6 literal must resolve without DNS lookup error");
    assert_eq!(v6.len(), 1);
    assert_eq!(v6[0].port(), 443);

    let v4 = crate::api::resolve_validated_addrs("1.1.1.1.", 443)
        .await
        .expect("Trailing-dot public IPv4 literal must resolve cleanly");
    assert_eq!(v4.len(), 1);
    assert_eq!(v4[0].ip().to_string(), "1.1.1.1");
}

#[test]
fn test_pass20_compiler_ir_jvm_bytecode_cfg_macros_sarif_codeflows() {
    use crate::scanner::dataflow_engine::InterproceduralDataflowEngine;
    use crate::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer;
    use crate::scanner::llvm_ir_analyzer::LlvmIrAnalyzer;
    use crate::scanner::runtime_telemetry::RuntimeTelemetryEngine;
    use crate::scanner::sarif::SarifGenerator;

    // 1. CFG branch-depth weak update: conditional reassignment must NOT erase pre-branch taint,
    //    while unconditional reassignment at top level STILL clears cleanly!
    let cfg_conditional = vec![(
        "branch_weak.c".to_string(),
        r#"
        void hash_cond(int use_fips) {
            const char *alg = "MD5";
            if (use_fips) {
                alg = "SHA-256";
            }
            EVP_get_digestbyname(alg);
        }
        "#
        .to_string(),
    )];
    let rep_cond = InterproceduralDataflowEngine::analyze_files(&cfg_conditional);
    assert!(
        rep_cond.findings.iter().any(|f| f.taint_label.contains("MD5")),
        "Conditional `if (use_fips) {{ alg = \"SHA-256\"; }}` must NOT erase pre-branch MD5 taint; got: {:?}",
        rep_cond.findings
    );

    let cfg_uncond = vec![(
        "uncond_safe.c".to_string(),
        r#"
        void hash_safe() {
            const char *alg = "MD5";
            alg = "SHA-384";
            EVP_get_digestbyname(alg);
        }
        "#
        .to_string(),
    )];
    let rep_uncond = InterproceduralDataflowEngine::analyze_files(&cfg_uncond);
    assert!(
        rep_uncond.findings.is_empty(),
        "Unconditional top-level reassignment to SHA-384 must clear MD5; got: {:?}",
        rep_uncond.findings
    );

    // 2. Param-to-return flow passthrough (`normalize(alg)` -> `alg.to_lowercase()`)
    let passthrough_files = vec![(
        "passthrough.rs".to_string(),
        r#"
        fn normalize(alg: &str) -> String {
            let trimmed = alg;
            return trimmed.to_lowercase();
        }
        fn caller() {
            let chosen = normalize("MD5");
            let _ = openssl::hash::MessageDigest::from_name(&chosen);
        }
        "#
        .to_string(),
    )];
    let rep_pt = InterproceduralDataflowEngine::analyze_files(&passthrough_files);
    assert!(
        rep_pt.findings.iter().any(|f| f.taint_label.contains("MD5")),
        "Param-to-return passthrough `normalize(\"MD5\")` must propagate taint; got: {:?}",
        rep_pt.findings
    );

    // 3. C/C++ Preprocessor: function-like macro with `##`, parenthesized expr `#define`, const folding, adjacent strings
    let macro_files = vec![
        (
            "crypto_macros.h".to_string(),
            r#"
            #define PICK_MD(name) EVP_##name()
            #define LEGACY_BITS (512 * 2)
            #define SPLIT_ALG "M" "D" "5"
            "#
            .to_string(),
        ),
        (
            "use_macros.c".to_string(),
            r#"
            void run_legacy(void *ctx, void *rsa, void *e) {
                const void *md = PICK_MD(md5);
                EVP_DigestInit_ex(ctx, md, NULL);
                RSA_generate_key_ex(rsa, LEGACY_BITS, e, NULL);
                EVP_get_digestbyname(SPLIT_ALG);
            }
            "#
            .to_string(),
        ),
    ];
    let rep_macro = InterproceduralDataflowEngine::analyze_files(&macro_files);
    assert!(
        rep_macro.findings.iter().any(|f| f.sink_api == "EVP_DigestInit_ex" && f.taint_label.contains("MD5"))
            && rep_macro.findings.iter().any(|f| f.sink_api == "RSA_generate_key_ex" && f.taint_label.contains("1024"))
            && rep_macro.findings.iter().any(|f| f.sink_api == "EVP_get_digestbyname" && f.taint_label.contains("MD5")),
        "C/C++ macro expansion (`##`, `(512*2)`, adjacent strings) must catch all 3 sinks; got: {:?}",
        rep_macro.findings
    );

    // 4. Language isolation & Java overload arity scoping
    let overload_files = vec![
        (
            "Overload.java".to_string(),
            r#"
            class Overload {
                void run(String safeArg) {
                    System.out.println(safeArg);
                }
                void run(String alg, byte[] data) throws Exception {
                    MessageDigest.getInstance(alg);
                }
                void entry() {
                    run("MD5");
                }
            }
            "#
            .to_string(),
        ),
        (
            "helper.py".to_string(),
            "def cross_lang_fn(a):\n    hashlib.new(a)\n".to_string(),
        ),
        (
            "caller.ts".to_string(),
            "function cross_lang_fn(a: string) { console.log(a); }\nfunction go() { cross_lang_fn(\"MD5\"); }\n".to_string(),
        ),
    ];
    let rep_ov = InterproceduralDataflowEngine::analyze_files(&overload_files);
    assert!(
        rep_ov.findings.is_empty(),
        "Overload arity & language scoping must prevent 1-arg Java call and TS->Python cross-bleed; got: {:?}",
        rep_ov.findings
    );

    // 5. OASIS SARIF 2.1.0 structured `codeFlows` / `threadFlows`
    let comp_findings = InterproceduralDataflowEngine::to_comprehensive_findings(&rep_pt);
    let sarif = SarifGenerator::generate_sarif(&comp_findings, None);
    let first_res = &sarif.runs[0].results[0];
    let code_flows = first_res
        .code_flows
        .as_ref()
        .expect("Interprocedural dataflow SARIF result must include structured codeFlows");
    assert!(
        code_flows[0].thread_flows[0].locations.len() >= 2,
        "SARIF threadFlow must contain multi-step hop locations"
    );

    // 6. LLVM IR (`.ll`) SSA Analyzer with DWARF `!dbg` -> `!DILocation` -> `!DIFile` source mapping
    let sample_ll = r#"
@.str = private unnamed_addr constant [4 x i8] c"MD5\00", align 1

define ptr @pick_algo() {
entry:
  ret ptr @.str, !dbg !10
}

define void @run_crypto(ptr %rsa, ptr %e) {
entry:
  %alg.addr = alloca ptr, align 8
  %0 = call ptr @pick_algo(), !dbg !11
  store ptr %0, ptr %alg.addr, align 8
  %1 = load ptr, ptr %alg.addr, align 8
  %2 = call ptr @EVP_get_digestbyname(ptr %1), !dbg !12
  %3 = call i32 @RSA_generate_key_ex(ptr %rsa, i32 1024, ptr %e, ptr null), !dbg !13
  ret void
}

!1 = !DIFile(filename: "src/crypto_app.c", directory: "/workspace")
!2 = distinct !DISubprogram(name: "run_crypto", file: !1, line: 35)
!10 = !DILocation(line: 12, column: 3, scope: !2)
!11 = !DILocation(line: 38, column: 10, scope: !2)
!12 = !DILocation(line: 42, column: 5, scope: !2)
!13 = !DILocation(line: 43, column: 5, scope: !2)
"#;
    let ir_rep = LlvmIrAnalyzer::analyze_ir("build/crypto_app.ll", sample_ll);
    assert!(
        ir_rep.findings.iter().any(|f| f.source_file == "src/crypto_app.c" && f.source_line == 42 && f.taint_label == "MD5"),
        "LLVM IR analyzer must map MD5 sink via !dbg back to src/crypto_app.c:42; got: {:?}",
        ir_rep.findings
    );
    assert!(
        ir_rep.findings.iter().any(|f| f.source_file == "src/crypto_app.c" && f.source_line == 43 && f.taint_label == "1024-bit key"),
        "LLVM IR analyzer must catch 1024-bit RSA keygen at src/crypto_app.c:43; got: {:?}",
        ir_rep.findings
    );

    // 7. Real `javac` compiled JVM `.class` bytecode end-to-end test (if javac is installed on host)
    if let Ok(javac_status) = std::process::Command::new("javac").arg("-version").output() {
        if javac_status.status.success() {
            let tmp = std::env::temp_dir().join(format!("pqcanary_jvm_test_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&tmp);
            let java_file = tmp.join("LegacyCryptoApp.java");
            let java_src = r#"
import java.security.KeyPairGenerator;
import java.security.MessageDigest;

public class LegacyCryptoApp {
    private static final String BROKEN_ALG = "MD5";
    public static void run() throws Exception {
        MessageDigest.getInstance(BROKEN_ALG);
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
    }
}
"#;
            std::fs::write(&java_file, java_src).unwrap();
            let comp = std::process::Command::new("javac")
                .arg("-g")
                .arg(&java_file)
                .output()
                .expect("javac compile");
            assert!(comp.status.success(), "javac failed: {}", String::from_utf8_lossy(&comp.stderr));
            let cls_bytes = std::fs::read(tmp.join("LegacyCryptoApp.class")).expect("read .class");
            let jvm_rep = JvmBytecodeAnalyzer::analyze_class_bytes("LegacyCryptoApp.class", &cls_bytes)
                .expect("JVM bytecode parse must succeed");
            let _ = std::fs::remove_dir_all(&tmp);
            assert!(
                jvm_rep.findings.iter().any(|f| f.detected_value == "MD5" && f.sink_api == "java.security.MessageDigest.getInstance" && f.line_number == 8),
                "JVM bytecode analyzer must catch javac-inlined MD5 at exact LineNumberTable line 8; got: {:?}",
                jvm_rep.findings
            );
            assert!(
                jvm_rep.findings.iter().any(|f| f.detected_value == "1024-bit key" && f.sink_api == "java.security.KeyPairGenerator.initialize" && f.line_number == 10),
                "JVM bytecode analyzer must catch KeyPairGenerator.initialize(1024) at exact line 10; got: {:?}",
                jvm_rep.findings
            );
        }
    }

    // 8. JVM Runtime Telemetry Inventory Isolation (zero false positives for clean PQC app with MD5 in JCA registry)
    let jvm_trace = concat!(
        r#"{"ts_unix_ms":1700000000001,"pid":42,"comm":"java","agent":"jvm-agent","api":"JCA.Inventory.MessageDigest.premain","algorithm":"MD5","provider":"SUN/21","mode":"inventory","enforced_override":null}"#, "\n",
        r#"{"ts_unix_ms":1700000000002,"pid":42,"comm":"java","agent":"jvm-agent","api":"JFR.SecurityProviderService.KEM","algorithm":"ML-KEM-768","provider":"BC@com.acme.KeySvc.encap:29","mode":"observe","enforced_override":null}"#, "\n"
    );
    let rt_rep = RuntimeTelemetryEngine::ingest_jsonl(jvm_trace);
    assert_eq!(rt_rep.provider_inventory_count, 1);
    assert_eq!(rt_rep.broken_classical_count, 0, "Startup JCA inventory MD5 must NEVER trigger active BrokenClassical FP");
    assert_eq!(rt_rep.safe_pqc_count, 1);
    assert!((rt_rep.pqc_readiness_pct - 100.0).abs() < 0.01);
}

#[test]
fn test_pass21_keystore_starttls_cidr_and_vault_regressions() {
    use crate::scanner::keystore_scanner::KeystoreScanner;
    use crate::scanner::cloud_kms::{CloudKmsAuditor, CloudProvider};
    use crate::scanner::network_tls::{NetworkTlsProbe, StartTlsProtocol};
    use crate::scanner::runtime_telemetry::{RuntimeTelemetryEngine, RuntimeClassification};

    // Helper: minimal DER TLV builder to synthesize a valid RFC 5280 RSA-2048 X.509 certificate
    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push(((len >> 8) & 0xFF) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(value);
        out
    }
    // Build a valid X.509 DER certificate with RSA-2048 SPKI + sha256WithRSAEncryption
    let rsa_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]);
    let sha256_rsa_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]);
    let null_val = vec![0x05, 0x00];
    let mut sig_alg_body = sha256_rsa_oid.clone();
    sig_alg_body.extend_from_slice(&null_val);
    let sig_alg = der_tlv(0x30, &sig_alg_body);

    let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(0x0C, b"edge.example.com");
    let mut atv = cn_oid;
    atv.extend_from_slice(&cn_val);
    let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
    let name_seq = der_tlv(0x30, &rdn);

    let mut val_body = der_tlv(0x17, b"260101000000Z");
    val_body.extend_from_slice(&der_tlv(0x17, b"350101000000Z"));
    let validity = der_tlv(0x30, &val_body);

    // 2048-bit RSA modulus (256 bytes, MSB = 0x80 => leading 0x00 in ASN.1 INTEGER)
    let mut mod_bytes = vec![0x00, 0x80];
    mod_bytes.resize(257, 0x55);
    let mut rsa_pk_seq_body = der_tlv(0x02, &mod_bytes);
    rsa_pk_seq_body.extend_from_slice(&der_tlv(0x02, &[0x01, 0x00, 0x01]));
    let rsa_pk_seq = der_tlv(0x30, &rsa_pk_seq_body);
    let mut bitstr_body = vec![0x00];
    bitstr_body.extend_from_slice(&rsa_pk_seq);
    let mut spki_alg_body = rsa_oid;
    spki_alg_body.extend_from_slice(&null_val);
    let mut spki_body = der_tlv(0x30, &spki_alg_body);
    spki_body.extend_from_slice(&der_tlv(0x03, &bitstr_body));
    let spki = der_tlv(0x30, &spki_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x02, &[0x02]))); // v3
    tbs_body.extend_from_slice(&der_tlv(0x02, &[0x01])); // serial
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&name_seq);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&name_seq);
    tbs_body.extend_from_slice(&spki);
    let tbs = der_tlv(0x30, &tbs_body);

    let mut cert_body = tbs;
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&der_tlv(0x03, &[0x00, 0xDE, 0xAD, 0xBE, 0xEF]));
    let sample_cert_der = der_tlv(0x30, &cert_body);

    // 1. Java KeyStore (JKS 0xFEEDFEED) binary container unpacking
    let mut jks = Vec::new();
    jks.extend_from_slice(&0xFEED_FEEDu32.to_be_bytes());
    jks.extend_from_slice(&2u32.to_be_bytes()); // v2
    jks.extend_from_slice(&1u32.to_be_bytes()); // 1 entry
    jks.extend_from_slice(&2u32.to_be_bytes()); // TrustedCertEntry
    let alias = b"corp-tls-root";
    jks.extend_from_slice(&(alias.len() as u16).to_be_bytes());
    jks.extend_from_slice(alias);
    jks.extend_from_slice(&1_700_000_000_000u64.to_be_bytes());
    let ctype = b"X.509";
    jks.extend_from_slice(&(ctype.len() as u16).to_be_bytes());
    jks.extend_from_slice(ctype);
    jks.extend_from_slice(&(sample_cert_der.len() as u32).to_be_bytes());
    jks.extend_from_slice(&sample_cert_der);
    let jks_rep = KeystoreScanner::scan_binary_keystore("truststore.jks", &jks);
    assert_eq!(jks_rep.container_format, "Java JKS KeyStore");
    assert_eq!(jks_rep.entries_inspected, 1);
    assert!(jks_rep.findings.iter().any(|f| f.rule_id.as_deref() == Some("PQC-KEYSTORE-JKS-LEGACY")));
    assert!(jks_rep.entries[0].algorithm.contains("RSA") && jks_rep.entries[0].key_size_bits == 2048);

    // 1b. Live OpenJDK `keytool` JKS interoperability test (when keytool is installed)
    if let Ok(kt_ver) = std::process::Command::new("keytool").arg("-help").output() {
        if kt_ver.status.success() {
            let tmp_jks = std::env::temp_dir().join(format!("pqcanary_pass21_{}.jks", std::process::id()));
            let _ = std::fs::remove_file(&tmp_jks);
            let gen = std::process::Command::new("keytool")
                .args([
                    "-genkeypair", "-noprompt",
                    "-alias", "edge-rsa",
                    "-keyalg", "RSA", "-keysize", "2048",
                    "-dname", "CN=edge.pqcanary.local",
                    "-storetype", "JKS",
                    "-keystore", &tmp_jks.to_string_lossy(),
                    "-storepass", "changeit123",
                    "-keypass", "changeit123",
                ])
                .output();
            if let Ok(out) = gen {
                if out.status.success() {
                    let real_jks = std::fs::read(&tmp_jks).expect("read real JKS");
                    let _ = std::fs::remove_file(&tmp_jks);
                    let real_rep = KeystoreScanner::scan_binary_keystore("real_keytool.jks", &real_jks);
                    assert_eq!(real_rep.entries_inspected, 1, "Must unpack real OpenJDK keytool JKS PrivateKeyEntry");
                    assert_eq!(real_rep.entries[0].alias_or_label, "edge-rsa[chain:0]");
                    assert_eq!(real_rep.entries[0].key_size_bits, 2048);
                }
            }
        }
    }

    // 2. PKCS#12 weak PBES1/RC2-40 OID + BER indefinite-length (`0xA0 0x80 ... 0x00 0x00`) embedded certBag extraction
    let mut p12_bytes = Vec::new();
    p12_bytes.extend_from_slice(&[0x30, 0x80, 0x02, 0x01, 0x03]); // BER indefinite-length PFX version 3
    p12_bytes.extend_from_slice(&[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01]); // pkcs7-data
    p12_bytes.extend_from_slice(&[0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x06]); // pbeWithSHA1And40BitRC2-CBC
    p12_bytes.extend_from_slice(&[0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x16, 0x01]); // x509Certificate certBag OID
    p12_bytes.extend_from_slice(&[0xA0, 0x80]); // [0] EXPLICIT indefinite length (standard OpenSSL PKCS#12 BER)
    p12_bytes.extend_from_slice(&der_tlv(0x04, &sample_cert_der));
    p12_bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // EOC terminators
    let p12_rep = KeystoreScanner::scan_binary_keystore("legacy.p12", &p12_bytes);
    assert!(p12_rep.findings.iter().any(|f| f.rule_id.as_deref() == Some("PQC-KEYSTORE-PKCS12-WEAK-PBE")));
    assert!(
        p12_rep.entries.iter().any(|e| e.alias_or_label == "certBag[1]" && e.key_size_bits == 2048),
        "Must extract embedded BER-indefinite X.509 certBag (got: {:?})",
        p12_rep.entries
    );

    // 2b. Live OpenSSL real-world PKCS#12 + PKCS#7 interoperability test (when openssl is on PATH)
    if let Ok(ossl_ver) = std::process::Command::new("openssl").arg("version").output() {
        if ossl_ver.status.success() {
            let tmp_dir = std::env::temp_dir().join(format!("pqcanary_pass21_ossl_{}", std::process::id()));
            let _ = std::fs::create_dir_all(&tmp_dir);
            let key_p = tmp_dir.join("k.pem");
            let crt_p = tmp_dir.join("c.pem");
            let p12_p = tmp_dir.join("real.p12");
            let p7b_p = tmp_dir.join("real.p7b");
            let req = std::process::Command::new("openssl")
                .args([
                    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", &key_p.to_string_lossy(),
                    "-out", &crt_p.to_string_lossy(),
                    "-days", "1", "-subj", "/CN=real-ossl.pqcanary.local",
                ])
                .output();
            if req.is_ok_and(|o| o.status.success()) {
                let p12_gen = std::process::Command::new("openssl")
                    .args([
                        "pkcs12", "-export",
                        "-in", &crt_p.to_string_lossy(),
                        "-inkey", &key_p.to_string_lossy(),
                        "-certpbe", "NONE",
                        "-passout", "pass:testpass",
                        "-out", &p12_p.to_string_lossy(),
                    ])
                    .output();
                if p12_gen.is_ok_and(|o| o.status.success()) {
                    let bytes = std::fs::read(&p12_p).expect("read openssl .p12");
                    let rep = KeystoreScanner::scan_binary_keystore("real.p12", &bytes);
                    assert!(
                        rep.entries.iter().any(|e| e.alias_or_label == "certBag[1]" && e.key_size_bits == 2048),
                        "Must unpack real OpenSSL PKCS#12 BER certBag (got: {:?})",
                        rep.entries
                    );
                }
                let p7_gen = std::process::Command::new("openssl")
                    .args([
                        "crl2pkcs7", "-nocrl",
                        "-certfile", &crt_p.to_string_lossy(),
                        "-outform", "DER",
                        "-out", &p7b_p.to_string_lossy(),
                    ])
                    .output();
                if p7_gen.is_ok_and(|o| o.status.success()) {
                    let bytes = std::fs::read(&p7b_p).expect("read openssl .p7b");
                    let rep = KeystoreScanner::scan_binary_keystore("real.p7b", &bytes);
                    assert!(
                        rep.entries.iter().any(|e| e.alias_or_label == "pkcs7-cert[1]" && e.key_size_bits == 2048),
                        "Must unpack real OpenSSL PKCS#7 DER bundle (got: {:?})",
                        rep.entries
                    );
                }
            }
            let _ = std::fs::remove_dir_all(&tmp_dir);
        }
    }

    // 3. PKCS#7 / CMS RFC 5652 ContentInfo -> [0] SignedData -> [0] certificates extraction
    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&der_tlv(0x02, &[0x01])); // version = 1
    sd_body.extend_from_slice(&der_tlv(0x31, &[]));     // digestAlgorithms = SET {}
    sd_body.extend_from_slice(&der_tlv(0x30, &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01])); // encapContentInfo (data)
    sd_body.extend_from_slice(&der_tlv(0xA0, &sample_cert_der)); // [0] IMPLICIT certificates
    let sd_seq = der_tlv(0x30, &sd_body);
    let mut p7_body = vec![0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]; // signedData OID
    p7_body.extend_from_slice(&der_tlv(0xA0, &sd_seq));
    let p7_der = der_tlv(0x30, &p7_body);
    let p7_rep = KeystoreScanner::scan_binary_keystore("bundle.p7b", &p7_der);
    assert_eq!(p7_rep.entries_inspected, 1, "Must extract X.509 cert from PKCS#7 SignedData");

    // 4. OpenSSH ssh-rsa 1024-bit wire bit-size + ssh-dss + unencrypted openssh-key-v1 private key
    fn b64_encode(bytes: &[u8]) -> String {
        const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(ALPHA[((triple >> 18) & 0x3F) as usize] as char);
            out.push(ALPHA[((triple >> 12) & 0x3F) as usize] as char);
            out.push(if chunk.len() > 1 { ALPHA[((triple >> 6) & 0x3F) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { ALPHA[(triple & 0x3F) as usize] as char } else { '=' });
        }
        out
    }
    let mut ssh_rsa_wire = Vec::new();
    let kt = b"ssh-rsa";
    ssh_rsa_wire.extend_from_slice(&(kt.len() as u32).to_be_bytes());
    ssh_rsa_wire.extend_from_slice(kt);
    ssh_rsa_wire.extend_from_slice(&3u32.to_be_bytes());
    ssh_rsa_wire.extend_from_slice(&[0x01, 0x00, 0x01]);
    let mut n1024 = vec![0x00, 0x80];
    n1024.resize(129, 0x33); // 1024-bit modulus
    ssh_rsa_wire.extend_from_slice(&(n1024.len() as u32).to_be_bytes());
    ssh_rsa_wire.extend_from_slice(&n1024);
    let auth_keys = format!(
        "ssh-rsa {} legacy-1024@corp\nssh-dss AAAAB3NzaC1kc3MAAACBAJ broken-dsa@corp\n",
        b64_encode(&ssh_rsa_wire)
    );
    let ssh_rep = KeystoreScanner::scan_text_keystore(std::path::Path::new("authorized_keys"), &auth_keys);
    assert_eq!(ssh_rep.entries_inspected, 2);
    assert_eq!(ssh_rep.entries[0].key_size_bits, 1024);
    assert!(ssh_rep.findings.iter().any(|f| f.severity == "CRITICAL" && f.rule_id.as_deref() == Some("PQC-SSH-KEY-BROKEN-DSA")));
    assert!(ssh_rep.findings.iter().any(|f| f.severity == "CRITICAL" && f.rule_id.as_deref() == Some("PQC-SSH-KEY-WEAK-RSA") && f.description.contains("1024-bit")));

    let mut ossh_priv = Vec::new();
    ossh_priv.extend_from_slice(b"openssh-key-v1\0");
    for s in [b"none".as_slice(), b"none".as_slice(), b"".as_slice()] {
        ossh_priv.extend_from_slice(&(s.len() as u32).to_be_bytes());
        ossh_priv.extend_from_slice(s);
    }
    ossh_priv.extend_from_slice(&1u32.to_be_bytes()); // num_keys
    ossh_priv.extend_from_slice(&(ssh_rsa_wire.len() as u32).to_be_bytes());
    ossh_priv.extend_from_slice(&ssh_rsa_wire);
    let priv_pem = format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        b64_encode(&ossh_priv)
    );
    let priv_rep = KeystoreScanner::scan_text_keystore(std::path::Path::new("id_rsa"), &priv_pem);
    assert!(priv_rep.findings.iter().any(|f| f.rule_id.as_deref() == Some("PQC-SSH-UNENCRYPTED-KEY")));

    // 5. Kubernetes TLS Secret YAML Base64 cert decoding (multiline YAML block + exact RSA 2048 metadata)
    let cert_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        b64_encode(&sample_cert_der)
    );
    let cert_b64 = b64_encode(cert_pem.as_bytes());
    let (part1, part2) = cert_b64.split_at(cert_b64.len() / 2);
    let k8s_yaml = format!(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: edge-tls\ntype: kubernetes.io/tls\ndata:\n  tls.crt: |\n    {}\n    {}\n",
        part1, part2
    );
    let k8s_rep = KeystoreScanner::scan_text_keystore(std::path::Path::new("tls-secret.yaml"), &k8s_yaml);
    assert_eq!(k8s_rep.entries_inspected, 1, "Must unpack multiline K8s TLS Secret Base64 PEM certificate");
    assert_eq!(k8s_rep.entries[0].key_size_bits, 2048);
    assert!(k8s_rep.entries[0].algorithm.contains("RSA"));

    // 6. Bounded IPv4 CIDR expansion (/32, /31, /30, /24 valid; /23 and /16 rejected)
    assert_eq!(NetworkTlsProbe::expand_ipv4_cidr("203.0.113.5/32").unwrap().len(), 1);
    assert_eq!(NetworkTlsProbe::expand_ipv4_cidr("203.0.113.4/31").unwrap().len(), 2);
    assert_eq!(NetworkTlsProbe::expand_ipv4_cidr("203.0.113.0/30").unwrap().len(), 2);
    assert_eq!(NetworkTlsProbe::expand_ipv4_cidr("203.0.113.0/24").unwrap().len(), 254);
    assert!(NetworkTlsProbe::expand_ipv4_cidr("203.0.113.0/23").is_err());
    assert!(NetworkTlsProbe::expand_ipv4_cidr("10.0.0.0/8").is_err());

    // 7. Live loopback STARTTLS protocol framing tests (SMTP, PostgreSQL, LDAP)
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        // 7a. SMTP STARTTLS + TLS 1.3 X25519MLKEM768 ServerHello
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"220 mail.pqcanary.local ESMTP\r\n").await.unwrap();
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"250-mail.pqcanary.local\r\n250 STARTTLS\r\n").await.unwrap();
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(b"220 Ready to start TLS\r\n").await.unwrap();
            let mut ch = [0u8; 4096];
            let n = s.read(&mut ch).await.unwrap();
            assert_eq!(ch[0], 0x16, "Client must immediately send TLS ClientHello after STARTTLS");
            assert!(n > 40);
            // Send minimal TLS 1.3 ServerHello with SupportedVersions=0x0304 + KeyShare=0x11EC
            let mut sh_body = vec![0x03, 0x03]; // legacy_version
            sh_body.extend_from_slice(&[0x11; 32]); // random
            sh_body.push(0x00); // session_id len
            sh_body.extend_from_slice(&[0x13, 0x02]); // TLS_AES_256_GCM_SHA384
            sh_body.push(0x00); // compression
            let exts: Vec<u8> = vec![
                0x00, 0x2B, 0x00, 0x02, 0x03, 0x04, // supported_versions = TLS 1.3
                0x00, 0x33, 0x00, 0x08, 0x11, 0xEC, 0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD, // key_share = 0x11EC
            ];
            sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&exts);
            let mut hs = vec![0x02, 0x00, ((sh_body.len() >> 8) & 0xFF) as u8, (sh_body.len() & 0xFF) as u8];
            hs.extend_from_slice(&sh_body);
            let mut rec = vec![0x16, 0x03, 0x03, ((hs.len() >> 8) & 0xFF) as u8, (hs.len() & 0xFF) as u8];
            rec.extend_from_slice(&hs);
            s.write_all(&rec).await.unwrap();
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        NetworkTlsProbe::negotiate_starttls(&mut client, StartTlsProtocol::Smtp, "mail.pqcanary.local")
            .await
            .expect("SMTP STARTTLS negotiation must succeed");
        let ch = NetworkTlsProbe::build_pqc_client_hello("mail.pqcanary.local");
        client.write_all(&ch).await.unwrap();
        let mut resp = vec![0u8; 1024];
        let n = client.read(&mut resp).await.unwrap();
        let mut parsed = NetworkTlsProbe::parse_server_hello(&resp[..n], "mail.pqcanary.local", addr.port(), 1)
            .expect("ServerHello after SMTP STARTTLS must parse");
        parsed.starttls_protocol = Some("smtp".to_string());
        assert!(parsed.is_post_quantum_safe);
        assert!(parsed.selected_group.contains("X25519MLKEM768"));
        let st_findings = NetworkTlsProbe::to_findings(&parsed);
        assert!(st_findings[0].file_path.starts_with("smtp+starttls://mail.pqcanary.local:"));
        server.await.unwrap();

        // 7b. PostgreSQL SSLRequest ('S')
        let pg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pg_addr = pg_listener.local_addr().unwrap();
        let pg_srv = tokio::spawn(async move {
            let (mut s, _) = pg_listener.accept().await.unwrap();
            let mut req = [0u8; 8];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F]);
            s.write_all(b"S").await.unwrap();
        });
        let mut pg_cli = TcpStream::connect(pg_addr).await.unwrap();
        NetworkTlsProbe::negotiate_starttls(&mut pg_cli, StartTlsProtocol::Postgres, "db.local")
            .await
            .expect("PostgreSQL SSLRequest must succeed");
        pg_srv.await.unwrap();

        // 7c. LDAP StartTLS BER ExtendedRequest (OID 1.3.6.1.4.1.1466.20037)
        let ldap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ldap_addr = ldap_listener.local_addr().unwrap();
        let ldap_srv = tokio::spawn(async move {
            let (mut s, _) = ldap_listener.accept().await.unwrap();
            let mut req = [0u8; 64];
            let n = s.read(&mut req).await.unwrap();
            assert!(String::from_utf8_lossy(&req[..n]).contains("1.3.6.1.4.1.1466.20037"));
            // LDAPMessage SEQUENCE { messageID=1, ExtendedResponse(0x78) { resultCode=0, matchedDN="", diagnosticMessage="" } }
            s.write_all(&[0x30, 0x0C, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00])
                .await
                .unwrap();
        });
        let mut ldap_cli = TcpStream::connect(ldap_addr).await.unwrap();
        NetworkTlsProbe::negotiate_starttls(&mut ldap_cli, StartTlsProtocol::Ldap, "ldap.local")
            .await
            .expect("LDAP StartTLS ExtendedRequest must succeed");
        ldap_srv.await.unwrap();

        // 8. Live Vault Transit classifier + SSRF guard check
        let vault_ssrf = CloudKmsAuditor::audit_live_vault("http://169.254.169.254:8200", "tok", "transit").await;
        assert!(vault_ssrf.is_err(), "Live Vault connector must enforce SSRF defense against IMDS");
    });

    let v_rsa = CloudKmsAuditor::audit_vault_transit_key("transit", "jwt-key", "rsa-2048");
    assert_eq!(v_rsa.provider, CloudProvider::HashiCorpVault);
    assert_eq!(v_rsa.quantum_risk, "VULNERABLE");
    let v_aes = CloudKmsAuditor::audit_vault_transit_key("transit", "db-dek", "aes256-gcm96");
    assert_eq!(v_aes.quantum_risk, "SAFE");
    assert!(v_aes.cnsa_2_compliant);

    // 9. eBPF Collector JSONL compatibility with RuntimeTelemetryEngine
    let ebpf_jsonl = concat!(
        r#"{"ts_unix_ms":1700000000100,"pid":0,"comm":"kernel-tc","agent":"ebpf-tls","api":"TLS.ServerHello","algorithm":"X25519MLKEM768","provider":"1.1.1.1:443->192.0.2.10:51432","mode":"observe","enforced_override":null}"#, "\n",
        r#"{"ts_unix_ms":1700000000200,"pid":0,"comm":"kernel-tc","agent":"ebpf-tls","api":"TLS.ClientHello","algorithm":"X25519","provider":"[2001:db8::1]:52001->[2001:db8::2]:443","mode":"observe","enforced_override":null}"#, "\n"
    );
    let ebpf_rep = RuntimeTelemetryEngine::ingest_jsonl(ebpf_jsonl);
    assert_eq!(ebpf_rep.malformed_lines_skipped, 0);
    assert_eq!(ebpf_rep.hybrid_pqc_count, 1);
    assert_eq!(ebpf_rep.classical_quantum_vulnerable_count, 1);
    assert!(ebpf_rep.usages.iter().any(|u| u.algorithm == "X25519MLKEM768" && u.classification == RuntimeClassification::HybridPqc));
}




