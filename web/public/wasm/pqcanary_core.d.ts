/* tslint:disable */
/* eslint-disable */

/**
 * The WebAssembly bridge exposing PQCanary core engines directly to the browser.
 *
 * Compiled with: `wasm-pack build --target web --out-dir ../web/public/wasm`
 *
 * Each method is exported as a JavaScript-callable function.
 * Results are serialized to JSON strings for easy consumption in Solid.js.
 */
export class WasmScanner {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Run 8-language cross-file interprocedural cryptographic dataflow analysis in WebAssembly.
     * Accepts a JSON array of `{"path":"...","content":"..."}` objects.
     */
    static analyze_dataflow(files_json: string): string;
    /**
     * Passive eBPF wire telemetry: parse TLS handshake hex payload
     */
    static analyze_ebpf_handshake(payload_hex: string, src: string, dst: string): string;
    /**
     * Analyze a compiled JVM `.class` bytecode buffer (hex-encoded) directly in WebAssembly
     */
    static analyze_jvm_class_hex(class_path: string, class_hex: string): string;
    /**
     * Analyze textual LLVM IR (`.ll`) SSA dataflow directly in WebAssembly
     */
    static analyze_llvm_ir(ir_file: string, ir_source: string): string;
    /**
     * Analyze network MTU and TCP packet fragmentation risk for a cryptographic algorithm
     */
    static analyze_pqc_mtu(algorithm: string, mtu: number | null | undefined, is_ipv6: boolean): string;
    /**
     * Generate in-toto SLSA Provenance v1.0 and Sigstore Cosign DSSE attestation for CBOM
     */
    static attest_cbom_provenance(cbom_json: string, project_name: string, signer_id: string): string;
    /**
     * Attest cryptographic hardware token against NIST CMVP FIPS 140-3 certificate database
     */
    static attest_cmvp_firmware(module_query: string, firmware_version: string): string;
    /**
     * Evaluate CycloneDX 1.7 CBOM JSON against CNSA 2.0 / NIST SP 800-131A / FIPS 203-205 policy gates
     */
    static audit_cbom_policy(cbom_json: string): string;
    /**
     * Audit cloud KMS IaC/JSON/YAML definitions (AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault)
     */
    static audit_cloud_kms(config_content: string): string;
    /**
     * Audit cryptographic agility (NIST CSWP 39 / SP 800-227) on source code directly in WebAssembly
     */
    static audit_crypto_agility(source_code: string, file_name: string): string;
    /**
     * Audit database ORM / schema column-level envelope encryption (CSFLE) and synthesize migration plan
     */
    static audit_db_envelope(filename: string, content: string): string;
    /**
     * Audit dynamic symbol resolution loader calls (dlsym / GetProcAddress)
     */
    static audit_dynamic_symbols(target_name: string, content: string): string;
    /**
     * Audit Stateful Hash-Based Signatures (RFC 8554 LMS / RFC 8391 XMSS) and snapshot reuse hazards
     */
    static audit_hbs_state(target_name: string, content: string): string;
    /**
     * Audit Hardware Security Module (HSM) PKCS#11 v3.2 / KMIP tokens
     */
    static audit_hsm_device(provider: string, label: string, firmware: string, keys_stored: number, has_ml_kem: boolean, has_ml_dsa: boolean): string;
    /**
     * Audit MIT / Heimdal Kerberos krb5.conf and Active Directory PKINIT configurations
     */
    static audit_kerberos_pkinit(target_name: string, content: string): string;
    /**
     * Audit WireGuard, strongSwan / IPSec, and OpenVPN configurations for post-quantum tunnel readiness
     */
    static audit_vpn_config(filename: string, content: string): string;
    /**
     * Compute QRAMM (Quantum Readiness Assessment & Migration Maturity) score from findings JSON
     */
    static calculate_qramm(findings_json: string): string;
    /**
     * Classify a cryptographic algorithm and return its security verdict.
     */
    static classify_algorithm(algorithm: string): string;
    /**
     * Compare current findings against a baseline report (JSON or SARIF 2.1.0) in WebAssembly
     */
    static compare_baseline(current_json: string, baseline_json: string): string;
    /**
     * Analyze Control Flow Graph (CFG) and compute McCabe cyclomatic complexity: M = E - N + 2P
     */
    static compute_cfg(source_code: string): string;
    /**
     * Compare two CycloneDX 1.7 CBOM documents and compute cryptographic drift
     */
    static diff_cbom(base_json: string, target_json: string): string;
    /**
     * Evaluate external empirical cycle/ns timing traces (JSON or CSV) via Dudect Welch's t-test directly in WASM
     */
    static evaluate_constant_time_samples(routine_name: string, samples_text: string): string;
    /**
     * Evaluate Harvest-Now-Decrypt-Later (Mosca X + Y > Z) risk horizon directly in WebAssembly
     */
    static evaluate_hndl_risk(migration_years: number, shelf_life_years: number, crqc_horizon_years: number): string;
    /**
     * Evaluate physical noise source min-entropy conforming to NIST SP 800-90B
     */
    static evaluate_qrng_entropy(source_name: string, sample_hex: string): string;
    /**
     * Continuous filesystem watch delta evaluation (supports array or { previous, current })
     */
    static evaluate_watch_delta(root: string, findings_json: string): string;
    /**
     * Execute the full PQCanary scan on the target directory (for Node/WASI).
     * Returns a JSON array of ComprehensiveFinding objects.
     */
    execute_scan(): string;
    /**
     * Export CycloneDX 1.7 (ECMA-424) Cryptographic Bill of Materials (CBOM)
     */
    static export_cbom(findings_json: string, target_path: string): string;
    /**
     * Export a Lean 4 formal proof file for the given cryptographic algorithm.
     */
    static export_hott_proof(algorithm: string): string;
    /**
     * Export NIST SP 800-53 OSCAL assessment JSON & EU DORA compliance matrix
     */
    static export_oscal_compliance_report(project_name: string, findings_json: string): string;
    /**
     * Export OpenTelemetry Cryptographic Semantic telemetry batch for SIEM / SOC streaming
     */
    static export_otel_cryptography(findings_json: string, service_name: string, endpoint: string): string;
    /**
     * Export scan findings as OASIS SARIF 2.1.0 JSON format for GitHub Code Scanning
     */
    static export_sarif(findings_json: string, repository_name?: string | null): string;
    /**
     * Synthesize autonomous Pull Request with unified diff patches and Lean 4 formal proofs
     */
    static generate_autonomous_remediation_pr(repo_name: string, branch: string, commit_sha: string, author: string, findings_json: string): string;
    /**
     * Generate C source code for eBPF kernel Traffic Control (TC) socket filter
     */
    static generate_ebpf_kernel_probe(): string;
    /**
     * Generate Kubernetes service mesh & ingress PQC remediation manifest (Istio, Traefik, NGINX)
     */
    static generate_k8s_mesh_remediation(platform: string, name: string, namespace: string, hybrid_group: string): string;
    /**
     * Generate an asset-dependency topological migration roadmap (CNSA 2.0 / OMB M-23-02)
     */
    static generate_migration_roadmap(project_name: string, findings_json: string): string;
    /**
     * Apply automated cryptographic remediation patches to the given source code.
     */
    static generate_patch(file_path: string, source: string): string;
    /**
     * Generate 3-phase zero-downtime envelope re-encryption playbook for Cloud KMS
     */
    static generate_reencrypt_playbook(provider: string, resource_name: string): string;
    /**
     * Generate dynamic runtime cryptographic interception C shim (LD_PRELOAD / Detours)
     */
    static generate_runtime_interceptor_shim(mode: string, log_path: string, force_hybrid: string): string;
    /**
     * Ingest live runtime cryptographic JSONL telemetry (C LD_PRELOAD, JVM, eBPF) directly in WebAssembly
     */
    static ingest_runtime_telemetry(jsonl: string): string;
    /**
     * Interrogate physical HSM PKCS#11 module mechanisms and hardware enforcement
     */
    static interrogate_pkcs11(path_or_desc: string, content: string): string;
    constructor(target_dir: string);
    /**
     * Inspect and patch 64-bit PE / ELF binary import tables (IAT/GOT)
     */
    static patch_binary_imports(filename: string, binary_hex: string, orig_sym: string, repl_sym: string): string;
    /**
     * Generate enterprise fleet CBOM data lake DDL schemas and analytics queries
     */
    static plan_cbom_datalake(repository_id: string, cbom_json: string): string;
    /**
     * Plan automated post-quantum ACME RFC 8555 & EST RFC 7030 certificate enrollment
     */
    static plan_pqc_acme_enrollment(domain: string, pqc_algo: string, acme_directory: string, challenge_type: string): string;
    /**
     * Encode and decode OASIS KMIP 2.1 / 3.0 TTLV binary wire protocol frames
     */
    static process_kmip_wire_frame(algorithm: string, length_bits: number): string;
    /**
     * Profile post-quantum TLS 1.3 / SSH handshake latency inflation and wire overhead
     */
    static profile_pqc_handshake(target: string, samples: number, base_rtt_ms: number): string;
    /**
     * Execute the real Linear Memory Allocator safety verifier (UAF, double-free, OOB guard checks) directly in WASM
     */
    static run_memory_sandbox(): string;
    /**
     * Inspect an ELF / PE / Mach-O binary buffer (hex-encoded) for embedded crypto constants & symbols
     */
    static scan_binary_buffer(filename: string, binary_hex: string): string;
    /**
     * Audit an X.509 PEM certificate directly in WebAssembly
     */
    static scan_certificate_pem(filename: string, pem_content: string): string;
    /**
     * Scan a dependency manifest (Cargo.toml, package.json, go.mod, pom.xml, requirements.txt, etc.)
     */
    static scan_dependency_manifest(filename: string, manifest_content: string): string;
    /**
     * Audit binary enterprise keystores (JKS, JCEKS, PKCS#12/PFX, PKCS#7) hex-encoded directly in WebAssembly
     */
    static scan_keystore_hex(path: string, keystore_hex: string): string;
    /**
     * Scan an in-memory source code string directly in the browser using the 199-rule pattern engine.
     * Honors inline suppressions (// pqcanary:ignore) and calculates cryptographic fingerprints.
     */
    static scan_source(source_code: string, file_name: string): string;
    /**
     * Run exact unitary statevector quantum circuit simulation directly in WebAssembly
     */
    static simulate_quantum(num_qubits: number, target_bitstring: string, shots: number): string;
    /**
     * Simulate active quantum downgrade attacks against target endpoint (RFC 8446 / CNSA 2.0)
     */
    static simulate_quantum_downgrade(target: string, enforce_cnsa: boolean): string;
    /**
     * Simulate the Landauer thermodynamic limit for the given gate counts.
     */
    static simulate_thermodynamics(total_gates: number, erased_bits: number): string;
    /**
     * Validate a NIST ACVP JSON test vector package (FIPS 203/204/205, Draft FIPS 206/207, SP 800-208)
     */
    static validate_acvp_package(acvp_json: string): string;
    /**
     * Formally verify binary translation equivalence using SMT-LIB2 and Lean 4
     */
    static validate_binary_translation(orig_name: string, orig_hex: string, patched_name: string, patched_hex: string): string;
    /**
     * Inspect and validate Hybrid & Dual-Key X.509 Composite Certificate (RFC 10073)
     */
    static validate_composite_certificate(target_name: string, raw_pem: string): string;
    /**
     * Verify implementation against NIST CAVP / ACVP Known-Answer-Test vectors (FIPS 203/204/205)
     */
    static verify_acvp_kat_vectors(library_name: string, target_algo: string): string;
    /**
     * Empirically verify constant-time execution and detect KyberSlash timing leaks (Welch's t-test)
     */
    static verify_constant_time_execution(target_name: string, samples: number): string;
    /**
     * Verify an RFC 6962 / IETF PLANTS MTC Landmark append-only consistency proof
     */
    static verify_mtc_consistency(proof_json: string): string;
    /**
     * Verify an IETF PLANTS Merkle Tree Certificate (MTC) RFC 6962 inclusion proof & Landmark validity window
     */
    static verify_mtc_inclusion(proof_json: string): string;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_wasmscanner_free: (a: number, b: number) => void;
    readonly wasmscanner_analyze_dataflow: (a: number, b: number) => [number, number];
    readonly wasmscanner_analyze_ebpf_handshake: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly wasmscanner_analyze_jvm_class_hex: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_analyze_llvm_ir: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_analyze_pqc_mtu: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_attest_cbom_provenance: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly wasmscanner_attest_cmvp_firmware: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_audit_cbom_policy: (a: number, b: number) => [number, number];
    readonly wasmscanner_audit_cloud_kms: (a: number, b: number) => [number, number];
    readonly wasmscanner_audit_crypto_agility: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_audit_db_envelope: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_audit_dynamic_symbols: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_audit_hbs_state: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_audit_hsm_device: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number];
    readonly wasmscanner_audit_kerberos_pkinit: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_audit_vpn_config: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_calculate_qramm: (a: number, b: number) => [number, number];
    readonly wasmscanner_classify_algorithm: (a: number, b: number) => [number, number];
    readonly wasmscanner_compare_baseline: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_compute_cfg: (a: number, b: number) => [number, number];
    readonly wasmscanner_diff_cbom: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_evaluate_constant_time_samples: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_evaluate_hndl_risk: (a: number, b: number, c: number) => [number, number];
    readonly wasmscanner_evaluate_qrng_entropy: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_evaluate_watch_delta: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_execute_scan: (a: number) => [number, number];
    readonly wasmscanner_export_cbom: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_export_hott_proof: (a: number, b: number) => [number, number];
    readonly wasmscanner_export_oscal_compliance_report: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_export_otel_cryptography: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly wasmscanner_export_sarif: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_generate_autonomous_remediation_pr: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number];
    readonly wasmscanner_generate_ebpf_kernel_probe: () => [number, number];
    readonly wasmscanner_generate_k8s_mesh_remediation: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly wasmscanner_generate_migration_roadmap: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_generate_patch: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_generate_reencrypt_playbook: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_generate_runtime_interceptor_shim: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number];
    readonly wasmscanner_ingest_runtime_telemetry: (a: number, b: number) => [number, number];
    readonly wasmscanner_interrogate_pkcs11: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_new: (a: number, b: number) => number;
    readonly wasmscanner_patch_binary_imports: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly wasmscanner_plan_cbom_datalake: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_plan_pqc_acme_enrollment: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly wasmscanner_process_kmip_wire_frame: (a: number, b: number, c: number) => [number, number];
    readonly wasmscanner_profile_pqc_handshake: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_run_memory_sandbox: () => [number, number];
    readonly wasmscanner_scan_binary_buffer: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_scan_certificate_pem: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_scan_dependency_manifest: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_scan_keystore_hex: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_scan_source: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_simulate_quantum: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_simulate_quantum_downgrade: (a: number, b: number, c: number) => [number, number];
    readonly wasmscanner_simulate_thermodynamics: (a: number, b: number) => [number, number];
    readonly wasmscanner_validate_acvp_package: (a: number, b: number) => [number, number];
    readonly wasmscanner_validate_binary_translation: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly wasmscanner_validate_composite_certificate: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_verify_acvp_kat_vectors: (a: number, b: number, c: number, d: number) => [number, number];
    readonly wasmscanner_verify_constant_time_execution: (a: number, b: number, c: number) => [number, number];
    readonly wasmscanner_verify_mtc_consistency: (a: number, b: number) => [number, number];
    readonly wasmscanner_verify_mtc_inclusion: (a: number, b: number) => [number, number];
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
