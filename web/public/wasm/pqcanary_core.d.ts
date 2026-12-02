/* tslint:disable */
/* eslint-disable */

export interface ComprehensiveFinding {
  file_path: string;
  vulnerability_class: string;
  description: string;
  severity: string;
  line_number: number;
  remediation: string;
  rule_id?: string;
  quantum_risk?: string;
  confidence?: string;
  snippet?: string;
  column_number?: number;
  fingerprint?: string;
}

export class WasmScanner {
  free(): void;
  constructor(target_dir: string);
  execute_scan(): string;
  static scan_source(source_code: string, file_name: string): string;
  static export_sarif(findings_json: string, repository_name?: string): string;
  static compare_baseline(current_json: string, baseline_json: string): string;
  static export_cbom(findings_json: string, target_path: string): string;
  static compute_cfg(source_code: string): string;
  static simulate_quantum(num_qubits: number, target_bitstring: string, shots?: number): string;
  static classify_algorithm(algorithm: string): string;
  static export_hott_proof(algorithm: string): string;
  static simulate_thermodynamics(total_gates: number, erased_bits: number): string;
  static generate_patch(file_path: string, source: string): string;
  static diff_cbom?: (base_json: string, target_json: string) => string;
  static analyze_pqc_mtu?: (algorithm: string, mtu?: number, is_ipv6?: boolean) => string;
  static audit_crypto_agility?: (source_code: string, file_name: string) => string;
  static generate_migration_roadmap?: (project_name: string, findings_json: string) => string;
  static generate_reencrypt_playbook?: (provider: string, resource_name: string) => string;
  static analyze_ebpf_handshake?: (payload_hex: string, src: string, dst: string) => string;
  static generate_ebpf_kernel_probe?: () => string;
  static generate_k8s_mesh_remediation?: (platform: string, name: string, namespace: string, hybrid_group: string) => string;
  static audit_hsm_device?: (provider: string, label: string, firmware: string, keys_stored: number, has_ml_kem: boolean, has_ml_dsa: boolean) => string;
  static generate_runtime_interceptor_shim?: (mode: string, log_path: string, force_hybrid: string) => string;
  static generate_autonomous_remediation_pr?: (repo_name: string, branch: string, commit_sha: string, author: string, findings_json: string) => string;
  static export_oscal_compliance_report?: (project_name: string, findings_json: string) => string;
  static simulate_quantum_downgrade?: (target: string, enforce_cnsa: boolean) => string;
  static verify_acvp_kat_vectors?: (library_name: string, target_algo: string) => string;
  static validate_composite_certificate?: (target_name: string, raw_pem: string) => string;
  static export_otel_cryptography?: (findings_json: string, service_name: string, endpoint: string) => string;
  static verify_constant_time_execution?: (target_name: string, samples: number) => string;
  static attest_cbom_provenance?: (cbom_json: string, project_name: string, signer_id: string) => string;
  static audit_hbs_state?: (target_name: string, content: string) => string;
  static audit_vpn_config?: (filename: string, content: string) => string;
  static audit_db_envelope?: (filename: string, content: string) => string;
  static evaluate_watch_delta?: (root: string, findings_json: string) => string;
  static audit_kerberos_pkinit?: (target_name: string, content: string) => string;
  static patch_binary_imports?: (filename: string, binary_hex: string, orig_sym: string, repl_sym: string) => string;
  static interrogate_pkcs11?: (path_or_desc: string, content: string) => string;
  static plan_cbom_datalake?: (repository_id: string, cbom_json: string) => string;
  static profile_pqc_handshake?: (target: string, samples: number, base_rtt_ms: number) => string;
  static validate_binary_translation?: (orig_name: string, orig_hex: string, patched_name: string, patched_hex: string) => string;
  static audit_dynamic_symbols?: (target_name: string, content: string) => string;
  static plan_pqc_acme_enrollment?: (domain: string, pqc_algo: string, acme_directory: string, challenge_type: string) => string;
  static evaluate_qrng_entropy?: (source_name: string, sample_hex: string) => string;
  static attest_cmvp_firmware?: (module_query: string, firmware_version: string) => string;
  static process_kmip_wire_frame?: (algorithm: string, length_bits: number) => string;
}

export default function init(input?: RequestInfo | BufferSource | WebAssembly.Module): Promise<any>;
