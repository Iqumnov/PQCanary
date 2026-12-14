// PQCanary Domain Types & Engine Report Interfaces

export interface ComprehensiveFinding {
  file_path: string;
  vulnerability_class: string;
  description: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO' | string;
  line_number: number;
  remediation: string;
  pattern_name?: string;
  rule_id?: string;
  nist_status?: string;
  quantum_risk?: string;
  cve?: string;
  confidence?: string;
  snippet?: string;
  column_number?: number;
  fingerprint?: string;
}

export interface FileEntry {
  path: string;
  content: string;
  file?: File;
  isBinary?: boolean;
}

export interface ScanProgress {
  phase: 'reading' | 'scanning';
  current: number;
  total?: number;
  currentFile?: string;
  message: string;
}

export type ScanProgressCallback = (status: ScanProgress) => void;

export interface RuleDefinition {
  id: string;
  name: string;
  category: string;
  regex_pattern: string;
  severity: string;
  quantum_risk: string;
  default_confidence: string;
  description: string;
  remediation: string;
  tags: string[];
}

export interface PolicyViolation {
  bom_ref: string;
  asset_name: string;
  rule: string;
  reason: string;
  location: string;
}

export interface PolicyEvaluationReport {
  total_assets: number;
  compliant_assets: number;
  non_compliant_assets: number;
  compliance_rate_percent: number;
  status: 'PASSED' | 'WARNING' | 'FAILED' | string;
  violations: PolicyViolation[];
  has_non_lattice_diversity?: boolean;
  advisories?: string[];
}

export interface FileRiskScore {
  file_path: string;
  risk_weight: number;
  vulnerable_findings: number;
  critical_findings: number;
}

export interface QrammScore {
  readiness_score: number;
  posture_level: 'QUANTUM_RESILIENT' | 'TRANSITIONING' | 'AT_RISK' | string;
  total_findings: number;
  safe_count: number;
  hybrid_count: number;
  partial_count: number;
  vulnerable_count: number;
  critical_count: number;
  practice_distribution: Record<string, number>;
  by_primitive: Record<string, number>;
  top_risk_files: FileRiskScore[];
}

export interface SystemCryptoLibrary {
  name: string;
  path: string;
  detected: boolean;
  details: string;
}

export interface HostCryptoAuditReport {
  os_name: string;
  os_family: string;
  arch: string;
  openssl_detected: boolean;
  openssl_version?: string;
  openssl_pqc_ready: boolean;
  system_crypto_libraries: SystemCryptoLibrary[];
  trust_store_path?: string;
  quantum_readiness_posture: 'QUANTUM_RESILIENT' | 'TRANSITIONING' | 'LEGACY_AT_RISK' | string;
  recommendations: string[];
}

export interface QuantumSimulationReport {
  num_qubits: number;
  statevector_dimension: number;
  measurement_counts: Record<string, number>;
  probabilities: Record<string, number>;
  dominant_state: string;
  execution_target: string;
}

export interface TlsCertificateSummary {
  position: number;
  subject: string;
  issuer: string;
  public_key_algorithm: string;
  key_size_bits: number;
  signature_algorithm: string;
  signature_oid: string;
  is_quantum_safe: boolean;
  is_weak_signature: boolean;
  is_expired: boolean;
  expiration_str: string;
}

export interface TlsProbeResult {
  host: string;
  port: number;
  tls_version: string;
  cipher_suite: string;
  selected_group: string;
  is_post_quantum_safe: boolean;
  is_hybrid: boolean;
  trust_anchors_offered?: boolean;
  certificate_chain?: TlsCertificateSummary[];
  certificate_trust_verified?: boolean | null;
  rtt_ms: number;
}

export interface SshProbeResult {
  host: string;
  port: number;
  protocol_version: string;
  server_banner: string;
  kex_algorithms: string[];
  is_post_quantum_safe: boolean;
  is_hybrid: boolean;
  post_quantum_algorithms: string[];
  host_key_algorithms?: string[];
  pqc_host_keys_supported?: string[];
  weak_host_keys_detected?: string[];
  weak_ciphers_detected?: string[];
  rtt_ms: number;
}

export interface BaselineComparisonReport {
  total_current: number;
  total_baseline: number;
  new_count: number;
  existing_count: number;
  resolved_count: number;
  new_findings: ComprehensiveFinding[];
  existing_findings: ComprehensiveFinding[];
  resolved_findings: ComprehensiveFinding[];
}

export interface DecoherenceReport {
  t1_us: number;
  t2_us: number;
  duration_us: number;
  purity_loss_percent: number;
  fidelity_decay_percent: number;
  effective_coherence_time_us: number;
}

export interface ImportedLibrary {
  name: string;
  is_cryptographic: boolean;
  description: string;
  quantum_risk: string;
  imported_functions: string[];
}

export interface DetectedConstant {
  algorithm: string;
  constant_type: string;
  offset_hex: string;
  severity: string;
  description: string;
}

export interface BinaryInspectionReport {
  file_name: string;
  file_size_bytes: number;
  format: string;
  architecture: string;
  is_64bit: boolean;
  imported_crypto_libraries: ImportedLibrary[];
  detected_crypto_constants: DetectedConstant[];
  quantum_risk: string;
  quantum_readiness_score: number;
  findings: ComprehensiveFinding[];
  summary: string;
}

export interface KeystoreAuditReport {
  path: string;
  container_format: string;
  entries_inspected: number;
  entries: Array<{
    container_format: string;
    alias_or_label: string;
    algorithm: string;
    key_size_bits: number;
    is_quantum_safe: boolean;
    detail: string;
  }>;
  findings: ComprehensiveFinding[];
}

export interface RegulatoryTimeline {
  standard_name: string;
  authority: string;
  deadline_year: number;
  compliance_status: string;
  mandatory_algorithm: string;
}

export interface DataCategoryRisk {
  category: string;
  retention_years: number;
  hndl_urgency: string;
  compromise_year: number;
  exposure_impact: string;
  recommendation: string;
}

export interface MigrationPlaybook {
  target_technology: string;
  file_path_hint: string;
  description: string;
  configuration_content: string;
}

export interface HndlEvaluationReport {
  migration_time_years_x: number;
  shelf_life_years_y: number;
  quantum_threat_years_z: number;
  mosca_theorem_satisfied: boolean;
  hndl_criticality_index: number;
  overall_posture: string;
  estimated_year_of_compromise: number;
  regulatory_timelines: RegulatoryTimeline[];
  data_category_risks: DataCategoryRisk[];
  migration_playbooks: MigrationPlaybook[];
}

export interface RunningCryptoProcess {
  pid: number;
  name: string;
  executable_path: string;
  loaded_crypto_modules: string[];
  runtime_posture: string;
  memory_rss_mb: number;
  risk_score: number;
  recommendation: string;
}

export interface RuntimeProcessAuditReport {
  total_processes_inspected: number;
  crypto_active_processes_count: number;
  quantum_vulnerable_processes_count: number;
  system_runtime_posture: string;
  processes: RunningCryptoProcess[];
  runtime_alerts: string[];
}

export interface MeshNodeInfo {
  node_id: string;
  medium: string;
  label: string;
  version: string;
  endpoint?: string;
  status: "Online" | "Idle" | "Scanning" | "Offline";
  registered_at_epoch: number;
  last_heartbeat_epoch: number;
  active_context?: string;
  findings_count: number;
  scans_count: number;
  patches_applied: number;
}

export interface MeshEventInfo {
  event_id: string;
  timestamp_epoch: number;
  source_node_id: string;
  source_medium: string;
  event_type: string;
  title: string;
  details: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
}

export interface FleetMeshSummaryInfo {
  total_nodes_online: number;
  nodes_by_medium: Record<string, number>;
  total_fleet_findings: number;
  critical_findings_count: number;
  fleet_health_score: number;
  active_nodes: MeshNodeInfo[];
  recent_events: MeshEventInfo[];
}

export interface KmsKeyAudit {
  key_id: string;
  provider: "AwsKms" | "AzureKeyVault" | "GcpCloudKms" | "HashiCorpVault" | "KubernetesSecrets" | string;
  key_spec: string;
  key_usage: string;
  quantum_risk: "SAFE" | "HYBRID" | "VULNERABLE" | string;
  cnsa_2_compliant: boolean;
  description: string;
  recommendation: string;
  remediation_snippet: string;
}

export interface CloudKmsReport {
  total_keys_inspected: number;
  vulnerable_count: number;
  hybrid_count: number;
  safe_count: number;
  cnsa_2_compliant_count: number;
  keys: KmsKeyAudit[];
}

export interface CbomDriftReport {
  base_version: number;
  target_version: number;
  base_total_assets: number;
  target_total_assets: number;
  added_count: number;
  removed_count: number;
  modified_count: number;
  downgraded_count: number;
  drift_score_percent: number;
  status: string;
  diffs: Array<{
    component_name: string;
    asset_type: string;
    change_type: string;
    old_algorithm?: string;
    new_algorithm?: string;
    old_quantum_refinement?: string;
    new_quantum_refinement?: string;
    old_key_size?: number;
    new_key_size?: number;
    details: string;
  }>;
  recommendations: string[];
}

export interface MtuAnalysisResult {
  algorithm: string;
  mtu_bytes: number;
  ip_version: string;
  max_segment_size_bytes: number;
  key_exchange_bytes: number;
  signature_bytes: number;
  full_handshake_payload_bytes: number;
  packets_required: number;
  is_fragmented: boolean;
  fragmentation_risk_level: string;
  middlebox_drop_probability_percent: number;
  latency_multiplier: number;
  mitigations: string[];
}

export interface AgilityReport {
  total_cryptographic_invocations: number;
  hardcoded_calls: number;
  agile_abstractions: number;
  agility_score: number;
  agility_level: string;
  description: string;
  findings: Array<{
    file_path: string;
    line_number: number;
    pattern_type: string;
    snippet: string;
    is_agile: boolean;
    recommendation: string;
  }>;
  migration_guidance: string[];
}

export interface MigrationRoadmap {
  project_name: string;
  generated_at: string;
  total_tasks: number;
  estimated_total_duration_months: number;
  regulatory_framework: string;
  compliance_verdict: string;
  phases: Array<{
    phase_number: number;
    title: string;
    deadline_year: number;
    objective: string;
    task_ids: string[];
  }>;
  tasks: Array<{
    task_id: string;
    title: string;
    layer: string;
    priority: string;
    target_assets: string[];
    recommended_pqc_target: string;
    regulatory_deadline: string;
    estimated_duration_months: number;
    depends_on: string[];
    migration_steps: string[];
  }>;
}

export interface ReencryptPlaybook {
  cloud_provider: string;
  target_resource: string;
  phase1_dual_wrap_terraform: string;
  phase2_batch_worker_script: string;
  phase3_cutover_terraform: string;
  execution_instructions: string[];
}

export interface EbpfHandshakeAnalysis {
  direction: string;
  sni_host?: string;
  offered_groups: Array<{ group_id: number; name: string; is_post_quantum: boolean; is_hybrid: boolean }>;
  has_post_quantum_capability: boolean;
  is_quantum_safe: boolean;
  risk_summary: string;
  source_address: string;
  destination_address: string;
}

export interface K8sMeshRemediation {
  platform: string;
  manifest_yaml: string;
  summary: string;
  apply_command: string;
  rollback_command: string;
  verification_probe_command: string;
}

export interface HsmAuditReport {
  hsm_provider: string;
  total_slots_scanned: number;
  overall_quantum_readiness: string;
  hardware_upgrade_required: boolean;
  slots: Array<{
    slot_id: number;
    token_label: string;
    manufacturer: string;
    model: string;
    firmware_version: string;
    fips_assurance_level: string;
    total_keys_stored: number;
    quantum_vulnerable_keys: number;
    ml_kem_capable: boolean;
    ml_dsa_capable: boolean;
    supported_mechanisms: Array<{ mechanism_name: string; is_quantum_safe: boolean; standard_ref: string }>;
    recommendations: string[];
  }>;
  migration_steps: string[];
}

export interface OscalComplianceReport {
  project_name: string;
  generator: string;
  schema_version: string;
  overall_audit_verdict: string;
  total_controls_evaluated: number;
  compliant_controls_count: number;
  assessed_controls: Array<{
    control_id: string;
    title: string;
    framework: string;
    status: string;
    related_findings_count: number;
    description: string;
    remediation_guidance: string;
  }>;
}

export interface TlsHandshakeAnalysis {
  direction: 'ClientHello' | 'ServerHello' | 'Unknown';
  sni_host?: string;
  offered_groups: Array<{
    group_id: number;
    name: string;
    is_post_quantum: boolean;
    is_hybrid: boolean;
    security_bits: number;
  }>;
  selected_group?: {
    group_id: number;
    name: string;
    is_post_quantum: boolean;
    is_hybrid: boolean;
    security_bits: number;
  };
  has_post_quantum_capability: boolean;
  is_quantum_safe: boolean;
  risk_summary: string;
  source_address: string;
  destination_address: string;
}

export interface RuntimeShimPayload {
  c_source: string;
  instructions: string;
}

export interface AutonomousPullRequest {
  title: string;
  head_branch: string;
  base_branch: string;
  body_markdown: string;
  affected_files: string[];
  patch_diff: string;
  lean4_formal_proof: string;
  quality_gate_passed: boolean;
  github_api_payload_json: string;
}

export interface DowngradeProbeResult {
  attack_vector: string;
  target_address: string;
  attempted_tamper: string;
  server_response: string;
  negotiated_group?: string;
  verdict: 'ResilientFailClosed' | 'VulnerableSilentDowngrade' | 'SusceptibleVersionFallback' | 'Inconclusive';
  cnsa_compliance: boolean;
  remediation_guidance: string;
}

export interface DowngradeSimulationReport {
  target: string;
  overall_quantum_downgrade_resilience: string;
  total_vectors_tested: number;
  resilient_count: number;
  vulnerable_count: number;
  results: DowngradeProbeResult[];
}

export interface KatVectorResult {
  algorithm: string;
  vector_id: number;
  test_type: string;
  passed: boolean;
  expected_digest: string;
  computed_digest: string;
  notes: string;
}

export interface AcvpKatReport {
  library_identifier: string;
  total_vectors_evaluated: number;
  passed_count: number;
  failed_count: number;
  fips_status: string;
  results: KatVectorResult[];
}

export interface CompositeKeyComponent {
  role: string;
  algorithm: string;
  key_size_bits: number;
  fips_standard: string;
}

export interface CompositeCertDetails {
  subject: string;
  issuer: string;
  serial_number: string;
  composite_oid: string;
  components: CompositeKeyComponent[];
  has_dual_signature: boolean;
  has_catalyst_extension: boolean;
  is_rfc10073_compliant?: boolean;
  is_rfc9758_compliant?: boolean;
  path_validation_status: string;
  validity_not_after: string;
}

export interface CompositeCertReport {
  target_file_or_endpoint: string;
  certificates_evaluated: number;
  overall_composite_readiness: string;
  certificates: CompositeCertDetails[];
  recommendations: string[];
}

export interface OtelCryptoRecord {
  timestamp_unix_nano: number;
  service_name: string;
  operation: string;
  algorithm: string;
  is_pqc_hybrid: boolean;
  quantum_risk: string;
  file_location: string;
  severity: string;
  attributes: Record<string, string>;
}

export interface OtelBatchPayload {
  service_name: string;
  total_records: number;
  collector_endpoint: string;
  otlp_json: string;
  records: OtelCryptoRecord[];
}

export interface ConstantTimeEvaluation {
  routine_name: string;
  sample_count: number;
  mean_class0_cycles: number;
  mean_class1_cycles: number;
  t_statistic: number;
  max_t_statistic: number;
  verdict: 'ConstantTimePass' | 'SuspectedTimingLeak' | 'DefiniteTimingLeak' | 'UnverifiedOffline';
  kyberslash_risk: string;
  remediation_guidance: string;
}

export interface ConstantTimeReport {
  target_binary_or_routine: string;
  overall_constant_time_status: string;
  evaluations: ConstantTimeEvaluation[];
}

export interface CbomAttestationEnvelope {
  cbom_artifact_sha256: string;
  cbom_artifact_sha512: string;
  predicate_type: string;
  dsse_envelope_json: string;
  cosign_verification_command: string;
  slsa_provenance_summary: string;
}

export interface HbsKeyInstanceAudit {
  key_identifier: string;
  algorithm_type: string;
  tree_height: number;
  total_leaf_signatures: number;
  signatures_used: number;
  signatures_remaining: number;
  percent_exhausted: number;
  counter_storage: 'HardwareMonotonicTpmNvram' | 'DedicatedHsmNvCounter' | 'PersistentFileWithFsync' | 'VolatileMemoryEphemeral' | 'UnsynchronizedDatabase' | string;
  hazard_severity: 'CatastrophicStateReuse' | 'HighSnapshotExposure' | 'MediumClusterUnsynchronized' | 'CompliantHardwareGuarded' | string;
  detected_hazards: string[];
  remediation_steps: string[];
}

export interface HbsStateAuditReport {
  target_scope: string;
  overall_hbs_safety_status: string;
  keys_audited_count: number;
  catastrophic_hazards_count: number;
  keys: HbsKeyInstanceAudit[];
  environment_audit_findings: string[];
}

export interface VpnTunnelEndpointAudit {
  tunnel_identifier: string;
  protocol: 'WireGuard' | 'IpsecStrongswan' | 'OpenVpn' | 'Unknown' | string;
  key_exchange_mechanism: string;
  is_post_quantum_safe: boolean;
  is_hybrid: boolean;
  rosenpass_daemon_active: boolean;
  psk_configured: boolean;
  detected_ciphers: string[];
  vulnerability_rating: string;
  remediation_guidance: string;
}

export interface VpnAuditReport {
  target_file: string;
  overall_vpn_readiness: string;
  total_tunnels_audited: number;
  quantum_safe_tunnels_count: number;
  classical_vulnerable_count: number;
  tunnels: VpnTunnelEndpointAudit[];
  recommendations: string[];
}

export interface EncryptedColumnDefinition {
  table_or_collection: string;
  column_or_field: string;
  orm_framework: string;
  dek_algorithm: string;
  kek_wrap_algorithm: string;
  is_quantum_safe: boolean;
  encryption_type: string;
  estimated_record_count: number;
}

export interface DbEnvelopeMigrationPlan {
  target_schema_or_model: string;
  total_encrypted_columns: number;
  classical_vulnerable_columns_count: number;
  columns: EncryptedColumnDefinition[];
  migration_timeline_hours: number;
  generated_python_worker_script: string;
  generated_sql_cursor_migration: string;
  recommendations: string[];
}

export interface WatchCycleDeltaReport {
  cycle_timestamp_utc: string;
  watched_files_count: number;
  dirty_files_detected: string[];
  new_vulnerabilities_count: number;
  resolved_vulnerabilities_count: number;
  delta_findings: ComprehensiveFinding[];
  summary_message: string;
}

export interface KerberosEnctypeEvaluation {
  enctype_name: string;
  is_deprecated_des_or_rc4: boolean;
  is_aes256_sha1_or_sha2: boolean;
  quantum_risk_rating: string;
  advisory: string;
}

export interface PkinitParameterAudit {
  realm_name: string;
  pkinit_enabled: boolean;
  pkinit_anchor_configured: boolean;
  client_cert_algorithm: string;
  kdc_dh_group: string;
  hndl_tgt_exposure: string;
  remediation: string;
}

export interface KerberosAuditReport {
  config_target: string;
  overall_identity_quantum_readiness: string;
  default_realm: string;
  evaluated_enctypes: KerberosEnctypeEvaluation[];
  pkinit_realms: PkinitParameterAudit[];
  recommended_krb5_conf: string;
  recommendations: string[];
}

export interface PatchedImportSymbol {
  original_dll_or_so: string;
  original_symbol: string;
  replacement_dll_or_so: string;
  replacement_symbol: string;
  file_offset_hex: string;
}

export interface BinaryPatchResult {
  target_filename: string;
  format: 'Pe64Windows' | 'Elf64Linux' | 'Unsupported' | string;
  original_checksum: number;
  new_checksum: number;
  patched_symbols_count: number;
  patched_symbols: PatchedImportSymbol[];
  companion_forwarder_c_source: string;
  is_successful: boolean;
  status_message: string;
}

export interface Pkcs11MechanismAudit {
  mechanism_name: string;
  raw_mechanism_id: string;
  min_key_size_bits: number;
  max_key_size_bits: number;
  is_hardware_enforced: boolean;
  is_quantum_safe: boolean;
  flags_summary: string[];
  quantum_risk_rating: string;
}

export interface Pkcs11InterrogationReport {
  driver_module_path: string;
  detected_vendor: string;
  cryptoki_version: string;
  manufacturer_id: string;
  library_description: string;
  total_mechanisms_discovered: number;
  post_quantum_mechanisms_count: number;
  classical_vulnerable_count: number;
  hardware_enforced_pqc_count: number;
  is_cnsa20_compliant: boolean;
  mechanisms: Pkcs11MechanismAudit[];
  security_findings: string[];
  recommended_actions: string[];
}

export interface CbomDatalakePlan {
  target_platform: string;
  postgresql_schema_ddl: string;
  clickhouse_schema_ddl: string;
  generated_batch_inserts_sql: string;
  fleet_cas_aggregation_sql: string;
  regression_downgrade_tracker_sql: string;
  cnsa20_compliance_status_sql: string;
  total_assets_batched: number;
}

export interface HandshakeOverheadBenchmark {
  algorithm_suite: string;
  is_post_quantum: boolean;
  client_hello_payload_bytes: number;
  server_hello_payload_bytes: number;
  certificate_payload_bytes: number;
  total_wire_bytes: number;
  tcp_segments_mtu_1500: number;
  tcp_segments_mtu_1420_vpn: number;
  tcp_segments_mtu_1280_ipv6: number;
  middlebox_fragmentation_risk: string;
  estimated_rtt_overhead_ms: number;
}

export interface LatencyDistribution {
  min_ms: number;
  mean_ms: number;
  median_p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  jitter_ms: number;
  sample_probes_count: number;
}

export interface PqcLatencyProfileReport {
  target_endpoint: string;
  base_network_rtt_ms: number;
  classical_x25519_profile: LatencyDistribution;
  hybrid_x25519_mlkem768_profile: LatencyDistribution;
  pure_mlkem1024_profile: LatencyDistribution;
  benchmarks: HandshakeOverheadBenchmark[];
  latency_inflation_percent: number;
  sla_breach_detected: boolean;
  recommendations: string[];
}

export interface ByteDiffRange {
  start_offset_hex: string;
  end_offset_hex: string;
  length_bytes: number;
  original_sample_hex: string;
  patched_sample_hex: string;
  is_within_allowed_table: boolean;
}

export interface TranslationValidationReport {
  original_binary_name: string;
  patched_binary_name: string;
  is_translation_valid: boolean;
  text_section_invariant: boolean;
  entry_point_invariant: boolean;
  total_mutated_bytes: number;
  mutation_ranges: ByteDiffRange[];
  z3_smt_lib2_proof: string;
  lean4_equivalence_theorem: string;
  formal_verification_status: string;
  safety_guarantees: string[];
}

export interface DynamicSymbolOccurrence {
  file_or_binary: string;
  line_number: number;
  loader_api: 'PosixDlsym' | 'Win32GetProcAddress' | 'PythonCtypes' | 'JavaJniLoadLibrary' | 'DotNetDllImport' | 'Unknown';
  resolved_symbol: string;
  library_target: string;
  is_quantum_vulnerable: boolean;
  quantum_risk_rating: string;
  replacement_pqc_symbol: string;
  code_snippet: string;
}

export interface DynamicSymbolAuditReport {
  target_name: string;
  total_occurrences_found: number;
  vulnerable_symbols_count: number;
  posix_dlsym_count: number;
  win32_getprocaddress_count: number;
  occurrences: DynamicSymbolOccurrence[];
  generated_ld_preload_c_hook: string;
  generated_win32_detours_c_hook: string;
  recommendations: string[];
}

export interface PqcAcmeEnrollmentPlan {
  domain_name: string;
  primary_pqc_algorithm: string;
  acme_directory_url: string;
  acme_order_json: string;
  generated_pkcs10_csr_pem: string;
  generated_k8s_cert_manager_crd: string;
  generated_vault_acme_role_hcl: string;
  est_rfc7030_enroll_payload: string;
  cnsa20_compliance_status: string;
  deployment_steps: string[];
}

export interface EntropyEstimatorResult {
  estimator_name: string;
  min_entropy_bits_per_bit: number;
  status: string;
}

export interface QrngEntropyReport {
  source_name: string;
  sample_size_bytes: number;
  most_common_byte: number;
  most_common_byte_frequency: number;
  mcv_min_entropy_per_bit: number;
  collision_min_entropy_per_bit: number;
  markov_min_entropy_per_bit: number;
  compression_min_entropy_per_bit: number;
  composite_min_entropy_h_inf: number;
  is_fips203_seed_safe: boolean;
  iid_hypothesis_passed: boolean;
  estimators: EntropyEstimatorResult[];
  findings: string[];
}

export interface CmvpCertificateRecord {
  certificate_number: number;
  module_name: string;
  vendor_name: string;
  fips_standard: string;
  security_level: number;
  validated_firmware_versions: string[];
  approved_pqc_algorithms: string[];
  classical_sunset_year: number;
  is_hardware_module: boolean;
  historical_or_active: string;
}

export interface FirmwareAttestationReport {
  target_module: string;
  queried_firmware_version: string;
  matched_certificate: CmvpCertificateRecord | null;
  is_cmvp_validated: boolean;
  is_fips140_3_compliant: boolean;
  is_cnsa20_transition_ready: boolean;
  security_level: number;
  audit_verdict: string;
  compliance_notes: string[];
}

export interface KmipBatchOperationResult {
  operation_name: string;
  result_status: string;
  unique_identifier: string;
  cryptographic_algorithm: string;
  cryptographic_length_bits: number;
  is_post_quantum: boolean;
  wire_frame_bytes_count: number;
  wire_frame_hex: string;
  cnsa20_compliant: boolean;
}
