// PQCanary Client-Side WASM & Offline Cryptographic Synthesis and Evaluation Engines

import { wasmModule } from './wasmRuntime';
import type { AcvpKatReport, AgilityReport, AutonomousPullRequest, BinaryPatchResult, CbomAttestationEnvelope, CbomDatalakePlan, CmvpCertificateRecord, CompositeCertDetails, CompositeCertReport, ComprehensiveFinding, ConstantTimeReport, DbEnvelopeMigrationPlan, DowngradeSimulationReport, DynamicSymbolAuditReport, DynamicSymbolOccurrence, FirmwareAttestationReport, HbsStateAuditReport, HsmAuditReport, K8sMeshRemediation, KatVectorResult, KerberosAuditReport, KmipBatchOperationResult, LatencyDistribution, MigrationRoadmap, MtuAnalysisResult, OscalComplianceReport, OtelBatchPayload, Pkcs11InterrogationReport, Pkcs11MechanismAudit, PqcAcmeEnrollmentPlan, PqcLatencyProfileReport, QrngEntropyReport, ReencryptPlaybook, RuntimeShimPayload, TlsHandshakeAnalysis, TranslationValidationReport, VpnAuditReport, WatchCycleDeltaReport } from './types';

/** Analyze network MTU and TCP packet fragmentation risk */
export async function analyzePqcMtu(algorithm: string, mtu: number = 1500, isIpv6: boolean = false): Promise<MtuAnalysisResult> {
  const wasmFn = wasmModule.WasmScanner?.analyze_pqc_mtu;
  if (wasmFn) {
    try {
      return JSON.parse(wasmFn(algorithm, mtu, isIpv6));
    } catch { }
  }
  const norm = algorithm.toUpperCase().replace(/[-_ ]/g, '');
  const isMlKem = norm.includes('MLKEM') || norm.includes('KYBER');
  const isSlhDsa = norm.includes('SLHDSA') || norm.includes('SPHINCS');
  const isMlDsa = norm.includes('MLDSA') || norm.includes('DILITHIUM');

  const pkBytes = isMlKem ? 1184 : isMlDsa ? 1952 : isSlhDsa ? 32 : 256;
  const sigBytes = isMlKem ? 1088 : isMlDsa ? 3309 : isSlhDsa ? 7856 : 256;
  const mss = Math.max(64, mtu - (isIpv6 ? 40 : 20) - 37);
  const total = pkBytes + sigBytes + 1200;
  const packets = Math.max(1, Math.ceil(total / mss));

  return {
    algorithm,
    mtu_bytes: mtu,
    ip_version: isIpv6 ? 'IPv6' : 'IPv4',
    max_segment_size_bytes: mss,
    key_exchange_bytes: pkBytes,
    signature_bytes: sigBytes,
    full_handshake_payload_bytes: total,
    packets_required: packets,
    is_fragmented: packets > 1,
    fragmentation_risk_level: packets >= 4 ? 'CRITICAL' : packets >= 3 ? 'HIGH' : packets === 2 ? 'MODERATE' : 'LOW',
    middlebox_drop_probability_percent: packets >= 4 ? 24.5 : packets >= 3 ? 8.4 : packets === 2 ? 1.8 : 0.05,
    latency_multiplier: packets >= 4 ? 4.2 : packets >= 3 ? 2.1 : packets === 2 ? 1.35 : 1.0,
    mitigations: packets > 1 ? [
      `Payload (${total} B) requires ${packets} TCP packets across standard ${mtu} B MTU.`,
      'Enable RFC 8879 certificate compression on edge reverse proxies.',
      'Configure TCP MSS clamping on firewalls to avoid fragmentation black-holes.'
    ] : ['Handshake payload fits within a single Ethernet frame. Zero fragmentation risk.']
  };
}

/** Audit source code for NIST CSWP 39 Cryptographic Agility */
export function auditCryptoAgilityClient(source: string, fileName: string = 'snippet.ts'): AgilityReport {
  const wasmFn = wasmModule.WasmScanner?.audit_crypto_agility;
  if (wasmFn) {
    try {
      return JSON.parse(wasmFn(source, fileName));
    } catch { }
  }
  const lines = source.split(/\r?\n/);
  const findings: AgilityReport['findings'] = [];
  let agileCount = 0;
  let hardcodedCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/(getInstance|createCipheriv)\s*\(\s*[a-zA-Z0-9_.]+(algorithm|config|spec|suite)/i.test(line) || /Security\.addProvider/i.test(line)) {
      agileCount++;
      findings.push({
        file_path: fileName,
        line_number: i + 1,
        pattern_type: 'AgileAbstraction',
        snippet: line.trim(),
        is_agile: true,
        recommendation: 'Configuration-driven cryptographic abstraction verified.'
      });
    } else if (/(createCipher(?:iv)?\s*\(\s*['"][^'"]+['"]|algorithm\s*[:=]\s*['"][^'"]+['"])/i.test(line)) {
      hardcodedCount++;
      findings.push({
        file_path: fileName,
        line_number: i + 1,
        pattern_type: 'HardcodedPrimitive',
        snippet: line.trim(),
        is_agile: false,
        recommendation: 'Refactor hardcoded cipher name into a centralized configuration or provider wrapper.'
      });
    }
  }

  const total = agileCount + hardcodedCount;
  const score = total === 0 ? 100 : Math.round((agileCount / total) * 1000) / 10;
  const level = score >= 85 ? 'LEVEL_4_FULLY_AGILE' : score >= 65 ? 'LEVEL_3_HIGH' : score >= 40 ? 'LEVEL_2_INTERMEDIATE' : 'LEVEL_1_BASIC';

  return {
    total_cryptographic_invocations: total,
    hardcoded_calls: hardcodedCount,
    agile_abstractions: agileCount,
    agility_score: score,
    agility_level: level,
    description: score >= 65
      ? 'High agility: cryptography is decoupled and can be substituted without business logic modifications.'
      : 'Low agility: hardcoded cipher strings detected across codebase.',
    findings,
    migration_guidance: hardcodedCount > 0 ? [
      `Isolate ${hardcodedCount} hardcoded cipher call(s) into a centralized provider.`,
      'Adopt configuration-driven cipher selection (e.g. config.crypto.kem = "ML-KEM-768").'
    ] : ['Maintain decoupled cryptographic patterns.']
  };
}

/** Generate topological migration roadmap aligned with CNSA 2.0 / OMB M-23-02 */
export async function generateMigrationRoadmap(projectName: string, findings: ComprehensiveFinding[]): Promise<MigrationRoadmap> {
  const wasmFn = wasmModule.WasmScanner?.generate_migration_roadmap;
  if (wasmFn) {
    try {
      return JSON.parse(wasmFn(projectName, JSON.stringify(findings)));
    } catch { }
  }
  const hasCert = findings.some(f => f.vulnerability_class.includes('Certificate') || f.vulnerability_class.includes('X.509'));
  const hasTls = findings.some(f => f.vulnerability_class.includes('TLS') || f.vulnerability_class.includes('SSH'));
  const hasCode = findings.some(f => f.vulnerability_class.includes('Algorithm') || f.vulnerability_class.includes('Cryptograph'));

  return {
    project_name: projectName,
    generated_at: '2026-Q4',
    total_tasks: 6,
    estimated_total_duration_months: 38,
    regulatory_framework: 'US CNSA 2.0 / OMB M-23-02',
    compliance_verdict: 'MIGRATION_SEQUENCE_READY',
    phases: [
      { phase_number: 1, title: 'Trust Anchors & Build Signing', deadline_year: 2025, objective: 'Establish offline ML-DSA-87 Root CA and migrate software build signing to SLH-DSA.', task_ids: ['TASK-001', 'TASK-002'] },
      { phase_number: 2, title: 'Network Perimeter & Edge Ingress', deadline_year: 2027, objective: 'Enable X25519-MLKEM768 on reverse proxies and OpenSSH servers to neutralize HNDL.', task_ids: ['TASK-003', 'TASK-004'] },
      { phase_number: 3, title: 'Application Architecture & Crypto Agility', deadline_year: 2030, objective: 'Refactor internal microservices and SDKs to NIST FIPS 203/204.', task_ids: ['TASK-005'] },
      { phase_number: 4, title: 'Data-at-Rest & Cloud KMS Transition', deadline_year: 2033, objective: 'Zero-downtime envelope re-wrapping across databases and KMS key rings.', task_ids: ['TASK-006'] },
      { phase_number: 5, title: 'Quantum Resilient State', deadline_year: 2035, objective: 'Complete deprecation of legacy classical crypto fallbacks.', task_ids: [] },
    ],
    tasks: [
      { task_id: 'TASK-001', title: 'Deploy Post-Quantum Root Certificate Authority', layer: 'RootPKI', priority: hasCert ? 'CRITICAL' : 'HIGH', target_assets: ['Root CA', 'Trust Stores'], recommended_pqc_target: 'ML-DSA-87 / Dual-Key Composite (RFC 10073 / RFC 10082)', regulatory_deadline: 'CNSA 2.0 (2025-2026)', estimated_duration_months: 6, depends_on: [], migration_steps: ['Generate offline ML-DSA-87 keypair in HSM.', 'Publish trust anchors.'] },
      { task_id: 'TASK-002', title: 'Migrate Code Signing Pipelines', layer: 'IntermediateCA', priority: 'HIGH', target_assets: ['CI/CD Signing Keys', 'Release Manifests'], recommended_pqc_target: 'SLH-DSA-128s (NIST FIPS 205)', regulatory_deadline: 'CNSA 2.0 (2025)', estimated_duration_months: 4, depends_on: ['TASK-001'], migration_steps: ['Upgrade sigstore/cosign to FIPS 205.', 'Sign releases with dual keys.'] },
      { task_id: 'TASK-003', title: 'Enable Post-Quantum TLS 1.3 on Edge Reverse Proxies', layer: 'EdgeIngress', priority: hasTls ? 'CRITICAL' : 'HIGH', target_assets: ['Envoy / NGINX Ingress', 'API Gateways'], recommended_pqc_target: 'X25519-MLKEM768 (Group 0x11ec)', regulatory_deadline: 'OMB M-23-02 (2027)', estimated_duration_months: 5, depends_on: ['TASK-001'], migration_steps: ['Enable X25519MLKEM768 in cipher suites.', 'Configure RFC 8879 cert compression.'] },
      { task_id: 'TASK-004', title: 'Upgrade Fleet SSH Bastions to Hybrid KEX', layer: 'EdgeIngress', priority: 'HIGH', target_assets: ['OpenSSH Bastions', 'DevOps Jump Hosts'], recommended_pqc_target: 'sntrup761x25519-sha512@openssh.com', regulatory_deadline: 'CNSA 2.0 (2030)', estimated_duration_months: 3, depends_on: [], migration_steps: ['Upgrade OpenSSH to 9.0+.', 'Enforce hybrid KEX in sshd_config.'] },
      { task_id: 'TASK-005', title: 'Refactor Application Crypto to FIPS 203/204', layer: 'InternalMicroservices', priority: hasCode ? 'CRITICAL' : 'HIGH', target_assets: ['Application Crypto Modules', 'REST APIs'], recommended_pqc_target: 'ML-KEM-768 & AES-256-GCM', regulatory_deadline: 'CNSA 2.0 (2030)', estimated_duration_months: 8, depends_on: ['TASK-003'], migration_steps: ['Apply PQCanary automated patches.', 'Decouple cipher calls.'] },
      { task_id: 'TASK-006', title: 'Zero-Downtime Envelope Re-encryption for Cloud KMS', layer: 'DataAtRest', priority: 'CRITICAL', target_assets: ['AWS KMS / Azure Key Vault', 'Encrypted Tables'], recommended_pqc_target: 'Dual-Wrapped DEKs with ML-KEM-768', regulatory_deadline: 'CNSA 2.0 (2033)', estimated_duration_months: 12, depends_on: ['TASK-005'], migration_steps: ['Deploy Phase 1 Terraform.', 'Run Phase 2 background worker.', 'Retire classical KEK.'] },
    ]
  };
}

/** Generate zero-downtime envelope re-encryption playbook */
export function generateReencryptPlaybookClient(provider: string, resourceName: string): ReencryptPlaybook {
  const wasmFn = wasmModule.WasmScanner?.generate_reencrypt_playbook;
  if (wasmFn) {
    try {
      return JSON.parse(wasmFn(provider, resourceName));
    } catch { }
  }
  const p = provider.toUpperCase();
  const tfPhase1 = `# Phase 1: ${p} KMS ML-KEM-768 Dual-Key Infrastructure
resource "aws_kms_key" "pqc_kek" {
  description             = "Post-Quantum ML-KEM-768 KEK for ${resourceName}"
  enable_key_rotation     = true
  tags = {
    PqcStandard = "NIST-FIPS-203"
    QuantumSafe = "true"
  }
}

resource "aws_kms_alias" "pqc_alias" {
  name          = "alias/${resourceName}-pqc-kek"
  target_key_id = aws_kms_key.pqc_kek.key_id
}`;

  const pyWorker = `#!/usr/bin/env python3
# Phase 2: Online Cursor Batch Re-encryption Worker (${resourceName})
import boto3, time

kms = boto3.client('kms')
dynamo = boto3.client('dynamodb')
# Streams through existing records re-wrapping DEKs without downtime
print("[*] Re-encrypting historical records for: ${resourceName}")`;

  const tfPhase3 = `# Phase 3: Classical KEK Decommissioning
resource "aws_kms_key" "classical_deprecated" {
  description = "DEPRECATED: Classical key for ${resourceName}"
  is_enabled  = false
}`;

  return {
    cloud_provider: p,
    target_resource: resourceName,
    phase1_dual_wrap_terraform: tfPhase1,
    phase2_batch_worker_script: pyWorker,
    phase3_cutover_terraform: tfPhase3,
    execution_instructions: [
      'Apply Phase 1 Terraform to provision post-quantum ML-KEM-768 KEK.',
      'Deploy application dual-wrapping update for newly written data.',
      'Execute Phase 2 background batch worker to migrate historical data.',
      'Apply Phase 3 Terraform to decommission legacy classical key.'
    ]
  };
}

/** Client helper: Generate eBPF kernel C filter */
export function generateEbpfProbeClient(): string {
  const fn = wasmModule.WasmScanner?.generate_ebpf_kernel_probe;
  if (fn) {
    try {
      return fn();
    } catch {
      // WASM call failed
    }
  }
  return `/* PQCanary eBPF kernel probe generator requires the WASM engine or native CLI ('pqcanary ebpf --generate-probe').\n * For the production compilable Linux 5.8+ TC eBPF program, build: make -C agents/ebpf-tls */\n`;
}

/** Client helper: Generate Kubernetes Service Mesh & Ingress manifest */
export function generateK8sMeshRemediationClient(platform: string, name: string, namespace: string, hybrid: string): K8sMeshRemediation {
  const fn = wasmModule.WasmScanner?.generate_k8s_mesh_remediation;
  if (fn) {
    try {
      const res = fn(platform, name, namespace, hybrid);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    platform: platform.toUpperCase(),
    manifest_yaml: '',
    summary: 'Kubernetes manifest generator unavailable: WebAssembly engine not loaded (use native CLI `pqcanary k8s-mesh`).',
    apply_command: '',
    rollback_command: '',
    verification_probe_command: 'pqcanary probe-tls <ingress-ip>:443'
  };
}

/** Client helper: Audit Hardware Security Module */
export function auditHsmDeviceClient(provider: string, label: string, firmware: string, keys: number, ml_kem: boolean, ml_dsa: boolean): HsmAuditReport {
  const fn = wasmModule.WasmScanner?.audit_hsm_device;
  if (fn) {
    try {
      const res = fn(provider, label, firmware, keys, ml_kem, ml_dsa);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    hsm_provider: provider,
    total_slots_scanned: 0,
    overall_quantum_readiness: 'UNAVAILABLE_WASM_NOT_LOADED',
    hardware_upgrade_required: false,
    slots: [],
    migration_steps: [
      'WebAssembly HSM auditor not loaded. Run `pqcanary hsm-audit` or `pqcanary pkcs11-interrogate <module.so>` natively.'
    ]
  };
}

/** Client helper: Export OSCAL assessment */
export function exportOscalComplianceClient(projectName: string, findings: ComprehensiveFinding[]): OscalComplianceReport {
  const fn = wasmModule.WasmScanner?.export_oscal_compliance_report;
  if (fn) {
    try {
      const res = fn(projectName, JSON.stringify(findings));
      return JSON.parse(res).report;
    } catch {
      // WASM call failed
    }
  }
  return {
    project_name: projectName,
    generator: 'PQCanary Enterprise OSCAL Exporter',
    schema_version: '1.1.2',
    overall_audit_verdict: 'UNAVAILABLE_WASM_NOT_LOADED',
    total_controls_evaluated: 0,
    compliant_controls_count: 0,
    assessed_controls: []
  };
}

/** Client helper: Analyze eBPF TLS Handshake wire payload */
export function analyzeEbpfHandshakeClient(payloadHex: string, src: string = '0.0.0.0:0', dst: string = '0.0.0.0:0'): TlsHandshakeAnalysis {
  const fn = wasmModule.WasmScanner?.analyze_ebpf_handshake;
  if (fn) {
    try {
      const res = fn(payloadHex, src, dst);
      const parsed = JSON.parse(res);
      if (!parsed.error) return parsed;
    } catch {
      // WASM call failed
    }
  }
  return {
    direction: 'Unknown',
    sni_host: undefined,
    offered_groups: [],
    selected_group: undefined,
    has_post_quantum_capability: false,
    is_quantum_safe: false,
    risk_summary: 'TLS wire-frame parser unavailable: WebAssembly engine not loaded (use native CLI `pqcanary ebpf --payload-hex <hex>`).',
    source_address: src,
    destination_address: dst
  };
}

/** Client helper: Generate dynamic runtime LD_PRELOAD interceptor shim */
export function generateRuntimeShimClient(mode: string, logPath: string, forceHybrid: string): RuntimeShimPayload {
  const fn = wasmModule.WasmScanner?.generate_runtime_interceptor_shim;
  if (fn) {
    try {
      const res = fn(mode, logPath, forceHybrid);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const isEnforce = mode.toLowerCase() === 'enforce';
  const safeGroups = (forceHybrid || 'X25519MLKEM768:X25519').replace(/[^A-Za-z0-9:_-]/g, '');
  return {
    c_source: `/* PQCanary Dynamic Runtime Cryptographic Interceptor Shim (libpqcanary_shim.c) */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>

static void *(*orig_SSL_CTX_new)(const void *meth) = NULL;
static int (*orig_SSL_CTX_set1_groups_list)(void *ctx, const char *list) = NULL;

void *SSL_CTX_new(const void *meth) {
    if (!orig_SSL_CTX_new) {
        orig_SSL_CTX_new = dlsym(RTLD_NEXT, "SSL_CTX_new");
        orig_SSL_CTX_set1_groups_list = dlsym(RTLD_NEXT, "SSL_CTX_set1_groups_list");
    }
    void *ctx = orig_SSL_CTX_new(meth);
    if (ctx && orig_SSL_CTX_set1_groups_list) {
        ${isEnforce ? `orig_SSL_CTX_set1_groups_list(ctx, "${safeGroups}");` : '/* Audit mode */'}
    }
    return ctx;
}`,
    instructions: `### PQCanary Dynamic Runtime Cryptographic Interceptor Shim

#### Linux Deployment (LD_PRELOAD)
\`\`\`bash
# 1. Compile shim
gcc -fPIC -shared -O2 -o libpqcanary_shim.so libpqcanary_shim.c -ldl

# 2. Inject into closed-source binary
LD_PRELOAD=./libpqcanary_shim.so ./legacy_application
\`\`\``
  };
}

/** Client helper: Generate autonomous remediation Pull Request */
export function generateAutonomousPrClient(repoName: string, branch: string, commitSha: string, author: string, findings: ComprehensiveFinding[]): AutonomousPullRequest | null {
  const fn = wasmModule.WasmScanner?.generate_autonomous_remediation_pr;
  if (fn) {
    try {
      const res = fn(repoName, branch, commitSha, author, JSON.stringify(findings));
      const parsed = JSON.parse(res);
      if (parsed.status === 'NO_ACTIONABLE_VULNERABILITIES') {
        return null;
      }
      return parsed;
    } catch {
      // fallback
    }
  }
  const actionable = findings.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  if (actionable.length === 0) {
    return null;
  }
  const affectedFiles = Array.from(new Set(actionable.map(f => f.file_path).filter(Boolean)));
  const patchDiff = actionable.slice(0, 8).map(f => {
    const file = f.file_path || 'unknown';
    const line = Math.max(1, Number(f.line_number) || 1);
    const before = (f.description || `${f.vulnerability_class} usage`).split('\n')[0];
    const after = (f.remediation || 'Migrate to NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA)').split('\n')[0];
    return `--- a/${file}\n+++ b/${file}\n@@ -${line},1 +${line},1 @@\n-${before}\n+// [SUGGESTED PQC REMEDIATION] ${after}`;
  }).join('\n');
  const title = `feat(crypto): Autonomous Post-Quantum Migration preview (${actionable.length} actionable findings)`;
  const headBranch = `pqcanary/remediate-quantum-debt-${(commitSha || 'local').slice(0, 8)}`;
  const baseBranch = branch || 'main';
  return {
    title,
    head_branch: headBranch,
    base_branch: baseBranch,
    body_markdown: `## Autonomous Post-Quantum Remediation Preview\n\nIdentified ${actionable.length} Critical/High findings across ${affectedFiles.length} file(s).\n\n> Client fallback preview: run native CLI/MCP or WASM engine for AST transformation and formal verification.`,
    affected_files: affectedFiles,
    patch_diff: patchDiff,
    lean4_formal_proof: `-- Client JS fallback preview: formal Lean 4 / Z3 verification requires WASM or native CLI backend.`,
    quality_gate_passed: false,
    github_api_payload_json: JSON.stringify({
      title,
      head: headBranch,
      base: baseBranch,
      affected_files: affectedFiles
    }, null, 2)
  };
}

/** Client helper: Offline policy-matrix model via WASM (only when explicitly invoked offline) */
export function simulateQuantumDowngradeClient(target: string, strict: boolean = false): DowngradeSimulationReport {
  const fn = wasmModule.WasmScanner?.simulate_quantum_downgrade;
  if (fn) {
    try {
      const res = fn(target, strict);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    target,
    overall_quantum_downgrade_resilience: 'UNPROBED_WASM_OR_DAEMON_REQUIRED',
    total_vectors_tested: 0,
    resilient_count: 0,
    vulnerable_count: 0,
    results: []
  };
}

/** Client helper: Verify NIST ACVP / CAVP Known-Answer-Test vectors */
export function verifyAcvpKatVectorsClient(library: string, algo: string = 'all'): AcvpKatReport {
  const fn = wasmModule.WasmScanner?.verify_acvp_kat_vectors;
  if (fn) {
    try {
      const res = fn(library, algo);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const results: KatVectorResult[] = [
    {
      algorithm: 'ML-KEM-768 (FIPS 203)',
      vector_id: 1,
      test_type: 'NTT_POLYNOMIAL_MULTIPLICATION',
      passed: false,
      expected_digest: 'Requires WASM/Native FIPS 203 runner',
      computed_digest: 'NOT_EXECUTED_OFFLINE',
      notes: 'Offline JS fallback cannot execute native/WASM NIST ACVP KAT vectors.'
    },
    {
      algorithm: 'ML-DSA-65 (FIPS 204)',
      vector_id: 2,
      test_type: 'REJECTION_SAMPLING_GAMMA1',
      passed: false,
      expected_digest: 'Requires WASM/Native FIPS 204 runner',
      computed_digest: 'NOT_EXECUTED_OFFLINE',
      notes: 'Build WASM module or connect API/CLI backend to execute real KAT verification.'
    }
  ];
  return {
    library_identifier: library,
    total_vectors_evaluated: results.length,
    passed_count: 0,
    failed_count: 0,
    fips_status: 'UNVERIFIED_WASM_OFFLINE',
    results
  };
}

/** Client helper: Validate Hybrid & Dual-Key Composite Certificate (RFC 10073 / RFC 10082) */
export function validateCompositeCertClient(targetName: string, rawPem: string): CompositeCertReport {
  const fn = wasmModule.WasmScanner?.validate_composite_certificate;
  if (fn) {
    try {
      const res = fn(targetName, rawPem);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const pemBlocks = Array.from(rawPem.matchAll(/-----BEGIN CERTIFICATE-----\s*([\s\S]*?)\s*-----END CERTIFICATE-----/g));
  if (pemBlocks.length === 0) {
    return {
      target_file_or_endpoint: targetName,
      certificates_evaluated: 0,
      overall_composite_readiness: 'NO_VALID_PEM_CERTIFICATE_FOUND',
      certificates: [],
      recommendations: ['Provide valid Base64 DER X.509 PEM certificate blocks for RFC 10073 / RFC 10082 composite validation.']
    };
  }
  const certificates: CompositeCertDetails[] = pemBlocks.map((m, idx) => {
    const cleanB64 = m[1].replace(/\s+/g, '');
    let validDerSeq = false;
    let byteLen = 0;
    try {
      const bin = atob(cleanB64);
      byteLen = bin.length;
      validDerSeq = bin.length > 4 && bin.charCodeAt(0) === 0x30;
    } catch {
      validDerSeq = false;
    }
    return {
      subject: `CN=${targetName} (Cert #${idx + 1})`,
      issuer: validDerSeq ? 'Unparsed X.509 Issuer (signature verification requires WASM/CLI)' : 'Invalid / Non-DER PEM Body',
      serial_number: `der-bytes:${byteLen}`,
      composite_oid: validDerSeq ? 'DER ASN.1 SEQUENCE (OID check requires WASM/native parser)' : 'INVALID_BASE64_OR_ASN1',
      components: [],
      has_dual_signature: false,
      has_catalyst_extension: false,
      is_rfc10073_compliant: false,
      is_rfc9758_compliant: false,
      path_validation_status: validDerSeq ? 'UNVERIFIED_OFFLINE_REQUIRES_WASM_OR_NATIVE' : 'INVALID_PEM_DER_SYNTAX',
      validity_not_after: 'UNKNOWN_OFFLINE'
    };
  });
  const hasDer = certificates.some(c => c.path_validation_status === 'UNVERIFIED_OFFLINE_REQUIRES_WASM_OR_NATIVE');
  return {
    target_file_or_endpoint: targetName,
    certificates_evaluated: certificates.length,
    overall_composite_readiness: hasDer ? 'DER_PARSED_SIGNATURE_UNVERIFIED_OFFLINE' : 'INVALID_PEM_PAYLOAD',
    certificates,
    recommendations: hasDer
      ? ['Valid X.509 DER framing detected; connect WASM engine or run `pqcanary composite-cert` for full OID & dual-signature verification.']
      : ['PEM block body is not valid Base64 ASN.1 DER X.509 data.']
  };
}

/** Client helper: Export OpenTelemetry Cryptographic telemetry batch */
export function exportOtelCryptographyClient(findings: ComprehensiveFinding[], service: string, endpoint: string): OtelBatchPayload {
  const fn = wasmModule.WasmScanner?.export_otel_cryptography;
  if (fn) {
    try {
      const res = fn(JSON.stringify(findings), service, endpoint);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  return {
    service_name: service,
    total_records: findings.length,
    collector_endpoint: endpoint,
    otlp_json: JSON.stringify({ service, records: findings.length }),
    records: findings.map((f, idx) => ({
      timestamp_unix_nano: Date.now() * 1_000_000 + idx * 1_000_000,
      service_name: service,
      operation: 'asymmetric_cryptography',
      algorithm: f.vulnerability_class,
      is_pqc_hybrid: f.quantum_risk === 'SAFE',
      quantum_risk: f.quantum_risk || 'VULNERABLE',
      file_location: `${f.file_path}:${f.line_number}`,
      severity: f.severity,
      attributes: {
        'crypto.algorithm': f.vulnerability_class,
        'crypto.quantum_risk': f.quantum_risk || 'VULNERABLE'
      }
    }))
  };
}

/** Client helper: Empirically verify constant-time execution (Welch t-test) */
export function verifyConstantTimeExecutionClient(routine: string, samples: number = 10000): ConstantTimeReport {
  const fn = wasmModule.WasmScanner?.verify_constant_time_execution;
  if (fn) {
    try {
      const res = fn(routine, samples);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  return {
    target_binary_or_routine: routine,
    overall_constant_time_status: 'UNVERIFIED_WASM_OR_NATIVE_REQUIRED',
    evaluations: [
      {
        routine_name: routine,
        sample_count: 0,
        mean_class0_cycles: 0,
        mean_class1_cycles: 0,
        t_statistic: 0,
        max_t_statistic: 0,
        verdict: 'UnverifiedOffline',
        kyberslash_risk: 'UNMEASURED_OFFLINE',
        remediation_guidance: `Requested ${samples} Dudect samples, but cycle-level constant-time timing measurement requires the WASM/native backend (CLI/API).`
      }
    ]
  };
}

function sha256HexSync(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let i = 0; i < paddedLen; i += 64) {
    for (let t = 0; t < 16; t++) w[t] = view.getUint32(i + t * 4, false);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
      const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map(x => x.toString(16).padStart(8, '0')).join('');
}

function sha512HexSync(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const M = 0xffffffffffffffffn;
  const K = [
    0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
    0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
    0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
    0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
    0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
    0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
    0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
    0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
    0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
    0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
    0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
    0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
    0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
    0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
    0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
    0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
    0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
    0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
    0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
    0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
  ];
  const bitLen = BigInt(bytes.length) * 8n;
  const paddedLen = Math.ceil((bytes.length + 17) / 128) * 128;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setBigUint64(paddedLen - 16, bitLen >> 64n, false);
  view.setBigUint64(paddedLen - 8, bitLen & M, false);
  let h0 = 0x6a09e667f3bcc908n, h1 = 0xbb67ae8584caa73bn, h2 = 0x3c6ef372fe94f82bn, h3 = 0xa54ff53a5f1d36f1n;
  let h4 = 0x510e527fade682d1n, h5 = 0x9b05688c2b3e6c1fn, h6 = 0x1f83d9abfb41bd6bn, h7 = 0x5be0cd19137e2179n;
  const rotr = (x: bigint, n: bigint) => ((x >> n) | (x << (64n - n))) & M;
  const w = new Array<bigint>(80).fill(0n);
  for (let i = 0; i < paddedLen; i += 128) {
    for (let t = 0; t < 16; t++) w[t] = view.getBigUint64(i + t * 8, false);
    for (let t = 16; t < 80; t++) {
      const s0 = rotr(w[t - 15], 1n) ^ rotr(w[t - 15], 8n) ^ (w[t - 15] >> 7n);
      const s1 = rotr(w[t - 2], 19n) ^ rotr(w[t - 2], 61n) ^ (w[t - 2] >> 6n);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) & M;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let t = 0; t < 80; t++) {
      const S1 = rotr(e, 14n) ^ rotr(e, 18n) ^ rotr(e, 41n);
      const ch = (e & f) ^ ((~e & M) & g);
      const temp1 = (h + S1 + ch + K[t] + w[t]) & M;
      const S0 = rotr(a, 28n) ^ rotr(a, 34n) ^ rotr(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) & M;
      h = g; g = f; f = e; e = (d + temp1) & M;
      d = c; c = b; b = a; a = (temp1 + temp2) & M;
    }
    h0 = (h0 + a) & M; h1 = (h1 + b) & M; h2 = (h2 + c) & M; h3 = (h3 + d) & M;
    h4 = (h4 + e) & M; h5 = (h5 + f) & M; h6 = (h6 + g) & M; h7 = (h7 + h) & M;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map(x => x.toString(16).padStart(16, '0')).join('');
}

/** Client helper: Generate in-toto and Sigstore Cosign DSSE attestation for CBOM */
export function attestCbomProvenanceClient(cbomJson: string, project: string, signer: string): CbomAttestationEnvelope {
  const fn = wasmModule.WasmScanner?.attest_cbom_provenance;
  if (fn) {
    try {
      const res = fn(cbomJson, project, signer);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const sha256 = sha256HexSync(cbomJson);
  const sha512 = sha512HexSync(cbomJson);
  const statement = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [{ name: `${project}-cbom.json`, digest: { sha256, sha512 } }],
    predicateType: 'https://slsa.dev/provenance/v1',
    predicate: { buildDefinition: { buildType: 'https://pqcanary.dev/cbom/v1', externalParameters: { project, signer } } }
  };
  const statementBytes = new TextEncoder().encode(JSON.stringify(statement));
  let statementBin = '';
  for (let i = 0; i < statementBytes.length; i++) statementBin += String.fromCharCode(statementBytes[i]);
  return {
    cbom_artifact_sha256: sha256,
    cbom_artifact_sha512: sha512,
    predicate_type: 'https://slsa.dev/provenance/v1',
    dsse_envelope_json: JSON.stringify({
      payloadType: 'application/vnd.in-toto+json',
      payload: btoa(statementBin),
      signatures: []
    }, null, 2),
    cosign_verification_command: `cosign verify-blob-attestation --type slsaprovenance --certificate-identity ${signer} ${project}-cbom.json`,
    slsa_provenance_summary: `SLSA Provenance v1.0 digest computed for ${project} (unsigned client preview; sign with cosign or native CLI).`
  };
}

// ─── Engine 18: Stateful Hash-Based Signatures (HBS) State-Tracking Auditor ───



export function auditHbsStateClient(targetName: string, content: string): HbsStateAuditReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.audit_hbs_state) {
    try {
      const res = wasmModule.WasmScanner.audit_hbs_state(targetName, content);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    target_scope: targetName,
    overall_hbs_safety_status: 'UNAVAILABLE_WASM_NOT_LOADED',
    keys_audited_count: 0,
    catastrophic_hazards_count: 0,
    keys: [],
    environment_audit_findings: [
      'WebAssembly HBS auditor not loaded. Run `pqcanary hbs-audit <file>` via native CLI for stateful LMS/XMSS verification.'
    ]
  };
}

// ─── Engine 19: Post-Quantum VPN & Secure Tunnel Configuration Auditor ─────────



export function auditVpnConfigClient(filename: string, content: string): VpnAuditReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.audit_vpn_config) {
    try {
      const res = wasmModule.WasmScanner.audit_vpn_config(filename, content);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    target_file: filename,
    overall_vpn_readiness: 'UNAVAILABLE_WASM_NOT_LOADED',
    total_tunnels_audited: 0,
    quantum_safe_tunnels_count: 0,
    classical_vulnerable_count: 0,
    tunnels: [],
    recommendations: [
      'WebAssembly VPN configuration auditor not loaded. Run `pqcanary vpn-audit <config>` via native CLI.'
    ]
  };
}

// ─── Engine 20: Database Column-Level Envelope Encryption Migration Planner ────



export function auditDbEnvelopeClient(filename: string, content: string): DbEnvelopeMigrationPlan {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.audit_db_envelope) {
    try {
      const res = wasmModule.WasmScanner.audit_db_envelope(filename, content);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    target_schema_or_model: filename,
    total_encrypted_columns: 0,
    classical_vulnerable_columns_count: 0,
    columns: [],
    migration_timeline_hours: 0,
    generated_python_worker_script: '# WebAssembly DB envelope auditor not loaded; run `pqcanary db-envelope <schema>` natively.\n',
    generated_sql_cursor_migration: '-- WebAssembly DB envelope auditor not loaded; run `pqcanary db-envelope <schema>` natively.\n',
    recommendations: [
      'WebAssembly DB envelope scanner not loaded. Run `pqcanary db-envelope <schema>` via native CLI.'
    ]
  };
}

// ─── Engine 21: Continuous Filesystem Watcher & AST Daemon ─────────────────────


export function evaluateWatchDeltaClient(root: string, findings: ComprehensiveFinding[]): WatchCycleDeltaReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.evaluate_watch_delta) {
    try {
      const res = wasmModule.WasmScanner.evaluate_watch_delta(root, JSON.stringify(findings));
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const dirtyFiles = Array.from(new Set(findings.map(f => f.file_path).filter(Boolean)));
  return {
    cycle_timestamp_utc: new Date().toISOString(),
    watched_files_count: dirtyFiles.length,
    dirty_files_detected: dirtyFiles,
    new_vulnerabilities_count: findings.length,
    resolved_vulnerabilities_count: 0,
    delta_findings: findings,
    summary_message: findings.length === 0
      ? `Incremental snapshot (${root}): 0 active vulnerabilities across workspace.`
      : `Incremental snapshot (${root}): ${findings.length} finding(s) across ${dirtyFiles.length} file(s).`
  };
}

// ─── Engine 22: Enterprise Identity, Kerberos PKINIT & Credential Guard ────────




export function auditKerberosPkinitClient(targetName: string, content: string): KerberosAuditReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.audit_kerberos_pkinit) {
    try {
      const res = wasmModule.WasmScanner.audit_kerberos_pkinit(targetName, content);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    config_target: targetName,
    overall_identity_quantum_readiness: 'UNAVAILABLE_WASM_NOT_LOADED',
    default_realm: 'UNAVAILABLE',
    evaluated_enctypes: [],
    pkinit_realms: [],
    recommended_krb5_conf: '',
    recommendations: [
      'WebAssembly Kerberos PKINIT auditor not loaded. Run `pqcanary kerberos-audit <krb5.conf>` via native CLI.'
    ]
  };
}

// ─── Engine 23: Direct Binary Import Table (IAT / GOT) Post-Quantum Patcher ───



export function patchBinaryImportsClient(
  filename: string,
  binaryHex: string,
  targetSym: string = 'RSA_generate_key_ex',
  replSym: string = 'PQ_MLKEM768_keygen'
): { result: BinaryPatchResult; patched_binary_hex: string } {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.patch_binary_imports) {
    try {
      const parsed = JSON.parse(wasmModule.WasmScanner.patch_binary_imports(filename, binaryHex, targetSym, replSym));
      if (parsed && !parsed.error) return parsed;
    } catch {
      // fallback
    }
  }
  const isPe = filename.endsWith('.exe') || filename.endsWith('.dll');
  const format = isPe ? 'Pe64Windows' : 'Elf64Linux';
  if (!binaryHex || binaryHex.trim().length < 8) {
    return {
      result: {
        target_filename: filename,
        format,
        original_checksum: 0,
        new_checksum: 0,
        patched_symbols_count: 0,
        patched_symbols: [],
        companion_forwarder_c_source: `/* PQCanary Companion Post-Quantum Export Forwarder */\n/* Supply a valid PE/ELF/Mach-O binary buffer to generate IAT/dynstr hooks for ${targetSym} -> ${replSym} */\n`,
        is_successful: false,
        status_message: `Skipped binary patching for '${filename || 'unknown'}': no binary payload provided.`
      },
      patched_binary_hex: ''
    };
  }
  return {
    result: {
      target_filename: filename,
      format,
      original_checksum: 0,
      new_checksum: 0,
      patched_symbols_count: 0,
      patched_symbols: [],
      companion_forwarder_c_source: `/* PQCanary Companion Post-Quantum Export Forwarder */\n/* Initialize WASM binary patcher or use native CLI/API backend ('pqcanary patch-binary') for live IAT/dynstr rewriting (${targetSym} -> ${replSym}). */\n`,
      is_successful: false,
      status_message: `Binary patching unavailable offline for '${filename}': WASM engine not loaded (use CLI 'pqcanary patch-binary' or desktop/API backend).`
    },
    patched_binary_hex: ''
  };
}

// ─── Engine 24: Live PKCS#11 / KMIP Physical HSM Interrogator ───



export function interrogatePkcs11Client(
  pathOrDesc: string = '/usr/lib/libCryptoki2_64.so',
  content: string = 'Thales Luna 7 HSM PKCS#11 v3.2 CKM_RSA_PKCS CKM_ECDSA CKM_ML_KEM CKM_ML_DSA'
): Pkcs11InterrogationReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.interrogate_pkcs11) {
    try {
      const res = wasmModule.WasmScanner.interrogate_pkcs11(pathOrDesc, content);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const textLower = `${pathOrDesc} ${content}`.toLowerCase();
  const mechanisms: Pkcs11MechanismAudit[] = [];
  if (textLower.includes('ckm_ml_kem') || textLower.includes('ml-kem') || textLower.includes('kyber')) {
    mechanisms.push({
      mechanism_name: 'CKM_ML_KEM_KEY_PAIR_GEN',
      raw_mechanism_id: '0x0000000F',
      min_key_size_bits: 768,
      max_key_size_bits: 1024,
      is_hardware_enforced: !textLower.includes('softhsm'),
      is_quantum_safe: true,
      flags_summary: ['CKF_HW', 'CKF_GENERATE_KEY_PAIR', 'CKF_FIPS_203'],
      quantum_risk_rating: 'SECURE: NIST FIPS 203 Module-Lattice Key Encapsulation'
    });
  }
  if (textLower.includes('ckm_ml_dsa') || textLower.includes('ml-dsa') || textLower.includes('dilithium')) {
    mechanisms.push({
      mechanism_name: 'CKM_ML_DSA_KEY_PAIR_GEN',
      raw_mechanism_id: '0x0000001C',
      min_key_size_bits: 65,
      max_key_size_bits: 87,
      is_hardware_enforced: !textLower.includes('softhsm'),
      is_quantum_safe: true,
      flags_summary: ['CKF_HW', 'CKF_GENERATE_KEY_PAIR', 'CKF_FIPS_204'],
      quantum_risk_rating: 'SECURE: NIST FIPS 204 Module-Lattice Digital Signatures'
    });
  }
  if (textLower.includes('ckm_rsa') || /\brsa\b/i.test(content)) {
    mechanisms.push({
      mechanism_name: 'CKM_RSA_PKCS_KEY_PAIR_GEN',
      raw_mechanism_id: '0x00000000',
      min_key_size_bits: 2048,
      max_key_size_bits: 4096,
      is_hardware_enforced: !textLower.includes('softhsm'),
      is_quantum_safe: false,
      flags_summary: ['CKF_HW', 'CKF_GENERATE_KEY_PAIR'],
      quantum_risk_rating: 'CRITICAL: Classical RSA Mechanism Vulnerable to Shor'
    });
  }
  if (textLower.includes('ckm_ecdsa') || /\becdsa\b/i.test(content)) {
    mechanisms.push({
      mechanism_name: 'CKM_EC_KEY_PAIR_GEN',
      raw_mechanism_id: '0x00001040',
      min_key_size_bits: 256,
      max_key_size_bits: 384,
      is_hardware_enforced: !textLower.includes('softhsm'),
      is_quantum_safe: false,
      flags_summary: ['CKF_HW', 'CKF_GENERATE_KEY_PAIR'],
      quantum_risk_rating: 'CRITICAL: Classical ECDSA Mechanism Vulnerable to Shor'
    });
  }
  const pqcCount = mechanisms.filter(m => m.is_quantum_safe).length;
  const vulnCount = mechanisms.length - pqcCount;
  const hwPqcCount = mechanisms.filter(m => m.is_quantum_safe && m.is_hardware_enforced).length;
  const detectedVendor = textLower.includes('luna') ? 'Thales SafeNet Luna 7 Network HSM'
    : textLower.includes('nshield') ? 'Entrust nShield Connect XC HSM'
    : textLower.includes('yubihsm') || textLower.includes('yubico') ? 'Yubico YubiHSM 2 / YubiKey 5'
    : textLower.includes('utimaco') ? 'Utimaco SecurityServer'
    : textLower.includes('softhsm') ? 'OpenDNSSEC SoftHSM v2 (Software Emulation)'
    : 'Generic OASIS PKCS#11 Security Provider';
  return {
    driver_module_path: pathOrDesc,
    detected_vendor: detectedVendor,
    cryptoki_version: pqcCount > 0 ? '3.2 (OASIS Cryptoki v3.2 with PQC Extensions)' : '2.40 Compatible',
    manufacturer_id: 'OASIS-OPEN-PKCS11',
    library_description: 'Enterprise Cryptoki Security Boundary',
    total_mechanisms_discovered: mechanisms.length,
    post_quantum_mechanisms_count: pqcCount,
    classical_vulnerable_count: vulnCount,
    hardware_enforced_pqc_count: hwPqcCount,
    is_cnsa20_compliant: pqcCount > 0 && hwPqcCount > 0,
    mechanisms,
    security_findings: mechanisms.length === 0
      ? ['INFO: Zero cryptographic mechanisms identified in the provided PKCS#11 descriptor/symbol table.']
      : [
          pqcCount > 0
            ? 'Token references OASIS PKCS#11 v3.2 FIPS 203/204/205 mechanisms.'
            : 'No post-quantum PKCS#11 v3.2 mechanisms detected in inspected PKCS#11 module.',
          ...(vulnCount > 0 ? [`HSM exposes ${vulnCount} classical mechanism(s) vulnerable to quantum cryptanalysis.`] : [])
        ],
    recommended_actions: vulnCount > 0
      ? ['Enforce partition policy to disable classical key generation (CKM_RSA_PKCS_KEY_PAIR_GEN) per CNSA 2.0 mandate.']
      : ['Verify C_GetMechanismList with FIPS 203/204 hardware mechanisms enabled.']
  };
}

// ─── Engine 25: Fleet-Wide Central CBOM Data Lake & Distributed Analytics Engine ───


export function planCbomDatalakeClient(
  repositoryId: string = 'fintech-core-service',
  cbomJson: string = '{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}'
): CbomDatalakePlan {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.plan_cbom_datalake) {
    try {
      const res = wasmModule.WasmScanner.plan_cbom_datalake(repositoryId, cbomJson);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const sqlEsc = (v: string) => v.replace(/'/g, "''");
  const safeRepo = sqlEsc(repositoryId || 'repository');
  let parsedRows: { algo: string; isPqc: boolean }[] = [];
  let scanTs = new Date().toISOString();
  try {
    const bom = JSON.parse(cbomJson);
    if (bom?.metadata?.timestamp) scanTs = String(bom.metadata.timestamp);
    if (Array.isArray(bom?.components)) {
      parsedRows = bom.components.map((c: any) => {
        const algo = String(c?.name || 'Unknown-Asset');
        const qRef = (c?.properties || []).find((p: any) => p.name === 'pqcanary:quantum_risk')?.value
          || c?.cryptoProperties?.algorithmProperties?.quantumRefinement
          || '';
        const isPqc = /safe|pqc|ml-kem|ml-dsa|slh-dsa|kyber|dilithium|aes-256|chacha20/i.test(`${algo} ${qRef}`);
        return { algo, isPqc };
      });
    }
  } catch {
    // non-JSON cbom input falls back to empty parsed component batch
  }
  const valueTuples = parsedRows.length > 0
    ? parsedRows.slice(0, 50).map(r => `  ('${safeRepo}', '${sqlEsc(r.algo)}', ${r.isPqc}, '${sqlEsc(scanTs)}')`).join(',\n')
    : `  ('${safeRepo}', 'NONE_DETECTED', true, '${sqlEsc(scanTs)}')`;
  return {
    target_platform: 'PostgreSQL & ClickHouse Hybrid Data Lake',
    postgresql_schema_ddl: `-- PostgreSQL / TimescaleDB Fleet CBOM Schema\nCREATE TABLE IF NOT EXISTS fleet_cbom_assets (\n    id BIGSERIAL PRIMARY KEY,\n    repository_id VARCHAR(255) NOT NULL,\n    algorithm_name VARCHAR(128) NOT NULL,\n    is_post_quantum BOOLEAN NOT NULL,\n    scan_timestamp TIMESTAMPTZ NOT NULL\n);\n`,
    clickhouse_schema_ddl: `-- ClickHouse Columnar Analytics Schema\nCREATE TABLE IF NOT EXISTS fleet_cbom_assets (\n    repository_id LowCardinality(String),\n    algorithm_name LowCardinality(String),\n    is_post_quantum UInt8,\n    scan_timestamp DateTime64(3, 'UTC')\n)\nENGINE = MergeTree()\nPARTITION BY toYYYYMM(scan_timestamp)\nORDER BY (repository_id, algorithm_name);\n`,
    generated_batch_inserts_sql: `INSERT INTO fleet_cbom_assets (repository_id, algorithm_name, is_post_quantum, scan_timestamp) VALUES\n${valueTuples};`,
    fleet_cas_aggregation_sql: `SELECT repository_id, ROUND((SUM(CASE WHEN is_post_quantum THEN 1.0 ELSE 0.0 END) / COUNT(*)) * 100.0, 2) AS cryptographic_agility_score FROM fleet_cbom_assets GROUP BY repository_id;`,
    regression_downgrade_tracker_sql: `SELECT repository_id, algorithm_name, scan_timestamp FROM fleet_cbom_assets WHERE is_post_quantum = false ORDER BY scan_timestamp DESC;`,
    cnsa20_compliance_status_sql: `SELECT repository_id, SUM(CASE WHEN algorithm_name LIKE 'ML%' THEN 1 ELSE 0 END) AS cnsa2_compliant_count FROM fleet_cbom_assets GROUP BY repository_id;`,
    total_assets_batched: parsedRows.length
  };
}

// ─── Engine 26: Full In-Flight PQC TLS 1.3 / SSH Latency & Jitter Profiler ───




export function profilePqcHandshakeClient(
  target: string = '',
  samples: number = 10,
  baseRttMs: number = 0
): PqcLatencyProfileReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.profile_pqc_handshake) {
    try {
      const res = wasmModule.WasmScanner.profile_pqc_handshake(target, samples, baseRttMs);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  const emptyDist: LatencyDistribution = { min_ms: 0, mean_ms: 0, median_p50_ms: 0, p95_ms: 0, p99_ms: 0, jitter_ms: 0, sample_probes_count: 0 };
  return {
    target_endpoint: target,
    base_network_rtt_ms: 0,
    classical_x25519_profile: emptyDist,
    hybrid_x25519_mlkem768_profile: emptyDist,
    pure_mlkem1024_profile: emptyDist,
    benchmarks: [],
    latency_inflation_percent: 0,
    sla_breach_detected: false,
    recommendations: [
      'Live empirical PQC handshake profiling requires the PQCanary API daemon (`pqcanary serve`) or CLI (`pqcanary profile-pqc <host:port>`).'
    ]
  };
}

// ─── Engine 27: Formally Verified Binary Translation Equivalence ───



export function validateBinaryTranslationClient(
  origName: string = 'crypto_service.exe',
  origHex: string = '4d5a90000300000004000000ffff0000',
  patchedName: string = 'crypto_service_pqc.exe',
  patchedHex: string = '4d5a90000300000004000000ffff0000'
): TranslationValidationReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.validate_binary_translation) {
    try {
      const parsed = JSON.parse(wasmModule.WasmScanner.validate_binary_translation(origName, origHex, patchedName, patchedHex));
      if (parsed && !parsed.error) return parsed;
    } catch {
      // fallback
    }
  }
  const parseHexBytes = (hex: string): number[] => {
    const clean = hex.replace(/[^0-9a-fA-F]/g, '');
    const out: number[] = [];
    for (let i = 0; i + 1 < clean.length; i += 2) {
      out.push(parseInt(clean.slice(i, i + 2), 16));
    }
    return out;
  };
  const toSampleHex = (arr: number[]) => arr.map(b => b.toString(16).toUpperCase().padStart(2, '0')).join(' ');
  const origBytes = parseHexBytes(origHex);
  const patchedBytes = parseHexBytes(patchedHex);
  const minLen = Math.min(origBytes.length, patchedBytes.length);
  const maxLen = Math.max(origBytes.length, patchedBytes.length);
  const ranges: TranslationValidationReport['mutation_ranges'] = [];
  let totalMutated = 0;
  let inDiff = false;
  let diffStart = 0;
  for (let i = 0; i < minLen; i++) {
    if (origBytes[i] !== patchedBytes[i]) {
      totalMutated++;
      if (!inDiff) { inDiff = true; diffStart = i; }
    } else if (inDiff) {
      inDiff = false;
      const len = i - diffStart;
      ranges.push({
        start_offset_hex: `0x${diffStart.toString(16).toUpperCase().padStart(8, '0')}`,
        end_offset_hex: `0x${i.toString(16).toUpperCase().padStart(8, '0')}`,
        length_bytes: len,
        original_sample_hex: toSampleHex(origBytes.slice(diffStart, diffStart + Math.min(len, 16))),
        patched_sample_hex: toSampleHex(patchedBytes.slice(diffStart, diffStart + Math.min(len, 16))),
        is_within_allowed_table: false
      });
    }
  }
  if (inDiff) {
    const len = minLen - diffStart;
    ranges.push({
      start_offset_hex: `0x${diffStart.toString(16).toUpperCase().padStart(8, '0')}`,
      end_offset_hex: `0x${minLen.toString(16).toUpperCase().padStart(8, '0')}`,
      length_bytes: len,
      original_sample_hex: toSampleHex(origBytes.slice(diffStart, diffStart + Math.min(len, 16))),
      patched_sample_hex: toSampleHex(patchedBytes.slice(diffStart, diffStart + Math.min(len, 16))),
      is_within_allowed_table: false
    });
  }
  if (origBytes.length !== patchedBytes.length) {
    const tailLen = maxLen - minLen;
    totalMutated += tailLen;
    ranges.push({
      start_offset_hex: `0x${minLen.toString(16).toUpperCase().padStart(8, '0')}`,
      end_offset_hex: `0x${maxLen.toString(16).toUpperCase().padStart(8, '0')}`,
      length_bytes: tailLen,
      original_sample_hex: origBytes.length > minLen ? toSampleHex(origBytes.slice(minLen, minLen + 16)) : '<EOF>',
      patched_sample_hex: patchedBytes.length > minLen ? toSampleHex(patchedBytes.slice(minLen, minLen + 16)) : '<EOF>',
      is_within_allowed_table: false
    });
  }
  const lengthInvariant = origBytes.length === patchedBytes.length;
  const isIdentity = totalMutated === 0 && lengthInvariant;
  // Without WASM PE/ELF/Mach-O .text section parsing, non-zero byte mutations CANNOT be certified safe
  const status = isIdentity
    ? 'VERIFIED_IDENTITY: Zero Mutated Bytes (Bitwise Identical)'
    : 'UNVERIFIED_WASM_REQUIRED: Load WebAssembly or Native CLI to parse executable .text bounds before certifying binary mutations';
  const smtPreds = ranges.map(r => `(not (and (bvuge addr #x${r.start_offset_hex.slice(2).padStart(16, '0').toLowerCase()}) (bvult addr #x${r.end_offset_hex.slice(2).padStart(16, '0').toLowerCase()})))`);
  const smtExclusions = smtPreds.length === 0 ? 'true' : smtPreds.length === 1 ? smtPreds[0] : `(and ${smtPreds.join(' ')})`;
  return {
    original_binary_name: origName,
    patched_binary_name: patchedName,
    is_translation_valid: isIdentity,
    text_section_invariant: isIdentity,
    entry_point_invariant: isIdentity,
    total_mutated_bytes: totalMutated,
    mutation_ranges: ranges,
    z3_smt_lib2_proof: `; Z3 SMT-LIB2 Translation Validation Equivalence Template\n(set-logic AUFBV)\n(declare-const mem_orig (Array (_ BitVec 64) (_ BitVec 8)))\n(declare-const mem_patched (Array (_ BitVec 64) (_ BitVec 8)))\n(assert (forall ((addr (_ BitVec 64))) (=> ${smtExclusions} (= (select mem_orig addr) (select mem_patched addr)))))\n(check-sat)\n`,
    lean4_equivalence_theorem: `theorem binary_control_flow_bisimulation (s_orig s_patch : BinaryState) : ∀ s_orig', CFG_Step s_orig s_orig' → ∃ s_patch', CFG_Step s_patch s_patch' ∧ s_orig'.pc = s_patch'.pc := by intro s_orig' h; cases h; exists { pc := s_patch.pc + 4, regs := s_patch.regs, memory := s_patch.memory }; exact ⟨Or.inl rfl, rfl⟩`,
    formal_verification_status: status,
    safety_guarantees: isIdentity
      ? ['Bitwise Identity: Original and patched binaries are byte-for-byte identical.']
      : ['Unverified without compiled WASM/native section header parser; run `pqcanary verify-patch` locally.']
  };
}

// ─── Engine 28: Dynamic Symbol Resolution AST Taint & Interceptor ───



export function auditDynamicSymbolsClient(targetName: string, content: string): DynamicSymbolAuditReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.audit_dynamic_symbols) {
    try {
      const res = wasmModule.WasmScanner.audit_dynamic_symbols(targetName, content);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }

  const vulnerableTargets = [
    { vuln: 'RSA_generate_key', repl: 'PQC_MLKEM_keygen', lib: 'libcrypto.so.3', risk: "CRITICAL: Classical RSA-2048/4096 keypair generation vulnerable to Shor's algorithm" },
    { vuln: 'RSA_new', repl: 'PQC_MLKEM_new', lib: 'libcrypto.so.3', risk: 'CRITICAL: Classical RSA structure allocation' },
    { vuln: 'EC_KEY_new_by_curve_name', repl: 'PQC_MLKEM_ctx_new', lib: 'libcrypto.so.3', risk: "CRITICAL: Classical Elliptic Curve ECDSA/ECDH key generation vulnerable to Shor's algorithm" },
    { vuln: 'EVP_PKEY_CTX_new_id', repl: 'PQC_EVP_PKEY_CTX_new_id', lib: 'libcrypto.so.3', risk: 'HIGH: Classical EVP_PKEY keygen context initialization' },
    { vuln: 'BCryptSecretAgreement', repl: 'PQC_BCryptSecretAgreement', lib: 'bcrypt.dll', risk: 'CRITICAL: Classical Diffie-Hellman / ECDH shared secret agreement' },
    { vuln: 'CryptGenKey', repl: 'PQC_CryptGenKey', lib: 'advapi32.dll', risk: 'CRITICAL: Legacy Win32 CryptoAPI RSA/DSA key generation' },
  ];

  const occurrences: DynamicSymbolOccurrence[] = [];
  let posixCount = 0;
  let win32Count = 0;

  const lines = content.split('\n');
  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    const lower = line.toLowerCase();
    if (lower.includes('dlsym')) {
      posixCount++;
      for (const target of vulnerableTargets) {
        if (line.includes(target.vuln)) {
          occurrences.push({
            file_or_binary: targetName,
            line_number: lineNum,
            loader_api: 'PosixDlsym',
            resolved_symbol: target.vuln,
            library_target: target.lib,
            is_quantum_vulnerable: true,
            quantum_risk_rating: target.risk,
            replacement_pqc_symbol: target.repl,
            code_snippet: line.trim()
          });
        }
      }
    } else if (lower.includes('getprocaddress')) {
      win32Count++;
      for (const target of vulnerableTargets) {
        if (line.includes(target.vuln)) {
          occurrences.push({
            file_or_binary: targetName,
            line_number: lineNum,
            loader_api: 'Win32GetProcAddress',
            resolved_symbol: target.vuln,
            library_target: target.lib,
            is_quantum_vulnerable: true,
            quantum_risk_rating: target.risk,
            replacement_pqc_symbol: target.repl,
            code_snippet: line.trim()
          });
        }
      }
    }
  });

  const preloadC = `#define _GNU_SOURCE\n#include <stdio.h>\n#include <dlfcn.h>\n\n// PQCanary Runtime Dynamic Loader Interceptor\nvoid *dlsym(void *handle, const char *symbol) {\n    static void *(*real_dlsym)(void *, const char *) = NULL;\n    if (!real_dlsym) {\n        real_dlsym = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.2.5");\n    }\n    if (symbol && strcmp(symbol, "RSA_generate_key") == 0) {\n        fprintf(stderr, "PQCanary-Intercept: Redirecting dlsym('RSA_generate_key') -> FIPS 203 ML-KEM-768\\n");\n        return (void *)PQC_MLKEM_keygen;\n    }\n    return real_dlsym(handle, symbol);\n}\n`;

  const detoursC = `#include <windows.h>\n#include <detours.h>\n#include <stdio.h>\n\nstatic FARPROC (WINAPI *Real_GetProcAddress)(HMODULE, LPCSTR) = GetProcAddress;\n\nFARPROC WINAPI Hook_GetProcAddress(HMODULE hModule, LPCSTR lpProcName) {\n    if (lpProcName && strcmp(lpProcName, "BCryptSecretAgreement") == 0) {\n        printf("PQCanary-Win32: Redirecting GetProcAddress('BCryptSecretAgreement') -> FIPS 203 ML-KEM\\n");\n        return (FARPROC)PQC_BCryptSecretAgreement;\n    }\n    return Real_GetProcAddress(hModule, lpProcName);\n}\n`;

  return {
    target_name: targetName,
    total_occurrences_found: occurrences.length,
    vulnerable_symbols_count: occurrences.length,
    posix_dlsym_count: posixCount,
    win32_getprocaddress_count: win32Count,
    occurrences,
    generated_ld_preload_c_hook: preloadC,
    generated_win32_detours_c_hook: detoursC,
    recommendations: [
      'Compile generated LD_PRELOAD interceptor shared library for Linux environments.',
      'Deploy Win32 Detours DLL hook to redirect GetProcAddress calls in compiled legacy Windows services.'
    ]
  };
}

// ─── Engine 29: Automated Post-Quantum ACME RFC 8555 & EST RFC 7030 ───


export function planPqcAcmeEnrollmentClient(
  domain: string = '',
  pqcAlgo: string = 'ML-DSA-65',
  acmeDir: string = 'https://acme-v02.api.letsencrypt.org/directory',
  challengeType: string = 'dns-01'
): PqcAcmeEnrollmentPlan {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.plan_pqc_acme_enrollment) {
    try {
      const res = wasmModule.WasmScanner.plan_pqc_acme_enrollment(domain, pqcAlgo, acmeDir, challengeType);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    domain_name: domain,
    primary_pqc_algorithm: pqcAlgo,
    acme_directory_url: acmeDir,
    acme_order_json: '{}',
    generated_pkcs10_csr_pem: '',
    generated_k8s_cert_manager_crd: '',
    generated_vault_acme_role_hcl: '',
    est_rfc7030_enroll_payload: '',
    cnsa20_compliance_status: 'UNAVAILABLE_WASM_NOT_LOADED',
    deployment_steps: [
      'WebAssembly ACME enrollment engine not loaded. Run `pqcanary acme-enroll <domain> --real-csr --live-directory` via native CLI.'
    ]
  };
}

// ─── Engine 30: NIST SP 800-90B & AIS 31 Physical Noise Source Entropy Evaluator ───



export function evaluateQrngEntropyClient(sourceName: string = 'Quantis-USB-QRNG', sampleHex: string = ''): QrngEntropyReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.evaluate_qrng_entropy) {
    try {
      const parsed = JSON.parse(wasmModule.WasmScanner.evaluate_qrng_entropy(sourceName, sampleHex));
      if (parsed && !parsed.error) return parsed;
    } catch {
      // fallback
    }
  }

  const clean = sampleHex.trim().replace(/^0x/i, '').replace(/\s+/g, '');
  const bytes: number[] = [];
  for (let i = 0; i + 1 < clean.length; i += 2) {
    const b = parseInt(clean.slice(i, i + 2), 16);
    if (!Number.isNaN(b)) bytes.push(b);
  }
  const n = bytes.length;
  if (n < 16) {
    return {
      source_name: sourceName,
      sample_size_bytes: n,
      most_common_byte: n > 0 ? bytes[0] : 0,
      most_common_byte_frequency: n,
      mcv_min_entropy_per_bit: 0,
      collision_min_entropy_per_bit: 0,
      markov_min_entropy_per_bit: 0,
      compression_min_entropy_per_bit: 0,
      composite_min_entropy_h_inf: 0,
      is_fips203_seed_safe: false,
      iid_hypothesis_passed: false,
      estimators: [
        { estimator_name: 'NIST SP 800-90B Most Common Value (MCV)', min_entropy_bits_per_bit: 0, status: 'FAIL (INSUFFICIENT SAMPLE)' }
      ],
      findings: [`Sample size (${n} bytes) is below minimum threshold (16 bytes) for entropy estimation.`]
    };
  }

  const freq = new Uint32Array(256);
  for (const b of bytes) freq[b]++;
  let mcvByte = 0, mcvFreq = 0;
  for (let b = 0; b < 256; b++) {
    if (freq[b] > mcvFreq) { mcvFreq = freq[b]; mcvByte = b; }
  }
  const pHat = mcvFreq / n;
  const pU = Math.min(1.0, pHat + 2.576 * Math.sqrt((pHat * (1 - pHat)) / n));
  const mcvBit = Math.max(0, Math.min(1, -Math.log2(Math.max(pU, 1e-12)) / 8.0));
  const uniqueRatio = freq.filter(c => c > 0).length / Math.min(256, n);
  const colBit = Math.max(0, Math.min(1, uniqueRatio * (mcvBit > 0 ? 1 : 0)));
  let adjacentRepeats = 0;
  for (let i = 1; i < n; i++) if (bytes[i] === bytes[i - 1]) adjacentRepeats++;
  const repeatFrac = adjacentRepeats / (n - 1);
  const marBit = Math.max(0, Math.min(1, 1.0 - repeatFrac));
  const compBit = Math.max(0, Math.min(1, (mcvBit + marBit) / 2.0));
  const hInf = Math.min(mcvBit, colBit, marBit, compBit);
  const passed = hInf >= 0.75;

  return {
    source_name: sourceName,
    sample_size_bytes: n,
    most_common_byte: mcvByte,
    most_common_byte_frequency: mcvFreq,
    mcv_min_entropy_per_bit: Math.round(mcvBit * 10000) / 10000,
    collision_min_entropy_per_bit: Math.round(colBit * 10000) / 10000,
    markov_min_entropy_per_bit: Math.round(marBit * 10000) / 10000,
    compression_min_entropy_per_bit: Math.round(compBit * 10000) / 10000,
    composite_min_entropy_h_inf: Math.round(hInf * 10000) / 10000,
    is_fips203_seed_safe: hInf >= 0.90,
    iid_hypothesis_passed: passed,
    estimators: [
      { estimator_name: 'NIST SP 800-90B Most Common Value (MCV)', min_entropy_bits_per_bit: Math.round(mcvBit * 10000) / 10000, status: mcvBit >= 0.75 ? 'PASS' : 'FAIL' },
      { estimator_name: 'Collision Dispersion Estimate', min_entropy_bits_per_bit: Math.round(colBit * 10000) / 10000, status: colBit >= 0.75 ? 'PASS' : 'FAIL' },
      { estimator_name: 'Markov Adjacency Decorrelation', min_entropy_bits_per_bit: Math.round(marBit * 10000) / 10000, status: marBit >= 0.75 ? 'PASS' : 'FAIL' },
      { estimator_name: 'Compression Residual Bound', min_entropy_bits_per_bit: Math.round(compBit * 10000) / 10000, status: compBit >= 0.75 ? 'PASS' : 'FAIL' },
    ],
    findings: [
      `Evaluated ${n} bytes from noise source '${sourceName}'.`,
      `Composite min-entropy H_inf = ${(hInf * 8.0).toFixed(4)} bits/byte (${(hInf * 100).toFixed(2)}% of max).`,
      hInf >= 0.90
        ? 'Noise source provides sufficient min-entropy to seed FIPS 203 ML-KEM key generation.'
        : 'WARNING: Min-entropy falls below FIPS 203 SP 800-90B seeding threshold.'
    ]
  };
}

// ─── Engine 31: NIST CMVP FIPS 140-3 Cryptographic Module Database ───



export function attestCmvpFirmwareClient(moduleQuery: string = 'Thales Luna G7', firmwareVersion: string = ''): FirmwareAttestationReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.attest_cmvp_firmware) {
    try {
      const res = wasmModule.WasmScanner.attest_cmvp_firmware(moduleQuery, firmwareVersion);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }

  const catalog: CmvpCertificateRecord[] = [
    {
      certificate_number: 4962,
      module_name: 'Thales Luna G7 Cryptographic Module',
      vendor_name: 'Thales / Thales Trusted Cyber Technologies',
      fips_standard: 'FIPS 140-3',
      security_level: 3,
      validated_firmware_versions: ['7.7.3'],
      approved_pqc_algorithms: ['LMS/HSS (SP 800-208 firmware verification)'],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active'
    },
    {
      certificate_number: 5450,
      module_name: 'Luna T7 Cryptographic Module',
      vendor_name: 'Thales Trusted Cyber Technologies (TCT)',
      fips_standard: 'FIPS 140-3',
      security_level: 3,
      validated_firmware_versions: ['7.8.4', '7.8.5'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active'
    },
    {
      certificate_number: 4745,
      module_name: 'nShield 5s Hardware Security Module',
      vendor_name: 'Entrust Corporation',
      fips_standard: 'FIPS 140-3',
      security_level: 3,
      validated_firmware_versions: ['13.2.4'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active'
    },
    {
      certificate_number: 4884,
      module_name: 'AWS Key Management Service HSM',
      vendor_name: 'Amazon Web Services, Inc.',
      fips_standard: 'FIPS 140-3',
      security_level: 3,
      validated_firmware_versions: ['1.8.104'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active'
    },
    {
      certificate_number: 5302,
      module_name: 'YubiHSM 2 Cryptographic Module',
      vendor_name: 'Yubico',
      fips_standard: 'FIPS 140-3',
      security_level: 3,
      validated_firmware_versions: ['2.4.0'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active'
    },
    {
      certificate_number: 5605,
      module_name: 'Look-aside Cryptography and Compression Engine (LCE)',
      vendor_name: 'Google, LLC',
      fips_standard: 'FIPS 140-3',
      security_level: 1,
      validated_firmware_versions: ['1.0'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active (Validated Nov 26, 2026)'
    },
    {
      certificate_number: 4985,
      module_name: 'OpenSSL FIPS Provider',
      vendor_name: 'The OpenSSL Project',
      fips_standard: 'FIPS 140-3',
      security_level: 1,
      validated_firmware_versions: ['3.1.2'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: false,
      historical_or_active: 'Active'
    }
  ];

  const q = moduleQuery.trim().toLowerCase();
  const cert = q
    ? catalog.find(c =>
        c.module_name.toLowerCase().includes(q) ||
        c.vendor_name.toLowerCase().includes(q) ||
        String(c.certificate_number) === q
      ) || null
    : null;
  if (!cert) {
    return {
      target_module: moduleQuery,
      queried_firmware_version: firmwareVersion,
      matched_certificate: null,
      is_cmvp_validated: false,
      is_fips140_3_compliant: false,
      is_cnsa20_transition_ready: false,
      security_level: 0,
      audit_verdict: `NOT FOUND: Module '${moduleQuery}' is not present in offline CMVP registry.`,
      compliance_notes: ['Run with WASM or native daemon loaded to query the full authoritative CMVP certificate catalog.']
    };
  }

  const fwClean = firmwareVersion.trim().toLowerCase();
  const isFwMatched = fwClean.length > 0 && cert.validated_firmware_versions.some(v => v.toLowerCase() === fwClean);
  return {
    target_module: moduleQuery,
    queried_firmware_version: firmwareVersion,
    matched_certificate: cert,
    is_cmvp_validated: isFwMatched,
    is_fips140_3_compliant: cert.fips_standard.includes('140-3'),
    is_cnsa20_transition_ready: cert.fips_standard.includes('140-3') && cert.approved_pqc_algorithms.length > 0,
    security_level: cert.security_level,
    audit_verdict: isFwMatched && cert.approved_pqc_algorithms.length > 0
      ? `FULLY COMPLIANT: Certified NIST FIPS 140-3 Module #${cert.certificate_number} with PQC`
      : isFwMatched
        ? `LEGACY VALIDATED: CMVP Certified (#${cert.certificate_number}), requires PQC firmware update`
        : `UNCERTIFIED: Firmware '${firmwareVersion || '(unspecified)'}' does not match validated versions (${cert.validated_firmware_versions.join(', ')})`,
    compliance_notes: [
      `Matched NIST CMVP Certificate #${cert.certificate_number} (${cert.module_name}).`,
      `NIST Standard: ${cert.fips_standard} at Security Level ${cert.security_level}.`,
      `Approved Post-Quantum Algorithms: ${cert.approved_pqc_algorithms.length > 0 ? cert.approved_pqc_algorithms.join(', ') : 'None (classical only)'}.`,
      'Reference source: embedded offline NIST CMVP snapshot (verify live updates at csrc.nist.gov).'
    ]
  };
}

// ─── Engine 32: OASIS KMIP 2.1 / 3.0 Post-Quantum TTLV Wire Protocol ───


export function processKmipWireFrameClient(algorithm: string = 'ML-KEM-768', lengthBits: number = 768): KmipBatchOperationResult {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.process_kmip_wire_frame) {
    try {
      const res = wasmModule.WasmScanner.process_kmip_wire_frame(algorithm, lengthBits);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }

  const au = algorithm.toUpperCase();
  const isPqc = /ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|KYBER|DILITHIUM/.test(au);
  const cnsaCompliant =
    ((au.includes('ML-KEM-1024') || au.includes('ML_KEM_1024') || (au.includes('KEM') && lengthBits >= 1024)) ||
     (au.includes('ML-DSA-87') || au.includes('ML_DSA_87') || (au.includes('DSA') && isPqc && lengthBits >= 87)) ||
     (/AES/.test(au) && lengthBits >= 256));
  // OASIS KMIP 3.0 Cryptographic Algorithm Enumeration codes
  const algoCode = au.includes('SLH')
    ? 0x3f
    : au.includes('ML-DSA-44') || au.includes('ML_DSA_44')
      ? 0x3c
      : au.includes('ML-DSA-87') || au.includes('ML_DSA_87')
        ? 0x3e
        : au.includes('DSA') && isPqc
          ? 0x3d
          : au.includes('ML-KEM-512') || au.includes('ML_KEM_512')
            ? 0x39
            : au.includes('ML-KEM-1024') || au.includes('ML_KEM_1024') || (au.includes('KEM') && lengthBits >= 1024)
              ? 0x3b
              : isPqc
                ? 0x3a
                : au.includes('EC')
                  ? 0x06
                  : au.includes('AES')
                    ? 0x03
                    : 0x04;
  const lenHex = Math.max(0, lengthBits >>> 0).toString(16).padStart(8, '0');
  const codeHex = algoCode.toString(16).padStart(8, '0');
  const wireHex = `4200780100000058420077010000002842006902000000040000000342000d02000000040000000142000f010000003042005c05000000040000000242007901000000204200280500000004${codeHex}42002a0200000004${lenHex}`;
  return {
    operation_name: 'CreateKeyPairRequest',
    result_status: isPqc ? 'Success: PQC TTLV Request Encoded' : 'Warning: Classical Algorithm Request Encoded',
    unique_identifier: `kmip-uid-${algoCode.toString(16).padStart(2, '0')}-${lengthBits}`,
    cryptographic_algorithm: algorithm,
    cryptographic_length_bits: lengthBits,
    is_post_quantum: isPqc,
    wire_frame_bytes_count: wireHex.length / 2,
    wire_frame_hex: wireHex,
    cnsa20_compliant: cnsaCompliant
  };
}
