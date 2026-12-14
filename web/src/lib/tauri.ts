// PQCanary Hybrid Tauri IPC & Local REST Daemon Client

import { BUILTIN_RULES } from './builtinRules';
import { bytesToHex } from './fileScanner';
import { parseReportFile } from './reportImporter';
import { verifyConstantTimeExecutionClient } from './clientEngines';
import { isTauri, safeInvoke, ensureWasmScannerLoaded, wasmModule, apiFetch, getAuthHeaders } from './wasmRuntime';
import type { BaselineComparisonReport, BinaryInspectionReport, CbomDriftReport, CloudKmsReport, ComprehensiveFinding, ConstantTimeReport, DecoherenceReport, DowngradeSimulationReport, FileRiskScore, FleetMeshSummaryInfo, HndlEvaluationReport, HostCryptoAuditReport, KeystoreAuditReport, KmsKeyAudit, MeshEventInfo, PolicyEvaluationReport, PqcLatencyProfileReport, QrammScore, QuantumSimulationReport, RuleDefinition, RuntimeProcessAuditReport, SshProbeResult, TlsProbeResult } from './types';

export { BUILTIN_RULES };
export * from './types';
export * from './wasmRuntime';
export * from './fileScanner';
export * from './clientEngines';

/** Concolic symbolic execution test */
export async function testConcolic(snippet: string): Promise<string | null> {
  if (isTauri()) {
    try {
      return await safeInvoke<string | null>('test_concolic', { snippet });
    } catch {}
  }
  try {
    const resp = await apiFetch('/concolic', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ snippet }),
    });
    if (resp.ok) {
      const data = await resp.json();
      return data.details ?? data.status;
    }
  } catch {}

  // Offline client static symbolic pattern fallback (when Tauri/REST Z3 backend unavailable)
  const lower = snippet.toLowerCase();
  const hasSmallRsa = /\brsa[-_]?(?:512|1024)\b/i.test(snippet);
  const hasDes = /\b(?:des|3des|tripledes|rc4)\b/i.test(lower);
  const hasWeakHash = /\b(?:md5|sha1|sha-1)\b/i.test(lower);
  const hasWeakRandom = /\b(?:Math\.random|rand|random\.random)\s*\(\)/i.test(snippet);

  if (hasSmallRsa) {
    return 'Client Static Heuristic (Z3 backend offline): Weak RSA modulus < 2048 bits detected; vulnerable to GNFS / Shor factoring.';
  } else if (hasDes) {
    return 'Client Static Heuristic (Z3 backend offline): Obsolete symmetric cipher (DES/3DES/RC4, effective strength < 112 bits) detected.';
  } else if (hasWeakHash) {
    return 'Client Static Heuristic (Z3 backend offline): Collision-broken legacy hash function (MD5/SHA-1) detected.';
  } else if (hasWeakRandom) {
    return 'Client Static Heuristic (Z3 backend offline): Non-CSPRNG PRNG call detected in security-sensitive context.';
  }
  return null;
}

/** Linear memory formal sandbox */
export async function runMemorySandbox(): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('run_memory_sandbox');
    } catch {}
  }
  try {
    const resp = await apiFetch('/sandbox', {
      headers: getAuthHeaders(),
    });
    if (resp.ok) {
      const data = await resp.json();
      if (data.report) return data.report;
    }
  } catch {}
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.run_memory_sandbox) {
    try {
      return wasm.run_memory_sandbox();
    } catch {}
  }

  return 'Linear Memory Sandbox unavailable: local API daemon is offline and WebAssembly engine failed to initialize.';
}

/** Cognitive security Halstead metrics */
export async function testCognitiveSecurity(snippet: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('test_cognitive_security', { snippet });
    } catch {}
  }
  try {
    const resp = await apiFetch('/cognitive', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ snippet }),
    });
    if (resp.ok) {
      const d = await resp.json();
      return `Cognitive Security & Halstead Metrics:
Vocabulary: ${d.vocabulary} | Length: ${d.length} | Volume: ${d.volume?.toFixed(1)}
Difficulty: ${d.difficulty?.toFixed(1)} | Effort: ${d.effort?.toFixed(1)} | Time Required: ${d.time_seconds?.toFixed(0)}s
Estimated Bugs: ${d.estimated_bugs?.toFixed(3)} | Cyclomatic Complexity: ${d.cyclomatic_complexity}
Risk: ${d.risk_level}`;
    }
  } catch {}

  // High-fidelity client Halstead & McCabe calculation
  const words = snippet.match(/[A-Za-z0-9_$]+/g) || [];
  const operators = snippet.match(/[+\-*/%=<>!&|^~?:;,.()[\]{}]+/g) || [];
  const n1 = new Set(operators).size;
  const n2 = new Set(words).size;
  const N1 = operators.length;
  const N2 = words.length;
  const vocabulary = n1 + n2;
  const length = N1 + N2;
  const volume = length * Math.log2(Math.max(2, vocabulary));
  const difficulty = (n1 / 2) * (N2 / Math.max(1, n2));
  const effort = difficulty * volume;
  const timeSec = effort / 18;
  const bugs = volume / 3000;

  // McCabe cyclomatic complexity: count control-flow branch points + 1
  const branchMatches = snippet.match(/\b(if|else\s+if|for|while|case|catch)\b|&&|\|\||\?/g) || [];
  const cyclo = branchMatches.length + 1;
  const risk = cyclo > 20 ? 'CRITICAL RISK' : cyclo > 10 ? 'MEDIUM WARNING' : 'LOW RISK';

  return `Cognitive Security & Halstead Metrics:
Vocabulary: ${vocabulary} | Length: ${length} | Volume: ${volume.toFixed(1)}
Difficulty: ${difficulty.toFixed(1)} | Effort: ${effort.toFixed(1)} | Time Required: ${timeSec.toFixed(0)}s
Estimated Bugs: ${bugs.toFixed(3)} | Cyclomatic Complexity: ${cyclo}
Risk: ${risk}`;
}

/** Thermodynamics Landauer limit */
export async function testThermodynamics(temperatureKelvin?: number, gates?: number, erased?: number): Promise<string> {
  const rawT = temperatureKelvin !== undefined ? temperatureKelvin : 300;
  const t = Number.isFinite(rawT) && rawT > 0 ? rawT : 300;
  const g = Number.isFinite(gates) && (gates as number) >= 0 ? Math.floor(gates as number) : 10000;
  const eRaw = Number.isFinite(erased) && (erased as number) >= 0 ? Math.floor(erased as number) : 4000;
  const e = g > 0 ? Math.min(eRaw, g) : 0;
  if (isTauri()) {
    try {
      return await safeInvoke<string>('test_thermodynamics', {
        temperatureKelvin: t,
        gates: g,
        erased: e,
      });
    } catch {}
  }
  try {
    const query = new URLSearchParams();
    query.set('temp', t.toString());
    query.set('gates', g.toString());
    query.set('erased', e.toString());

    const resp = await apiFetch(`/thermodynamics?${query.toString()}`, { headers: getAuthHeaders() });
    if (resp.ok) {
      const data = await resp.json();
      return `Thermodynamic Security Profile (Landauer Limit)\nTemperature: ${data.temperature_kelvin} K\nMin Entropy Cost: ${data.min_entropy_cost_joules} J\nTotal Dissipation: ${data.total_dissipation_femtojoules} fJ\nThermal SCA Risk: ${data.vulnerable_to_sca ? "HIGH" : "SAFE"}`;
    }
  } catch {}

  // Exact Landauer physics: E = k_B * T * ln(2)
  const kB = 1.380649e-23;
  const ln2 = Math.LN2;
  const bitCost = kB * t * ln2;
  const totalJoules = e * bitCost;
  const femtoJoules = totalJoules * 1e15;
  const isSca = femtoJoules > 1.0;
  const ratioPct = g > 0 ? ((e / g) * 100).toFixed(1) : '0.0';

  return `Thermodynamic Security Profile (Landauer Limit)
Temperature: ${t.toFixed(1)} K (${(t - 273.15).toFixed(1)} °C)
Landauer Limit (per bit): ${bitCost.toExponential(3)} J/bit
Total Heat Dissipation: ${totalJoules.toExponential(3)} J (${femtoJoules.toFixed(4)} fJ)
Irreversible Gate Ratio: ${ratioPct}%
Thermal SCA Risk: ${isSca ? "YES — dissipation detectable by IR sensor (>1 fJ)" : "NO — dissipation below detectable threshold"}`;
}

/** Classify algorithm against NIST PQC standards */
export async function classifyAlgorithm(algorithm: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('classify_algorithm', { algorithm });
    } catch {}
  }
  try {
    const resp = await apiFetch('/classify', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ algorithm }),
    });
    if (resp.ok) {
      const data = await resp.json();
      const status = data.is_post_quantum_safe ? 'POST-QUANTUM SAFE' : 'QUANTUM VULNERABLE';
      return `Algorithm: ${data.algorithm}
Verdict: ${status}

${data.verdict}`;
    }
  } catch {}
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.classify_algorithm) {
    try {
      const data = JSON.parse(wasm.classify_algorithm(algorithm));
      const isSafe = Boolean(data.is_post_quantum_safe ?? data.is_safe);
      const status = isSafe ? 'POST-QUANTUM SAFE' : 'QUANTUM VULNERABLE';
      return `Algorithm: ${data.algorithm || algorithm}\nVerdict: ${status}\n\n${data.verdict ?? data.message ?? ''}`;
    } catch {}
  }

  throw new Error(`Unable to classify '${algorithm}': local API daemon is offline and WebAssembly engine is not loaded.`);
}

/** Export standalone zero-Mathlib, zero-sorry Lean 4 HoTT proof */
export async function exportHottProof(algorithm: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('export_hott_proof', { algorithm });
    } catch {}
  }
  try {
    const resp = await apiFetch('/hott/export', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ algorithm }),
    });
    if (resp.ok) {
      const ct = resp.headers.get('content-type') || '';
      if (ct.includes('application/json')) {
        const data = await resp.json();
        if (typeof data?.lean4_proof === 'string') return data.lean4_proof;
      }
      return await resp.text();
    }
  } catch {}
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.export_hott_proof) {
    try {
      return wasm.export_hott_proof(algorithm);
    } catch {}
  }

  throw new Error(`Unable to generate Lean 4 HoTT proof for '${algorithm}': local API daemon is offline and WebAssembly engine is not loaded.`);
}

/** Generate automated remediation patch */
export async function generatePatch(filePath: string, source: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('generate_patch', { filePath, source });
    } catch {}
  }
  try {
    const resp = await apiFetch('/patch', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ file_path: filePath, source }),
    });
    if (resp.ok) {
      const data = await resp.json();
      if (!data.changed) {
        return data.unified_diff || "No vulnerable patterns detected. Source is already compliant.";
      }
      const applied = Array.isArray(data.rules_applied) && data.rules_applied.length > 0
        ? `Rules applied:\n${data.rules_applied.join('\n')}\n\nDiff:\n`
        : '';
      return `${applied}${data.unified_diff || ''}`.trim() || "No remediation patch needed.";
    }
  } catch {}
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.generate_patch) {
    try {
      const data = JSON.parse(wasm.generate_patch(filePath, source));
      if (!data.changed) {
        return data.unified_diff || "No vulnerable patterns detected. Source is already compliant.";
      }
      const applied = Array.isArray(data.rules_applied) && data.rules_applied.length > 0
        ? `Rules applied:\n${data.rules_applied.join('\n')}\n\nDiff:\n`
        : '';
      return `${applied}${data.unified_diff || ''}`.trim() || "No remediation patch needed.";
    } catch {}
  }

  return "Automated patch synthesis unavailable: local API daemon is offline and WebAssembly engine is not loaded.";
}

/** Export CycloneDX 1.7 Cryptographic Bill of Materials (CBOM) */
export async function exportCbom(findings: ComprehensiveFinding[], target?: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('export_cbom', { findings, target: target || null });
    } catch {}
  }
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.export_cbom) {
    try {
      return wasmModule.WasmScanner.export_cbom(JSON.stringify(findings), target || 'Workspace');
    } catch {}
  }

  const serialUuid =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : '00000000-0000-4000-8000-' + Date.now().toString(16).padStart(12, '0').slice(-12);

  // Client CycloneDX 1.7 CBOM generator operating over caller's exact findings
  const cbom = {
    $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    serialNumber: `urn:uuid:${serialUuid}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: 'PQCanary Enterprise Scanner',
            version: '0.1.2',
            description: 'Post-Quantum Cryptographic Bill of Materials (CBOM) Engine'
          }
        ]
      },
      component: {
        type: 'application',
        name: target || 'Workspace',
        version: '0.1.2'
      }
    },
    components: findings.map((f, i) => ({
      type: 'cryptographic-asset',
      name: f.pattern_name || f.vulnerability_class,
      'bom-ref': `crypto:${(f.file_path || 'workspace').replace(/\\/g, '/')}:L${f.line_number || 1}:${f.rule_id || i + 1}`,
      description: f.description,
      properties: [
        { name: 'pqcanary:severity', value: f.severity },
        { name: 'pqcanary:quantum_risk', value: f.quantum_risk || 'VULNERABLE' },
        { name: 'pqcanary:file_path', value: f.file_path },
        { name: 'pqcanary:line_number', value: String(f.line_number || 1) },
        { name: 'pqcanary:remediation', value: f.remediation },
      ]
    }))
  };
  return JSON.stringify(cbom, null, 2);
}

/** Export OASIS SARIF 2.1.0 */
export async function exportSarif(findings: ComprehensiveFinding[], repository?: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('export_sarif', { findings, repository });
    } catch {}
  }
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.export_sarif) {
    try {
      return wasmModule.WasmScanner.export_sarif(JSON.stringify(findings), repository || null);
    } catch {}
  }

  // Client OASIS SARIF v2.1.0 generator operating over caller's exact findings
  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'PQCanary',
            version: '0.1.2',
            informationUri: 'https://github.com/Iqumnov/PQCanary',
            rules: Array.from(new Set(findings.map(f => f.rule_id || f.vulnerability_class))).map(ruleId => ({
              id: ruleId,
              shortDescription: { text: `Post-Quantum Cryptographic Rule ${ruleId}` },
              help: { text: 'Migrate to NIST FIPS 203/204 post-quantum standards.' }
            }))
          }
        },
        results: findings.map(f => ({
          ruleId: f.rule_id || f.vulnerability_class,
          level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : f.severity === 'MEDIUM' ? 'warning' : 'note',
          message: { text: f.description },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file_path },
                region: { startLine: f.line_number || 1 }
              }
            }
          ]
        }))
      }
    ]
  };
  return JSON.stringify(sarif, null, 2);
}

/** Fetch built-in cryptographic rule catalog (199 patterns) with optional category, severity, and quantum_risk filtering */
export async function fetchRulesCatalog(category?: string, severity?: string, quantumRisk?: string, token?: string): Promise<RuleDefinition[]> {
  if (isTauri()) {
    try {
      const res = await safeInvoke<RuleDefinition[]>('get_rules', { category, severity, quantumRisk });
      if (res && res.length > 0) return res;
    } catch {
      // Fall through to built-in rules
    }
  } else {
    try {
      const query = new URLSearchParams();
      if (category && category !== 'ALL') query.set('category', category);
      if (severity && severity !== 'ALL') query.set('severity', severity);
      if (quantumRisk && quantumRisk !== 'ALL') query.set('quantum_risk', quantumRisk);

      const resp = await apiFetch(`/rules${query.toString() ? `?${query.toString()}` : ''}`, {
        headers: getAuthHeaders(token ? { 'Authorization': `Bearer ${token}` } : undefined)
      });
      if (resp.ok) {
        const data = await resp.json();
        if (Array.isArray(data) && data.length > 0) return data;
      }
    } catch {
      // Fall through to built-in rules
    }
  }

  // Instant built-in client fallback (all 199 patterns)
  return BUILTIN_RULES.filter(r => {
    if (category && category !== 'ALL' && !r.category.toLowerCase().includes(category.toLowerCase())) return false;
    if (severity && severity !== 'ALL' && r.severity.toUpperCase() !== severity.toUpperCase()) return false;
    if (quantumRisk && quantumRisk !== 'ALL' && r.quantum_risk.toUpperCase() !== quantumRisk.toUpperCase()) return false;
    return true;
  });
}

// ─── CBOM Policy Evaluation & Compliance Scorecard ─────────────────────────────

/** Evaluate CycloneDX 1.7 CBOM against OPA / NIST SP 800-53 SC-13 & CNSA 2.0 policies */
export async function auditCbomPolicy(findings: ComprehensiveFinding[], target?: string): Promise<PolicyEvaluationReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<PolicyEvaluationReport>('audit_cbom_policy', { findings, target });
    } catch {
      // Fall through to client evaluation over caller findings
    }
  }

  // Client evaluation over caller's exact findings
  const nonCompliant = findings.filter(f => {
    const qr = (f.quantum_risk || '').toUpperCase();
    const sev = (f.severity || '').toUpperCase();
    if (qr === 'SAFE' || qr === 'NONE') return false;
    return qr === 'VULNERABLE' || sev === 'CRITICAL' || sev === 'HIGH';
  });
  const total = findings.length;
  const compliant = Math.max(0, total - nonCompliant.length);
  const rate = total === 0 ? 100 : Math.round((compliant / total) * 1000) / 10;
  return {
    total_assets: total,
    compliant_assets: compliant,
    non_compliant_assets: nonCompliant.length,
    compliance_rate_percent: rate,
    status: nonCompliant.length === 0 ? 'PASSED' : nonCompliant.length <= 2 ? 'WARNING' : 'FAILED',
    violations: nonCompliant.map(f => ({
      bom_ref: f.rule_id || 'NIST-SC13',
      asset_name: f.pattern_name || f.vulnerability_class,
      rule: 'NIST SP 800-53 Rev 5 SC-13 & CNSA 2.0',
      reason: f.description,
      location: `${f.file_path}:${f.line_number || 1}`,
    })),
  };
}

// ─── QRAMM Quantum Risk Assessment & Migration Model Scorecard ─────────────────

/** Compute standardized QRAMM migration readiness and 5-dimension maturity distribution */
export async function calculateQramm(findings: ComprehensiveFinding[]): Promise<QrammScore> {
  if (isTauri()) {
    try {
      return await safeInvoke<QrammScore>('calculate_qramm', { findings });
    } catch {
      // Fall through to client calculation over caller findings
    }
  }

  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.calculate_qramm) {
    try {
      const parsed = JSON.parse(wasm.calculate_qramm(JSON.stringify(findings)));
      if (parsed && !parsed.error) return parsed;
    } catch {}
  }

  // Client calculation matching core QrammEngine math
  let safeCount = 0;
  let hybridCount = 0;
  let partialCount = 0;
  let vulnerableCount = 0;
  let criticalCount = 0;
  let unknownCount = 0;

  const practices: Record<string, number> = {
    'Inventory & Discovery': 0,
    'Cryptographic Agility': 0,
    'Hybrid Architecture': 0,
    'Hardware & Microarchitecture': 0,
    'Governance & Policy': 0,
  };

  const primitives: Record<string, number> = {};
  const fileRisks: Record<string, FileRiskScore> = {};

  for (const f of findings) {
    const qRisk = (f.quantum_risk || 'UNKNOWN').toUpperCase();
    const sev = (f.severity || 'LOW').toUpperCase();
    const rule = (f.rule_id || f.pattern_name || '').toUpperCase();

    if (sev === 'CRITICAL') {
      criticalCount++;
    }
    if (qRisk === 'SAFE' || qRisk === 'NONE') safeCount++;
    else if (qRisk === 'HYBRID') hybridCount++;
    else if (qRisk === 'PARTIAL') partialCount++;
    else if (qRisk === 'VULNERABLE') vulnerableCount++;
    else unknownCount++;

    const prim = rule.includes('RSA') || rule.includes('ASYM') || rule.includes('KEM') ? 'Asymmetric KEM / Key Exchange'
      : rule.includes('SIG') || rule.includes('DSA') || rule.includes('ECDSA') ? 'Digital Signatures'
      : rule.includes('HASH') || rule.includes('MD5') || rule.includes('SHA') ? 'Hash Functions'
      : rule.includes('CERT') || rule.includes('X509') ? 'Certificates & PKI'
      : 'Symmetric Encryption & Ciphers';

    primitives[prim] = (primitives[prim] || 0) + 1;
    practices['Inventory & Discovery']++;
    if (qRisk === 'HYBRID') practices['Hybrid Architecture']++;
    if (qRisk === 'SAFE' || qRisk === 'NONE') practices['Cryptographic Agility']++;
    if (rule.includes('DPA') || rule.includes('HSM') || rule.includes('PKCS11') || rule.includes('HW')) {
      practices['Hardware & Microarchitecture']++;
    }
    practices['Governance & Policy']++;

    if (!fileRisks[f.file_path]) {
      fileRisks[f.file_path] = { file_path: f.file_path, risk_weight: 0, vulnerable_findings: 0, critical_findings: 0 };
    }
    if (qRisk === 'VULNERABLE') fileRisks[f.file_path].vulnerable_findings++;
    if (sev === 'CRITICAL') {
      fileRisks[f.file_path].critical_findings++;
      fileRisks[f.file_path].risk_weight += 5;
    } else if (qRisk === 'VULNERABLE') {
      fileRisks[f.file_path].risk_weight += 2;
    } else {
      fileRisks[f.file_path].risk_weight += 1;
    }
  }

  const total = findings.length;
  let rawScore = 100.0;
  if (total > 0) {
    const weightedPenalty = (criticalCount * 8.0) + (vulnerableCount * 4.0) + (partialCount * 1.5) + (unknownCount * 1.0);
    const maxPenalty = total * 8.0;
    const baseRatio = 1.0 - (weightedPenalty / maxPenalty);
    const safeBonus = ((safeCount + hybridCount) / total) * 15.0;
    rawScore = Math.min(100.0, Math.max(0.0, baseRatio * 100.0 + safeBonus - (criticalCount > 0 ? 15.0 : 0.0)));
    if (criticalCount > 0) rawScore = Math.min(rawScore, 55.0);
    else if (vulnerableCount > 0) rawScore = Math.min(rawScore, 79.9);
  }

  const posture = rawScore >= 80 ? 'QUANTUM_RESILIENT' : rawScore >= 50 ? 'TRANSITIONING' : 'AT_RISK';

  return {
    readiness_score: Math.round(rawScore * 10) / 10,
    posture_level: posture,
    total_findings: total,
    safe_count: safeCount,
    hybrid_count: hybridCount,
    partial_count: partialCount,
    vulnerable_count: vulnerableCount,
    critical_count: criticalCount,
    practice_distribution: practices,
    by_primitive: primitives,
    top_risk_files: Object.values(fileRisks).sort((a, b) => b.risk_weight - a.risk_weight).slice(0, 5),
  };
}

// ─── Host Operating System Cryptographic Environment Audit ───────────────────

/** Inspect host operating system for installed OpenSSL versions, OQS providers, and PQC runtimes */
export async function auditHostCryptography(): Promise<HostCryptoAuditReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<HostCryptoAuditReport>('audit_host_cryptography');
    } catch {
      // Fall through to REST / client
    }
  }
  try {
    const resp = await apiFetch('/audit/host', {
      headers: getAuthHeaders(),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Offline client fallback
  }

  // Browser sandbox cannot inspect host OS libraries or root trust stores directly
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : 'Unknown Browser';
  const isWin = ua.includes('Windows');
  const isMac = ua.includes('Mac');
  const isLinux = !isWin && !isMac;

  return {
    os_name: isWin ? 'Windows' : isMac ? 'macOS' : isLinux ? 'Linux' : 'Unknown OS',
    os_family: isWin ? 'windows' : isMac ? 'darwin' : 'unix',
    arch: typeof navigator !== 'undefined' && (navigator as any).userAgentData?.architecture ? (navigator as any).userAgentData.architecture : 'unknown',
    openssl_detected: false,
    openssl_version: undefined,
    openssl_pqc_ready: false,
    system_crypto_libraries: [],
    trust_store_path: undefined,
    quantum_readiness_posture: 'UNAVAILABLE (API Daemon Offline)',
    recommendations: [
      'Start the PQCanary daemon (pqcanary serve) or run native CLI (pqcanary audit-host) to empirically inspect host OpenSSL, CNG providers, and system trust stores.',
    ],
  };
}

// ─── Exact Statevector Quantum Circuit Simulation ────────────────────────────

/** Execute exact unitary statevector quantum circuit simulation with measurement shots */
export async function simulateQuantumCircuit(numQubits: number, targetState?: string, shots?: number): Promise<QuantumSimulationReport> {
  const target = targetState ?? '101';
  const numShots = shots ?? 1024;
  if (isTauri()) {
    try {
      return await safeInvoke<QuantumSimulationReport>('simulate_quantum_circuit', {
        numQubits,
        targetState: target,
        shots: numShots,
      });
    } catch {
      // Fall through to REST / client
    }
  }
  try {
    const resp = await apiFetch('/qpu/simulate', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ qubits: numQubits, target, shots: numShots }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Offline client simulation
  }

  // Exact unitary statevector simulation of Grover's amplitude amplification (up to 12 qubits)
  const n = Math.max(1, Math.min(12, Math.floor(Number.isFinite(numQubits) ? numQubits : 3)));
  const dim = 1 << n;
  const cleanTarget = /^[01]+$/.test(target)
    ? target.slice(-n).padStart(n, '0')
    : '1'.repeat(n);
  const targetIdx = parseInt(cleanTarget, 2);
  const totalShots = Math.max(1, Math.floor(Number.isFinite(numShots) ? numShots : 1024));

  const amps = new Float64Array(dim).fill(1.0 / Math.sqrt(dim));
  const iterations = Math.max(1, Math.floor((Math.PI / 4.0) * Math.sqrt(dim)));

  for (let it = 0; it < iterations; it++) {
    // 1. Oracle phase inversion O|w> = -|w>
    amps[targetIdx] = -amps[targetIdx];
    // 2. Grover diffusion operator 2|s><s| - I
    let mean = 0;
    for (let i = 0; i < dim; i++) mean += amps[i];
    mean /= dim;
    for (let i = 0; i < dim; i++) amps[i] = 2.0 * mean - amps[i];
  }

  const counts: Record<string, number> = {};
  const probs: Record<string, number> = {};
  const remainders: { bitstring: string; frac: number }[] = [];
  let assignedShots = 0;
  let dominantBitstring = cleanTarget;
  let maxProb = -1;

  for (let i = 0; i < dim; i++) {
    const bitstring = i.toString(2).padStart(n, '0');
    const p = Math.min(1.0, Math.max(0.0, amps[i] * amps[i]));
    probs[bitstring] = Math.round(p * 10000) / 10000;
    if (p > maxProb) {
      maxProb = p;
      dominantBitstring = bitstring;
    }
    const exactShots = p * totalShots;
    const baseShots = Math.floor(exactShots);
    counts[bitstring] = baseShots;
    assignedShots += baseShots;
    remainders.push({ bitstring, frac: exactShots - baseShots });
  }

  // Hamilton/largest-remainder apportionment so sum(counts) === totalShots exactly
  remainders.sort((a, b) => b.frac - a.frac);
  let remIdx = 0;
  while (assignedShots < totalShots && remIdx < remainders.length) {
    counts[remainders[remIdx].bitstring] += 1;
    assignedShots++;
    remIdx++;
  }

  return {
    num_qubits: n,
    statevector_dimension: dim,
    measurement_counts: counts,
    probabilities: probs,
    dominant_state: `|${dominantBitstring}⟩`,
    execution_target: `Client Unitary Statevector Simulator (Target: ${cleanTarget}, ${iterations} Grover iters)`,
  };
}

// ─── Active Live Network TLS 1.3 & SSH Post-Quantum Probes ───────────────────

function parseHostPort(target: string, fallbackPort: number): { host: string; port: number } {
  const stripped = target.trim().replace(/^(?:https?|ssh):\/\//i, '').split('/')[0];
  if (stripped.startsWith('[')) {
    const closeIdx = stripped.indexOf(']');
    if (closeIdx !== -1) {
      const host = stripped.slice(1, closeIdx);
      const rest = stripped.slice(closeIdx + 1);
      const portNum = rest.startsWith(':') ? parseInt(rest.slice(1), 10) : NaN;
      return { host, port: Number.isFinite(portNum) && portNum > 0 ? portNum : fallbackPort };
    }
  }
  const firstColon = stripped.indexOf(':');
  const lastColon = stripped.lastIndexOf(':');
  if (firstColon !== -1 && firstColon === lastColon) {
    const host = stripped.slice(0, lastColon);
    const portNum = parseInt(stripped.slice(lastColon + 1), 10);
    return { host, port: Number.isFinite(portNum) && portNum > 0 ? portNum : fallbackPort };
  }
  return { host: stripped, port: fallbackPort };
}

function normalizeSshProbeResult(raw: any): SshProbeResult {
  const banner = String(raw?.server_banner || '');
  const verMatch = banner.match(/^SSH-[^\s-]+/i);
  const kexList: string[] = Array.isArray(raw?.kex_algorithms) ? raw.kex_algorithms : [];
  const pqcAlgos: string[] = Array.isArray(raw?.post_quantum_algorithms)
    ? raw.post_quantum_algorithms
    : [
        ...(raw?.pqc_kex_supported ? [String(raw.pqc_kex_supported)] : []),
        ...kexList.filter((k) => /sntrup|mlkem|kyber/i.test(k)),
      ];
  return {
    host: String(raw?.host || ''),
    port: Number(raw?.port || 22),
    protocol_version: raw?.protocol_version || (verMatch ? verMatch[0] : 'SSH-2.0'),
    server_banner: banner,
    kex_algorithms: kexList,
    is_post_quantum_safe: Boolean(raw?.is_post_quantum_safe),
    is_hybrid: typeof raw?.is_hybrid === 'boolean'
      ? raw.is_hybrid
      : pqcAlgos.some((a) => /sntrup|mlkem|x25519|nistp/i.test(a)),
    post_quantum_algorithms: Array.from(new Set(pqcAlgos)),
    host_key_algorithms: Array.isArray(raw?.host_key_algorithms) ? raw.host_key_algorithms : [],
    pqc_host_keys_supported: Array.isArray(raw?.pqc_host_keys_supported) ? raw.pqc_host_keys_supported : [],
    weak_host_keys_detected: Array.isArray(raw?.weak_host_keys_detected) ? raw.weak_host_keys_detected : [],
    weak_ciphers_detected: Array.isArray(raw?.weak_ciphers_detected) ? raw.weak_ciphers_detected : [],
    rtt_ms: Number(raw?.rtt_ms || 0),
  };
}

/** Active live probe of network endpoint (TLS 1.3, STARTTLS smtp/imap/pop3/postgres/ldap, or bounded IPv4 CIDR) */
export async function probeTls(
  target: string,
  port?: number,
  starttls?: string,
  concurrency?: number
): Promise<TlsProbeResult> {
  const isCidr = /^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(target.trim());
  const parsed = isCidr ? { host: target.trim(), port: port ?? 443 } : parseHostPort(target, 443);
  const cleanHost = parsed.host;
  const p = port ?? (starttls ? undefined : parsed.port);

  if (isTauri()) {
    try {
      return await safeInvoke<TlsProbeResult>('probe_tls', {
        target: cleanHost,
        port: p,
        starttls,
        concurrency,
      });
    } catch {
      // Fall through to REST / client
    }
  }
  try {
    const resp = await apiFetch('/probe', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ target: cleanHost, port: p, starttls, concurrency }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }

  throw new Error(`Unable to probe ${cleanHost}${p ? `:${p}` : ''} - TLS 1.3 / STARTTLS probe requires active connection to the PQCanary API daemon ('pqcanary serve') or Desktop app.`);
}

/** Active live probe of SSH server over TCP for Post-Quantum hybrid key exchange */
export async function probeSsh(target: string, port?: number): Promise<SshProbeResult> {
  const parsed = parseHostPort(target, 22);
  const cleanHost = parsed.host;
  const p = port ?? parsed.port;

  if (isTauri()) {
    try {
      const res = await safeInvoke<any>('probe_ssh', { target: cleanHost, port: p });
      return normalizeSshProbeResult(res);
    } catch {
      // Fall through to REST / client
    }
  }
  try {
    const resp = await apiFetch('/probe/ssh', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ target: cleanHost, port: p }),
    });
    if (resp.ok) {
      return normalizeSshProbeResult(await resp.json());
    }
  } catch {
    // Daemon unreachable
  }

  throw new Error(`Unable to probe ${cleanHost}:${p} - SSH key-exchange probe requires active connection to the PQCanary API daemon ('pqcanary serve').`);
}

// ─── Baseline Regression & Differential Scan Engine ───────────────────────────

/** Compare current scan findings against previous baseline JSON/SARIF file content */
export async function compareBaseline(findings: ComprehensiveFinding[], baselineContent: string): Promise<BaselineComparisonReport> {
  if (isTauri()) {
    return await safeInvoke<BaselineComparisonReport>('compare_baseline', {
      findings,
      baselineContent,
    });
  }
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.compare_baseline) {
    try {
      const resJson = wasmModule.WasmScanner.compare_baseline(JSON.stringify(findings), baselineContent);
      const parsed = JSON.parse(resJson);
      if (parsed && parsed.error) {
        throw new Error(parsed.error);
      }
      return parsed;
    } catch (e) {
      if (e instanceof Error && e.message.includes('Invalid')) {
        throw e;
      }
    }
  }

  const trimmed = baselineContent.trim();
  if (!trimmed) {
    throw new Error('Baseline content is empty.');
  }

  // Universal client parsing of baseline content across ALL formats (PQCanary JSON, CBOM, SARIF, CSV, HTML, raw findings)
  const bundle = parseReportFile(trimmed);
  if (!bundle) {
    throw new Error('Could not parse baseline file: unrecognized or corrupt JSON/SARIF/CBOM format.');
  }
  const baselineFindings: ComprehensiveFinding[] = bundle.findings;

  const sigOf = (f: ComprehensiveFinding) =>
    `${(f.file_path || '').replace(/\\/g, '/')}:${f.line_number || 0}:${f.rule_id || f.vulnerability_class}`;

  // Exact multiset comparison (preserves duplicate findings on the same line)
  const baselineCounts = new Map<string, number>();
  for (const f of baselineFindings) {
    const s = sigOf(f);
    baselineCounts.set(s, (baselineCounts.get(s) || 0) + 1);
  }

  const remainingBaseline = new Map(baselineCounts);
  const newFindings: ComprehensiveFinding[] = [];
  const existingFindings: ComprehensiveFinding[] = [];

  for (const f of findings) {
    const s = sigOf(f);
    const rem = remainingBaseline.get(s) || 0;
    if (rem > 0) {
      remainingBaseline.set(s, rem - 1);
      existingFindings.push(f);
    } else {
      newFindings.push(f);
    }
  }

  const currentCounts = new Map<string, number>();
  for (const f of findings) {
    const s = sigOf(f);
    currentCounts.set(s, (currentCounts.get(s) || 0) + 1);
  }
  const remainingCurrent = new Map(currentCounts);
  const resolvedFindings: ComprehensiveFinding[] = [];
  for (const f of baselineFindings) {
    const s = sigOf(f);
    const rem = remainingCurrent.get(s) || 0;
    if (rem > 0) {
      remainingCurrent.set(s, rem - 1);
    } else {
      resolvedFindings.push(f);
    }
  }

  return {
    total_current: findings.length,
    total_baseline: baselineFindings.length,
    new_count: newFindings.length,
    existing_count: existingFindings.length,
    resolved_count: resolvedFindings.length,
    new_findings: newFindings,
    existing_findings: existingFindings,
    resolved_findings: resolvedFindings,
  };
}

// ─── Lindblad Master Equation Decoherence Simulation ─────────────────────────

/** Simulate density matrix evolution rho(t) under environmental thermal noise and dephasing */
export async function simulateDecoherence(t1Us?: number, t2Us?: number, durationUs?: number): Promise<DecoherenceReport> {
  const t1 = t1Us ?? 100.0;
  const t2 = t2Us ?? 80.0;
  const dur = durationUs ?? 50.0;

  const safeT1 = Number.isFinite(t1) && t1 > 0 ? t1 : 100.0;
  const safeT2 = Math.min(Number.isFinite(t2) && t2 > 0 ? t2 : 80.0, 2.0 * safeT1);
  const safeDur = Number.isFinite(dur) && dur >= 0 ? dur : 50.0;

  try {
    const resp = await apiFetch('/decoherence/simulate', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({
        t1_sec: safeT1 * 1e-6,
        t2_sec: safeT2 * 1e-6,
        simulation_time_sec: safeDur * 1e-6,
      }),
    });
    if (resp.ok) {
      const apiData = await resp.json();
      const purity = typeof apiData?.purity === 'number' && Number.isFinite(apiData.purity) ? apiData.purity : null;
      const coherenceMag = typeof apiData?.coherence_magnitude === 'number' && Number.isFinite(apiData.coherence_magnitude)
        ? apiData.coherence_magnitude
        : null;
      if (purity !== null && coherenceMag !== null) {
        const rho00 = Array.isArray(apiData?.rho_t_real?.[0]) && typeof apiData.rho_t_real[0][0] === 'number'
          ? apiData.rho_t_real[0][0]
          : 0.5;
        const rho11 = Array.isArray(apiData?.rho_t_real?.[1]) && typeof apiData.rho_t_real[1][1] === 'number'
          ? apiData.rho_t_real[1][1]
          : 0.5;
        const fidelity = Math.min(1.0, Math.max(0.0, 0.5 * (rho00 + rho11) + coherenceMag));
        return {
          t1_us: safeT1,
          t2_us: safeT2,
          duration_us: safeDur,
          purity_loss_percent: Math.round((1.0 - purity) * 1000) / 10,
          fidelity_decay_percent: Math.round((1.0 - fidelity) * 1000) / 10,
          effective_coherence_time_us: Math.round(((safeT1 * safeT2) / (safeT1 + safeT2)) * 10) / 10,
        };
      }
    }
  } catch {
    // Offline client simulation
  }

  // Exact analytical Lindblad density-matrix evolution from initial |+> state
  // (physical T2 <= 2*T1 constraint under amplitude damping T1 and dephasing T2)
  const e1 = Math.exp(-safeDur / safeT1);
  const e2 = Math.exp(-safeDur / safeT2);
  const rho00 = 1.0 - 0.5 * e1;
  const rho11 = 0.5 * e1;
  const absRho01 = 0.5 * e2;
  const purity = Math.min(1.0, Math.max(0.0, rho00 * rho00 + rho11 * rho11 + 2.0 * absRho01 * absRho01));
  // Fidelity F(|+>, rho(t)) = <+|rho(t)|+> = 0.5 * (rho00 + rho11 + 2*Re(rho01)) = 0.5 * (1 + exp(-t/T2))
  const fidelity = 0.5 * (1.0 + e2);

  return {
    t1_us: safeT1,
    t2_us: safeT2,
    duration_us: safeDur,
    purity_loss_percent: Math.round((1.0 - purity) * 1000) / 10,
    fidelity_decay_percent: Math.round((1.0 - fidelity) * 1000) / 10,
    effective_coherence_time_us: Math.round(((safeT1 * safeT2) / (safeT1 + safeT2)) * 10) / 10,
  };
}

// ─── Native Binary & Shared Library Disassembler (SandboxAQ Parity) ─────────

/** Disassemble compiled native binary (.exe, .dll, ELF) and scan machine-code crypto constants */
export async function scanBinaryFile(fileName: string, filePath?: string, base64Content?: string): Promise<BinaryInspectionReport> {
  if (isTauri()) {
    return await safeInvoke<BinaryInspectionReport>('scan_binary_file', { fileName, filePath, base64Content });
  }
  try {
    const resp = await apiFetch('/binary/scan', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ file_name: fileName, path: filePath, base64_content: base64Content }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable — try client-side WASM binary scanner when payload bytes were provided
  }
  if (base64Content) {
    const wasm = await ensureWasmScannerLoaded();
    if (wasm?.scan_binary_buffer) {
      const raw = atob(base64Content.replace(/\s+/g, ''));
      let hex = '';
      for (let i = 0; i < raw.length; i++) {
        hex += raw.charCodeAt(i).toString(16).padStart(2, '0');
      }
      return JSON.parse(wasm.scan_binary_buffer(fileName, hex));
    }
  }

  throw new Error(`Binary disassembly requires an uploaded binary payload (WASM) or the local PQCanary API daemon ('pqcanary serve').`);
}

/** Audit enterprise keystores (.jks, .jceks, .p12, .pfx, .p7b, OpenSSH, K8s TLS Secrets) via Tauri, REST, or in-browser WASM */
export async function scanKeystore(
  fileName: string,
  filePath?: string,
  base64Content?: string,
  textContent?: string
): Promise<KeystoreAuditReport> {
  if (isTauri()) {
    return await safeInvoke<KeystoreAuditReport>('scan_keystore', {
      fileName,
      filePath,
      base64Content,
      textContent,
    });
  }
  try {
    const resp = await apiFetch('/keystore/scan', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({
        file_name: fileName,
        path: filePath,
        base64_content: base64Content,
        text_content: textContent,
      }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable — execute in client-side WASM
  }
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.scan_keystore_hex) {
    if (base64Content) {
      const raw = atob(base64Content.replace(/\s+/g, ''));
      let hex = '';
      for (let i = 0; i < raw.length; i++) {
        hex += raw.charCodeAt(i).toString(16).padStart(2, '0');
      }
      return JSON.parse(wasm.scan_keystore_hex(fileName, hex));
    }
    if (textContent !== undefined && typeof TextEncoder !== 'undefined') {
      return JSON.parse(wasm.scan_keystore_hex(fileName, bytesToHex(new TextEncoder().encode(textContent))));
    }
  }
  throw new Error(`Keystore auditing requires uploaded keystore bytes (WASM), the Tauri Desktop app, or 'pqcanary serve'.`);
}

// ─── Mosca Theorem HNDL Risk Advisor & Playbooks (IBM Quantum Safe Parity) ───

/** Evaluate Mosca's Theorem (X + Y > Z) HNDL risk and generate migration playbooks */
export async function evaluateHndlRisk(migrationYears?: number, shelfLifeYears?: number, crqcHorizonYears?: number): Promise<HndlEvaluationReport> {
  const x = migrationYears ?? 3.0;
  const y = shelfLifeYears ?? 10.0;
  const z = crqcHorizonYears ?? 6.0;

  if (isTauri()) {
    try {
      return await safeInvoke<HndlEvaluationReport>('evaluate_hndl_risk', {
        migrationYears: x,
        shelfLifeYears: y,
        crqcHorizonYears: z,
      });
    } catch {
      // Fall through
    }
  }
  try {
    const resp = await apiFetch('/hndl/evaluate', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ migration_years: x, shelf_life_years: y, crqc_horizon_years: z }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Try WASM before JS fallback
  }
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.evaluate_hndl_risk) {
    try {
      const parsed = JSON.parse(wasm.evaluate_hndl_risk(x, y, z));
      if (parsed && !parsed.error) return parsed;
    } catch {}
  }

  const currentYear = 2026;
  const moscaBreached = (x + y) > z;
  const diff = (x + y) - z;
  const criticality = diff <= 0 ? 1.5 : Math.min(10.0, 2.0 + diff / 2.0);
  const compromiseYear = Math.round(currentYear + z);

  return {
    migration_time_years_x: x,
    shelf_life_years_y: y,
    quantum_threat_years_z: z,
    mosca_theorem_satisfied: moscaBreached,
    hndl_criticality_index: Math.round(criticality * 10) / 10,
    overall_posture: moscaBreached
      ? "CRITICAL: Immediate HNDL exposure. Encrypted assets stored today will be readable before confidentiality obligations expire."
      : "SAFE: Migration timeline is comfortably ahead of projected quantum threat horizon.",
    estimated_year_of_compromise: compromiseYear,
    regulatory_timelines: [
      {
        standard_name: "NSA CNSA 2.0 Migration Directive",
        authority: "National Security Agency (NSA)",
        deadline_year: 2030,
        compliance_status: "Mandatory for Web/Cloud Gateways by 2030",
        mandatory_algorithm: "ML-KEM-1024 (FIPS 203) & ML-DSA-87 (FIPS 204)",
      },
      {
        standard_name: "White House OMB M-23-02 Mandate",
        authority: "Executive Office of the President",
        deadline_year: 2035,
        compliance_status: "Annual cryptographic inventory and prioritized migration",
        mandatory_algorithm: "NIST FIPS 203 / 204 / 205",
      },
      {
        standard_name: "PCI-DSS v4.0.1 Cryptographic Agility",
        authority: "PCI Security Standards Council",
        deadline_year: 2029,
        compliance_status: "Phase out deprecated classical RSA < 2048 and 3DES",
        mandatory_algorithm: "AES-256-GCM + ML-KEM-768 Hybrid",
      }
    ],
    data_category_risks: [
      {
        category: "National Defense & Sovereign Secrets",
        retention_years: 30,
        hndl_urgency: "CRITICAL_IMMEDIATE",
        compromise_year: currentYear,
        exposure_impact: "Classified military transmissions intercepted today are vulnerable to retrospective decryption.",
        recommendation: "Deploy FIPS 203 ML-KEM-1024 immediately with stateful QKD backup.",
      },
      {
        category: "Healthcare & Genomic Records (HIPAA / GINA)",
        retention_years: 25,
        hndl_urgency: "CRITICAL_IMMEDIATE",
        compromise_year: currentYear + 1,
        exposure_impact: "Patient DNA sequences and lifelong clinical history will remain decipherable throughout patient lifespan.",
        recommendation: "Re-encrypt electronic health records (EHR) databases with post-quantum envelope keys.",
      },
      {
        category: "Banking, Financial & Corporate M&A (PCI-DSS / FINRA)",
        retention_years: 10,
        hndl_urgency: "HIGH",
        compromise_year: currentYear + 2,
        exposure_impact: "Long-term financial instruments, trading models, and corporate trade secrets exposed.",
        recommendation: "Upgrade TLS 1.3 reverse proxies to hybrid X25519MLKEM768.",
      },
      {
        category: "Customer PII & Identity Verification (GDPR / CCPA)",
        retention_years: 5,
        hndl_urgency: "MEDIUM",
        compromise_year: currentYear + 5,
        exposure_impact: "Stored passport scans, biometric data, and hashed passwords.",
        recommendation: "Migrate key derivation functions to Argon2id and digital signatures to ML-DSA-65.",
      }
    ],
    migration_playbooks: [
      {
        target_technology: "Nginx Ingress / Web Reverse Proxy",
        file_path_hint: "/etc/nginx/conf.d/pqc_ssl.conf",
        description: "Hardens Nginx with TLS 1.3 and NIST FIPS 203 hybrid ML-KEM key exchange curves.",
        configuration_content: `# PQCanary Auto-Generated Post-Quantum Migration Playbook\nssl_protocols TLSv1.3;\nssl_prefer_server_ciphers off;\nssl_ecdh_curve X25519MLKEM768:X25519Kyber768Draft00:x25519:secp384r1;\nssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;\nssl_session_cache shared:SSL:10m;\nssl_session_timeout 1d;\nadd_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;\n`,
      },
      {
        target_technology: "Envoy Cloud-Native Gateway",
        file_path_hint: "/etc/envoy/envoy.yaml",
        description: "Configures Envoy Downstream TLS Context for hybrid post-quantum cipher suites.",
        configuration_content: `# PQCanary Envoy Gateway PQC Transport Socket\ntransport_socket:\n  name: envoy.transport_sockets.tls\n  typed_config:\n    "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n    common_tls_context:\n      tls_params:\n        tls_minimum_protocol_version: TLSv1_3\n        tls_maximum_protocol_version: TLSv1_3\n        cipher_suites:\n          - TLS_AES_256_GCM_SHA384\n        ecdh_curves:\n          - X25519MLKEM768\n          - X25519\n`,
      },
      {
        target_technology: "OpenSSH Server Daemon",
        file_path_hint: "/etc/ssh/sshd_config.d/99-pqc.conf",
        description: "Enforces quantum-resistant hybrid KEX and modern host keys for secure shell access.",
        configuration_content: `# PQCanary Hardened Post-Quantum OpenSSH Configuration\nKexAlgorithms sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha512,curve25519-sha256\nCiphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n`,
      }
    ]
  };
}

// ─── Live Running Process Cryptography Inspector (SandboxAQ Parity) ─────────

/** Audit live running OS processes for active cryptographic library handles */
export async function auditRuntimeProcesses(): Promise<RuntimeProcessAuditReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<RuntimeProcessAuditReport>('audit_runtime_processes');
    } catch {
      // Fall through
    }
  }
  try {
    const resp = await apiFetch('/runtime/processes', {
      headers: getAuthHeaders(),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }

  return {
    total_processes_inspected: 0,
    crypto_active_processes_count: 0,
    quantum_vulnerable_processes_count: 0,
    system_runtime_posture: "OFFLINE: Local daemon required for live process inspection.",
    processes: [],
    runtime_alerts: [
      "API daemon is offline. Start 'pqcanary serve' on port 8080 to inspect live OS processes and memory handles."
    ]
  };
}

// ─── PQMesh Distributed Fleet Observability & Cross-Medium Bus ───────────

export async function fetchFleetMeshSummary(): Promise<FleetMeshSummaryInfo> {
  if (isTauri()) {
    try {
      const native = await safeInvoke<FleetMeshSummaryInfo>('get_mesh_summary');
      if (native) return native;
    } catch {
      // fallback
    }
  }
  try {
    const resp = await apiFetch('/mesh/summary', {
      headers: getAuthHeaders(),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }

  const now = Math.floor(Date.now() / 1000);
  return {
    total_nodes_online: 0,
    nodes_by_medium: {},
    total_fleet_findings: 0,
    critical_findings_count: 0,
    fleet_health_score: 0.0,
    active_nodes: [],
    recent_events: [
      {
        event_id: "evt-mesh-offline",
        timestamp_epoch: now,
        source_node_id: "pqcanary-web-ui",
        source_medium: "Web Dashboard",
        event_type: "MeshOffline",
        title: "PQMesh Daemon Offline",
        details: "Start 'pqcanary serve' on port 8080 to synchronize live cross-fleet nodes and telemetry.",
        severity: "INFO"
      }
    ]
  };
}

export async function broadcastMeshEvent(
  title: string,
  details: string,
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" = "INFO"
): Promise<MeshEventInfo> {
  const newEvt: MeshEventInfo = {
    event_id: `evt-${Date.now()}`,
    timestamp_epoch: Math.floor(Date.now() / 1000),
    source_node_id: "node-web-dashboard",
    source_medium: "Web Dashboard",
    event_type: "BroadcastDirective",
    title,
    details,
    severity,
  };

  if (isTauri()) {
    try {
      await safeInvoke('broadcast_mesh_event', { title, details, severity });
      return newEvt;
    } catch {
      // fallback
    }
  }

  const resp = await apiFetch('/mesh/event', {
    method: 'POST',
    headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
    body: JSON.stringify({
      source_node_id: "node-web-dashboard",
      source_medium: "web",
      title,
      details,
      severity,
    }),
  });
  if (resp.ok) {
    const data = await resp.json();
    if (data && data.event_id) return data;
    return newEvt;
  }
  throw new Error(`PQMesh broadcast failed (HTTP ${resp.status}): start 'pqcanary serve' or launch the native Desktop app.`);
}

function normalizeCloudKmsReport(raw: any): CloudKmsReport {
  const keys: KmsKeyAudit[] = Array.isArray(raw?.keys) ? raw.keys : [];
  const vulnerableCount = Number(raw?.vulnerable_count ?? keys.filter((k) => String(k.quantum_risk).toUpperCase() === 'VULNERABLE').length);
  const hybridCount = Number(raw?.hybrid_count ?? keys.filter((k) => String(k.quantum_risk).toUpperCase() === 'HYBRID').length);
  const safeCount = Number(raw?.safe_count ?? raw?.quantum_safe_count ?? keys.filter((k) => String(k.quantum_risk).toUpperCase() === 'SAFE').length);
  const compliantCount = Number(raw?.cnsa_2_compliant_count ?? keys.filter((k) => Boolean(k.cnsa_2_compliant)).length);
  return {
    total_keys_inspected: Number(raw?.total_keys_inspected ?? keys.length),
    vulnerable_count: vulnerableCount,
    hybrid_count: hybridCount,
    safe_count: safeCount,
    cnsa_2_compliant_count: compliantCount,
    keys,
  };
}

export async function auditCloudKms(content: string): Promise<CloudKmsReport> {
  if (isTauri()) {
    try {
      const native = await safeInvoke<any>('audit_cloud_kms', { content });
      if (native) return normalizeCloudKmsReport(native);
    } catch {
      // fallback
    }
  }
  try {
    const resp = await apiFetch('/cloud-kms/audit', {
      method: 'POST',
      headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ content }),
    });
    if (resp.ok) {
      return normalizeCloudKmsReport(await resp.json());
    }
  } catch {
    // Try WASM before JS fallback
  }
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.audit_cloud_kms) {
    try {
      const parsed = JSON.parse(wasm.audit_cloud_kms(content));
      if (parsed && !parsed.error) return normalizeCloudKmsReport(parsed);
    } catch {}
  }

  const keys: KmsKeyAudit[] = [];
  const trimmed = content.trim();
  const makeAudit = (
    keyId: string,
    provider: KmsKeyAudit['provider'],
    specRaw: string,
    usage: string,
    risk: 'SAFE' | 'HYBRID' | 'PARTIAL' | 'VULNERABLE' | 'UNKNOWN',
    cnsa: boolean
  ): KmsKeyAudit => ({
    key_id: keyId,
    provider,
    key_spec: specRaw,
    key_usage: usage,
    quantum_risk: risk,
    cnsa_2_compliant: cnsa,
    description: risk === 'VULNERABLE'
      ? `Key '${keyId}' (${specRaw}) uses classical asymmetric primitives vulnerable to Shor's algorithm.`
      : `Key '${keyId}' (${specRaw}) evaluated against CNSA 2.0 and NIST FIPS 203/204 guidelines.`,
    recommendation: risk === 'VULNERABLE'
      ? 'Migrate asymmetric KMS key specs to NIST FIPS 203/204 or AES-256 symmetric envelope wrapping.'
      : 'Maintain KMS automatic rotation and CNSA 2.0 key policy auditing.',
    remediation_snippet: provider === 'AwsKms'
      ? `aws kms enable-key-rotation --key-id ${keyId}`
      : 'Upgrade KMS resource key_type / algorithm to CNSA 2.0 compliant specification.',
  });

  if (trimmed.length > 0 && (trimmed.startsWith('{') || trimmed.startsWith('['))) {
    try {
      const parsed = JSON.parse(trimmed);
      const list = Array.isArray(parsed)
        ? parsed
        : parsed.KeyMetadata ? [parsed.KeyMetadata]
        : Array.isArray(parsed.Keys) ? parsed.Keys.map((k: any) => k.KeyMetadata || k)
        : Array.isArray(parsed.keys) ? parsed.keys
        : Array.isArray(parsed.cryptoKeyVersions) ? parsed.cryptoKeyVersions
        : [parsed];
      for (const item of list) {
        if (!item || typeof item !== 'object') continue;
        if (item.kty || item.kid) {
          const kty = String(item.kty || 'UNKNOWN');
          const crv = String(item.crv || '');
          const sz = Number(item.key_size || 0);
          const ku = kty.toUpperCase();
          const pqc = /ML[-_](?:DSA|KEM)|SLH[-_]DSA/i.test(ku);
          const vuln = !pqc && (/RSA|^EC$|OKP|DH|DSA/i.test(ku) || /ED25519|X25519/i.test(crv));
          const sym = !vuln && !pqc && (ku.startsWith('OCT') || ku.includes('AES'));
          const weakSym = sym && ((sz > 0 && sz < 256) || (!sz && !ku.includes('256')));
          const risk: any = vuln ? 'VULNERABLE' : weakSym ? 'PARTIAL' : (sym || pqc) ? 'SAFE' : 'UNKNOWN';
          keys.push(makeAudit(String(item.kid || 'azure-kv-key'), 'AzureKeyVault', sz ? `${kty}-${sz}` : kty, 'sign, verify, wrapKey', risk, risk === 'SAFE'));
        } else if (item.algorithm || item.purpose || (item.name && String(item.name).includes('cryptoKey'))) {
          const algo = String(item.algorithm || item.purpose || 'UNKNOWN');
          const au = algo.toUpperCase();
          const pqc = /ML_DSA|ML_KEM|SLH_DSA|PQ_SIGN/.test(au);
          const vuln = !pqc && (au.includes('ASYMMETRIC') || /RSA_|^EC_|ED25519|P256|P384/.test(au));
          const safeSym = !vuln && !pqc && (au === 'GOOGLE_SYMMETRIC_ENCRYPTION' || au.includes('AES_256') || /^HMAC_SHA(?:256|384|512)$/.test(au));
          const risk: any = vuln ? 'VULNERABLE' : (safeSym || pqc) ? 'SAFE' : au.includes('AES_128') ? 'PARTIAL' : 'UNKNOWN';
          keys.push(makeAudit(String(item.name || 'gcp-kms-key'), 'GcpCloudKms', algo, String(item.purpose || 'ENCRYPT_DECRYPT'), risk, risk === 'SAFE'));
        } else if (item.KeySpec || item.CustomerMasterKeySpec || item.KeyId || item.Arn) {
          const spec = String(item.KeySpec || item.CustomerMasterKeySpec || 'UNKNOWN');
          const su = spec.toUpperCase();
          const pqc = /ML_DSA|ML_KEM|SLH_DSA|HYBRID/.test(su);
          const vuln = !pqc && /RSA|ECC|ECDSA|ED25519|SM2|DSA/.test(su);
          const safeSym = !vuln && (su === 'SYMMETRIC_DEFAULT' || su.includes('AES_256') || /^HMAC_(?:256|384|512)/.test(su));
          const weakSym = /AES_128|HMAC_224|HMAC_SHA1/.test(su);
          const risk: any = vuln ? 'VULNERABLE' : pqc ? 'HYBRID' : weakSym ? 'PARTIAL' : safeSym ? 'SAFE' : 'UNKNOWN';
          keys.push(makeAudit(String(item.KeyId || item.Arn || 'aws-kms-key'), 'AwsKms', spec, String(item.KeyUsage || 'ENCRYPT_DECRYPT'), risk, risk === 'SAFE' || (pqc && /(87|1024|256)/.test(su))));
        }
      }
    } catch {
      // Fall through to HCL extraction
    }
  }

  if (keys.length === 0 && trimmed.length > 0) {
    const noComments = trimmed.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)(?:#|\/\/).*$/gm, '$1');
    const resRe = /resource\s+"(aws_kms_key|azurerm_key_vault_key|google_kms_crypto_key|vault_transit_secret_backend_key)"\s+"([^"]+)"\s*\{([\s\S]*?)\}/g;
    let m: RegExpExecArray | null;
    while ((m = resRe.exec(noComments)) !== null) {
      const [, rtype, rname, body] = m;
      if (rtype === 'aws_kms_key') {
        const specM = body.match(/(?:customer_master_key_spec|key_spec)\s*=\s*"([^"]+)"/);
        const spec = specM ? specM[1] : 'SYMMETRIC_DEFAULT';
        const vuln = /RSA|ECC|DSA|SM2/i.test(spec) && !/ML_DSA|SLH_DSA/i.test(spec);
        keys.push(makeAudit(`terraform:resource.aws_kms_key.${rname}`, 'AwsKms', spec, vuln ? 'SIGN_VERIFY' : 'ENCRYPT_DECRYPT', vuln ? 'VULNERABLE' : 'SAFE', !vuln));
      } else if (rtype === 'azurerm_key_vault_key') {
        const ktyM = body.match(/key_type\s*=\s*"([^"]+)"/);
        const szM = body.match(/key_size\s*=\s*(\d+)/);
        const kty = ktyM ? ktyM[1] : 'RSA';
        const sz = szM ? Number(szM[1]) : 0;
        const vuln = /RSA|EC|OKP/i.test(kty);
        const risk: any = vuln ? 'VULNERABLE' : (sz > 0 && sz < 256) ? 'PARTIAL' : 'SAFE';
        keys.push(makeAudit(`terraform:resource.azurerm_key_vault_key.${rname}`, 'AzureKeyVault', sz ? `${kty}-${sz}` : kty, 'sign, verify, wrapKey', risk, risk === 'SAFE'));
      } else if (rtype === 'google_kms_crypto_key') {
        const purM = body.match(/purpose\s*=\s*"([^"]+)"/);
        const pur = purM ? purM[1] : 'ENCRYPT_DECRYPT';
        const vuln = /ASYMMETRIC/i.test(pur);
        keys.push(makeAudit(`terraform:resource.google_kms_crypto_key.${rname}`, 'GcpCloudKms', pur, pur, vuln ? 'VULNERABLE' : 'SAFE', !vuln));
      } else if (rtype === 'vault_transit_secret_backend_key') {
        const tM = body.match(/\btype\s*=\s*"([^"]+)"/);
        const kt = tM ? tM[1] : 'aes256-gcm96';
        const vuln = /rsa|ecdsa|ed25519/i.test(kt);
        const risk: any = vuln ? 'VULNERABLE' : /aes128/i.test(kt) ? 'PARTIAL' : 'SAFE';
        keys.push(makeAudit(`terraform:resource.vault_transit_secret_backend_key.${rname}`, 'HashiCorpVault', kt, vuln ? 'SIGN_VERIFY' : 'ENCRYPT_DECRYPT', risk, risk === 'SAFE'));
      }
    }
  }

  return normalizeCloudKmsReport({ total_keys_inspected: keys.length, keys });
}

// ─── New Enterprise Post-Quantum Analysis Interfaces ─────────────────────────

/** Diff two CycloneDX 1.7 CBOM documents */
export async function diffCbom(baseJson: string, targetJson: string): Promise<CbomDriftReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<CbomDriftReport>('diff_cbom', { baseJson, targetJson });
    } catch { }
  }
  const wasmFn = wasmModule.WasmScanner?.diff_cbom;
  if (wasmFn) {
    try {
      const parsed = JSON.parse(wasmFn(baseJson, targetJson));
      if (parsed && !parsed.error) return parsed;
    } catch { }
  }
  try {
    const resp = await apiFetch('/cbom/diff', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ base: baseJson, target: targetJson })
    });
    if (resp.ok) return await resp.json();
  } catch { }

  // Genuine client-side CycloneDX component diff fallback
  try {
    const base = JSON.parse(baseJson || '{}');
    const target = JSON.parse(targetJson || '{}');
    const baseComps: any[] = Array.isArray(base.components) ? base.components : [];
    const targetComps: any[] = Array.isArray(target.components) ? target.components : [];

    const buildMap = (comps: any[]) => {
      const counts = new Map<string, number>();
      const out = new Map<string, any>();
      for (const c of comps) {
        const rawRef = c['bom-ref'] || `${c.name || 'asset'}:${c.cryptoProperties?.assetType || 'algorithm'}`;
        const occ = counts.get(rawRef) || 0;
        counts.set(rawRef, occ + 1);
        const key = occ === 0 ? rawRef : `${rawRef}#${occ}`;
        out.set(key, c);
      }
      return out;
    };

    const getRefinement = (c: any): string => {
      const direct = c.cryptoProperties?.algorithmProperties?.quantumRefinement;
      if (direct) return String(direct).toLowerCase();
      const props: any[] = Array.isArray(c.properties) ? c.properties : [];
      const qrProp = props.find((p) => p?.name === 'pqcanary:quantum_risk')?.value;
      const u = String(qrProp || '').toUpperCase();
      if (u === 'SAFE' || u === 'NONE') return 'quantum-safe';
      if (u === 'HYBRID') return 'hybrid';
      if (u === 'PARTIAL') return 'partial';
      if (u === 'VULNERABLE') return 'quantum-vulnerable';
      return 'unknown';
    };

    const tierRank = (ref: string): number => {
      if (ref === 'quantum-safe') return 4;
      if (ref === 'hybrid') return 3;
      if (ref === 'partial') return 2;
      if (ref === 'unknown') return 1;
      return 0; // quantum-vulnerable / classically-broken
    };

    const baseMap = buildMap(baseComps);
    const targetMap = buildMap(targetComps);
    const diffs: CbomDriftReport['diffs'] = [];
    let added = 0, removed = 0, modified = 0, downgraded = 0;

    for (const [k, tc] of targetMap.entries()) {
      const tAlgo = tc.cryptoProperties?.algorithmProperties?.primitive || tc.name || 'unknown';
      const tRef = getRefinement(tc);
      const tBits = Number(tc.cryptoProperties?.algorithmProperties?.classicalSecurityLevel || 0);
      const isWeak = tRef === 'quantum-vulnerable' || tRef === 'classically-broken' || /\b(rsa|ecdsa|ecdh|dsa|dh|md5|sha-?1|des|3des|rc4)\b/i.test(tAlgo);
      if (!baseMap.has(k)) {
        added++;
        if (isWeak) downgraded++;
        diffs.push({
          component_name: tc.name || k,
          asset_type: tc.cryptoProperties?.assetType || 'algorithm',
          change_type: isWeak ? 'Downgraded' : 'Added',
          new_algorithm: tAlgo,
          new_quantum_refinement: tRef,
          new_key_size: tBits,
          details: isWeak ? `Introduced vulnerable asset '${tAlgo}'.` : `Added cryptographic asset '${tAlgo}'.`,
        });
      } else {
        const bc = baseMap.get(k);
        const bAlgo = bc.cryptoProperties?.algorithmProperties?.primitive || bc.name || 'unknown';
        const bRef = getRefinement(bc);
        const bBits = Number(bc.cryptoProperties?.algorithmProperties?.classicalSecurityLevel || 0);
        if (bAlgo !== tAlgo || bRef !== tRef || bBits !== tBits) {
          const bTier = tierRank(bRef);
          const tTier = tierRank(tRef);
          const isDowngrade = tTier < bTier || (tTier === bTier && tTier < 4 && tBits > 0 && bBits > 0 && tBits < bBits);
          if (isDowngrade) downgraded++;
          else modified++;
          diffs.push({
            component_name: tc.name || k,
            asset_type: tc.cryptoProperties?.assetType || 'algorithm',
            change_type: isDowngrade ? 'Downgraded' : 'Modified',
            old_algorithm: bAlgo,
            new_algorithm: tAlgo,
            old_quantum_refinement: bRef,
            new_quantum_refinement: tRef,
            old_key_size: bBits,
            new_key_size: tBits,
            details: `${bAlgo} (${bRef}) -> ${tAlgo} (${tRef})`,
          });
        }
      }
    }
    for (const [k, bc] of baseMap.entries()) {
      if (!targetMap.has(k)) {
        removed++;
        diffs.push({
          component_name: bc.name || k,
          asset_type: bc.cryptoProperties?.assetType || 'algorithm',
          change_type: 'Removed',
          old_algorithm: bc.cryptoProperties?.algorithmProperties?.primitive || bc.name || 'unknown',
          old_quantum_refinement: getRefinement(bc),
          old_key_size: Number(bc.cryptoProperties?.algorithmProperties?.classicalSecurityLevel || 0),
          details: `Removed cryptographic asset '${bc.name || k}'.`,
        });
      }
    }
    const denom = Math.max(baseComps.length, targetComps.length, 1);
    const drift = Math.min(100, Math.round(((diffs.length) / denom) * 1000) / 10);
    const status = downgraded > 0 ? 'REGRESSION_CRITICAL' : drift > 0 ? 'DRIFT_DETECTED' : 'COMPLIANT';
    return {
      base_version: Number(base.version || 1),
      target_version: Number(target.version || 1),
      base_total_assets: baseComps.length,
      target_total_assets: targetComps.length,
      added_count: added,
      removed_count: removed,
      modified_count: modified,
      downgraded_count: downgraded,
      drift_score_percent: drift,
      status,
      diffs,
      recommendations: downgraded > 0
        ? [`Block deployment: ${downgraded} quantum downgrade regression(s) detected.`]
        : drift > 0
          ? [`Review ${added + removed + modified} changed cryptographic asset(s) against NIST FIPS 203/204.`]
          : ['CBOM snapshots are semantically identical. Zero cryptographic drift detected.'],
    };
  } catch (err) {
    throw new Error(`Invalid CycloneDX CBOM JSON supplied to diffCbom: ${err instanceof Error ? err.message : String(err)}`);
  }
}

/** Live TCP/TLS 1.3 post-quantum downgrade probe via native Tauri IPC or local API daemon (`POST /downgrade`).
 *  Never fabricates a passing verdict when offline. */
export async function probeDowngradeLive(target: string): Promise<DowngradeSimulationReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<DowngradeSimulationReport>('probe_downgrade_live', { target });
    } catch {
      // Fall through to REST API if Tauri IPC fails
    }
  }
  try {
    const resp = await apiFetch('/downgrade', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ target, offline: false }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }
  return {
    target,
    overall_quantum_downgrade_resilience: 'UNPROBED_DAEMON_OFFLINE',
    total_vectors_tested: 0,
    resilient_count: 0,
    vulnerable_count: 0,
    results: []
  };
}

/** Live 3-suite TLS 1.3 handshake latency profiler via native Tauri IPC or local API daemon (`POST /pqc-latency`).
 *  Returns null when offline rather than fabricating synthetic latency numbers. */
export async function profilePqcLatencyLive(target: string, samples: number = 5): Promise<PqcLatencyProfileReport | null> {
  if (isTauri()) {
    try {
      return await safeInvoke<PqcLatencyProfileReport>('profile_pqc_latency_live', { target, samples });
    } catch {
      // Fall through to REST API
    }
  }
  try {
    const resp = await apiFetch('/pqc-latency', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ target, samples, offline: false }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }
  return null;
}

/** Live native Dudect Welch's t-test via native Tauri IPC or local API daemon (`POST /constant-time`).
 *  Never fabricates cycle counts when running offline in a browser sandbox. */
export async function verifyConstantTimeLive(routine: string, samples: number = 500): Promise<ConstantTimeReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<ConstantTimeReport>('verify_constant_time_live', { routine, samples });
    } catch {
      // Fall through to REST API
    }
  }
  try {
    const resp = await apiFetch('/constant-time', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ routine, samples }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }
  return verifyConstantTimeExecutionClient(routine, samples);
}
