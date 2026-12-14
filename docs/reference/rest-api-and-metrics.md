# REST API and Prometheus Metrics Reference

This document specifies the HTTP REST endpoints, request/response payloads, authentication controls, and OpenMetrics Prometheus metrics exposed by the PQCanary daemon (`pqcanary serve`).

---

## 1. Daemon Overview and Authentication

Start the REST API daemon on port 8080 (or custom port via `-p`):

```bash
pqcanary serve --port 8080
```

### Authentication & Multi-Tenant RBAC Headers
If `PQCANARY_API_TOKEN` is configured, requests must provide a matching global admin Bearer token in `Authorization`. For multi-tenant fleet deployments, `PQCANARY_TENANT_TOKENS="tenantA:tokenA,tenantB:tokenB"` enforces tenant-scoped RBAC paired with the `X-PQCanary-Tenant` header (and durable fleet state persistence via `PQCANARY_FLEET_STATE_DIR`):

```http
Authorization: Bearer <TOKEN>
X-PQCanary-Tenant: tenantA
```

Authentication is validated by hashing both tokens with SHA-256 (normalizing to fixed 32-byte digests) and comparing in constant time (`subtle::ConstantTimeEq`) to eliminate both value and length timing side-channels.

Exempt endpoints accessible without authentication:
- `GET /health`
- `GET /version`
- `GET /metrics`

---

## 2. API Endpoints Specification

### 2.1. `POST /scan`
Executes a multi-engine scan against a local directory, remote Git repository URL, or public web domain.

**Request:**
```json
{
  "path": "./src/crypto"
}
```

**Response (200 OK):**
```json
[
  {
    "file_path": "src/crypto/auth.ts",
    "vulnerability_class": "Asymmetric Public Key",
    "description": "Legacy RSA public key operation detected.",
    "severity": "HIGH",
    "line_number": 42,
    "remediation": "Migrate to NIST FIPS 204 ML-DSA.",
    "rule_id": "RSA-001",
    "quantum_risk": "VULNERABLE",
    "confidence": "HIGH",
    "fingerprint": "a3f5..."
  }
]
```

---

### 2.2. `POST /scan/files`
Performs in-memory batch scanning on source code files without touching host storage. Capped at 10,000 files and 20 MB per file.

**Request:**
```json
{
  "files": [
    {
      "path": "crypto.ts",
      "content": "const hash = crypto.createHash('md5');"
    }
  ]
}
```

---

### 2.3. `POST /concolic`
Runs concolic symbolic execution (SSA lifting + Z3 SMT solver) on a JavaScript/TypeScript source code snippet.

**Request:**
```json
{
  "snippet": "function test(buf, len) { return buf[len + 10]; }"
}
```

**Response (200 OK):**
```json
{
  "status": "vulnerable",
  "details": "Out-of-bounds read constraint SAT: len > capacity(buf) - 10"
}
```

---

### 2.4. `GET /thermodynamics`
Calculates Landauer thermodynamic dissipation and thermal side-channel attack (SCA) risk.

**Parameters:**
- `temp` (float, optional): Temperature in Kelvin (default: `300.0`).
- `gates` (integer, optional): Total logic gates (default: `10000`).
- `erased` (integer, optional): Irreversible gate erasures (default: `4000`).

**Response (200 OK):**
```json
{
  "temperature_kelvin": 300.0,
  "min_entropy_cost_joules": 2.8718e-21,
  "total_dissipation_joules": 1.1487e-17,
  "total_dissipation_femtojoules": 0.011487,
  "irreversible_fraction": 0.4,
  "vulnerable_to_sca": false
}
```

---

### 2.5. `POST /hott/export`
Exports a Lean 4 formal verification proof file for a designated algorithm.

**Request:**
```json
{
  "algorithm": "ML-KEM-768"
}
```

**Response (200 OK):**
```json
{
  "algorithm": "ML-KEM-768",
  "classification": "POST-QUANTUM SAFE (NIST Level 3): Security reduces to NIST FIPS 203 (ML-KEM / Kyber) Module-LWE",
  "is_safe": true,
  "lean4_proof": "-- PQCanary Formal Verification Module (Standalone Lean 4 Core — Zero Mathlib, Zero Axioms)\nnamespace PQCanary\n..."
}
```

---

### 2.6. `POST /patch`
Applies automated semantic remediation patches to source code.

**Request:**
```json
{
  "file_path": "src/hasher.js",
  "source": "const h = crypto.createHash('md5').update(d).digest();"
}
```

**Response (200 OK):**
```json
{
  "changed": true,
  "rules_applied": ["[CWE-327-MD5-JS] Replace broken MD5 hash with SHA-256"],
  "unified_diff": "--- src/hasher.js\n+++ src/hasher.js\n@@ -1 +1 @@\n-const h = crypto.createHash('md5').update(d).digest();\n+const h = crypto.createHash('sha256').update(d).digest();",
  "patched_source": "const h = crypto.createHash('sha256').update(d).digest();"
}
```

---

### 2.7. `POST /cbom`
Generates a CycloneDX 1.7 Cryptographic Bill of Materials (CBOM) JSON object.

**Request:**
```json
{
  "path": "."
}
```

---

### 2.8. `GET /rules`
Queries the 199 detection rule catalog with optional filtering.

**Parameters:**
- `category` (string, optional)
- `severity` (string, optional)
- `quantum_risk` (string, optional)

---

### 2.9. `POST /cognitive`
Calculates Halstead complexity metrics and McCabe cyclomatic complexity.

**Request:**
```json
{
  "snippet": "function complexCrypto(a, b) { ... }"
}
```

**Response (200 OK):**
```json
{
  "vocabulary": 24,
  "length": 142,
  "volume": 651.06,
  "difficulty": 18.2,
  "effort": 11849.2,
  "time_seconds": 658.2,
  "estimated_bugs": 0.21,
  "cyclomatic_complexity": 8,
  "risk_level": "MEDIUM: Elevated complexity — recommend peer review of crypto logic."
}
```

---

### 2.10. `GET /health` and `GET /version`
Liveness check for Kubernetes probes and metadata. Exempt from Bearer authentication.

**Health Response:**
```json
{
  "status": "ok",
  "service": "pqcanary-api",
  "version": "0.1.4"
}
```

### 2.11. Complete Endpoint Inventory

In addition to the examples above, `pqcanary serve` exposes **49 routes** (44 core empirical routes always active, plus 5 optional `experimental-models` routes omitted when compiled with `--no-default-features`):

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `POST` | `/scan` | Scan a validated local path, Git URL, or domain/URL |
| `POST` | `/scan/files` | In-memory batch scan of `{ path, content }` entries |
| `POST` | `/sarif` | Generate an OASIS SARIF 2.1.0 report for a target |
| `POST` | `/cbom` | Generate a CycloneDX 1.7 CBOM JSON document |
| `POST` | `/cbom/audit` | Audit a target CBOM/repo against organizational policies |
| `POST` | `/cbom/diff` | Diff two CycloneDX 1.7 CBOM JSON documents (`CbomDiffEngine`) |
| `POST` | `/report` | Generate a compliance report (`html`, `markdown`/`md`, or `csv`) |
| `POST` | `/baseline/compare` | Compare findings against a saved JSON baseline |
| `POST` | `/diff` | Compute security drift between two codebase snapshots |
| `POST` | `/concolic` | Concolic / Z3 symbolic verification on a snippet |
| `POST` | `/hott/export` | Export standalone zero-Mathlib Lean 4 HoTT proof (KEM/Cipher, EUF-CMA Signature, or Non-Compliance) |
| `POST` | `/patch` | Generate AST-preserving source remediation diff |
| `POST` | `/probe` | Active TLS 1.3 / STARTTLS (`smtp`/`imap`/`pop3`/`postgres`/`ldap`) / bounded IPv4 CIDR (`/24`–`/32`) hybrid PQC probe |
| `POST` | `/probe/ssh` | Active SSH 2.0 KEX algorithm negotiation probe |
| `POST` | `/downgrade` | Live TCP/TLS 1.3 post-quantum downgrade resistance probe (SSRF-validated) |
| `POST` | `/pqc-latency` | Live empirical TLS 1.3 PQC handshake latency profiler across classical + ML-KEM-768/1024 suites |
| `POST` | `/constant-time` | Live empirical Dudect Welch's t-test (built-in FIPS 203/204 primitives or uploaded timing traces) |
| `POST` | `/qramm` | Quantum Risk Assessment and Migration Model (QRAMM) evaluation |
| `GET` | `/audit/host` | Inspect host OS/OpenSSL/PKCS#11 cryptographic posture |
| `POST` | `/binary/scan` | Static ELF/PE/Mach-O/WASM S-box & OID scanner (validated local path or inline `base64_content`) |
| `POST` | `/hndl/evaluate` | Harvest-Now-Decrypt-Later risk exposure calculation |
| `GET` | `/runtime/processes` | Live running process cryptographic library audit |
| `POST` | `/runtime/ingest` | Ingest live C `LD_PRELOAD`, JVM JFR, Windows CNG, or eBPF JSONL runtime telemetry (+ optional CBOM) |
| `POST` | `/dataflow` | 8-language cross-file interprocedural CHA/template/macro cryptographic dataflow analysis |
| `POST` | `/ir/scan` | Compiler-IR (LLVM `.ll` SSA) & compiled JVM (`.class`/`.jar`/`.war`) bytecode analysis |
| `POST` | `/keystore/scan` | Unpack and audit JKS/JCEKS, PKCS#12/PFX, PKCS#7/CMS, OpenSSH keys, and K8s TLS Secret YAML |
| `POST` | `/mtc/verify` | Verify IETF PLANTS Merkle Tree Certificate inclusion or consistency proofs |
| `POST` | `/acme/probe-live` | Live SSRF-validated HTTPS ACME RFC 8555 & RFC 9773 ARI directory probe |
| `GET` | `/mesh/summary` | PQMesh tenant-scoped aggregated fleet status and recent events |
| `GET` | `/mesh/nodes` | Alias of `/mesh/summary` for active mesh nodes |
| `GET` | `/mesh/tenants` | List active multi-tenant fleet namespaces (admin-scoped when RBAC enabled) |
| `GET` | `/mesh/stream` | Real-time Server-Sent Events (SSE) stream of tenant-scoped PQMesh fleet updates |
| `POST` | `/mesh/register` | Register/heartbeat a PQMesh medium node |
| `POST` | `/mesh/event` | Publish a `MeshEvent` to the head node bus |
| `POST` | `/mesh/sync` | Synchronize findings into the deduplicated mesh state |
| `POST` | `/cloud-kms/audit` | Audit IaC/KMS manifests for classical key policies |
| `POST` | `/cloud-kms/vault-live` | SSRF-validated live HashiCorp Vault Transit Engine key audit (admin-only; reads `X-Vault-Token` header) |
| `POST` | `/classify` | Classify cryptographic algorithm quantum readiness |
| `POST` | `/cognitive` | Halstead and cyclomatic complexity analysis |
| `GET` | `/sandbox` | WASM linear memory safety sandbox verification |
| `GET` | `/rules` | List or filter all 199 cryptographic detection rules (`"all"` wildcard supported) |
| `GET` | `/metrics` | OpenMetrics / Prometheus telemetry exposition (unauthenticated) |
| `GET` | `/health` | Health probe (unauthenticated) |
| `GET` | `/version` | Service version metadata (unauthenticated) |
| `GET` | `/thermodynamics` | *(optional `experimental-models`)* Landauer-limit thermal leakage model |
| `POST` | `/qpu/generate` | *(optional `experimental-models`)* Generate OpenQASM 2.0 Grover search circuit |
| `POST` | `/qpu/simulate` | *(optional `experimental-models`)* Simulate Grover unitary statevector probabilities |
| `GET` | `/bio/parts` | *(optional `experimental-models`)* Biocomputing / molecular crypto storage catalog |
| `POST` | `/decoherence/simulate` | *(optional `experimental-models`)* Simulate physical qubit decoherence noise channels |

---

## 3. Prometheus Metrics (`GET /metrics`)

The `/metrics` endpoint exports application telemetry in OpenMetrics Prometheus text format (`MetricsRegistry::export_prometheus_format()`):

```prometheus
# HELP pqcanary_ast_nodes_total Total AST nodes parsed across all files.
# TYPE pqcanary_ast_nodes_total counter
pqcanary_ast_nodes_total 0
# HELP pqcanary_files_scanned_total Total source files scanned.
# TYPE pqcanary_files_scanned_total counter
pqcanary_files_scanned_total 1248
# HELP pqcanary_files_skipped_total Files skipped (binary, unsupported, etc.).
# TYPE pqcanary_files_skipped_total counter
pqcanary_files_skipped_total 0
# HELP pqcanary_concolic_paths_total Symbolic execution branches explored by Z3.
# TYPE pqcanary_concolic_paths_total counter
pqcanary_concolic_paths_total 0
# HELP pqcanary_concolic_timeouts_total Z3 solver queries that exceeded time budget.
# TYPE pqcanary_concolic_timeouts_total counter
pqcanary_concolic_timeouts_total 0
# HELP pqcanary_findings_total Security findings by severity.
# TYPE pqcanary_findings_total counter
pqcanary_findings_total{severity="CRITICAL"} 3
pqcanary_findings_total{severity="HIGH"} 12
pqcanary_findings_total{severity="MEDIUM"} 7
pqcanary_findings_total{severity="LOW"} 4
pqcanary_findings_total{severity="INFO"} 19
# HELP pqcanary_heat_dissipated_joules Cumulative Landauer-limit energy simulated.
# TYPE pqcanary_heat_dissipated_joules counter
pqcanary_heat_dissipated_joules 0.000000e0
# HELP pqcanary_api_requests_total REST API requests served.
# TYPE pqcanary_api_requests_total counter
pqcanary_api_requests_total 42
# HELP pqcanary_api_errors_total REST API error responses.
# TYPE pqcanary_api_errors_total counter
pqcanary_api_errors_total 0
# HELP pqcanary_scans_completed_total Total complete scan sessions executed.
# TYPE pqcanary_scans_completed_total counter
pqcanary_scans_completed_total 1
# HELP pqcanary_scan_duration_ms_avg Average scan duration in milliseconds.
# TYPE pqcanary_scan_duration_ms_avg gauge
pqcanary_scan_duration_ms_avg 15
```
