# PQCanary

Enterprise Post-Quantum Cryptographic Security, Formal Verification, and Audit Platform.

[![Rust](https://img.shields.io/badge/Rust-1.88%2B-orange.svg)](https://www.rust-lang.org/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24527916.svg)](https://doi.org/10.5281/zenodo.24527916)
[![CycloneDX](https://img.shields.io/badge/CycloneDX-1.7%20CBOM-green.svg)](https://cyclonedx.org/)
[![OASIS SARIF](https://img.shields.io/badge/OASIS%20SARIF-2.1.0-darkgreen.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Model Context Protocol](https://img.shields.io/badge/MCP-Native%20Server-purple.svg)](https://modelcontextprotocol.io/)
[![Author: Matvei Igumnov](https://img.shields.io/badge/Author-Matvei%20Igumnov-blue.svg)](https://github.com/Iqumnov/PQCanary)

---

## Overview

PQCanary is an enterprise post-quantum cryptographic discovery, verification, and automated remediation platform. It identifies classical cryptographic algorithms vulnerable to quantum cryptanalysis (Shor's and Grover's algorithms), validates implementation safety using formal mathematical methods, generates compliance bills of materials (CBOM), and executes semantic code modernization across enterprise repositories.

The core engine is implemented in memory-safe Rust with strict safety guarantees (`#![forbid(unsafe_code)]`), compiling to native platform binaries, containerized daemons, and client-side WebAssembly targets.

```
+-----------------------------------------------------------------------------------+
|                                  PQCanary Platform                                |
+-----------------------------------------------------------------------------------+
        |                         |                         |                 |
        v                         v                         v                 v
+---------------+         +---------------+         +---------------+   +-----------+
| Multi-Engine  |         | Formal Proofs |         |    Active     |   | Standards |
| Core Audit    |         | & Simulation  |         | Network Probe |   | & Export  |
| - 199 Rules   |         | - HoTT Lean 4 |         | - TLS 1.3 KEM |   | - SARIF   |
| - Tree-sitter |         | - Z3 SMT SSA  |         | - SSH 2.0 KEX |   | - CBOM 1.7|
| - Multi-Lang  |         | - Landauer    |         | - Relativistic|   | - Patch   |
+---------------+         +---------------+         +---------------+   +-----------+
```

---

## Key Capabilities

- **Multi-Language CST, 8-Language Interprocedural CHA + Template + Points-To Dataflow & Pattern Analysis**: Runs compiled Tree-sitter CST parsers (Rust, TypeScript, JavaScript, Python), an 8-language (`Rust`, `TypeScript`, `JavaScript`, `Python`, `Go`, `Java`, `C`, `C++`) cross-file interprocedural call-graph & return-value taint engine with multi-level virtual dispatch (including Go structural interfaces & C++ smart-pointer unwrapping), C++/Java/Rust/TS template & generic monomorphization, Andersen-style points-to/field/container/out-parameter aliasing, and guard/sanitizer sensitivity, plus 199 cryptographic detection patterns spanning 22+ security domains.
- **Concolic Symbolic Execution**: Lifts cryptographic operations to Static Single Assignment (SSA) form and solves branch reachability and buffer bounds constraints using Microsoft Z3.
- **Algorithm-Aware Formal Verification via Homotopy Type Theory (HoTT / Lean 4)**: Synthesizes standalone zero-Mathlib, zero-`sorry`, zero-`axiom` Lean 4 proofs machine-verifiable with `pqcanary prove <ALG> --verify` — emitting `BijectiveSpec` + IND-CPA reductions for KEMs/ciphers, `SignatureSpec` + EUF-CMA reductions for PQ signatures (`ML-DSA`, `SLH-DSA`, `FN-DSA`), and constructive CNSA 2.0 non-compliance proofs for broken/quantum-vulnerable primitives (`RSA`, `ECDSA`, `MD5`, `SHA-1`).
- **Thermodynamic Side-Channel Diagnostics (Analytical Model)**: Calculates Landauer energy dissipation ($k_B T \ln 2$) alongside CMOS switching-energy reference thresholds for analytical side-channel modeling.
- **Relativistic Light-Cone & Pulsar Ephemeris Model (Analytical)**: Evaluates network round-trip times against WGS-84 Vincenty geodesic vacuum and silica-fiber bounds and models timing residuals against a static 6-pulsar ATNF reference catalog.
- **Active Post-Quantum Network Probing (TLS 1.3, STARTTLS, SSH 2.0 & Bounded CIDR Sweeps)**: Performs binary handshake negotiations against live TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`), plaintext-upgraded **STARTTLS** endpoints (`SMTP`, `IMAP`, `POP3`, `PostgreSQL`, `LDAP`), bounded IPv4 `/24`–`/32` CIDR subnet sweeps, and SSH 2.0 (RFC 10042 ML-KEM / `sntrup761` + Strict KEX Terrapin verification) servers without deploying invasive agents.
- **Enterprise Keystore & Live Cloud KMS / Vault Discovery**: Unpacks and audits Java KeyStores (`.jks`/`.jceks`), PKCS#12/PFX (`.p12`/`.pfx`), PKCS#7/CMS (`.p7b`/`.p7c`), OpenSSH public/private keys, and Kubernetes TLS Secret YAML in pure `#![forbid(unsafe_code)]` Rust (`keystore-scan` / `POST /keystore/scan`), plus live HashiCorp Vault Transit HTTP (`--live-vault`) and authenticated AWS/GCP/Azure CLI KMS discovery.
- **CycloneDX 1.7 CBOM Semantic Drift & Regression Gatekeeper**: Compares consecutive CBOM snapshots to detect asset additions, retirements, and quantum downgrade regressions in CI/CD pipelines.
- **PQC Network MTU & Packet Fragmentation Risk Analyzer**: Models wire overhead against network Path MTU, calculating MSS fragmentation, middlebox drop probabilities, and latency overhead for ML-KEM, ML-DSA, SLH-DSA, FN-DSA, and HQC.
- **NIST CSWP 39 Cryptographic Agility Score (CAS)**: Audits architectural decoupling, decoupled crypto factories, and configuration-driven cipher selection (0–100 CAS).
- **Topological DAG Migration Sequencer**: Computes 5-phase CNSA 2.0 and OMB M-23-02 migration sequences respecting strict cryptographic prerequisite ordering from Root PKI to storage.
- **Zero-Downtime Data-at-Rest Re-encryption Playbooks**: Generates 3-phase automated Terraform dual-key infrastructure, Python streaming batch workers, and cutover procedures for AWS KMS, Azure Key Vault, and GCP KMS.
- **Shift-Left Git Pre-Commit Hook**: Sub-15ms incremental pre-commit gatekeeper scanning staged changes (`git diff --cached`) locally before code reaches remotes.
- **eBPF Handshake Sniffer Generator & Userspace Wire Parser**: Generates Linux Traffic Control (TC) eBPF C source templates and decodes captured wire TLS 1.3 `ClientHello` / `ServerHello` hex payloads in safe Rust to verify X25519MLKEM768 without terminating TLS.
- **Kubernetes Service Mesh & Ingress Auto-Remediation**: Generates Istio `EnvoyFilter`, Traefik `TLSOption`, NGINX Ingress annotations, and Gateway API v1 resources to enforce hybrid post-quantum cipher suites.
- **Hardware Security Module (HSM) PKCS#11 v3.2 & KMIP Audit**: Audits declared HSM profiles and interrogates PKCS#11 modules/binaries (Thales Luna 7, Entrust nShield, AWS CloudHSM, YubiKey 5) for OASIS PKCS#11 v3.2 FIPS 203/204/205 mechanisms (`CKM_ML_KEM_KEY_PAIR_GEN`, `CKM_ML_DSA_KEY_PAIR_GEN`).
- **Live Compiled Runtime Telemetry & Enforcement Agents (`agents/`)**: Ships four native agents outside the `#![forbid(unsafe_code)]` Rust crates — POSIX C `LD_PRELOAD` OpenSSL 3.x/1.1 interceptor (`agents/native-preload`), Java 14–21+ `-javaagent:` JCA + live JDK Flight Recorder (`jdk.SecurityProviderService` / `jdk.TLSHandshake`) interceptor (`agents/jvm-agent`), Linux kernel TC eBPF TLS 1.3 PQC ringbuf sensor + zero-dependency pure-C userspace collector daemon (`agents/ebpf-tls/pqcanary-ebpf-collector`), and Windows PE64 IAT CNG/CryptoAPI/Schannel DLL (`agents/windows-agent`) — feeding unified JSONL into `pqcanary telemetry-ingest` and `POST /runtime/ingest`.
- **NIST CAVP / ACVP Full FIPS 203/204/205 Cryptographic Verification Harness**: Runs pure-Rust `#![forbid(unsafe_code)]` cryptographic implementations for **all 3 FIPS 203 ML-KEM sets (512/768/1024)**, **all 3 FIPS 204 ML-DSA verifiers (44/65/87)**, and **all 12 FIPS 205 SLH-DSA verifiers (SHA2/SHAKE × 128/192/256 × s/f)** — cross-verified live against OpenSSL 3.6.5 — alongside ACVP JSON package validation for FIPS 203/204/205 and Draft FIPS 206/207.
- **IETF PLANTS Merkle Tree Certificate (MTC) & RFC 6962 Proof Verifier**: Cryptographically generates and verifies domain-separated SHA-256 Merkle inclusion proofs (with Landmark UTC validity windows) and RFC 6962 §2.1.2 append-only consistency proofs.
- **Continuous Autonomous DevSecOps Bot & NIST OSCAL Exporter**: Synthesizes ready-to-merge Pull Requests with Lean 4 proofs, and exports OSCAL 1.1.2 JSON for NIST SP 800-53 Rev 5, EU DORA, and PCI DSS 4.0.1.
- **Active Post-Quantum Downgrade Attack & Middlebox Tamper Simulator**: Actively tests live TLS 1.3 endpoints against MitM extension stripping (`0x11ec`), key share corruption, and version rollback to verify CNSA 2.0 fail-closed semantics (plus an explicit offline policy matrix mode).
- **Hybrid & Dual-Key Composite Certificate Validator**: Validates IETF RFC 10073 / RFC 10082 composite ML-DSA OIDs and ITU-T X.509 catalyst extensions (`altSignatureAlgorithm`, `altSignatureValue`, dual trust anchors).
- **OpenTelemetry (OTel) Cryptographic Semantic Telemetry**: Exports runtime telemetry conforming to OpenTelemetry Cryptography Semantic Conventions directly into enterprise SIEM / SOC collectors.
- **Empirical Constant-Time & Cache-Timing Verifier**: Dudect Welch two-sample t-test (with Welch-Satterthwaite DOF scaling) for detecting microarchitectural timing leakage and KyberSlash decapsulation timing leakage.
- **Cryptographic Supply Chain Provenance & Sigstore Attestation**: Wraps CycloneDX 1.7 CBOMs in in-toto SLSA Provenance v1.0 DSSE envelopes with Sigstore keyless Cosign verification.
- **Stateful Hash-Based Signatures (HBS) State-Tracking & Snapshot-Safety Auditor**: Tracks RFC 8554 LMS/HSS and RFC 8391 XMSS key-tree state ($2^h$), OTS remaining signatures, CRIU/snapshot state duplication risks, and monotonic counter hardware bindings (TPM2 NVRAM).
- **Post-Quantum VPN & Secure Tunnel Configuration Auditor**: Audits WireGuard (`wg0.conf`), strongSwan/IPsec (`ipsec.conf`), and OpenVPN configurations for post-quantum readiness, 256-bit PSK entropy, Rosenpass daemon active posture, and RFC 9370 hybrid IKEv2 proposals.
- **Database Column-Level Envelope Encryption & Field-Level Migration Planner**: Audits Spring Data JPA `@Convert`, Prisma `@encrypted`, SQLAlchemy, and MongoDB CSFLE field annotations, generating executable Python and SQL cursor-based dual-key migration scripts.
- **Continuous Filesystem Watcher & Sub-Millisecond Incremental AST Daemon**: Monitors workspace directories recursively with debounced change detection, executing sub-millisecond incremental AST audits on modified files and tracking regression deltas.
- **Enterprise Identity, Kerberos PKINIT & Windows Credential Guard Auditor**: Audits MIT/Heimdal `krb5.conf` configurations, assessing legacy enctypes, RFC 4556 PKINIT ticket-granting-ticket exposure to HNDL cryptanalysis, and synthesizing quantum-hardened Kerberos profiles.
- **Direct Binary IAT/GOT/Mach-O Import Table Post-Quantum Patcher**: Direct zero-source-recompilation binary patcher for PE64, ELF64, and Apple Mach-O 64-bit executables, safely rewriting classical symbols in Import Directory Tables, recalculating official PE checksums, and generating companion C export forwarders.
- **PKCS#11 v3.2 / KMIP HSM Module Interrogator**: Inspects HSM shared libraries (`.so`, `.dll`) and sends live KMIP TTLV binary frames, evaluating OASIS Cryptoki v3.2 PQC mechanisms, hardware silicon boundaries (`CKF_HW`), and detecting software emulation fallback.
- **Fleet-Wide Central CBOM Data Lake & Distributed Analytics Engine**: Generates PostgreSQL / TimescaleDB and ClickHouse MergeTree DDL schemas, batch SQL insertion statements, and fleet-wide Cryptographic Agility Score (CAS) aggregation queries.
- **In-Flight PQC Network Latency & Packet Fragmentation Profiler**: Models protocol wire overhead, TCP segmentation boundaries (MTU 1500 / 1420 / 1280), latency distribution (p50, p95, p99), and middlebox drop penalties for FIPS 203/204/205 handshakes.
- **Formally Verified Binary Translation Equivalence Engine**: Synthesizes Z3 SMT-LIB2 constraint models and Lean 4 bisimulation proof skeletons verifying control-flow graph (CFG) and opcode invariance outside designated import table slots.
- **Dynamic Symbol Resolution AST Taint & Interceptor Scanner**: Audits runtime dynamic loader invocations (`dlopen`, `dlsym`, `LoadLibrary`, `GetProcAddress`, Python `ctypes`, Java JNI) bypassing static import tables, generating targeted `LD_PRELOAD` and Win32 Detours C interceptor shims.
- **Automated Post-Quantum ACME (RFC 8555 / ARI RFC 9773) & EST (RFC 7030) PKI Enrollment**: Performs SSRF-validated live HTTPS ACME directory + `HEAD newNonce` + RFC 9773 ARI probing, generates and self-verifies real NIST FIPS 204 ML-DSA-65/87 PKCS#10 CSRs via OpenSSL 3.5+, and emits Kubernetes `cert-manager` CRDs and HashiCorp Vault role policies.
- **NIST SP 800-90B Physical Noise Source Entropy Evaluator**: Computes statistical min-entropy ($H_\infty$) across §5.1 IID permutation testing, §3.1.2 track selection, MCV, binary collision, Markov, and 6-bit Maurer compression estimators (supporting live OS CSPRNG & hardware device reads).
- **NIST CMVP FIPS 140-3 Cryptographic Module Database & Firmware Attestation**: Attests physical HSMs, firmware versions, and crypto boundaries against official NIST CMVP validation certificates and NIST SP 800-131A Rev 2 transition sunset schedules.
- **OASIS KMIP 2.1 / 3.0 Post-Quantum Wire Protocol Engine**: Formats, transmits over TCP/TLS, and parses binary TTLV frames with big-endian tags and 8-byte alignment padding for enterprise KMS lifecycle management with NIST FIPS 203/204/205 attributes.
- **Turnkey CI/CD Ecosystem Packaging**: Official GitHub Composite Action (`.github/actions/pqcanary-action/action.yml`) and GitLab CI component template with automated SARIF upload to GitHub Code Scanning.
- **Automated Semantic Code Remediation**: Replaces deprecated and classical algorithms (MD5, SHA-1, DES, RC4, ECB mode, insecure PRNG) with post-quantum compliant alternatives and generates unified diffs.
- **Standardized Enterprise Reporting**: Natively exports CycloneDX 1.7 Cryptographic Bill of Materials (CBOM), OASIS SARIF 2.1.0 for GitHub Code Scanning, standalone HTML dashboards, RFC 4180 CSV, and Markdown.
- **Model Context Protocol (MCP)**: Native stdio JSON-RPC 2.0 server exposing 63 tools (62 without `experimental-models`, including 8-language cross-file dataflow, Compiler-IR `.ll` / JVM `.class`/`.jar` bytecode analysis, enterprise keystore unpacking, and STARTTLS/CIDR probing) enabling autonomous AI coding agents (Claude, Cursor, Gemini) to invoke all security engines directly.

---

## Documentation Architecture

PQCanary maintains technical documentation structured according to the Diataxis information architecture framework:

```
docs/
|-- README.md                         # Documentation Portal & Navigation Index
|-- getting-started/
|   |-- installation.md               # Toolchain setup, native build, Docker, WASM
|   `-- quickstart.md                 # 5-minute initial audit and report generation
|-- architecture/
|   |-- system-architecture.md        # Concurrency model, memory isolation, pipeline
|   |-- web-vs-native-limitations.md  # Web (WASM/Cloudflare) vs Native CLI boundary
|   |-- pqmesh-protocol.md            # Cross-medium fleet synchronization bus
|   `-- security-and-threat-model.md  # Air-gap guarantees, SSRF defense, memory safety
|-- engines/
|   |-- ast-and-pattern-matching.md   # Tree-sitter CST parsing, 199 rules, suppression
|   |-- concolic-symbolic-execution.md# SSA lifting, memory model, Z3 SMT solver
|   |-- formal-verification-hott.md   # Homotopy Type Theory and Lean 4 proof synthesis
|   |-- thermodynamics-and-hardware.md# Landauer dissipation, DFA, Boolean masking
|   |-- physics-and-astrophysics.md   # Relativistic causality, ATNF pulsar ephemerides
|   `-- cryptographic-standards.md    # NIST FIPS 203/204/205, Draft 206/207, CNSA 2.0
|-- reference/
|   |-- cli-reference.md              # Complete CLI commands, options, exit codes
|   |-- configuration-schema.md       # .pqcanary.yaml and pqcanary.toml specification
|   |-- rest-api-and-metrics.md       # Daemon endpoints, request models, Prometheus
|   |-- mcp-specification.md          # Model Context Protocol tools and schemas
|   `-- cbom-and-sarif.md             # CycloneDX 1.7 CBOM and OASIS SARIF 2.1.0 schemas
`-- guides/
    |-- ci-cd-pipelines.md            # GitHub Actions, GitLab, Azure, pre-commit
    |-- cloud-kms-auditing.md         # AWS KMS, Azure Key Vault, GCP KMS, Terraform
    |-- remediation-and-patching.md   # Automated code modernizer and PR generator
    `-- active-network-probing.md     # TLS 1.3 ClientHello and SSH 2.0 KEX probes
```

Access the documentation directly at [docs/README.md](docs/README.md).

---

## Quickstart

### 1. Universal Quick Install (Linux, macOS, Void Linux, Alpine)

Install the pre-compiled standalone binary with zero dependencies:

```bash
curl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | sh
```

### 2. Build from Source

```bash
# Clone the repository
git clone https://github.com/Iqumnov/PQCanary.git
cd PQCanary

# Build release binaries (or add `--no-default-features` to strip optional `experimental-models` for strict empirical-only builds)
cargo build --release
cargo build --release --no-default-features -p pqcanary-cli -p pqcanary-mcp

# Install CLI binary
cargo install --path ./cli --bin pqcanary
```

### 3. Audit a Repository

```bash
# Run basic audit against local directory
pqcanary scan .

# Generate an OASIS SARIF 2.1.0 report for GitHub Code Scanning
pqcanary scan . --format sarif --output pqcanary.sarif

# Generate a CycloneDX 1.7 Cryptographic Bill of Materials (CBOM)
pqcanary cbom . --output cbom.json

# Audit against a baseline to fail only on new regressions
pqcanary scan . --baseline baseline.json --fail-on-new
```

### 4. Active Network Probe

```bash
# Probe a remote endpoint for Post-Quantum TLS 1.3 (ML-KEM-768), STARTTLS, or bounded CIDR
pqcanary probe cloudflare.com:443
pqcanary probe mail.example.com --starttls smtp
pqcanary probe 203.0.113.0/28 --concurrency 8

# Probe a remote server for Post-Quantum SSH key exchange
pqcanary probe-ssh github.com:22

# Audit enterprise keystores (.jks/.jceks/.p12/.pfx/.p7b/OpenSSH/K8s TLS Secrets)
pqcanary keystore-scan ./certs/
```

### 5. Automated Code Patching

```bash
# Preview semantic remediation diff
pqcanary patch ./src/crypto.js --dry-run

# Apply patches in place
pqcanary patch ./src/crypto.js
```

### 6. Semantic CBOM Drift & Downgrade Prevention

```bash
# Compare consecutive CBOM releases and block CI on quantum downgrades
pqcanary diff baseline-cbom.json current-cbom.json --fail-on-downgrade
```

### 7. PQC Network MTU & Packet Fragmentation Analysis

```bash
# Analyze wire overhead, middlebox drops, and packet segmentation
pqcanary mtu ML-DSA-87 --mtu 1500
```

### 8. Cryptographic Agility & Migration Roadmap

```bash
# Audit NIST CSWP 39 cryptographic agility score
pqcanary agility ./src

# Generate topological 5-phase CNSA 2.0 / OMB M-23-02 roadmap
pqcanary roadmap ./src
```

### 9. Shift-Left Git Pre-Commit Hook

```bash
# Install sub-15ms incremental pre-commit hook into active git repository
pqcanary hooks install

# Manually execute hook against staged files
pqcanary hooks run
```

---

## Operational Mediums

PQCanary is designed to operate seamlessly across ten distinct form factors:

| # | Medium | Purpose | Primary Protocol / Artifact |
| :--- | :--- | :--- | :--- |
| **1** | **Native CLI** | Workstation audits and script automation | Terminal UI, SARIF, CBOM, CSV, HTML |
| **2** | **REST API Daemon** | Headless microservice backend | HTTP/JSON on port 8080, Prometheus on `/metrics` |
| **3** | **Stdio MCP Server** | AI coding assistant integration | JSON-RPC 2.0 over `stdio` (`pqcanary-mcp`) |
| **4** | **Tauri Desktop GUI** | Standalone desktop application | Native window for Windows, macOS, Linux |
| **5** | **Web Client (WASM)** | 100% client-side browser execution | In-memory scan, zero network data egress |
| **6** | **Docker Container** | Reproducible containerized execution | OCI-compliant multi-stage image |
| **7** | **Docker Compose** | Clustered daemon stack | Orchestrated API, Redis queue, and Web UI |
| **8** | **Kubernetes** | In-cluster infrastructure auditing | DaemonSet volume auditor, HPA scaling |
| **9** | **GitHub Action** | CI/CD automated quality gate | Direct upload to GitHub Security Code Scanning |
| **10**| **IDE & Browser Extensions** | Real-time developer workspace & web diagnostics | VS Code Extension, Neovim Lua plugin, and MV3 Browser Extension |

---

## Cryptographic Standards Compliance

PQCanary evaluates systems against modern cryptographic and regulatory specifications:

- **NIST Post-Quantum Cryptography Standards**:
  - **FIPS 203**: ML-KEM (Module-Lattice Key Encapsulation Mechanism)
  - **FIPS 204**: ML-DSA (Module-Lattice Digital Signature Algorithm)
  - **FIPS 205**: SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)
  - **Draft FIPS 206**: FN-DSA (Falcon Fast-Fourier Lattice Signatures)
  - **Draft FIPS 207**: HQC (Hamming Quasi-Cyclic Code-Based Backup KEM)
- **National Security Agency (NSA)**: Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) & NIST SP 800-208 (LMS/XMSS)
- **Executive Office of the President**: OMB Memorandum M-23-02 (Post-Quantum Transition)
- **IETF Post-Quantum WebPKI & Protocols**: RFC 9881 (ML-DSA X.509), RFC 9909 (SLH-DSA X.509), RFC 10042 (SSH ML-KEM), RFC 10073 / 10082 (Composite ML-DSA), IETF PLANTS Merkle Tree Certificates (MTC)
- **Data Exchange Formats**: CycloneDX 1.7 CBOM, OASIS SARIF 2.1.0, NIST OSCAL 1.1.2, RFC 4180 CSV

---

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) for coding conventions, test execution requirements, and architectural standards.

---

## Security

For security advisories and responsible vulnerability disclosure, please refer to [SECURITY.md](SECURITY.md) or contact [matvei@iqumnov.com](mailto:matvei@iqumnov.com).

---

## License

Copyright (c) 2024-2026 Matvei Igumnov.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

---

# PQCanary (Русская версия)

Корпоративная платформа постквантовой криптографической безопасности, формальной верификации и аудита исходного кода.

[![Rust](https://img.shields.io/badge/Rust-1.88%2B-orange.svg)](https://www.rust-lang.org/)
[![Лицензия: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24527916.svg)](https://doi.org/10.5281/zenodo.24527916)
[![CycloneDX](https://img.shields.io/badge/CycloneDX-1.7%20CBOM-green.svg)](https://cyclonedx.org/)
[![OASIS SARIF](https://img.shields.io/badge/OASIS%20SARIF-2.1.0-darkgreen.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Model Context Protocol](https://img.shields.io/badge/MCP-Native%20Server-purple.svg)](https://modelcontextprotocol.io/)
[![Автор: Матвей Игумнов](https://img.shields.io/badge/Author-Matvei%20Igumnov-blue.svg)](https://github.com/Iqumnov/PQCanary)

---

## Обзор

PQCanary — комплексная корпоративная система для выявления, математической верификации и автоматизированного устранения уязвимостей классической криптографии перед квантовым криптоанализом (алгоритмы Шора и Гровера). Платформа формирует спецификации криптографических компонентов (CBOM), верифицирует корректность реализаций методами строгой математики и выполняет контекстную модернизацию кода.

Ядро разработано на безопасном Rust с полным запретом небезопасного кода (`#![forbid(unsafe_code)]`) и компилируется в автономные бинарные файлы, контейнеризированные сервисы и WebAssembly для клиентского исполнения в браузере.

---

## Ключевые возможности

- **Синтаксический анализ CST, межпроцедурный анализ потоков данных (8 языков) и 199 паттернов**: Скомпилированные парсеры Tree-sitter (Rust, TypeScript, JavaScript, Python), межфайловый межпроцедурный taint-анализ по графу вызовов для 8 языков (`Rust`, `TypeScript`, `JavaScript`, `Python`, `Go`, `Java`, `C`, `C++`) с учётом защитных проверок и база из 199 правил в 22+ областях безопасности.
- **Символьное и конколическое исполнение**: Преобразование криптографических операций в форму SSA (Static Single Assignment) и решение ограничений достижимости ветвей с помощью Microsoft Z3 SMT Solver.
- **Алгоритмически-точная формальная верификация (HoTT / Lean 4)**: Генерация автономных модулей Lean 4 без Mathlib, `sorry` и аксиом (`pqcanary prove <ALG> --verify`): `BijectiveSpec` + IND-CPA для KEM/шифров, `SignatureSpec` + EUF-CMA для постквантовых подписей (`ML-DSA`, `SLH-DSA`, `FN-DSA`) и конструктивные доказательства несоответствия CNSA 2.0 для уязвимых алгоритмов (`RSA`, `ECDSA`, `MD5`, `SHA-1`).
- **Живые агенты runtime-телеметрии (`agents/`) и верификация FIPS 203/204/205 + IETF MTC**: Четыре компилируемых агента вне `#![forbid(unsafe_code)]` Rust-крейтов — Linux `LD_PRELOAD` (OpenSSL 3.x/1.1), Java `-javaagent:` с живым JDK Flight Recorder, Linux TC eBPF TLS 1.3 с автономным userspace-коллектором (`pqcanary-ebpf-collector`, multi-ringbuf `epoll`) и Windows CNG/CryptoAPI/Schannel PE64 DLL — плюс чистые реализации FIPS 203 (ML-KEM-512/768/1024), FIPS 204 (ML-DSA-44/65/87), FIPS 205 (все 12 наборов SLH-DSA) и IETF PLANTS MTC (RFC 6962).
- **Термодинамическая диагностика побочных каналов (аналитическая модель)**: Расчет предела диссипации Ландауэра ($k_B T \ln 2$) и сравнение с порогами переключения КМОП.
- **Релятивистский световой конус и эфемериды пульсаров (аналитическая модель)**: Проверка задержек сети (RTT) относительно геодезического предела распространения света Винсенти (WGS-84) и сверка со статическим каталогом 6 миллисекундных пульсаров ATNF.
- **Активное зондирование квантово-устойчивых протоколов (TLS 1.3, STARTTLS, CIDR, SSH 2.0)**: Бинарное тестирование рукопожатий TLS 1.3 (`X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`), STARTTLS (`SMTP`, `IMAP`, `POP3`, `PostgreSQL`, `LDAP`), ограниченных подсетей IPv4 CIDR (`/24`–`/32`) и SSH 2.0 (RFC 10042 ML-KEM / `sntrup761` + Strict KEX) без внедрения инвазивных агентов.
- **Аудит корпоративных хранилищ ключей и живых Cloud KMS / HashiCorp Vault**: Распаковка и проверка `.jks`/`.jceks`, `.p12`/`.pfx` (включая BER indefinite-length), `.p7b`/`.p7c`, ключей OpenSSH и Kubernetes TLS Secret YAML (`keystore-scan` / `POST /keystore/scan`), а также живой опрос HashiCorp Vault Transit (`--live-vault`) и AWS/GCP/Azure KMS (`--live-aws`/`--live-gcp`/`--live-azure`).
- **Контроль дрейфа CBOM и защита от квантового отката**: Семантическое дифференцирование спецификаций CycloneDX 1.7 в CI/CD для блокировки понижения стойкости шифрования.
- **Анализ фрагментации MTU и потерь пакетов**: Расчет накладных расходов на сетевом уровне, сегментации MSS и вероятности сброса пакетов межсетевыми экранами для ML-KEM, ML-DSA, SLH-DSA, FN-DSA и HQC.
- **Индекс криптографической гибкости (CAS, NIST CSWP 39)**: Оценка модульности криптографических фабрик и возможности смены алгоритмов без перекомпиляции (шкала 0–100).
- **Топологический секвенатор миграции (DAG)**: Построение строгого 5-фазного графа перехода на требования CNSA 2.0 и OMB M-23-02 от корневых PKI до баз данных.
- **Плейбуки перешифрования данных без простоя**: Генерация шаблонов Terraform, параллельных воркеров и регламентов бесшовного перешифрования для AWS KMS, Azure Key Vault и GCP KMS.
- **Быстрый Git Pre-Commit Hook**: Локальный инкрементальный аудит подготовленных файлов (`git diff --cached`) со временем отклика менее 15 мс.
- **Генератор eBPF C-сниффера и разбор TLS в пространстве пользователя**: Генерация шаблонов Linux TC eBPF C и безопасный разбор захваченных пакетов TLS 1.3 ClientHello/ServerHello в Rust для проверки X25519MLKEM768.
- **Аудит HSM по протоколам PKCS#11 v3.2 и KMIP**: Проверка модулей HSM (Thales Luna, Entrust nShield, AWS CloudHSM, YubiKey 5) на поддержку механизмов FIPS 203/204/205.
- **Интеграция с Model Context Protocol (MCP)**: Встроенный сервер stdio JSON-RPC 2.0 с 63 инструментами (62 без `experimental-models`, включая межпроцедурный анализ 8 языков, LLVM IR `.ll` / JVM `.class`/`.jar`, распаковку хранилищ ключей, STARTTLS/CIDR и живой аудит Cloud KMS / Vault) для автономных ИИ-агентов (Claude, Cursor, Gemini).

---

## Архитектура документации

Документация структурирована по методологии Diataxis:
- `docs/getting-started/` — Руководства по установке и быстрый старт
- `docs/architecture/` — Системная архитектура и модель угроз
- `docs/engines/` — Математические движки, Z3, HoTT, физика и термодинамика
- `docs/reference/` — Справочники CLI, REST API, спецификации MCP и схемы CBOM/SARIF
- `docs/guides/` — Настройка CI/CD, аудит облачных KMS и автоматическое исправление кода

Подробный индекс доступен в [docs/README.md](docs/README.md).

---

## Быстрый старт

### 1. Установка бинарного релиза (Linux, macOS)
```bash
curl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | sh
```

### 2. Сборка из исходного кода
```bash
git clone https://github.com/Iqumnov/PQCanary.git
cd PQCanary
cargo build --release
cargo install --path ./cli --bin pqcanary
```

### 3. Базовые команды CLI
```bash
# Сканирование репозитория
pqcanary scan .

# Экспорт отчета в формате OASIS SARIF 2.1.0 для GitHub Code Scanning
pqcanary scan . --format sarif --output pqcanary.sarif

# Формирование спецификации CycloneDX 1.7 CBOM
pqcanary cbom . --output cbom.json

# Активное зондирование удаленного TLS 1.3 сервера на поддержку ML-KEM
pqcanary probe cloudflare.com:443

# Семантическое автоисправление уязвимого кода
pqcanary patch ./src/crypto.js
```

---

## Форматы работы и среды развертывания

1. **Native CLI** — Автономный бинарный инструмент для терминала и скриптов CI/CD.
2. **REST API Daemon** — Фоновый микросервис на порту 8080 с метриками Prometheus (`/metrics`).
3. **MCP Server** — Нативный сервер протокола Model Context Protocol (`pqcanary-mcp`).
4. **Tauri Desktop GUI** — Десктопное приложение для Windows, macOS и Linux.
5. **Web Client (WASM)** — 100% клиентский аудит в браузере без отправки кода по сети.
6. **Docker** — Контейнеризированный multi-stage OCI-образ для изолированного запуска.
7. **Docker Compose** — Оркестрированный локальный стек (API, Nginx и опциональный Redis).
8. **Kubernetes** — Развертывание Deployment + DaemonSet с изоляцией `NetworkPolicy`.
9. **GitHub Action / GitLab CI** — Готовые CI/CD-интеграции с выгрузкой SARIF и CBOM.
10. **Расширения для IDE и браузера** — Плагины для VS Code, Neovim и расширение браузера MV3.

---

## Лицензия

Распространяется под лицензией **Apache License 2.0** — см. файл [LICENSE](LICENSE).
