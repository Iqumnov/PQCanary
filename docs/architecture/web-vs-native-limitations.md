# Operational Mediums: Architecture, Capability Matrix & Exact Limitations

This document specifies the architectural boundaries, security models, and exact capability deltas across every PQCanary execution medium: **Web Client (WASM)**, **Tauri Desktop (`pqcanary-app`)**, **Native CLI / REST Daemon (`pqcanary`)**, **Stdio MCP Server (`pqcanary-mcp`)**, **IDE / Browser Extensions**, and the **4 Native Runtime Telemetry Agents (`agents/`)**.

---

## 1. All-Medium Capability & Boundary Matrix

All 4 Rust crates (`pqcanary-core`, `pqcanary-cli`, `pqcanary-mcp`, `pqcanary-app`) enforce `#![forbid(unsafe_code)]`. Native OS runtime instrumentation lives strictly in the standalone `agents/` workspace.

| Capability | Web Client (WASM / Cloudflare Pages) | Tauri Desktop (`pqcanary-app`) | Native CLI / REST Daemon (`pqcanary`) | MCP Server (`pqcanary-mcp`) | Native Agents (`agents/`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Execution Medium** | Client-side Browser (`wasm32-unknown-unknown`, 60 static WASM methods / 62 `wasm_bridge` fns) | Standalone native binary + WebView (38 IPC commands) | Native ELF/PE/Mach-O (`x86_64`, `aarch64`, musl, glibc; 49 HTTP routes) | Stdio JSON-RPC 2.0 (63 tools; 62 without `experimental-models`) | C `LD_PRELOAD`, Java 14–21+ JFR `-javaagent:`, Linux TC eBPF + multi-ringbuf collector daemon, Win64 PE IAT DLL |
| **Static Pattern, Dataflow, Keystores & Compiler-IR** | 199 rules + 8-lang CHA/template/macro dataflow + LLVM `.ll` + JVM `.class` + JKS/PKCS#12/PKCS#7/SSH/K8s keystores in compiled WASM (no C Tree-sitter) | Full: 4 Tree-sitter CST grammars + 8-lang dataflow + LLVM `.ll` + JVM `.class`/`.jar`/`.war` + keystores + 199 rules | Full: 4 Tree-sitter CST grammars + 8-lang dataflow + LLVM `.ll` + JVM `.class`/`.jar`/`.war` + keystores + 199 rules | Full (all 8-lang dataflow + LLVM `.ll` + JVM `.class`/`.jar`/`.war` + keystores + CST + 199 rules) | Runtime observation only |
| **Pure-Rust PQC Crypto & MTC** | Full in-browser FIPS 203/204/205 + RFC 6962 MTC + HoTT Lean 4 export | Full + live Lean 4 proof export | Full + `prove --verify` (invokes host `lean` compiler) | Full | Intercepts live OpenSSL / JCA / CNG / TLS handshakes |
| **Standards & Compliance Export** | CycloneDX 1.7 CBOM, OASIS SARIF 2.1.0, OSCAL 1.1.2, OTel, QRAMM, DSSE | Full (all formats + native file save) | Full (SARIF, CBOM 1.7, OSCAL, CSV, Markdown, HTML, Prometheus) | Full structured JSON / Markdown | Unified PQCanary JSONL (`telemetry-ingest` / `POST /runtime/ingest`) |
| **Active Network Probing (TLS 1.3 / STARTTLS / CIDR / SSH 2.0 / Downgrade / Latency / ACME)** | **Requires Local Daemon** (browser cannot craft raw TCP/TLS frames; zero mock fallback — surfaces clear daemon guidance) | **Full Native** (direct `tokio` TCP/TLS via Tauri IPC; no separate daemon needed) | **Full Native** (SSRF-validated TLS 1.3 ML-KEM-768/1024, STARTTLS SMTP/IMAP/POP3/Postgres/LDAP, CIDR `/24`–`/32`, SSH 2.0, Downgrade, Latency, ACME ARI, live Vault/Cloud KMS, KMIP TTLV) | **Full Native** (SSRF-validated, incl. STARTTLS & CIDR) | Linux TC eBPF + `pqcanary-ebpf-collector` stream wire TLS 1.3 handshakes passively |
| **Live Dudect Constant-Time Audit** | Empirical Welch's t-test on uploaded timing traces (`evaluate_constant_time_samples`) | **Full Native** (benchmarks built-in FIPS 203/204 primitives or uploaded traces) | **Full Native** (`pqcanary constant-time` + `--samples-file`) | **Full Native** | N/A |
| **Concolic Z3 SMT Execution** | Static AST & SMT-LIB2 export (browser cannot spawn `z3`) | **Full Native** (spawns host `z3` binary via persistent IPC) | **Full Native** (persistent `z3` IPC pipe) | **Full Native** | N/A |
| **Host OS / HSM / Runtime Processes** | In-memory binary buffer scan & JSONL telemetry ingestion | **Full Native** (`/proc`, OpenSSL/PKCS#11 host audit, binary scan, telemetry ingest) | **Full Native** (`audit-host`, `runtime`, `binary`, `pkcs11-interrogate`, `telemetry-ingest`) | **Full Native** | Live kernel / process-level interception & optional TLS group enforcement |
| **Air-Gapped / Empirical-Only Build** | 100% client-side zero-egress execution | Local desktop execution | `--no-default-features` strips all `experimental-models` (QPU/Bio/Thermo/Relativistic/Pulsar) | `--no-default-features` supported | Zero network egress (writes local JSONL or BPF ringbuf) |

> **IDE & Browser Extensions**: The VS Code extension (`extensions/vscode/`), Neovim Lua plugin (`extensions/neovim/`), and MV3 browser extension (`extensions/browser/`) execute zero-dependency local scans against the synchronized 199-rule catalog (with Neovim optionally delegating to the local `pqcanary` CLI when `prefer_cli = true`, and optional PQMesh sync to `http://127.0.0.1:8080`).

---

## 2. Why Pure Web (WASM) Has Physical Sandbox Boundaries

Modern browsers enforce strict W3C sandboxing that cannot be bypassed by client-side code:

1. **No Raw TCP/UDP Sockets**: Browsers forbid crafting raw TLS 1.3 `ClientHello` packets (`0x11EC` `X25519MLKEM768`) or SSH 2.0 banners. PQCanary's Web UI **never** fabricates synthetic fallback results — when opened in a pure browser without a companion daemon, live network probes (TLS/SSH/Downgrade/Latency) explicitly prompt the user to start `pqcanary serve` or launch the native Tauri Desktop app.
2. **No Subprocess Spawning (`z3`, `lean`, `openssl`)**: WebAssembly cannot fork external OS binaries. In the browser, PQCanary runs its pure-Rust compiled WASM engine (60 static methods / 62 `wasm_bridge` functions: 199 rules, 8-language cross-file CHA/template/macro dataflow, LLVM `.ll` SSA and JVM `.class` bytecode analyzers, JKS/PKCS#12/PKCS#7/OpenSSH/K8s keystore scanner, real `LinearMemoryAnalyzer` bounds checks, FIPS 203/204/205 ACVP verifiers, IETF PLANTS MTC verifier, Lean 4 proof synthesis, and Welch's t-test over uploaded timing trace files).
3. **No Arbitrary Host Filesystem / Kernel Access**: Reading `/proc`, loading PKCS#11 `.so`/`.dll` drivers, or attaching eBPF programs requires the native CLI, Tauri Desktop binary, or the standalone C/Java/eBPF/Win64 agents in `agents/`.

---

## 3. Production Strict Empirical Build (`--no-default-features`)

For regulated government and critical-infrastructure deployments that prohibit non-empirical research/theoretical modules from being linked into production binaries, compile without default features:

```bash
cargo build --release --no-default-features -p pqcanary-cli -p pqcanary-mcp
```

This strips all `experimental-models` modules (`bio/*`, `horizon/relativistic`, `omega/qpu_offload`, `omega/neuromorphic`, `omega/tensor_network`, `omega/thermodynamics`, `omega/pulsar_clock`) at compile time while retaining 100% of empirical scanning, dataflow, formal verification (`HottProver` + Z3), active network probing, ACVP, MTC, CBOM/SARIF/OSCAL, and runtime telemetry engines.

---

## 4. Cloudflare Pages & Static Hosting Architecture

The web application (`web/`) compiles with SolidStart (`vinxi build`) into static assets in `web/.output/public` (and can also be served directly by `pqcanary serve` via `PQCANARY_WEB_DIR`):

1. **Zero Data Retention**: All WASM code analysis, CBOM generation, MTC verification, and dataflow checks execute strictly inside browser linear memory.
2. **Isolation Headers**: Ships `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: credentialless`, and `Cross-Origin-Resource-Policy: same-origin` headers.
3. **Desktop Upgrade Path**: The exact same SolidJS frontend compiles inside `web/src-tauri/` (`pqcanary-app`) with 38 native Rust IPC commands, unlocking full local TLS/STARTTLS/CIDR/SSH/downgrade/latency probing, keystore & Compiler-IR inspection, live Vault Transit auditing, constant-time benchmarking, Z3 concolic solving, and host audits without needing a separate daemon.

---

## 5. Operating System Compatibility: Void Linux & Musl

- **Pure Rust TLS**: Core networking uses `rustls` (pure Rust) rather than dynamically linking OpenSSL (`libssl.so`).
- **POSIX Serial HAL**: `serialport` is configured with `default-features = false` in `core/Cargo.toml`, avoiding a hard `libudev` dependency.
- **Static Musl Binaries**: Pre-compiled `x86_64-unknown-linux-musl` static release binaries run with zero dynamic linker dependencies on Void Linux (musl/glibc), Alpine Linux, and scratch containers.

