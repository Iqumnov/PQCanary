//! PQCanary CLI
//!
//! Enterprise Post-quantum Cryptographic Security Platform & Scanner for CI/CD Pipelines.
//!
//! Usage:
//!   pqcanary scan ./my-project
//!   pqcanary scan ./my-project --format sarif --output results.sarif
//!   pqcanary scan ./my-project --baseline baseline.json --fail-on-new
//!   pqcanary patch ./my-project/src/crypto.js
//!   pqcanary classify RSA-2048
//!   pqcanary prove AES256
//!   pqcanary qpu simulate --qubits 4 --target 1010
//!   pqcanary worker --redis-url redis://127.0.0.1:6379

#![forbid(unsafe_code)]
#![allow(clippy::needless_bool, clippy::needless_range_loop)]

use clap::{Args, Parser, Subcommand};
use indicatif::{ProgressBar, ProgressStyle};
use std::fs;
use std::path::Path;
use std::process;
use std::sync::Arc;

use pqcanary_core::scanner::orchestrator::MasterOrchestrator;
use pqcanary_core::scanner::sarif::SarifGenerator;
use pqcanary_core::scanner::baseline::BaselineEngine;
use pqcanary_core::scanner::config::PqCanaryConfig;
use pqcanary_core::scanner::cbom::CbomGenerator;
use pqcanary_core::scanner::git_cloner::GitRepositoryFetcher;
use pqcanary_core::omega::hott_prover::HottProver;
#[cfg(feature = "experimental-models")]
use pqcanary_core::omega::thermodynamics::ThermodynamicsAnalyzer;
#[cfg(feature = "experimental-models")]
use pqcanary_core::omega::qpu_offload::QpuOffloadEngine;
use pqcanary_core::scanner::reporters::{HtmlReporter, MarkdownReporter, CsvReporter};
use pqcanary_core::scanner::network_tls::NetworkTlsProbe;
use pqcanary_core::scanner::network_ssh::NetworkSshProbe;
use pqcanary_core::refactor::autonomous_pr::SemanticPatcher;
use pqcanary_core::scanner::cbom_diff::CbomDiffEngine;
use pqcanary_core::scanner::pqc_mtu::PqcMtuAnalyzer;
use pqcanary_core::scanner::agility_scanner::AgilityScanner;
use pqcanary_core::scanner::migration_sequencer::MigrationSequencer;
use pqcanary_core::scanner::reencrypt_playbook::ReencryptPlaybookGenerator;
use pqcanary_core::scanner::git_hook::GitHookManager;
use pqcanary_core::scanner::ebpf_sniffer::EbpfSniffer;
use pqcanary_core::scanner::k8s_mesh::{K8sMeshEngine, K8sMeshConfig, K8sIngressPlatform};
use pqcanary_core::scanner::hsm_audit::{HsmAuditor, HsmProviderType};
use pqcanary_core::scanner::runtime_shim::{RuntimeShimGenerator, RuntimeShimConfig, ShimInterceptionMode};
use pqcanary_core::scanner::autonomous_bot::{AutonomousBotEngine, GitWebhookPushEvent, GitPlatformProvider};
use pqcanary_core::scanner::oscal_exporter::OscalExporter;
use pqcanary_core::scanner::downgrade_sim::DowngradeSimulator;
use pqcanary_core::scanner::acvp_kat::AcvpKatHarness;
use pqcanary_core::scanner::acvp_validator::AcvpValidator;
use pqcanary_core::scanner::composite_cert::CompositeCertValidator;
use pqcanary_core::scanner::otel_exporter::OtelCryptoExporter;
use pqcanary_core::scanner::constant_time::ConstantTimeVerifier;
use pqcanary_core::scanner::cbom_attest::CbomAttestor;
use pqcanary_core::scanner::hbs_state_auditor::HbsStateAuditor;
use pqcanary_core::scanner::vpn_scanner::VpnScanner;
use pqcanary_core::scanner::db_envelope_scanner::DbEnvelopeScanner;
use pqcanary_core::scanner::watcher::WorkspaceWatcher;
use pqcanary_core::scanner::kerberos_pkinit::KerberosPkinitAuditor;
use pqcanary_core::scanner::binary_patcher::BinaryPatcher;
use pqcanary_core::scanner::pkcs11_interrogator::Pkcs11Interrogator;
use pqcanary_core::scanner::cbom_datalake::CbomDatalakeEngine;
use pqcanary_core::scanner::pqc_latency_profiler::PqcLatencyProfiler;
use pqcanary_core::scanner::binary_translation_validator::BinaryTranslationValidator;
use pqcanary_core::scanner::dynamic_symbol_interceptor::DynamicSymbolInterceptor;
use pqcanary_core::scanner::pqc_acme_enrollment::PqcAcmeEnrollmentEngine;
use pqcanary_core::scanner::qrng_entropy_evaluator::QrngEntropyEvaluator;
use pqcanary_core::scanner::cmvp_firmware_registry::CmvpFirmwareRegistry;
use pqcanary_core::scanner::kmip_wire_protocol::KmipWireProtocol;

#[derive(Parser, Debug)]
#[command(
    name = "pqcanary",
    about = "PQCanary — Enterprise Post-Quantum Cryptographic Security Platform",
    long_about = "PQCanary scans codebases for post-quantum unsafe cryptographic patterns,\n\
                  generates OASIS SARIF 2.1.0 for GitHub Code Scanning, performs baseline regression tracking,\n\
                  concolic symbolic execution with Z3, Lean 4 formal proofs, Landauer thermodynamic modeling,\n\
                  QPU circuit simulation, and automated remediation patches.",
    version = env!("CARGO_PKG_VERSION"),
    author = "Matvei Igumnov <matvei@iqumnov.com>",
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Debug)]
struct ScanArgs {
    /// Path to directory, remote Git URL, or website URL (default: current directory ".").
    #[arg(default_value = ".")]
    path: String,

    /// Output findings to this file path.
    #[arg(short, long, value_name = "FILE")]
    output: Option<String>,

    /// Output format: text (default if unset in config), json, sarif, cbom, html, markdown, or csv.
    #[arg(short, long)]
    format: Option<String>,

    /// Minimum severity threshold: CRITICAL, HIGH, MEDIUM, LOW, INFO.
    #[arg(short, long)]
    severity: Option<String>,

    /// Path to baseline JSON or SARIF file for tracking new regressions only.
    #[arg(short, long, value_name = "FILE")]
    baseline: Option<String>,

    /// Exit with code 1 ONLY if new findings exist compared to baseline.
    #[arg(long, default_value_t = false)]
    fail_on_new: bool,

    /// Exit condition: "critical", "high", "medium", "low", "new", "findings", or "none".
    #[arg(long)]
    fail_on: Option<String>,

    /// Exit with code 1 if any findings are found (legacy CI gate).
    #[arg(long, default_value_t = false)]
    fail_on_findings: bool,

    /// Specific pattern IDs to ignore (comma-separated, e.g. "RSA-001,CERT-*").
    #[arg(long)]
    ignore: Option<String>,

    /// Entire pattern categories to ignore (e.g. "Certificates,Dependency Manifests").
    #[arg(long)]
    ignore_category: Option<String>,

    /// Explicit path to YAML/TOML configuration file (.pqcanary.yaml).
    #[arg(short, long, value_name = "FILE")]
    config: Option<String>,

    /// Display animated streaming progress bar.
    #[arg(short, long, default_value_t = false)]
    progress: bool,

    /// Automatically stream and synchronize findings into the local/remote PQMesh fleet network.
    #[arg(long, default_value_t = false)]
    sync: bool,
}

#[derive(Args, Debug)]
struct ProbeArgs {
    /// Target host, host:port, or IPv4 CIDR /24..=/32 (e.g. "cloudflare.com", "mail.example.com:587", "203.0.113.0/28").
    target: String,

    /// Optional port override (defaults to 443, or protocol default when --starttls is set).
    #[arg(short, long)]
    port: Option<u16>,

    /// Optional plaintext STARTTLS upgrade before TLS handshake: smtp, imap, pop3, postgres, or ldap.
    #[arg(long)]
    starttls: Option<String>,

    /// Max concurrent connections for CIDR sweeps (1..=32, default: 8).
    #[arg(long, default_value_t = 8)]
    concurrency: usize,

    /// Output format: text (default) or json.
    #[arg(short, long, default_value = "text")]
    format: String,
}

#[derive(Args, Debug)]
struct CloudKmsArgs {
    /// Path to JSON export, policy document, or Terraform configuration file (or '-' for stdin).
    #[arg(default_value = ".")]
    path: String,

    /// Query a live HashiCorp Vault Transit Engine URL (reads token from VAULT_TOKEN env var).
    #[arg(long)]
    live_vault: Option<String>,

    /// HashiCorp Vault Transit Engine mount path (default: "transit").
    #[arg(long, default_value = "transit")]
    vault_mount: String,

    /// Query live AWS KMS via authenticated `aws` CLI (`kms list-keys` + `describe-key`).
    #[arg(long, default_value_t = false)]
    live_aws: bool,

    /// Query live GCP Cloud KMS via authenticated `gcloud` CLI.
    #[arg(long, default_value_t = false)]
    live_gcp: bool,

    /// Query live Azure Key Vault via authenticated `az` CLI (requires --vault-name).
    #[arg(long, default_value_t = false)]
    live_azure: bool,

    /// Optional AWS region override for --live-aws.
    #[arg(long)]
    region: Option<String>,

    /// Azure Key Vault name (for --live-azure) or GCP KMS keyring name (for --live-gcp).
    #[arg(long)]
    vault_name: Option<String>,

    /// GCP Cloud KMS location (default: "global", for --live-gcp).
    #[arg(long)]
    location: Option<String>,

    /// GCP project ID override (for --live-gcp).
    #[arg(long)]
    project: Option<String>,

    /// Output format: text (default), json, or markdown.
    #[arg(short, long, default_value = "text")]
    format: String,
}

#[derive(Args, Debug)]
struct HsmArgs {
    /// HSM provider: luna (default), nshield, cloudhsm, yubikey, kmip, or pkcs11.
    #[arg(short, long, default_value = "luna")]
    provider: String,

    /// Token label name (default: "Production-Root-CA").
    #[arg(short, long, default_value = "Production-Root-CA")]
    label: String,

    /// Firmware version string (default: "7.8.1").
    #[arg(long, default_value = "7.8.1")]
    firmware: String,

    /// Total cryptographic keys stored in token (default: 50).
    #[arg(long, default_value_t = 50)]
    keys: usize,

    /// Assert token has NIST FIPS 203 (ML-KEM) key generation capability.
    #[arg(long, default_value_t = false)]
    ml_kem: bool,

    /// Assert token has NIST FIPS 204 (ML-DSA) signature capability.
    #[arg(long, default_value_t = false)]
    ml_dsa: bool,

    /// Output format: markdown (default) or json.
    #[arg(short, long, default_value = "markdown")]
    format: String,
}

#[derive(Args, Debug)]
struct BotArgs {
    /// Path to directory to scan (default: ".").
    #[arg(default_value = ".")]
    path: String,

    /// Repository name (e.g. "org/repo").
    #[arg(short, long, default_value = "workspace/repo")]
    repo: String,

    /// Default target branch (default: "main").
    #[arg(short, long, default_value = "main")]
    branch: String,

    /// Commit SHA triggering remediation.
    #[arg(long, default_value = "head-commit")]
    commit: String,

    /// Author name for trigger.
    #[arg(long, default_value = "CI/CD")]
    author: String,

    /// Output format: markdown (default) or json.
    #[arg(short, long, default_value = "markdown")]
    format: String,
}

#[derive(Args, Debug)]
struct BinaryPatchArgs {
    /// Target compiled PE64 or ELF64 binary file path.
    binary_path: String,

    /// Output patched binary file path.
    #[arg(short, long)]
    output: Option<String>,

    /// Classical algorithm symbol to replace (e.g. RSA_generate_key_ex, EVP_PKEY_CTX_new_id).
    #[arg(long, default_value = "RSA_generate_key_ex")]
    target_symbol: String,

    /// Post-quantum replacement symbol (e.g. PQ_MLKEM768_keygen, OQS_KEM_mlkem_768_keypair).
    #[arg(long, default_value = "PQ_MLKEM768_keygen")]
    replacement_symbol: String,

    /// Generate companion C shim forwarder code file path.
    #[arg(long)]
    shim_output: Option<String>,
}

#[derive(Args, Debug)]
struct VerifyPatchArgs {
    /// Original unpatched binary file path.
    original_binary: String,

    /// Patched post-quantum binary file path.
    patched_binary: String,

    /// Output format: markdown (default) or json.
    #[arg(short, long, default_value = "markdown")]
    format: String,

    /// Save generated Z3 SMT-LIB2 proof formula to this file path.
    #[arg(long)]
    smt_output: Option<String>,

    /// Save generated Lean 4 equivalence theorem to this file path.
    #[arg(long)]
    lean_output: Option<String>,
}

#[derive(Args, Debug)]
struct PqcAcmeArgs {
    /// Target domain name (e.g. "api.enterprise.internal").
    domain: String,

    /// Primary post-quantum signature algorithm (default: "ML-DSA-65").
    #[arg(short, long, default_value = "ML-DSA-65")]
    algo: String,

    /// ACME directory URL.
    #[arg(long, default_value = "https://acme.enterprise.internal/directory")]
    directory: String,

    /// Challenge type: dns-01 (default), http-01, or tls-alpn-01.
    #[arg(short, long, default_value = "dns-01")]
    challenge: String,

    /// Perform a live SSRF-validated HTTPS ACME RFC 8555 + RFC 9773 ARI directory & Replay-Nonce probe.
    #[arg(long, default_value_t = false)]
    live_directory: bool,

    /// Generate and cryptographically self-verify a real NIST FIPS 204 ML-DSA PKCS#10 CSR via OpenSSL 3.5+.
    #[arg(long, default_value_t = false)]
    real_csr: bool,

    /// Optional output file path to persist the generated ML-DSA private key (mode 0600) when using --real-csr.
    #[arg(long)]
    key_out: Option<String>,

    /// Output format: markdown (default), json, k8s, vault, or csr.
    #[arg(short, long, default_value = "markdown")]
    format: String,

    /// Output manifest or CSR to file path.
    #[arg(short, long)]
    output: Option<String>,
}

#[derive(Args, Debug)]
struct QrngEntropyArgs {
    /// Source identifier or hardware descriptor name.
    source: String,

    /// Optional path to raw entropy sample binary file (omit with --live-os or --device).
    sample_file: Option<String>,

    /// Sample live OS CSPRNG bytes via getrandom instead of reading a static file.
    #[arg(long)]
    live_os: bool,

    /// Hardware RNG character device path (e.g. /dev/hwrng).
    #[arg(long)]
    device: Option<String>,

    /// Number of bytes to collect for --live-os or --device (64..1048576, default: 4096).
    #[arg(long, default_value_t = 4096)]
    bytes: usize,

    /// Output format: markdown (default) or json.
    #[arg(short, long, default_value = "markdown")]
    format: String,
}

#[derive(Args, Debug)]
struct KmipWireArgs {
    /// Post-quantum algorithm: ML-KEM (default) or ML-DSA.
    #[arg(short, long, default_value = "ML-KEM")]
    algo: String,

    /// Key length in bits (default: 768).
    #[arg(short, long, default_value_t = 768)]
    length: u32,

    /// Optional live KMIP server endpoint (e.g. kmip.example.com:5696) for real TCP/TLS TTLV exchange.
    #[arg(long)]
    endpoint: Option<String>,

    /// Use raw TCP instead of TLS when sending to --endpoint.
    #[arg(long)]
    plaintext: bool,

    /// Output format: markdown (default) or json.
    #[arg(short, long, default_value = "markdown")]
    format: String,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a directory, remote Git repository, or web URL for cryptographic vulnerabilities.
    Scan(Box<ScanArgs>),

    /// Generate an OASIS SARIF 2.1.0 report for GitHub Code Scanning.
    Sarif {
        /// Target directory or repository to scan.
        #[arg(default_value = ".")]
        path: String,

        /// Output SARIF file path (default: stdout).
        #[arg(short, long, value_name = "FILE")]
        output: Option<String>,
    },

    /// Apply automated cryptographic remediation patches to a source file.
    Patch {
        /// Path to the source file to patch.
        file_path: String,

        /// Preview the diff without modifying the file.
        #[arg(short, long, default_value_t = false)]
        dry_run: bool,
    },

    /// Classify a cryptographic algorithm against NIST post-quantum standards.
    Classify {
        /// Algorithm name to classify (e.g., ML-KEM-768, RSA-2048, Dilithium3).
        algorithm: String,
    },

    /// Export a Lean 4 formal proof for a cryptographic algorithm.
    Prove {
        /// Algorithm name, e.g. AES128, AES256, Kyber512, ML-KEM-768, ChaCha20.
        algorithm: String,

        /// Save the proof to this file instead of printing to stdout.
        #[arg(short, long, value_name = "FILE")]
        output: Option<String>,

        /// Machine-check the generated proof directly with the local Lean 4 kernel (`lean`).
        #[arg(long, default_value_t = false)]
        verify: bool,
    },

    /// Analyze thermodynamic side-channel risk using Landauer's limit (experimental model).
    #[cfg(feature = "experimental-models")]
    Thermo {
        /// Total number of logic gates in the circuit (default: 10000 for AES-128).
        #[arg(long, default_value_t = 10_000)]
        gates: usize,

        /// Number of irreversible gate operations per clock cycle (default: 4000).
        #[arg(long, default_value_t = 4_000)]
        erased: usize,
    },

    /// Run the formal WebAssembly linear memory sandbox test.
    Sandbox,

    /// Generate a CycloneDX 1.7 Cryptographic Bill of Materials (CBOM) document.
    #[command(alias = "generate-manifest")]
    Cbom {
        /// Target path or website URL to scan for CBOM generation.
        path: String,

        /// Output format: json (default) or markdown (Markdown table).
        #[arg(short, long, default_value = "json")]
        format: String,

        /// Save CBOM output to this file (default: stdout).
        #[arg(short, long, value_name = "FILE")]
        output: Option<String>,
    },

    /// Compare two codebases, directories, or baselines for cryptographic differential analysis.
    Diff {
        /// Path to base directory, repository, or baseline file (Snapshot A).
        base: String,

        /// Path to comparison directory, repository, or scan findings (Snapshot B).
        target: String,

        /// Return exit code 1 if quantum downgrade regressions are detected.
        #[arg(long, default_value_t = false)]
        fail_on_downgrade: bool,

        /// Output format: text (default), json, or markdown.
        #[arg(short, long, default_value = "text")]
        format: String,

        /// Save differential report to this file (default: stdout).
        #[arg(short, long, value_name = "FILE")]
        output: Option<String>,
    },

    /// Quantum Processing Unit (QPU) operations: statevector simulation and OpenQASM generation (experimental model).
    #[cfg(feature = "experimental-models")]
    Qpu {
        #[command(subcommand)]
        action: QpuAction,
    },

    /// Launch a distributed cluster worker node connecting to a Redis broker.
    Worker {
        /// Redis cluster connection URL (default: redis://127.0.0.1:6379).
        #[arg(long, default_value = "redis://127.0.0.1:6379")]
        redis_url: String,

        /// Unique worker identifier.
        #[arg(long)]
        worker_id: Option<String>,
    },

    /// Start the REST API daemon on port 8080 (serves REST API and Web UI).
    Serve {
        /// Port to listen on (default: 8080).
        #[arg(short, long, default_value_t = 8080)]
        port: u16,

        /// Bind address override (e.g. "0.0.0.0" or "127.0.0.1"). Defaults to 0.0.0.0 with PQCANARY_API_TOKEN or 127.0.0.1 without.
        #[arg(long)]
        host: Option<String>,
    },

    /// Probe a live network endpoint (or bounded IPv4 CIDR /24..=/32) over TCP/TLS 1.3 or STARTTLS for Post-Quantum key exchange.
    #[command(alias = "probe-tls")]
    Probe(Box<ProbeArgs>),

    /// Probe a live SSH server over TCP for Post-Quantum hybrid key exchange (sntrup761 / mlkem768).
    #[command(alias = "ssh-probe")]
    ProbeSsh {
        /// Target host or host:port to probe (e.g. "github.com", "ssh.example.com:22").
        target: String,

        /// Output format: text (default) or json.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Calculate Quantum Risk Assessment & Migration Model (QRAMM) Scorecard for a repository.
    Qramm {
        /// Target path or repository to assess (default: ".").
        #[arg(default_value = ".")]
        path: String,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// Audit the host operating system's installed cryptographic libraries and runtimes.
    #[command(name = "audit-host", alias = "audit")]
    AuditHost {
        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// List, inspect, and filter the built-in catalog of 199 cryptographic detection rules.
    Rules {
        /// Filter by pattern category (e.g. "Real-World Cryptographic CVEs", "Post-Quantum Cryptography").
        #[arg(short, long)]
        category: Option<String>,

        /// Filter by severity: CRITICAL, HIGH, MEDIUM, LOW, INFO.
        #[arg(short, long)]
        severity: Option<String>,

        /// Filter by quantum risk: SAFE, PARTIAL, HYBRID, VULNERABLE, UNKNOWN.
        #[arg(short, long)]
        quantum_risk: Option<String>,

        /// Output format: text (default), json, or markdown.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Disassemble compiled native binary (PE, ELF, Mach-O, WASM) and inspect imported cryptography and constant tables.
    #[command(alias = "disassemble")]
    Binary {
        /// Path to the compiled binary file (.exe, .dll, .so, .dylib, .wasm).
        file_path: String,

        /// Output format: text (default), json, or markdown.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Audit live OS processes and dynamically loaded cryptographic modules in memory.
    #[command(name = "runtime", alias = "process-audit")]
    Runtime {
        /// Output format: text (default), json, or markdown.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Compute Mosca's Theorem (X + Y > Z) HNDL risk window and output migration playbooks.
    #[command(alias = "mosca")]
    Hndl {
        /// Time required to migrate infrastructure in years (X, default: 3.0).
        #[arg(short = 'x', long, default_value_t = 3.0)]
        migration: f32,

        /// Shelf-life of sensitive data in years (Y, default: 10.0).
        #[arg(short = 'y', long, default_value_t = 10.0)]
        shelf_life: f32,

        /// Time until Cryptographically Relevant Quantum Computer in years (Z, default: 6.0).
        #[arg(short = 'z', long, default_value_t = 6.0)]
        threat: f32,

        /// Output format: text (default), json, or markdown.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Inspect or broadcast across the PQMesh distributed cross-medium fleet network.
    Mesh {
        #[command(subcommand)]
        action: Option<MeshAction>,

        /// Output format: text (default), json, or markdown.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Audit Cloud KMS (AWS KMS, Azure Key Vault, GCP Cloud KMS, HashiCorp Vault) from files, stdin, or live endpoints/CLIs.
    #[command(name = "cloud-kms", alias = "kms")]
    CloudKms(Box<CloudKmsArgs>),

    /// Manage Git pre-commit hooks for shift-left incremental cryptographic security.
    #[command(alias = "hook")]
    Hooks {
        #[command(subcommand)]
        action: HookAction,
    },

    /// Analyze network MTU and TCP packet fragmentation risk for Post-Quantum algorithms.
    #[command(alias = "fragmentation")]
    Mtu {
        /// Algorithm name (e.g. ML-KEM-768, ML-DSA-65, SLH-DSA-128f, RSA-2048).
        #[arg(default_value = "ML-KEM-768")]
        algorithm: String,

        /// Target network MTU in bytes (default: 1500).
        #[arg(short, long, default_value_t = 1500)]
        mtu: usize,

        /// Evaluate over IPv6 (default: IPv4).
        #[arg(long, default_value_t = false)]
        ipv6: bool,

        /// Output format: text (default), json, or markdown.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Audit cryptographic agility (NIST CSWP 39) for hardcoded vs decoupled algorithms.
    Agility {
        /// Path to source file or directory to audit (default: ".").
        #[arg(default_value = ".")]
        path: String,

        /// Output format: text (default), json, or markdown.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Generate an asset-dependency topological migration roadmap aligned with CNSA 2.0 / OMB M-23-02.
    Roadmap {
        /// Target path or repository to scan for migration sequencing (default: ".").
        #[arg(default_value = ".")]
        path: String,

        /// Project name for report header.
        #[arg(long, default_value = "Workspace")]
        name: String,

        /// Output format: markdown (default), json, or text.
        #[arg(short, long, default_value = "markdown")]
        format: String,

        /// Output file path (default: stdout).
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Generate zero-downtime envelope re-encryption Terraform and batch workers for Cloud KMS.
    #[command(name = "reencrypt-playbook", alias = "reencrypt")]
    Reencrypt {
        /// Cloud provider: aws (default), azure, or gcp.
        #[arg(short, long, default_value = "aws")]
        provider: String,

        /// Target dataset or key alias name (default: "production-vault").
        #[arg(short, long, default_value = "production-vault")]
        resource: String,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,

        /// Output file path (default: stdout).
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Passive eBPF Linux kernel wire telemetry: generate C probe or analyze handshake packet.
    #[command(alias = "sniff")]
    Ebpf {
        /// Generate eBPF C TC classifier kernel probe source code.
        #[arg(long, default_value_t = false)]
        generate_probe: bool,

        /// Raw TLS handshake payload in hex representation.
        #[arg(long)]
        payload_hex: Option<String>,

        /// Source endpoint (default: "192.168.1.100:44320").
        #[arg(long, default_value = "192.168.1.100:44320")]
        src: String,

        /// Destination endpoint (default: "10.0.0.1:443").
        #[arg(long, default_value = "10.0.0.1:443")]
        dst: String,

        /// Output format: text (default), json, or markdown.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Generate Kubernetes service mesh & ingress PQC auto-remediation manifests (Istio, Traefik, NGINX).
    #[command(name = "k8s-mesh", alias = "mesh-inject")]
    K8sMesh {
        /// Ingress platform: istio (default), traefik, nginx, or gateway.
        #[arg(short, long, default_value = "istio")]
        platform: String,

        /// Resource name (default: "pqc-hybrid-tls-enforce").
        #[arg(short, long, default_value = "pqc-hybrid-tls-enforce")]
        name: String,

        /// Kubernetes namespace (default: "istio-system").
        #[arg(long, default_value = "istio-system")]
        namespace: String,

        /// Hybrid post-quantum curve (default: "X25519MLKEM768").
        #[arg(long, default_value = "X25519MLKEM768")]
        hybrid_group: String,

        /// Output file path (default: stdout).
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Audit Hardware Security Module (HSM) PKCS#11 v3.2 / OASIS KMIP tokens and firmware.
    #[command(name = "hsm", alias = "hsm-audit")]
    Hsm(Box<HsmArgs>),

    /// Generate dynamic runtime cryptographic interception C shim (LD_PRELOAD / Detours) for legacy binaries.
    #[command(name = "runtime-shim", alias = "shim")]
    Shim {
        /// Mode: audit (log only) or enforce (override curves with hybrid PQC).
        #[arg(short, long, default_value = "audit")]
        mode: String,

        /// Target log file path (default: "/var/log/pqcanary_runtime.log").
        #[arg(long, default_value = "/var/log/pqcanary_runtime.log")]
        log_path: String,

        /// Enforced hybrid groups list (default: "X25519MLKEM768:X25519").
        #[arg(long, default_value = "X25519MLKEM768:X25519")]
        force_hybrid: String,

        /// Output C file path (default: stdout).
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Synthesize autonomous Pull Request with unified diff patches and Lean 4 formal proofs.
    #[command(name = "autonomous-pr", alias = "bot")]
    Bot(Box<BotArgs>),

    /// Export NIST SP 800-53 OSCAL assessment JSON & EU DORA compliance matrix.
    #[command(alias = "compliance")]
    Oscal {
        /// Target path to scan (default: ".").
        #[arg(default_value = ".")]
        path: String,

        /// Project name for assessment report.
        #[arg(long, default_value = "Production System")]
        project: String,

        /// Output format: markdown (default), json (OSCAL schema), or text.
        #[arg(short, long, default_value = "markdown")]
        format: String,

        /// Output file path (default: stdout).
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Active Post-Quantum Downgrade Attack & Middlebox Tamper Simulator (RFC 8446 / CNSA 2.0).
    #[command(name = "downgrade", alias = "downgrade-test")]
    Downgrade {
        /// Target host or host:port to test downgrade resistance (e.g. "api.example.com:443").
        target: String,

        /// Enforce strict fail-closed CNSA 2.0 downgrade gate (exit 1 on any vulnerable/non-resilient vector in live or offline mode).
        #[arg(long, default_value_t = false)]
        strict: bool,

        /// Run offline policy matrix simulation instead of probing the target host over TCP.
        #[arg(long, default_value_t = false)]
        offline: bool,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// Validate cryptographic library against NIST CAVP / ACVP Known-Answer-Test vectors (FIPS 203/204/205).
    #[command(name = "acvp", alias = "kat-verify")]
    Acvp {
        /// Target implementation name or shared object path.
        #[arg(default_value = "Default-Implementation")]
        library: String,

        /// Target algorithm filter: kem, dsa, slh, or all.
        #[arg(short, long)]
        algo: Option<String>,

        /// Path to official NIST ACVP vector package JSON file to validate.
        #[arg(short, long)]
        vector_file: Option<String>,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// Validate Hybrid & Dual-Key X.509 Composite Certificate chains (RFC 10073 / RFC 10082).
    #[command(name = "composite-cert", alias = "cert-dual")]
    CompositeCert {
        /// Target certificate PEM file path or inline PEM block.
        path: String,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// Export OpenTelemetry Cryptographic Semantic telemetry batch for SIEM / SOC streaming.
    #[command(name = "otel", alias = "stream-otel")]
    Otel {
        /// Path to codebase or directory to scan.
        #[arg(default_value = ".")]
        path: String,

        /// Microservice or workload name.
        #[arg(short, long, default_value = "crypto-service")]
        service: String,

        /// OTLP HTTP/gRPC collector endpoint URL.
        #[arg(short, long, default_value = "http://localhost:4318/v1/logs")]
        endpoint: String,

        /// Output OTLP JSON to file instead of stdout.
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Empirically verify constant-time execution and detect KyberSlash timing leaks (Welch's t-test).
    #[command(name = "constant-time", alias = "timing")]
    ConstantTime {
        /// Target routine or primitive name.
        #[arg(default_value = "ML-KEM-768: NTT Polynomial Multiplication")]
        routine: String,

        /// Sample measurement count for built-in FIPS 203/204 self-benchmark.
        #[arg(short, long, default_value_t = 10000)]
        samples: usize,

        /// Optional JSON or CSV file containing empirical fixed vs random cycle/ns traces from an external binary or HSM.
        #[arg(long)]
        samples_file: Option<String>,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// Generate in-toto SLSA Provenance v1.0 and Sigstore Cosign DSSE attestation for CBOM.
    #[command(name = "cbom-attest", alias = "attest")]
    Attest {
        /// Path to CycloneDX 1.7 CBOM JSON file.
        cbom_file: String,

        /// Project name for attestation subject.
        #[arg(short, long, default_value = "enterprise-service")]
        project: String,

        /// Signer OIDC identity email.
        #[arg(short, long, default_value = "security@example.com")]
        signer: String,

        /// Output DSSE envelope file path.
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Audit Stateful Hash-Based Signatures (LMS/HSS RFC 8554, XMSS RFC 8391) state tracking and snapshot safety.
    #[command(name = "hbs-audit", alias = "hbs")]
    HbsAudit {
        /// Target configuration or state file path.
        path: String,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// Audit Post-Quantum VPN & Secure Tunnel configurations (WireGuard, strongSwan IPSec, OpenVPN).
    #[command(name = "vpn-audit", alias = "vpn")]
    VpnAudit {
        /// Path to VPN configuration file (e.g., wg0.conf, ipsec.conf, client.ovpn).
        path: String,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// Audit database column-level envelope encryption & generate migration script.
    #[command(name = "db-envelope", alias = "envelope")]
    DbEnvelope {
        /// Path to entity code, schema DDL, or model directory.
        path: String,

        /// Output format: markdown (default), json, sql, or python.
        #[arg(short, long, default_value = "markdown")]
        format: String,

        /// Output migration script to file path.
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Continuous filesystem watcher daemon for sub-millisecond incremental cryptographic delta auditing.
    Watch {
        /// Target directory to watch (default: ".").
        #[arg(default_value = ".")]
        path: String,

        /// Watch cycle debounce interval in milliseconds.
        #[arg(long, default_value_t = 1000)]
        debounce_ms: u64,

        /// Run a single cycle comparison and exit (useful for CI/hooks).
        #[arg(long, default_value_t = false)]
        once: bool,
    },

    /// Audit Enterprise Identity, Kerberos PKINIT (RFC 4556) & Windows Credential Guard.
    #[command(name = "kerberos-audit", alias = "pkinit")]
    KerberosAudit {
        /// Path to krb5.conf or realm configuration file.
        path: String,

        /// Output format: markdown (default), json, or conf.
        #[arg(short, long, default_value = "markdown")]
        format: String,

        /// Output hardened krb5.conf to this file.
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Direct Binary IAT/GOT Import Table Post-Quantum Patcher without source recompilation.
    #[command(name = "binary-patch", alias = "patch-binary")]
    BinaryPatch(Box<BinaryPatchArgs>),

    /// Interrogate physical HSM PKCS#11 module mechanisms and evaluate hardware enforcement.
    #[command(name = "pkcs11-interrogate", alias = "pkcs11")]
    Pkcs11Interrogate {
        /// Target PKCS#11 shared library (.so/.dll) or descriptor file path.
        path: String,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// Enterprise fleet CBOM data lake schema and batch SQL ingestion generator (Postgres/ClickHouse).
    #[command(name = "datalake", alias = "cbom-datalake")]
    CbomDatalake {
        /// Path to CycloneDX 1.7 CBOM JSON file.
        cbom_path: String,

        /// Repository identifier (default: "enterprise-repo").
        #[arg(short, long, default_value = "enterprise-repo")]
        repo: String,

        /// Output format: markdown (default), json, postgres, clickhouse, or inserts.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// Profile post-quantum TLS 1.3 / SSH handshake latency inflation and wire overhead.
    #[command(name = "profile-pqc", alias = "pqc-profile")]
    PqcLatencyProfile {
        /// Target endpoint (e.g. "api.enterprise.internal:443").
        target: String,

        /// Probe sample count (default: 10).
        #[arg(short, long, default_value_t = 10)]
        samples: usize,

        /// Base network round-trip time in milliseconds (optional).
        #[arg(long)]
        rtt: Option<f64>,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// Formally verify binary translation equivalence using SMT-LIB2 and Lean 4.
    #[command(name = "verify-patch", alias = "patch-verify")]
    VerifyPatch(Box<VerifyPatchArgs>),

    /// Audit dynamic symbol loader calls (dlsym / GetProcAddress) and generate runtime interceptors.
    #[command(name = "dynamic-symbols", alias = "dlsym-audit")]
    DynamicSymbols {
        /// Target source code file, directory, or disassembly output.
        path: String,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,

        /// Output generated LD_PRELOAD C hook to file path.
        #[arg(long)]
        hook_output: Option<String>,
    },

    /// Automated Post-Quantum ACME (RFC 8555 / ARI RFC 9773) & EST (RFC 7030) certificate enrollment planner & live probe.
    #[command(name = "acme-pqc", alias = "acme-enroll")]
    PqcAcme(Box<PqcAcmeArgs>),

    /// Evaluate physical noise source or live OS CSPRNG/TRNG min-entropy conforming to NIST SP 800-90B & AIS 31.
    #[command(name = "qrng-eval", alias = "entropy-test")]
    QrngEntropy(Box<QrngEntropyArgs>),

    /// Attest cryptographic hardware token against NIST CMVP FIPS 140-3 certificate database.
    #[command(name = "cmvp-attest", alias = "fips140-audit")]
    CmvpAttest {
        /// Module query (e.g. Luna, nShield, CloudHSM, YubiKey, or CMVP Cert #).
        module: String,

        /// Optional firmware version string to verify against the CMVP certificate record.
        #[arg(long, default_value = "")]
        firmware: String,

        /// Output format: markdown (default) or json.
        #[arg(short, long, default_value = "markdown")]
        format: String,
    },

    /// OASIS KMIP 2.1 / 3.0 Post-Quantum TTLV binary wire protocol frame encoder, decoder, and live client.
    #[command(name = "kmip-wire", alias = "kmip-test")]
    KmipWire(Box<KmipWireArgs>),

    /// Run 8-language cross-file interprocedural cryptographic dataflow & taint analysis (Rust/TS/JS/Py/Go/Java/C/C++).
    #[command(name = "dataflow", alias = "taint")]
    Dataflow {
        /// Target directory or source file path (default: ".").
        #[arg(default_value = ".")]
        path: String,

        /// Output format: text (default), json, or markdown.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Analyze compiler-emitted LLVM IR (.ll SSA) and compiled JVM bytecode (.class/.jar/.war).
    #[command(name = "ir-scan", alias = "bytecode")]
    IrScan {
        /// Target .ll, .class, .jar, .war file or directory path.
        path: String,

        /// Output format: text (default), json, or sarif.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Ingest live runtime cryptographic JSONL telemetry from PQCanary C LD_PRELOAD, JVM, or eBPF agents.
    #[command(name = "telemetry-ingest", alias = "telemetry")]
    TelemetryIngest {
        /// Path to JSONL telemetry trace file produced by libpqcanary_preload.so or pqcanary-agent.jar.
        trace_file: String,

        /// Optional output path to write a CycloneDX 1.7 CBOM derived from observed live runtime calls.
        #[arg(long)]
        cbom: Option<String>,

        /// Output format: text (default) or json.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Verify IETF PLANTS Merkle Tree Certificate (MTC) RFC 6962 inclusion or Landmark consistency proofs.
    #[command(name = "mtc-verify", alias = "verify-mtc")]
    MtcVerify {
        /// Path to JSON file containing an MtcInclusionProof or MtcConsistencyProof.
        proof_file: String,

        /// Treat input JSON as an RFC 6962 Landmark consistency proof instead of an inclusion proof.
        #[arg(long, default_value_t = false)]
        consistency: bool,

        /// Output format: text (default) or json.
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Audit enterprise keystore & credential containers (.jks, .jceks, .p12, .pfx, .p7b, OpenSSH keys, K8s TLS Secrets).
    #[command(name = "keystore-scan", alias = "keystore")]
    KeystoreScan {
        /// Target keystore file or directory path.
        path: String,

        /// Output format: text (default), json, or sarif.
        #[arg(short, long, default_value = "text")]
        format: String,
    },
}

#[derive(Subcommand, Debug)]
enum HookAction {
    /// Install pre-commit hook into .git/hooks/pre-commit.
    Install,

    /// Uninstall pre-commit hook from .git/hooks/pre-commit.
    Uninstall,

    /// Execute incremental scan on staged files (invoked automatically by git commit).
    Run,
}

#[derive(Subcommand, Debug)]
enum MeshAction {
    /// View active operational mediums and connected fleet nodes.
    Status,

    /// Broadcast a custom security event or policy message across all connected mediums.
    Broadcast {
        #[arg(short, long)]
        title: String,
        #[arg(short, long)]
        details: String,
        #[arg(short, long, default_value = "INFO")]
        severity: String,
    },
}

#[cfg(feature = "experimental-models")]
#[derive(Subcommand, Debug)]
enum QpuAction {
    /// Generate OpenQASM 2.0 Grover search circuit.
    Generate {
        #[arg(long, default_value_t = 4)]
        qubits: u32,
        #[arg(long, default_value = "1010")]
        target: String,
    },
    /// Run exact unitary statevector quantum simulation on Grover circuit.
    Simulate {
        #[arg(long, default_value_t = 4)]
        qubits: u32,
        #[arg(long, default_value = "1010")]
        target: String,
        #[arg(long, default_value_t = 1024)]
        shots: u32,
    },
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn read_validated_text(raw_path: &str, label: &str) -> String {
    let safe_path = match pqcanary_core::api::validate_existing_local_path(raw_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FAIL: {} path '{}' rejected: {}", label, raw_path, e.description);
            process::exit(1);
        }
    };
    let path_obj = std::path::Path::new(&safe_path);
    if !path_obj.is_file() {
        eprintln!("FAIL: {} path '{}' is not a regular file.", label, safe_path);
        process::exit(1);
    }
    if let Ok(meta) = fs::metadata(&safe_path) {
        if meta.len() > MAX_CLI_FILE_BYTES {
            eprintln!("FAIL: {} file '{}' exceeds 50 MiB limit.", label, safe_path);
            process::exit(1);
        }
    }
    match fs::read_to_string(&safe_path) {
        Ok(content) => content,
        Err(e) => {
            eprintln!("FAIL: Could not read {} file '{}': {}", label, safe_path, e);
            process::exit(1);
        }
    }
}

const MAX_CLI_FILE_BYTES: u64 = 50 * 1024 * 1024;

struct CliTempDirGuard(std::path::PathBuf);

impl Drop for CliTempDirGuard {
    fn drop(&mut self) {
        GitRepositoryFetcher::cleanup_temp_dir(&self.0);
    }
}

fn wildcard_glob_match(pattern: &str, text: &str) -> bool {
    let p_bytes = pattern.trim().as_bytes();
    let t_bytes = text.as_bytes();
    let (_m, n) = (p_bytes.len(), t_bytes.len());
    let mut dp = vec![false; n + 1];
    dp[0] = true;
    for &pc in p_bytes {
        if pc == b'*' {
            for j in 1..=n {
                dp[j] = dp[j] || dp[j - 1];
            }
        } else {
            let mut next = vec![false; n + 1];
            for j in 1..=n {
                if dp[j - 1] && (pc == b'?' || pc == t_bytes[j - 1]) {
                    next[j] = true;
                }
            }
            dp = next;
        }
    }
    dp[n]
}

fn cli_file_ignored(pattern: &str, file_path: &str) -> bool {
    let norm_pat = pattern.trim().replace('\\', "/");
    let norm_path = file_path.replace('\\', "/");
    if norm_pat.is_empty() {
        return false;
    }
    if norm_pat.contains('*') || norm_pat.contains('?') {
        wildcard_glob_match(&norm_pat, &norm_path)
            || (!norm_pat.contains('/')
                && norm_path.split('/').any(|seg| wildcard_glob_match(&norm_pat, seg)))
    } else {
        let trimmed = norm_pat.trim_end_matches('/');
        norm_path == trimmed
            || norm_path.starts_with(&format!("{}/", trimmed))
            || norm_path.ends_with(&format!("/{}", trimmed))
            || norm_path.contains(&format!("/{}/", trimmed))
    }
}

fn read_validated_bytes(raw_path: &str, label: &str) -> Vec<u8> {
    let safe_path = match pqcanary_core::api::validate_existing_local_path(raw_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FAIL: {} path '{}' rejected: {}", label, raw_path, e.description);
            process::exit(1);
        }
    };
    match fs::metadata(&safe_path) {
        Ok(meta) if meta.len() > MAX_CLI_FILE_BYTES => {
            eprintln!("FAIL: {} file '{}' exceeds 50 MiB safety limit.", label, safe_path);
            process::exit(1);
        }
        Err(e) => {
            eprintln!("FAIL: Could not stat {} file '{}': {}", label, safe_path, e);
            process::exit(1);
        }
        Ok(_) => {}
    }
    match fs::read(&safe_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("FAIL: Could not read {} file '{}': {}", label, safe_path, e);
            process::exit(1);
        }
    }
}

fn read_validated_dir_or_file_entries(raw_path: &str, label: &str, allowed_exts: &[&str]) -> Vec<(String, String)> {
    let safe_path = match pqcanary_core::api::validate_existing_local_path(raw_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FAIL: {} path '{}' rejected: {}", label, raw_path, e.description);
            process::exit(1);
        }
    };
    let p = Path::new(&safe_path);
    if p.is_file() {
        let meta = match fs::metadata(p) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("FAIL: Could not stat {} file '{}': {}", label, safe_path, e);
                process::exit(1);
            }
        };
        if meta.len() > MAX_CLI_FILE_BYTES {
            eprintln!("FAIL: {} file '{}' exceeds 50 MiB limit.", label, safe_path);
            process::exit(1);
        }
        return match fs::read_to_string(p) {
            Ok(c) => vec![(safe_path, c)],
            Err(e) => {
                eprintln!("FAIL: Could not read {} file '{}': {}", label, safe_path, e);
                process::exit(1);
            }
        };
    }
    if p.is_dir() {
        let mut entries_out = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut stack = vec![p.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("FAIL: Could not read {} directory '{}': {}", label, dir.display(), e);
                    process::exit(1);
                }
            };
            for entry in entries.flatten() {
                let ep = entry.path();
                if ep.is_dir() {
                    if let Some(name) = ep.file_name().and_then(|s| s.to_str()) {
                        if matches!(name, ".git" | "node_modules" | "target" | ".vinxi" | ".output") {
                            continue;
                        }
                    }
                    stack.push(ep);
                } else if ep.is_file() {
                    let ext = ep.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
                    if allowed_exts.is_empty() || allowed_exts.iter().any(|&a| a == ext) {
                        if let Ok(meta) = fs::metadata(&ep) {
                            if meta.len() > MAX_CLI_FILE_BYTES || total_bytes.saturating_add(meta.len()) > MAX_CLI_FILE_BYTES {
                                continue;
                            }
                            if let Ok(c) = fs::read_to_string(&ep) {
                                total_bytes += meta.len();
                                entries_out.push((ep.to_string_lossy().to_string(), c));
                            }
                        }
                    }
                }
            }
        }
        if entries_out.is_empty() {
            eprintln!("FAIL: {} directory '{}' contains no readable files matching extensions {:?}.", label, safe_path, allowed_exts);
            process::exit(1);
        }
        return entries_out;
    }
    eprintln!("FAIL: {} path '{}' is neither a readable file nor directory.", label, safe_path);
    process::exit(1);
}

fn read_validated_dir_or_file_text(raw_path: &str, label: &str, allowed_exts: &[&str]) -> String {
    let entries = read_validated_dir_or_file_entries(raw_path, label, allowed_exts);
    let mut aggregated = String::new();
    for (_, content) in entries {
        aggregated.push_str(&content);
        aggregated.push('\n');
    }
    aggregated
}

fn write_validated_output(out_path: &str, bytes: &[u8], label: &str) -> String {
    let safe_out = match pqcanary_core::api::validate_local_path(out_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("FAIL: {} output path '{}' rejected: {}", label, out_path, e.description);
            process::exit(2);
        }
    };
    if let Err(e) = fs::write(&safe_out, bytes) {
        eprintln!("FAIL: Could not write {} to '{}': {}", label, safe_out, e);
        process::exit(2);
    }
    safe_out
}

fn is_valid_fail_on(val: &str) -> bool {
    matches!(
        val.trim().to_lowercase().as_str(),
        "" | "none" | "new" | "findings" | "info" | "low" | "medium" | "high" | "critical"
    )
}

fn decode_strict_hex(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    let no_prefix = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let cleaned: String = no_prefix.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Err("Hex payload is empty.".to_string());
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err(format!("Hex payload has odd character count ({}).", cleaned.len()));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for i in (0..cleaned.len()).step_by(2) {
        let byte_str = &cleaned[i..i + 2];
        let b = u8::from_str_radix(byte_str, 16)
            .map_err(|_| format!("Invalid hex byte '{}' at offset {}.", byte_str, i))?;
        out.push(b);
    }
    Ok(out)
}

fn severity_rank(s: &str) -> u8 {
    match s.to_uppercase().as_str() {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

fn print_banner() {
    eprintln!("╔════════════════════════════════════════════════════════════╗");
    eprintln!("║    PQCanary Post-Quantum Cryptographic Platform v{:<10}║", env!("CARGO_PKG_VERSION"));
    eprintln!("║    github.com/Iqumnov/PQCanary                             ║");
    eprintln!("╚════════════════════════════════════════════════════════════╝");
}

fn severity_icon(severity: &str) -> &'static str {
    match severity.to_uppercase().as_str() {
        "CRITICAL" => "CRITICAL",
        "HIGH"     => "HIGH",
        "MEDIUM"   => "MEDIUM",
        "LOW"      => "LOW",
        _          => "INFO",
    }
}

fn write_stdout_bytes(bytes: &[u8]) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_all(bytes) {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            process::exit(0);
        }
        eprintln!("FAIL: stdout write error: {}", e);
        process::exit(1);
    }
}

macro_rules! println {
    () => {
        write_stdout_bytes(b"\n");
    };
    ($($arg:tt)*) => {{
        let mut s = format!($($arg)*);
        s.push('\n');
        write_stdout_bytes(s.as_bytes());
    }};
}

macro_rules! print {
    ($($arg:tt)*) => {{
        let s = format!($($arg)*);
        write_stdout_bytes(s.as_bytes());
    }};
}

// ─── Main Entry Point ─────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan(args) => {
            let ScanArgs {
                path,
                output,
                format,
                severity,
                baseline,
                fail_on_new,
                fail_on,
                fail_on_findings,
                ignore,
                ignore_category,
                config,
                progress,
                sync,
            } = *args;
            print_banner();

            // 1. Configuration Resolution (Config File + CLI Flags)
            let target_trimmed = path.trim();
            let target_path = Path::new(target_trimmed);
            let mut file_config = if let Some(cfg_path) = config.as_deref() {
                match PqCanaryConfig::load_from_file(Path::new(cfg_path)) {
                    Ok(cfg) => Some(cfg),
                    Err(e) => {
                        eprintln!("FAIL: Could not load config file '{}': {}", cfg_path, e);
                        process::exit(2);
                    }
                }
            } else if target_path.is_file() {
                PqCanaryConfig::discover(target_path.parent().unwrap_or_else(|| Path::new("."))).map(|(c, _)| c)
            } else if target_path.exists() {
                PqCanaryConfig::discover(target_path).map(|(c, _)| c)
            } else {
                PqCanaryConfig::discover(Path::new(".")).map(|(c, _)| c)
            };

            let cli_format = format;
            let cli_fail_on = fail_on;
            let cli_severity = severity;
            let cli_baseline = baseline;
            let cli_output = output;

            eprintln!("Target: {}", path);
            eprintln!();

            // 2. Scan Execution (retain validated local root so custom_rules apply to local files, dirs & cloned repos)
            let target = path.trim();
            let local_exists = Path::new(target).exists();
            let is_remote_domain = !local_exists && pqcanary_core::api::is_likely_web_url_or_domain(target);
            let mut custom_rule_root: Option<String> = None;
            let mut cloned_temp_dir: Option<std::path::PathBuf> = None;
            let mut _temp_guard: Option<CliTempDirGuard> = None;
            let mut all_findings = if GitRepositoryFetcher::is_git_repository_url(target) {
                eprintln!("Cloning remote Git repository for AST analysis...");
                let fetcher = GitRepositoryFetcher::new();
                match fetcher.fetch_repository(target).await {
                    Ok(temp_dir) => {
                        let temp_str = temp_dir.to_string_lossy().to_string();
                        custom_rule_root = Some(temp_str.clone());
                        cloned_temp_dir = Some(temp_dir.clone());
                        _temp_guard = Some(CliTempDirGuard(temp_dir.clone()));
                        if config.is_none() && file_config.is_none() {
                            file_config = PqCanaryConfig::discover(&temp_dir).map(|(c, _)| c);
                        }
                        // SECURITY: Never auto-load untrusted `.pqcanary.yaml` from cloned remote repositories
                        // (prevents arbitrary local file overwrite via `output:`, baseline read oracle, and CI gate bypass).
                        let orchestrator = MasterOrchestrator::new(&temp_str);
                        orchestrator.execute_full_scan()
                    }
                    Err(e) => {
                        eprintln!("FAIL: Git fetch error: {}", e);
                        process::exit(1);
                    }
                }
            } else if is_remote_domain {
                eprintln!("Auditing remote web endpoint TLS & headers...");
                pqcanary_core::api::audit_remote_url(target).await
            } else {
                let safe_target = match pqcanary_core::api::validate_existing_local_path(target) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("FAIL: Target path error: {}", e.description);
                        process::exit(1);
                    }
                };
                custom_rule_root = Some(safe_target.clone());
                let orchestrator = MasterOrchestrator::new(&safe_target);
                if progress {
                    let pb = Arc::new(ProgressBar::new_spinner());
                    pb.set_style(ProgressStyle::default_spinner()
                        .template("{spinner:.green} [{elapsed_precise}] {msg}")
                        .unwrap_or_else(|_| ProgressStyle::default_spinner()));
                    pb.enable_steady_tick(std::time::Duration::from_millis(80));

                    let pb_clone = pb.clone();
                    let cb = move |curr: usize, total: usize, file: &str| {
                        pb_clone.set_message(format!("Scanning ({}/{}) {}", curr, total, file));
                    };
                    let findings = orchestrator.execute_full_scan_with_progress(Some(&cb));
                    pb.finish_with_message("Scan complete.");
                    findings
                } else {
                    orchestrator.execute_full_scan()
                }
            };

            // Finalize effective config values (supports repo-local config discovered in cloned repo)
            let effective_severity = cli_severity
                .or_else(|| file_config.as_ref().and_then(|c| c.severity.clone()))
                .unwrap_or_else(|| "LOW".to_string());
            let sev_upper = effective_severity.trim().to_uppercase();
            if !matches!(sev_upper.as_str(), "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO") {
                eprintln!("FAIL: Invalid --severity '{}'. Expected CRITICAL, HIGH, MEDIUM, LOW, or INFO.", effective_severity);
                process::exit(2);
            }
            let effective_format = cli_format
                .as_deref()
                .or_else(|| file_config.as_ref().and_then(|c| c.format.as_deref()))
                .unwrap_or("text")
                .to_lowercase();
            let effective_baseline = cli_baseline
                .or_else(|| file_config.as_ref().and_then(|c| c.baseline.clone()));
            let effective_fail_on = cli_fail_on
                .clone()
                .or_else(|| if fail_on_findings { Some("findings".to_string()) } else { None })
                .or_else(|| file_config.as_ref().and_then(|c| c.fail_on.clone()));
            if let Some(ref raw_fail) = effective_fail_on {
                if !is_valid_fail_on(raw_fail) {
                    eprintln!(
                        "FAIL: Invalid --fail-on value '{}'. Valid values: none, new, findings, info, low, medium, high, critical.",
                        raw_fail
                    );
                    process::exit(2);
                }
            }
            eprintln!("Min Severity: {}", effective_severity);
            if let Some(ref b) = effective_baseline {
                eprintln!("Baseline: {}", b);
            }

            // 2.5 Evaluate custom rules from configuration if present
            if let Some(ref cfg) = file_config {
                if !cfg.custom_rules.is_empty() {
                    if let Some(ref scan_root) = custom_rule_root {
                        let root_p = Path::new(scan_root);
                        let files = if root_p.is_file() {
                            vec![root_p.to_path_buf()]
                        } else {
                            let walker = pqcanary_core::scanner::walker::MonorepoWalker::new(scan_root);
                            walker.collect_files()
                        };
                        let mut compiled_custom = Vec::new();
                        for rule in &cfg.custom_rules {
                            match regex::Regex::new(&rule.regex) {
                                Ok(re) => compiled_custom.push((rule, re)),
                                Err(e) => eprintln!("WARN: Ignoring invalid custom rule regex for '{}': {}", rule.id, e),
                            }
                        }
                        for file_p in files {
                            if let Ok(content) = fs::read_to_string(&file_p) {
                                let lines: Vec<&str> = content.lines().collect();
                                let path_str = file_p.to_string_lossy().to_string();
                                for (rule, re) in &compiled_custom {
                                    for (line_idx, line) in lines.iter().enumerate() {
                                        let line_num = (line_idx + 1) as u32;
                                        let cat = rule.category.clone().unwrap_or_else(|| "Custom Enterprise Policy".to_string());
                                        if re.is_match(line)
                                            && !pqcanary_core::scanner::patterns::SuppressionEngine::is_suppressed(&lines, line_num, &rule.id, &cat)
                                        {
                                            let desc = rule.description.clone().unwrap_or_else(|| rule.name.clone());
                                            let sev = rule.severity.as_deref().unwrap_or("MEDIUM");
                                            let rem = rule.remediation.clone().unwrap_or_else(|| format!("Audit custom rule match: {}", rule.name));
                                            let fp = pqcanary_core::scanner::patterns::compute_finding_fingerprint(&path_str, &rule.id, line);
                                            all_findings.push(pqcanary_core::scanner::orchestrator::ComprehensiveFinding {
                                                file_path: path_str.clone(),
                                                vulnerability_class: cat,
                                                description: desc,
                                                severity: sev.to_string(),
                                                line_number: line_num,
                                                remediation: rem,
                                                rule_id: Some(rule.id.clone()),
                                                quantum_risk: Some("UNKNOWN".to_string()),
                                                confidence: Some("HIGH".to_string()),
                                                snippet: Some(line.trim().to_string()),
                                                column_number: Some(1),
                                                fingerprint: Some(fp),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(ref temp_dir) = cloned_temp_dir {
                for f in &mut all_findings {
                    if let Ok(rel) = Path::new(&f.file_path).strip_prefix(temp_dir) {
                        f.file_path = rel.to_string_lossy().to_string();
                    }
                }
            }
            drop(_temp_guard);

            // 3. Filter by severity and ignores (CLI flags + Config file)
            let min_rank = severity_rank(&effective_severity);
            let mut ignored_ids: Vec<String> = ignore.unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(ref cfg) = file_config {
                ignored_ids.extend(cfg.ignore.patterns.clone());
            }

            let mut ignored_cats: Vec<String> = ignore_category.unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(ref cfg) = file_config {
                ignored_cats.extend(cfg.ignore.categories.iter().map(|c| c.to_lowercase()));
            }

            let ignored_files: Vec<String> = file_config.as_ref()
                .map(|c| c.ignore.files.clone())
                .unwrap_or_default();

            let filtered: Vec<_> = all_findings.into_iter()
                .filter(|f| severity_rank(&f.severity) >= min_rank)
                .filter(|f| {
                    if let Some(ref rid) = f.rule_id {
                        if ignored_ids.iter().any(|ig| wildcard_glob_match(ig, rid)) {
                            return false;
                        }
                    }
                    if ignored_cats.iter().any(|cat| f.vulnerability_class.to_lowercase().contains(cat)) {
                        return false;
                    }
                    if !ignored_files.is_empty() && ignored_files.iter().any(|pat| cli_file_ignored(pat, &f.file_path)) {
                        return false;
                    }
                    true
                })
                .collect();

            // 4. Baseline Comparison
            let baseline_report = if let Some(ref base_path) = effective_baseline {
                let safe_base_path = match pqcanary_core::api::validate_local_path(base_path) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("FAIL: Baseline path rejected: {}", e.description);
                        process::exit(1);
                    }
                };
                match BaselineEngine::load_baseline(&safe_base_path) {
                    Ok(base_findings) => {
                        let rep = BaselineEngine::compare(&filtered, &base_findings);
                        eprintln!("{}", BaselineEngine::format_terminal_summary(&rep));
                        Some(rep)
                    }
                    Err(e) => {
                        eprintln!("WARN: Could not load baseline '{}': {}. Evaluating all findings.", safe_base_path, e);
                        None
                    }
                }
            } else {
                None
            };

            let resolved_output = cli_output.or_else(|| file_config.as_ref().and_then(|c| c.output.clone()));
            let output = if let Some(ref out_path) = resolved_output {
                match pqcanary_core::api::validate_local_path(out_path) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        eprintln!("FAIL: Output path rejected (Path Traversal defense): {}", e.description);
                        process::exit(1);
                    }
                }
            } else {
                None
            };

            // 5. Output Formatting
            match effective_format.as_str() {
                "sarif" => {
                    let sarif = SarifGenerator::generate_sarif(&filtered, Some(target));
                    let json = SarifGenerator::to_json(&sarif);
                    if let Some(ref out_path) = output {
                        if let Err(e) = fs::write(out_path, &json) {
                            eprintln!("FAIL: Error writing SARIF to '{}': {}", out_path, e);
                            process::exit(1);
                        }
                        eprintln!("SARIF 2.1.0 written to {}", out_path);
                    } else {
                        println!("{}", json);
                    }
                }
                "json" => {
                    let json = serde_json::to_string_pretty(&filtered).unwrap_or_else(|_| "[]".to_string());
                    if let Some(ref out_path) = output {
                        if let Err(e) = fs::write(out_path, &json) {
                            eprintln!("FAIL: Error writing JSON to '{}': {}", out_path, e);
                            process::exit(1);
                        }
                        eprintln!("JSON findings written to {}", out_path);
                    } else {
                        println!("{}", json);
                    }
                }
                "cbom" => {
                    let cbom = CbomGenerator::generate_cbom(&filtered, target);
                    let json = CbomGenerator::to_json(&cbom);
                    if let Some(ref out_path) = output {
                        if let Err(e) = fs::write(out_path, &json) {
                            eprintln!("FAIL: Error writing CBOM to '{}': {}", out_path, e);
                            process::exit(1);
                        }
                        eprintln!("CycloneDX 1.7 CBOM written to {}", out_path);
                    } else {
                        println!("{}", json);
                    }
                }
                "html" => {
                    let html = HtmlReporter::generate(&filtered, target);
                    if let Some(ref out_path) = output {
                        if let Err(e) = fs::write(out_path, &html) {
                            eprintln!("FAIL: Error writing HTML to '{}': {}", out_path, e);
                            process::exit(1);
                        }
                        eprintln!("Interactive HTML report written to {}", out_path);
                    } else {
                        println!("{}", html);
                    }
                }
                "markdown" | "md" => {
                    let md = MarkdownReporter::generate(&filtered, target);
                    if let Some(ref out_path) = output {
                        if let Err(e) = fs::write(out_path, &md) {
                            eprintln!("FAIL: Error writing Markdown to '{}': {}", out_path, e);
                            process::exit(1);
                        }
                        eprintln!("Note: Markdown report written to {}", out_path);
                    } else {
                        println!("{}", md);
                    }
                }
                "csv" => {
                    let csv = CsvReporter::generate(&filtered);
                    if let Some(ref out_path) = output {
                        if let Err(e) = fs::write(out_path, &csv) {
                            eprintln!("FAIL: Error writing CSV to '{}': {}", out_path, e);
                            process::exit(1);
                        }
                        eprintln!("CSV export written to {}", out_path);
                    } else {
                        println!("{}", csv);
                    }
                }
                _ => {
                    // Terminal Text Mode
                    let mut text_buf = String::new();
                    if filtered.is_empty() {
                        text_buf.push_str(&format!("OK: No findings above severity {} detected.\n", effective_severity));
                    } else {
                        text_buf.push_str(&format!("WARN: {} finding(s) detected:\n\n", filtered.len()));
                        for (i, finding) in filtered.iter().enumerate() {
                            let rule_str = finding.rule_id.as_deref().unwrap_or("PQC-FINDING");
                            text_buf.push_str(&format!(
                                "{:>3}. {} ({}) {}\n",
                                i + 1,
                                severity_icon(&finding.severity),
                                rule_str,
                                finding.vulnerability_class
                            ));
                            text_buf.push_str(&format!("      File: {}:{}\n", finding.file_path, finding.line_number));
                            text_buf.push_str(&format!("      Note: {}\n", finding.description));
                            if let Some(ref snip) = finding.snippet {
                                text_buf.push_str(&format!("      Context:\n{}\n", snip));
                            }
                            text_buf.push_str(&format!("      INFO: Remediation: {}\n\n", finding.remediation));
                        }

                        let qramm = pqcanary_core::scanner::qramm::QrammEngine::calculate_score(&filtered);
                        text_buf.push_str("──────────────────────────────────────────────────────────────────────\n");
                        text_buf.push_str(&format!("QRAMM Post-Quantum Migration Readiness: {:.1}% ({})\n", qramm.readiness_score, qramm.posture_level));
                        text_buf.push_str(&format!(
                            "    Safe: {} | Hybrid: {} | Partial: {} | Vulnerable: {} | Critical: {}\n",
                            qramm.safe_count, qramm.hybrid_count, qramm.partial_count, qramm.vulnerable_count, qramm.critical_count
                        ));
                        text_buf.push_str("──────────────────────────────────────────────────────────────────────\n");
                    }

                    if let Some(ref out_path) = output {
                        let content = if out_path.ends_with(".json") {
                            serde_json::to_string_pretty(&filtered).unwrap_or_else(|_| "[]".to_string())
                        } else {
                            text_buf.clone()
                        };
                        if let Err(e) = fs::write(out_path, &content) {
                            eprintln!("FAIL: Error writing file to '{}': {}", out_path, e);
                            process::exit(1);
                        }
                        eprintln!("Findings written to {}", out_path);
                    } else {
                        print!("{}", text_buf);
                    }
                }
            }

            // Sync findings to PQMesh if requested
            if sync {
                let client = reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(10))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .unwrap_or_else(|_| reqwest::Client::new());
                let payload = serde_json::json!({
                    "node_id": "node-cli-terminal",
                    "medium": "cli",
                    "findings": filtered,
                });
                let explicit_api_url = std::env::var("PQCANARY_API_URL")
                    .ok()
                    .map(|u| u.trim().trim_end_matches('/').to_string())
                    .filter(|u| !u.is_empty());
                let sync_urls: Vec<String> = if let Some(ref configured) = explicit_api_url {
                    vec![format!("{}/mesh/sync", configured)]
                } else {
                    vec![
                        "http://localhost:8080/mesh/sync".to_string(),
                        "http://localhost:3000/mesh/sync".to_string(),
                    ]
                };
                let api_token = std::env::var("PQCANARY_API_TOKEN")
                    .ok()
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty());
                let mut synced = false;
                for url in &sync_urls {
                    let mut req_builder = client.post(url).json(&payload);
                    if let Some(ref tok) = api_token {
                        req_builder = req_builder.bearer_auth(tok);
                    }
                    if let Ok(res) = req_builder.send().await {
                        if res.status().is_success() {
                            eprintln!("Synced {} finding(s) with active PQMesh node at {}", filtered.len(), url);
                            synced = true;
                            break;
                        }
                    }
                }
                if !synced {
                    pqcanary_core::scanner::mesh::FleetMeshBus::ingest_findings(
                        "node-cli-terminal",
                        pqcanary_core::scanner::mesh::OperationalMedium::Cli,
                        filtered.clone(),
                    ).await;
                    eprintln!("Synced {} finding(s) into local PQMesh in-process bus.", filtered.len());
                }
            }

            // 6. CI Exit Code Determination
            let fail_condition = effective_fail_on.as_deref().unwrap_or("").trim().to_lowercase();
            if fail_on_new || fail_condition == "new" {
                match baseline_report {
                    Some(ref rep) => {
                        if rep.new_count > 0 {
                            eprintln!("ALERT: CI GATE FAILED: {} new regression finding(s) introduced.", rep.new_count);
                            process::exit(1);
                        }
                        if fail_on_new && cli_fail_on.is_none() {
                            // Explicit --fail-on-new gate passed with 0 new regressions
                            return;
                        }
                    }
                    None => {
                        eprintln!("FAIL: --fail-on new / --fail-on-new requires a readable --baseline <FILE>.");
                        process::exit(2);
                    }
                }
            }

            match fail_condition.as_str() {
                "none" | "new" => {}
                "critical" => {
                    if filtered.iter().any(|f| severity_rank(&f.severity) >= severity_rank("CRITICAL")) {
                        eprintln!("ALERT: CI GATE FAILED: CRITICAL finding(s) detected.");
                        process::exit(1);
                    }
                }
                "high" => {
                    if filtered.iter().any(|f| severity_rank(&f.severity) >= severity_rank("HIGH")) {
                        eprintln!("ALERT: CI GATE FAILED: HIGH or CRITICAL finding(s) detected.");
                        process::exit(1);
                    }
                }
                "medium" => {
                    if filtered.iter().any(|f| severity_rank(&f.severity) >= severity_rank("MEDIUM")) {
                        eprintln!("ALERT: CI GATE FAILED: MEDIUM, HIGH, or CRITICAL finding(s) detected.");
                        process::exit(1);
                    }
                }
                "low" => {
                    if filtered.iter().any(|f| severity_rank(&f.severity) >= severity_rank("LOW")) {
                        eprintln!("ALERT: CI GATE FAILED: finding(s) with severity >= LOW detected.");
                        process::exit(1);
                    }
                }
                "findings" | "info" => {
                    if !filtered.is_empty() {
                        eprintln!("ALERT: CI GATE FAILED: findings detected with --fail-on {}.", fail_condition);
                        process::exit(1);
                    }
                }
                _ => {
                    if fail_on_findings && !filtered.is_empty() {
                        eprintln!("ALERT: CI GATE FAILED: findings detected with --fail-on-findings.");
                        process::exit(1);
                    }
                }
            }
        }

        Commands::Sarif { path, output } => {
            print_banner();
            let target = path.trim();
            let findings = if GitRepositoryFetcher::is_git_repository_url(target) {
                eprintln!("Cloning remote Git repository for SARIF analysis...");
                let fetcher = GitRepositoryFetcher::new();
                match fetcher.fetch_repository(target).await {
                    Ok(temp_dir) => {
                        let _sarif_guard = CliTempDirGuard(temp_dir.clone());
                        let temp_str = temp_dir.to_string_lossy().to_string();
                        let mut f = MasterOrchestrator::new(&temp_str).execute_full_scan();
                        for item in &mut f {
                            if let Ok(rel) = std::path::Path::new(&item.file_path).strip_prefix(&temp_dir) {
                                item.file_path = rel.to_string_lossy().to_string();
                            }
                        }
                        GitRepositoryFetcher::cleanup_temp_dir(&temp_dir);
                        f
                    }
                    Err(e) => {
                        eprintln!("FAIL: Git fetch error: {}", e);
                        process::exit(1);
                    }
                }
            } else if !Path::new(target).exists() && pqcanary_core::api::is_likely_web_url_or_domain(target) {
                eprintln!("Auditing remote web endpoint TLS & headers...");
                pqcanary_core::api::audit_remote_url(target).await
            } else {
                let safe_path = match pqcanary_core::api::validate_existing_local_path(target) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("FAIL: Target path error: {}", e.description);
                        process::exit(1);
                    }
                };
                MasterOrchestrator::new(&safe_path).execute_full_scan()
            };
            let sarif = SarifGenerator::generate_sarif(&findings, Some(target));
            let json = SarifGenerator::to_json(&sarif);

            if let Some(out_path) = output {
                let safe_out = match pqcanary_core::api::validate_local_path(&out_path) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("FAIL: Output path rejected (Path Traversal defense): {}", e.description);
                        process::exit(1);
                    }
                };
                if let Err(e) = fs::write(&safe_out, &json) {
                    eprintln!("FAIL: Error writing SARIF to '{}': {}", safe_out, e);
                    process::exit(1);
                }
                eprintln!("SARIF 2.1.0 written to: {}", safe_out);
            } else {
                println!("{}", json);
            }
        }

        Commands::Patch { file_path, dry_run } => {
            print_banner();
            let safe_file = match pqcanary_core::api::validate_local_path(&file_path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: File path rejected: {}", e.description);
                    process::exit(1);
                }
            };
            let source = fs::read_to_string(&safe_file)
                .unwrap_or_else(|e| { eprintln!("Error reading file: {}", e); process::exit(2); });

            let patcher = SemanticPatcher::new();
            let result = patcher.patch_file(&safe_file, &source);

            if !result.is_changed() {
                println!("OK: No vulnerable patterns found in {}. Already compliant.", file_path);
                return;
            }

            println!("Vulnerabilities detected and fixed:");
            for rule in &result.rules_applied {
                println!("  ▶ {}", rule);
            }
            println!();
            println!("{}", result.unified_diff);

            if !dry_run {
                fs::write(&safe_file, &result.patched_source)
                    .unwrap_or_else(|e| { eprintln!("Error writing file: {}", e); process::exit(2); });
                println!("OK: File patched: {}", safe_file);
            } else {
                println!("(Dry run — file not modified. Remove --dry-run to apply patch.)");
            }
        }

        Commands::Classify { algorithm } => {
            print_banner();
            let prover = HottProver::new();
            let classification = prover.classify_algorithm(&algorithm);
            println!("{}", classification.severity_message());
        }

        Commands::Prove { algorithm, output, verify } => {
            print_banner();
            eprintln!("Generating standalone Lean 4 formal proof for: {}", algorithm);
            let prover = HottProver::new();
            let proof = prover.export_lean_proof(&algorithm);
            let classification = prover.classify_algorithm(&algorithm);
            eprintln!("Classification: {}", classification.severity_message());
            eprintln!();

            if verify {
                match HottProver::verify_lean_proof_with_kernel(&proof) {
                    Ok(ver) => eprintln!("OK: Lean 4 kernel machine-verified proof with 0 errors ({})", ver),
                    Err(e) => {
                        eprintln!("FAIL: Lean 4 kernel verification failed: {}", e);
                        process::exit(1);
                    }
                }
            }

            if let Some(out_path) = output {
                let safe_out = match pqcanary_core::api::validate_local_path(&out_path) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("FAIL: Output path rejected (Path Traversal defense): {}", e.description);
                        process::exit(1);
                    }
                };
                fs::write(&safe_out, &proof)
                    .unwrap_or_else(|e| { eprintln!("Error writing proof: {}", e); process::exit(2); });
                eprintln!("OK: Lean 4 proof written to: {}", safe_out);
            } else {
                println!("{}", proof);
            }
        }

        #[cfg(feature = "experimental-models")]
        Commands::Thermo { gates, erased } => {
            print_banner();
            let analyzer = ThermodynamicsAnalyzer::at_room_temperature();
            let report = analyzer.simulate_landauer_limit(gates, erased);

            println!("Thermodynamic Security Profile (Landauer's Limit)");
            println!("═══════════════════════════════════════════════════════════");
            println!("Temperature:             {:>10.1} K ({:.1} °C)", 
                report.temperature_kelvin, report.temperature_kelvin - 273.15);
            println!("Landauer limit / bit:    {:>10.3e} J/bit", report.landauer_limit_joules);
            println!("Total gates:             {:>10}", gates);
            println!("Irreversible ops:        {:>10} ({:.1}%)", erased, report.irreversible_fraction * 100.0);
            println!("Total heat dissipation:  {:>10.3e} J  ({:.4} fJ)", 
                report.total_dissipation_joules, report.total_dissipation_femtojoules);
            println!();
            if report.thermal_side_channel_risk {
                println!("CRITICAL: THERMAL SCA RISK: Heat exceeds 1 fJ threshold.");
            } else {
                println!("OK: No thermal side-channel risk: dissipation below 1 fJ threshold.");
            }
        }

        Commands::Sandbox => {
            print_banner();
            eprintln!("Running formal WebAssembly linear memory sandbox...");
            let orchestrator = MasterOrchestrator::new(".");
            println!("{}", orchestrator.run_memory_sandbox_test());
        }

        Commands::Cbom { path, format, output } => {
            print_banner();
            let target = path.trim();
            let is_remote_url = !std::path::Path::new(target).exists() && pqcanary_core::api::is_likely_web_url_or_domain(target);
            let safe_path = if GitRepositoryFetcher::is_git_repository_url(target) || is_remote_url {
                target.to_string()
            } else {
                match pqcanary_core::api::validate_existing_local_path(target) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("FAIL: Target path error: {}", e.description);
                        process::exit(1);
                    }
                }
            };
            eprintln!("Generating CycloneDX 1.7 CBOM for: {}", safe_path);
            let findings = if GitRepositoryFetcher::is_git_repository_url(&safe_path) {
                let fetcher = GitRepositoryFetcher::new();
                match fetcher.fetch_repository(&safe_path).await {
                    Ok(temp_dir) => {
                        let _guard = CliTempDirGuard(temp_dir.clone());
                        let temp_str = temp_dir.to_string_lossy().to_string();
                        let mut f = MasterOrchestrator::new(&temp_str).execute_full_scan();
                        for item in &mut f {
                            if let Ok(rel) = Path::new(&item.file_path).strip_prefix(&temp_dir) {
                                item.file_path = rel.to_string_lossy().to_string();
                            }
                        }
                        f
                    }
                    Err(e) => {
                        eprintln!("FAIL: Git fetch error: {}", e);
                        process::exit(1);
                    }
                }
            } else if is_remote_url {
                pqcanary_core::api::audit_remote_url(&safe_path).await
            } else {
                MasterOrchestrator::new(&safe_path).execute_full_scan()
            };
            let cbom_doc = CbomGenerator::generate_cbom(&findings, &safe_path);
            let cbom_output = if format.to_lowercase() == "markdown" || format.to_lowercase() == "md" {
                CbomGenerator::to_markdown_table(&cbom_doc)
            } else {
                CbomGenerator::to_json(&cbom_doc)
            };

            if let Some(out_file) = output {
                let safe_out = match pqcanary_core::api::validate_local_path(&out_file) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("FAIL: Output path rejected (Path Traversal defense): {}", e.description);
                        process::exit(1);
                    }
                };
                fs::write(&safe_out, &cbom_output)
                    .unwrap_or_else(|e| { eprintln!("Error: {}", e); process::exit(2); });
                eprintln!("OK: CBOM saved to: {}", safe_out);
            } else {
                println!("{}", cbom_output);
            }
        }

        Commands::Diff { base, target, fail_on_downgrade, format, output } => {
            print_banner();
            let is_cbom_doc = |content: &str| -> bool {
                serde_json::from_str::<serde_json::Value>(content)
                    .ok()
                    .and_then(|v| v.get("bomFormat").and_then(|b| b.as_str()).map(|s| s == "CycloneDX"))
                    .unwrap_or(false)
            };
            let is_baseline_doc = |content: &str| -> bool {
                match serde_json::from_str::<serde_json::Value>(content) {
                    Ok(serde_json::Value::Array(_)) => true,
                    Ok(serde_json::Value::Object(map)) => {
                        map.contains_key("runs")
                            || map.get("$schema").and_then(|s| s.as_str()).is_some_and(|s| s.contains("sarif"))
                            || map.contains_key("findings")
                    }
                    _ => false,
                }
            };
            let base_trimmed = base.trim();
            let target_trimmed = target.trim();
            let base_is_local = Path::new(base_trimmed).exists()
                || (!GitRepositoryFetcher::is_git_repository_url(base_trimmed)
                    && !pqcanary_core::api::is_likely_web_url_or_domain(base_trimmed));
            let target_is_local = Path::new(target_trimmed).exists()
                || (!GitRepositoryFetcher::is_git_repository_url(target_trimmed)
                    && !pqcanary_core::api::is_likely_web_url_or_domain(target_trimmed));

            let safe_base_opt = if base_is_local {
                match pqcanary_core::api::validate_existing_local_path(base_trimmed) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        eprintln!("FAIL: Base path error: {}", e.description);
                        process::exit(1);
                    }
                }
            } else {
                None
            };
            let safe_target_opt = if target_is_local {
                match pqcanary_core::api::validate_existing_local_path(target_trimmed) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        eprintln!("FAIL: Target path error: {}", e.description);
                        process::exit(1);
                    }
                }
            } else {
                None
            };

            let display_base = safe_base_opt.as_deref().unwrap_or(base_trimmed).to_string();
            let display_target = safe_target_opt.as_deref().unwrap_or(target_trimmed).to_string();
            eprintln!("Cryptographic Differential Analysis");
            eprintln!("   Base:   {}", display_base);
            eprintln!("   Target: {}", display_target);
            eprintln!();

            // Check if both inputs are CycloneDX 1.7/1.6 CBOM JSON files
            if let (Some(sb), Some(st)) = (&safe_base_opt, &safe_target_opt) {
                if Path::new(sb).is_file() && Path::new(st).is_file() {
                    let sb_ok = fs::metadata(sb).map(|m| m.len() <= MAX_CLI_FILE_BYTES).unwrap_or(false);
                    let st_ok = fs::metadata(st).map(|m| m.len() <= MAX_CLI_FILE_BYTES).unwrap_or(false);
                    if sb_ok && st_ok {
                        if let (Ok(base_str), Ok(target_str)) = (fs::read_to_string(sb), fs::read_to_string(st)) {
                            if is_cbom_doc(&base_str) && is_cbom_doc(&target_str) {
                                match CbomDiffEngine::diff_json_strings(&base_str, &target_str) {
                                    Ok(cbom_report) => {
                                        let out_str = match format.to_lowercase().as_str() {
                                            "json" => serde_json::to_string_pretty(&cbom_report).unwrap_or_default(),
                                            _ => CbomDiffEngine::format_markdown(&cbom_report),
                                        };
                                        if let Some(out_path) = output {
                                            let saved = write_validated_output(&out_path, out_str.as_bytes(), "CBOM drift report");
                                            println!("CBOM semantic drift report saved to '{}'.", saved);
                                        } else {
                                            println!("{}", out_str);
                                        }
                                        if (fail_on_downgrade || cbom_report.status == "REGRESSION_CRITICAL") && cbom_report.downgraded_count > 0 {
                                            eprintln!("FAIL: Quality gate tripped: {} quantum downgrade regression(s) detected.", cbom_report.downgraded_count);
                                            process::exit(1);
                                        }
                                        return;
                                    }
                                    Err(e) => eprintln!("WARN: Failed to parse as CBOM, falling back to AST diff: {}", e),
                                }
                            }
                        }
                    }
                }
            }

            let resolve_diff_side = |raw: &str, safe_opt: Option<&str>, label: &str| {
                let raw_owned = raw.to_string();
                let safe_owned = safe_opt.map(str::to_string);
                let label_owned = label.to_string();
                async move {
                    if GitRepositoryFetcher::is_git_repository_url(&raw_owned) {
                        let fetcher = GitRepositoryFetcher::new();
                        match fetcher.fetch_repository(&raw_owned).await {
                            Ok(temp_dir) => {
                                let _guard = CliTempDirGuard(temp_dir.clone());
                                let temp_str = temp_dir.to_string_lossy().to_string();
                                let mut f = tokio::task::spawn_blocking(move || {
                                    MasterOrchestrator::new(&temp_str).execute_full_scan()
                                })
                                .await
                                .unwrap_or_default();
                                for item in &mut f {
                                    if let Ok(rel) = Path::new(&item.file_path).strip_prefix(&temp_dir) {
                                        item.file_path = rel.to_string_lossy().to_string();
                                    }
                                }
                                f
                            }
                            Err(e) => {
                                eprintln!("FAIL: Failed to fetch {} git repository: {}", label_owned, e);
                                process::exit(1);
                            }
                        }
                    } else if let Some(safe) = safe_owned {
                        if Path::new(&safe).is_file() {
                            match BaselineEngine::load_baseline(&safe) {
                                Ok(b) => b,
                                Err(e) => {
                                    let is_bl = fs::metadata(&safe)
                                        .is_ok_and(|m| m.len() <= MAX_CLI_FILE_BYTES)
                                        && fs::read_to_string(&safe).is_ok_and(|c| is_baseline_doc(&c));
                                    if is_bl {
                                        eprintln!("FAIL: Could not parse {} snapshot '{}' as findings/SARIF JSON: {}", label_owned, safe, e);
                                        process::exit(2);
                                    }
                                    MasterOrchestrator::new(&safe).execute_full_scan()
                                }
                            }
                        } else {
                            MasterOrchestrator::new(&safe).execute_full_scan()
                        }
                    } else {
                        pqcanary_core::api::audit_remote_url(&raw_owned).await
                    }
                }
            };

            let base_findings = resolve_diff_side(base_trimmed, safe_base_opt.as_deref(), "base").await;
            let target_findings = resolve_diff_side(target_trimmed, safe_target_opt.as_deref(), "target").await;
            let safe_base = display_base;
            let safe_target = display_target;

            // 3. Compute baseline comparison
            let report = BaselineEngine::compare(&target_findings, &base_findings);

            let out_str = match format.to_lowercase().as_str() {
                "json" => serde_json::to_string_pretty(&report).unwrap_or_default(),
                "markdown" | "md" => {
                    let mut md = String::new();
                    md.push_str("# Cryptographic Differential Security Report\n\n");
                    md.push_str(&format!("- **Base Snapshot (A)**: `{}` ({} findings)\n", safe_base, report.total_baseline));
                    md.push_str(&format!("- **Target Snapshot (B)**: `{}` ({} findings)\n\n", safe_target, report.total_current));
                    md.push_str("| Metric | Count | Status |\n");
                    md.push_str("|---|---|---|\n");
                    md.push_str(&format!("| CRITICAL: New Regressions Introduced | **{}** | {} |\n",
                        report.new_count, if report.new_count > 0 { "FAIL (Gate Blocked)" } else { "PASS" }));
                    md.push_str(&format!("| SAFE: Existing Vulnerabilities Resolved | **{}** | Remediated |\n", report.resolved_count));
                    md.push_str(&format!("| INFO: Unchanged Existing Vulnerabilities | **{}** | Tech-Debt |\n\n", report.existing_count));
                    if !report.new_findings.is_empty() {
                        md.push_str("### CRITICAL: Newly Introduced Regressions\n\n");
                        md.push_str("| Severity | Rule ID | File | Line | Description |\n");
                        md.push_str("|---|---|---|---|---|\n");
                        for f in &report.new_findings {
                            md.push_str(&format!("| {} | `{}` | `{}` | {} | {} |\n",
                                f.severity, f.rule_id.as_deref().unwrap_or("-"), f.file_path, f.line_number, f.description));
                        }
                        md.push('\n');
                    }
                    if !report.resolved_findings.is_empty() {
                        md.push_str("### SAFE: Successfully Resolved Vulnerabilities\n\n");
                        md.push_str("| Severity | Rule ID | File | Line | Description |\n");
                        md.push_str("|---|---|---|---|---|\n");
                        for f in &report.resolved_findings {
                            md.push_str(&format!("| {} | `{}` | `{}` | {} | {} |\n",
                                f.severity, f.rule_id.as_deref().unwrap_or("-"), f.file_path, f.line_number, f.description));
                        }
                    }
                    md
                }
                _ => {
                    let mut text = String::new();
                    text.push_str("╔══════════════════════════════════════════════════════════════════════╗\n");
                    text.push_str("║             PQCanary Cryptographic Differential Analysis             ║\n");
                    text.push_str("╚══════════════════════════════════════════════════════════════════════╝\n\n");
                    text.push_str(&format!("  Base (A):     {} ({} findings)\n", safe_base, report.total_baseline));
                    text.push_str(&format!("  Target (B):   {} ({} findings)\n\n", safe_target, report.total_current));
                    text.push_str(&format!("  CRITICAL: New Regressions:          {}\n", report.new_count));
                    text.push_str(&format!("  SAFE: Resolved Vulnerabilities:   {}\n", report.resolved_count));
                    text.push_str(&format!("  INFO: Existing Unchanged:        {}\n", report.existing_count));
                    text.push_str("  ----------------------------------------------------------------------\n");
                    if report.new_count > 0 {
                        text.push_str("  FAIL: POSTURE DEGRADED: New cryptographic vulnerabilities introduced!\n\n");
                        for f in &report.new_findings {
                            text.push_str(&format!("    CRITICAL: [{}] {}:{} — {}\n", f.severity, f.file_path, f.line_number, f.description));
                        }
                    } else if report.resolved_count > 0 {
                        text.push_str("  OK: POSTURE IMPROVED: Cryptographic debt remediated with zero regressions!\n");
                    } else {
                        text.push_str("  POSTURE NEUTRAL: No change in cryptographic vulnerability state.\n");
                    }
                    text.push_str("══════════════════════════════════════════════════════════════════════\n");
                    text
                }
            };

            if let Some(ref file) = output {
                let safe_out = match pqcanary_core::api::validate_local_path(file) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("FAIL: Output path rejected (Path Traversal defense): {}", e.description);
                        process::exit(1);
                    }
                };
                if let Err(e) = fs::write(&safe_out, &out_str) {
                    eprintln!("FAIL: Failed to write diff report to '{}': {}", safe_out, e);
                    process::exit(1);
                }
                eprintln!("OK: Differential analysis saved to: {}", safe_out);
            } else {
                println!("{}", out_str);
            }

            if fail_on_downgrade && report.new_count > 0 {
                process::exit(1);
            }
        }

        #[cfg(feature = "experimental-models")]
        Commands::Qpu { action } => {
            print_banner();
            let engine = QpuOffloadEngine::new(None);
            match action {
                QpuAction::Generate { qubits, target } => {
                    println!("{}", QpuOffloadEngine::generate_grover_oracle_qasm(qubits, &target));
                }
                QpuAction::Simulate { qubits, target, shots } => {
                    let report = engine.simulate_statevector(qubits, &target, shots);
                    println!("Quantum Statevector Simulation Report");
                    println!("═══════════════════════════════════════════════════════════");
                    println!("Qubits:               {}", report.num_qubits);
                    println!("Statevector Dim:      {} complex amplitudes", report.statevector_dimension);
                    println!("Target Bitstring:     |{}⟩", report.dominant_state);
                    println!("Execution Target:     {}", report.execution_target);
                    println!("\nMeasurement Histogram (Shots = {}):", shots);
                    let mut sorted: Vec<_> = report.measurement_counts.into_iter().collect();
                    sorted.sort_by_key(|b| std::cmp::Reverse(b.1));
                    for (state, count) in sorted {
                        let bar = "█".repeat((count * 40 / shots as u64) as usize);
                        println!("  |{}⟩: {:>5} (p={:.4}) {}", state, count, report.probabilities.get(&state).unwrap_or(&0.0), bar);
                    }
                }
            }
        }

        Commands::Worker { redis_url, worker_id } => {
            print_banner();
            let id = worker_id.unwrap_or_else(|| format!("worker-{}", std::process::id()));
            eprintln!("Starting PQCanary Distributed Worker [{}]...", id);
            eprintln!("   Connected to Redis broker: {}", redis_url);

            use pqcanary_core::scanner::distributed_queue::{DistributedClusterWorker, WorkerStatus};
            let worker = match DistributedClusterWorker::new(&id, Some(&redis_url)) {
                Ok(w) => w,
                Err(e) => {
                    eprintln!("FAIL: Failed to create cluster worker: {}", e);
                    process::exit(1);
                }
            };

            worker.send_heartbeat(WorkerStatus::Idle, None).await.ok();
            eprintln!("OK: Node registered in cluster registry. Awaiting scan jobs...");

            loop {
                match worker.claim_job(5.0).await {
                    Ok(Some(job)) => {
                        eprintln!("Claimed job {} for repository: {}", job.job_id, job.repository_url);
                        match worker.execute_job(&job).await {
                            Ok(res) => eprintln!("OK: Completed job {}: {} findings ({} critical, {} high).",
                                res.job_id, res.total_findings, res.critical_count, res.high_count),
                            Err(e) => eprintln!("FAIL: Job {} execution failed: {}", job.job_id, e),
                        }
                    }
                    Ok(None) => {
                        // Send heartbeat on idle poll
                        worker.send_heartbeat(WorkerStatus::Idle, None).await.ok();
                    }
                    Err(e) => {
                        eprintln!("WARN: Broker poll error: {}. Retrying...", e);
                        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    }
                }
            }
        }

        Commands::Serve { port, host } => {
            print_banner();
            eprintln!("Starting PQCanary REST API & Web UI on port {}...", port);
            if let Err(e) = pqcanary_core::api::ApiDaemon::start_server_on_port_and_host(port, host).await {
                eprintln!("Server error: {}", e);
                process::exit(2);
            }
        }

        Commands::Probe(args) => {
            let ProbeArgs { target, port: port_override, starttls, concurrency, format } = *args;
            print_banner();
            let starttls_proto = match starttls.as_deref() {
                Some(raw) => match pqcanary_core::scanner::network_tls::StartTlsProtocol::parse(raw) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        eprintln!("FAIL: {}", e);
                        process::exit(2);
                    }
                },
                None => None,
            };

            let is_cidr = target
                .trim()
                .split_once('/')
                .is_some_and(|(lhs, rhs)| lhs.parse::<std::net::Ipv4Addr>().is_ok() && rhs.parse::<u32>().is_ok());

            if is_cidr {
                let sweep_port = port_override
                    .or_else(|| starttls_proto.map(|p| p.default_port()))
                    .unwrap_or(443);
                eprintln!(
                    "Initiating bounded TLS 1.3 Post-Quantum CIDR sweep on {} (port {}, concurrency {})...",
                    target.trim(),
                    sweep_port,
                    concurrency.clamp(1, 32)
                );
                match NetworkTlsProbe::sweep_cidr(target.trim(), sweep_port, starttls_proto, concurrency).await {
                    Ok(report) => {
                        if format.to_lowercase() == "json" {
                            println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
                        } else {
                            println!("PQCanary CIDR Subnet Post-Quantum TLS Sweep: {} (port {})", report.cidr, report.port);
                            println!(
                                "  Total Hosts: {} | Reachable TLS: {} | PQC-Ready: {} | Vulnerable: {}",
                                report.total_hosts, report.reachable_tls_hosts, report.pqc_ready_hosts, report.vulnerable_hosts
                            );
                            for item in &report.results {
                                if let Some(ref p) = item.probe {
                                    println!(
                                        "  [{}] {}:{} — {} | {} | {} ({} ms)",
                                        if p.is_post_quantum_safe { "SAFE" } else { "VULN" },
                                        p.host, p.port, p.tls_version, p.cipher_suite, p.selected_group, p.rtt_ms
                                    );
                                } else if let Some(ref err) = item.error {
                                    println!("  [ERR ] {}:{} — {}", item.target, item.port, err);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("FAIL: CIDR sweep failed: {}", e);
                        process::exit(1);
                    }
                }
                return;
            }

            if let Err(e) = pqcanary_core::api::validate_network_target(&target) {
                eprintln!("FAIL: Network probe rejected: {}", e);
                process::exit(1);
            }
            let (host, parsed_port) = NetworkTlsProbe::parse_target(&target);
            let explicit_port_in_target = target.trim().rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok())
                && target.trim().parse::<std::net::Ipv6Addr>().is_err();
            let port = port_override.unwrap_or_else(|| {
                if explicit_port_in_target {
                    parsed_port
                } else if let Some(proto) = starttls_proto {
                    proto.default_port()
                } else {
                    parsed_port
                }
            });

            if let Some(proto) = starttls_proto {
                eprintln!("Initiating live STARTTLS ({}) + TLS 1.3 Post-Quantum probe to {}:{}...", proto.as_str(), host, port);
            } else {
                eprintln!("Initiating live TLS 1.3 Post-Quantum probe to {}:{}...", host, port);
            }

            let probe_result = match starttls_proto {
                Some(proto) => NetworkTlsProbe::probe_starttls(&host, port, proto).await,
                None => NetworkTlsProbe::probe_endpoint(&host, port).await,
            };

            match probe_result {
                Ok(res) => {
                    if format.to_lowercase() == "json" {
                        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    } else {
                        println!("\n╔══════════════════════════════════════════════════════════════════════╗");
                        println!("║             PQCanary TLS 1.3 Post-Quantum Handshake Probe            ║");
                        println!("╚══════════════════════════════════════════════════════════════════════╝");
                        println!("  Target:          {}:{}", res.host, res.port);
                        if let Some(ref st) = res.starttls_protocol {
                            println!("  STARTTLS Proto:  {}", st);
                        }
                        println!("  TLS Version:     {}", res.tls_version);
                        println!("  Cipher Suite:    {}", res.cipher_suite);
                        println!("  Key Share Group: {}", if res.selected_group.is_empty() { "None (Classical Key Exchange)" } else { &res.selected_group });
                        println!("  Handshake RTT:   {} ms", res.rtt_ms);
                        println!("  ----------------------------------------------------------------------");
                        if res.is_post_quantum_safe {
                            println!("  Status:          SAFE: QUANTUM-SAFE (FIPS 203 ML-KEM-768 Hybrid)");
                            println!("  Verdict:         Endpoint is immune to Store-Now-Decrypt-Later harvesting.");
                        } else if res.is_hybrid {
                            println!("  Status:          DRAFT: DRAFT QUANTUM-SAFE (X25519Kyber768 Draft)");
                            println!("  Verdict:         Endpoint supports draft PQC. Plan update to standardized FIPS 203.");
                        } else {
                            println!("  Status:          CRITICAL: QUANTUM-VULNERABLE (Classical Key Exchange)");
                            println!("  Verdict:         Traffic can be harvested today and decrypted by future quantum computers.");
                            println!("  Remediation:     Configure server / CDN to enable X25519MLKEM768 (0x11ec).");
                        }
                        println!("══════════════════════════════════════════════════════════════════════\n");
                    }
                }
                Err(err) => {
                    eprintln!("FAIL: Probe failed: {}", err);
                    process::exit(1);
                }
            }
        }

        Commands::ProbeSsh { target, format } => {
            print_banner();
            if let Err(e) = pqcanary_core::api::validate_network_target(&target) {
                eprintln!("FAIL: Network probe rejected: {}", e);
                process::exit(1);
            }
            let (host, port) = NetworkSshProbe::parse_target(&target);
            eprintln!("Initiating live SSH 2.0 Post-Quantum probe to {}:{}...", host, port);

            match NetworkSshProbe::probe_endpoint(&host, port).await {
                Ok(res) => {
                    if format.to_lowercase() == "json" {
                        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                    } else {
                        println!("\n╔══════════════════════════════════════════════════════════════════════╗");
                        println!("║             PQCanary SSH 2.0 Post-Quantum Handshake Probe            ║");
                        println!("╚══════════════════════════════════════════════════════════════════════╝");
                        println!("  Target:          {}:{}", res.host, res.port);
                        println!("  Server Banner:   {}", res.server_banner);
                        println!("  Handshake RTT:   {} ms", res.rtt_ms);
                        println!("  Offered KEX:     {}", res.kex_algorithms.iter().take(5).cloned().collect::<Vec<_>>().join(", "));
                        println!("  Host Keys:       {}", res.host_key_algorithms.iter().take(4).cloned().collect::<Vec<_>>().join(", "));
                        println!("  ----------------------------------------------------------------------");
                        if res.is_post_quantum_safe {
                            println!("  Status:          SAFE: QUANTUM-SAFE (Post-Quantum Hybrid KEX Active)");
                            println!("  PQC KEX:         {}", res.pqc_kex_supported.join(", "));
                            println!("  Verdict:         SSH server is immune to Store-Now-Decrypt-Later harvesting.");
                        } else {
                            println!("  Status:          CRITICAL: QUANTUM-VULNERABLE (Classical KEX Only)");
                            println!("  Verdict:         SSH sessions can be recorded today and decrypted by future CRQCs.");
                            println!("  Remediation:     Enable OpenSSH sntrup761x25519-sha512@openssh.com or ML-KEM in sshd_config.");
                        }
                        if !res.weak_kex_detected.is_empty() {
                            println!("  WARN: Weak KEX:     {}", res.weak_kex_detected.join(", "));
                        }
                        println!("══════════════════════════════════════════════════════════════════════\n");
                    }
                }
                Err(err) => {
                    eprintln!("FAIL: SSH probe failed: {}", err);
                    process::exit(1);
                }
            }
        }

        Commands::Qramm { path, format } => {
            print_banner();
            let target = path.trim();
            eprintln!("Evaluating QRAMM Post-Quantum Migration Framework for '{}'...\n", target);

            let is_remote_domain = !Path::new(target).exists() && pqcanary_core::api::is_likely_web_url_or_domain(target);
            let findings = if GitRepositoryFetcher::is_git_repository_url(target) {
                let fetcher = GitRepositoryFetcher::new();
                match fetcher.fetch_repository(target).await {
                    Ok(temp_dir) => {
                        let temp_str = temp_dir.to_string_lossy().to_string();
                        let f = MasterOrchestrator::new(&temp_str).execute_full_scan();
                        GitRepositoryFetcher::cleanup_temp_dir(&temp_dir);
                        f
                    }
                    Err(e) => {
                        eprintln!("FAIL: Git fetch error: {}", e);
                        process::exit(1);
                    }
                }
            } else if is_remote_domain {
                pqcanary_core::api::audit_remote_url(target).await
            } else {
                let safe_target = match pqcanary_core::api::validate_existing_local_path(target) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("FAIL: Target path error: {}", e.description);
                        process::exit(1);
                    }
                };
                MasterOrchestrator::new(&safe_target).execute_full_scan()
            };

            let score = pqcanary_core::scanner::qramm::QrammEngine::calculate_score(&findings);
            if format.to_lowercase() == "json" {
                println!("{}", serde_json::to_string_pretty(&score).unwrap_or_default());
            } else {
                println!("{}", pqcanary_core::scanner::qramm::QrammEngine::to_markdown_summary(&score));
            }
        }

        Commands::AuditHost { format } => {
            let report = pqcanary_core::scanner::os_crypto::OsCryptoAuditor::audit_host();
            if format.to_lowercase() == "json" {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                println!("{}", pqcanary_core::scanner::os_crypto::OsCryptoAuditor::format_markdown(&report));
            }
        }

        Commands::Rules { category, severity, quantum_risk, format } => {
            let all_rules = pqcanary_core::scanner::patterns::get_all_pattern_definitions();
            let filtered: Vec<_> = all_rules.into_iter().filter(|d| {
                if let Some(ref cat) = category {
                    let c = cat.trim();
                    if !c.is_empty() && !c.eq_ignore_ascii_case("all") && !d.category.to_lowercase().contains(&c.to_lowercase()) {
                        return false;
                    }
                }
                if let Some(ref sev) = severity {
                    let s = sev.trim();
                    if !s.is_empty() && !s.eq_ignore_ascii_case("all") && !d.severity.eq_ignore_ascii_case(s) {
                        return false;
                    }
                }
                if let Some(ref qr) = quantum_risk {
                    let q = qr.trim();
                    if !q.is_empty() && !q.eq_ignore_ascii_case("all") && !d.quantum_risk.as_str().eq_ignore_ascii_case(q) {
                        return false;
                    }
                }
                true
            }).collect();

            match format.to_lowercase().as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&filtered).unwrap_or_default());
                }
                "markdown" | "md" => {
                    println!("# PQCanary Cryptographic Rule Catalog\n");
                    println!("Total rules matched: **{}**\n", filtered.len());
                    println!("| Rule ID | Category | Severity | Quantum Risk | Name |");
                    println!("|---------|----------|----------|--------------|------|");
                    for r in &filtered {
                        println!("| `{}` | {} | {} | {} | {} |", r.id, r.category, r.severity, r.quantum_risk.as_str(), r.name);
                    }
                }
                _ => {
                    print_banner();
                    eprintln!("Cryptographic Detection Rule Catalog ({} rules matched):\n", filtered.len());
                    for (i, r) in filtered.iter().enumerate() {
                        let icon = severity_icon(r.severity);
                        println!("{:3}. {} [{}] {} ({})", i + 1, icon, r.id, r.name, r.category);
                        println!("     Risk: {} | Severity: {}", r.quantum_risk.as_str(), r.severity);
                        println!("     Description: {}", r.description);
                        println!("     Remediation: {}", r.remediation);
                        println!();
                    }
                }
            }
        }

        Commands::Binary { file_path, format } => {
            let data = read_validated_bytes(&file_path, "binary");
            let file_name = Path::new(&file_path).file_name().and_then(|s| s.to_str()).unwrap_or("binary");
            let report = pqcanary_core::scanner::binary_scanner::BinaryScanner::scan_buffer(file_name, &data);

            match format.to_lowercase().as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
                }
                "markdown" | "md" => {
                    println!("# PQCanary Native Binary Disassembly Audit: {}\n", report.file_name);
                    println!("- **Format**: {} ({}, {})", report.format, report.architecture, if report.is_64bit { "64-bit" } else { "32-bit" });
                    println!("- **File Size**: {} bytes", report.file_size_bytes);
                    println!("- **Quantum Risk**: **{}**", report.quantum_risk);
                    println!("- **Readiness Score**: **{}/100**\n", report.quantum_readiness_score);

                    println!("## Imported Cryptographic Libraries (IAT)");
                    if report.imported_crypto_libraries.is_empty() {
                        println!("_No explicit cryptographic library imports found._\n");
                    } else {
                        println!("| Library | Risk | Functions | Description |");
                        println!("|---------|------|-----------|-------------|");
                        for lib in &report.imported_crypto_libraries {
                            println!("| `{}` | {} | {} | {} |", lib.name, lib.quantum_risk, lib.imported_functions.join(", "), lib.description);
                        }
                        println!();
                    }

                    println!("## Embedded Cryptographic Constant Tables");
                    if report.detected_crypto_constants.is_empty() {
                        println!("_No known static cryptographic constant arrays detected._\n");
                    } else {
                        println!("| Algorithm | Type | Offset | Severity | Description |");
                        println!("|-----------|------|--------|----------|-------------|");
                        for c in &report.detected_crypto_constants {
                            println!("| `{}` | {} | `{}` | {} | {} |", c.algorithm, c.constant_type, c.offset_hex, c.severity, c.description);
                        }
                        println!();
                    }
                }
                _ => {
                    print_banner();
                    eprintln!("Compiled Binary Disassembly & IAT Inspector: {}\n", report.file_name);
                    println!("  Format:          {} (Arch: {}, {})", report.format, report.architecture, if report.is_64bit { "64-bit" } else { "32-bit" });
                    println!("  Size:            {} bytes", report.file_size_bytes);
                    println!("  Quantum Risk:    {}", report.quantum_risk);
                    println!("  Readiness Score: {} / 100", report.quantum_readiness_score);
                    println!("  Summary:         {}", report.summary);
                    println!();

                    if !report.imported_crypto_libraries.is_empty() {
                        println!("  Imported Cryptographic Libraries:");
                        for lib in &report.imported_crypto_libraries {
                            let risk_icon = if lib.quantum_risk == "SAFE" { "SAFE:" } else if lib.quantum_risk == "HYBRID" { "MEDIUM:" } else { "CRITICAL:" };
                            println!("    {} {} [{}]", risk_icon, lib.name, lib.quantum_risk);
                            println!("       Description: {}", lib.description);
                            if !lib.imported_functions.is_empty() {
                                println!("       Functions:   {}", lib.imported_functions.join(", "));
                            }
                        }
                        println!();
                    }

                    if !report.detected_crypto_constants.is_empty() {
                        println!("  Embedded Cryptographic Constants:");
                        for c in &report.detected_crypto_constants {
                            let icon = severity_icon(&c.severity);
                            println!("    {} {} ({}) at offset {}", icon, c.algorithm, c.constant_type, c.offset_hex);
                            println!("       {}", c.description);
                        }
                        println!();
                    }
                }
            }
        }

        Commands::Runtime { format } => {
            let report = pqcanary_core::scanner::runtime_tracer::RuntimeProcessAuditor::audit_system_processes();

            match format.to_lowercase().as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
                }
                "markdown" | "md" => {
                    println!("# PQCanary Runtime Process Cryptography Audit\n");
                    println!("- **Inspected Processes**: {}", report.total_processes_inspected);
                    println!("- **Active Crypto Handles**: {}", report.crypto_active_processes_count);
                    println!("- **Quantum Vulnerable**: {}", report.quantum_vulnerable_processes_count);
                    println!("- **System Posture**: **{}**\n", report.system_runtime_posture);

                    println!("| PID | Process Name | Posture | Risk Score | Memory (RSS) | Loaded Crypto Modules | Recommendation |");
                    println!("|-----|--------------|---------|------------|--------------|-----------------------|----------------|");
                    for p in &report.processes {
                        println!("| {} | `{}` | {} | {}/100 | {:.1} MB | {} | {} |",
                            p.pid, p.name, p.runtime_posture, p.risk_score, p.memory_rss_mb, p.loaded_crypto_modules.join(", "), p.recommendation
                        );
                    }
                }
                _ => {
                    print_banner();
                    eprintln!("Live OS Runtime Process Cryptography Inspector:\n");
                    println!("  Total Processes Inspected: {}", report.total_processes_inspected);
                    println!("  Crypto-Active Processes:   {}", report.crypto_active_processes_count);
                    println!("  Quantum-Vulnerable:        {}", report.quantum_vulnerable_processes_count);
                    println!("  System Runtime Posture:    {}", report.system_runtime_posture);
                    println!();

                    for p in &report.processes {
                        let icon = if p.runtime_posture == "QUANTUM_RESILIENT" { "SAFE:" } else if p.runtime_posture == "TRANSITIONING" { "MEDIUM:" } else { "CRITICAL:" };
                        println!("  {} [{}] {} (PID: {}) — RSS: {:.1} MB", icon, p.runtime_posture, p.name, p.pid, p.memory_rss_mb);
                        println!("     Path:           {}", p.executable_path);
                        println!("     Crypto Modules: {}", p.loaded_crypto_modules.join(", "));
                        println!("     Recommendation: {}", p.recommendation);
                        println!();
                    }
                }
            }
        }

        Commands::Hndl { migration, shelf_life, threat, format } => {
            let report = pqcanary_core::scanner::hndl_advisor::HndlAdvisor::evaluate_risk(
                Some(migration),
                Some(shelf_life),
                Some(threat),
            );

            match format.to_lowercase().as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
                }
                "markdown" | "md" => {
                    println!("# Mosca's Theorem Harvest-Now-Decrypt-Later (HNDL) Risk Report\n");
                    println!("- **Migration Horizon (X)**: {:.1} years", report.migration_time_years_x);
                    println!("- **Data Retention / Shelf-Life (Y)**: {:.1} years", report.shelf_life_years_y);
                    println!("- **Threat / CRQC Horizon (Z)**: {:.1} years", report.quantum_threat_years_z);
                    println!("- **Mosca Inequality (X + Y > Z)**: **{}** ({:.1} > {:.1})",
                        if report.mosca_theorem_satisfied { "VIOLATED — DANGER" } else { "SATISFIED — SECURE" },
                        report.migration_time_years_x + report.shelf_life_years_y,
                        report.quantum_threat_years_z
                    );
                    println!("- **HNDL Criticality Index**: **{:.1}/10.0**", report.hndl_criticality_index);
                    println!("- **Overall Posture**: **{}**", report.overall_posture);
                    println!("- **Estimated Compromise Year**: **{}**\n", report.estimated_year_of_compromise);

                    println!("## Regulatory Timelines & Deadlines");
                    println!("| Standard | Authority | Deadline | Status | Mandatory Algorithm |");
                    println!("|----------|-----------|----------|--------|---------------------|");
                    for reg in &report.regulatory_timelines {
                        println!("| {} | {} | {} | {} | {} |", reg.standard_name, reg.authority, reg.deadline_year, reg.compliance_status, reg.mandatory_algorithm);
                    }
                    println!();

                    println!("## Enterprise Migration Playbooks");
                    for pb in &report.migration_playbooks {
                        println!("### {}\n", pb.target_technology);
                        println!("_{}_ (File: `{}`)\n", pb.description, pb.file_path_hint);
                        println!("```\n{}\n```\n", pb.configuration_content);
                    }
                }
                _ => {
                    print_banner();
                    eprintln!("Mosca's Theorem HNDL Risk Engine (Parity with IBM Quantum Safe):\n");
                    println!("  Migration Time (X):    {:.1} years", report.migration_time_years_x);
                    println!("  Data Retention (Y):    {:.1} years", report.shelf_life_years_y);
                    println!("  CRQC Threat (Z):       {:.1} years", report.quantum_threat_years_z);
                    println!("  X + Y ({:.1}) vs Z ({:.1}): {}",
                        report.migration_time_years_x + report.shelf_life_years_y,
                        report.quantum_threat_years_z,
                        if report.mosca_theorem_satisfied { "CRITICAL: DANGER: X + Y > Z (Harvest Now, Decrypt Later Exposure!)" } else { "SAFE: SECURE: Infrastructure will migrate before CRQC arrival." }
                    );
                    println!("  Criticality Index:     {:.1} / 10.0", report.hndl_criticality_index);
                    println!("  Overall Posture:       {}", report.overall_posture);
                    println!("  Est. Year Compromised: {}", report.estimated_year_of_compromise);
                    println!();

                    println!("  Regulatory Timelines:");
                    for reg in &report.regulatory_timelines {
                        println!("    • [{}] {} — Deadline: {} (Mandatory: {})", reg.authority, reg.standard_name, reg.deadline_year, reg.mandatory_algorithm);
                    }
                    println!();

                    println!("  Enterprise Migration Playbooks Available: {}", report.migration_playbooks.len());
                    for pb in &report.migration_playbooks {
                        println!("    • {} -> {}", pb.target_technology, pb.file_path_hint);
                    }
                    println!("    (Use '--format markdown' or '--format json' to view full config contents)\n");
                }
            }
        }

        Commands::Mesh { action, format } => {
            match action.unwrap_or(MeshAction::Status) {
                MeshAction::Status => {
                    let summary = pqcanary_core::scanner::mesh::FleetMeshBus::get_summary().await;
                    match format.to_lowercase().as_str() {
                        "json" => {
                            println!("{}", serde_json::to_string_pretty(&summary).unwrap_or_default());
                        }
                        "markdown" | "md" => {
                            println!("# PQCanary Distributed Fleet Mesh Status\n");
                            println!("- **Active Nodes Online**: {}", summary.total_nodes_online);
                            println!("- **Fleet Health Score**: **{:.1}/100**", summary.fleet_health_score);
                            println!("- **Total Findings Aggregated**: {}\n", summary.total_fleet_findings);

                            println!("## Active Fleet Mediums");
                            println!("| Node ID | Operational Medium | Status | Context | Scans | Findings |");
                            println!("|---------|--------------------|--------|---------|-------|----------|");
                            for n in &summary.active_nodes {
                                println!("| `{}` | {} | {:?} | {} | {} | {} |",
                                    n.node_id, n.medium.as_str(), n.status, n.active_context.as_deref().unwrap_or("-"), n.scans_count, n.findings_count
                                );
                            }
                            println!();

                            println!("## Recent Cross-Medium Telemetry Events");
                            for evt in &summary.recent_events {
                                println!("- **[{}]** `{}` ({:?}): {} — _{}_", evt.severity, evt.source_node_id, evt.source_medium, evt.title, evt.details);
                            }
                        }
                        _ => {
                            print_banner();
                            eprintln!("PQMesh Cross-Medium Fleet Observability Bus:\n");
                            println!("  Nodes Online:      {}", summary.total_nodes_online);
                            println!("  Fleet Health:      {:.1} / 100", summary.fleet_health_score);
                            println!("  Aggregated Items:  {}", summary.total_fleet_findings);
                            println!();

                            println!("  Active Operational Mediums:");
                            for n in &summary.active_nodes {
                                println!("    {} [{:?}] {} (Medium: {})", n.medium.icon(), n.status, n.label, n.medium.as_str());
                                if let Some(ref ctx) = n.active_context {
                                    println!("       Context: {}", ctx);
                                }
                                println!("       Activity: {} scans | {} findings reported", n.scans_count, n.findings_count);
                            }
                            println!();

                            println!("  Recent Cross-Medium Events:");
                            for evt in summary.recent_events.iter().take(5) {
                                let sev_icon = severity_icon(&evt.severity);
                                println!("    {} [{}] {} (from {})", sev_icon, evt.severity, evt.title, evt.source_node_id);
                                println!("       {}", evt.details);
                            }
                            println!();
                        }
                    }
                }
                MeshAction::Broadcast { title, details, severity } => {
                    let evt = pqcanary_core::scanner::mesh::MeshEvent {
                        event_id: format!("evt-cli-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()),
                        timestamp_epoch: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
                        source_node_id: "node-cli-admin".to_string(),
                        source_medium: pqcanary_core::scanner::mesh::OperationalMedium::Cli,
                        event_type: pqcanary_core::scanner::mesh::MeshEventType::DirectCommand,
                        title: title.clone(),
                        details: details.clone(),
                        severity,
                        payload_json: None,
                    };
                    pqcanary_core::scanner::mesh::FleetMeshBus::broadcast_event(evt).await;
                    println!("Broadcast sent successfully to all active fleet mediums: '{}'", title);
                }
            }
        }

        Commands::CloudKms(args) => {
            let CloudKmsArgs {
                path,
                live_vault,
                vault_mount,
                live_aws,
                live_gcp,
                live_azure,
                region,
                vault_name,
                location,
                project,
                format,
            } = *args;
            let report = if let Some(vault_url) = live_vault {
                let token = std::env::var("VAULT_TOKEN").unwrap_or_default();
                match pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_live_vault(
                    &vault_url,
                    &token,
                    &vault_mount,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("FAIL: Live HashiCorp Vault audit failed: {}", e);
                        process::exit(1);
                    }
                }
            } else if live_aws {
                match pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_live_cli_provider(
                    "aws",
                    region.as_deref(),
                    None,
                    None,
                    None,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("FAIL: Live AWS KMS discovery failed: {}", e);
                        process::exit(1);
                    }
                }
            } else if live_gcp {
                match pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_live_cli_provider(
                    "gcp",
                    None,
                    vault_name.as_deref(),
                    location.as_deref(),
                    project.as_deref(),
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("FAIL: Live GCP Cloud KMS discovery failed: {}", e);
                        process::exit(1);
                    }
                }
            } else if live_azure {
                match pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_live_cli_provider(
                    "azure",
                    None,
                    vault_name.as_deref(),
                    None,
                    None,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("FAIL: Live Azure Key Vault discovery failed: {}", e);
                        process::exit(1);
                    }
                }
            } else if path == "-" {
                let mut buf = String::new();
                if let Err(e) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf) {
                    eprintln!("FAIL: Failed to read Cloud KMS content from stdin: {}", e);
                    process::exit(1);
                }
                pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_raw_content(&buf)
            } else {
                let entries = read_validated_dir_or_file_entries(&path, "Cloud KMS", &["tf", "tfvars", "hcl", "json", "yaml", "yml"]);
                if entries.len() == 1 {
                    pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_raw_content(&entries[0].1)
                } else {
                    let mut all_keys = Vec::new();
                    for (_, content) in entries {
                        all_keys.extend(pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_content_matching(&content));
                    }
                    pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::build_report_from_keys(all_keys)
                }
            };
            match format.to_lowercase().as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
                }
                "markdown" | "md" => {
                    println!("# Cloud Cryptographic Asset & KMS Quantum Audit\n");
                    println!("- **Overall Posture**: `{}`", report.overall_posture);
                    println!("- **Keys Inspected**: {}", report.total_keys_inspected);
                    println!("- **Quantum Safe / Hybrid**: {}", report.quantum_safe_count);
                    println!("- **Vulnerable Keys**: {}", report.vulnerable_count);
                    println!("- **CNSA 2.0 Compliance**: **{}%**\n", report.cnsa_2_compliance_percent);
                    println!("{}\n", report.summary);

                    println!("| Key ID | Provider | Spec | Quantum Risk | CNSA 2.0 | Recommendation |");
                    println!("|--------|----------|------|--------------|----------|----------------|");
                    for k in &report.keys {
                        println!("| `{}` | {} | `{}` | **{}** | {} | {} |",
                            k.key_id, k.provider.as_str(), k.key_spec, k.quantum_risk,
                            if k.cnsa_2_compliant { "Yes" } else { "No" },
                            k.recommendation
                        );
                    }
                }
                _ => {
                    print_banner();
                    eprintln!("Cloud Cryptographic Asset & KMS Quantum Audit:\n");
                    println!("  Posture:            {}", report.overall_posture);
                    println!("  Keys Inspected:     {}", report.total_keys_inspected);
                    println!("  Quantum Safe Keys:  {}", report.quantum_safe_count);
                    println!("  Vulnerable Keys:    {}", report.vulnerable_count);
                    println!("  CNSA 2.0 Ratio:     {}%", report.cnsa_2_compliance_percent);
                    println!("  Summary:            {}\n", report.summary);

                    for (idx, k) in report.keys.iter().enumerate() {
                        println!("  [{}] {} ({})", idx + 1, k.key_id, k.provider.as_str());
                        println!("      Spec:           {} | Usage: {}", k.key_spec, k.key_usage);
                        println!("      Quantum Risk:   {}", k.quantum_risk);
                        println!("      CNSA 2.0:       {}", if k.cnsa_2_compliant { "COMPLIANT" } else { "NON_COMPLIANT" });
                        println!("      Details:        {}", k.description);
                        println!("      Recommendation: {}", k.recommendation);
                        println!("      Remediation:    {}\n", k.remediation_snippet);
                    }
                }
            }
        }

        Commands::Hooks { action } => {
            let repo_root = Path::new(".");
            match action {
                HookAction::Install => {
                    print_banner();
                    match GitHookManager::install_hook(repo_root) {
                        Ok(p) => {
                            println!("Successfully installed PQCanary pre-commit hook into:");
                            println!("         {}", p.display());
                            println!("         Every 'git commit' will now verify staged files in <15ms.");
                        }
                        Err(e) => {
                            eprintln!("FAIL:   Failed to install pre-commit hook: {}", e);
                            process::exit(1);
                        }
                    }
                }
                HookAction::Uninstall => {
                    print_banner();
                    match GitHookManager::uninstall_hook(repo_root) {
                        Ok(_) => println!("Successfully removed PQCanary pre-commit hook."),
                        Err(e) => {
                            eprintln!("FAIL:   Failed to uninstall pre-commit hook: {}", e);
                            process::exit(1);
                        }
                    }
                }
                HookAction::Run => {
                    match GitHookManager::scan_staged_files(repo_root) {
                        Ok(findings) => {
                            let actionable: Vec<_> = findings.into_iter()
                                .filter(|f| f.severity == "CRITICAL" || f.severity == "HIGH")
                                .collect();

                            if actionable.is_empty() {
                                // Sub-15ms clean exit
                                process::exit(0);
                            } else {
                                eprintln!("\n╔══════════════════════════════════════════════════════════════════════╗");
                                eprintln!("║  REJECTED: Git Commit Blocked: Quantum Cryptographic Debt Detected  ║");
                                eprintln!("╚══════════════════════════════════════════════════════════════════════╝\n");
                                for (idx, f) in actionable.iter().enumerate() {
                                    eprintln!("  [{}] {} in {}:{}", idx + 1, f.severity, f.file_path, f.line_number);
                                    eprintln!("      Rule:        {}", f.rule_id.as_deref().unwrap_or("PQC-CHECK"));
                                    eprintln!("      Issue:       {}", f.description);
                                    eprintln!("      Remediation: {}\n", f.remediation);
                                }
                                eprintln!("Commit aborted. Remediate findings or run 'pqcanary patch <file>' before committing.\n");
                                process::exit(1);
                            }
                        }
                        Err(e) => {
                            eprintln!("WARN: Hook check error: {}", e);
                            process::exit(0); // Do not block developer if git diff fails
                        }
                    }
                }
            }
        }

        Commands::Mtu { algorithm, mtu, ipv6, format } => {
            let res = PqcMtuAnalyzer::analyze(&algorithm, Some(mtu), ipv6);
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default()),
                "markdown" | "md" => println!("{}", PqcMtuAnalyzer::format_markdown(&res)),
                _ => {
                    print_banner();
                    eprintln!("Post-Quantum Network MTU & Packet Fragmentation Risk:\n");
                    println!("  Algorithm:             {}", res.algorithm);
                    println!("  Target MTU:            {} B ({})", res.mtu_bytes, res.ip_version);
                    println!("  Max Segment Size:      {} B", res.max_segment_size_bytes);
                    println!("  Handshake Payload:     {} B", res.full_handshake_payload_bytes);
                    println!("  Packets Required:      {} ({})", res.packets_required, if res.is_fragmented { "FRAGMENTED" } else { "SINGLE PACKET" });
                    println!("  Fragmentation Risk:    {}", res.fragmentation_risk_level);
                    println!("  Middlebox Drop Prob:   {:.1}%", res.middlebox_drop_probability_percent);
                    println!("  Est. Latency Impact:   {:.2}x\n", res.latency_multiplier);
                    println!("  Mitigations:");
                    for m in &res.mitigations {
                        println!("   * {}", m);
                    }
                }
            }
        }

        Commands::Agility { path, format } => {
            let safe_path = match pqcanary_core::api::validate_existing_local_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: Target path rejected: {}", e.description);
                    process::exit(1);
                }
            };
            let mut all_findings = Vec::new();
            if Path::new(&safe_path).is_file() {
                if let Ok(c) = fs::read_to_string(&safe_path) {
                    all_findings.extend(AgilityScanner::audit_source(&safe_path, &c));
                }
            } else {
                let walker = pqcanary_core::scanner::walker::MonorepoWalker::new(&safe_path);
                for file in walker.collect_files() {
                    let ext = file.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
                    if ["js", "ts", "jsx", "tsx", "rs", "py", "java", "go", "c", "cpp", "cs"].contains(&ext.as_str()) {
                        if let Ok(c) = fs::read_to_string(&file) {
                            let file_str = file.to_string_lossy().to_string();
                            all_findings.extend(AgilityScanner::audit_source(&file_str, &c));
                        }
                    }
                }
            }
            let rep = AgilityScanner::evaluate_report(all_findings);
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                "markdown" | "md" => println!("{}", AgilityScanner::format_markdown(&rep)),
                _ => {
                    print_banner();
                    eprintln!("NIST CSWP 39 Cryptographic Agility Score:\n");
                    println!("  Agility Score:         {:.1}/100 ({})", rep.agility_score, rep.agility_level);
                    println!("  Total Crypto Calls:    {}", rep.total_cryptographic_invocations);
                    println!("  Agile Abstractions:    {}", rep.agile_abstractions);
                    println!("  Hardcoded Invocations: {}\n", rep.hardcoded_calls);
                    println!("  Description:           {}\n", rep.description);
                    println!("  Recommendations:");
                    for g in &rep.migration_guidance {
                        println!("   * {}", g);
                    }
                }
            }
        }

        Commands::Roadmap { path, name, format, output } => {
            let safe_target = match pqcanary_core::api::validate_existing_local_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: Target path rejected: {}", e.description);
                    process::exit(1);
                }
            };
            let findings = MasterOrchestrator::new(&safe_target).execute_full_scan();
            let roadmap = MigrationSequencer::sequence_from_findings(&name, &findings);
            let out_str = match format.to_lowercase().as_str() {
                "json" => serde_json::to_string_pretty(&roadmap).unwrap_or_default(),
                _ => MigrationSequencer::format_markdown(&roadmap),
            };

            if let Some(out_path) = output {
                let saved = write_validated_output(&out_path, out_str.as_bytes(), "migration roadmap");
                println!("Migration roadmap saved to '{}'.", saved);
            } else {
                println!("{}", out_str);
            }
        }

        Commands::Reencrypt { provider, resource, format, output } => {
            let playbook = ReencryptPlaybookGenerator::generate(&provider, &resource);
            let out_str = match format.to_lowercase().as_str() {
                "json" => serde_json::to_string_pretty(&playbook).unwrap_or_default(),
                _ => ReencryptPlaybookGenerator::format_markdown(&playbook),
            };

            if let Some(out_path) = output {
                let saved = write_validated_output(&out_path, out_str.as_bytes(), "re-encryption playbook");
                println!("Playbook saved to '{}'.", saved);
            } else {
                println!("{}", out_str);
            }
        }

        Commands::Ebpf { generate_probe, payload_hex, src, dst, format } => {
            if generate_probe {
                println!("{}", EbpfSniffer::generate_bpf_c_source());
                return;
            }
            if let Some(hex_str) = payload_hex {
                let bytes = match decode_strict_hex(&hex_str) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("FAIL: Invalid eBPF payload hex: {}", e);
                        process::exit(2);
                    }
                };
                match EbpfSniffer::parse_handshake_bytes(&bytes, &src, &dst) {
                    Ok(res) => {
                        match format.to_lowercase().as_str() {
                            "json" => println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default()),
                            "markdown" | "md" => println!("{}", EbpfSniffer::format_markdown(&res)),
                            _ => {
                                print_banner();
                                eprintln!("Passive Wire Telemetry Handshake Analysis:\n");
                                println!("  Direction:         {:?}", res.direction);
                                println!("  Endpoints:         {} -> {}", res.source_address, res.destination_address);
                                println!("  Post-Quantum:      {}", if res.has_post_quantum_capability { "YES" } else { "NO" });
                                println!("  Status:            {}\n", if res.is_quantum_safe { "QUANTUM_RESILIENT" } else { "CRITICAL_CLASSICAL_DEFICIT" });
                                println!("  Offered Groups:");
                                for g in &res.offered_groups {
                                    println!("   * 0x{:04x}: {} (PQC: {})", g.group_id, g.name, g.is_post_quantum);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("FAIL: Handshake decode error: {}", e);
                        process::exit(2);
                    }
                }
            } else {
                eprintln!("FAIL: Specify --generate-probe to output eBPF C kernel filter, or --payload-hex <hex> to analyze packet.");
                process::exit(2);
            }
        }

        Commands::K8sMesh { platform, name, namespace, hybrid_group, output } => {
            let p = match platform.to_lowercase().as_str() {
                "istio" | "envoy" => K8sIngressPlatform::IstioEnvoyFilter,
                "traefik" => K8sIngressPlatform::TraefikTLSOption,
                "nginx" => K8sIngressPlatform::NginxIngress,
                "gateway" | "gatewayapi" => K8sIngressPlatform::GatewayApi,
                other => {
                    eprintln!("FAIL: Invalid --platform '{}'. Expected istio, traefik, nginx, or gateway.", other);
                    process::exit(2);
                }
            };
            let cfg = K8sMeshConfig {
                platform: p,
                namespace,
                name,
                workload_selector: "istio=ingressgateway".to_string(),
                hybrid_group,
                min_tls_version: "TLSv1_3".to_string(),
            };
            let rem = K8sMeshEngine::generate(&cfg);
            if let Some(out_path) = output {
                let saved = write_validated_output(&out_path, rem.manifest_yaml.as_bytes(), "Kubernetes mesh manifest");
                println!("Manifest saved to '{}'.", saved);
            } else {
                println!("{}", rem.manifest_yaml);
            }
        }

        Commands::Hsm(args) => {
            let HsmArgs { provider, label, firmware, keys, ml_kem, ml_dsa, format } = *args;
            let prov = match provider.to_lowercase().as_str() {
                "thales" | "luna" => HsmProviderType::ThalesLuna7,
                "entrust" | "nshield" => HsmProviderType::EntrustNshield,
                "aws" | "cloudhsm" => HsmProviderType::AwsCloudHsm,
                "yubikey" => HsmProviderType::YubiKeyPqc,
                "kmip" => HsmProviderType::OasisKmip3,
                "pkcs11" | "pkcs11v3" => HsmProviderType::Pkcs11V3,
                other => {
                    eprintln!("FAIL: Invalid --provider '{}'. Expected luna, nshield, cloudhsm, yubikey, kmip, or pkcs11.", other);
                    process::exit(2);
                }
            };
            let rep = HsmAuditor::audit_hsm(prov, &label, &firmware, keys, ml_kem, ml_dsa);
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", HsmAuditor::format_markdown(&rep)),
            }
        }

        Commands::Shim { mode, log_path, force_hybrid, output } => {
            let m = match mode.to_lowercase().as_str() {
                "enforce" | "active" => ShimInterceptionMode::ActiveEnforcementAndPqcUpgrade,
                "audit" | "observe" => ShimInterceptionMode::AuditAndLogOnly,
                other => {
                    eprintln!("FAIL: Invalid --mode '{}'. Expected 'audit' or 'enforce'.", other);
                    process::exit(2);
                }
            };
            let cfg = RuntimeShimConfig {
                mode: m,
                log_output_path: log_path,
                force_hybrid_group: force_hybrid,
                emit_udp_telemetry: true,
                udp_collector_endpoint: "127.0.0.1:9099".to_string(),
            };
            let c_code = RuntimeShimGenerator::generate_linux_c_shim(&cfg);
            if let Some(out_path) = output {
                let saved = write_validated_output(&out_path, c_code.as_bytes(), "C interceptor");
                println!("C interceptor saved to '{}'.", saved);
            } else {
                println!("{}", c_code);
            }
        }

        Commands::Bot(args) => {
            let BotArgs { path, repo, branch, commit, author, format } = *args;
            let safe_target = match pqcanary_core::api::validate_existing_local_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: Target path rejected: {}", e.description);
                    process::exit(1);
                }
            };
            let findings = MasterOrchestrator::new(&safe_target).execute_full_scan();
            let mut modified_files: Vec<String> = Vec::new();
            for f in &findings {
                if !f.file_path.is_empty() && !modified_files.contains(&f.file_path) {
                    modified_files.push(f.file_path.clone());
                }
            }
            if modified_files.is_empty() {
                modified_files.push(safe_target.clone());
            }
            let evt = GitWebhookPushEvent {
                provider: GitPlatformProvider::GitHub,
                repository_name: repo,
                default_branch: branch,
                commit_sha: commit,
                author_name: author,
                modified_files,
            };
            match AutonomousBotEngine::process_event(&evt, &findings) {
                Some(pr) => {
                    match format.to_lowercase().as_str() {
                        "json" => println!("{}", serde_json::to_string_pretty(&pr).unwrap_or_default()),
                        _ => {
                            println!("# Autonomous Pull Request Preview\n");
                            println!("* **Title:**  {}", pr.title);
                            println!("* **Branch:** {} -> {}\n", pr.head_branch, pr.base_branch);
                            println!("{}\n", pr.body_markdown);
                            println!("### Patch Diff:\n```diff\n{}\n```", pr.patch_diff);
                        }
                    }
                }
                None => println!("Clean codebase: 0 critical or high quantum vulnerabilities requiring PR."),
            }
        }

        Commands::Oscal { path, project, format, output } => {
            let safe_target = match pqcanary_core::api::validate_existing_local_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: Target path rejected: {}", e.description);
                    process::exit(1);
                }
            };
            let findings = MasterOrchestrator::new(&safe_target).execute_full_scan();
            let rep = OscalExporter::evaluate_compliance(&project, &findings);
            let out_str = match format.to_lowercase().as_str() {
                "json" => OscalExporter::export_oscal_json(&rep),
                _ => OscalExporter::format_markdown(&rep),
            };
            if let Some(out_path) = output {
                let saved = write_validated_output(&out_path, out_str.as_bytes(), "OSCAL compliance report");
                println!("Compliance assessment saved to '{}'.", saved);
            } else {
                println!("{}", out_str);
            }
        }

        Commands::Downgrade { target, strict, offline, format } => {
            let rep = if offline {
                DowngradeSimulator::simulate(&target, strict)
            } else {
                match DowngradeSimulator::probe_downgrade_live(&target).await {
                    Ok(live_rep) => live_rep,
                    Err(e) => {
                        eprintln!("FAIL: Live downgrade probe failed for '{}': {} (pass --offline to run policy model matrix)", target, e);
                        process::exit(1);
                    }
                }
            };
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", DowngradeSimulator::format_markdown(&rep)),
            }
            if strict {
                let strict_failed = rep.vulnerable_count > 0
                    || rep.results.iter().any(|r| {
                        r.verdict != pqcanary_core::scanner::downgrade_sim::DowngradeVerdict::ResilientFailClosed
                            || !r.cnsa_compliance
                    });
                if strict_failed {
                    eprintln!(
                        "FAIL: Strict CNSA 2.0 downgrade gate failed ({} vulnerable / {} non-resilient downgrade vectors).",
                        rep.vulnerable_count,
                        rep.results.iter().filter(|r| !r.cnsa_compliance).count()
                    );
                    process::exit(1);
                }
            }
        }

        Commands::Acvp { library, algo, vector_file, format } => {
            if let Some(file_path) = vector_file {
                let content = read_validated_text(&file_path, "ACVP vector");
                match AcvpValidator::validate_package(&content) {
                    Ok(rep) => match format.to_lowercase().as_str() {
                        "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                        _ => println!("{}", AcvpValidator::format_markdown(&rep)),
                    },
                    Err(e) => {
                        eprintln!("FAIL: Error validating ACVP vector package: {}", e);
                        process::exit(1);
                    }
                }
            } else {
                let rep = AcvpKatHarness::verify_vectors(&library, algo.as_deref());
                match format.to_lowercase().as_str() {
                    "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                    _ => println!("{}", AcvpKatHarness::format_markdown(&rep)),
                }
            }
        }

        Commands::CompositeCert { path, format } => {
            let raw_data = if path.contains("-----BEGIN") {
                path.clone()
            } else {
                read_validated_text(&path, "certificate")
            };
            let rep = CompositeCertValidator::audit_certificate(&path, &raw_data);
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", CompositeCertValidator::format_markdown(&rep)),
            }
        }

        Commands::Otel { path, service, endpoint, output } => {
            let clean_ep = endpoint.trim();
            if !(clean_ep.starts_with("http://") || clean_ep.starts_with("https://"))
                || clean_ep.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                eprintln!("FAIL: Invalid OTLP endpoint URL '{}': expected http:// or https:// without whitespace.", endpoint);
                process::exit(1);
            }
            let safe_target = match pqcanary_core::api::validate_existing_local_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: Target path rejected: {}", e.description);
                    process::exit(1);
                }
            };
            let findings = MasterOrchestrator::new(&safe_target).execute_full_scan();
            let payload = OtelCryptoExporter::export_from_findings(&findings, &service, clean_ep);
            if let Some(out_path) = output {
                let saved = write_validated_output(&out_path, payload.otlp_json.as_bytes(), "OTLP telemetry batch");
                println!("OTLP telemetry batch saved to '{}'.", saved);
            } else {
                println!("{}", OtelCryptoExporter::format_markdown(&payload));
            }
        }

        Commands::ConstantTime { routine, samples, samples_file, format } => {
            let rep = if let Some(path) = samples_file {
                let raw = read_validated_text(&path, "timing trace");
                match ConstantTimeVerifier::evaluate_samples_from_text(&routine, &raw) {
                    Ok(eval) => {
                        let status = match eval.verdict {
                            pqcanary_core::scanner::constant_time::TimingLeakageVerdict::DefiniteTimingLeak => "TIMING_SIDE_CHANNEL_DEFECTS_DETECTED",
                            pqcanary_core::scanner::constant_time::TimingLeakageVerdict::SuspectedTimingLeak => "SUSPECTED_TIMING_LEAKAGE",
                            pqcanary_core::scanner::constant_time::TimingLeakageVerdict::InsufficientSamples => "INCONCLUSIVE_INSUFFICIENT_SAMPLES",
                            pqcanary_core::scanner::constant_time::TimingLeakageVerdict::ConstantTimePass => "CONSTANT_TIME_VERIFIED_DUDECT_PASS",
                        };
                        pqcanary_core::scanner::constant_time::ConstantTimeReport {
                            target_binary_or_routine: format!("{} (external trace: {})", routine, path),
                            overall_constant_time_status: status.to_string(),
                            evaluations: vec![eval],
                        }
                    }
                    Err(e) => {
                        eprintln!("FAIL: Could not evaluate timing trace '{}': {}", path, e);
                        process::exit(1);
                    }
                }
            } else {
                ConstantTimeVerifier::audit_library(&routine, samples)
            };
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", ConstantTimeVerifier::format_markdown(&rep)),
            }
        }

        Commands::Attest { cbom_file, project, signer, output } => {
            let cbom_content = read_validated_text(&cbom_file, "CBOM");
            let env = CbomAttestor::attest_cbom(&cbom_content, &project, &signer);
            if let Some(out_path) = output {
                let saved = write_validated_output(&out_path, env.dsse_envelope_json.as_bytes(), "DSSE attestation envelope");
                println!("DSSE attestation envelope saved to '{}'.", saved);
            } else {
                println!("{}", CbomAttestor::format_markdown(&env));
            }
        }

        Commands::HbsAudit { path, format } => {
            let raw_content = read_validated_text(&path, "HBS state");
            let rep = HbsStateAuditor::audit_state_and_config(&path, &raw_content);
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", HbsStateAuditor::format_markdown(&rep)),
            }
        }

        Commands::VpnAudit { path, format } => {
            let raw_conf = read_validated_text(&path, "VPN config");
            let rep = VpnScanner::audit_config(&path, &raw_conf);
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", VpnScanner::format_markdown(&rep)),
            }
        }

        Commands::DbEnvelope { path, format, output } => {
            let raw_code = read_validated_dir_or_file_text(&path, "DB schema", &["sql", "prisma", "py", "ts", "js", "rs", "go", "java", "cs"]);
            let plan = DbEnvelopeScanner::audit_schema_or_orm(&path, &raw_code);
            let out_str = match format.to_lowercase().as_str() {
                "json" => serde_json::to_string_pretty(&plan).unwrap_or_default(),
                "sql" => plan.generated_sql_cursor_migration.clone(),
                "python" => plan.generated_python_worker_script.clone(),
                _ => DbEnvelopeScanner::format_markdown(&plan),
            };
            if let Some(out_path) = output {
                let saved = write_validated_output(&out_path, out_str.as_bytes(), "DB migration plan");
                println!("Migration plan saved to '{}'.", saved);
            } else {
                println!("{}", out_str);
            }
        }

        Commands::Watch { path, debounce_ms, once } => {
            let safe_target = match pqcanary_core::api::validate_existing_local_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: Target path error: {}", e.description);
                    process::exit(1);
                }
            };
            println!("Initializing continuous watch on '{}' (debounce: {}ms)...", safe_target, debounce_ms);
            let mut snapshot = WorkspaceWatcher::initialize_snapshot(&safe_target);
            let initial_target = safe_target.clone();
            let initial_findings = tokio::task::spawn_blocking(move || {
                MasterOrchestrator::new(&initial_target).execute_full_scan()
            })
            .await
            .unwrap_or_default();
            snapshot.active_findings = initial_findings.clone();
            println!(
                "Tracking {} files across workspace (baseline: {} findings).",
                snapshot.files.len(),
                snapshot.active_findings.len()
            );

            if once {
                let delta = WorkspaceWatcher::evaluate_cycle(&mut snapshot, &initial_findings);
                println!("{}", WorkspaceWatcher::format_markdown(&delta));
            } else {
                let safe_debounce = debounce_ms.max(50);
                println!("Continuous daemon started (debounce {}ms). Press Ctrl+C to terminate.", safe_debounce);
                loop {
                    tokio::time::sleep(std::time::Duration::from_millis(safe_debounce)).await;
                    let probe = WorkspaceWatcher::initialize_snapshot(&safe_target);
                    let fs_changed = probe.files.len() != snapshot.files.len()
                        || probe.files.iter().any(|(k, v)| {
                            snapshot.files.get(k).is_none_or(|prev| {
                                prev.mtime_secs != v.mtime_secs
                                    || prev.mtime_nanos != v.mtime_nanos
                                    || prev.file_size_bytes != v.file_size_bytes
                            })
                        });
                    if !fs_changed {
                        continue;
                    }
                    let scan_target = safe_target.clone();
                    let findings = tokio::task::spawn_blocking(move || {
                        MasterOrchestrator::new(&scan_target).execute_full_scan()
                    })
                    .await
                    .unwrap_or_default();
                    let delta = WorkspaceWatcher::evaluate_cycle(&mut snapshot, &findings);
                    if !delta.dirty_files_detected.is_empty() || delta.new_vulnerabilities_count > 0 || delta.resolved_vulnerabilities_count > 0 {
                        println!("\n{}", WorkspaceWatcher::format_markdown(&delta));
                    }
                }
            }
        }

        Commands::KerberosAudit { path, format, output } => {
            let raw_conf = read_validated_text(&path, "Kerberos config");
            let rep = KerberosPkinitAuditor::audit_config(&path, &raw_conf);
            let out_str = match format.to_lowercase().as_str() {
                "json" => serde_json::to_string_pretty(&rep).unwrap_or_default(),
                "conf" => rep.recommended_krb5_conf.clone(),
                _ => KerberosPkinitAuditor::format_markdown(&rep),
            };
            if let Some(out_path) = output {
                let saved = write_validated_output(&out_path, out_str.as_bytes(), "Kerberos configuration");
                println!("Hardened configuration saved to '{}'.", saved);
            } else {
                println!("{}", out_str);
            }
        }

        Commands::BinaryPatch(args) => {
            let BinaryPatchArgs { binary_path, output, target_symbol, replacement_symbol, shim_output } = *args;
            let data = read_validated_bytes(&binary_path, "target binary");
            let (res, patched_bytes) = BinaryPatcher::patch_binary(&binary_path, &data, Some((&target_symbol, &replacement_symbol)));
            if let Some(out_bin) = output {
                if res.is_successful && !patched_bytes.is_empty() {
                    let saved = write_validated_output(&out_bin, &patched_bytes, "patched binary");
                    println!("Patched executable written to '{}'.", saved);
                } else {
                    eprintln!("WARN: Binary patch made no changes; '{}' was not written.", out_bin);
                }
            }
            if let Some(out_shim) = shim_output {
                let saved = write_validated_output(&out_shim, res.companion_forwarder_c_source.as_bytes(), "companion shim");
                println!("Companion C shim source written to '{}'.", saved);
            }
            println!("{}", BinaryPatcher::format_markdown(&res));
            if !res.is_successful {
                process::exit(1);
            }
        }

        Commands::Pkcs11Interrogate { path, format } => {
            let safe_path = match pqcanary_core::api::validate_existing_local_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: PKCS#11 module path rejected: {}", e.description);
                    process::exit(1);
                }
            };
            let rep = match Pkcs11Interrogator::interrogate_live_module(&safe_path) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("FAIL: PKCS#11 interrogation failed: {}", e);
                    process::exit(1);
                }
            };
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", Pkcs11Interrogator::format_markdown(&rep)),
            }
        }

        Commands::CbomDatalake { cbom_path, repo, format } => {
            let cbom_str = read_validated_text(&cbom_path, "CBOM");
            let plan = CbomDatalakeEngine::plan_datalake_integration(&repo, &cbom_str);
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&plan).unwrap_or_default()),
                "postgres" => println!("{}", plan.postgresql_schema_ddl),
                "clickhouse" => println!("{}", plan.clickhouse_schema_ddl),
                "inserts" => println!("{}", plan.generated_batch_inserts_sql),
                _ => println!("{}", CbomDatalakeEngine::format_markdown(&plan)),
            }
        }

        Commands::PqcLatencyProfile { target, samples, rtt, format } => {
            let rep = if let Some(explicit_rtt) = rtt {
                PqcLatencyProfiler::profile_endpoint(&target, samples, Some(explicit_rtt))
            } else {
                match PqcLatencyProfiler::profile_endpoint_live(&target, samples).await {
                    Ok(live) => live,
                    Err(e) => {
                        eprintln!("FAIL: Live PQC latency probe failed for '{}': {} (pass --rtt <ms> for analytical model)", target, e);
                        process::exit(1);
                    }
                }
            };
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", PqcLatencyProfiler::format_markdown(&rep)),
            }
        }

        Commands::VerifyPatch(args) => {
            let VerifyPatchArgs { original_binary, patched_binary, format, smt_output, lean_output } = *args;
            let orig_data = read_validated_bytes(&original_binary, "original binary");
            let patched_data = read_validated_bytes(&patched_binary, "patched binary");

            let rep = BinaryTranslationValidator::validate_translation(&original_binary, &orig_data, &patched_binary, &patched_data);

            if let Some(out_smt) = smt_output {
                let saved = write_validated_output(&out_smt, rep.z3_smt_lib2_proof.as_bytes(), "Z3 SMT-LIB2 proof");
                println!("Z3 SMT-LIB2 proof formula saved to '{}'.", saved);
            }
            if let Some(out_lean) = lean_output {
                let saved = write_validated_output(&out_lean, rep.lean4_equivalence_theorem.as_bytes(), "Lean 4 equivalence theorem");
                println!("Lean 4 equivalence theorem saved to '{}'.", saved);
            }

            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", BinaryTranslationValidator::format_markdown(&rep)),
            }
        }

        Commands::DynamicSymbols { path, format, hook_output } => {
            let content = read_validated_dir_or_file_text(&path, "dynamic symbol target", &["c", "h", "cpp", "rs", "s", "asm", "txt", "dis"]);
            let rep = DynamicSymbolInterceptor::audit_source(&path, &content);
            if let Some(out_hook) = hook_output {
                let saved = write_validated_output(&out_hook, rep.generated_ld_preload_c_hook.as_bytes(), "LD_PRELOAD hook");
                println!("LD_PRELOAD interceptor saved to '{}'.", saved);
            }
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", DynamicSymbolInterceptor::format_markdown(&rep)),
            }
        }

        Commands::PqcAcme(args) => {
            let PqcAcmeArgs { domain, algo, directory, challenge, live_directory, real_csr, key_out, format, output } = *args;
            if live_directory {
                match PqcAcmeEnrollmentEngine::probe_acme_directory_live(&directory).await {
                    Ok(live_rep) => {
                        let out_str = match format.to_lowercase().as_str() {
                            "json" => serde_json::to_string_pretty(&live_rep).unwrap_or_default(),
                            _ => format!(
                                "Live ACME Directory Probe ({}): HTTP {} | ARI RFC 9773: {} | Replay-Nonce: {} | Profiles: {:?}",
                                live_rep.directory_url,
                                live_rep.http_status,
                                live_rep.ari_rfc9773_supported,
                                live_rep.replay_nonce_verified,
                                live_rep.profiles
                            ),
                        };
                        if let Some(out_path) = output {
                            let saved = write_validated_output(&out_path, out_str.as_bytes(), "ACME live probe");
                            println!("ACME live probe saved to '{}'.", saved);
                        } else {
                            println!("{}", out_str);
                        }
                        return;
                    }
                    Err(e) => {
                        eprintln!("FAIL: Live ACME directory probe failed: {}", e);
                        process::exit(1);
                    }
                }
            }
            if real_csr {
                let key_path_opt = key_out.as_deref().map(|kp| {
                    match pqcanary_core::api::validate_local_path(kp) {
                        Ok(safe) => std::path::PathBuf::from(safe),
                        Err(e) => {
                            eprintln!("FAIL: Invalid --key-out path '{}': {}", kp, e.description);
                            process::exit(1);
                        }
                    }
                });
                match PqcAcmeEnrollmentEngine::generate_real_pqc_csr(&domain, &algo, key_path_opt.as_deref()) {
                    Ok(res) => {
                        let out_str = match format.to_lowercase().as_str() {
                            "json" => serde_json::to_string_pretty(&res).unwrap_or_default(),
                            _ => res.csr_pem.clone(),
                        };
                        if let Some(out_path) = output {
                            let saved = write_validated_output(&out_path, out_str.as_bytes(), "FIPS 204 CSR");
                            println!("Verified {} CSR saved to '{}'.", res.algorithm, saved);
                        } else {
                            println!("{}", out_str);
                        }
                        return;
                    }
                    Err(e) => {
                        eprintln!("FAIL: Real FIPS 204 CSR generation failed: {}", e);
                        process::exit(1);
                    }
                }
            }

            let plan = PqcAcmeEnrollmentEngine::plan_enrollment(&domain, &algo, &directory, &challenge);
            let out_str = match format.to_lowercase().as_str() {
                "json" => serde_json::to_string_pretty(&plan).unwrap_or_default(),
                "k8s" => plan.generated_k8s_cert_manager_crd.clone(),
                "vault" => plan.generated_vault_acme_role_hcl.clone(),
                "csr" => plan.generated_pkcs10_csr_pem.clone(),
                _ => PqcAcmeEnrollmentEngine::format_markdown(&plan),
            };
            if let Some(out_path) = output {
                let saved = write_validated_output(&out_path, out_str.as_bytes(), "ACME manifest");
                println!("Manifest saved to '{}'.", saved);
            } else {
                println!("{}", out_str);
            }
        }

        Commands::QrngEntropy(args) => {
            let QrngEntropyArgs { source, sample_file, live_os, device, bytes, format } = *args;
            let rep = if let Some(ref fpath) = sample_file {
                let data = read_validated_bytes(fpath, "QRNG sample");
                if data.is_empty() {
                    eprintln!("FAIL: QRNG sample file '{}' is empty.", fpath);
                    process::exit(1);
                }
                QrngEntropyEvaluator::evaluate_sample(&source, &data)
            } else if live_os || device.is_some() {
                if !(64..=1_048_576).contains(&bytes) {
                    eprintln!("FAIL: --bytes must be between 64 and 1,048,576.");
                    process::exit(1);
                }
                let safe_device: Option<String> = match device.as_deref() {
                    Some(dp) if matches!(dp, "/dev/hwrng" | "/dev/urandom" | "/dev/random") => Some(dp.to_string()),
                    Some(dp) => match pqcanary_core::api::validate_existing_local_path(dp) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            eprintln!("FAIL: RNG device path rejected: {}", e.description);
                            process::exit(1);
                        }
                    },
                    None => None,
                };
                match QrngEntropyEvaluator::sample_hardware_or_os_entropy(safe_device.as_deref(), bytes) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("FAIL: Live entropy sampling failed: {}", e);
                        process::exit(1);
                    }
                }
            } else {
                eprintln!("FAIL: Provide a <sample_file>, --live-os, or --device <path>.");
                process::exit(1);
            };
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", QrngEntropyEvaluator::format_markdown(&rep)),
            }
        }

        Commands::CmvpAttest { module, firmware, format } => {
            let rep = CmvpFirmwareRegistry::attest_module(&module, &firmware);
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", CmvpFirmwareRegistry::format_markdown(&rep)),
            }
        }

        Commands::KmipWire(args) => {
            let KmipWireArgs { algo, length, endpoint, plaintext, format } = *args;
            let wire = KmipWireProtocol::encode_create_key_pair_request(&algo, length);
            let rep = if let Some(ref ep) = endpoint {
                match KmipWireProtocol::send_kmip_request(ep, &wire, !plaintext).await {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("FAIL: Live KMIP request to '{}' failed: {}", ep, e);
                        process::exit(1);
                    }
                }
            } else {
                KmipWireProtocol::decode_response_frame(&wire)
            };
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                _ => println!("{}", KmipWireProtocol::format_markdown(&rep)),
            }
        }

        Commands::Dataflow { path, format } => {
            let safe_path = match pqcanary_core::api::validate_existing_local_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: Invalid dataflow target '{}': {}", path, e.description);
                    process::exit(1);
                }
            };
            let target_p = Path::new(&safe_path);
            let mut files: Vec<(String, String)> = Vec::new();
            if target_p.is_file() {
                if let Ok(meta) = fs::metadata(target_p) {
                    if meta.len() > 2 * 1024 * 1024 {
                        eprintln!("FAIL: Target file '{}' exceeds the 2 MiB single-file dataflow analysis limit.", safe_path);
                        process::exit(1);
                    }
                }
                if let Ok(src) = fs::read_to_string(target_p) {
                    files.push((safe_path.clone(), src));
                }
            } else {
                let walker = pqcanary_core::scanner::walker::MonorepoWalker::new(&safe_path);
                for fp in walker.collect_files() {
                    if let Ok(meta) = fs::metadata(&fp) {
                        if meta.len() > 2 * 1024 * 1024 {
                            continue;
                        }
                    }
                    if let Ok(src) = fs::read_to_string(&fp) {
                        files.push((fp.to_string_lossy().to_string(), src));
                    }
                }
            }
            let report = pqcanary_core::scanner::dataflow_engine::InterproceduralDataflowEngine::analyze_files(&files);
            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default()),
                "markdown" | "md" => {
                    println!("# Interprocedural Cryptographic Dataflow Audit\n");
                    println!("- **Files Analyzed:** {}", report.files_analyzed);
                    println!("- **Functions Indexed:** {}", report.functions_indexed);
                    println!("- **Types Indexed:** {} | **Templates Instantiated:** {} | **Points-To Aliases:** {}", report.types_indexed, report.templates_instantiated, report.points_to_aliases_resolved);
                    println!("- **Call-Graph Edges:** {} (virtual dispatch: {})", report.call_graph_edges, report.virtual_dispatch_edges);
                    println!("- **Taint Findings:** {}\n", report.findings.len());
                    for f in &report.findings {
                        println!("- **[{}]** `{}:{}` (`{}`) — {} ({} hop(s)): `{}`", f.severity, f.sink_file, f.sink_line, f.sink_api, f.taint_label, f.hops, f.provenance_chain.join(" => "));
                    }
                }
                _ => {
                    println!("PQCanary 8-Language Interprocedural Dataflow Analysis");
                    println!(
                        "  Files: {} | Functions: {} | Types: {} | Templates: {} | Aliases: {} | Edges: {} | Findings: {}",
                        report.files_analyzed,
                        report.functions_indexed,
                        report.types_indexed,
                        report.templates_instantiated,
                        report.points_to_aliases_resolved,
                        report.call_graph_edges,
                        report.findings.len()
                    );
                    for f in &report.findings {
                        println!("  [{}] {}:{} -> {} ({}, {} hop(s))", f.severity, f.sink_file, f.sink_line, f.sink_api, f.taint_label, f.hops);
                        println!("       Provenance: {}", f.provenance_chain.join(" => "));
                    }
                }
            }
        }

        Commands::IrScan { path, format } => {
            let safe_path = match pqcanary_core::api::validate_existing_local_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: Invalid compiler-IR/bytecode target '{}': {}", path, e.description);
                    process::exit(1);
                }
            };
            let target_p = Path::new(&safe_path);
            let mut ll_mods: Vec<(String, String)> = Vec::new();
            let mut all_findings: Vec<pqcanary_core::scanner::orchestrator::ComprehensiveFinding> = Vec::new();
            let mut classes_total = 0usize;
            let mut ir_funcs_total = 0usize;

            let inspect_file = |fp: &Path,
                                ll_mods: &mut Vec<(String, String)>,
                                all_findings: &mut Vec<pqcanary_core::scanner::orchestrator::ComprehensiveFinding>,
                                classes_total: &mut usize| {
                let ext = fp.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
                if let Ok(meta) = fs::metadata(fp) {
                    if meta.len() > 50 * 1024 * 1024 {
                        return;
                    }
                }
                if ext == "ll" {
                    if let Ok(src) = fs::read_to_string(fp) {
                        ll_mods.push((fp.to_string_lossy().to_string(), src));
                    }
                } else if ext == "class" {
                    if let Ok(bytes) = fs::read(fp) {
                        if let Ok(rep) = pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_class_bytes(
                            &fp.to_string_lossy(),
                            &bytes,
                        ) {
                            *classes_total += rep.classes_analyzed;
                            all_findings.extend(
                                pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep),
                            );
                        }
                    }
                } else if ext == "jar" || ext == "war" {
                    if let Ok(bytes) = fs::read(fp) {
                        if let Ok(rep) = pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_jar_bytes(
                            &fp.to_string_lossy(),
                            &bytes,
                        ) {
                            *classes_total += rep.classes_analyzed;
                            all_findings.extend(
                                pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep),
                            );
                        }
                    }
                }
            };

            if target_p.is_file() {
                inspect_file(target_p, &mut ll_mods, &mut all_findings, &mut classes_total);
            } else {
                let walker = pqcanary_core::scanner::walker::MonorepoWalker::new(&safe_path);
                for fp in walker.collect_files() {
                    inspect_file(&fp, &mut ll_mods, &mut all_findings, &mut classes_total);
                }
            }
            if !ll_mods.is_empty() {
                let ir_rep = pqcanary_core::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::analyze_modules(&ll_mods);
                ir_funcs_total = ir_rep.functions_analyzed;
                all_findings.extend(
                    pqcanary_core::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::to_comprehensive_findings(&ir_rep),
                );
            }

            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&all_findings).unwrap_or_default()),
                "sarif" => {
                    let sarif = pqcanary_core::scanner::sarif::SarifGenerator::generate_sarif(&all_findings, Some(&safe_path));
                    println!("{}", pqcanary_core::scanner::sarif::SarifGenerator::to_json(&sarif));
                }
                _ => {
                    println!("PQCanary Compiler-IR (LLVM SSA) & JVM Bytecode Analysis");
                    println!(
                        "  LLVM IR Modules: {} ({} funcs) | JVM Classes: {} | Findings: {}",
                        ll_mods.len(),
                        ir_funcs_total,
                        classes_total,
                        all_findings.len()
                    );
                    for f in &all_findings {
                        println!("  [{}] {}:{} — {}", f.severity, f.file_path, f.line_number, f.description);
                    }
                }
            }
        }

        Commands::TelemetryIngest { trace_file, cbom, format } => {
            let jsonl = read_validated_text(&trace_file, "telemetry trace");
            let safe_path = pqcanary_core::api::validate_existing_local_path(&trace_file)
                .unwrap_or_else(|_| trace_file.clone());
            let report = pqcanary_core::scanner::runtime_telemetry::RuntimeTelemetryEngine::ingest_jsonl(&jsonl);
            let findings = pqcanary_core::scanner::runtime_telemetry::RuntimeTelemetryEngine::to_comprehensive_findings(&report);
            let qramm = pqcanary_core::scanner::qramm::QrammEngine::calculate_score(&findings);

            if let Some(cbom_out) = cbom {
                let doc = CbomGenerator::generate_cbom(&findings, &safe_path);
                let json_bytes = serde_json::to_string_pretty(&doc).unwrap_or_default();
                let saved = write_validated_output(&cbom_out, json_bytes.as_bytes(), "Runtime CBOM");
                eprintln!("pqcanary: Runtime CycloneDX 1.7 CBOM saved to '{}'.", saved);
            }

            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                    "telemetry_report": report,
                    "qramm": qramm,
                    "findings_count": findings.len(),
                })).unwrap_or_default()),
                _ => {
                    println!("PQCanary Live Runtime Telemetry Ingestion Report");
                    println!("  Events Ingested: {} (skipped malformed: {})", report.total_events_ingested, report.malformed_lines_skipped);
                    println!("  Agents Observed: {} | Processes: {}", report.agents_observed.join(", "), report.processes_observed.join(", "));
                    println!("  Posture: Safe PQC={} | Hybrid PQC={} | Strong Symmetric={} | Quantum-Vulnerable={} | Broken={} | Enforced={}", report.safe_pqc_count, report.hybrid_pqc_count, report.symmetric_strong_count, report.classical_quantum_vulnerable_count, report.broken_classical_count, report.enforced_overrides_count);
                    println!("  Runtime PQC Readiness: {:.1}% | QRAMM Score: {:.1}% ({})", report.pqc_readiness_pct, qramm.readiness_score, qramm.posture_level);
                    for u in &report.usages {
                        println!("  [{:8}] ({}/{}) {}('{}') x{} -> {:?}", u.severity, u.agent, u.comm, u.api, u.algorithm, u.call_count, u.classification);
                    }
                }
            }
            if report.total_events_ingested == 0 && report.malformed_lines_skipped > 0 {
                eprintln!("FAIL: Telemetry trace contained 0 valid JSONL events ({} malformed line(s) skipped).", report.malformed_lines_skipped);
                process::exit(1);
            }
        }

        Commands::MtcVerify { proof_file, consistency, format } => {
            let safe_path = match pqcanary_core::api::validate_existing_local_path(&proof_file) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: Invalid MTC proof file '{}': {}", proof_file, e.description);
                    process::exit(1);
                }
            };
            let raw = match fs::read_to_string(&safe_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("FAIL: Could not read MTC proof file '{}': {}", safe_path, e);
                    process::exit(1);
                }
            };
            if consistency {
                let proof: pqcanary_core::scanner::mtc_verifier::MtcConsistencyProof = match serde_json::from_str(&raw) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("FAIL: Invalid MtcConsistencyProof JSON: {}", e);
                        process::exit(1);
                    }
                };
                match pqcanary_core::scanner::mtc_verifier::MtcVerifier::verify_consistency_proof(&proof) {
                    Ok(res) => {
                        if format.eq_ignore_ascii_case("json") {
                            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                        } else {
                            println!("MTC Consistency Proof ({} -> {}): {} — {}", res.first_tree_size, res.second_tree_size, if res.verified { "VERIFIED" } else { "FAILED" }, res.details);
                        }
                        if !res.verified {
                            process::exit(1);
                        }
                    }
                    Err(e) => {
                        eprintln!("FAIL: MTC consistency verification error: {}", e);
                        process::exit(1);
                    }
                }
            } else {
                let proof: pqcanary_core::scanner::mtc_verifier::MtcInclusionProof = match serde_json::from_str(&raw) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("FAIL: Invalid MtcInclusionProof JSON: {}", e);
                        process::exit(1);
                    }
                };
                match pqcanary_core::scanner::mtc_verifier::MtcVerifier::verify_inclusion_proof(&proof) {
                    Ok(res) => {
                        if format.eq_ignore_ascii_case("json") {
                            println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
                        } else {
                            println!("MTC Inclusion Proof (leaf {}/{}): {} — {}", res.leaf_index, res.tree_size, if res.verified { "VERIFIED" } else { "FAILED" }, res.details);
                        }
                        if !res.verified {
                            process::exit(1);
                        }
                    }
                    Err(e) => {
                        eprintln!("FAIL: MTC inclusion verification error: {}", e);
                        process::exit(1);
                    }
                }
            }
        }

        Commands::KeystoreScan { path, format } => {
            let safe_path = match pqcanary_core::api::validate_existing_local_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("FAIL: Keystore path error: {}", e.description);
                    process::exit(1);
                }
            };
            let target_p = Path::new(&safe_path);
            let mut reports: Vec<pqcanary_core::scanner::keystore_scanner::KeystoreAuditReport> = Vec::new();
            let mut all_findings: Vec<pqcanary_core::scanner::orchestrator::ComprehensiveFinding> = Vec::new();

            let inspect_ks = |fp: &Path, reports: &mut Vec<pqcanary_core::scanner::keystore_scanner::KeystoreAuditReport>, all_findings: &mut Vec<pqcanary_core::scanner::orchestrator::ComprehensiveFinding>| {
                if let Ok(m) = fs::metadata(fp) {
                    if m.len() > 20 * 1024 * 1024 {
                        return;
                    }
                }
                let ext = fp.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
                let fname = fp.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
                let is_bin_ks = matches!(ext.as_str(), "jks" | "jceks" | "p12" | "pfx" | "p7b" | "p7c" | "spc");
                let is_text_ks = ext == "pub"
                    || fname == "authorized_keys"
                    || fname == "authorized_keys2"
                    || fname.starts_with("id_rsa")
                    || fname.starts_with("id_dsa")
                    || fname.starts_with("id_ecdsa")
                    || fname.starts_with("id_ed25519")
                    || matches!(ext.as_str(), "yaml" | "yml" | "pem");
                if is_bin_ks {
                    if let Ok(bytes) = fs::read(fp) {
                        let rep = pqcanary_core::scanner::keystore_scanner::KeystoreScanner::scan_binary_keystore(&fp.to_string_lossy(), &bytes);
                        all_findings.extend(rep.findings.clone());
                        reports.push(rep);
                    }
                } else if is_text_ks {
                    if let Ok(text) = fs::read_to_string(fp) {
                        let rep = pqcanary_core::scanner::keystore_scanner::KeystoreScanner::scan_text_keystore(fp, &text);
                        if rep.entries_inspected > 0 || !rep.findings.is_empty() {
                            all_findings.extend(rep.findings.clone());
                            reports.push(rep);
                        }
                    }
                }
            };

            if target_p.is_file() {
                if let Ok(bytes) = fs::read(target_p) {
                    let rep = pqcanary_core::scanner::keystore_scanner::KeystoreScanner::scan_binary_keystore(&safe_path, &bytes);
                    all_findings.extend(rep.findings.clone());
                    reports.push(rep);
                }
            } else {
                let walker = pqcanary_core::scanner::walker::MonorepoWalker::new(&safe_path);
                for fp in walker.collect_files() {
                    inspect_ks(&fp, &mut reports, &mut all_findings);
                }
            }

            match format.to_lowercase().as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                    "containers_inspected": reports.len(),
                    "reports": reports,
                    "findings": all_findings,
                })).unwrap_or_default()),
                "sarif" => {
                    let sarif = SarifGenerator::generate_sarif(&all_findings, Some(&safe_path));
                    println!("{}", SarifGenerator::to_json(&sarif));
                }
                _ => {
                    println!("PQCanary Enterprise Keystore & Credential Container Audit");
                    println!("  Containers Inspected: {} | Findings: {}", reports.len(), all_findings.len());
                    for r in &reports {
                        println!("  [{}] {} ({} entries, {} findings)", r.container_format, r.path, r.entries_inspected, r.findings.len());
                    }
                    for f in &all_findings {
                        println!("  [{}] {}:{} — {}", f.severity, f.file_path, f.line_number, f.description);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_subcommand_parsing_and_severity_rank() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        assert!(Cli::try_parse_from(["pqcanary", "mtu", "ML-DSA-87", "--mtu", "1500"]).is_ok());
        assert!(Cli::try_parse_from(["pqcanary", "mtu", "--algorithm", "ML-DSA-87"]).is_err());

        let parsed_scan = Cli::try_parse_from(["pqcanary", "scan", ".", "--fail-on", "new"]).unwrap();
        match parsed_scan.command {
            Commands::Scan(args) => {
                assert_eq!(args.fail_on.as_deref(), Some("new"));
                assert!(args.baseline.is_none());
            }
            other => panic!("unexpected command parsed: {:?}", other),
        }

        let parsed_dg = Cli::try_parse_from(["pqcanary", "downgrade", "example.com:443", "--offline", "--strict"]).unwrap();
        match parsed_dg.command {
            Commands::Downgrade { offline, strict, .. } => {
                assert!(offline);
                assert!(strict);
            }
            other => panic!("unexpected command parsed: {:?}", other),
        }

        assert!(severity_rank("CRITICAL") > severity_rank("HIGH"));
        assert!(severity_rank("HIGH") > severity_rank("MEDIUM"));
        assert!(severity_rank("MEDIUM") > severity_rank("LOW"));
        assert!(severity_rank("LOW") > severity_rank("INFO"));

        assert!(is_valid_fail_on(""));
        assert!(is_valid_fail_on("none"));
        assert!(is_valid_fail_on("NEW"));
        assert!(is_valid_fail_on("high"));
        assert!(!is_valid_fail_on("unknown_gate"));

        assert_eq!(decode_strict_hex("0xde ad be ef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(decode_strict_hex("").is_err());
        assert!(decode_strict_hex("abc").is_err());
        assert!(decode_strict_hex("zzzz").is_err());

        assert!(Cli::try_parse_from(["pqcanary", "rules", "--severity", "ALL"]).is_ok());
        assert!(Cli::try_parse_from(["pqcanary", "dataflow", ".", "--format", "json"]).is_ok());
        assert!(Cli::try_parse_from(["pqcanary", "telemetry-ingest", "trace.jsonl", "--cbom", "out.json"]).is_ok());
        assert!(Cli::try_parse_from(["pqcanary", "mtc-verify", "proof.json", "--consistency"]).is_ok());
        assert!(Cli::try_parse_from(["pqcanary", "acme-enroll", "example.com", "--live-directory"]).is_ok());
        assert!(Cli::try_parse_from(["pqcanary", "acme-enroll", "example.com", "--real-csr"]).is_ok());
        assert!(Cli::try_parse_from(["pqcanary", "keystore-scan", "truststore.jks", "--format", "json"]).is_ok());
        assert!(Cli::try_parse_from(["pqcanary", "probe", "mail.example.com", "--starttls", "smtp"]).is_ok());
        assert!(Cli::try_parse_from(["pqcanary", "probe", "203.0.113.0/28", "--concurrency", "4"]).is_ok());
        assert!(Cli::try_parse_from(["pqcanary", "cloud-kms", "--live-vault", "https://vault.example.com:8200", "--vault-mount", "transit"]).is_ok());
        assert!(Cli::try_parse_from(["pqcanary", "cloud-kms", "--live-aws", "--region", "us-east-1"]).is_ok());
    }
}


