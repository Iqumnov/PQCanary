//! PQCanary MCP Server
//!
//! Implements the Model Context Protocol (MCP) JSON-RPC 2.0 specification over stdio.
//! This allows AI agents (Claude, GPT, Gemini via MCP clients) to invoke PQCanary's
//! cryptographic security engines directly.
//!
//! Transport: stdio (standard MCP transport)
//! Protocol:  JSON-RPC 2.0
//! Spec:      https://modelcontextprotocol.io/docs/concepts/architecture
//!
//! Usage:
//!   pqcanary-mcp
//!
//! The server reads JSON-RPC requests from stdin and writes responses to stdout.
//! All log/diagnostic output goes to stderr to avoid corrupting the JSON stream.

#![forbid(unsafe_code)]
#![allow(clippy::needless_bool, clippy::needless_range_loop)]
#![recursion_limit = "512"]

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

// ─── JSON-RPC 2.0 Types ───────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    id: Option<Value>,
    method: String,
    params: Option<Value>,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self { jsonrpc: "2.0", id, result: Some(result), error: None }
    }
    fn err(id: Value, code: i64, msg: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError { code, message: msg.into() }),
        }
    }
}

// ─── MCP Tool Definitions ─────────────────────────────────────────────────────

fn tool_list() -> Value {
    let list = json!({
        "tools": [
            {
                "name": "scan_directory",
                "description": "Run the full PQCanary multi-engine cryptographic security scan on a local directory. Detects: hardcoded secrets, weak algorithms (MD5/SHA1/DES/RC4), unmasked DPA targets, FFI memory leaks, cognitively complex crypto code, and quantum-vulnerable primitives.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Absolute or relative path to the directory to scan."
                        }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "scan_github_repository",
                "description": "Clone a public GitHub, GitLab, or Bitbucket repository and run the full PQCanary multi-engine cryptographic security scan. Supports URLs like: https://github.com/owner/repo. Requires git on PATH or will fall back to HTTP zip download.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "Public Git repository URL, e.g. 'https://github.com/expressjs/express'"
                        }
                    },
                    "required": ["url"]
                }
            },
            {
                "name": "analyze_snippet",
                "description": "Run concolic symbolic execution (Tree-sitter SSA lift + Z3 SMT solver) on a code snippet to mathematically prove whether buffer overflows or other vulnerabilities are reachable. Requires z3 on PATH.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "snippet": {
                            "type": "string",
                            "description": "JavaScript or TypeScript source code to analyze."
                        }
                    },
                    "required": ["snippet"]
                }
            },
            {
                "name": "classify_algorithm",
                "description": "Classify a cryptographic algorithm against NIST post-quantum standards. Returns whether it is Post-Quantum Safe (Kyber, Dilithium, Falcon, AES-256), Quantum-Vulnerable (RSA, ECDSA, ECDH), or Classically Broken (MD5, SHA-1).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "algorithm": {
                            "type": "string",
                            "description": "Algorithm name, e.g. 'Kyber512', 'RSA-2048', 'AES-256-GCM', 'MD5', 'SHA1', 'ECDSA', 'Dilithium3'"
                        }
                    },
                    "required": ["algorithm"]
                }
            },
            {
                "name": "generate_hott_proof",
                "description": "Export a Lean 4 formal proof file proving security invariants (injectivity, round-trip correctness, IND-CPA semantic security) for a cryptographic algorithm using Homotopy Type Theory.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "algorithm": {
                            "type": "string",
                            "description": "Algorithm name, e.g. 'AES128', 'AES256', 'Kyber512', 'ChaCha20'"
                        }
                    },
                    "required": ["algorithm"]
                }
            },
            {
                "name": "analyze_thermodynamics",
                "description": "Compute the Landauer thermodynamic limit and assess thermal side-channel risk for a model cryptographic circuit. Determines if the heat dissipation is detectable by IR cameras or Peltier sensors (threshold: 1 femtojoule).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "total_gates": {
                            "type": "integer",
                            "description": "Total number of logic gates in the circuit (e.g. 10000 for AES-128).",
                            "default": 10000
                        },
                        "erased_bits": {
                            "type": "integer",
                            "description": "Number of irreversible (information-erasing) gate operations per clock cycle (e.g. 4000).",
                            "default": 4000
                        }
                    },
                    "required": []
                }
            },
            {
                "name": "generate_patch",
                "description": "Apply automated cryptographic remediation rules to source code. Detects and fixes: MD5→SHA-256, SHA1→SHA-256, DES→AES-256-GCM, RC4→ChaCha20, ECB mode→GCM mode, Math.random()→crypto.getRandomValues(), JWT algorithm:none→ES256. Returns a unified diff and the patched source.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "file_path": {
                            "type": "string",
                            "description": "File path (used in the diff header, does not need to exist)"
                        },
                        "source": {
                            "type": "string",
                            "description": "Raw source code to analyze and patch"
                        }
                    },
                    "required": ["file_path", "source"]
                }
            },
            {
                "name": "run_memory_sandbox",
                "description": "Run the formal WebAssembly linear memory sandbox test. Demonstrates detection of heap overflow and use-after-free vulnerabilities via the paged memory safety model.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "required": []
                }
            },
            {
                "name": "compute_halstead_metrics",
                "description": "Compute Halstead software complexity metrics (Volume, Difficulty, Effort, Estimated Bugs) and McCabe cyclomatic complexity for a source code snippet. High complexity indicates the code is hard to audit for cryptographic correctness.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "snippet": {
                            "type": "string",
                            "description": "Source code to analyze for cognitive complexity."
                        }
                    },
                    "required": ["snippet"]
                }
            },
            {
                "name": "generate_cbom",
                "description": "Generate a CycloneDX 1.7 Cryptographic Bill of Materials (CBOM) JSON document for a codebase directory or remote URL.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Directory path or website URL to generate CBOM for."
                        }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "probe_tls_endpoint",
                "description": "Perform an active binary TLS 1.3 (or STARTTLS for smtp/imap/pop3/postgres/ldap, or bounded IPv4 CIDR /24..=/32 sweep) ClientHello handshake probe to verify Post-Quantum hybrid key exchange (ML-KEM-768 0x11ec).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "Target hostname, URL, host:port, or IPv4 CIDR /24..=/32 (e.g. 'cloudflare.com', 'mail.example.com:587', '203.0.113.0/28')"
                        },
                        "starttls": {
                            "type": "string",
                            "description": "Optional STARTTLS protocol upgrade prior to TLS handshake: 'smtp', 'imap', 'pop3', 'postgres', or 'ldap'."
                        },
                        "port": {
                            "type": "integer",
                            "description": "Optional port override."
                        }
                    },
                    "required": ["target"]
                }
            },
            {
                "name": "probe_ssh_endpoint",
                "description": "Perform an active binary SSH 2.0 transport handshake probe to evaluate server key exchange (sntrup761, mlkem768) and determine post-quantum resilience.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "Target SSH hostname, URL, or host:port (e.g. 'github.com', 'ssh.example.com:22')"
                        }
                    },
                    "required": ["target"]
                }
            },
            {
                "name": "generate_sarif",
                "description": "Generate an OASIS SARIF v2.1.0 JSON document from code scan findings for direct integration into GitHub Code Scanning and CI pipelines.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Directory path, Git URL, or website URL to scan and produce SARIF for."
                        }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "generate_report",
                "description": "Generate a rich multi-format security audit report (standalone HTML dashboard, GitHub PR Markdown comment table, or RFC 4180 CSV export).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Directory path or website URL to generate report for."
                        },
                        "format": {
                            "type": "string",
                            "description": "Output format: 'html', 'markdown', or 'csv' (default: 'html')",
                            "enum": ["html", "markdown", "csv"]
                        }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "compare_baseline",
                "description": "Compare current scan findings against a baseline report to detect newly introduced security regressions and resolved issues.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "current_path": {
                            "type": "string",
                            "description": "Path to scan for current findings."
                        },
                        "baseline_path": {
                            "type": "string",
                            "description": "Path to baseline JSON or SARIF report file."
                        }
                    },
                    "required": ["current_path", "baseline_path"]
                }
            },
            {
                "name": "diff_codebases",
                "description": "Perform a differential cryptographic regression analysis between two codebases, branches, directories, or baseline snapshots. Categorizes findings into new regressions, existing issues, and resolved vulnerabilities.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "base_path": {
                            "type": "string",
                            "description": "Path to base directory, Git repository, or baseline file (Snapshot A)."
                        },
                        "target_path": {
                            "type": "string",
                            "description": "Path to comparison directory, Git repository, or scan findings (Snapshot B)."
                        }
                    },
                    "required": ["base_path", "target_path"]
                }
            },
            {
                "name": "audit_cbom_policy",
                "description": "Evaluate a codebase's CycloneDX 1.7 Cryptographic Bill of Materials (CBOM) against automated OPA-style post-quantum policies (NIST SP 800-53 SC-13, ISO 27001 A.8.24, CNSA 2.0).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Directory path or URL to audit."
                        }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "calculate_qramm_score",
                "description": "Compute the standardized Quantum Risk Assessment and Migration Model (QRAMM) score, readiness index, CVI practice breakdown, and top risk files for a directory, Git repo, or website URL.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Directory path, Git URL, or website URL to assess."
                        }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "audit_host_cryptography",
                "description": "Inspect the host operating system's installed cryptographic runtimes, dynamic libraries, OpenSSL / LibreSSL / Windows CNG engines, and system trust stores to evaluate native Post-Quantum Cryptography capabilities.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "list_cryptographic_rules",
                "description": "Inspect and filter the catalog of 199 enterprise cryptographic detection patterns, CVEs, and post-quantum research vectors.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "category": {
                            "type": "string",
                            "description": "Optional category filter, e.g. 'Real-World Cryptographic CVEs', 'Post-Quantum Cryptography', 'Bleeding-Edge Cryptographic Research'."
                        },
                        "severity": {
                            "type": "string",
                            "description": "Optional severity filter: 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'."
                        },
                        "quantum_risk": {
                            "type": "string",
                            "description": "Optional quantum risk filter: 'SAFE', 'PARTIAL', 'HYBRID', 'VULNERABLE'."
                        }
                    }
                }
            },
            {
                "name": "scan_binary",
                "description": "Disassemble a compiled native binary file (.exe, .dll, .so, .dylib, .wasm) to inspect imported cryptographic APIs (IAT), detect embedded constant tables (AES S-Boxes, MD5/SHA IVs), and evaluate quantum readiness without source code (Parity with SandboxAQ AQtive Guard).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Path to the compiled native binary or dynamic library."
                        }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "audit_runtime_processes",
                "description": "Inspect active host operating system processes and their dynamically loaded cryptographic modules in memory (bcrypt.dll, ncrypt.dll, libcrypto.so) to detect live classical cipher usages (Parity with SandboxAQ AQtive Guard).",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "evaluate_hndl_risk",
                "description": "Compute Mosca's Theorem (X + Y > Z) Harvest-Now-Decrypt-Later (HNDL) risk window, estimated compromise year, regulatory compliance milestones (NIST, CNSA 2.0, OMB M-23-02), and generate production-ready migration playbooks (Nginx, Envoy, OpenSSH, AWS KMS) (Parity with IBM Quantum Safe Advisor).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "migration_years": {
                            "type": "number",
                            "description": "Estimated time required to migrate infrastructure in years (X, default: 3.0)."
                        },
                        "shelf_life_years": {
                            "type": "number",
                            "description": "Required confidentiality shelf-life of sensitive data in years (Y, default: 10.0)."
                        },
                        "crqc_horizon_years": {
                            "type": "number",
                            "description": "Estimated time until Cryptographically Relevant Quantum Computer arrives in years (Z, default: 6.0)."
                        }
                    }
                }
            },
            {
                "name": "get_mesh_status",
                "description": "Inspect the distributed PQMesh cross-medium fleet bus. Returns all online operational mediums (VS Code, Neovim, Browser Extension, K8s DaemonSet, CLI runners), aggregated enterprise findings, and real-time security events.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "broadcast_mesh_event",
                "description": "Broadcast an automated security finding, remediation trigger, or policy notice across all connected operational mediums (IDEs, browsers, K8s pods) in the enterprise fleet.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "title": {
                            "type": "string",
                            "description": "Brief headline of the event or alert."
                        },
                        "details": {
                            "type": "string",
                            "description": "Detailed description or remediation instructions."
                        },
                        "severity": {
                            "type": "string",
                            "description": "Severity: 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'.",
                            "default": "INFO"
                        }
                    },
                    "required": ["title", "details"]
                }
            },
            {
                "name": "audit_cloud_kms",
                "description": "Audit cloud KMS key specifications (AWS KMS, Azure Key Vault, GCP Cloud KMS, HashiCorp Vault) from JSON/Terraform content, live HashiCorp Vault Transit HTTP (reads VAULT_TOKEN env var), or live authenticated cloud CLIs (aws/gcp/azure).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "content": {
                            "type": "string",
                            "description": "JSON export from AWS KMS describe-key, Azure Key Vault, GCP Cloud KMS, or Terraform HCL definition."
                        },
                        "live_vault_addr": {
                            "type": "string",
                            "description": "Optional live HashiCorp Vault URL (uses host VAULT_TOKEN env var; SSRF-validated)."
                        },
                        "vault_mount": {
                            "type": "string",
                            "description": "Optional Vault Transit Engine mount path (default: 'transit')."
                        },
                        "live_provider": {
                            "type": "string",
                            "description": "Optional live authenticated CLI provider: 'aws', 'gcp', or 'azure'."
                        },
                        "region": {
                            "type": "string",
                            "description": "Optional AWS region override when live_provider is 'aws'."
                        },
                        "vault_name": {
                            "type": "string",
                            "description": "Azure Key Vault name (for 'azure') or GCP KMS keyring name (for 'gcp')."
                        },
                        "location": {
                            "type": "string",
                            "description": "GCP KMS location (default: 'global')."
                        },
                        "project": {
                            "type": "string",
                            "description": "Optional GCP project ID."
                        }
                    }
                }
            },
            {
                "name": "diff_cbom",
                "description": "Compare two CycloneDX 1.7 Cryptographic Bill of Materials (CBOM) snapshots, detecting additions, removals, algorithmic modifications, and critical security regressions (e.g. quantum-safe to classical downgrades).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "base_cbom": {
                            "type": "string",
                            "description": "Base CBOM JSON string or file path."
                        },
                        "target_cbom": {
                            "type": "string",
                            "description": "Target comparison CBOM JSON string or file path."
                        }
                    },
                    "required": ["base_cbom", "target_cbom"]
                }
            },
            {
                "name": "analyze_pqc_mtu",
                "description": "Model network MTU and TCP packet fragmentation risk, packet counts, middlebox drop probability, and latency impact for a post-quantum cryptographic algorithm (ML-KEM, ML-DSA, SLH-DSA).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "algorithm": {
                            "type": "string",
                            "description": "Algorithm name, e.g. 'ML-KEM-768', 'ML-DSA-65', 'SLH-DSA-128f'."
                        },
                        "mtu": {
                            "type": "number",
                            "description": "Target network MTU in bytes (default: 1500)."
                        },
                        "is_ipv6": {
                            "type": "boolean",
                            "description": "Evaluate over IPv6 header overhead (default: false)."
                        }
                    },
                    "required": ["algorithm"]
                }
            },
            {
                "name": "audit_crypto_agility",
                "description": "Audit source code for NIST CSWP 39 Cryptographic Agility, evaluating hardcoded cipher strings vs decoupled providers, factories, and parameter-driven abstractions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_code": {
                            "type": "string",
                            "description": "Source code content to inspect."
                        },
                        "file_name": {
                            "type": "string",
                            "description": "Virtual or relative file path (e.g. 'crypto.ts')."
                        }
                    },
                    "required": ["source_code"]
                }
            },
            {
                "name": "generate_migration_roadmap",
                "description": "Construct an asset-dependency topological migration roadmap aligned with US CNSA 2.0 and OMB M-23-02 statutory milestones across 5 phases (Root CA -> Intermediate CA -> Ingress -> Microservices -> Data at Rest).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Path or repository to scan for migration dependencies."
                        },
                        "project_name": {
                            "type": "string",
                            "description": "Project identifier name."
                        }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "generate_reencrypt_playbook",
                "description": "Generate zero-downtime data-at-rest envelope re-encryption Terraform HCL and streaming batch worker scripts migrating from classical KEKs to ML-KEM-768.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "provider": {
                            "type": "string",
                            "description": "Cloud provider: 'AWS', 'Azure', or 'GCP'."
                        },
                        "resource_name": {
                            "type": "string",
                            "description": "Target database table, S3 bucket, or vault key alias."
                        }
                    },
                    "required": ["provider", "resource_name"]
                }
            },
            {
                "name": "analyze_ebpf_handshake",
                "description": "Passive eBPF wire telemetry: inspect raw TLS 1.3 ClientHello / ServerHello packet hex to decode supported_groups (e.g. 0x11ec X25519MLKEM768 vs classical curves).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "payload_hex": {
                            "type": "string",
                            "description": "Hex representation of TLS handshake packet."
                        },
                        "source_address": {
                            "type": "string",
                            "description": "Source IP:port endpoint."
                        },
                        "destination_address": {
                            "type": "string",
                            "description": "Destination IP:port endpoint."
                        }
                    },
                    "required": ["payload_hex"]
                }
            },
            {
                "name": "generate_k8s_mesh_remediation",
                "description": "Generate cloud-native Kubernetes service mesh and ingress PQC manifests (Istio EnvoyFilter, Traefik TLSOption, NGINX Ingress annotations) to enforce X25519MLKEM768 hybrid key exchanges.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "platform": {
                            "type": "string",
                            "description": "Target platform: 'istio', 'traefik', 'nginx', or 'gateway'."
                        },
                        "name": {
                            "type": "string",
                            "description": "Resource name."
                        },
                        "namespace": {
                            "type": "string",
                            "description": "Kubernetes namespace."
                        },
                        "hybrid_group": {
                            "type": "string",
                            "description": "Hybrid curve name (e.g. 'X25519MLKEM768')."
                        }
                    },
                    "required": ["platform"]
                }
            },
            {
                "name": "audit_hsm_token",
                "description": "Audit physical or cloud Hardware Security Module (HSM) tokens and slots via PKCS#11 v3.2 and OASIS KMIP for NIST FIPS 203/204/205 mechanisms (Thales Luna, Entrust nShield, AWS CloudHSM, YubiKey).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "provider": {
                            "type": "string",
                            "description": "Provider: 'luna', 'nshield', 'cloudhsm', 'yubikey', 'kmip', or 'pkcs11'."
                        },
                        "token_label": {
                            "type": "string",
                            "description": "Token label or slot identifier."
                        },
                        "firmware_version": {
                            "type": "string",
                            "description": "Firmware revision string."
                        },
                        "keys_stored": {
                            "type": "integer",
                            "description": "Number of cryptographic keys stored on token."
                        },
                        "has_ml_kem": {
                            "type": "boolean",
                            "description": "Whether CKM_ML_KEM_KEY_GEN mechanism is present."
                        },
                        "has_ml_dsa": {
                            "type": "boolean",
                            "description": "Whether CKM_ML_DSA mechanism is present."
                        }
                    },
                    "required": ["provider"]
                }
            },
            {
                "name": "generate_runtime_shim",
                "description": "Generate dynamic runtime cryptographic interception C shared library (LD_PRELOAD on Linux or Microsoft Detours on Windows) to monitor or enforce post-quantum algorithms in closed-source legacy binaries.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "mode": {
                            "type": "string",
                            "description": "Interception mode: 'audit' (log only) or 'enforce' (override curves with hybrid PQC)."
                        },
                        "log_output_path": {
                            "type": "string",
                            "description": "Target log path."
                        },
                        "force_hybrid_group": {
                            "type": "string",
                            "description": "Colon-separated curve preference list (e.g. 'X25519MLKEM768:X25519')."
                        }
                    },
                    "required": []
                }
            },
            {
                "name": "generate_autonomous_pr",
                "description": "Trigger continuous autonomous remediation: ingest Git repository or push event, generate unified diff patches, attach Lean 4 formal proofs, and produce ready-to-merge Pull Request payloads.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Repository path or remote URL to scan."
                        },
                        "repository_name": {
                            "type": "string",
                            "description": "Repository identifier (e.g. 'org/repo')."
                        },
                        "default_branch": {
                            "type": "string",
                            "description": "Target base branch (default: 'main')."
                        },
                        "commit_sha": {
                            "type": "string",
                            "description": "Commit SHA triggering remediation (optional)."
                        },
                        "author_name": {
                            "type": "string",
                            "description": "Author name triggering remediation (optional)."
                        }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "export_oscal_compliance",
                "description": "Export NIST SP 800-53 Rev 5 OSCAL assessment JSON and regulatory compliance matrix covering EU DORA Article 9 and PCI DSS 4.0.1 Requirement 3.4.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Repository path or target to audit."
                        },
                        "project_name": {
                            "type": "string",
                            "description": "Project identifier name."
                        }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "simulate_quantum_downgrade",
                "description": "Simulates active post-quantum downgrade attacks (RFC 8446 / CNSA 2.0 extension stripping & key share tampering) to verify target fails-closed rather than silently negotiating classical crypto.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "Target hostname or IP:port (e.g. 'api.example.com:443')."
                        },
                        "strict_cnsa": {
                            "type": "boolean",
                            "description": "Whether to enforce strict CNSA 2.0 fail-closed validation (default: false)."
                        },
                        "offline": {
                            "type": "boolean",
                            "description": "Run offline policy matrix simulation instead of probing target over TCP (default: false)."
                        }
                    },
                    "required": ["target"]
                }
            },
            {
                "name": "verify_acvp_kat_vectors",
                "description": "Verifies target cryptographic implementation conformance against official NIST CAVP / ACVP intermediate test vectors (FIPS 203/204/205) for polynomial reduction and KyberSlash avoidance.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "library_name": {
                            "type": "string",
                            "description": "Target library or shared object name."
                        },
                        "algorithm_filter": {
                            "type": "string",
                            "description": "Optional algorithm filter: 'kem', 'dsa', 'slh', or 'all'."
                        }
                    },
                    "required": ["library_name"]
                }
            },
            {
                "name": "validate_composite_certificate",
                "description": "Validates ITU-T X.509 v3 hybrid and dual-key composite certificates and chains conforming to IETF RFC 10073 / RFC 10082 and catalyst extension bindings.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_name": {
                            "type": "string",
                            "description": "Certificate subject name or domain."
                        },
                        "certificate_pem": {
                            "type": "string",
                            "description": "Raw PEM or DER certificate content."
                        }
                    },
                    "required": ["target_name"]
                }
            },
            {
                "name": "export_otel_cryptography",
                "description": "Exports OpenTelemetry Cryptography Semantic Conventions telemetry batch (OTLP/JSON) for SIEM, Datadog, Splunk, and SOC streaming.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Codebase or directory to scan."
                        },
                        "service_name": {
                            "type": "string",
                            "description": "Microservice or workload name."
                        },
                        "collector_endpoint": {
                            "type": "string",
                            "description": "Target OTLP receiver URL (default: 'http://localhost:4318/v1/logs')."
                        }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "verify_constant_time_execution",
                "description": "Empirically verifies constant-time execution and detects KyberSlash timing leaks using statistical Welch's t-test (Dudect methodology).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "routine_name": {
                            "type": "string",
                            "description": "Target cryptographic routine or primitive name."
                        },
                        "sample_count": {
                            "type": "integer",
                            "description": "Number of statistical measurement samples (default: 10000)."
                        }
                    },
                    "required": ["routine_name"]
                }
            },
            {
                "name": "attest_cbom_provenance",
                "description": "Generates in-toto SLSA Provenance v1.0 and Sigstore Cosign DSSE attestation envelope for CycloneDX 1.7 Cryptographic Bill of Materials (CBOM).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cbom_json": {
                            "type": "string",
                            "description": "CycloneDX 1.7 CBOM JSON string."
                        },
                        "project_name": {
                            "type": "string",
                            "description": "Project identifier name."
                        },
                        "signer_identity": {
                            "type": "string",
                            "description": "Signer OIDC email identity."
                        }
                    },
                    "required": ["cbom_json"]
                }
            },
            {
                "name": "audit_hbs_state",
                "description": "Audits Stateful Hash-Based Signatures (LMS/HSS RFC 8554, XMSS RFC 8391) state tracking, remaining one-time signatures (OTS), monotonic hardware NVRAM counter bindings, and VM fork / snapshot hazards.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_name": {
                            "type": "string",
                            "description": "Target identifier or configuration filename."
                        },
                        "state_content": {
                            "type": "string",
                            "description": "State configuration file content or parameter definitions."
                        }
                    },
                    "required": ["target_name", "state_content"]
                }
            },
            {
                "name": "audit_vpn_tunnel",
                "description": "Audits Post-Quantum VPN and secure tunnel configurations (WireGuard wg0.conf 256-bit PSK and Rosenpass daemon, strongSwan IPSec RFC 9370 hybrid IKEv2 proposals, OpenVPN).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_name": {
                            "type": "string",
                            "description": "VPN configuration filename (e.g. wg0.conf, ipsec.conf, client.ovpn)."
                        },
                        "config_content": {
                            "type": "string",
                            "description": "Raw VPN configuration file text."
                        }
                    },
                    "required": ["target_name", "config_content"]
                }
            },
            {
                "name": "plan_db_envelope_migration",
                "description": "Audits database column-level envelope encryption (Spring Data @Convert, Prisma @encrypted, SQLAlchemy, MongoDB CSFLE) and generates zero-downtime Python batch worker and SQL cursor migration scripts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "schema_name": {
                            "type": "string",
                            "description": "Schema DDL, entity file, or collection name."
                        },
                        "source_content": {
                            "type": "string",
                            "description": "ORM entity source code or SQL schema DDL."
                        }
                    },
                    "required": ["schema_name", "source_content"]
                }
            },
            {
                "name": "watch_workspace_delta",
                "description": "Evaluates incremental cryptographic regressions and resolved debt across a workspace directory snapshot without full rescans.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workspace_path": {
                            "type": "string",
                            "description": "Target workspace directory path (default: '.')."
                        }
                    },
                    "required": ["workspace_path"]
                }
            },
            {
                "name": "audit_kerberos_pkinit",
                "description": "Audits Enterprise Identity, Kerberos PKINIT (RFC 4556) realm configs, DES/RC4/weak enctypes, and Windows Credential Guard HNDL ticket exposure, synthesizing quantum-hardened krb5.conf.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "realm_name": {
                            "type": "string",
                            "description": "Target realm name or krb5.conf identifier."
                        },
                        "krb5_conf_content": {
                            "type": "string",
                            "description": "Raw krb5.conf content."
                        }
                    },
                    "required": ["realm_name", "krb5_conf_content"]
                }
            },
            {
                "name": "patch_binary_import_table",
                "description": "Analyzes compiled 64-bit Windows PE or Linux ELF binaries, redirects legacy cryptographic imports in IAT/GOT to drop-in FIPS 203 ML-KEM replacements, recalculates official PE checksums, and generates companion C export forwarders.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "filename": {
                            "type": "string",
                            "description": "Target binary filename (e.g. legacy_crypto.exe, libsec.so)."
                        },
                        "binary_hex": {
                            "type": "string",
                            "description": "Optional hex string of binary content (if omitted, filename is read from local disk)."
                        },
                        "target_symbol": {
                            "type": "string",
                            "description": "Classical symbol to replace (default: RSA_generate_key_ex)."
                        },
                        "replacement_symbol": {
                            "type": "string",
                            "description": "PQC replacement symbol (default: PQ_MLKEM768_keygen)."
                        }
                    },
                    "required": ["filename"]
                }
            },
            {
                "name": "interrogate_pkcs11_token",
                "description": "Interrogates physical HSM PKCS#11 module mechanisms, evaluating hardware silicon enforcement (CKF_HW) and NIST FIPS 203/204 support.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "driver_path_or_desc": {
                            "type": "string",
                            "description": "Path to PKCS#11 driver module (.so/.dll) or token description."
                        },
                        "content": {
                            "type": "string",
                            "description": "Optional text or binary content descriptor."
                        }
                    },
                    "required": ["driver_path_or_desc"]
                }
            },
            {
                "name": "generate_cbom_datalake_schema",
                "description": "Generates enterprise PostgreSQL and ClickHouse data lake DDL schemas, batch SQL insert statements, and fleet-wide Cryptographic Agility Score (CAS) queries.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "repository_id": {
                            "type": "string",
                            "description": "Enterprise repository identifier."
                        },
                        "cbom_json": {
                            "type": "string",
                            "description": "CycloneDX 1.7 CBOM JSON document."
                        }
                    },
                    "required": ["repository_id"]
                }
            },
            {
                "name": "profile_pqc_handshake_latency",
                "description": "Profiles post-quantum TLS 1.3 / SSH handshake latency inflation (p50, p95, p99), TCP segmentation boundaries (MTU 1500/1420), and middlebox fragmentation drop risks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_endpoint": {
                            "type": "string",
                            "description": "Network target endpoint (e.g. 'api.internal:443')."
                        },
                        "sample_count": {
                            "type": "number",
                            "description": "Number of TCP/TLS probe samples to execute (default: 10)."
                        },
                        "base_rtt_ms": {
                            "type": "number",
                            "description": "Base network round-trip time in milliseconds (default: 25.0)."
                        }
                    },
                    "required": ["target_endpoint"]
                }
            },
            {
                "name": "verify_binary_patch_equivalence",
                "description": "Formally verifies binary translation equivalence, ensuring .text code opcodes and control-flow graphs remain invariant while synthesizing Z3 SMT-LIB2 and Lean 4 proofs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "original_binary_name": {
                            "type": "string",
                            "description": "Original binary filename."
                        },
                        "original_binary_hex": {
                            "type": "string",
                            "description": "Original binary content in hex representation."
                        },
                        "patched_binary_name": {
                            "type": "string",
                            "description": "Patched binary filename."
                        },
                        "patched_binary_hex": {
                            "type": "string",
                            "description": "Patched binary content in hex representation."
                        }
                    },
                    "required": ["original_binary_name", "patched_binary_name"]
                }
            },
            {
                "name": "audit_dynamic_symbols",
                "description": "Audits source code or disassembly for dynamic loader calls (dlsym, GetProcAddress, ctypes, JNI) and generates LD_PRELOAD / Detours runtime interceptor hooks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_name": {
                            "type": "string",
                            "description": "Target source file or binary name."
                        },
                        "content": {
                            "type": "string",
                            "description": "Source code text or disassembly output."
                        }
                    },
                    "required": ["target_name", "content"]
                }
            },
            {
                "name": "plan_post_quantum_acme_enrollment",
                "description": "Plans automated Post-Quantum ACME (RFC 8555) and EST (RFC 7030) certificate enrollment with ML-DSA-65/87 composite CSRs, cert-manager CRDs, and Vault HCL.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "domain": {
                            "type": "string",
                            "description": "Target domain name."
                        },
                        "algorithm": {
                            "type": "string",
                            "description": "Primary post-quantum signature algorithm (default: ML-DSA-65)."
                        },
                        "acme_directory": {
                            "type": "string",
                            "description": "ACME directory URL."
                        },
                        "challenge_type": {
                            "type": "string",
                            "description": "Challenge type: dns-01, http-01, or tls-alpn-01."
                        }
                    },
                    "required": ["domain"]
                }
            },
            {
                "name": "evaluate_qrng_min_entropy",
                "description": "Evaluates physical noise source or live OS CSPRNG/TRNG entropy samples conforming to NIST SP 800-90B (MCV, collision, Markov, and compression tests) to verify FIPS 203 seed safety.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "source_name": {
                            "type": "string",
                            "description": "Source identifier or hardware device descriptor."
                        },
                        "sample_hex": {
                            "type": "string",
                            "description": "Optional hex representation of raw entropy sample (omit when using live_os_entropy or device_path)."
                        },
                        "live_os_entropy": {
                            "type": "boolean",
                            "description": "When true, sample live OS CSPRNG bytes via getrandom (ignored if sample_hex is supplied)."
                        },
                        "device_path": {
                            "type": "string",
                            "description": "Optional hardware RNG device path (e.g. '/dev/hwrng') or validated local sample file."
                        },
                        "sample_bytes": {
                            "type": "number",
                            "description": "Number of live entropy bytes to collect (64..1048576, default: 4096)."
                        }
                    },
                    "required": ["source_name"]
                }
            },
            {
                "name": "attest_cmvp_fips140_firmware",
                "description": "Attests physical HSM tokens and cryptographic libraries against authoritative NIST CMVP FIPS 140-3 certificate registry and sunset schedules.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "module_query": {
                            "type": "string",
                            "description": "Module name or CMVP certificate number."
                        },
                        "firmware_version": {
                            "type": "string",
                            "description": "Optional firmware version string to validate against the CMVP certificate record."
                        }
                    },
                    "required": ["module_query"]
                }
            },
            {
                "name": "encode_kmip_wire_frame",
                "description": "Encodes and decodes OASIS KMIP 2.1 / 3.0 TTLV binary wire protocol frames for post-quantum key management operations, with optional live TCP/TLS transmission to a KMIP server.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "algorithm": {
                            "type": "string",
                            "description": "Post-quantum algorithm: ML-KEM or ML-DSA."
                        },
                        "length_bits": {
                            "type": "number",
                            "description": "Key length in bits (default: 768)."
                        },
                        "endpoint": {
                            "type": "string",
                            "description": "Optional KMIP server endpoint (e.g. 'kmip.example.com:5696') for live TTLV request/response exchange."
                        },
                        "use_tls": {
                            "type": "boolean",
                            "description": "Use TLS when transmitting to endpoint (default: true)."
                        }
                    },
                    "required": ["algorithm"]
                }
            },
            {
                "name": "analyze_interprocedural_dataflow",
                "description": "Performs 8-language (Rust, TypeScript, JavaScript, Python, Go, Java, C, C++) cross-file interprocedural cryptographic dataflow & taint analysis with guard/sanitizer sensitivity.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "files": {
                            "type": "array",
                            "description": "Array of {path, content} source files to analyze together across call graphs.",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "path": { "type": "string" },
                                    "content": { "type": "string" }
                                },
                                "required": ["path", "content"]
                            }
                        },
                        "path": {
                            "type": "string",
                            "description": "Optional local directory or file path to walk and analyze when 'files' is omitted."
                        }
                    }
                }
            },
            {
                "name": "ingest_runtime_telemetry",
                "description": "Ingests live runtime cryptographic JSONL telemetry emitted by PQCanary's native C LD_PRELOAD, Java 21 JVM, or eBPF agents, returning classified runtime posture, findings, and QRAMM score.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "jsonl": {
                            "type": "string",
                            "description": "Raw JSONL telemetry lines emitted by PQCanary runtime agents."
                        },
                        "emit_cbom": {
                            "type": "boolean",
                            "description": "When true, also synthesize a CycloneDX 1.7 CBOM from observed live runtime calls."
                        }
                    },
                    "required": ["jsonl"]
                }
            },
            {
                "name": "verify_mtc_proof",
                "description": "Cryptographically verifies an IETF PLANTS Merkle Tree Certificate (MTC) RFC 6962 SHA-256 inclusion proof (with Landmark validity window) or append-only Landmark consistency proof.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "inclusion_proof": {
                            "type": "object",
                            "description": "MtcInclusionProof JSON object."
                        },
                        "consistency_proof": {
                            "type": "object",
                            "description": "MtcConsistencyProof JSON object."
                        }
                    }
                }
            },
            {
                "name": "analyze_compiler_ir",
                "description": "Analyzes compiler-resolved LLVM IR (.ll SSA with !dbg DWARF source locations) or compiled JVM bytecode (.class / .jar / .war) for weak or quantum-vulnerable cryptographic calls.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "ir_source": {
                            "type": "string",
                            "description": "Raw textual LLVM IR (.ll) source emitted by clang -S -emit-llvm or rustc --emit=llvm-ir."
                        },
                        "file_name": {
                            "type": "string",
                            "description": "Logical filename for inline IR or hex class input."
                        },
                        "class_hex": {
                            "type": "string",
                            "description": "Hex-encoded compiled JVM .class binary payload."
                        },
                        "path": {
                            "type": "string",
                            "description": "Local filesystem path to a .ll, .class, .jar, or .war artifact."
                        }
                    }
                }
            },
            {
                "name": "scan_keystore",
                "description": "Unpacks and audits enterprise keystore and credential containers (Java JKS/JCEKS, PKCS#12/PFX, PKCS#7/CMS, OpenSSH public/private keys, and Kubernetes TLS Secret YAML).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Local filesystem path to a .jks, .jceks, .p12, .pfx, .p7b, OpenSSH key, or K8s TLS Secret YAML."
                        },
                        "hex_content": {
                            "type": "string",
                            "description": "Hex-encoded binary keystore payload."
                        },
                        "text_content": {
                            "type": "string",
                            "description": "Raw text content for OpenSSH keys, PEM PKCS#7, or K8s TLS Secret YAML."
                        },
                        "file_name": {
                            "type": "string",
                            "description": "Logical filename hint when providing hex_content or text_content."
                        }
                    }
                }
            }
        ]
    });
    #[cfg(not(feature = "experimental-models"))]
    {
        let mut list = list;
        if let Some(arr) = list.get_mut("tools").and_then(Value::as_array_mut) {
            arr.retain(|t| t.get("name").and_then(Value::as_str) != Some("analyze_thermodynamics"));
        }
        list
    }
    #[cfg(feature = "experimental-models")]
    list
}

// ─── Tool Dispatch ────────────────────────────────────────────────────────────

fn require_nonempty_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, Value> {
    match args.get(key).and_then(Value::as_str).map(str::trim) {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(json!({ "error": format!("Missing or empty required string parameter '{}'.", key) })),
    }
}

fn require_str_present<'a>(args: &'a Value, key: &str) -> Result<&'a str, Value> {
    match args.get(key).and_then(Value::as_str) {
        Some(s) => Ok(s),
        None => Err(json!({ "error": format!("Missing required string parameter '{}'.", key) })),
    }
}

fn opt_usize(args: &Value, key: &str) -> Option<usize> {
    let val = args.get(key)?;
    if let Some(u) = val.as_u64() {
        return usize::try_from(u).ok();
    }
    if let Some(f) = val.as_f64() {
        if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= (usize::MAX as f64) {
            return Some(f as usize);
        }
    }
    None
}

struct McpTempDirGuard(std::path::PathBuf);

impl Drop for McpTempDirGuard {
    fn drop(&mut self) {
        pqcanary_core::scanner::git_cloner::GitRepositoryFetcher::cleanup_temp_dir(&self.0);
    }
}

static MCP_WATCH_SNAPSHOTS: std::sync::OnceLock<tokio::sync::Mutex<std::collections::HashMap<String, pqcanary_core::scanner::watcher::WorkspaceWatchSnapshot>>> = std::sync::OnceLock::new();

fn decode_strict_hex_mcp(input: &str) -> Result<Vec<u8>, Value> {
    let trimmed = input.trim();
    let no_prefix = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let cleaned: String = no_prefix.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(json!({ "error": "Hex payload cannot be empty." }));
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err(json!({ "error": format!("Invalid hex payload: odd length ({}).", cleaned.len()) }));
    }
    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    for i in (0..cleaned.len()).step_by(2) {
        let slice = &cleaned[i..i + 2];
        let b = u8::from_str_radix(slice, 16)
            .map_err(|_| json!({ "error": format!("Invalid hex byte '{}' at offset {}.", slice, i) }))?;
        bytes.push(b);
    }
    Ok(bytes)
}

fn read_validated_bounded_bytes(path: &str, max_bytes: u64) -> Result<(String, Vec<u8>), Value> {
    let safe_path = match pqcanary_core::api::validate_existing_local_path(path) {
        Ok(p) => p,
        Err(err) => return Err(json!({ "error": format!("{}: {}", err.vulnerability_class, err.description) })),
    };
    let meta = std::fs::metadata(&safe_path)
        .map_err(|e| json!({ "error": format!("Failed to stat file '{}': {}", safe_path, e) }))?;
    if meta.len() > max_bytes {
        return Err(json!({ "error": format!("File '{}' exceeds {} MiB limit.", safe_path, max_bytes / (1024 * 1024)) }));
    }
    let bytes = std::fs::read(&safe_path)
        .map_err(|e| json!({ "error": format!("Failed to read file '{}': {}", safe_path, e) }))?;
    Ok((safe_path, bytes))
}

async fn resolve_target_findings(target: &str) -> Result<Vec<pqcanary_core::scanner::orchestrator::ComprehensiveFinding>, Value> {
    let target = target.trim().to_string();
    if pqcanary_core::scanner::git_cloner::GitRepositoryFetcher::is_git_repository_url(&target) {
        if let Err(e) = pqcanary_core::api::validate_network_target_async(&target).await {
            return Err(json!({ "error": format!("Invalid repository target: {}", e) }));
        }
        let fetcher = pqcanary_core::scanner::git_cloner::GitRepositoryFetcher::new();
        match fetcher.fetch_repository(&target).await {
            Ok(temp_dir) => {
                let guard = McpTempDirGuard(temp_dir.clone());
                let temp_str = temp_dir.to_string_lossy().to_string();
                let findings = tokio::task::spawn_blocking(move || {
                    let _keep = guard;
                    let orchestrator = pqcanary_core::scanner::orchestrator::MasterOrchestrator::new(&temp_str);
                    let mut raw = orchestrator.execute_full_scan();
                    for f in &mut raw {
                        if let Ok(rel) = std::path::Path::new(&f.file_path).strip_prefix(&temp_dir) {
                            f.file_path = rel.to_string_lossy().to_string();
                        }
                    }
                    raw
                })
                .await
                .map_err(|e| json!({ "error": format!("Scan worker failed: {}", e) }))?;
                Ok(findings)
            }
            Err(e) => Err(json!({ "error": format!("Failed to fetch repository: {}", e) })),
        }
    } else if pqcanary_core::api::is_likely_web_url_or_domain(&target) {
        if let Err(e) = pqcanary_core::api::validate_network_target_async(&target).await {
            return Err(json!({ "error": format!("Invalid network target: {}", e) }));
        }
        Ok(pqcanary_core::api::audit_remote_url(&target).await)
    } else {
        let safe_path = match pqcanary_core::api::validate_existing_local_path(&target) {
            Ok(p) => p,
            Err(err) => return Err(json!({ "error": format!("{}: {}", err.vulnerability_class, err.description) })),
        };
        tokio::task::spawn_blocking(move || {
            pqcanary_core::scanner::orchestrator::MasterOrchestrator::new(&safe_path).execute_full_scan()
        })
        .await
        .map_err(|e| json!({ "error": format!("Scan worker failed: {}", e) }))
    }
}

async fn dispatch_tool(name: &str, args: &Value) -> Value {
    match name {
        "scan_directory" => {
            let path = match require_nonempty_str(args, "path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let safe_path = match pqcanary_core::api::validate_existing_local_path(path) {
                Ok(p) => p,
                Err(err) => return json!({ "error": format!("{}: {}", err.vulnerability_class, err.description) }),
            };
            eprintln!("pqcanary-mcp: Scanning directory: {}", safe_path);
            let sp = safe_path.clone();
            let findings = match tokio::task::spawn_blocking(move || {
                pqcanary_core::scanner::orchestrator::MasterOrchestrator::new(&sp).execute_full_scan()
            })
            .await
            {
                Ok(f) => f,
                Err(e) => return json!({ "error": format!("Scan worker failed: {}", e) }),
            };
            let count = findings.len();
            eprintln!("pqcanary-mcp: Found {} findings", count);
            json!({
                "findings_count": count,
                "findings": findings,
                "summary": format!("PQCanary scan of '{}' found {} security findings.", safe_path, count)
            })
        }

        "scan_github_repository" => {
            let url = match require_nonempty_str(args, "url") {
                Ok(u) => u,
                Err(e) => return e,
            };
            if !pqcanary_core::scanner::git_cloner::GitRepositoryFetcher::is_git_repository_url(url) {
                return json!({ "error": "Invalid Git repository URL: expected https:// URL to a Git repository." });
            }
            if url.contains('\\') || url.to_ascii_lowercase().starts_with("git://") {
                return json!({ "error": "Invalid target: git:// and backslash-authority URLs are rejected (SSRF defense)." });
            }
            if let Err(e) = pqcanary_core::api::validate_network_target_async(url).await {
                return json!({ "error": format!("Invalid target: {}", e) });
            }
            eprintln!("pqcanary-mcp: Fetching GitHub repository: {}", url);
            let fetcher = pqcanary_core::scanner::git_cloner::GitRepositoryFetcher::new();
            let result = fetcher.fetch_repository(url).await;
            match result {
                Ok(temp_dir) => {
                    let guard = McpTempDirGuard(temp_dir.clone());
                    let temp_str = temp_dir.to_string_lossy().to_string();
                    let sanitized = match tokio::task::spawn_blocking(move || {
                        let _keep = guard;
                        let findings = pqcanary_core::scanner::orchestrator::MasterOrchestrator::new(&temp_str).execute_full_scan();
                        findings.into_iter().map(|mut f| {
                            if let Ok(rel) = std::path::Path::new(&f.file_path).strip_prefix(&temp_dir) {
                                f.file_path = rel.to_string_lossy().to_string();
                            }
                            f
                        }).collect::<Vec<_>>()
                    })
                    .await
                    {
                        Ok(s) => s,
                        Err(e) => return json!({ "error": format!("Scan worker failed: {}", e) }),
                    };
                    let count = sanitized.len();
                    json!({
                        "findings_count": count,
                        "findings": sanitized,
                        "repository": url,
                        "summary": format!("PQCanary scan of '{}' found {} security findings.", url, count)
                    })
                }
                Err(e) => json!({
                    "error": format!("Failed to fetch repository: {}", e),
                    "tip": "Ensure git is installed on PATH, or the repository is public and accessible."
                }),
            }
        }

        "analyze_snippet" => {
            let snippet = match require_nonempty_str(args, "snippet") {
                Ok(s) => s.to_string(),
                Err(e) => return e,
            };
            let res = match tokio::task::spawn_blocking(move || {
                pqcanary_core::scanner::orchestrator::MasterOrchestrator::new(".").execute_concolic_target(&snippet)
            })
            .await
            {
                Ok(r) => r,
                Err(e) => return json!({ "error": format!("Concolic worker failed: {}", e) }),
            };
            match res {
                Some(msg) if msg.starts_with("Concolic engine error:") => json!({ "error": msg }),
                Some(msg) if msg.contains("No exploitable") => json!({
                    "status": "safe",
                    "finding": null,
                    "note": msg,
                }),
                Some(finding) => json!({
                    "status": "vulnerable",
                    "finding": finding,
                }),
                None => json!({
                    "status": "safe",
                    "finding": null,
                    "note": "No exploitable vulnerabilities found."
                }),
            }
        }

        "classify_algorithm" => {
            let algorithm = match require_nonempty_str(args, "algorithm") {
                Ok(a) => a,
                Err(e) => return e,
            };
            let prover = pqcanary_core::omega::hott_prover::HottProver::new();
            let classification = prover.classify_algorithm(algorithm);
            json!({
                "algorithm": algorithm,
                "is_post_quantum_safe": classification.is_safe(),
                "verdict": classification.severity_message(),
            })
        }

        "generate_hott_proof" => {
            let algorithm = match require_nonempty_str(args, "algorithm") {
                Ok(a) => a,
                Err(e) => return e,
            };
            let prover = pqcanary_core::omega::hott_prover::HottProver::new();
            let lean4_source = prover.export_lean_proof(algorithm);
            let classification = prover.classify_algorithm(algorithm);
            json!({
                "algorithm": algorithm,
                "classification": classification.severity_message(),
                "lean4_source": lean4_source,
                "note": "Save as .lean file and verify with: lake env lean <file>.lean"
            })
        }

        #[cfg(feature = "experimental-models")]
        "analyze_thermodynamics" => {
            let total_gates = args.get("total_gates")
                .and_then(Value::as_u64)
                .unwrap_or(10_000) as usize;
            let erased_bits = args.get("erased_bits")
                .and_then(Value::as_u64)
                .unwrap_or(4_000) as usize;

            let analyzer = pqcanary_core::omega::thermodynamics::ThermodynamicsAnalyzer::at_room_temperature();
            let report = analyzer.simulate_landauer_limit(total_gates, erased_bits);

            json!({
                "temperature_kelvin": report.temperature_kelvin,
                "landauer_limit_joules": report.landauer_limit_joules,
                "total_dissipation_joules": report.total_dissipation_joules,
                "total_dissipation_femtojoules": report.total_dissipation_femtojoules,
                "irreversible_fraction": report.irreversible_fraction,
                "thermal_side_channel_risk": report.thermal_side_channel_risk,
                "verdict": if report.thermal_side_channel_risk {
                    "RISK: Thermal dissipation exceeds 1 fJ threshold. IR side-channel attack is feasible."
                } else {
                    "SAFE: Thermal dissipation is below detectable threshold."
                }
            })
        }

        "generate_patch" => {
            let file_path = match require_nonempty_str(args, "file_path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let source = match require_str_present(args, "source") {
                Ok(s) => s,
                Err(e) => return e,
            };

            let patcher = pqcanary_core::refactor::autonomous_pr::SemanticPatcher::new();
            let result = patcher.patch_file(file_path, source);

            json!({
                "changed": result.is_changed(),
                "rules_applied": result.rules_applied,
                "unified_diff": result.unified_diff,
                "patched_source": result.patched_source,
                "summary": if result.is_changed() {
                    format!("Applied {} remediation rules.", result.rules_applied.len())
                } else {
                    "No vulnerable patterns detected. Source is already compliant.".to_string()
                }
            })
        }

        "run_memory_sandbox" => {
            let report = match tokio::task::spawn_blocking(|| {
                pqcanary_core::scanner::orchestrator::MasterOrchestrator::new(".").run_memory_sandbox_test()
            })
            .await
            {
                Ok(r) => r,
                Err(e) => return json!({ "error": format!("Memory sandbox worker failed: {}", e) }),
            };
            json!({ "report": report })
        }

        "compute_halstead_metrics" => {
            let snippet = match require_str_present(args, "snippet") {
                Ok(s) => s,
                Err(e) => return e,
            };
            let analyzer = pqcanary_core::refactor::cognitive_security::CognitiveSecurityAnalyzer::new();
            let metrics = analyzer.analyze_halstead(snippet);
            let cyclomatic = analyzer.compute_cyclomatic_complexity(snippet);
            json!({
                "vocabulary": metrics.vocabulary(),
                "length": metrics.length(),
                "volume": metrics.volume(),
                "difficulty": metrics.difficulty(),
                "effort": metrics.effort(),
                "time_required_seconds": metrics.time_required(),
                "estimated_bugs": metrics.delivered_bugs(),
                "cyclomatic_complexity": cyclomatic,
                "risk_assessment": if metrics.difficulty() > 50.0 || cyclomatic > 20 {
                    "HIGH: Code is mathematically unmaintainable. Cryptographic correctness hard to audit."
                } else if cyclomatic > 10 {
                    "MEDIUM: Elevated complexity. Consider refactoring before cryptographic audit."
                } else {
                    "LOW: Complexity within acceptable bounds for cryptographic code."
                }
            })
        }

        "generate_cbom" => {
            let target = match require_nonempty_str(args, "path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let findings = match resolve_target_findings(target).await {
                Ok(f) => f,
                Err(err_json) => return err_json,
            };
            let cbom = pqcanary_core::scanner::cbom::CbomGenerator::generate_cbom(&findings, target);
            serde_json::to_value(&cbom).unwrap_or_default()
        }

        "probe_tls_endpoint" => {
            let target = match require_nonempty_str(args, "target") {
                Ok(t) => t,
                Err(e) => return e,
            };
            let starttls_proto = match args.get("starttls").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => match pqcanary_core::scanner::network_tls::StartTlsProtocol::parse(raw) {
                    Ok(p) => Some(p),
                    Err(e) => return json!({ "error": e }),
                },
                None => None,
            };
            let port_opt = opt_usize(args, "port").and_then(|p| u16::try_from(p).ok());

            let is_cidr = target
                .trim()
                .split_once('/')
                .is_some_and(|(lhs, rhs)| lhs.parse::<std::net::Ipv4Addr>().is_ok() && rhs.parse::<u32>().is_ok());
            if is_cidr {
                let sweep_port = port_opt
                    .or_else(|| starttls_proto.map(|p| p.default_port()))
                    .unwrap_or(443);
                return match pqcanary_core::scanner::network_tls::NetworkTlsProbe::sweep_cidr(target.trim(), sweep_port, starttls_proto, 8).await {
                    Ok(rep) => serde_json::to_value(&rep).unwrap_or_default(),
                    Err(e) => json!({ "error": format!("CIDR sweep failed: {}", e) }),
                };
            }

            if let Err(e) = pqcanary_core::api::validate_network_target_async(target).await {
                return json!({ "error": format!("Invalid network target: {}", e) });
            }
            let (host, parsed_port) = pqcanary_core::scanner::network_tls::NetworkTlsProbe::parse_target(target);
            let explicit_port = target.trim().rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok())
                && target.trim().parse::<std::net::Ipv6Addr>().is_err();
            let port = port_opt.unwrap_or_else(|| {
                if explicit_port {
                    parsed_port
                } else if let Some(proto) = starttls_proto {
                    proto.default_port()
                } else {
                    parsed_port
                }
            });
            let probe_res = match starttls_proto {
                Some(proto) => pqcanary_core::scanner::network_tls::NetworkTlsProbe::probe_starttls(&host, port, proto).await,
                None => pqcanary_core::scanner::network_tls::NetworkTlsProbe::probe_endpoint(&host, port).await,
            };
            match probe_res {
                Ok(res) => json!({
                    "host": res.host,
                    "port": res.port,
                    "starttls_protocol": res.starttls_protocol,
                    "tls_version": res.tls_version,
                    "cipher_suite": res.cipher_suite,
                    "selected_group": res.selected_group,
                    "is_post_quantum_safe": res.is_post_quantum_safe,
                    "is_hybrid": res.is_hybrid,
                    "trust_anchors_offered": res.trust_anchors_offered,
                    "certificate_chain": res.certificate_chain,
                    "certificate_trust_verified": res.certificate_trust_verified,
                    "rtt_ms": res.rtt_ms,
                    "status": if res.is_post_quantum_safe { "QUANTUM_SAFE" } else if res.is_hybrid { "DRAFT_QUANTUM_SAFE" } else { "QUANTUM_VULNERABLE" },
                }),
                Err(e) => json!({ "error": format!("TLS probe failed: {}", e) }),
            }
        }

        "probe_ssh_endpoint" => {
            let target = match require_nonempty_str(args, "target") {
                Ok(t) => t,
                Err(e) => return e,
            };
            if let Err(e) = pqcanary_core::api::validate_network_target_async(target).await {
                return json!({ "error": format!("Invalid network target: {}", e) });
            }
            let (host, port) = pqcanary_core::scanner::network_ssh::NetworkSshProbe::parse_target(target);
            match pqcanary_core::scanner::network_ssh::NetworkSshProbe::probe_endpoint(&host, port).await {
                Ok(res) => json!({
                    "host": res.host,
                    "port": res.port,
                    "server_banner": res.server_banner,
                    "is_post_quantum_safe": res.is_post_quantum_safe,
                    "pqc_kex_supported": res.pqc_kex_supported,
                    "weak_kex_detected": res.weak_kex_detected,
                    "kex_algorithms": res.kex_algorithms,
                    "host_key_algorithms": res.host_key_algorithms,
                    "pqc_host_keys_supported": res.pqc_host_keys_supported,
                    "weak_host_keys_detected": res.weak_host_keys_detected,
                    "weak_ciphers_detected": res.weak_ciphers_detected,
                    "rtt_ms": res.rtt_ms,
                }),
                Err(e) => json!({ "error": format!("SSH probe failed: {}", e) }),
            }
        }

        "generate_sarif" => {
            let target = match require_nonempty_str(args, "path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let findings = match resolve_target_findings(target).await {
                Ok(f) => f,
                Err(err_json) => return err_json,
            };
            let sarif = pqcanary_core::scanner::sarif::SarifGenerator::generate_sarif(&findings, Some(target));
            serde_json::to_value(&sarif).unwrap_or_default()
        }

        "generate_report" => {
            let target = match require_nonempty_str(args, "path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let format = args.get("format")
                .and_then(Value::as_str)
                .unwrap_or("html");
            let fmt_lower = format.to_lowercase();
            if !matches!(fmt_lower.as_str(), "html" | "markdown" | "md" | "csv") {
                return json!({ "error": format!("Invalid format '{}'. Expected 'html', 'markdown', or 'csv'.", format) });
            }
            let findings = match resolve_target_findings(target).await {
                Ok(f) => f,
                Err(err_json) => return err_json,
            };

            match fmt_lower.as_str() {
                "csv" => {
                    let csv = pqcanary_core::scanner::reporters::CsvReporter::generate(&findings);
                    json!({ "format": "csv", "report": csv })
                }
                "markdown" | "md" => {
                    let md = pqcanary_core::scanner::reporters::MarkdownReporter::generate(&findings, target);
                    json!({ "format": "markdown", "report": md })
                }
                _ => {
                    let html = pqcanary_core::scanner::reporters::HtmlReporter::generate(&findings, target);
                    json!({ "format": "html", "report": html })
                }
            }
        }

        "compare_baseline" => {
            let current_path = match require_nonempty_str(args, "current_path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let baseline_path = match require_nonempty_str(args, "baseline_path") {
                Ok(p) => p,
                Err(e) => return e,
            };

            let safe_current = match pqcanary_core::api::validate_existing_local_path(current_path) {
                Ok(p) => p,
                Err(err) => return json!({ "error": format!("current_path {}: {}", err.vulnerability_class, err.description) }),
            };
            let safe_baseline = match pqcanary_core::api::validate_existing_local_path(baseline_path) {
                Ok(p) => p,
                Err(err) => return json!({ "error": format!("baseline_path {}: {}", err.vulnerability_class, err.description) }),
            };

            match tokio::task::spawn_blocking(move || {
                let baseline_findings = pqcanary_core::scanner::baseline::BaselineEngine::load_baseline(&safe_baseline)
                    .map_err(|e| json!({ "error": format!("Failed to load baseline: {}", e) }))?;
                let current_findings = pqcanary_core::scanner::orchestrator::MasterOrchestrator::new(&safe_current).execute_full_scan();
                Ok::<_, Value>(pqcanary_core::scanner::baseline::BaselineEngine::compare(&current_findings, &baseline_findings))
            })
            .await
            {
                Ok(Ok(comparison)) => serde_json::to_value(&comparison).unwrap_or_default(),
                Ok(Err(err_val)) => err_val,
                Err(e) => json!({ "error": format!("Baseline compare worker failed: {}", e) }),
            }
        }

        "diff_codebases" => {
            let base_path = match require_nonempty_str(args, "base_path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let target_path = match require_nonempty_str(args, "target_path") {
                Ok(p) => p,
                Err(e) => return e,
            };

            let resolve_diff_side = |raw: String, label: &'static str| async move {
                if pqcanary_core::scanner::git_cloner::GitRepositoryFetcher::is_git_repository_url(&raw)
                    || pqcanary_core::api::is_likely_web_url_or_domain(&raw)
                {
                    return resolve_target_findings(&raw).await;
                }
                let safe = match pqcanary_core::api::validate_existing_local_path(&raw) {
                    Ok(p) => p,
                    Err(err) => return Err(json!({ "error": format!("{} {}: {}", label, err.vulnerability_class, err.description) })),
                };
                if std::path::Path::new(&safe).is_file() {
                    match tokio::task::spawn_blocking(move || pqcanary_core::scanner::baseline::BaselineEngine::load_baseline(&safe)).await {
                        Ok(Ok(f)) => Ok(f),
                        Ok(Err(e)) => Err(json!({ "error": format!("Failed to load {} baseline: {}", label, e) })),
                        Err(e) => Err(json!({ "error": format!("Baseline load worker failed: {}", e) })),
                    }
                } else {
                    match tokio::task::spawn_blocking(move || pqcanary_core::scanner::orchestrator::MasterOrchestrator::new(&safe).execute_full_scan()).await {
                        Ok(f) => Ok(f),
                        Err(e) => Err(json!({ "error": format!("Scan worker failed: {}", e) })),
                    }
                }
            };

            let base_findings = match resolve_diff_side(base_path.to_string(), "base_path").await {
                Ok(f) => f,
                Err(err) => return err,
            };
            let target_findings = match resolve_diff_side(target_path.to_string(), "target_path").await {
                Ok(f) => f,
                Err(err) => return err,
            };

            let report = pqcanary_core::scanner::baseline::BaselineEngine::compare(&target_findings, &base_findings);
            serde_json::to_value(&report).unwrap_or_default()
        }

        "audit_cbom_policy" => {
            let target = match require_nonempty_str(args, "path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let findings = match resolve_target_findings(target).await {
                Ok(f) => f,
                Err(err_json) => return err_json,
            };
            let cbom = pqcanary_core::scanner::cbom::CbomGenerator::generate_cbom(&findings, target);
            let policy_report = pqcanary_core::scanner::cbom::CbomGenerator::evaluate_quantum_policy(&cbom);
            serde_json::to_value(&policy_report).unwrap_or_default()
        }

        "calculate_qramm_score" => {
            let target = match require_nonempty_str(args, "path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let findings = match resolve_target_findings(target).await {
                Ok(f) => f,
                Err(err_json) => return err_json,
            };

            let score = pqcanary_core::scanner::qramm::QrammEngine::calculate_score(&findings);
            let md = pqcanary_core::scanner::qramm::QrammEngine::to_markdown_summary(&score);
            json!({
                "qramm_score": serde_json::to_value(&score).unwrap_or_default(),
                "markdown_summary": md
            })
        }

        "audit_host_cryptography" => {
            let report = match tokio::task::spawn_blocking(pqcanary_core::scanner::os_crypto::OsCryptoAuditor::audit_host).await {
                Ok(r) => r,
                Err(e) => return json!({ "error": format!("Host audit worker failed: {}", e) }),
            };
            let md = pqcanary_core::scanner::os_crypto::OsCryptoAuditor::format_markdown(&report);
            json!({
                "report": serde_json::to_value(&report).unwrap_or_default(),
                "markdown_summary": md
            })
        }

        "list_cryptographic_rules" => {
            let all_rules = pqcanary_core::scanner::patterns::get_all_pattern_definitions();
            let cat_filter = args.get("category").and_then(Value::as_str);
            let sev_filter = args.get("severity").and_then(Value::as_str);
            let qr_filter = args.get("quantum_risk").and_then(Value::as_str);

            let filtered: Vec<_> = all_rules.into_iter().filter(|d| {
                if let Some(cat) = cat_filter {
                    let c = cat.trim();
                    if !c.is_empty() && !c.eq_ignore_ascii_case("all") && !d.category.to_lowercase().contains(&c.to_lowercase()) {
                        return false;
                    }
                }
                if let Some(sev) = sev_filter {
                    let s = sev.trim();
                    if !s.is_empty() && !s.eq_ignore_ascii_case("all") && !d.severity.eq_ignore_ascii_case(s) {
                        return false;
                    }
                }
                if let Some(qr) = qr_filter {
                    let q = qr.trim();
                    if !q.is_empty() && !q.eq_ignore_ascii_case("all") && !d.quantum_risk.as_str().eq_ignore_ascii_case(q) {
                        return false;
                    }
                }
                true
            }).collect();

            json!({
                "total_matched": filtered.len(),
                "rules": filtered
            })
        }

        "scan_binary" => {
            let path = match require_nonempty_str(args, "path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let (safe_path, bytes) = match read_validated_bounded_bytes(path, 50 * 1024 * 1024) {
                Ok(res) => res,
                Err(e) => return e,
            };
            let file_name = std::path::Path::new(&safe_path).file_name().and_then(|s| s.to_str()).unwrap_or("binary");
            let report = pqcanary_core::scanner::binary_scanner::BinaryScanner::scan_buffer(file_name, &bytes);
            serde_json::to_value(&report).unwrap_or_default()
        }

        "audit_runtime_processes" => {
            let report = pqcanary_core::scanner::runtime_tracer::RuntimeProcessAuditor::audit_system_processes();
            serde_json::to_value(&report).unwrap_or_default()
        }

        "evaluate_hndl_risk" => {
            let x = args.get("migration_years").and_then(Value::as_f64).map(|v| v as f32);
            let y = args.get("shelf_life_years").and_then(Value::as_f64).map(|v| v as f32);
            let z = args.get("crqc_horizon_years").and_then(Value::as_f64).map(|v| v as f32);
            let report = pqcanary_core::scanner::hndl_advisor::HndlAdvisor::evaluate_risk(x, y, z);
            serde_json::to_value(&report).unwrap_or_default()
        }

        "get_mesh_status" => {
            let summary = pqcanary_core::scanner::mesh::FleetMeshBus::get_summary().await;
            serde_json::to_value(&summary).unwrap_or_default()
        }

        "broadcast_mesh_event" => {
            let title = match require_nonempty_str(args, "title") {
                Ok(t) => t,
                Err(e) => return e,
            };
            let details = match require_str_present(args, "details") {
                Ok(d) => d,
                Err(e) => return e,
            };
            let severity = args.get("severity").and_then(Value::as_str).unwrap_or("INFO");

            let evt = pqcanary_core::scanner::mesh::MeshEvent {
                event_id: pqcanary_core::scanner::mesh::FleetMeshBus::next_event_id("mcp"),
                timestamp_epoch: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
                source_node_id: "node-mcp-agent".to_string(),
                source_medium: pqcanary_core::scanner::mesh::OperationalMedium::McpAgent,
                event_type: pqcanary_core::scanner::mesh::MeshEventType::DirectCommand,
                title: title.to_string(),
                details: details.to_string(),
                severity: severity.to_string(),
                payload_json: None,
            };
            pqcanary_core::scanner::mesh::FleetMeshBus::broadcast_event(evt).await;
            json!({ "status": "broadcast_sent", "title": title })
        }

        "audit_cloud_kms" => {
            if let Some(vault_addr) = args.get("live_vault_addr").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let mount = args.get("vault_mount").and_then(Value::as_str).unwrap_or("transit");
                let token = std::env::var("VAULT_TOKEN").unwrap_or_default();
                match pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_live_vault(vault_addr, &token, mount).await {
                    Ok(r) => serde_json::to_value(&r).unwrap_or_default(),
                    Err(e) => json!({ "error": e }),
                }
            } else if let Some(provider) = args.get("live_provider").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let prov = provider.to_string();
                let region = args.get("region").and_then(Value::as_str).map(str::to_string);
                let vault_name = args.get("vault_name").and_then(Value::as_str).map(str::to_string);
                let location = args.get("location").and_then(Value::as_str).map(str::to_string);
                let project = args.get("project").and_then(Value::as_str).map(str::to_string);
                match tokio::task::spawn_blocking(move || {
                    pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_live_cli_provider(
                        &prov,
                        region.as_deref(),
                        vault_name.as_deref(),
                        location.as_deref(),
                        project.as_deref(),
                    )
                }).await {
                    Ok(Ok(r)) => serde_json::to_value(&r).unwrap_or_default(),
                    Ok(Err(e)) => json!({ "error": e }),
                    Err(e) => json!({ "error": format!("Live Cloud KMS worker failed: {}", e) }),
                }
            } else {
                let content = match require_str_present(args, "content") {
                    Ok(c) => c.to_string(),
                    Err(e) => return e,
                };
                let report = match tokio::task::spawn_blocking(move || {
                    pqcanary_core::scanner::cloud_kms::CloudKmsAuditor::audit_raw_content(&content)
                }).await {
                    Ok(r) => r,
                    Err(e) => return json!({ "error": format!("Cloud KMS audit worker failed: {}", e) }),
                };
                serde_json::to_value(&report).unwrap_or_default()
            }
        }

        "diff_cbom" => {
            let base_str = match require_nonempty_str(args, "base_cbom") {
                Ok(s) => s,
                Err(e) => return e,
            };
            let target_str = match require_nonempty_str(args, "target_cbom") {
                Ok(s) => s,
                Err(e) => return e,
            };
            let read_cbom_arg = |raw: &str| -> Result<String, Value> {
                if raw.trim_start().starts_with('{') {
                    return Ok(raw.to_string());
                }
                let (_, bytes) = read_validated_bounded_bytes(raw, 50 * 1024 * 1024)?;
                String::from_utf8(bytes)
                    .map_err(|e| json!({ "error": format!("CBOM file '{}' is not valid UTF-8: {}", raw, e) }))
            };
            let base_content = match read_cbom_arg(base_str) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let target_content = match read_cbom_arg(target_str) {
                Ok(c) => c,
                Err(e) => return e,
            };
            match tokio::task::spawn_blocking(move || {
                pqcanary_core::scanner::cbom_diff::CbomDiffEngine::diff_json_strings(&base_content, &target_content)
            }).await {
                Ok(Ok(rep)) => serde_json::to_value(&rep).unwrap_or_default(),
                Ok(Err(e)) => json!({ "error": e }),
                Err(e) => json!({ "error": format!("CBOM diff worker failed: {}", e) }),
            }
        }

        "analyze_pqc_mtu" => {
            let algo = match require_nonempty_str(args, "algorithm") {
                Ok(a) => a,
                Err(e) => return e,
            };
            let mtu = opt_usize(args, "mtu");
            let ipv6 = args.get("is_ipv6").and_then(Value::as_bool).unwrap_or(false);
            let rep = pqcanary_core::scanner::pqc_mtu::PqcMtuAnalyzer::analyze(algo, mtu, ipv6);
            serde_json::to_value(&rep).unwrap_or_default()
        }

        "audit_crypto_agility" => {
            let code = match require_str_present(args, "source_code") {
                Ok(c) => c,
                Err(e) => return e,
            };
            let file_name = args.get("file_name").and_then(Value::as_str).unwrap_or("snippet.ts");
            let findings = pqcanary_core::scanner::agility_scanner::AgilityScanner::audit_source(file_name, code);
            let rep = pqcanary_core::scanner::agility_scanner::AgilityScanner::evaluate_report(findings);
            serde_json::to_value(&rep).unwrap_or_default()
        }

        "generate_migration_roadmap" => {
            let path = match require_nonempty_str(args, "path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let name = args.get("project_name").and_then(Value::as_str).unwrap_or("Workspace");
            match resolve_target_findings(path).await {
                Ok(findings) => {
                    let roadmap = pqcanary_core::scanner::migration_sequencer::MigrationSequencer::sequence_from_findings(name, &findings);
                    serde_json::to_value(&roadmap).unwrap_or_default()
                }
                Err(err) => err,
            }
        }

        "generate_reencrypt_playbook" => {
            let provider = match require_nonempty_str(args, "provider") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let resource = match require_nonempty_str(args, "resource_name") {
                Ok(r) => r,
                Err(e) => return e,
            };
            let pb = pqcanary_core::scanner::reencrypt_playbook::ReencryptPlaybookGenerator::generate(provider, resource);
            serde_json::to_value(&pb).unwrap_or_default()
        }

        "analyze_ebpf_handshake" => {
            let hex_str = match require_nonempty_str(args, "payload_hex") {
                Ok(s) => s,
                Err(e) => return e,
            };
            let src = args.get("source_address").and_then(Value::as_str).unwrap_or("192.168.1.100:44320");
            let dst = args.get("destination_address").and_then(Value::as_str).unwrap_or("10.0.0.1:443");
            let bytes = match decode_strict_hex_mcp(hex_str) {
                Ok(b) => b,
                Err(e) => return e,
            };
            match pqcanary_core::scanner::ebpf_sniffer::EbpfSniffer::parse_handshake_bytes(&bytes, src, dst) {
                Ok(res) => serde_json::to_value(&res).unwrap_or_default(),
                Err(e) => json!({ "error": e }),
            }
        }

        "generate_k8s_mesh_remediation" => {
            let platform = match require_nonempty_str(args, "platform") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let name = args.get("name").and_then(Value::as_str).unwrap_or("pqc-hybrid-tls-enforce");
            let namespace = args.get("namespace").and_then(Value::as_str).unwrap_or("istio-system");
            let hybrid = args.get("hybrid_group").and_then(Value::as_str).unwrap_or("X25519MLKEM768");
            let p = match platform.to_lowercase().as_str() {
                "istio" => pqcanary_core::scanner::k8s_mesh::K8sIngressPlatform::IstioEnvoyFilter,
                "traefik" => pqcanary_core::scanner::k8s_mesh::K8sIngressPlatform::TraefikTLSOption,
                "nginx" => pqcanary_core::scanner::k8s_mesh::K8sIngressPlatform::NginxIngress,
                "gateway" | "gatewayapi" => pqcanary_core::scanner::k8s_mesh::K8sIngressPlatform::GatewayApi,
                _ => return json!({ "error": format!("Unsupported Kubernetes ingress platform '{}'. Expected istio, traefik, nginx, or gateway.", platform) }),
            };
            let cfg = pqcanary_core::scanner::k8s_mesh::K8sMeshConfig {
                platform: p,
                namespace: namespace.to_string(),
                name: name.to_string(),
                workload_selector: "istio=ingressgateway".to_string(),
                hybrid_group: hybrid.to_string(),
                min_tls_version: "TLSv1_3".to_string(),
            };
            let res = pqcanary_core::scanner::k8s_mesh::K8sMeshEngine::generate(&cfg);
            serde_json::to_value(&res).unwrap_or_default()
        }

        "audit_hsm_token" => {
            let provider = match require_nonempty_str(args, "provider") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let label = args.get("token_label").and_then(Value::as_str).unwrap_or("Production-Token");
            let firmware = args.get("firmware_version").and_then(Value::as_str).unwrap_or("7.8.1");
            let keys = opt_usize(args, "keys_stored").unwrap_or(50);
            let ml_kem = args.get("has_ml_kem").and_then(Value::as_bool).unwrap_or(false);
            let ml_dsa = args.get("has_ml_dsa").and_then(Value::as_bool).unwrap_or(false);
            let prov = match provider.to_lowercase().as_str() {
                "thales" | "luna" => pqcanary_core::scanner::hsm_audit::HsmProviderType::ThalesLuna7,
                "entrust" | "nshield" => pqcanary_core::scanner::hsm_audit::HsmProviderType::EntrustNshield,
                "aws" | "cloudhsm" => pqcanary_core::scanner::hsm_audit::HsmProviderType::AwsCloudHsm,
                "yubikey" => pqcanary_core::scanner::hsm_audit::HsmProviderType::YubiKeyPqc,
                "kmip" => pqcanary_core::scanner::hsm_audit::HsmProviderType::OasisKmip3,
                "pkcs11" | "generic" => pqcanary_core::scanner::hsm_audit::HsmProviderType::Pkcs11V3,
                _ => return json!({ "error": format!("Unknown HSM provider '{}'. Expected luna, nshield, cloudhsm, yubikey, kmip, or pkcs11.", provider) }),
            };
            let rep = pqcanary_core::scanner::hsm_audit::HsmAuditor::audit_hsm(prov, label, firmware, keys, ml_kem, ml_dsa);
            serde_json::to_value(&rep).unwrap_or_default()
        }

        "generate_runtime_shim" => {
            let mode_str = args.get("mode").and_then(Value::as_str).unwrap_or("audit");
            let log_path = args.get("log_output_path").and_then(Value::as_str).unwrap_or("/var/log/pqcanary_runtime.log");
            let hybrid = args.get("force_hybrid_group").and_then(Value::as_str).unwrap_or("X25519MLKEM768:X25519");
            let m = match mode_str.trim().to_ascii_lowercase().as_str() {
                "enforce" | "active" | "active_enforcement" => pqcanary_core::scanner::runtime_shim::ShimInterceptionMode::ActiveEnforcementAndPqcUpgrade,
                "audit" | "log" | "monitor" => pqcanary_core::scanner::runtime_shim::ShimInterceptionMode::AuditAndLogOnly,
                _ => return json!({ "error": format!("Invalid shim mode '{}'. Expected 'audit' or 'enforce'.", mode_str) }),
            };
            let cfg = pqcanary_core::scanner::runtime_shim::RuntimeShimConfig {
                mode: m,
                log_output_path: log_path.to_string(),
                force_hybrid_group: hybrid.to_string(),
                emit_udp_telemetry: true,
                udp_collector_endpoint: "127.0.0.1:9099".to_string(),
            };
            let c_code = pqcanary_core::scanner::runtime_shim::RuntimeShimGenerator::generate_linux_c_shim(&cfg);
            json!({
                "c_source": c_code,
                "instructions": pqcanary_core::scanner::runtime_shim::RuntimeShimGenerator::format_markdown(&cfg)
            })
        }

        "generate_autonomous_pr" => {
            let path = match require_nonempty_str(args, "path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let repo = args.get("repository_name").and_then(Value::as_str).unwrap_or("workspace/repo");
            let branch = args.get("default_branch").and_then(Value::as_str).unwrap_or("main");
            let commit = args.get("commit_sha").and_then(Value::as_str).unwrap_or("head");
            let author = args.get("author_name").and_then(Value::as_str).unwrap_or("CI/CD");
            match resolve_target_findings(path).await {
                Ok(findings) => {
                    let mut modified_files: Vec<String> = Vec::new();
                    for f in &findings {
                        if !f.file_path.is_empty() && !modified_files.contains(&f.file_path) {
                            modified_files.push(f.file_path.clone());
                        }
                    }
                    if modified_files.is_empty() {
                        modified_files.push(path.to_string());
                    }
                    let evt = pqcanary_core::scanner::autonomous_bot::GitWebhookPushEvent {
                        provider: pqcanary_core::scanner::autonomous_bot::GitPlatformProvider::GitHub,
                        repository_name: repo.to_string(),
                        default_branch: branch.to_string(),
                        commit_sha: commit.to_string(),
                        author_name: author.to_string(),
                        modified_files,
                    };
                    match pqcanary_core::scanner::autonomous_bot::AutonomousBotEngine::process_event(&evt, &findings) {
                        Some(pr) => serde_json::to_value(&pr).unwrap_or_default(),
                        None => json!({ "status": "NO_ACTIONABLE_VULNERABILITIES" }),
                    }
                }
                Err(err) => err,
            }
        }

        "export_oscal_compliance" => {
            let path = match require_nonempty_str(args, "path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let project = args.get("project_name").and_then(Value::as_str).unwrap_or("Production System");
            match resolve_target_findings(path).await {
                Ok(findings) => {
                    let rep = pqcanary_core::scanner::oscal_exporter::OscalExporter::evaluate_compliance(project, &findings);
                    let oscal_json = pqcanary_core::scanner::oscal_exporter::OscalExporter::export_oscal_json(&rep);
                    json!({
                        "assessment_report": rep,
                        "oscal_json": oscal_json
                    })
                }
                Err(err) => err,
            }
        }

        "simulate_quantum_downgrade" => {
            let target = match require_nonempty_str(args, "target") {
                Ok(t) => t,
                Err(e) => return e,
            };
            let strict = args.get("strict_cnsa").and_then(Value::as_bool).unwrap_or(false);
            let offline = args.get("offline").and_then(Value::as_bool).unwrap_or(false);
            if offline {
                let rep = pqcanary_core::scanner::downgrade_sim::DowngradeSimulator::simulate(target, strict);
                return json!({
                    "downgrade_report": rep,
                    "strict_cnsa": strict,
                    "markdown": pqcanary_core::scanner::downgrade_sim::DowngradeSimulator::format_markdown(&rep)
                });
            }
            if let Err(e) = pqcanary_core::api::validate_network_target_async(target).await {
                return json!({ "error": format!("Invalid network target: {}", e) });
            }
            match pqcanary_core::scanner::downgrade_sim::DowngradeSimulator::probe_downgrade_live(target).await {
                Ok(rep) => {
                    let strict_cnsa_passed = !strict
                        || (rep.vulnerable_count == 0
                            && rep.results.iter().all(|r| {
                                r.verdict == pqcanary_core::scanner::downgrade_sim::DowngradeVerdict::ResilientFailClosed
                                    && r.cnsa_compliance
                            }));
                    json!({
                        "downgrade_report": rep,
                        "strict_cnsa": strict,
                        "strict_cnsa_passed": strict_cnsa_passed,
                        "markdown": pqcanary_core::scanner::downgrade_sim::DowngradeSimulator::format_markdown(&rep)
                    })
                }
                Err(e) => json!({ "error": format!("Live downgrade probe failed: {} (set offline=true for policy matrix simulation)", e) }),
            }
        }

        "verify_acvp_kat_vectors" => {
            let raw_lib = match require_nonempty_str(args, "library_name") {
                Ok(l) => l,
                Err(e) => return e,
            };
            let lower_lib = raw_lib.to_ascii_lowercase();
            let looks_like_fs_path = raw_lib.contains('/')
                || raw_lib.contains('\\')
                || raw_lib.starts_with('.')
                || lower_lib.ends_with(".so")
                || lower_lib.contains(".so.")
                || lower_lib.ends_with(".dll")
                || lower_lib.ends_with(".dylib")
                || lower_lib.ends_with(".exe");
            let resolved_lib = if looks_like_fs_path {
                match pqcanary_core::api::validate_existing_local_path(raw_lib) {
                    Ok(p) => p,
                    Err(err) => return json!({ "error": format!("{}: {}", err.vulnerability_class, err.description) }),
                }
            } else {
                raw_lib.to_string()
            };
            let algo = args.get("algorithm_filter").and_then(Value::as_str);
            let rep = pqcanary_core::scanner::acvp_kat::AcvpKatHarness::verify_vectors(&resolved_lib, algo);
            json!({
                "kat_report": rep,
                "markdown": pqcanary_core::scanner::acvp_kat::AcvpKatHarness::format_markdown(&rep)
            })
        }

        "validate_composite_certificate" => {
            let target = match require_nonempty_str(args, "target_name") {
                Ok(t) => t,
                Err(e) => return e,
            };
            let raw_pem = args.get("certificate_pem").and_then(Value::as_str).unwrap_or("");
            let rep = pqcanary_core::scanner::composite_cert::CompositeCertValidator::audit_certificate(target, raw_pem);
            json!({
                "composite_report": rep,
                "markdown": pqcanary_core::scanner::composite_cert::CompositeCertValidator::format_markdown(&rep)
            })
        }

        "export_otel_cryptography" => {
            let path = match require_nonempty_str(args, "path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let service = args.get("service_name").and_then(Value::as_str).unwrap_or("crypto-service");
            let endpoint = args.get("collector_endpoint").and_then(Value::as_str).unwrap_or("http://localhost:4318/v1/logs").trim();
            if !(endpoint.starts_with("http://") || endpoint.starts_with("https://"))
                || endpoint.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return json!({ "error": "Invalid 'collector_endpoint': expected a valid http:// or https:// OTLP endpoint URL." });
            }
            match resolve_target_findings(path).await {
                Ok(findings) => {
                    let batch = pqcanary_core::scanner::otel_exporter::OtelCryptoExporter::export_from_findings(&findings, service, endpoint);
                    json!({
                        "delivery_mode": "payload_generated_offline",
                        "otel_payload": batch,
                        "markdown": pqcanary_core::scanner::otel_exporter::OtelCryptoExporter::format_markdown(&batch)
                    })
                }
                Err(err) => err,
            }
        }

        "verify_constant_time_execution" => {
            let routine = match require_nonempty_str(args, "routine_name") {
                Ok(r) => r.to_string(),
                Err(e) => return e,
            };
            if let Some(samples_data) = args.get("samples_data").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let data_owned = samples_data.to_string();
                let eval = match tokio::task::spawn_blocking(move || {
                    pqcanary_core::scanner::constant_time::ConstantTimeVerifier::evaluate_samples_from_text(&routine, &data_owned)
                })
                .await
                {
                    Ok(Ok(e)) => e,
                    Ok(Err(e)) => return json!({ "error": e }),
                    Err(e) => return json!({ "error": format!("Constant-time worker failed: {}", e) }),
                };
                return json!({ "constant_time_evaluation": eval });
            }
            let samples = match args.get("sample_count") {
                None | Some(Value::Null) => 10_000usize,
                Some(_) => match opt_usize(args, "sample_count") {
                    Some(n) if (2..=1_000_000).contains(&n) => n,
                    _ => return json!({ "error": "Invalid 'sample_count': must be an integer between 2 and 1,000,000." }),
                },
            };
            let rep = match tokio::task::spawn_blocking(move || {
                pqcanary_core::scanner::constant_time::ConstantTimeVerifier::audit_library(&routine, samples)
            })
            .await
            {
                Ok(r) => r,
                Err(e) => return json!({ "error": format!("Constant-time worker failed: {}", e) }),
            };
            json!({
                "constant_time_report": rep,
                "markdown": pqcanary_core::scanner::constant_time::ConstantTimeVerifier::format_markdown(&rep)
            })
        }

        "attest_cbom_provenance" => {
            let cbom = match require_nonempty_str(args, "cbom_json") {
                Ok(c) => c,
                Err(e) => return e,
            };
            let project = args.get("project_name").and_then(Value::as_str).unwrap_or("production-workload");
            let signer = args.get("signer_identity").and_then(Value::as_str).unwrap_or("security@example.com");
            let env = pqcanary_core::scanner::cbom_attest::CbomAttestor::attest_cbom(cbom, project, signer);
            json!({
                "attestation_envelope": env,
                "markdown": pqcanary_core::scanner::cbom_attest::CbomAttestor::format_markdown(&env)
            })
        }

        "audit_hbs_state" => {
            let target = match require_nonempty_str(args, "target_name") {
                Ok(t) => t,
                Err(e) => return e,
            };
            let content = match require_str_present(args, "state_content") {
                Ok(c) => c,
                Err(e) => return e,
            };
            let rep = pqcanary_core::scanner::hbs_state_auditor::HbsStateAuditor::audit_state_and_config(target, content);
            json!({
                "audit_report": rep,
                "markdown": pqcanary_core::scanner::hbs_state_auditor::HbsStateAuditor::format_markdown(&rep)
            })
        }

        "audit_vpn_tunnel" => {
            let target = match require_nonempty_str(args, "target_name") {
                Ok(t) => t,
                Err(e) => return e,
            };
            let content = match require_str_present(args, "config_content") {
                Ok(c) => c,
                Err(e) => return e,
            };
            let rep = pqcanary_core::scanner::vpn_scanner::VpnScanner::audit_config(target, content);
            json!({
                "audit_report": rep,
                "markdown": pqcanary_core::scanner::vpn_scanner::VpnScanner::format_markdown(&rep)
            })
        }

        "plan_db_envelope_migration" => {
            let schema = match require_nonempty_str(args, "schema_name") {
                Ok(s) => s,
                Err(e) => return e,
            };
            let content = match require_str_present(args, "source_content") {
                Ok(c) => c,
                Err(e) => return e,
            };
            let plan = pqcanary_core::scanner::db_envelope_scanner::DbEnvelopeScanner::audit_schema_or_orm(schema, content);
            json!({
                "migration_plan": plan,
                "markdown": pqcanary_core::scanner::db_envelope_scanner::DbEnvelopeScanner::format_markdown(&plan)
            })
        }

        "watch_workspace_delta" => {
            let path = match require_nonempty_str(args, "workspace_path") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let safe_path = match pqcanary_core::api::validate_existing_local_path(path) {
                Ok(p) => p,
                Err(err) => return json!({ "error": format!("{}: {}", err.vulnerability_class, err.description) }),
            };
            let sp_for_scan = safe_path.clone();
            let findings = match tokio::task::spawn_blocking(move || {
                pqcanary_core::scanner::orchestrator::MasterOrchestrator::new(&sp_for_scan).execute_full_scan()
            }).await {
                Ok(f) => f,
                Err(e) => return json!({ "error": format!("Watch scan worker failed: {}", e) }),
            };
            let store = MCP_WATCH_SNAPSHOTS.get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));
            let mut guard = store.lock().await;
            let delta = if let Some(prev_snap) = guard.get_mut(&safe_path) {
                pqcanary_core::scanner::watcher::WorkspaceWatcher::evaluate_cycle(prev_snap, &findings)
            } else {
                let mut init_snap = pqcanary_core::scanner::watcher::WorkspaceWatcher::initialize_snapshot(&safe_path);
                init_snap.active_findings = findings.clone();
                let d = pqcanary_core::scanner::watcher::WorkspaceWatcher::evaluate_cycle(&mut init_snap, &findings);
                guard.insert(safe_path, init_snap);
                d
            };
            json!({
                "delta_report": delta,
                "markdown": pqcanary_core::scanner::watcher::WorkspaceWatcher::format_markdown(&delta)
            })
        }

        "audit_kerberos_pkinit" => {
            let realm = match require_nonempty_str(args, "realm_name") {
                Ok(r) => r,
                Err(e) => return e,
            };
            let content = match require_str_present(args, "krb5_conf_content") {
                Ok(c) => c,
                Err(e) => return e,
            };
            let rep = pqcanary_core::scanner::kerberos_pkinit::KerberosPkinitAuditor::audit_config(realm, content);
            json!({
                "audit_report": rep,
                "markdown": pqcanary_core::scanner::kerberos_pkinit::KerberosPkinitAuditor::format_markdown(&rep)
            })
        }

        "patch_binary_import_table" => {
            let filename = match require_nonempty_str(args, "filename") {
                Ok(f) => f,
                Err(e) => return e,
            };
            let target_sym = args.get("target_symbol").and_then(Value::as_str).unwrap_or("RSA_generate_key_ex");
            let repl_sym = args.get("replacement_symbol").and_then(Value::as_str).unwrap_or("PQ_MLKEM768_keygen");
            let bytes = if let Some(hex_str) = args.get("binary_hex").and_then(Value::as_str) {
                match decode_strict_hex_mcp(hex_str) {
                    Ok(b) => b,
                    Err(e) => return e,
                }
            } else {
                match read_validated_bounded_bytes(filename, 50 * 1024 * 1024) {
                    Ok((_, b)) => b,
                    Err(e) => return e,
                }
            };
            let (res, patched_bytes) = pqcanary_core::scanner::binary_patcher::BinaryPatcher::patch_binary(
                filename,
                &bytes,
                Some((target_sym, repl_sym))
            );
            let patched_hex: String = patched_bytes.iter().map(|b| format!("{:02x}", b)).collect();
            json!({
                "patch_result": res,
                "patched_bytes_len": patched_bytes.len(),
                "patched_binary_hex": patched_hex,
                "markdown": pqcanary_core::scanner::binary_patcher::BinaryPatcher::format_markdown(&res)
            })
        }

        "interrogate_pkcs11_token" => {
            let path = match require_nonempty_str(args, "driver_path_or_desc") {
                Ok(p) => p,
                Err(e) => return e,
            };
            let rep = if let Some(content_str) = args.get("content").and_then(Value::as_str) {
                pqcanary_core::scanner::pkcs11_interrogator::Pkcs11Interrogator::interrogate_module(path, content_str.as_bytes())
            } else {
                let safe_path = match pqcanary_core::api::validate_existing_local_path(path) {
                    Ok(p) => p,
                    Err(err) => return json!({ "error": format!("{}: {}", err.vulnerability_class, err.description) }),
                };
                match std::fs::metadata(&safe_path) {
                    Ok(meta) if meta.len() > 50 * 1024 * 1024 => {
                        return json!({ "error": format!("PKCS#11 module '{}' exceeds 50 MiB limit.", safe_path) });
                    }
                    Err(e) => {
                        return json!({ "error": format!("Failed to stat PKCS#11 module '{}': {}", safe_path, e) });
                    }
                    Ok(_) => {}
                }
                match tokio::task::spawn_blocking(move || {
                    pqcanary_core::scanner::pkcs11_interrogator::Pkcs11Interrogator::interrogate_live_module(&safe_path)
                })
                .await
                {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => return json!({ "error": format!("PKCS#11 interrogation failed: {}", e) }),
                    Err(e) => return json!({ "error": format!("PKCS#11 worker failed: {}", e) }),
                }
            };
            json!({
                "interrogation_report": rep,
                "markdown": pqcanary_core::scanner::pkcs11_interrogator::Pkcs11Interrogator::format_markdown(&rep)
            })
        }

        "generate_cbom_datalake_schema" => {
            let repo = match require_nonempty_str(args, "repository_id") {
                Ok(r) => r,
                Err(e) => return e,
            };
            let cbom = args.get("cbom_json").and_then(Value::as_str).unwrap_or(r#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}"#);
            let plan = pqcanary_core::scanner::cbom_datalake::CbomDatalakeEngine::plan_datalake_integration(repo, cbom);
            json!({
                "datalake_plan": plan,
                "markdown": pqcanary_core::scanner::cbom_datalake::CbomDatalakeEngine::format_markdown(&plan)
            })
        }

        "profile_pqc_handshake_latency" => {
            let target = match require_nonempty_str(args, "target_endpoint") {
                Ok(t) => t,
                Err(e) => return e,
            };
            let samples = opt_usize(args, "sample_count").unwrap_or(10);
            let rep = if let Some(rtt_val) = args.get("base_rtt_ms") {
                if rtt_val.is_null() {
                    match pqcanary_core::scanner::pqc_latency_profiler::PqcLatencyProfiler::profile_endpoint_live(target, samples).await {
                        Ok(live) => live,
                        Err(e) => return json!({ "error": format!("Live PQC latency probe failed: {} (supply positive base_rtt_ms for analytical model)", e) }),
                    }
                } else if let Some(rtt) = rtt_val.as_f64().filter(|v| v.is_finite() && *v > 0.0) {
                    pqcanary_core::scanner::pqc_latency_profiler::PqcLatencyProfiler::profile_endpoint(target, samples, Some(rtt))
                } else {
                    return json!({ "error": "Invalid 'base_rtt_ms': must be a finite positive number > 0." });
                }
            } else {
                match pqcanary_core::scanner::pqc_latency_profiler::PqcLatencyProfiler::profile_endpoint_live(target, samples).await {
                    Ok(live) => live,
                    Err(e) => return json!({ "error": format!("Live PQC latency probe failed: {} (supply positive base_rtt_ms for analytical model)", e) }),
                }
            };
            json!({
                "latency_profile": rep,
                "markdown": pqcanary_core::scanner::pqc_latency_profiler::PqcLatencyProfiler::format_markdown(&rep)
            })
        }

        "verify_binary_patch_equivalence" => {
            let orig_name = match require_nonempty_str(args, "original_binary_name") {
                Ok(n) => n,
                Err(e) => return e,
            };
            let patched_name = match require_nonempty_str(args, "patched_binary_name") {
                Ok(n) => n,
                Err(e) => return e,
            };

            let orig_data = if let Some(hex_str) = args.get("original_binary_hex").and_then(Value::as_str) {
                match decode_strict_hex_mcp(hex_str) {
                    Ok(b) => b,
                    Err(e) => return e,
                }
            } else {
                match read_validated_bounded_bytes(orig_name, 50 * 1024 * 1024) {
                    Ok((_, b)) => b,
                    Err(e) => return e,
                }
            };

            let patched_data = if let Some(hex_str) = args.get("patched_binary_hex").and_then(Value::as_str) {
                match decode_strict_hex_mcp(hex_str) {
                    Ok(b) => b,
                    Err(e) => return e,
                }
            } else {
                match read_validated_bounded_bytes(patched_name, 50 * 1024 * 1024) {
                    Ok((_, b)) => b,
                    Err(e) => return e,
                }
            };

            let rep = pqcanary_core::scanner::binary_translation_validator::BinaryTranslationValidator::validate_translation(
                orig_name,
                &orig_data,
                patched_name,
                &patched_data,
            );

            json!({
                "validation_report": rep,
                "markdown": pqcanary_core::scanner::binary_translation_validator::BinaryTranslationValidator::format_markdown(&rep)
            })
        }

        "audit_dynamic_symbols" => {
            let target = match require_nonempty_str(args, "target_name") {
                Ok(t) => t,
                Err(e) => return e,
            };
            let content = match require_str_present(args, "content") {
                Ok(c) => c,
                Err(e) => return e,
            };
            let rep = pqcanary_core::scanner::dynamic_symbol_interceptor::DynamicSymbolInterceptor::audit_source(target, content);
            json!({
                "dynamic_symbols_report": rep,
                "markdown": pqcanary_core::scanner::dynamic_symbol_interceptor::DynamicSymbolInterceptor::format_markdown(&rep)
            })
        }

        "plan_post_quantum_acme_enrollment" => {
            let domain = match require_nonempty_str(args, "domain") {
                Ok(d) => d,
                Err(e) => return e,
            };
            let algo = args.get("algorithm").and_then(Value::as_str).unwrap_or("ML-DSA-65");
            let dir = args.get("acme_directory").and_then(Value::as_str).unwrap_or("https://acme.enterprise.internal/directory");
            let challenge = args.get("challenge_type").and_then(Value::as_str).unwrap_or("dns-01");
            let plan = pqcanary_core::scanner::pqc_acme_enrollment::PqcAcmeEnrollmentEngine::plan_enrollment(domain, algo, dir, challenge);
            json!({
                "acme_plan": plan,
                "markdown": pqcanary_core::scanner::pqc_acme_enrollment::PqcAcmeEnrollmentEngine::format_markdown(&plan)
            })
        }

        "evaluate_qrng_min_entropy" => {
            let source = match require_nonempty_str(args, "source_name") {
                Ok(s) => s.to_string(),
                Err(e) => return e,
            };
            let rep = if let Some(hex_str) = args.get("sample_hex").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let bytes = match decode_strict_hex_mcp(hex_str) {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                match tokio::task::spawn_blocking(move || {
                    pqcanary_core::scanner::qrng_entropy_evaluator::QrngEntropyEvaluator::evaluate_sample(&source, &bytes)
                })
                .await
                {
                    Ok(r) => r,
                    Err(e) => return json!({ "error": format!("QRNG evaluation worker failed: {}", e) }),
                }
            } else {
                let live_os = args.get("live_os_entropy").and_then(Value::as_bool).unwrap_or(false);
                let device_path = args.get("device_path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
                if !live_os && device_path.is_none() {
                    return json!({ "error": "Provide 'sample_hex', set 'live_os_entropy': true, or specify 'device_path'." });
                }
                let sample_bytes = match args.get("sample_bytes") {
                    None | Some(Value::Null) => 4096usize,
                    Some(_) => match opt_usize(args, "sample_bytes") {
                        Some(n) if (256..=1_048_576).contains(&n) => n,
                        _ => return json!({ "error": "Invalid 'sample_bytes': must be an integer between 256 and 1,048,576." }),
                    },
                };
                let safe_device: Option<String> = match device_path {
                    Some(dp) if matches!(dp, "/dev/hwrng" | "/dev/urandom" | "/dev/random") => Some(dp.to_string()),
                    Some(dp) => match pqcanary_core::api::validate_existing_local_path(dp) {
                        Ok(p) => {
                            if !std::path::Path::new(&p).is_file() {
                                return json!({ "error": format!("Entropy source path '{}' must be a regular file or allowlisted RNG device.", p) });
                            }
                            Some(p)
                        }
                        Err(err) => return json!({ "error": format!("{}: {}", err.vulnerability_class, err.description) }),
                    },
                    None => None,
                };
                let src_label = source.clone();
                match tokio::task::spawn_blocking(move || {
                    let mut r = pqcanary_core::scanner::qrng_entropy_evaluator::QrngEntropyEvaluator::sample_hardware_or_os_entropy(
                        safe_device.as_deref(),
                        sample_bytes,
                    )?;
                    r.source_name = format!("{} [{}]", src_label, r.source_name);
                    Ok::<_, String>(r)
                })
                .await
                {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => return json!({ "error": format!("Live entropy sampling failed: {}", e) }),
                    Err(e) => return json!({ "error": format!("Live entropy worker failed: {}", e) }),
                }
            };
            json!({
                "entropy_report": rep,
                "markdown": pqcanary_core::scanner::qrng_entropy_evaluator::QrngEntropyEvaluator::format_markdown(&rep)
            })
        }

        "attest_cmvp_fips140_firmware" => {
            let module = match require_nonempty_str(args, "module_query") {
                Ok(m) => m,
                Err(e) => return e,
            };
            let fw = args.get("firmware_version").and_then(Value::as_str).unwrap_or("");
            let rep = pqcanary_core::scanner::cmvp_firmware_registry::CmvpFirmwareRegistry::attest_module(module, fw);
            json!({
                "cmvp_report": rep,
                "markdown": pqcanary_core::scanner::cmvp_firmware_registry::CmvpFirmwareRegistry::format_markdown(&rep)
            })
        }

        "encode_kmip_wire_frame" => {
            let algo = match require_nonempty_str(args, "algorithm") {
                Ok(a) => a,
                Err(e) => return e,
            };
            let len: u32 = match args.get("length_bits") {
                None | Some(Value::Null) => 768,
                Some(_) => match opt_usize(args, "length_bits").and_then(|v| u32::try_from(v).ok()) {
                    Some(v) if v > 0 => v,
                    _ => return json!({ "error": "Invalid 'length_bits': must be a positive integer fitting in u32." }),
                },
            };
            let wire = pqcanary_core::scanner::kmip_wire_protocol::KmipWireProtocol::encode_create_key_pair_request(algo, len);
            if let Some(endpoint) = args.get("endpoint").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let use_tls = args.get("use_tls").and_then(Value::as_bool).unwrap_or(true);
                match pqcanary_core::scanner::kmip_wire_protocol::KmipWireProtocol::send_kmip_request(endpoint, &wire, use_tls).await {
                    Ok(rep) => json!({
                        "mode": if use_tls { "live_kmip_tls" } else { "live_kmip_tcp" },
                        "endpoint": endpoint,
                        "kmip_result": rep,
                        "markdown": pqcanary_core::scanner::kmip_wire_protocol::KmipWireProtocol::format_markdown(&rep)
                    }),
                    Err(e) => json!({ "error": format!("Live KMIP exchange failed: {}", e) }),
                }
            } else {
                let rep = pqcanary_core::scanner::kmip_wire_protocol::KmipWireProtocol::decode_response_frame(&wire);
                json!({
                    "mode": "local_wire_loopback",
                    "kmip_result": rep,
                    "markdown": pqcanary_core::scanner::kmip_wire_protocol::KmipWireProtocol::format_markdown(&rep)
                })
            }
        }

        "analyze_interprocedural_dataflow" => {
            const MAX_FILES: usize = 2000;
            const MAX_SINGLE_FILE_BYTES: usize = 2 * 1024 * 1024;
            const MAX_TOTAL_BYTES: usize = 20 * 1024 * 1024;

            let mut pairs: Vec<(String, String)> = Vec::new();
            let mut total_bytes: usize = 0;

            if let Some(arr) = args.get("files").and_then(Value::as_array) {
                if arr.len() > MAX_FILES {
                    return json!({ "error": format!("Too many files in request (max {} files).", MAX_FILES) });
                }
                for item in arr {
                    if let (Some(p), Some(c)) = (
                        item.get("path").and_then(Value::as_str),
                        item.get("content").and_then(Value::as_str),
                    ) {
                        if c.len() > MAX_SINGLE_FILE_BYTES {
                            return json!({ "error": format!("File '{}' exceeds 2 MiB single-file limit.", p) });
                        }
                        if total_bytes.saturating_add(c.len()) > MAX_TOTAL_BYTES {
                            return json!({ "error": "Total payload exceeds 20 MiB limit for interprocedural dataflow analysis." });
                        }
                        total_bytes += c.len();
                        pairs.push((p.to_string(), c.to_string()));
                    }
                }
            } else if let Some(path_str) = args.get("path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let safe = match pqcanary_core::api::validate_existing_local_path(path_str) {
                    Ok(p) => p,
                    Err(e) => return json!({ "error": format!("Invalid path: {}", e.description) }),
                };
                let collected = tokio::task::spawn_blocking(move || -> Result<Vec<(String, String)>, String> {
                    let mut out = Vec::new();
                    let mut acc_bytes: usize = 0;
                    let p = std::path::Path::new(&safe);
                    if p.is_file() {
                        let meta = std::fs::metadata(p).map_err(|e| format!("Failed to stat '{}': {}", safe, e))?;
                        if meta.len() > MAX_SINGLE_FILE_BYTES as u64 {
                            return Err(format!("File '{}' exceeds 2 MiB single-file limit.", safe));
                        }
                        if let Ok(src) = std::fs::read_to_string(p) {
                            out.push((safe, src));
                        }
                    } else {
                        let walker = pqcanary_core::scanner::walker::MonorepoWalker::new(&safe);
                        for fp in walker.collect_files() {
                            if out.len() >= MAX_FILES {
                                break;
                            }
                            if let Ok(meta) = std::fs::metadata(&fp) {
                                if meta.len() > MAX_SINGLE_FILE_BYTES as u64 {
                                    continue;
                                }
                                if acc_bytes.saturating_add(meta.len() as usize) > MAX_TOTAL_BYTES {
                                    break;
                                }
                            }
                            if let Ok(src) = std::fs::read_to_string(&fp) {
                                if acc_bytes.saturating_add(src.len()) > MAX_TOTAL_BYTES {
                                    break;
                                }
                                acc_bytes += src.len();
                                out.push((fp.to_string_lossy().to_string(), src));
                            }
                        }
                    }
                    Ok(out)
                })
                .await;

                match collected {
                    Ok(Ok(v)) => pairs = v,
                    Ok(Err(msg)) => return json!({ "error": msg }),
                    Err(e) => return json!({ "error": format!("Dataflow file loader failed: {}", e) }),
                }
            } else {
                return json!({ "error": "Provide either 'files' ([{path, content}]) or 'path'." });
            }

            match tokio::task::spawn_blocking(move || {
                pqcanary_core::scanner::dataflow_engine::InterproceduralDataflowEngine::analyze_files(&pairs)
            })
            .await
            {
                Ok(report) => serde_json::to_value(&report).unwrap_or_default(),
                Err(e) => json!({ "error": format!("Interprocedural dataflow worker failed: {}", e) }),
            }
        }

        "analyze_compiler_ir" => {
            if let Some(ir_src) = args.get("ir_source").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                let fname = args.get("file_name").and_then(Value::as_str).unwrap_or("module.ll").to_string();
                let owned = ir_src.to_string();
                match tokio::task::spawn_blocking(move || {
                    pqcanary_core::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::analyze_ir(&fname, &owned)
                }).await {
                    Ok(rep) => {
                        let findings = pqcanary_core::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::to_comprehensive_findings(&rep);
                        json!({ "kind": "llvm_ir", "report": rep, "findings": findings })
                    }
                    Err(e) => json!({ "error": format!("LLVM IR analyzer failed: {}", e) }),
                }
            } else if let Some(cls_hex) = args.get("class_hex").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                let bytes = match decode_strict_hex_mcp(cls_hex) {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                let fname = args.get("file_name").and_then(Value::as_str).unwrap_or("App.class").to_string();
                match tokio::task::spawn_blocking(move || {
                    pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_class_bytes(&fname, &bytes)
                }).await {
                    Ok(Ok(rep)) => {
                        let findings = pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep);
                        json!({ "kind": "jvm_class", "report": rep, "findings": findings })
                    }
                    Ok(Err(e)) => json!({ "error": e }),
                    Err(e) => json!({ "error": format!("JVM bytecode analyzer failed: {}", e) }),
                }
            } else if let Some(path_str) = args.get("path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let (safe_path, bytes) = match read_validated_bounded_bytes(path_str, 50 * 1024 * 1024) {
                    Ok(res) => res,
                    Err(e) => return e,
                };
                let ext = std::path::Path::new(&safe_path)
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                match tokio::task::spawn_blocking(move || -> Result<Value, String> {
                    if ext == "ll" {
                        let src = String::from_utf8(bytes).map_err(|e| format!("Invalid UTF-8 in LLVM IR: {}", e))?;
                        let rep = pqcanary_core::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::analyze_ir(&safe_path, &src);
                        let findings = pqcanary_core::scanner::llvm_ir_analyzer::LlvmIrAnalyzer::to_comprehensive_findings(&rep);
                        Ok(json!({ "kind": "llvm_ir", "report": rep, "findings": findings }))
                    } else if ext == "class" {
                        let rep = pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_class_bytes(&safe_path, &bytes)?;
                        let findings = pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep);
                        Ok(json!({ "kind": "jvm_class", "report": rep, "findings": findings }))
                    } else if ext == "jar" || ext == "war" {
                        let rep = pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::analyze_jar_bytes(&safe_path, &bytes)?;
                        let findings = pqcanary_core::scanner::jvm_bytecode_analyzer::JvmBytecodeAnalyzer::to_comprehensive_findings(&rep);
                        Ok(json!({ "kind": "jvm_jar", "report": rep, "findings": findings }))
                    } else {
                        Err("Unsupported artifact extension; expected .ll, .class, .jar, or .war.".to_string())
                    }
                }).await {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => json!({ "error": e }),
                    Err(e) => json!({ "error": format!("Compiler-IR worker failed: {}", e) }),
                }
            } else {
                json!({ "error": "Provide one of 'ir_source', 'class_hex', or 'path'." })
            }
        }

        "ingest_runtime_telemetry" => {
            let jsonl = match require_str_present(args, "jsonl") {
                Ok(s) => s,
                Err(e) => return e,
            };
            let emit_cbom = args.get("emit_cbom").and_then(Value::as_bool).unwrap_or(false);
            let report = pqcanary_core::scanner::runtime_telemetry::RuntimeTelemetryEngine::ingest_jsonl(jsonl);
            let findings = pqcanary_core::scanner::runtime_telemetry::RuntimeTelemetryEngine::to_comprehensive_findings(&report);
            let qramm = pqcanary_core::scanner::qramm::QrammEngine::calculate_score(&findings);
            if emit_cbom {
                let cbom = pqcanary_core::scanner::cbom::CbomGenerator::generate_cbom(&findings, "runtime-telemetry");
                json!({
                    "telemetry_report": report,
                    "qramm": qramm,
                    "findings": findings,
                    "cbom": cbom
                })
            } else {
                json!({
                    "telemetry_report": report,
                    "qramm": qramm,
                    "findings": findings
                })
            }
        }

        "verify_mtc_proof" => {
            if let Some(inc_val) = args.get("inclusion_proof").filter(|v| !v.is_null()) {
                match serde_json::from_value::<pqcanary_core::scanner::mtc_verifier::MtcInclusionProof>(inc_val.clone()) {
                    Ok(proof) => match pqcanary_core::scanner::mtc_verifier::MtcVerifier::verify_inclusion_proof(&proof) {
                        Ok(res) => serde_json::to_value(&res).unwrap_or_default(),
                        Err(e) => json!({ "error": e }),
                    },
                    Err(e) => json!({ "error": format!("Invalid inclusion_proof JSON: {}", e) }),
                }
            } else if let Some(cons_val) = args.get("consistency_proof").filter(|v| !v.is_null()) {
                match serde_json::from_value::<pqcanary_core::scanner::mtc_verifier::MtcConsistencyProof>(cons_val.clone()) {
                    Ok(proof) => match pqcanary_core::scanner::mtc_verifier::MtcVerifier::verify_consistency_proof(&proof) {
                        Ok(res) => serde_json::to_value(&res).unwrap_or_default(),
                        Err(e) => json!({ "error": e }),
                    },
                    Err(e) => json!({ "error": format!("Invalid consistency_proof JSON: {}", e) }),
                }
            } else {
                json!({ "error": "Provide either 'inclusion_proof' or 'consistency_proof'." })
            }
        }

        "scan_keystore" => {
            if let Some(hex_str) = args.get("hex_content").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                let bytes = match decode_strict_hex_mcp(hex_str) {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                let fname = args.get("file_name").and_then(Value::as_str).unwrap_or("keystore.jks").to_string();
                match tokio::task::spawn_blocking(move || {
                    pqcanary_core::scanner::keystore_scanner::KeystoreScanner::scan_binary_keystore(&fname, &bytes)
                }).await {
                    Ok(rep) => serde_json::to_value(&rep).unwrap_or_default(),
                    Err(e) => json!({ "error": format!("Keystore scan worker failed: {}", e) }),
                }
            } else if let Some(text) = args.get("text_content").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                let owned = text.to_string();
                let fname = args.get("file_name").and_then(Value::as_str).unwrap_or("authorized_keys").to_string();
                match tokio::task::spawn_blocking(move || {
                    pqcanary_core::scanner::keystore_scanner::KeystoreScanner::scan_text_keystore(std::path::Path::new(&fname), &owned)
                }).await {
                    Ok(rep) => serde_json::to_value(&rep).unwrap_or_default(),
                    Err(e) => json!({ "error": format!("Keystore scan worker failed: {}", e) }),
                }
            } else if let Some(path_str) = args.get("path").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let (safe_path, bytes) = match read_validated_bounded_bytes(path_str, 50 * 1024 * 1024) {
                    Ok(res) => res,
                    Err(e) => return e,
                };
                match tokio::task::spawn_blocking(move || {
                    pqcanary_core::scanner::keystore_scanner::KeystoreScanner::scan_binary_keystore(&safe_path, &bytes)
                }).await {
                    Ok(rep) => serde_json::to_value(&rep).unwrap_or_default(),
                    Err(e) => json!({ "error": format!("Keystore scan worker failed: {}", e) }),
                }
            } else {
                json!({ "error": "Provide one of 'path', 'hex_content', or 'text_content'." })
            }
        }

        _ => json!({ "error": format!("Unknown tool: {}", name) }),
    }
}


// ─── MCP Auto-Install Config Generator ─────────────────────────────────────────

/// Prints the correct MCP configuration for the current binary path.
/// Supports Claude Desktop, Cursor, Windsurf, and any MCP-compatible client.
fn print_mcp_install_config() {
    let exe_path = std::env::current_exe()
        .unwrap_or_else(|_| std::path::PathBuf::from("pqcanary-mcp"));
    let exe_str = exe_path.to_string_lossy().replace('\\', "/");

    let config = serde_json::json!({
        "mcpServers": {
            "pqcanary": {
                "command": exe_str,
                "args": [],
                "env": {}
            }
        }
    });

    println!("\n╔══════════════════════════════════════════════════════════════╗");
    println!("║          PQCanary MCP Auto-Install Configuration             ║");
    println!("╚══════════════════════════════════════════════════════════════╝\n");
    println!("Binary path detected: {}\n", exe_str);
    println!("Add the following to your MCP client configuration:\n");
    if cfg!(target_os = "windows") {
        println!("  Claude Desktop: %APPDATA%\\Claude\\claude_desktop_config.json");
        println!("  Cursor:         %APPDATA%\\Cursor\\User\\mcp.json");
        println!("  Windsurf:       %APPDATA%\\Windsurf\\mcp.json");
        println!("  Antigravity:    %USERPROFILE%\\.gemini\\config\\mcp_config.json");
        println!("  VS Code (MCP):  %APPDATA%\\Code\\User\\mcp.json");
        println!("  Kiro AI:        %APPDATA%\\Kiro\\mcp.json");
        println!("  Roo Code:       %APPDATA%\\Code\\User\\globalStorage\\rooveteran.roo-cline\\settings\\cline_mcp_settings.json");
        println!("  OpenCode:       %APPDATA%\\opencode\\mcp.json");
        println!("  Cline:          %APPDATA%\\Code\\User\\globalStorage\\saoudrizwan.claude-dev\\settings\\cline_mcp_settings.json\n");
    } else if cfg!(target_os = "macos") {
        println!("  Claude Desktop: ~/Library/Application Support/Claude/claude_desktop_config.json");
        println!("  Cursor:         ~/Library/Application Support/Cursor/User/mcp.json");
        println!("  Windsurf:       ~/Library/Application Support/Windsurf/mcp.json");
        println!("  Antigravity:    ~/.gemini/config/mcp_config.json");
        println!("  VS Code (MCP):  ~/Library/Application Support/Code/User/mcp.json");
        println!("  Kiro AI:        ~/Library/Application Support/Kiro/mcp.json");
        println!("  Roo Code:       ~/Library/Application Support/Code/User/globalStorage/rooveteran.roo-cline/settings/cline_mcp_settings.json");
        println!("  OpenCode:       ~/.config/opencode/mcp.json");
        println!("  Cline:          ~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json\n");
    } else {
        println!("  Claude Desktop: ~/.config/Claude/claude_desktop_config.json");
        println!("  Cursor:         ~/.config/Cursor/User/mcp.json");
        println!("  Windsurf:       ~/.config/Windsurf/mcp.json");
        println!("  Antigravity:    ~/.gemini/config/mcp_config.json");
        println!("  VS Code (MCP):  ~/.config/Code/User/mcp.json");
        println!("  Kiro AI:        ~/.config/kiro/mcp.json");
        println!("  Roo Code:       ~/.config/Code/User/globalStorage/rooveteran.roo-cline/settings/cline_mcp_settings.json");
        println!("  OpenCode:       ~/.config/opencode/mcp.json");
        println!("  Cline:          ~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json\n");
    }
    println!("{}", serde_json::to_string_pretty(&config).unwrap_or_default());
    println!("\nOr install directly for your IDE / agent:");
    println!("  pqcanary-mcp --install-to antigravity");
    println!("  pqcanary-mcp --install-to vscode");
    println!("  pqcanary-mcp --install-to kiro");
    println!("  pqcanary-mcp --install-to roocode");
    println!("  pqcanary-mcp --install-to opencode");
    println!("  pqcanary-mcp --install-to cursor");
    println!("  pqcanary-mcp --install-to windsurf");
    println!("  pqcanary-mcp --install-to claude-desktop\n");

}

/// Attempt to write MCP config directly to the OS-native config path for a known client.
fn install_to_client(target: &str) -> Result<(), String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Cannot determine binary path: {}", e))?;
    let exe_str = exe_path.to_string_lossy().replace('\\', "/");

    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string())
        .replace('\\', "/");

    let config_root = if cfg!(target_os = "windows") {
        std::env::var("APPDATA")
            .unwrap_or_else(|_| format!("{}/AppData/Roaming", home))
            .replace('\\', "/")
    } else if cfg!(target_os = "macos") {
        format!("{}/Library/Application Support", home)
    } else {
        std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| format!("{}/.config", home))
            .replace('\\', "/")
    };

    let target_lower = target.to_lowercase();
    let config_paths: Vec<String> = match target_lower.as_str() {
        "codex" | "openai-codex" | "openai" => vec![
            format!("{}/.codex/mcp.json", home),
        ],
        "deepseek" => vec![
            format!("{}/deepseek/mcp.json", config_root),
        ],
        "trae" | "bytedance-trae" => vec![
            format!("{}/Trae/mcp.json", config_root),
        ],
        "qwen" | "qwen-agent" => vec![
            format!("{}/qwen/mcp.json", config_root),
        ],
        "comate" | "baidu-comate" => vec![
            format!("{}/comate/mcp.json", config_root),
        ],
        "lingma" | "alibaba-lingma" => vec![
            format!("{}/lingma/mcp.json", config_root),
        ],
        "kimi" | "moonshot-kimi" | "moonshot" => vec![
            format!("{}/kimi/mcp.json", config_root),
        ],
        "codegeex" => vec![
            format!("{}/codegeex/mcp.json", config_root),
        ],
        "codeium" => vec![
            format!("{}/codeium/mcp.json", config_root),
        ],
        "continue" | "continue-dev" => vec![
            format!("{}/.continue/config.json", home),
        ],
        "claude-desktop" | "claude" => vec![
            format!("{}/Claude/claude_desktop_config.json", config_root),
        ],
        "cursor" => vec![
            format!("{}/Cursor/User/mcp.json", config_root),
        ],
        "windsurf" => vec![
            format!("{}/Windsurf/mcp.json", config_root),
        ],
        "antigravity" | "gemini" => vec![
            format!("{}/.gemini/config/mcp_config.json", home),
        ],
        "kiro" => vec![
            format!("{}/Kiro/mcp.json", config_root),
        ],
        "roocode" | "roo" | "roo-cline" => vec![
            format!("{}/Code/User/globalStorage/rooveteran.roo-cline/settings/cline_mcp_settings.json", config_root),
        ],
        "opencode" => vec![
            format!("{}/opencode/mcp.json", config_root),
        ],
        "vscode" | "vs-code" => vec![
            format!("{}/Code/User/mcp.json", config_root),
        ],
        "cline" => vec![
            format!("{}/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", config_root),
        ],
        _ => return Err(format!(
            "Unknown client target '{}'. Supported targets: codex, deepseek, trae, qwen, comate, lingma, kimi, codegeex, codeium, continue, antigravity, kiro, roocode, opencode, cursor, windsurf, claude-desktop, cline, vscode",
            target
        )),
    };

    let servers_key = if matches!(target_lower.as_str(), "vscode" | "vs-code") {
        "servers"
    } else {
        "mcpServers"
    };

    let mut installed_any = false;

    for config_path in config_paths {
        let path = std::path::Path::new(&config_path);

        // Read existing config if present (refuse to overwrite corrupt/non-object JSON)
        let mut existing: serde_json::Value = if path.exists() {
            let content = std::fs::read_to_string(path)
                .map_err(|e| format!("Failed to read '{}': {}", config_path, e))?;
            if content.trim().is_empty() {
                serde_json::json!({})
            } else {
                serde_json::from_str(&content)
                    .map_err(|e| format!("Existing config '{}' is invalid JSON (refusing to overwrite): {}", config_path, e))?
            }
        } else {
            serde_json::json!({})
        };

        let Some(root_obj) = existing.as_object_mut() else {
            return Err(format!("Existing config '{}' root must be a JSON object.", config_path));
        };
        if !root_obj.contains_key(servers_key) {
            root_obj.insert(servers_key.to_string(), serde_json::json!({}));
        }
        let Some(servers_obj) = root_obj.get_mut(servers_key).and_then(|v| v.as_object_mut()) else {
            return Err(format!("Existing config '{}' field '{}' is not a JSON object.", config_path, servers_key));
        };
        servers_obj.insert(
            "pqcanary".to_string(),
            serde_json::json!({
                "command": exe_str,
                "args": [],
                "env": {}
            }),
        );

        // Create parent directories if needed
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create config directory '{}': {}", parent.display(), e))?;
        }

        let serialized = serde_json::to_string_pretty(&existing)
            .map_err(|e| format!("Failed to serialize MCP config JSON for '{}': {}", config_path, e))?;
        std::fs::write(path, serialized)
            .map_err(|e| format!("Failed to write '{}': {}", config_path, e))?;
        println!("OK: PQCanary MCP server registered in: {}", config_path);
        installed_any = true;
    }

    if installed_any {
        println!("   Restart {} to activate.", target);
        Ok(())
    } else {
        Err(format!("Could not write configuration for target '{}'. Ensure directory permissions are correct.", target))
    }
}


// ─── Main Server Loop ─────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Handle --install / --install-to <client> flags before starting the MCP loop
    if args.len() > 1 {
        match args[1].as_str() {
            "--install" | "-i" => {
                print_mcp_install_config();
                return;
            }
            "--install-to" => {
                if args.len() <= 2 || args[2].trim().is_empty() {
                    eprintln!("pqcanary-mcp: --install-to requires a client name (e.g. antigravity, cursor, windsurf, claude-desktop).");
                    std::process::exit(2);
                }
                if let Err(e) = install_to_client(&args[2]) {
                    eprintln!("pqcanary-mcp: Install error: {}", e);
                    std::process::exit(1);
                }
                return;
            }
            "--help" | "-h" => {
                println!("pqcanary-mcp — PQCanary Universal MCP Server");
                println!("Usage:");
                println!("  pqcanary-mcp                               Start MCP server (stdio JSON-RPC 2.0)");
                println!("  pqcanary-mcp --install                     Print MCP JSON config for auto-detected path");
                println!("  pqcanary-mcp --install-to antigravity      Register in Antigravity IDE");
                println!("  pqcanary-mcp --install-to kiro             Register in Kiro AI Editor");
                println!("  pqcanary-mcp --install-to roocode          Register in Roo Code (VS Code)");
                println!("  pqcanary-mcp --install-to opencode         Register in OpenCode Interpreter");
                println!("  pqcanary-mcp --install-to cursor           Register in Cursor IDE");
                println!("  pqcanary-mcp --install-to windsurf         Register in Windsurf Editor");
                println!("  pqcanary-mcp --install-to claude-desktop   Register in Claude Desktop");
                return;
            }

            "--version" | "-V" => {
                println!("pqcanary-mcp {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            other => {
                eprintln!("pqcanary-mcp: unrecognized argument '{}'. Run with --help for usage.", other);
                std::process::exit(2);
            }
        }
    }

    eprintln!("pqcanary-mcp: PQCanary MCP Server v{} starting on stdio", env!("CARGO_PKG_VERSION"));
    eprintln!("pqcanary-mcp: Waiting for JSON-RPC 2.0 requests on stdin...");

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
    let mut async_stdout = tokio::io::stdout();

    loop {
        let line = match stdin_lines.next_line().await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                eprintln!("pqcanary-mcp: stdin read error: {}", e);
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }

        let preview: String = line.chars().take(200).collect();
        eprintln!("pqcanary-mcp: Received: {}", preview);

        let raw_val: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let err_response = JsonRpcResponse::err(
                    Value::Null,
                    -32700,
                    format!("Parse error: {}", e),
                );
                let out_line = serde_json::to_string(&err_response).unwrap_or_default();
                let _ = async_stdout.write_all(out_line.as_bytes()).await;
                let _ = async_stdout.write_all(b"\n").await;
                let _ = async_stdout.flush().await;
                continue;
            }
        };

        let has_id = raw_val.as_object().is_some_and(|o| o.contains_key("id"));
        let raw_id = raw_val.get("id").cloned().unwrap_or(Value::Null);
        let request: JsonRpcRequest = match serde_json::from_value::<JsonRpcRequest>(raw_val) {
            Ok(r) if r.jsonrpc == "2.0" => r,
            Ok(r) => {
                let id = r.id.unwrap_or(Value::Null);
                let err_response = JsonRpcResponse::err(id, -32600, "Invalid Request: 'jsonrpc' must be '2.0'".to_string());
                let out_line = serde_json::to_string(&err_response).unwrap_or_default();
                let _ = async_stdout.write_all(out_line.as_bytes()).await;
                let _ = async_stdout.write_all(b"\n").await;
                let _ = async_stdout.flush().await;
                continue;
            }
            Err(e) => {
                let err_response = JsonRpcResponse::err(
                    raw_id,
                    -32600,
                    format!("Invalid Request: {}", e),
                );
                let out_line = serde_json::to_string(&err_response).unwrap_or_default();
                let _ = async_stdout.write_all(out_line.as_bytes()).await;
                let _ = async_stdout.write_all(b"\n").await;
                let _ = async_stdout.flush().await;
                continue;
            }
        };

        // Per JSON-RPC 2.0, notifications strictly omit `id` (explicit `"id": null` is a request and must be answered)
        if !has_id {
            continue;
        }

        let id = request.id.clone().unwrap_or(Value::Null);
        let response = match request.method.as_str() {
            // ── MCP Lifecycle ─────────────────────────────────────────────────
            "initialize" => {
                JsonRpcResponse::ok(id, json!({
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {
                        "name": "pqcanary",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "capabilities": {
                        "tools": {}
                    }
                }))
            }
            "ping" => {
                JsonRpcResponse::ok(id, json!({}))
            }

            // ── MCP Tool Discovery ────────────────────────────────────────────
            "tools/list" => {
                JsonRpcResponse::ok(id, tool_list())
            }

            // ── MCP Tool Invocation ───────────────────────────────────────────
            "tools/call" => {
                let params = request.params.as_ref().unwrap_or(&Value::Null);
                let tool_name = match params.get("name").and_then(Value::as_str).map(str::trim) {
                    Some(n) if !n.is_empty() => n,
                    _ => {
                        let err_resp = JsonRpcResponse::err(
                            id,
                            -32602,
                            "Invalid params: tools/call requires non-empty string 'name'".to_string(),
                        );
                        let out_line = serde_json::to_string(&err_resp).unwrap_or_default();
                        let _ = async_stdout.write_all(out_line.as_bytes()).await;
                        let _ = async_stdout.write_all(b"\n").await;
                        let _ = async_stdout.flush().await;
                        continue;
                    }
                };
                let tool_args = params.get("arguments").unwrap_or(&Value::Null);
                if !tool_args.is_object() && !tool_args.is_null() {
                    let err_resp = JsonRpcResponse::err(
                        id,
                        -32602,
                        "Invalid params: 'arguments' must be a JSON object.".to_string(),
                    );
                    let out_line = serde_json::to_string(&err_resp).unwrap_or_default();
                    let _ = async_stdout.write_all(out_line.as_bytes()).await;
                    let _ = async_stdout.write_all(b"\n").await;
                    let _ = async_stdout.flush().await;
                    continue;
                }

                eprintln!("pqcanary-mcp: Calling tool: {}", tool_name);
                let result = dispatch_tool(tool_name, tool_args).await;
                let is_err = result.get("error").is_some();

                let mut payload = json!({
                    "content": [
                        {
                            "type": "text",
                            "text": serde_json::to_string_pretty(&result).unwrap_or_default()
                        }
                    ]
                });
                if is_err {
                    payload["isError"] = json!(true);
                }
                JsonRpcResponse::ok(id, payload)
            }

            // ── Unknown method ────────────────────────────────────────────────
            other => {
                eprintln!("pqcanary-mcp: Unknown method: {}", other);
                JsonRpcResponse::err(id, -32601, format!("Method not found: {}", other))
            }
        };

        let response_str = serde_json::to_string(&response).unwrap_or_default();
        eprintln!("pqcanary-mcp: Sending response ({}B)", response_str.len());
        let _ = async_stdout.write_all(response_str.as_bytes()).await;
        let _ = async_stdout.write_all(b"\n").await;
        let _ = async_stdout.flush().await;
    }

    eprintln!("pqcanary-mcp: stdin closed, shutting down.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn mcp_tool_list_has_63_unique_tools_and_error_dispatch() {
        let list = tool_list();
        let tools = list
            .get("tools")
            .and_then(Value::as_array)
            .expect("tool_list must contain tools array");
        let expected_tools = if cfg!(feature = "experimental-models") { 63 } else { 62 };
        assert_eq!(tools.len(), expected_tools, "Expected exact {} MCP tools", expected_tools);

        let mut names = HashSet::new();
        for tool in tools {
            let name = tool.get("name").and_then(Value::as_str).expect("tool must have string name");
            assert!(!name.is_empty());
            assert!(tool.get("description").and_then(Value::as_str).is_some());
            assert!(tool.get("inputSchema").is_some());
            assert!(names.insert(name.to_string()), "Duplicate MCP tool name: {}", name);
        }

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let err_res = dispatch_tool("definitely_nonexistent_tool", &json!({})).await;
            assert!(err_res.get("error").is_some(), "unknown tool must return error field for isError flag");

            let ok_res = dispatch_tool("classify_algorithm", &json!({ "algorithm": "ML-KEM-768" })).await;
            assert!(ok_res.get("error").is_none(), "classify_algorithm(ML-KEM-768) returned error: {:?}", ok_res);

            let snippet_res = dispatch_tool("analyze_snippet", &json!({ "snippet": "function add(a, b) { return a + b; }" })).await;
            assert_ne!(
                snippet_res.get("status").and_then(Value::as_str),
                Some("vulnerable"),
                "safe arithmetic snippet must not be marked vulnerable: {:?}",
                snippet_res
            );

            let mtu_res = dispatch_tool("analyze_pqc_mtu", &json!({ "algorithm": "ML-KEM-768", "mtu": 1500.0 })).await;
            assert!(mtu_res.get("error").is_none(), "analyze_pqc_mtu failed: {:?}", mtu_res);
            assert_eq!(mtu_res.get("mtu_bytes").and_then(Value::as_u64), Some(1500));

            let missing_cbom = dispatch_tool("diff_cbom", &json!({
                "base_cbom": "../definitely_nonexistent_base_cbom_999.json",
                "target_cbom": "../definitely_nonexistent_target_cbom_999.json"
            })).await;
            assert!(missing_cbom.get("error").is_some(), "diff_cbom must reject missing local paths");
        });

        assert_eq!(decode_strict_hex_mcp("0xde ad be ef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(decode_strict_hex_mcp("").is_err());
        assert!(decode_strict_hex_mcp("abc").is_err());
        assert!(decode_strict_hex_mcp("zzzz").is_err());
        assert_eq!(env!("CARGO_PKG_VERSION"), "0.1.3");
        rt.block_on(async {
            let ssrf_tls = dispatch_tool("probe_tls_endpoint", &json!({ "target": "169.254.169.254" })).await;
            assert!(ssrf_tls.get("error").is_some(), "MCP TLS probe must block metadata IP");
            let ssrf_ssh = dispatch_tool("probe_ssh_endpoint", &json!({ "target": "169.254.169.254:22" })).await;
            let ssh_err = ssrf_ssh.get("error").and_then(Value::as_str).unwrap_or("");
            assert!(ssh_err.contains("Invalid network target"), "MCP SSH probe must block metadata IP via SSRF filter: {:?}", ssrf_ssh);
            let ssrf_git = dispatch_tool("scan_github_repository", &json!({ "url": "https://169.254.169.254/org/repo.git" })).await;
            assert!(ssrf_git.get("error").is_some(), "MCP git scan must block metadata IP");

            let df_res = dispatch_tool("analyze_interprocedural_dataflow", &json!({
                "files": [
                    { "path": "a.java", "content": "class A { static final String C = \"MD5\"; void f() { B.run(C); } }" },
                    { "path": "b.java", "content": "class B { static void run(String alg) { MessageDigest.getInstance(alg); } }" }
                ]
            })).await;
            assert!(df_res.get("error").is_none());
            assert_eq!(df_res.get("findings").and_then(Value::as_array).map(|a| a.len()), Some(1));

            let rt_res = dispatch_tool("ingest_runtime_telemetry", &json!({
                "jsonl": "{\"ts_unix_ms\":1,\"pid\":1,\"comm\":\"openssl\",\"agent\":\"native-preload\",\"api\":\"EVP_MD_fetch\",\"algorithm\":\"md5\",\"provider\":\"default\",\"mode\":\"observe\",\"enforced_override\":null}\n"
            })).await;
            assert!(rt_res.get("error").is_none());
            assert_eq!(rt_res.pointer("/telemetry_report/broken_classical_count").and_then(Value::as_u64), Some(1));

            let proof = pqcanary_core::scanner::mtc_verifier::MtcVerifier::generate_inclusion_proof(
                "example.com",
                &[b"leaf0", b"leaf1", b"leaf2"],
                1,
                None,
                None,
            ).unwrap();
            let mtc_res = dispatch_tool("verify_mtc_proof", &json!({
                "inclusion_proof": proof
            })).await;
            assert_eq!(mtc_res.get("verified").and_then(Value::as_bool), Some(true));

            let ks_res = dispatch_tool("scan_keystore", &json!({
                "file_name": "authorized_keys",
                "text_content": "ssh-dss AAAAB3NzaC1kc3MAAACBAJ legacy@corp\n"
            })).await;
            assert!(ks_res.get("error").is_none());
            assert_eq!(ks_res.get("entries_inspected").and_then(Value::as_u64), Some(1));
        });
    }
}

