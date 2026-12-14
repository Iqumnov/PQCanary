import { createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { CopyIconButton, copyOnCodeClick, copyToClipboardSafe } from "./CopyUi";
import { detectMobileBrowser, isIosBrowser, isStandalonePwa } from "../lib/tauri";

export interface LandingPageProps {
  isDarkMode: boolean;
  onLaunchApp: () => void;
  themeCloudyGlassStyle: () => Record<string, any>;
  themeTextColor: () => string;
  themeSubTextColor: () => string;
  themeSidebarCardStyle: () => Record<string, any>;
}

type DocCategory = "getting-started" | "mediums" | "engines" | "reference" | "guides";

interface SubDoc {
  id: string;
  title: string;
  badge?: string;
  summary: string;
  content: {
    heading: string;
    description: string;
    codeSnippet?: {
      lang: string;
      code: string;
    };
    tableData?: {
      headers: string[];
      rows: string[][];
    };
    bulletPoints?: string[];
    note?: string;
  }[];
}

export function LandingPage(props: LandingPageProps) {
  const [activeCategory, setActiveCategory] = createSignal<DocCategory>("getting-started");
  const [activeSubDocId, setActiveSubDocId] = createSignal<string>("installation");
  const [copiedSnippet, setCopiedSnippet] = createSignal<string | null>(null);
  const [isMobile, setIsMobile] = createSignal(false);
  const [isIos, setIsIos] = createSignal(false);
  const [isInstalledPwa, setIsInstalledPwa] = createSignal(false);
  const [deferredPwaPrompt, setDeferredPwaPrompt] = createSignal<any>(null);
  let copyTimer: ReturnType<typeof setTimeout> | undefined;

  const copyToClipboard = (text: string, id: string) => {
    void copyToClipboardSafe(text).then((ok) => {
      if (!ok) return;
      setCopiedSnippet(id);
      if (copyTimer) clearTimeout(copyTimer);
      copyTimer = setTimeout(() => {
        setCopiedSnippet(null);
      }, 2000);
    });
  };

  onMount(() => {
    const mobile = detectMobileBrowser();
    setIsMobile(mobile);
    setIsIos(isIosBrowser());
    setIsInstalledPwa(isStandalonePwa());
    if (mobile) {
      setActiveSubDocId("quickstart");
    }

    const handleBeforeInstallPrompt = (e: Event) => {
      e.preventDefault();
      setDeferredPwaPrompt(e);
    };
    const handleAppInstalled = () => {
      setIsInstalledPwa(true);
      setDeferredPwaPrompt(null);
    };
    if (typeof window !== "undefined") {
      window.addEventListener("beforeinstallprompt", handleBeforeInstallPrompt);
      window.addEventListener("appinstalled", handleAppInstalled);
      onCleanup(() => {
        window.removeEventListener("beforeinstallprompt", handleBeforeInstallPrompt);
        window.removeEventListener("appinstalled", handleAppInstalled);
      });
    }
  });

  const triggerPwaInstall = async () => {
    const promptEvt = deferredPwaPrompt();
    if (!promptEvt) return;
    try {
      await promptEvt.prompt();
      const choice = await promptEvt.userChoice;
      if (choice?.outcome === "accepted") {
        setIsInstalledPwa(true);
      }
    } catch {
      // User dismissed native install dialog
    } finally {
      setDeferredPwaPrompt(null);
    }
  };

  const categories: { id: DocCategory; label: string; desc: string }[] = [
    { id: "getting-started", label: "Getting Started", desc: "Pre-built installers, build targets, initial audits & compliance grading" },
    { id: "mediums", label: "Operational Mediums", desc: "CLI, Web WASM, Desktop Tauri, IDEs, MCP Server, Kubernetes & Network Probes" },
    { id: "engines", label: "Analysis Engines", desc: "Tree-sitter AST, Z3 Concolic SMT, HoTT Lean 4, Landauer thermodynamics & HNDL" },
    { id: "reference", label: "Technical Reference", desc: "CLI flags, configuration schema, MCP tool catalog & REST daemon specification" },
    { id: "guides", label: "Guides & Playbooks", desc: "CI/CD quality gates, Cloud KMS auditing, active probing & automated code patches" },
  ];

  const docsData: Record<DocCategory, SubDoc[]> = {
    "getting-started": [
      {
        id: "installation",
        title: "Installation, Binaries & Installers",
        badge: "v0.1.2",
        summary: "Pre-compiled desktop installers (MSI, EXE, DEB, AppImage, APK), Cargo package manager, and container deployments.",
        content: [
          {
            heading: "Pre-Built Release Installers (GitHub Releases)",
            description: "PQCanary automatically builds and packages official pre-compiled native releases for all supported operating systems on every GitHub release tag:",
            tableData: {
              headers: ["Operating System", "Package / Installer Type", "Filename", "Installation Method"],
              rows: [
                ["Windows 10/11 x64", "CLI & MCP Archive (.zip)", "pqcanary-windows-x86_64.zip", "Extract pqcanary.exe and pqcanary-mcp.exe to PATH"],
                ["Windows 10/11 x64", "Windows Installer / NSIS", "pqcanary-setup.msi / .exe", "Built in CI release matrix when Tauri bundles succeed"],
                ["Linux (Debian / Ubuntu)", "Debian / AppImage Bundles", "*.deb / *.AppImage", "Built in CI release matrix for desktop Linux"],
                ["Linux (glibc x86_64)", "Standalone CLI & MCP Archive", "pqcanary-linux-x86_64.tar.gz", "Extract pqcanary and pqcanary-mcp to /usr/local/bin"],
                ["Linux (musl x86_64 / aarch64)", "Static Musl CLI Archive", "pqcanary-v0.1.2-<arch>-unknown-linux-musl.tar.gz", "Zero-dependency static binary (Alpine, Void, Distroless)"],
                ["macOS (Apple Silicon arm64)", "Standalone CLI & MCP Archive", "pqcanary-darwin-arm64.tar.gz", "Extract or install via Homebrew formula"],
                ["macOS (Intel x86_64)", "Standalone CLI & MCP Archive", "pqcanary-darwin-x86_64.tar.gz", "Extract or install via Homebrew formula"],
                ["Android (Mobile / Tablet)", "Release APK", "*.apk", "Install via adb install or standard Android package installer"]
              ]
            }
          },
          {
            heading: "Universal Standalone Binary Installer (Zero Dependencies)",
            description: "Install pre-compiled native binaries on Linux (glibc & Void/Alpine musl) and macOS with a single shell command:",
            codeSnippet: {
              lang: "bash",
              code: `# Auto-detects OS, architecture, and C library (glibc vs musl)
curl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | sh

# Verify installation
pqcanary --version`
            }
          },
          {
            heading: "Rust Toolchain & Cargo Installation",
            description: "If you have a Rust development environment (1.88.0+), install the CLI and MCP server directly via Cargo:",
            codeSnippet: {
              lang: "bash",
              code: `# Install CLI scanner and Model Context Protocol daemon
cargo install --path cli --bin pqcanary
cargo install --path mcp --bin pqcanary-mcp

# Verify installation
pqcanary --version
pqcanary-mcp --help`
            }
          },
          {
            heading: "Building from Source (Standard Cargo)",
            description: "Clone the official repository and compile the workspace binaries in optimized release mode:",
            codeSnippet: {
              lang: "bash",
              code: `git clone https://github.com/Iqumnov/PQCanary.git
cd PQCanary

# Compile workspace binaries in release mode
cargo build --release --workspace

# Install CLI binary into user PATH
cargo install --path cli --bin pqcanary

# Verify installation
pqcanary --version`
            }
          },
          {
            heading: "IDE Extension Installation (VS Code, Cursor, Windsurf)",
            description: "Install the real-time developer workspace extension directly from the Visual Studio Marketplace or Open VSX Registry:",
            codeSnippet: {
              lang: "bash",
              code: `# Install via VS Code command-line interface
code --install-extension igumnov-matvei.pqcanary-vscode

# Or install from local .vsix package
code --install-extension extensions/vscode/pqcanary-vscode-0.1.2.vsix`
            }
          },
          {
            heading: "AI Agent Registration (Model Context Protocol - MCP)",
            description: "Register the native pqcanary-mcp binary with your AI assistant (Claude Desktop, Cursor, Antigravity):",
            codeSnippet: {
              lang: "json",
              code: `{
  "mcpServers": {
    "pqcanary": {
      "command": "pqcanary-mcp",
      "args": []
    }
  }
}`
            }
          },
          {
            heading: "Client-Side WebAssembly (WASM) Compilation",
            description: "PQCanary core compiles directly to WebAssembly using wasm-pack, executing completely inside the browser sandbox with zero network data egress:",
            codeSnippet: {
              lang: "bash",
              code: `# Ensure wasm32-unknown-unknown target is installed
rustup target add wasm32-unknown-unknown
cargo install wasm-pack

# Build the WebAssembly package for web targets
cd core
wasm-pack build --target web --out-dir pkg`
            }
          },
          {
            heading: "Containerized OCI Execution",
            description: "Run PQCanary in an isolated, lightweight container for headless scanning:",
            codeSnippet: {
              lang: "bash",
              code: `# Build minimal container image
docker build -t ghcr.io/iqumnov/pqcanary:0.1.2 .

# Scan current directory with read-only local volume mount
docker run --rm -v $(pwd):/workspace:ro ghcr.io/iqumnov/pqcanary:0.1.2 scan /workspace`
            }
          }
        ]
      },
      {
        id: "quickstart",
        title: "Quickstart & Workflow Overview",
        badge: "5 Min",
        summary: "Running an initial repository audit, interpreting security health grades, and exporting compliance reports.",
        content: [
          {
            heading: "Running Your First Audit",
            description: "Audit any directory, source code file, compiled binary, certificate, or cryptographic artifact:",
            codeSnippet: {
              lang: "bash",
              code: `# Scan current directory with automated engine selection
pqcanary scan .

# Enforce minimum severity gate and exit with non-zero code on failure
pqcanary scan . --severity MEDIUM --fail-on medium

# Generate standardized CycloneDX 1.7 Cryptographic Bill of Materials (CBOM)
pqcanary cbom . --output ./cbom.json

# Audit against a baseline to fail only on new cryptographic regressions
pqcanary scan . --baseline baseline.json --fail-on-new`
            }
          },
          {
            heading: "Cryptographic Health Verdict Matrix",
            description: "PQCanary computes a holistic cryptographic posture grade based on identified algorithms, key sizes, and forward security:",
            tableData: {
              headers: ["Grade", "Posture Status", "Cryptographic Profile"],
              rows: [
                ["A+", "Quantum Resilient", "Standardized NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) active; forward-secure against HNDL attacks."],
                ["A", "Clean Posture", "Clean source code with verified post-quantum safe primitives or zero cryptographic attack surface."],
                ["B", "Migration In Progress", "Hybrid post-quantum key exchange (e.g. X25519-MLKEM768) enabled alongside classical primitives."],
                ["C", "Legacy Cryptography", "Classical public-key cryptography (RSA-2048/4096, ECDSA, ECDH) present without post-quantum fallback."],
                ["F", "Critical Exposure", "Deprecated algorithms (MD5, SHA-1, DES, 3DES, RC4, RSA-1024, ECB mode) with immediate classical and quantum risk."],
                ["N/A", "Non-Cryptographic", "Non-cryptographic code, plain text, or general documentation without cryptographic footprint."]
              ]
            }
          },
          {
            heading: "Universal Input Architecture",
            description: "The web scanner interface accepts any cryptographic input directly in the central input box: paste source code snippets, file paths, PEM certificates, JSON payloads, or drop binary files.",
            note: "All browser scanning is powered by client-side WebAssembly: your private keys, source code, and certificates never leave your machine."
          }
        ]
      }
    ],
    "mediums": [
      {
        id: "medium-overview",
        title: "The 10 Operational Mediums",
        badge: "Architecture",
        summary: "Overview of all 10 deployment mediums through which PQCanary delivers enterprise post-quantum intelligence.",
        content: [
          {
            heading: "Cross-Medium Deployment Architecture",
            description: "PQCanary is architected as a modular cryptographic platform operating seamlessly across 10 distinct operational mediums to provide continuous protection across the entire software development lifecycle:",
            tableData: {
              headers: ["#", "Operational Medium", "Primary Purpose", "Protocol / Artifact"],
              rows: [
                ["1", "Native CLI", "Developer workstations and automation scripts", "Terminal UI, SARIF, CBOM, CSV, HTML"],
                ["2", "Web Browser WASM", "100% private in-browser code and binary analysis", "Client-side WebAssembly, zero data egress"],
                ["3", "Desktop Tauri GUI", "Standalone native desktop application", "Native window for Linux, macOS, and Windows"],
                ["4", "IDE & Browser Extensions", "Real-time editor & browser diagnostics", "VS Code Extension, Neovim Lua plugin, MV3 Browser Extension"],
                ["5", "Stdio MCP Server", "Autonomous AI coding agent integration", "Model Context Protocol JSON-RPC 2.0 (`pqcanary-mcp`, 61 tools)"],
                ["6", "Cloud & Kubernetes", "In-cluster daemon and node host-SSL auditing", "Deployment + DaemonSet with NetworkPolicy & PQC Ingress manifests"],
                ["7", "Docker Containers", "Reproducible containerized scanning", "OCI-compliant minimal multi-stage image"],
                ["8", "GitHub Actions & CI", "Automated pull request compliance gate", "SARIF upload to GitHub Security Code Scanning tab"],
                ["9", "PQMesh Fleet Bus", "Centralized & federated fleet intelligence bus", "HTTP/REST & Server-Sent Events (SSE) with webhook relays"],
                ["10", "Active Network Probing", "Non-invasive live endpoint handshake audit", "Direct TLS 1.3 ClientHello & SSH 2.0 KEX negotiation"]
              ]
            }
          }
        ]
      },
      {
        id: "cli-wasm-desktop",
        title: "CLI, Web WASM & Desktop Tauri",
        badge: "Clients",
        summary: "Detailed operations for local workstations, client-side browser execution, and native desktop installations.",
        content: [
          {
            heading: "Medium 1: Native Terminal CLI",
            description: "The high-performance command-line interface provides fast parallel AST audits, binary inspection, and pipeline automation:",
            codeSnippet: {
              lang: "bash",
              code: `# Recursive repository scan with SARIF output
pqcanary scan /path/to/project --format sarif -o report.sarif

# Fail CI gate on any high-severity finding or newly introduced regression
pqcanary scan . --baseline baseline.json --fail-on-new --fail-on high`
            }
          },
          {
            heading: "Medium 2: Client-Side WebAssembly (WASM)",
            description: "The web scanner runs PQCanary core compiled to wasm32-unknown-unknown (57 static WASM methods). It operates with strict zero-telemetry: all 199-rule scanning, 8-language cross-file CHA dataflow, FIPS 203/204/205 ACVP/MTC verification, Lean 4 proof export, and report generation execute strictly within the browser's isolated memory sandbox (while live Z3 concolic solving and raw TCP probes run in the native CLI, Tauri Desktop, or local daemon).",
            bulletPoints: [
              "Drag-and-drop support for directories, individual source files, and compiled binaries",
              "Instantaneous offline evaluation with zero server roundtrips",
              "In-browser generation of CycloneDX 1.7 CBOM, SARIF, CSV, Markdown, and HTML compliance reports"
            ]
          },
          {
            heading: "Medium 3: Desktop Tauri GUI",
            description: "A lightweight cross-platform desktop application wrapping the web dashboard with native OS bindings via Tauri. Provides system file dialogs, background directory watchers, and local socket endpoints."
          }
        ]
      },
      {
        id: "ide-mcp-ai",
        title: "IDE Extensions & Stdio MCP Server",
        badge: "Developer Tools",
        summary: "Real-time editor feedback in VS Code/Cursor and native Model Context Protocol integration for AI coding assistants.",
        content: [
          {
            heading: "Medium 4: IDE Extensions (VS Code, Cursor, Neovim)",
            description: "The PQCanary IDE extension monitors active editor buffers in real time, highlighting quantum-vulnerable cryptography with inline diagnostics and providing QuickFix code actions to automatically modernize code.",
            bulletPoints: [
              "Diagnostic squiggles indicating quantum risk level (Critical, High, Medium)",
              "Hover tooltips displaying NIST FIPS 203/204 migration guidance and OID specifications",
              "One-click QuickFix code actions to replace legacy algorithms with post-quantum alternatives"
            ]
          },
          {
            heading: "Medium 5: Model Context Protocol (MCP) Server",
            description: "PQCanary provides a native Model Context Protocol (MCP) server over standard input/output (stdio), exposing standardized tools to AI coding agents like Claude, Gemini, Cursor, and Antigravity:",
            codeSnippet: {
              lang: "json",
              code: `{
  "mcpServers": {
    "pqcanary": {
      "command": "pqcanary-mcp",
      "args": []
    }
  }
}`
            },
            bulletPoints: [
              "scan_directory: Audits workspace directories and returns structured findings",
              "analyze_snippet: Performs concolic SSA + Z3 checks on JavaScript/TypeScript snippets",
              "generate_cbom: Returns standardized CycloneDX 1.7 Cryptographic Bills of Materials",
              "generate_patch: Synthesizes unified git diffs modernizing vulnerable implementations"
            ]
          }
        ]
      },
      {
        id: "cloud-mesh-probe",
        title: "Cloud, Fleet Mesh & Network Probing",
        badge: "Infrastructure",
        summary: "Kubernetes cluster scanning, decentralized fleet synchronization, and live TLS/SSH protocol probing.",
        content: [
          {
            heading: "Medium 6 & 7: Kubernetes & Containerized Daemons",
            description: "PQCanary deploys in Kubernetes clusters as a hardened non-root Deployment (`k8s/pqcanary-k8s.yaml`) and node-level DaemonSet (`k8s/pqcanary-daemonset.yaml`) with strict NetworkPolicy isolation, required Bearer secrets, and read-only `/etc/ssl` host trust-store auditing.",
            codeSnippet: {
              lang: "yaml",
              code: `apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: pqcanary-node-agent
spec:
  template:
    spec:
      containers:
        - name: node-auditor
          image: ghcr.io/iqumnov/pqcanary:0.1.2
          args: ["serve", "--port", "8080"]`
            }
          },
          {
            heading: "Medium 8: GitHub Actions & CI/CD Pipelines",
            description: "Integrate automated post-quantum pull request gates into CI/CD workflows, uploading SARIF alerts directly to GitHub Code Scanning.",
            codeSnippet: {
              lang: "yaml",
              code: `- uses: actions/checkout@v4
- name: Run PQCanary Post-Quantum Audit
  run: pqcanary scan . --fail-on high --format sarif -o results.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif`
            }
          },
          {
            heading: "Medium 9: PQMesh Fleet Intelligence Bus",
            description: "An HTTP/REST + Server-Sent Events (SSE) telemetry bus coordinating cryptographic health across CLI, IDE, MCP, and API nodes. Scanners push finding fingerprints to the fleet hub, computing real-time organizational QRAMM readiness scores."
          },
          {
            heading: "Medium 10: Active Network Probing",
            description: "Audits live network endpoints without invasive host agents by negotiating raw protocol handshakes:",
            bulletPoints: [
              "TLS 1.3 Probing: Synthesizes ClientHello with ML-KEM-768 / X25519MLKEM768 KeyShare extensions to test server support",
              "SSH 2.0 Probing: Inspects SSH_MSG_KEXINIT packets to detect sntrup761x25519-sha512@openssh.com and ML-KEM key exchange algorithms"
            ]
          }
        ]
      }
    ],
    "engines": [
      {
        id: "ast-concolic",
        title: "AST Tree-Sitter & Z3 Concolic SMT",
        badge: "Engines 1 & 2",
        summary: "Multi-language concrete syntax tree inspection and formal concolic constraint solving.",
        content: [
          {
            heading: "Engine 1: Tree-sitter CST, 8-Language Cross-File CHA Dataflow & 199 Rules",
            description: "Unlike naive regex scanners that produce false positives, PQCanary combines compiled Tree-sitter CST parsing (Rust, TypeScript, JavaScript, Python), an 8-language cross-file interprocedural CHA dataflow engine (Rust, TS, JS, Python, Go, Java, C, C++), and 199 detection rules across 25 cryptographic domains.",
            codeSnippet: {
              lang: "rust",
              code: `// Detection rule pattern: Flags classical RSA key pair generation
// Category: PQC_KEY_EXCHANGE | Severity: CRITICAL | Quantum Risk: VULNERABLE
let rsa_key = Rsa::generate(2048)?; // FLAGGED: Quantum vulnerable to Shor's algorithm
// Remediation: Replace with NIST FIPS 203 ML-KEM-768 or hybrid X25519-MLKEM768`
            }
          },
          {
            heading: "Engine 2: Concolic Symbolic Execution (Z3 SMT Solver)",
            description: "Lifts cryptographic decision logic to Static Single Assignment (SSA) form and generates first-order mathematical constraints. Microsoft Z3 mathematically solves whether classical fallback branches or insecure cipher suite negotiations can ever be executed.",
            bulletPoints: [
              "Proves absence of downgrade attacks in TLS handshake negotiation logic",
              "Validates symbolic memory boundaries to prevent buffer overruns in lattice implementations",
              "Identifies dead-code post-quantum paths that can never be reached during execution"
            ]
          }
        ]
      },
      {
        id: "hott-thermo-physics",
        title: "HoTT Proofs, Thermodynamics & Causality",
        badge: "Engines 3, 4 & 5",
        summary: "Standalone machine-checked Lean 4 formal proofs, plus optional Landauer thermal and geodesic causality models.",
        content: [
          {
            heading: "Engine 3: Algorithm-Aware Formal Verifier & Lean 4 Proof Synthesizer",
            description: "Classifies cryptographic primitives against NIST FIPS 203/204/205, Draft FIPS 206 (FN-DSA), and Draft FIPS 207 (HQC), and synthesizes complete standalone zero-Mathlib, zero-sorry, zero-axiom Lean 4 proofs machine-verifiable with `pqcanary prove <ALG> --verify`.",
            bulletPoints: [
              "Classifies lattice, hash-based, code-based (HQC), and classical algorithms against NIST PQC standards",
              "Emits KEM/Cipher BijectiveSpec + IND-CPA proofs, PQ Signature SignatureSpec + EUF-CMA proofs, and CNSA 2.0 non-compliance proofs for RSA/ECDSA/MD5",
              "Machine-verified with 0 errors on Lean 4.36.0 (`lean <file.lean>`)"
            ]
          },
          {
            heading: "Engine 4: Landauer Thermodynamic Model & Side-Channel Analysis (Experimental)",
            description: "Analytical mathematical model computing Landauer thermodynamic dissipation bounds (E >= k_B * T * ln(2) per bit erasure), paired with empirical Differential/Correlation Power Analysis (DFA/CPA) over CSV or ChipWhisperer SimpleSerial v1.1 hardware traces."
          },
          {
            heading: "Engine 5: Relativistic Geodesic Bounds & Pulsar Timing Model (Experimental)",
            description: "Analytical mathematical model validating network handshake round-trip times against WGS-84 Vincenty geodesic light-speed bounds and modeling millisecond radio pulsar ephemerides (non-live offline reference catalog)."
          }
        ]
      },
      {
        id: "binary-runtime-hndl",
        title: "Binary Analysis, Host Auditing & HNDL Risk",
        badge: "Engines 6, 7 & 8",
        summary: "Memory-safe pure-Rust ELF/PE/Mach-O/WASM binary parser, live OS process inspection, and Mosca's HNDL theorem.",
        content: [
          {
            heading: "Engine 6: Binary Structure & Cryptographic Constant Analysis",
            description: "Parses compiled ELF, PE64, Mach-O, and WASM executables using a #![forbid(unsafe_code)] pure-Rust binary parser. Extracts FIPS 203/204 NTT tables, classical S-boxes, imported symbols, and static key material directly from compiled binaries without requiring source code access."
          },
          {
            heading: "Engine 7: Host OS & Live Runtime Process Memory Auditing",
            description: "Inspects operating system cryptographic providers (Windows CNG/Schannel, Linux OpenSSL/BoringSSL, macOS Security framework) and audits live runtime process memory to identify active in-memory cryptographic handles."
          },
          {
            heading: "Engine 8: Harvest Now, Decrypt Later (HNDL) Risk Modeling",
            description: "Applies Mosca's Theorem (X + Y > Z) to calculate immediate quantum vulnerability: migration timeline (X), data confidentiality shelf-life (Y), and the estimated arrival of Cryptanalytically Relevant Quantum Computers (Z).",
            bulletPoints: [
              "If X + Y > Z: Systems are in critical danger today from adversary data harvesting",
              "Calculates required migration velocity to achieve complete post-quantum posture before CRQC horizon"
            ]
          }
        ]
      },
      {
        id: "qramm-cbom-patch",
        title: "QRAMM Maturity, CBOM & Code Patching",
        badge: "Engines 9 & 10",
        summary: "CVI-aligned migration scorecard, CycloneDX 1.7 Cryptographic Bill of Materials, and automated unified diff synthesis.",
        content: [
          {
            heading: "Engine 9: Quantum Risk Assessment & Migration Model (QRAMM)",
            description: "Evaluates enterprise post-quantum readiness across 3 Cryptographic Vulnerability Identification (CVI) practices with weighted scoring and critical-finding caps (<= 49.0 when CRITICAL findings exist; <= 79.0 when VULNERABLE findings exist):",
            tableData: {
              headers: ["Practice", "Focus", "Evaluation Scope"],
              rows: [
                ["CVI-1.1", "Public-Key & Asymmetric Discovery", "RSA, ECC, DH, DSA, and migration to ML-KEM / ML-DSA / SLH-DSA"],
                ["CVI-1.2", "Symmetric, Hash & Secret Discovery", "Broken hashes (MD5/SHA-1), weak ciphers (DES/RC4/ECB), hardcoded keys"],
                ["CVI-1.3", "Transport, Certificate & Protocol Compliance", "TLS 1.3 PQC groups, SSH KEX, X.509/MTC certificates, Cloud KMS & HSM posture"]
              ]
            }
          },
          {
            heading: "Engine 10: Standardized CBOM, SARIF & Automated Code Patching",
            description: "PQCanary automatically exports standardized compliance artifacts and synthesizes contextual code remediation diffs:",
            bulletPoints: [
              "CycloneDX 1.7 CBOM: Standardized cryptographic asset declarations formatted for enterprise risk management",
              "OASIS SARIF 2.1.0: Native security alerts for GitHub, GitLab, and Azure DevOps code scanning",
              "Contextual Diff Generation: Synthesizes unified git diffs replacing deprecated algorithms with NIST FIPS 203/204 compliant equivalents"
            ]
          }
        ]
      },
      {
        id: "omega-bio-qpu",
        title: "QPU, SNN, Tensor & Bio-Cryptography",
        badge: "Advanced Engines",
        summary: "QPU statevector simulation, Leaky Integrate-and-Fire neuromorphic SNNs, and in-vivo molecular computing.",
        content: [
          {
            heading: "Quantum Processing Unit (QPU) & OpenQASM 2.0 Circuit Simulator (Experimental)",
            description: "Generates OpenQASM 2.0 Grover oracle circuits and executes an exact local CPU unitary statevector simulator to illustrate symmetric key search complexity."
          },
          {
            heading: "Neuromorphic Spiking Neural Networks (SNN) (Experimental)",
            description: "Optional `experimental-models` analytical model implementing event-driven Leaky Integrate-and-Fire (LIF) neurons (stripped when compiled with `--no-default-features`)."
          },
          {
            heading: "Tensor Network Circuit Contraction (Experimental)",
            description: "Optional `experimental-models` analytical Matrix Product State (MPS) tensor contraction simulator (stripped when compiled with `--no-default-features`)."
          },
          {
            heading: "Bio-Molecular DNA & Lindblad Decoherence (Experimental)",
            description: "Optional `experimental-models` mathematical models evaluating SantaLucia nearest-neighbor DNA thermodynamics and open-system Lindblad qubit decoherence (stripped when compiled with `--no-default-features`)."
          }
        ]
      },
      {
        id: "enterprise-pqc",
        title: "Enterprise Drift, MTU, Agility & Roadmap",
        badge: "Engines 11 - 27",
        summary: "CBOM drift gatekeeper, Network MTU analyzer, NIST CSWP 39 agility scoring, topological migration sequencer, runtime telemetry, and ACVP/MTC verification.",
        content: [
          {
            heading: "Engine 11: CycloneDX 1.7 CBOM Semantic Drift & Regression Gatekeeper",
            description: "Compares consecutive CycloneDX 1.7 Cryptographic Bills of Materials to detect new assets, retired algorithms, cryptographic drift, and critical post-quantum downgrade regressions. Integrates into CI/CD pipelines to block merges on security regressions.",
            codeSnippet: {
              lang: "bash",
              code: `# Diff two CBOM snapshots and fail CI if quantum downgrades occur
pqcanary diff baseline-cbom.json current-cbom.json --fail-on-downgrade`
            }
          },
          {
            heading: "Engine 12: PQC Network MTU & TCP Packet Fragmentation Risk Analyzer",
            description: "Models public key and signature wire sizes against network Path MTU (e.g. 1500 bytes Ethernet, 1280 bytes IPv6). Calculates MSS packet counts, middlebox drop probabilities, and latency overhead penalties for ML-KEM, ML-DSA, SLH-DSA, and composite hybrids.",
            codeSnippet: {
              lang: "bash",
              code: `# Analyze packet segmentation and middlebox risk for ML-DSA-87
pqcanary mtu ML-DSA-87 --mtu 1500`
            }
          },
          {
            heading: "Engine 13: NIST CSWP 39 Cryptographic Agility Score (CAS)",
            description: "Audits architectural decoupling of cryptographic operations against NIST CSWP 39 cryptographic agility guidelines. Computes a 0 to 100 Cryptographic Agility Score (CAS) based on decoupled provider factories, config-driven cipher selection, and absence of hardcoded primitives.",
            codeSnippet: {
              lang: "bash",
              code: `# Audit cryptographic agility score across codebase
pqcanary agility ./src`
            }
          },
          {
            heading: "Engine 14: Topological DAG Migration Sequencer",
            description: "Generates an optimal, topologically ordered 5-phase migration roadmap conforming to US CNSA 2.0 and OMB M-23-02 directives. Computes strict prerequisite chains from Root PKI down through Intermediate CAs, Ingress, Microservices, and Storage-at-Rest.",
            codeSnippet: {
              lang: "bash",
              code: `# Generate enterprise topological migration roadmap
pqcanary roadmap ./src`
            }
          },
          {
            heading: "Engine 15: Zero-Downtime Data-at-Rest Re-encryption Playbook Generator",
            description: "Synthesizes complete 3-phase automated infrastructure code for AWS KMS, Azure Key Vault, and GCP KMS: Phase 1 dual-key Terraform HCL, Phase 2 online cursor batch re-encryption streaming workers, and Phase 3 classical KEK cryptographic erasure.",
            codeSnippet: {
              lang: "bash",
              code: `# Generate Terraform HCL and Python re-encryption worker for AWS KMS
pqcanary reencrypt --provider aws --resource arn:aws:kms:us-east-1:123456789012:key/vault-01`
            }
          },
          {
            heading: "Engine 16: Shift-Left Git Pre-Commit Hook Manager",
            description: "Sub-15ms incremental pre-commit guardrail. Intercepts staged git commits, auditing modified files in memory and blocking commits containing critical quantum vulnerabilities before code leaves the local machine.",
            codeSnippet: {
              lang: "bash",
              code: `# Install sub-15ms local pre-commit guardrail
pqcanary hooks install`
            }
          },
          {
            heading: "Engine 17: Passive eBPF Linux Kernel Handshake Sniffer & Wire Telemetry",
            description: "Zero-overhead non-intrusive traffic inspection. Ships a compiled Linux TC eBPF classifier (`agents/ebpf-tls/pqcanary_ebpf_tls.c`) and safe Rust userspace decoder inspecting TLS 1.3 ClientHello / ServerHello packets on the wire for X25519MLKEM768 and all IANA PQC groups without terminating TLS.",
            codeSnippet: {
              lang: "bash",
              code: `# Generate eBPF C TC kernel filter or analyze packet
pqcanary ebpf --generate-probe`
            }
          },
          {
            heading: "Engine 18: Kubernetes Service Mesh & Ingress Auto-Remediation",
            description: "Cloud-native cluster gateway auto-injector. Generates production-grade Istio EnvoyFilter, Traefik TLSOption, NGINX Ingress annotations, and Kubernetes Gateway API v1 resources enforcing hybrid X25519MLKEM768 ciphers with zero application code changes and zero downtime.",
            codeSnippet: {
              lang: "bash",
              code: `# Generate Istio EnvoyFilter for hybrid PQC TLS 1.3 ingress
pqcanary k8s-mesh --platform istio --namespace istio-system`
            }
          },
          {
            heading: "Engine 19: Hardware Security Module (HSM) PKCS#11 v3.2 & KMIP 3.0 Auditor",
            description: "Inspects physical and cloud HSM cryptographic tokens (Thales Luna 7, Entrust nShield, AWS CloudHSM, YubiKey 5 PQC) for NIST FIPS 203/204 mechanism support (CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_DSA_KEY_PAIR_GEN) and token key encapsulation readiness.",
            codeSnippet: {
              lang: "bash",
              code: `# Audit physical Thales Luna HSM token for FIPS 203 support
pqcanary hsm --provider luna --label Production-Root-CA`
            }
          },
          {
            heading: "Engine 20: Dynamic Runtime Cryptographic Interceptor (LD_PRELOAD / Detours)",
            description: "Solves the closed-source legacy monolith dilemma where source code is unavailable and binaries are stripped. Generates lightweight C shims intercepting OpenSSL and Win32 CryptoAPI key generation and curve selection at runtime.",
            codeSnippet: {
              lang: "bash",
              code: `# Generate dynamic C interceptor for closed-source legacy binaries
pqcanary runtime-shim --mode enforce --force-hybrid X25519MLKEM768:X25519`
            }
          },
          {
            heading: "Engine 21: Continuous Autonomous DevSecOps Bot & NIST OSCAL Exporter",
            description: "Autonomous PR synthesizer and regulatory compliance engine. Ingests Git webhook events to open pull requests with Lean 4 HoTT formal proofs, and exports Open Security Controls Assessment Language (OSCAL) JSON conforming to NIST SP 800-53 Rev 5, EU DORA Art 9, and PCI DSS 4.0.1.",
            codeSnippet: {
              lang: "bash",
              code: `# Export NIST SP 800-53 OSCAL assessment JSON and DORA matrix
pqcanary oscal --format json --output oscal-assessment.json`
            }
          },
          {
            heading: "Engine 22: Active Post-Quantum Downgrade Attack & Middlebox Tamper Simulator",
            description: "Simulates active adversary and middlebox tamper attacks against TLS 1.3 handshakes. Validates that servers enforce CNSA 2.0 fail-closed semantics when post-quantum extensions (0x11ec) are stripped, key shares are corrupted, or legacy cipher suites are forced.",
            codeSnippet: {
              lang: "bash",
              code: `# Actively simulate MitM downgrade attacks against remote gateway
pqcanary downgrade gateway.corp.internal:443 --strict`
            }
          },
          {
            heading: "Engine 23: NIST CAVP / ACVP Known-Answer-Test (KAT) Conformance Harness",
            description: "Mathematical verification harness testing cryptographic implementations against official NIST CAVP / ACVP vectors for FIPS 203 (ML-KEM-512/768/1024), FIPS 204 (ML-DSA-44/65/87), and all 12 FIPS 205 (SLH-DSA) parameter sets. Evaluates NTT polynomial reductions, Montgomery constants, and rejection sampling bounds.",
            codeSnippet: {
              lang: "bash",
              code: `# Validate cryptographic binaries against NIST ACVP KAT test vectors
pqcanary acvp "RustCrypto-PQC" --algo all`
            }
          },
          {
            heading: "Engine 24: Hybrid & Dual-Key X.509 Composite Certificate Chain Validator",
            description: "Evaluates X.509 certificate chains against IETF RFC 10073 / RFC 10082 composite signature specifications and ITU-T X.509 v3 catalyst extensions. Validates composite SubjectPublicKeyInfo OIDs, altSignatureAlgorithm, altSignatureValue, and dual-root cross-signing path trust anchors.",
            codeSnippet: {
              lang: "bash",
              code: `# Validate composite dual-key certificate chain against RFC 10073 / RFC 10082
pqcanary composite-cert /etc/ssl/certs/composite-chain.pem`
            }
          },
          {
            heading: "Engine 25: OpenTelemetry (OTel) Cryptographic Semantic Conventions & SOC Streaming",
            description: "Exports structured cryptographic runtime telemetry conforming to OpenTelemetry Cryptography Semantic Conventions directly into enterprise SIEM / SOC pipelines (Splunk, Datadog, Elastic). Emits crypto.operation, crypto.algorithm, crypto.pqc.hybrid, and crypto.quantum_risk OTLP logs.",
            codeSnippet: {
              lang: "bash",
              code: `# Stream cryptographic telemetry directly to OTLP collector
pqcanary otel ./src --endpoint https://otel.internal:4318/v1/logs --service payment-engine`
            }
          },
          {
            heading: "Engine 26: Empirical Constant-Time Execution & Side-Channel Cache-Timing Verifier",
            description: "Dudect-inspired empirical statistical timing leakage analyzer. Employs Welch's two-sample t-test (|t| > 4.5 threshold) across fixed-vs-random input classes to detect cache-timing vulnerabilities and KyberSlash decapsulation timing leakage.",
            codeSnippet: {
              lang: "bash",
              code: `# Statistically verify constant-time execution over 50,000 trace samples
pqcanary constant-time mlkem768_decaps_inner --samples 50000`
            }
          },
          {
            heading: "Engine 27: Cryptographic Supply Chain Provenance & Sigstore Attestation for CBOMs",
            description: "Wraps CycloneDX 1.7 Cryptographic Bills of Materials in Dead Simple Signing Envelopes (DSSE) and in-toto SLSA Provenance v1.0 predicates. Generates cryptographic SHA-256/512 artifact digests and Sigstore Cosign verification commands for tamper-proof software supply chains.",
            codeSnippet: {
              lang: "bash",
              code: `# Attest CBOM with in-toto SLSA Provenance v1.0 and Sigstore Cosign
pqcanary cbom-attest ./cbom.json --project enterprise-core --signer security@example.com`
            }
          }
        ]
      }
    ],
    "reference": [
      {
        id: "cli-reference",
        title: "CLI Command Reference Manual",
        badge: "CLI Reference",
        summary: "Complete command-line parameters, subcommands, exit codes, and environment variables.",
        content: [
          {
            heading: "Subcommand Catalog",
            description: "Comprehensive listing of primary commands supported by the pqcanary executable:",
            codeSnippet: {
              lang: "bash",
              code: `# Scan repository, file, or binary
pqcanary scan <PATH> [FLAGS]

# Generate standardized CycloneDX 1.7 CBOM
pqcanary cbom <PATH> --output cbom.json

# Probe remote endpoint for Post-Quantum TLS 1.3
pqcanary probe <HOST:PORT>

# Probe remote server for Post-Quantum SSH key exchange
pqcanary probe-ssh <HOST:PORT>

# Preview or apply semantic code remediation patch
pqcanary patch <FILE_PATH> [--dry-run]

# Compare CBOM snapshots for semantic drift and quantum downgrades
pqcanary diff <OLD_CBOM> <NEW_CBOM> [--fail-on-downgrade]

# Analyze PQC network MTU packet fragmentation & middlebox drops
pqcanary mtu [<ALGORITHM>] [--mtu <BYTES>] [--ipv6] [--format <FMT>]

# Audit cryptographic agility score (NIST CSWP 39)
pqcanary agility <PATH>

# Generate topological migration roadmap (CNSA 2.0 / OMB M-23-02)
pqcanary roadmap <PATH>

# Generate zero-downtime Cloud KMS re-encryption playbook
pqcanary reencrypt --provider aws --resource <RESOURCE_NAME>

# Install, uninstall, or run sub-15ms Git pre-commit hook
pqcanary hooks <install|uninstall|run>

# Inspect distributed PQMesh fleet status
pqcanary mesh status

# Actively simulate quantum downgrade attacks & middlebox tampering
pqcanary downgrade <TARGET:PORT> [--strict]

# Conformance test against NIST CAVP / ACVP test vectors
pqcanary acvp [LIBRARY] [--algo <kem|dsa|slh|all>]

# Validate RFC 10073 / RFC 10082 hybrid composite certificates & dual signatures
pqcanary composite-cert <PATH_OR_PEM>

# Stream cryptographic telemetry using OpenTelemetry semantic conventions
pqcanary otel <PATH> [--endpoint <URL>] [--service <NAME>]

# Statistically verify constant-time execution via Dudect Welch t-test
pqcanary constant-time [ROUTINE] [--samples <N>]

# Generate in-toto SLSA Provenance v1.0 & Sigstore Cosign attestation
pqcanary cbom-attest <CBOM_PATH> [--project <NAME>] [--signer <EMAIL>]`
            }
          },
          {
            heading: "Scan Command-Line Flags",
            description: "Parameters to configure audit depth and CI quality gates:",
            tableData: {
              headers: ["Flag", "Type", "Default", "Description"],
              rows: [
                ["--severity", "String", "LOW", "Minimum severity floor: CRITICAL, HIGH, MEDIUM, LOW, INFO."],
                ["--format", "String", "text", "Output format: text, json, sarif, cbom, html, markdown, csv."],
                ["--fail-on", "String", "None", "CI gate threshold: critical, high, medium, low, new, findings, none."],
                ["--baseline", "Path", "None", "Compare findings against an approved baseline JSON or SARIF report."],
                ["--fail-on-new", "Boolean", "false", "Return non-zero exit code only on new regressions vs baseline."],
                ["--ignore", "String", "None", "Comma-separated rule IDs or prefixes to suppress (e.g. RSA-*)."],
                ["--config", "Path", "Auto", "Path to YAML/TOML configuration file (.pqcanary.yaml / pqcanary.toml)."]
              ]
            }
          }
        ]
      },
      {
        id: "config-schema",
        title: "Configuration Schema (.pqcanary.yaml)",
        badge: "Config",
        summary: "Declarative project configuration file specification for CI/CD pipelines.",
        content: [
          {
            heading: "Specification Format",
            description: "Place a .pqcanary.yaml or pqcanary.toml file in your repository root to configure scanning behavior:",
            codeSnippet: {
              lang: "yaml",
              code: `target: "."
severity: "MEDIUM"
format: "sarif"
output: "results.sarif"
fail_on: "high"
ignore:
  files:
    - "target/**"
    - "node_modules/**"
    - "tests/fixtures/**"
  patterns:
    - "MD5-*"
  categories:
    - "RSA-OAEP"
engines:
  ast: true
  concolic: true
  ffi: true
  dpa: true
  thermo: true
  hott: true
  snn: true
custom_rules:
  - id: "CUSTOM-WEAK-DES"
    name: "Legacy DES Cipher"
    regex: "\\bDES_ecb_encrypt\\b"
    severity: "HIGH"
    remediation: "Migrate to AES-256-GCM or ChaCha20-Poly1305"`
            }
          }
        ]
      },
      {
        id: "mcp-specification",
        title: "Model Context Protocol (MCP) Tools",
        badge: "MCP Tools",
        summary: "Tool schemas exposed by pqcanary-mcp to autonomous AI coding agents.",
        content: [
          {
            heading: "Native AI Agent Tool Specifications",
            description: "The pqcanary-mcp binary exposes 61 standardized JSON-RPC 2.0 tools (60 pure-empirical tools when built with --no-default-features) for AI coding assistants. Core tools include:",
            tableData: {
              headers: ["Tool Name", "Input Schema", "Output Schema", "Description"],
              rows: [
                ["scan_directory", "{ path: string }", "{ findings_count: number, findings: Finding[], summary: string }", "Scans local directory and returns findings"],
                ["analyze_snippet", "{ snippet: string }", "{ status: string, finding: string | null }", "Concolic SSA + Z3 analysis of JS/TS snippet"],
                ["generate_cbom", "{ path: string }", "CycloneDxBom (1.7)", "Generates CycloneDX 1.7 CBOM"],
                ["diff_cbom", "{ base_cbom: string, target_cbom: string }", "{ drift: CbomDriftReport }", "Compares CBOMs for additions and downgrades"],
                ["analyze_pqc_mtu", "{ algorithm: string, mtu?: number }", "{ mtu_analysis: MtuResult }", "Analyzes TCP MTU packet fragmentation and drops"],
                ["audit_crypto_agility", "{ source_code: string, file_name?: string }", "{ agility_report: AgilityReport }", "Audits NIST CSWP 39 agility decoupling"],
                ["generate_migration_roadmap", "{ path: string, project_name?: string }", "{ roadmap: Roadmap }", "Generates 5-phase topological migration DAG"],
                ["generate_reencrypt_playbook", "{ provider: string, resource_name: string }", "{ playbook: Playbook }", "Generates dual-key Terraform and Python worker"],
                ["compute_halstead_metrics", "{ snippet: string }", "{ metrics: CognitiveSecurityReport }", "Computes Halstead volume, effort, estimated bugs, and McCabe cyclomatic complexity"],
                ["probe_tls_endpoint", "{ target: string }", "{ is_post_quantum_safe: boolean, selected_group: string, certificate_chain: Cert[] }", "Probes live TLS 1.3 endpoint for ML-KEM & X.509 chain"],
                ["generate_patch", "{ file_path: string, source: string }", "{ diff: string, patched_source: string }", "Generates unified diff to remediate weak crypto"],
                ["analyze_ebpf_handshake", "{ payload_hex: string, source_address?: string }", "{ analysis: TlsHandshakeAnalysis }", "Decodes passive TLS 1.3 handshake wire packets"],
                ["generate_k8s_mesh_remediation", "{ platform: string, name?: string, namespace?: string }", "{ manifest: K8sMeshRemediation }", "Generates Istio/Traefik PQC ingress manifests"],
                ["audit_hsm_token", "{ provider: string, token_label?: string, firmware_version?: string }", "HsmAuditReport", "Audits PKCS#11 v3.2 / KMIP 3.0 tokens for FIPS 203"],
                ["generate_runtime_shim", "{ mode?: string, log_output_path?: string, force_hybrid_group?: string }", "{ shim: CShimSource }", "Generates LD_PRELOAD interceptor for legacy binaries"],
                ["generate_autonomous_pr", "{ path: string, repository_name?: string }", "{ pull_request: AutonomousPr }", "Synthesizes PR with unified diff and Lean 4 proof"],
                ["export_oscal_compliance", "{ path: string, project_name?: string }", "{ oscal: OscalReport }", "Exports NIST SP 800-53 OSCAL and DORA compliance"],
                ["simulate_quantum_downgrade", "{ target: string, strict_cnsa?: boolean, offline?: boolean }", "{ simulation: DowngradeReport }", "Simulates MitM downgrade and middlebox stripping"],
                ["verify_acvp_kat_vectors", "{ library_name: string, algorithm_filter?: string }", "{ report: AcvpKatReport }", "Verifies NIST CAVP / ACVP Known-Answer-Test vectors"],
                ["validate_composite_certificate", "{ target_name: string, certificate_pem?: string }", "{ composite_report: CompositeCertReport, markdown: string }", "Validates RFC 10073 / RFC 10082 composite certs and dual signatures"],
                ["export_otel_cryptography", "{ path: string, service_name?: string, collector_endpoint?: string }", "{ otel_payload: OtelBatchPayload }", "Exports OpenTelemetry cryptographic telemetry"],
                ["verify_constant_time_execution", "{ routine_name: string, sample_count?: number }", "{ report: ConstantTimeReport }", "Verifies constant-time execution with Welch t-test"],
                ["attest_cbom_provenance", "{ cbom_json: string, project_name?: string, signer_identity?: string }", "{ envelope: CbomAttestationEnvelope }", "Generates SLSA Provenance v1.0 & Sigstore attestation"]
              ]
            }
          }
        ]
      }
    ],
    "guides": [
      {
        id: "cicd-pipelines",
        title: "CI/CD Pipeline Quality Gates",
        badge: "DevOps",
        summary: "Automate post-quantum audits in GitHub Actions, GitLab CI, and pre-commit hooks.",
        content: [
          {
            heading: "GitHub Actions Workflow Integration",
            description: "Enforce post-quantum compliance on every pull request, blocking merging if regressions are introduced:",
            codeSnippet: {
              lang: "yaml",
              code: `name: Post-Quantum Security Audit

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install PQCanary
        run: cargo install --git https://github.com/Iqumnov/PQCanary.git pqcanary-cli

      - name: Audit Repository
        run: |
          pqcanary scan . --fail-on high --format sarif -o results.sarif

      - name: Upload Security Alerts to GitHub
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif`
            }
          }
        ]
      },
      {
        id: "shift-left-hooks",
        title: "Shift-Left Git Pre-Commit Hooks",
        badge: "Shift-Left",
        summary: "Sub-15ms local staged file auditing to intercept quantum-vulnerable code before reaching Git remotes.",
        content: [
          {
            heading: "Local Pre-Commit Gatekeeper",
            description: "PQCanary provides a native, sub-15ms incremental pre-commit hook that inspects only files staged for commit (git diff --cached). If classical or deprecated primitives are introduced, the commit is intercepted locally with clear remediation instructions.",
            codeSnippet: {
              lang: "bash",
              code: `# Auto-install pre-commit hook in active Git repository
pqcanary hooks install

# Test hook execution manually against staged files
pqcanary hooks run

# Uninstall hook if no longer needed
pqcanary hooks uninstall`
            },
            bulletPoints: [
              "Sub-15ms execution time: zero noticeable developer lag when committing code",
              "Passes cleanly on non-git directories or when no code files are staged",
              "Guarantees that pull requests arrive in CI already post-quantum compliant"
            ]
          }
        ]
      },
      {
        id: "cloud-kms-auditing",
        title: "Cloud KMS Post-Quantum Auditing",
        badge: "Cloud Security",
        summary: "Audit AWS KMS, Google Cloud KMS, and Azure Key Vault configurations and Terraform code.",
        content: [
          {
            heading: "Cloud Key Management Audits",
            description: "Verify that cloud KMS key rings and infrastructure-as-code definitions use post-quantum safe key specs:",
            bulletPoints: [
              "AWS KMS: Flags RSA_2048 and ECC_NIST_P256; validates hybrid post-quantum TLS endpoint connections",
              "Google Cloud KMS: Inspects Cloud KMS key versions and flags classical asymmetric signing keys",
              "Azure Key Vault: Audits HSM-backed key types and validates TLS cipher suite policies",
              "Terraform / OpenTofu: Static AST inspection of cloud provider key resource blocks"
            ]
          }
        ]
      },
      {
        id: "remediation-playbook",
        title: "Automated Code Remediation Playbook",
        badge: "Remediation",
        summary: "Step-by-step guidance on reviewing and applying automated semantic diffs.",
        content: [
          {
            heading: "Reviewing & Applying Code Modernization Patches",
            description: "PQCanary automatically generates targeted unified diffs to replace deprecated and classical primitives:",
            codeSnippet: {
              lang: "bash",
              code: `# Generate and preview remediation diff
pqcanary patch ./src/crypto.rs --dry-run

# Apply verified patch directly to file
pqcanary patch ./src/crypto.rs

# Re-run audit to verify findings and enforce quality gate
pqcanary scan ./src/crypto.rs --fail-on high`
            }
          }
        ]
      }
    ]
  };

  const currentDocs = () => docsData[activeCategory()] || [];
  const currentSubDoc = () => currentDocs().find((d) => d.id === activeSubDocId()) || currentDocs()[0];

  const handleSelectCategory = (cat: DocCategory) => {
    setActiveCategory(cat);
    const firstSub = docsData[cat]?.[0];
    if (firstSub) setActiveSubDocId(firstSub.id);
  };

  return (
    <div
      id="pq-landing-container"
      style={{
        width: "100%",
        "max-width": "1160px",
        margin: "0 auto",
        padding: "0 0 6rem 0",
        "box-sizing": "border-box"
      }}
    >
      <style>{`
        .pq-landing-action-btn {
          transition: transform 0.22s cubic-bezier(0.16, 1, 0.3, 1),
                      box-shadow 0.22s cubic-bezier(0.16, 1, 0.3, 1),
                      filter 0.22s ease !important;
          will-change: transform;
          transform-origin: center;
        }
        .pq-landing-action-btn:hover {
          transform: scale(1.06) !important;
        }
        .pq-landing-action-btn:active {
          transform: scale(0.94) !important;
          transition: transform 0.08s ease-out !important;
        }

        .pq-landing-cat-btn {
          font-family: 'Syne', sans-serif !important;
          font-weight: 500 !important;
          font-size: 0.825rem !important;
          cursor: pointer !important;
          border-radius: 9999px !important;
          padding: 0.52rem 1.15rem !important;
          display: inline-flex !important;
          align-items: center !important;
          justify-content: center !important;
          outline: none !important;
          transition: transform 0.22s cubic-bezier(0.16, 1, 0.3, 1),
                      color 0.22s ease,
                      border-color 0.22s ease,
                      background-color 0.22s ease !important;
        }
        .pq-landing-cat-btn:hover {
          transform: scale(1.04) !important;
        }
        .pq-landing-cat-btn:active {
          transform: scale(0.96) !important;
          transition: transform 0.08s ease-out !important;
        }

        .pq-clickable-code {
          cursor: pointer;
          transition: border-color 0.2s ease, box-shadow 0.2s ease;
        }
        .pq-clickable-code:hover {
          border-color: rgba(245, 158, 11, 0.45) !important;
        }

        @media (max-width: 768px), (hover: none) and (pointer: coarse) {
          .pq-desktop-install-pill {
            display: none !important;
          }
        }
      `}</style>

      {/* Hero Header Section */}
      <section
        style={{
          "text-align": "center",
          padding: "clamp(1rem, 3.5vw, 2.5rem) 1rem clamp(2rem, 4vw, 3.5rem) 1rem",
          display: "flex",
          "flex-direction": "column",
          "align-items": "center",
          "justify-content": "center",
          gap: "1.25rem"
        }}
      >
        {/* Primary Headline — Exactly as requested */}
        <h1
          style={{
            margin: "0",
            "font-size": "clamp(1.85rem, 4.2vw, 3.25rem)",
            "font-weight": "300",
            "font-family": "'Syne', sans-serif",
            "letter-spacing": "-0.025em",
            "line-height": "1.18",
            color: props.themeTextColor(),
            "max-width": "880px"
          }}
        >
          PQCanary: Universal Post-Quantum Cryptographic Security & Audit Platform
        </h1>

        {/* Subtitle */}
        <p
          style={{
            margin: "0",
            "font-size": "clamp(0.95rem, 1.8vw, 1.15rem)",
            "font-weight": "300",
            "line-height": "1.65",
            color: props.themeSubTextColor(),
            "max-width": "760px"
          }}
        >
          Automated discovery, mathematical verification, Z3 concolic constraint solving, and CycloneDX 1.7 CBOM generation. Defend your codebase against Harvest Now, Decrypt Later (HNDL) quantum threats.
        </p>

        {/* Launch Buttons Row */}
        <div
          style={{
            display: "flex",
            "align-items": "center",
            "justify-content": "center",
            gap: "1rem",
            "flex-wrap": "wrap",
            "margin-top": "0.75rem"
          }}
        >
          {/* Launch Web Scanner Button — Styled EXACTLY like the Launch Audit button */}
          <button
            id="btn-try-the-app"
            type="button"
            class="pq-landing-action-btn"
            onClick={props.onLaunchApp}
            style={{
              background: "linear-gradient(135deg, #F59E0B 0%, #D97706 100%)",
              color: "#ffffff",
              border: "none",
              height: "44px",
              padding: "0 2.25rem",
              cursor: "pointer",
              "border-radius": "9999px",
              "font-weight": "500",
              "font-size": "0.92rem",
              "letter-spacing": "-0.01em",
              "white-space": "nowrap",
              display: "inline-flex",
              "align-items": "center",
              "justify-content": "center",
              gap: "0.5rem",
              outline: "none"
            }}
          >
            <span>Launch Web Scanner</span>
            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <line x1="5" y1="12" x2="19" y2="12"></line>
              <polyline points="12 5 19 12 12 19"></polyline>
            </svg>
          </button>

          {/* GitHub Repository Link */}
          <a
            id="link-github-repo"
            class="pq-landing-action-btn"
            href="https://github.com/Iqumnov/PQCanary"
            target="_blank"
            rel="noopener noreferrer"
            style={{
              ...props.themeCloudyGlassStyle(),
              display: "inline-flex",
              "align-items": "center",
              gap: "0.6rem",
              height: "44px",
              padding: "0 1.5rem",
              "border-radius": "9999px",
              color: props.themeTextColor(),
              "font-size": "0.875rem",
              "font-weight": "400",
              "text-decoration": "none",
              cursor: "pointer",
              outline: "none",
              "box-sizing": "border-box"
            }}
          >
            <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor">
              <path fill-rule="evenodd" clip-rule="evenodd" d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z" />
            </svg>
            <span>GitHub (Iqumnov/PQCanary)</span>
          </a>
        </div>

        {/* Installation / Mobile PWA Row (Desktop CLI installer on desktop; Offline PWA action/badge on iOS & Android) */}
        <Show when={!isMobile()}>
          <div
            class="pq-desktop-install-pill"
            style={{
              display: "flex",
              "align-items": "center",
              "justify-content": "center",
              width: "100%",
              "max-width": "100%",
              "margin-top": "0.35rem"
            }}
          >
            <div
              class="pq-clickable-code"
              onClick={(e) =>
                copyOnCodeClick(
                  e,
                  "curl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | sh",
                  (v) => setCopiedSnippet(v ? "hero-cli" : null)
                )
              }
              title="Click to copy install command"
              style={{
                ...props.themeCloudyGlassStyle(),
                display: "inline-flex",
                "align-items": "center",
                gap: "0.65rem",
                padding: "0.42rem 0.65rem 0.42rem 1.1rem",
                "border-radius": "9999px",
                "font-family": "'JetBrains Mono', monospace",
                "font-size": "0.78rem",
                color: props.isDarkMode ? "#34d399" : "#047857",
                "max-width": "100%",
                overflow: "hidden",
                cursor: "pointer"
              }}
            >
              <span
                style={{
                  "overflow-x": "auto",
                  "white-space": "nowrap",
                  "min-width": 0
                }}
              >
                $ curl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | sh
              </span>
              <CopyIconButton
                text={() => "curl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | sh"}
                copied={copiedSnippet() === "hero-cli"}
                onCopy={() => copyToClipboard("curl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | sh", "hero-cli")}
                label="Copy install command"
                isDarkMode={props.isDarkMode}
                style={{ "border-radius": "9999px" }}
              />
            </div>
          </div>
        </Show>

        <Show when={isMobile() && !isInstalledPwa()}>
          <div
            style={{
              display: "flex",
              "align-items": "center",
              "justify-content": "center",
              width: "100%",
              "max-width": "100%",
              "margin-top": "0.25rem"
            }}
          >
            <Show
              when={deferredPwaPrompt()}
              fallback={
                <Show when={isIos()}>
                  <div
                    style={{
                      ...props.themeCloudyGlassStyle(),
                      display: "inline-flex",
                      "align-items": "center",
                      gap: "0.45rem",
                      padding: "0.38rem 0.9rem",
                      "border-radius": "9999px",
                      "font-size": "0.74rem",
                      color: props.themeSubTextColor(),
                      "max-width": "100%"
                    }}
                  >
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#F59E0B" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style={{ "flex-shrink": "0" }}>
                      <path d="M4 12v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8" />
                      <polyline points="16 6 12 2 8 6" />
                      <line x1="12" y1="2" x2="12" y2="15" />
                    </svg>
                    <span style={{ "white-space": "nowrap", overflow: "hidden", "text-overflow": "ellipsis" }}>
                      Offline PWA: Share &rarr; Add to Home Screen
                    </span>
                  </div>
                </Show>
              }
            >
              <button
                type="button"
                class="pq-landing-action-btn"
                onClick={triggerPwaInstall}
                style={{
                  ...props.themeCloudyGlassStyle(),
                  display: "inline-flex",
                  "align-items": "center",
                  gap: "0.5rem",
                  height: "38px",
                  padding: "0 1.15rem",
                  "border-radius": "9999px",
                  color: "#F59E0B",
                  "font-size": "0.8rem",
                  "font-weight": "500",
                  cursor: "pointer",
                  outline: "none"
                }}
              >
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                  <polyline points="7 10 12 15 17 10" />
                  <line x1="12" y1="15" x2="12" y2="3" />
                </svg>
                <span>Install Offline Web App</span>
              </button>
            </Show>
          </div>
        </Show>

        {/* Feature Highlights Grid — Zero Emojis */}
        <div
          style={{
            display: "grid",
            "grid-template-columns": "repeat(auto-fit, minmax(min(100%, 220px), 1fr))",
            gap: "0.85rem",
            width: "100%",
            "max-width": "1020px",
            "margin-top": "1.75rem"
          }}
        >
          <div style={{ ...props.themeSidebarCardStyle(), padding: "1.1rem 1.25rem", "text-align": "left" }}>
            <div style={{ "font-size": "0.72rem", color: "#F59E0B", "font-family": "'Space Grotesk', sans-serif", "font-weight": "600", "text-transform": "uppercase", "letter-spacing": "0.08em", "margin-bottom": "0.35rem" }}>Client-Side WASM</div>
            <strong style={{ display: "block", "font-size": "0.875rem", color: props.themeTextColor(), "margin-bottom": "0.25rem" }}>100% Private Sandbox</strong>
            <span style={{ "font-size": "0.76rem", color: props.themeSubTextColor(), "font-weight": "300", "line-height": "1.45" }}>In-browser parsing and evaluation. Private keys and code never leave your device.</span>
          </div>
          <div style={{ ...props.themeSidebarCardStyle(), padding: "1.1rem 1.25rem", "text-align": "left" }}>
            <div style={{ "font-size": "0.72rem", color: "#F59E0B", "font-family": "'Space Grotesk', sans-serif", "font-weight": "600", "text-transform": "uppercase", "letter-spacing": "0.08em", "margin-bottom": "0.35rem" }}>NIST Standards</div>
            <strong style={{ display: "block", "font-size": "0.875rem", color: props.themeTextColor(), "margin-bottom": "0.25rem" }}>FIPS 203 & 204 Verified</strong>
            <span style={{ "font-size": "0.76rem", color: props.themeSubTextColor(), "font-weight": "300", "line-height": "1.45" }}>Automated audit for ML-KEM, ML-DSA, SLH-DSA, and CNSA 2.0 migration timelines.</span>
          </div>
          <div style={{ ...props.themeSidebarCardStyle(), padding: "1.1rem 1.25rem", "text-align": "left" }}>
            <div style={{ "font-size": "0.72rem", color: "#F59E0B", "font-family": "'Space Grotesk', sans-serif", "font-weight": "600", "text-transform": "uppercase", "letter-spacing": "0.08em", "margin-bottom": "0.35rem" }}>Formal Methods</div>
            <strong style={{ display: "block", "font-size": "0.875rem", color: props.themeTextColor(), "margin-bottom": "0.25rem" }}>Z3 SMT & HoTT Proofs</strong>
            <span style={{ "font-size": "0.76rem", color: props.themeSubTextColor(), "font-weight": "300", "line-height": "1.45" }}>Concolic solver and Lean 4 proof synthesis mathematically prove absence of classical fallbacks.</span>
          </div>
          <div style={{ ...props.themeSidebarCardStyle(), padding: "1.1rem 1.25rem", "text-align": "left" }}>
            <div style={{ "font-size": "0.72rem", color: "#F59E0B", "font-family": "'Space Grotesk', sans-serif", "font-weight": "600", "text-transform": "uppercase", "letter-spacing": "0.08em", "margin-bottom": "0.35rem" }}>Enterprise Artifacts</div>
            <strong style={{ display: "block", "font-size": "0.875rem", color: props.themeTextColor(), "margin-bottom": "0.25rem" }}>CycloneDX 1.7 & SARIF</strong>
            <span style={{ "font-size": "0.76rem", color: props.themeSubTextColor(), "font-weight": "300", "line-height": "1.45" }}>Cryptographic Bill of Materials (CBOM) and native GitHub Code Scanning reports.</span>
          </div>
        </div>
      </section>

      {/* Interactive Documentation Portal */}
      <section style={{ "margin-top": "1.5rem" }}>
        {/* Section Heading */}
        <div style={{ "text-align": "center", "margin-bottom": "1.5rem" }}>
          <span style={{ "font-size": "0.725rem", color: "#F59E0B", "text-transform": "uppercase", "letter-spacing": "0.12em", "font-weight": "600", "font-family": "'Space Grotesk', sans-serif" }}>
            Technical Documentation Portal
          </span>
          <h2 style={{ margin: "0.3rem 0 0.5rem 0", "font-size": "1.75rem", color: props.themeTextColor(), "font-weight": "300", "font-family": "'Syne', sans-serif" }}>
            Architecture, Engines & Operational Mediums
          </h2>
          <p style={{ margin: "0", "font-size": "0.85rem", color: props.themeSubTextColor(), "font-weight": "300" }}>
            Comprehensive technical specification covering all 10 mediums, 39 analysis engines, 57 CLI commands, 61 MCP tools, and NIST/IETF standards.
          </p>
        </div>

        {/* 5-Category Navigation Tabs — Styled cleanly like main interface tabs with ZERO emojis */}
        <div
          style={{
            display: "flex",
            gap: "0.55rem",
            "justify-content": "center",
            "flex-wrap": "wrap",
            "margin-bottom": "1.75rem"
          }}
        >
          <For each={categories}>
            {(cat) => {
              const isActive = () => activeCategory() === cat.id;
              return (
                <button
                  type="button"
                  class="pq-landing-cat-btn"
                  onClick={() => handleSelectCategory(cat.id)}
                  style={{
                    ...props.themeCloudyGlassStyle(),
                    border: isActive()
                      ? "1px solid #F59E0B"
                      : (props.isDarkMode ? "1px solid rgba(0, 0, 0, 0.65)" : "1px solid rgba(255, 255, 255, 0.65)"),
                    background: isActive()
                      ? (props.isDarkMode ? "rgba(245, 158, 11, 0.14)" : "rgba(245, 158, 11, 0.1)")
                      : undefined,
                    color: isActive() ? "#F59E0B" : props.themeSubTextColor()
                  }}
                >
                  <span>{cat.label}</span>
                </button>
              );
            }}
          </For>
        </div>

        {/* Category Description Banner */}
        <div style={{ "text-align": "center", "margin-bottom": "1.25rem" }}>
          <span style={{ "font-size": "0.8rem", color: props.themeSubTextColor(), "font-weight": "300" }}>
            {categories.find((c) => c.id === activeCategory())?.desc}
          </span>
        </div>

        {/* Sub-document Content Layout (Sidebar Navigator + Main Document Reader) */}
        <div
          style={{
            display: "grid",
            "grid-template-columns": "repeat(auto-fit, minmax(min(100%, 290px), 1fr))",
            gap: "1.25rem",
            "align-items": "start",
            width: "100%",
            "max-width": "100%"
          }}
        >
          {/* Sub-document Navigator Column */}
          <div style={{ display: "flex", "flex-direction": "column", gap: "0.65rem", "min-width": 0 }}>
            <For each={currentDocs()}>
              {(sub) => {
                const isSelected = () => activeSubDocId() === sub.id;
                return (
                  <div
                    onClick={() => setActiveSubDocId(sub.id)}
                    style={{
                      ...props.themeSidebarCardStyle(),
                      padding: "1rem 1.25rem",
                      cursor: "pointer",
                      border: isSelected()
                        ? "1px solid #F59E0B"
                        : (props.isDarkMode ? "1px solid rgba(0, 0, 0, 0.65)" : "1px solid rgba(255, 255, 255, 0.65)"),
                      background: isSelected()
                        ? (props.isDarkMode ? "rgba(245, 158, 11, 0.12)" : "rgba(251, 191, 36, 0.16)")
                        : undefined,
                      transition: "all 0.22s cubic-bezier(0.16, 1, 0.3, 1)"
                    }}
                  >
                    <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", "margin-bottom": "0.3rem" }}>
                      <strong style={{ "font-size": "0.875rem", color: isSelected() ? "#F59E0B" : props.themeTextColor(), "font-family": "'Space Grotesk', sans-serif" }}>
                        {sub.title}
                      </strong>
                      <Show when={sub.badge}>
                        <span style={{ "font-size": "0.68rem", padding: "0.15rem 0.45rem", "border-radius": "9999px", background: "rgba(245, 158, 11, 0.15)", color: "#F59E0B", "font-weight": "500" }}>
                          {sub.badge}
                        </span>
                      </Show>
                    </div>
                    <p style={{ margin: "0", "font-size": "0.775rem", color: props.themeSubTextColor(), "font-weight": "300", "line-height": "1.45" }}>
                      {sub.summary}
                    </p>
                  </div>
                );
              }}
            </For>
          </div>

          {/* Active Documentation Document Display */}
          <div style={{ ...props.themeCloudyGlassStyle(), padding: "clamp(1.15rem, 4vw, 1.75rem) clamp(1rem, 4vw, 2rem)", "min-width": 0, "max-width": "100%", overflow: "hidden" }}>
            <Show when={currentSubDoc()}>
              {(doc) => (
                <div style={{ display: "flex", "flex-direction": "column", gap: "1.5rem" }}>
                  {/* Document Title Header */}
                  <div style={{ "border-bottom": props.isDarkMode ? "1px solid rgba(0, 0, 0, 0.6)" : "1px solid rgba(0, 0, 0, 0.08)", "padding-bottom": "1rem" }}>
                    <div style={{ display: "flex", "align-items": "center", gap: "0.65rem", "margin-bottom": "0.35rem" }}>
                      <h3 style={{ margin: 0, "font-size": "1.35rem", color: props.themeTextColor(), "font-weight": "400", "font-family": "'Syne', sans-serif" }}>
                        {doc().title}
                      </h3>
                      <Show when={doc().badge}>
                        <span style={{ "font-size": "0.7rem", padding: "0.2rem 0.55rem", "border-radius": "9999px", background: "rgba(245, 158, 11, 0.15)", color: "#F59E0B", "font-weight": "500" }}>
                          {doc().badge}
                        </span>
                      </Show>
                    </div>
                    <p style={{ margin: 0, "font-size": "0.85rem", color: props.themeSubTextColor(), "font-weight": "300" }}>
                      {doc().summary}
                    </p>
                  </div>

                  {/* Document Sub-sections */}
                  <For each={doc().content}>
                    {(sec) => (
                      <div style={{ display: "flex", "flex-direction": "column", gap: "0.75rem" }}>
                        <h4 style={{ margin: 0, "font-size": "0.95rem", color: "#F59E0B", "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>
                          {sec.heading}
                        </h4>
                        <p style={{ margin: 0, "font-size": "0.85rem", color: props.themeTextColor(), "line-height": "1.65", "font-weight": "300" }}>
                          {sec.description}
                        </p>

                        {/* Bullet Points */}
                        <Show when={sec.bulletPoints && sec.bulletPoints.length > 0}>
                          <ul style={{ margin: 0, "padding-left": "1.2rem", "font-size": "0.825rem", color: props.themeTextColor(), "line-height": "1.6", "font-weight": "300" }}>
                            <For each={sec.bulletPoints}>
                              {(pt) => <li style={{ "margin-bottom": "0.25rem" }}>{pt}</li>}
                            </For>
                          </ul>
                        </Show>

                        {/* Code Snippet */}
                        <Show when={sec.codeSnippet}>
                          <div style={{ position: "relative", "margin-top": "0.35rem", "min-width": 0, "max-width": "100%" }}>
                            <div style={{ display: "flex", "justify-content": "space-between", "align-items": "center", padding: "0.35rem 0.65rem 0.35rem 0.85rem", "border-radius": "10px 10px 0 0", background: props.isDarkMode ? "rgba(0,0,0,0.6)" : "rgba(0,0,0,0.06)", "font-size": "0.7rem", color: props.themeSubTextColor(), "font-family": "monospace" }}>
                              <span>{sec.codeSnippet!.lang}</span>
                              <CopyIconButton
                                text={() => sec.codeSnippet!.code}
                                copied={copiedSnippet() === `code-${sec.heading}`}
                                onCopy={() => copyToClipboard(sec.codeSnippet!.code, `code-${sec.heading}`)}
                                label={`Copy ${sec.heading} snippet`}
                                isDarkMode={props.isDarkMode}
                              />
                            </div>
                            <pre
                              class="pq-clickable-code"
                              onClick={(e) =>
                                copyOnCodeClick(e, sec.codeSnippet!.code, (v) =>
                                  setCopiedSnippet(v ? `code-${sec.heading}` : null)
                                )
                              }
                              title="Click to copy command"
                              style={{
                                margin: 0,
                                padding: "0.85rem 1rem",
                                "border-radius": "0 0 10px 10px",
                                background: props.isDarkMode ? "#000000" : "#FFFFFF",
                                border: props.isDarkMode ? "1px solid rgba(0, 0, 0, 0.65)" : "1px solid rgba(0, 0, 0, 0.1)",
                                "border-top": "none",
                                "font-family": "'JetBrains Mono', monospace",
                                "font-size": "0.78rem",
                                color: props.isDarkMode ? "#34d399" : "#047857",
                                "line-height": "1.55",
                                "overflow-x": "auto",
                                "white-space": "pre",
                                "max-width": "100%"
                              }}
                            >
                              <code>{sec.codeSnippet!.code}</code>
                            </pre>
                          </div>
                        </Show>

                        {/* Table Data */}
                        <Show when={sec.tableData}>
                          <div style={{ "overflow-x": "auto", "margin-top": "0.35rem" }}>
                            <table style={{ width: "100%", "border-collapse": "collapse", "font-size": "0.8rem", "text-align": "left" }}>
                              <thead>
                                <tr style={{ "border-bottom": props.isDarkMode ? "1px solid rgba(0, 0, 0, 0.6)" : "1px solid rgba(0, 0, 0, 0.1)" }}>
                                  <For each={sec.tableData!.headers}>
                                    {(h) => <th style={{ padding: "0.5rem 0.65rem", color: props.themeSubTextColor(), "font-weight": "500", "font-family": "'Space Grotesk', sans-serif" }}>{h}</th>}
                                  </For>
                                </tr>
                              </thead>
                              <tbody>
                                <For each={sec.tableData!.rows}>
                                  {(row) => (
                                    <tr style={{ "border-bottom": props.isDarkMode ? "1px solid rgba(0, 0, 0, 0.4)" : "1px solid rgba(0, 0, 0, 0.05)" }}>
                                      <For each={row}>
                                        {(cell, idx) => (
                                          <td style={{ padding: "0.5rem 0.65rem", color: idx() === 0 ? "#F59E0B" : props.themeTextColor(), "font-weight": idx() === 0 ? "500" : "300" }}>
                                            {cell}
                                          </td>
                                        )}
                                      </For>
                                    </tr>
                                  )}
                                </For>
                              </tbody>
                            </table>
                          </div>
                        </Show>

                        {/* Note Callout */}
                        <Show when={sec.note}>
                          <div
                            style={{
                              padding: "0.65rem 0.85rem",
                              "border-radius": "10px",
                              background: props.isDarkMode ? "rgba(16, 185, 129, 0.1)" : "rgba(16, 185, 129, 0.12)",
                              border: "1px solid rgba(16, 185, 129, 0.25)",
                              color: props.isDarkMode ? "#34d399" : "#047857",
                              "font-size": "0.8rem",
                              "font-weight": "300",
                              "line-height": "1.5"
                            }}
                          >
                            <strong>Note:</strong> {sec.note}
                          </div>
                        </Show>
                      </div>
                    )}
                  </For>

                  {/* Direct Launch Scanner CTA inside active document */}
                  <div
                    style={{
                      "border-top": props.isDarkMode ? "1px solid rgba(0, 0, 0, 0.6)" : "1px solid rgba(0, 0, 0, 0.08)",
                      "padding-top": "1.25rem",
                      display: "flex",
                      "justify-content": "space-between",
                      "align-items": "center",
                      "flex-wrap": "wrap",
                      gap: "0.75rem"
                    }}
                  >
                    <span style={{ "font-size": "0.8rem", color: props.themeSubTextColor(), "font-weight": "300" }}>
                      Ready to inspect your code for post-quantum safety?
                    </span>
                    <button
                      type="button"
                      class="pq-landing-action-btn"
                      onClick={props.onLaunchApp}
                      style={{
                        background: "linear-gradient(135deg, #F59E0B 0%, #D97706 100%)",
                        color: "#ffffff",
                        border: "none",
                        height: "38px",
                        padding: "0 1.5rem",
                        cursor: "pointer",
                        "border-radius": "9999px",
                        "font-weight": "500",
                        "font-size": "0.825rem",
                        "letter-spacing": "-0.01em",
                        "white-space": "nowrap",
                        display: "inline-flex",
                        "align-items": "center",
                        "justify-content": "center",
                        gap: "0.4rem",
                        outline: "none"
                      }}
                    >
                      <span>Launch Web Scanner</span>
                      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                        <line x1="5" y1="12" x2="19" y2="12"></line>
                        <polyline points="12 5 19 12 12 19"></polyline>
                      </svg>
                    </button>
                  </div>
                </div>
              )}
            </Show>
          </div>
        </div>
      </section>
    </div>
  );
}
