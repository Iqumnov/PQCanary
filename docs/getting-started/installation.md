# Installation and Setup Guide

This document describes how to install, build, and deploy PQCanary across supported operating systems and environments.

---

## 1. Quick Install (Pre-compiled Binary)

To install PQCanary without compiling from source or installing the Rust toolchain:

```bash
# Universal Standalone Installer (Linux, Void Linux, Alpine, macOS)
curl -sSf https://raw.githubusercontent.com/Iqumnov/PQCanary/main/scripts/install-bin.sh | sh
```

The script automatically detects your operating system, CPU architecture, and C library (`glibc` vs `musl`), downloads the appropriate pre-compiled release artifact, and installs the `pqcanary` binary into `/usr/local/bin` (or `~/.local/bin`).

### Void Linux & Alpine Linux (Musl Support)
PQCanary provides statically-linked binaries (`x86_64-unknown-linux-musl`) that run out of the box on Void Linux (musl flavor) and Alpine Linux with zero dynamic dependencies.

To build an `xbps` package for Void Linux:
```bash
# Clone void-packages and use the PQCanary template
./xbps-src pkg pqcanary
xi pqcanary
```

---

## 2. System Requirements

### Supported Operating Systems
- Linux (x86_64, AArch64) - Ubuntu 20.04+, Debian 11+, RHEL 8+, Alpine 3.18+
- macOS (Apple Silicon M1/M2/M3/M4, Intel x86_64) - macOS 12 Monterey or newer
- Windows (x86_64, ARM64) - Windows 10, Windows 11, Windows Server 2019+

### Build Prerequisites
To compile PQCanary from source, the following tools must be installed:
- Rust toolchain: 1.88.0 or newer (managed via `rustup`)
- C compiler: `gcc` / `clang` (Linux/macOS) or MSVC C++ Build Tools (Windows)
- Node.js: 20.0.0 or newer (optional, required only for Web dashboard and VS Code extension)
- pnpm or npm: package manager for web dependencies
- Z3 Theorem Prover: version 4.12+ (optional runtime dependency for concolic execution)

---

## 3. Building from Source

### Standard Cargo Build
Clone the repository and build the workspace binaries using Cargo:

```bash
git clone https://github.com/Iqumnov/PQCanary.git
cd PQCanary

# Compile all binaries in release mode
cargo build --release --workspace

# The compiled artifacts are located in target/release:
# - target/release/pqcanary       (CLI binary)
# - target/release/pqcanary-mcp   (MCP server binary)
# - target/release/pqcanary-app   (Tauri desktop application binary)
```

To install the CLI binary into your user PATH:

```bash
cargo install --path cli
```

Verify the installation:

```bash
pqcanary --version
```

---

## 4. WebAssembly (WASM) Compilation

PQCanary core compiles to WebAssembly using `wasm-bindgen` (via `scripts/build_wasm.sh`) or `wasm-pack`, enabling execution directly in client-side web browsers without backend server calls:

```bash
# Ensure wasm32-unknown-unknown target is installed
rustup target add wasm32-unknown-unknown

# Build and sync core/pkg and web/public/wasm via wasm-bindgen
bash scripts/build_wasm.sh
```

The resulting bundle (`pqcanary_core.js`, `pqcanary_core.d.ts`, `pqcanary_core_bg.wasm`, `pqcanary_core_bg.wasm.d.ts`) exposes the `WasmScanner` interface for browser-based scanning.

---

## 5. Container Deployment (Docker)

PQCanary provides an official multi-stage Dockerfile optimized for minimal attack surface and small image footprint:

### Building the Docker Image

```bash
docker build -t pqcanary:latest .
```

### Running the Container as a CLI Tool

```bash
docker run --rm -v "$(pwd):/scan:ro" pqcanary:latest scan /scan --format text
```

### Running the Container as a Daemon Service

```bash
docker run -d \
  --name pqcanary-daemon \
  -p 127.0.0.1:8080:8080 \
  -e PQCANARY_API_TOKEN="$(openssl rand -hex 32)" \
  pqcanary:latest serve --port 8080
```

### Docker Compose Stack
To run the local containerized stack including the PQCanary daemon, an Nginx reverse proxy (localhost HTTP for development; configure TLS 1.3 + `X25519MLKEM768` in production), and an optional Redis job queue:

```bash
PQCANARY_API_TOKEN="$(openssl rand -hex 32)" REDIS_PASSWORD="$(openssl rand -hex 24)" docker compose up -d
```

Verify service status:

```bash
curl -s http://localhost:8080/health
```

---

## 6. Kubernetes Cluster Deployment

First create the required `pqcanary-secrets` secret (`api-token` key), then deploy PQCanary into your Kubernetes cluster as a Deployment or DaemonSet:

```bash
kubectl create namespace pqcanary
kubectl -n pqcanary create secret generic pqcanary-secrets \
  --from-literal=api-token="$(openssl rand -hex 32)"

# Apply standard Kubernetes manifests
kubectl apply -f k8s/pqcanary-k8s.yaml

# Apply the security DaemonSet for continuous node monitoring
kubectl apply -f k8s/pqcanary-daemonset.yaml
```

Verify deployment status:

```bash
kubectl -n pqcanary get pods -l app.kubernetes.io/name=pqcanary
```

---

## 7. Desktop Application (Tauri)

The desktop application provides a standalone graphical user interface for security teams.

### Running in Development Mode
```bash
cd web
pnpm install
pnpm tauri dev
```

### Building Release Installers
```bash
cd web
pnpm tauri build
```

This generates native installers in the workspace target directory:
- Windows: `.msi` and `.exe` in `target/release/bundle/msi/` and `target/release/bundle/nsis/`
- macOS: `.dmg` and `.app` in `target/release/bundle/dmg/`
- Linux: `.deb` and `.AppImage` in `target/release/bundle/deb/` and `target/release/bundle/appimage/`

---

## 8. IDE and Editor Extensions

### VS Code Extension
To install the VS Code extension from source:

```bash
cd extensions/vscode
npm install
npx @vscode/vsce package
# Generates pqcanary-vscode-0.1.4.vsix

code --install-extension pqcanary-vscode-0.1.4.vsix
```

### Neovim / Vim Plugin
Add PQCanary to your plugin manager:

Using `lazy.nvim`:
```lua
{
  "Iqumnov/PQCanary",
  config = function(plugin)
    vim.opt.rtp:append(plugin.dir .. "/extensions/neovim")
    require("pqcanary").setup({
      enable_realtime = true,
      min_severity = "LOW",
    })
  end
}
```

Using `vim-plug`:
```vim
Plug 'Iqumnov/PQCanary', { 'rtp': 'extensions/neovim' }
```

### Web Browser Extension
The MV3 browser extension audits loaded webpage DOM scripts, bundled JS libraries, and live `window.crypto.subtle` WebCrypto invocations (and provides 1-click links into the PQCanary Dashboard/daemon for live TLS 1.3 handshake probing):
1. Open Chrome/Brave/Edge and navigate to `chrome://extensions/`.
2. Enable "Developer mode".
3. Click "Load unpacked" and select the `extensions/browser/` directory.

---

## 9. Verifying the Installation

Run the automated test suite across the workspace to confirm complete functionality:

```bash
cargo test -p pqcanary-core -p pqcanary-cli -p pqcanary-mcp
```

Expected result: 215 passing unit and integration tests across core, cli, and mcp (`--workspace` additionally builds/checks `pqcanary-app` when WebKit2GTK system libraries are installed).
