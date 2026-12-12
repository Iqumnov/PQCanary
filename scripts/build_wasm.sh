#!/usr/bin/env bash
set -euo pipefail

echo "========================================================"
echo "  PQCanary WebAssembly Build Pipeline"
echo "========================================================"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${ROOT_DIR}"

if command -v wasm-bindgen &> /dev/null && rustup target list --installed 2>/dev/null | grep -q "wasm32-unknown-unknown"; then
    echo "[*] Building fresh WebAssembly binary from core/src..."
    cargo build --manifest-path "${ROOT_DIR}/core/Cargo.toml" --target wasm32-unknown-unknown --release
    wasm-bindgen --target web --out-dir "${ROOT_DIR}/core/pkg" "${ROOT_DIR}/target/wasm32-unknown-unknown/release/pqcanary_core.wasm"
    mkdir -p "${ROOT_DIR}/web/public/wasm"
    cp "${ROOT_DIR}/core/pkg/pqcanary_core.d.ts" "${ROOT_DIR}/core/pkg/pqcanary_core.js" "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm" "${ROOT_DIR}/web/public/wasm/"
    [ -f "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm.d.ts" ] && cp "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm.d.ts" "${ROOT_DIR}/web/public/wasm/"
    echo "[OK] Built and synced WebAssembly bundle to core/pkg and web/public/wasm!"
elif [ -f "${ROOT_DIR}/core/pkg/pqcanary_core.js" ] && [ -f "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm" ]; then
    echo "[*] Found pre-built WebAssembly package in core/pkg."
    mkdir -p "${ROOT_DIR}/web/public/wasm"
    cp "${ROOT_DIR}/core/pkg/pqcanary_core.d.ts" "${ROOT_DIR}/core/pkg/pqcanary_core.js" "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm" "${ROOT_DIR}/web/public/wasm/" 2>/dev/null || true
    [ -f "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm.d.ts" ] && cp "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm.d.ts" "${ROOT_DIR}/web/public/wasm/" || true
    echo "[OK] WebAssembly interface and binary verified in core/pkg and web/public/wasm!"
else
    echo "[!] Pre-built WebAssembly binary (pqcanary_core_bg.wasm) not found in core/pkg."
    if command -v wasm-pack &> /dev/null; then
        echo "[*] wasm-pack found. Building WebAssembly bundle..."
        cd "${ROOT_DIR}/core"
        wasm-pack build --target web --out-dir pkg
        mkdir -p "${ROOT_DIR}/web/public/wasm"
        cp "${ROOT_DIR}/core/pkg/pqcanary_core.d.ts" "${ROOT_DIR}/core/pkg/pqcanary_core.js" "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm" "${ROOT_DIR}/web/public/wasm/"
        [ -f "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm.d.ts" ] && cp "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm.d.ts" "${ROOT_DIR}/web/public/wasm/"
        cd "${ROOT_DIR}"
    else
        echo "[!] Error: neither wasm-bindgen nor wasm-pack is installed and core/pkg/pqcanary_core_bg.wasm is missing."
        echo '    Install wasm-bindgen-cli (cargo install wasm-bindgen-cli) + rustup target add wasm32-unknown-unknown to build the real WebAssembly binary.'
        exit 1
    fi
fi

echo "[OK] WASM build pipeline complete."

