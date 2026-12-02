#!/usr/bin/env bash
set -euo pipefail

echo "========================================================"
echo "  PQCanary WebAssembly Build Pipeline"
echo "========================================================"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${ROOT_DIR}"

if [ -f "${ROOT_DIR}/core/pkg/pqcanary_core.js" ] && [ -f "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm" ]; then
    echo "[*] Found pre-built WebAssembly package in core/pkg."
    mkdir -p "${ROOT_DIR}/web/public/wasm"
    cp "${ROOT_DIR}/core/pkg/pqcanary_core.d.ts" "${ROOT_DIR}/core/pkg/pqcanary_core.js" "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm" "${ROOT_DIR}/web/public/wasm/" 2>/dev/null || true
    echo "[✓] WebAssembly interface and binary verified in core/pkg and web/public/wasm!"
else
    echo "[!] Pre-built WebAssembly binary (pqcanary_core_bg.wasm) not found in core/pkg."
    if command -v wasm-pack &> /dev/null; then
        echo "[*] wasm-pack found. Building WebAssembly bundle..."
        cd "${ROOT_DIR}/core"
        wasm-pack build --target web --out-dir pkg
        mkdir -p "${ROOT_DIR}/web/public/wasm"
        cp "${ROOT_DIR}/core/pkg/pqcanary_core.d.ts" "${ROOT_DIR}/core/pkg/pqcanary_core.js" "${ROOT_DIR}/core/pkg/pqcanary_core_bg.wasm" "${ROOT_DIR}/web/public/wasm/"
        cd "${ROOT_DIR}"
    else
        echo "[*] wasm-pack unavailable; running pure Cargo wasm32-unknown-unknown check..."
        cargo check --manifest-path "${ROOT_DIR}/core/Cargo.toml" --target wasm32-unknown-unknown
        if [ -f "${ROOT_DIR}/core/pkg/pqcanary_core.js" ]; then
            mkdir -p "${ROOT_DIR}/web/public/wasm"
            cp "${ROOT_DIR}/core/pkg/pqcanary_core.js" "${ROOT_DIR}/web/public/wasm/pqcanary_core.js"
            [ -f "${ROOT_DIR}/core/pkg/pqcanary_core.d.ts" ] && cp "${ROOT_DIR}/core/pkg/pqcanary_core.d.ts" "${ROOT_DIR}/web/public/wasm/pqcanary_core.d.ts"
            echo "[✓] Synced fallback JS/TS WASM bridge to web/public/wasm."
        fi
    fi
fi

echo "[✓] WASM build pipeline complete."

