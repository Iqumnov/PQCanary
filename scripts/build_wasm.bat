@echo off
setlocal enabledelayedexpansion

echo ========================================================
echo   PQCanary WebAssembly Build Pipeline
echo ========================================================

cd /d "%~dp0\.."

where wasm-pack >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    echo [*] wasm-pack found. Building WebAssembly release bundle...
    cd core
    wasm-pack build --target web --out-dir pkg
    if %ERRORLEVEL% NEQ 0 (
        cd ..
        echo [ERROR] wasm-pack build failed.
        exit /b %ERRORLEVEL%
    )
    wasm-pack build --target web --out-dir ../web/public/wasm
    if %ERRORLEVEL% NEQ 0 (
        cd ..
        echo [ERROR] wasm-pack web sync failed.
        exit /b %ERRORLEVEL%
    )
    cd ..
    echo [OK] WebAssembly compiled and installed to core\pkg and web\public\wasm!
) else (
    echo [!] wasm-pack not detected on PATH.
    echo [*] Verifying pre-built WebAssembly package in core\pkg...
    if exist "core\pkg\pqcanary_core.js" if exist "core\pkg\pqcanary_core_bg.wasm" (
        if not exist "web\public\wasm" mkdir "web\public\wasm"
        copy /Y "core\pkg\pqcanary_core.js" "web\public\wasm\" >nul
        copy /Y "core\pkg\pqcanary_core.d.ts" "web\public\wasm\" >nul
        copy /Y "core\pkg\pqcanary_core_bg.wasm" "web\public\wasm\" >nul
        echo [OK] Pre-built WebAssembly JS package and binary verified in core\pkg and web\public\wasm!
    ) else (
        echo [ERROR] core\pkg\pqcanary_core_bg.wasm is missing and wasm-pack is not installed.
        echo         Install wasm-pack or wasm-bindgen-cli + wasm32-unknown-unknown to build the real WebAssembly binary.
        exit /b 1
    )
)

echo [OK] WASM build pipeline complete.
exit /b 0
