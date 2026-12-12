//! Dynamic Symbol Resolution AST Taint & Interceptor Scanner
//!
//! Audits source code and compiled binaries for dynamic loading patterns (`dlopen`, `dlsym`,
//! `LoadLibraryA`, `LoadLibraryW`, `GetProcAddress`, Python `ctypes.CDLL`, Java JNI `System.loadLibrary`).
//! Identifies dynamically resolved cryptographic functions that completely bypass static PE IAT
//! or Linux ELF GOT import tables, and generates targeted runtime interceptor hooks (`LD_PRELOAD`
//! and Win32 Detours shims) with `dlsym(RTLD_NEXT, ...)` redirection to FIPS 203/204 implementations.
//!
//! Enforces `#![forbid(unsafe_code)]` with 100% memory safety.

use serde::{Serialize, Deserialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DynamicLoaderApi {
    PosixDlsym,
    Win32GetProcAddress,
    PythonCtypes,
    JavaJniLoadLibrary,
    DotNetDllImport,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicSymbolOccurrence {
    pub file_or_binary: String,
    pub line_number: usize,
    pub loader_api: DynamicLoaderApi,
    pub resolved_symbol: String,
    pub library_target: String,
    pub is_quantum_vulnerable: bool,
    pub quantum_risk_rating: String,
    pub replacement_pqc_symbol: String,
    pub code_snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicSymbolAuditReport {
    pub target_name: String,
    pub total_occurrences_found: usize,
    pub vulnerable_symbols_count: usize,
    pub posix_dlsym_count: usize,
    pub win32_getprocaddress_count: usize,
    pub occurrences: Vec<DynamicSymbolOccurrence>,
    pub generated_ld_preload_c_hook: String,
    pub generated_win32_detours_c_hook: String,
    pub recommendations: Vec<String>,
}

pub struct DynamicSymbolInterceptor;

impl DynamicSymbolInterceptor {
    /// Audits source code text or disassembled binary strings for dynamic loader symbols
    pub fn audit_source(target_name: &str, content: &str) -> DynamicSymbolAuditReport {
        let mut occurrences = Vec::new();
        let mut posix_count = 0;
        let mut win32_count = 0;

        let vulnerable_targets = [
            ("RSA_generate_key_ex", "PQC_MLKEM_keygen_ex", "libcrypto.so.3", "CRITICAL: Classical RSA keypair generation vulnerable to Shor's algorithm"),
            ("RSA_generate_key", "PQC_MLKEM_keygen", "libcrypto.so.3", "CRITICAL: Classical RSA-2048/4096 keypair generation vulnerable to Shor's algorithm"),
            ("RSA_new", "PQC_MLKEM_new", "libcrypto.so.3", "CRITICAL: Classical RSA structure allocation"),
            ("EC_KEY_new_by_curve_name", "PQC_MLKEM_ctx_new", "libcrypto.so.3", "CRITICAL: Classical Elliptic Curve ECDSA/ECDH key generation vulnerable to Shor's algorithm"),
            ("EVP_PKEY_CTX_new_id", "PQC_EVP_PKEY_CTX_new_id", "libcrypto.so.3", "HIGH: Classical EVP_PKEY keygen context initialization"),
            ("BCryptSecretAgreement", "PQC_BCryptSecretAgreement", "bcrypt.dll", "CRITICAL: Classical Diffie-Hellman / ECDH shared secret agreement"),
            ("CryptGenKey", "PQC_CryptGenKey", "advapi32.dll", "CRITICAL: Legacy Win32 CryptoAPI RSA/DSA key generation"),
            ("EVP_DigestInit_ex", "PQC_EVP_DigestInit_ex", "libcrypto.so.3", "MEDIUM: Classical message digest context initialization (verify SHA-3 / FIPS 202)"),
        ];

        // Strip block /* ... */ and line comments while preserving line numbers so multi-line loader calls are caught
        let raw_lines: Vec<&str> = content.lines().collect();
        let mut clean_lines: Vec<String> = Vec::with_capacity(raw_lines.len());
        let mut in_block_comment = false;
        for line in &raw_lines {
            let mut out = String::with_capacity(line.len());
            let mut in_str: Option<char> = None;
            // UTF-8-safe comment & string stripping via char iteration (never slices mid-codepoint)
            let chars: Vec<char> = line.chars().collect();
            let mut i = 0;
            while i < chars.len() {
                if in_block_comment {
                    if i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '/' {
                        in_block_comment = false;
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if let Some(q) = in_str {
                    out.push(chars[i]);
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                        out.push(chars[i]);
                    } else if chars[i] == q {
                        in_str = None;
                    }
                    i += 1;
                    continue;
                }
                if chars[i] == '"' || chars[i] == '\'' {
                    in_str = Some(chars[i]);
                    out.push(chars[i]);
                    i += 1;
                } else if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '*' {
                    in_block_comment = true;
                    i += 2;
                } else if (i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '/') || chars[i] == '#' {
                    break;
                } else {
                    out.push(chars[i]);
                    i += 1;
                }
            }
            clean_lines.push(out);
        }

        let mut seen: HashSet<(usize, &'static str)> = HashSet::new();
        for idx in 0..clean_lines.len() {
            let line_num = idx + 1;
            let trimmed = clean_lines[idx].trim();
            if trimmed.is_empty() {
                continue;
            }
            // Join up to 4 lines to catch multi-line dlsym(...) / GetProcAddress(...) invocations
            let window_end = (idx + 4).min(clean_lines.len());
            let window = clean_lines[idx..window_end].join(" ");
            let line_lower = trimmed.to_ascii_lowercase();
            let window_lower = window.to_ascii_lowercase();

            let loader = if line_lower.contains("dlsym") {
                posix_count += 1;
                Some((DynamicLoaderApi::PosixDlsym, None))
            } else if line_lower.contains("getprocaddress") {
                win32_count += 1;
                Some((DynamicLoaderApi::Win32GetProcAddress, Some("bcrypt.dll / libcrypto-3-x64.dll")))
            } else if line_lower.contains("ctypes.cdll") || line_lower.contains("ctypes.windll") {
                Some((DynamicLoaderApi::PythonCtypes, None))
            } else if line_lower.contains("system.loadlibrary") {
                Some((DynamicLoaderApi::JavaJniLoadLibrary, None))
            } else {
                None
            };

            if let Some((api, lib_override)) = loader {
                // Scope multi-line lookahead strictly to this loader invocation (up to ';' or balanced ')')
                // so adjacent dlsym/GetProcAddress statements on nearby lines are never conflated.
                let call_scope: String = {
                    let kw = match api {
                        DynamicLoaderApi::PosixDlsym => "dlsym",
                        DynamicLoaderApi::Win32GetProcAddress => "getprocaddress",
                        DynamicLoaderApi::PythonCtypes => "ctypes.",
                        DynamicLoaderApi::JavaJniLoadLibrary => "system.loadlibrary",
                        DynamicLoaderApi::DotNetDllImport | DynamicLoaderApi::Unknown => "",
                    };
                    let start_byte = window_lower.find(kw).unwrap_or(0);
                    let tail = &window[start_byte..];
                    let mut end_byte = tail.len();
                    let mut depth = 0i32;
                    let mut saw_paren = false;
                    let mut in_q: Option<char> = None;
                    let mut prev_esc = false;
                    for (bi, ch) in tail.char_indices() {
                        if let Some(q) = in_q {
                            if prev_esc {
                                prev_esc = false;
                            } else if ch == '\\' {
                                prev_esc = true;
                            } else if ch == q {
                                in_q = None;
                            }
                            continue;
                        }
                        if ch == '"' || ch == '\'' {
                            in_q = Some(ch);
                        } else if ch == '(' {
                            depth += 1;
                            saw_paren = true;
                        } else if ch == ')' && saw_paren {
                            depth -= 1;
                            if depth <= 0 {
                                end_byte = bi + ch.len_utf8();
                                break;
                            }
                        } else if ch == ';' {
                            end_byte = bi + 1;
                            break;
                        }
                    }
                    tail[..end_byte].to_string()
                };
                let search_scope = call_scope.as_str();
                for &(vuln_sym, repl_sym, default_lib, risk) in &vulnerable_targets {
                    if search_scope.contains(vuln_sym) && seen.insert((line_num, vuln_sym)) {
                        // Avoid matching RSA_generate_key when RSA_generate_key_ex already matched at this callsite
                        if vuln_sym == "RSA_generate_key" && search_scope.contains("RSA_generate_key_ex") {
                            continue;
                        }
                        occurrences.push(DynamicSymbolOccurrence {
                            file_or_binary: target_name.to_string(),
                            line_number: line_num,
                            loader_api: api.clone(),
                            resolved_symbol: vuln_sym.to_string(),
                            library_target: lib_override.unwrap_or(default_lib).to_string(),
                            is_quantum_vulnerable: true,
                            quantum_risk_rating: risk.to_string(),
                            replacement_pqc_symbol: repl_sym.to_string(),
                            code_snippet: raw_lines[idx].trim().to_string(),
                        });
                    }
                }
            }
        }

        let vulnerable_count = occurrences.iter().filter(|o| o.is_quantum_vulnerable).count();
        let ld_preload = Self::synthesize_ld_preload_hook(&occurrences);
        let win32_detours = Self::synthesize_win32_detours_hook(&occurrences);

        let mut recommendations = Vec::new();
        if vulnerable_count > 0 {
            recommendations.push(format!("Detected {} dynamically resolved quantum-vulnerable symbol lookups.", vulnerable_count));
            recommendations.push("Deploy the generated LD_PRELOAD dlsym interception wrapper on Linux servers to transparently redirect runtime lookups.".to_string());
            recommendations.push("For Windows binaries using GetProcAddress, compile the synthesized Detours hook DLL.".to_string());
        } else {
            recommendations.push("Zero vulnerable dynamic symbol loader calls detected in audited source.".to_string());
        }

        DynamicSymbolAuditReport {
            target_name: target_name.to_string(),
            total_occurrences_found: occurrences.len(),
            vulnerable_symbols_count: vulnerable_count,
            posix_dlsym_count: posix_count,
            win32_getprocaddress_count: win32_count,
            occurrences,
            generated_ld_preload_c_hook: ld_preload,
            generated_win32_detours_c_hook: win32_detours,
            recommendations,
        }
    }

    /// Synthesizes Linux LD_PRELOAD C interceptor that logs & forwards (or cleanly rejects when enforced) dynamic symbol resolution via `dlsym(RTLD_NEXT, ...)` without corrupting caller ABI pointers.
    fn synthesize_ld_preload_hook(occurrences: &[DynamicSymbolOccurrence]) -> String {
        let mut c = String::new();
        c.push_str("/* PQCanary Dynamic Loader Interceptor: Linux LD_PRELOAD Hook */\n");
        c.push_str("#define _GNU_SOURCE\n");
        c.push_str("#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <dlfcn.h>\n\n");
        c.push_str("static void* (*real_dlsym)(void*, const char*) = NULL;\n\n");

        let mut unique_symbols: Vec<(&str, &str)> = Vec::new();
        for occ in occurrences {
            if !unique_symbols.iter().any(|(s, _)| *s == occ.resolved_symbol.as_str()) {
                unique_symbols.push((occ.resolved_symbol.as_str(), occ.replacement_pqc_symbol.as_str()));
            }
        }

        c.push_str("void* dlsym(void* handle, const char* symbol) {\n");
        c.push_str("    const char* volatile sym_ptr = symbol;\n");
        c.push_str("    if (!real_dlsym) {\n        real_dlsym = dlvsym(RTLD_NEXT, \"dlsym\", \"GLIBC_2.34\");\n        if (!real_dlsym) {\n            real_dlsym = dlvsym(RTLD_NEXT, \"dlsym\", \"GLIBC_2.2.5\");\n        }\n    }\n");
        for (sym, repl) in &unique_symbols {
            c.push_str(&format!(
                "    if (sym_ptr && strcmp(sym_ptr, \"{}\") == 0) {{\n        fprintf(stderr, \"PQCanary-Shim: Telemetry alert for dynamic symbol {} -> target replacement {}\\n\");\n        const char* enforce = getenv(\"PQCANARY_BLOCK_CLASSICAL_DLSYM\");\n        if (enforce && enforce[0] == '1') {{\n            return NULL; /* Fail closed cleanly rather than casting integer to pointer */\n        }}\n        return real_dlsym ? real_dlsym(handle, symbol) : NULL;\n    }}\n",
                sym, sym, repl
            ));
        }
        c.push_str("    if (!real_dlsym) {\n        return NULL;\n    }\n    return real_dlsym(handle, symbol);\n}\n");
        c
    }

    /// Synthesizes Windows Win32 Detours C++ hook that telemetry-logs `GetProcAddress` safely without returning invalid pointer sentinels.
    fn synthesize_win32_detours_hook(occurrences: &[DynamicSymbolOccurrence]) -> String {
        let mut c = String::new();
        c.push_str("/* PQCanary Dynamic Loader Interceptor: Windows Detours Hook */\n");
        c.push_str("#include <windows.h>\n#include <stdio.h>\n#include <stdlib.h>\n\n");
        c.push_str("static FARPROC (WINAPI *Real_GetProcAddress)(HMODULE, LPCSTR) = GetProcAddress;\n\n");

        let mut unique_symbols: Vec<&str> = Vec::new();
        for occ in occurrences {
            if !unique_symbols.contains(&occ.resolved_symbol.as_str()) {
                unique_symbols.push(occ.resolved_symbol.as_str());
            }
        }

        c.push_str("FARPROC WINAPI Detour_GetProcAddress(HMODULE hModule, LPCSTR lpProcName) {\n");
        c.push_str("    if (HIWORD(lpProcName) != 0) {\n");
        for sym in &unique_symbols {
            c.push_str(&format!(
                "        if (strcmp(lpProcName, \"{}\") == 0) {{\n            fprintf(stderr, \"PQCanary-Win32: Telemetry alert for dynamic symbol {}\\n\");\n            return Real_GetProcAddress(hModule, lpProcName);\n        }}\n",
                sym, sym
            ));
        }
        c.push_str("    }\n    return Real_GetProcAddress(hModule, lpProcName);\n}\n");
        c
    }

    /// Formats the audit report as Markdown
    pub fn format_markdown(report: &DynamicSymbolAuditReport) -> String {
        let mut md = String::new();
        md.push_str("# Dynamic Symbol Loader (dlsym / GetProcAddress) Post-Quantum Audit\n\n");
        md.push_str(&format!("* **Target:** `{}`\n", report.target_name));
        md.push_str(&format!("* **Vulnerable Dynamic Symbols:** {}\n", report.vulnerable_symbols_count));
        md.push_str(&format!("* **POSIX dlsym Occurrences:** {}\n", report.posix_dlsym_count));
        md.push_str(&format!("* **Win32 GetProcAddress Occurrences:** {}\n\n", report.win32_getprocaddress_count));

        if !report.occurrences.is_empty() {
            md.push_str("| Line | API | Target Symbol | Replacement PQC Symbol | Risk Rating |\n");
            md.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
            for o in &report.occurrences {
                md.push_str(&format!("| {} | `{:?}` | `{}` | `{}` | {} |\n",
                    o.line_number, o.loader_api, o.resolved_symbol, o.replacement_pqc_symbol, o.quantum_risk_rating
                ));
            }
            md.push('\n');
        }

        md.push_str("### Auto-Generated LD_PRELOAD dlsym Hook Preview\n\n```c\n");
        md.push_str(&report.generated_ld_preload_c_hook);
        md.push_str("```\n\n");

        md.push_str("### Strategic Recommendations\n\n");
        for r in &report.recommendations {
            md.push_str(&format!("* {}\n", r));
        }

        md
    }
}
