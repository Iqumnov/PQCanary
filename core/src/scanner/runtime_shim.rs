//! Dynamic Runtime Cryptographic Interceptor & Shim Generator
//!
//! Solves the enterprise black-box legacy dilemma where source code is unavailable
//! and binaries are stripped. Generates lightweight C shims (LD_PRELOAD on Linux
//! and Microsoft Detours on Windows) to dynamically intercept OpenSSL / Win32 CryptoAPI
//! calls, log live key generation, and optionally force hybrid PQC negotiation on the fly.

use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ShimInterceptionMode {
    AuditAndLogOnly,
    ActiveEnforcementAndPqcUpgrade,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeShimConfig {
    pub mode: ShimInterceptionMode,
    pub log_output_path: String,
    pub force_hybrid_group: String, // e.g. "X25519MLKEM768"
    pub emit_udp_telemetry: bool,
    pub udp_collector_endpoint: String, // e.g. "127.0.0.1:9099"
}

impl Default for RuntimeShimConfig {
    fn default() -> Self {
        Self {
            mode: ShimInterceptionMode::AuditAndLogOnly,
            log_output_path: "/var/log/pqcanary_runtime.log".to_string(),
            force_hybrid_group: "X25519MLKEM768:X25519".to_string(),
            emit_udp_telemetry: true,
            udp_collector_endpoint: "127.0.0.1:9099".to_string(),
        }
    }
}

pub struct RuntimeShimGenerator;

impl RuntimeShimGenerator {
    fn escape_c_string(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\0' => {}
                c => out.push(c),
            }
        }
        out
    }

    /// Generates pure, standards-compliant C source code for an LD_PRELOAD dynamic interceptor
    pub fn generate_linux_c_shim(config: &RuntimeShimConfig) -> String {
        let safe_log_path = Self::escape_c_string(&config.log_output_path);
        let safe_groups = Self::escape_c_string(&config.force_hybrid_group);
        let (udp_ip_str, udp_port) = if config.emit_udp_telemetry {
            config
                .udp_collector_endpoint
                .rsplit_once(':')
                .and_then(|(h, p)| {
                    let ip_ok = h.parse::<std::net::Ipv4Addr>().ok().map(|ip| ip.to_string())?;
                    let port_ok = p.parse::<u16>().ok().filter(|&v| v > 0)?;
                    Some((ip_ok, port_ok))
                })
                .unwrap_or_else(|| ("127.0.0.1".to_string(), 0))
        } else {
            ("127.0.0.1".to_string(), 0)
        };
        let is_enforce = config.mode == ShimInterceptionMode::ActiveEnforcementAndPqcUpgrade;
        let (enforce_code, enforce_ciphersuites_code, enforce_groups_code) = if is_enforce {
            (
                format!(
r#"    // ENFORCEMENT: Override groups to force Hybrid Post-Quantum negotiation
    const char *pqc_curves = "{}";
    if (!pqcanary_is_secure && ctx) {{
        int (*fn_groups)(void *, const char *) = resolve_SSL_CTX_set1_groups_list();
        long (*fn_ctrl)(void *, int, long, void *) = resolve_SSL_CTX_ctrl();
        int ok = fn_groups ? fn_groups(ctx, pqc_curves)
                 : (fn_ctrl ? (int)fn_ctrl(ctx, 92 /* SSL_CTRL_SET_GROUPS_LIST */, 0, (void *)pqc_curves) : 0);
        if (ok > 0) {{
            pqcanary_log("ENFORCE: Forced PQC groups: %s\n", pqc_curves);
        }}
    }}"#,
                    safe_groups
                ),
                r#"    // ENFORCEMENT: Enforce modern TLS 1.3 AEAD suites including AES-256-GCM-SHA384
    const char *tls13_suites = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";
    if (!pqcanary_is_secure && ctx) {
        int (*fn_cs)(void *, const char *) = resolve_SSL_CTX_set_ciphersuites();
        if (fn_cs) {
            pqcanary_log("ENFORCE: Enforcing TLS 1.3 suites '%s' over '%s'\n", tls13_suites, str ? str : "(null)");
            return fn_cs(ctx, tls13_suites);
        }
    }"#.to_string(),
                format!(
r#"    // ENFORCEMENT: Reject downgrade to classical curves by overriding with PQC hybrid group list
    const char *pqc_curves = "{}";
    if (!pqcanary_is_secure && ctx) {{
        int (*fn_groups)(void *, const char *) = resolve_SSL_CTX_set1_groups_list();
        long (*fn_ctrl)(void *, int, long, void *) = resolve_SSL_CTX_ctrl();
        pqcanary_log("ENFORCE: Overriding groups '%s' with PQC hybrid suite '%s'\n", list ? list : "(null)", pqc_curves);
        if (fn_groups) {{
            return fn_groups(ctx, pqc_curves);
        }}
        if (fn_ctrl) {{
            return (int)fn_ctrl(ctx, 92 /* SSL_CTRL_SET_GROUPS_LIST */, 0, (void *)pqc_curves);
        }}
        return 0;
    }}"#,
                    safe_groups
                ),
            )
        } else {
            (
                "    // Audit only mode: pass through without tampering".to_string(),
                "    // Audit only mode: pass through TLS 1.3 suites without tampering".to_string(),
                "    // Audit only mode: pass through caller group list".to_string(),
            )
        };

        format!(
r#"/*
 * PQCanary Dynamic Runtime Cryptographic Interceptor Shim (libpqcanary_shim.c)
 * Intercepts OpenSSL dynamic library calls at runtime via LD_PRELOAD.
 * For the full multi-symbol JSONL telemetry agent (OpenSSL 3.x EVP/SSL_ctrl + TLS 1.3),
 * see agents/native-preload/pqcanary_preload.c.
 *
 * Compilation:
 *   gcc -O2 -shared -fPIC -o libpqcanary_shim.so libpqcanary_shim.c -ldl
 *
 * Execution:
 *   LD_PRELOAD=/path/to/libpqcanary_shim.so ./legacy_application
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <time.h>
#include <unistd.h>
#include <sys/auxv.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static FILE *log_file = NULL;
static volatile int log_lock = 0;
static int pqcanary_is_secure = 0;

// Function pointers to original symbols (atomic lazy-resolved, matching OpenSSL C ABI)
static int (*orig_SSL_CTX_set_cipher_list)(void *ctx, const char *str) = NULL;
static int (*orig_SSL_CTX_set_ciphersuites)(void *ctx, const char *str) = NULL;
static int (*orig_SSL_CTX_set1_groups_list)(void *ctx, const char *list) = NULL;
static long (*orig_SSL_CTX_ctrl)(void *ctx, int cmd, long larg, void *parg) = NULL;
static int (*orig_RSA_generate_key_ex)(void *rsa, int bits, void *e, void *cb) = NULL;

static int (*resolve_SSL_CTX_set_cipher_list(void))(void *, const char *) {{
    int (*fn)(void *, const char *) = __atomic_load_n(&orig_SSL_CTX_set_cipher_list, __ATOMIC_ACQUIRE);
    if (!fn) {{
        int saved = errno;
        void *sym = dlsym(RTLD_NEXT, "SSL_CTX_set_cipher_list");
        memcpy(&fn, &sym, sizeof(fn));
        __atomic_store_n(&orig_SSL_CTX_set_cipher_list, fn, __ATOMIC_RELEASE);
        errno = saved;
    }}
    return fn;
}}

static int (*resolve_SSL_CTX_set_ciphersuites(void))(void *, const char *) {{
    int (*fn)(void *, const char *) = __atomic_load_n(&orig_SSL_CTX_set_ciphersuites, __ATOMIC_ACQUIRE);
    if (!fn) {{
        int saved = errno;
        void *sym = dlsym(RTLD_NEXT, "SSL_CTX_set_ciphersuites");
        memcpy(&fn, &sym, sizeof(fn));
        __atomic_store_n(&orig_SSL_CTX_set_ciphersuites, fn, __ATOMIC_RELEASE);
        errno = saved;
    }}
    return fn;
}}

static int (*resolve_SSL_CTX_set1_groups_list(void))(void *, const char *) {{
    int (*fn)(void *, const char *) = __atomic_load_n(&orig_SSL_CTX_set1_groups_list, __ATOMIC_ACQUIRE);
    if (!fn) {{
        int saved = errno;
        void *sym = dlsym(RTLD_NEXT, "SSL_CTX_set1_groups_list");
        memcpy(&fn, &sym, sizeof(fn));
        __atomic_store_n(&orig_SSL_CTX_set1_groups_list, fn, __ATOMIC_RELEASE);
        errno = saved;
    }}
    return fn;
}}

static long (*resolve_SSL_CTX_ctrl(void))(void *, int, long, void *) {{
    long (*fn)(void *, int, long, void *) = __atomic_load_n(&orig_SSL_CTX_ctrl, __ATOMIC_ACQUIRE);
    if (!fn) {{
        int saved = errno;
        void *sym = dlsym(RTLD_NEXT, "SSL_CTX_ctrl");
        memcpy(&fn, &sym, sizeof(fn));
        __atomic_store_n(&orig_SSL_CTX_ctrl, fn, __ATOMIC_RELEASE);
        errno = saved;
    }}
    return fn;
}}

static int (*resolve_RSA_generate_key_ex(void))(void *, int, void *, void *) {{
    int (*fn)(void *, int, void *, void *) = __atomic_load_n(&orig_RSA_generate_key_ex, __ATOMIC_ACQUIRE);
    if (!fn) {{
        int saved = errno;
        void *sym = dlsym(RTLD_NEXT, "RSA_generate_key_ex");
        memcpy(&fn, &sym, sizeof(fn));
        __atomic_store_n(&orig_RSA_generate_key_ex, fn, __ATOMIC_RELEASE);
        errno = saved;
    }}
    return fn;
}}

static void pqcanary_emit_udp(const char *msg) {{
#if {} > 0
    if (pqcanary_is_secure) return;
    int saved = errno;
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock >= 0) {{
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons((unsigned short){});
        if (inet_pton(AF_INET, "{}", &dst.sin_addr) == 1) {{
            (void)sendto(sock, msg, strlen(msg), MSG_DONTWAIT, (const struct sockaddr *)&dst, sizeof(dst));
        }}
        close(sock);
    }}
    errno = saved;
#else
    (void)msg;
#endif
}}

static void pqcanary_log(const char *format, ...) {{
    if (pqcanary_is_secure) return;
    int saved = errno;
    char buffer[1024];
    char line_out[1152];
    va_list args;
    va_start(args, format);
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);

    time_t now = time(NULL);
    struct tm tm_buf;
    char t_buf[64];
    if (localtime_r(&now, &tm_buf)) {{
        strftime(t_buf, sizeof(t_buf), "%Y-%m-%d %H:%M:%S", &tm_buf);
    }} else {{
        snprintf(t_buf, sizeof(t_buf), "1970-01-01 00:00:00");
    }}
    snprintf(line_out, sizeof(line_out), "[%s] [PID:%d] %s", t_buf, (int)getpid(), buffer);

    while (__sync_lock_test_and_set(&log_lock, 1)) {{}}
    if (!log_file) {{
        int fd = open("{}", O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {{
            log_file = fdopen(fd, "a");
            if (!log_file) close(fd);
        }}
    }}
    if (log_file) {{
        fputs(line_out, log_file);
        fflush(log_file);
    }}
    __sync_lock_release(&log_lock);

    pqcanary_emit_udp(line_out);
    errno = saved;
}}

__attribute__((constructor))
void pqcanary_init(void) {{
    pqcanary_is_secure = (getauxval(AT_SECURE) != 0) || (geteuid() != getuid()) || (getegid() != getgid());
    (void)resolve_SSL_CTX_set_cipher_list();
    (void)resolve_SSL_CTX_set_ciphersuites();
    (void)resolve_SSL_CTX_set1_groups_list();
    (void)resolve_SSL_CTX_ctrl();
    (void)resolve_RSA_generate_key_ex();

    pqcanary_log("INIT: PQCanary Runtime Interceptor attached successfully.\n");
}}

// Intercept SSL_CTX_set_cipher_list (TLS <= 1.2)
int SSL_CTX_set_cipher_list(void *ctx, const char *str) {{
    pqcanary_log("INTERCEPT: SSL_CTX_set_cipher_list called: '%s'\n", str ? str : "(null)");
{}
    int (*fn)(void *, const char *) = resolve_SSL_CTX_set_cipher_list();
    if (fn) {{
        return fn(ctx, str);
    }}
    return 0;
}}

// Intercept SSL_CTX_set_ciphersuites (TLS 1.3)
int SSL_CTX_set_ciphersuites(void *ctx, const char *str) {{
    pqcanary_log("INTERCEPT: SSL_CTX_set_ciphersuites called: '%s'\n", str ? str : "(null)");
{}
    int (*fn)(void *, const char *) = resolve_SSL_CTX_set_ciphersuites();
    if (fn) {{
        return fn(ctx, str);
    }}
    return 0;
}}

// Intercept SSL_CTX_set1_groups_list (Curve selection)
int SSL_CTX_set1_groups_list(void *ctx, const char *list) {{
    pqcanary_log("INTERCEPT: SSL_CTX_set1_groups_list called: '%s'\n", list ? list : "(null)");
{}
    int (*fn)(void *, const char *) = resolve_SSL_CTX_set1_groups_list();
    if (fn) {{
        return fn(ctx, list);
    }}
    long (*fn_ctrl)(void *, int, long, void *) = resolve_SSL_CTX_ctrl();
    if (fn_ctrl) {{
        return (int)fn_ctrl(ctx, 92 /* SSL_CTRL_SET_GROUPS_LIST */, 0, (void *)list);
    }}
    return 0;
}}

// Intercept legacy RSA key generation (OpenSSL returns 1 on success, 0 on error)
int RSA_generate_key_ex(void *rsa, int bits, void *e, void *cb) {{
    pqcanary_log("CRITICAL_ALERT: RSA_generate_key_ex invoked with %d bits (Vulnerable to Shor's Algorithm)!\n", bits);
    int (*fn)(void *, int, void *, void *) = resolve_RSA_generate_key_ex();
    if (fn) {{
        return fn(rsa, bits, e, cb);
    }}
    return 0;
}}
"#,
            udp_port, udp_port, udp_ip_str, safe_log_path, enforce_code, enforce_ciphersuites_code, enforce_groups_code
        )
    }

    /// Generates a Microsoft Detours C++ runtime interception hook for Win32 BCrypt.
    /// For zero-dependency PE64 IAT hooking (CNG + CryptoAPI + Schannel, MinGW/MSVC),
    /// see `agents/windows-agent/pqcanary_win_agent.c`.
    pub fn generate_windows_detour_cpp(config: &RuntimeShimConfig) -> String {
        let safe_log_path = Self::escape_c_string(&config.log_output_path);
        format!(
r#"// PQCanary Microsoft Detours Runtime Cryptographic Hook (pqcanary_detour.cpp)
// Intercepts Win32 BCrypt and CAPI key generation calls in legacy Windows binaries.

#include <windows.h>
#include <detours.h>
#include <bcrypt.h>
#include <stdio.h>

#pragma comment(lib, "detours.lib")
#pragma comment(lib, "bcrypt.lib")

static NTSTATUS (WINAPI *Orig_BCryptGenerateKeyPair)(
    BCRYPT_ALG_HANDLE hAlgorithm,
    BCRYPT_KEY_HANDLE *phKey,
    ULONG             dwLength,
    ULONG             dwFlags
) = BCryptGenerateKeyPair;

NTSTATUS WINAPI Hook_BCryptGenerateKeyPair(
    BCRYPT_ALG_HANDLE hAlgorithm,
    BCRYPT_KEY_HANDLE *phKey,
    ULONG             dwLength,
    ULONG             dwFlags
) {{
    FILE *f = fopen("{}", "a");
    if (f) {{
        fprintf(f, "WIN32_INTERCEPT: BCryptGenerateKeyPair requested key length: %lu bits\n", dwLength);
        fclose(f);
    }}
    return Orig_BCryptGenerateKeyPair(hAlgorithm, phKey, dwLength, dwFlags);
}}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD dwReason, LPVOID reserved) {{
    if (DetourIsHelperProcess()) return TRUE;

    if (dwReason == DLL_PROCESS_ATTACH) {{
        DetourRestoreAfterWith();
        DetourTransactionBegin();
        DetourUpdateThread(GetCurrentThread());
        DetourAttach(&(PVOID&)Orig_BCryptGenerateKeyPair, Hook_BCryptGenerateKeyPair);
        DetourTransactionCommit();
    }} else if (dwReason == DLL_PROCESS_DETACH) {{
        DetourTransactionBegin();
        DetourUpdateThread(GetCurrentThread());
        DetourDetach(&(PVOID&)Orig_BCryptGenerateKeyPair, Hook_BCryptGenerateKeyPair);
        DetourTransactionCommit();
    }}
    return TRUE;
}}
"#,
            safe_log_path
        )
    }

    pub fn format_markdown(config: &RuntimeShimConfig) -> String {
        let mut out = String::new();
        out.push_str("# Dynamic Runtime Cryptographic Interceptor (LD_PRELOAD / Detours)\n\n");
        out.push_str(&format!("* **Interception Mode:** {:?}\n", config.mode));
        out.push_str(&format!("* **Target Telemetry Log:** `{}`\n", config.log_output_path));
        out.push_str(&format!("* **Enforced Hybrid Group:** `{}`\n\n", config.force_hybrid_group));
        out.push_str("### How to Deploy for Closed-Source Legacy Binaries\n\n");
        out.push_str("#### Linux Deploy:\n```bash\n# 1. Compile shim shared object\ngcc -O2 -shared -fPIC -o libpqcanary_shim.so libpqcanary_shim.c -ldl\n\n# 2. Preload into closed-source binary\nLD_PRELOAD=/usr/local/lib/libpqcanary_shim.so /opt/banking-monolith/bin/server\n```\n\n");
        out.push_str("#### Windows Deploy:\n```powershell\n# Launch target binary with Microsoft Detours helper\nwithdll.exe /d:pqcanary_detour.dll TargetApp.exe\n```\n");
        out
    }
}
