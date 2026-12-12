/*
 * PQCanary Native LD_PRELOAD Cryptographic Telemetry & PQC Enforcement Agent
 *
 * Zero-header-dependency POSIX C shared library that intercepts live OpenSSL 3.x / 1.1
 * cryptographic API calls via dlsym(RTLD_NEXT, ...) and emits structured JSONL telemetry
 * compatible with `pqcanary telemetry-ingest` and `POST /runtime/ingest`.
 *
 * Security & Concurrency Hardening:
 *   - Uses secure_getenv() / AT_SECURE in __attribute__((constructor)) so setuid/setgid
 *     binaries NEVER honor untrusted PQCANARY_TRACE_FILE or PQCANARY_ENFORCE_GROUPS.
 *   - Opens trace files with O_NOFOLLOW | O_CLOEXEC | 0600.
 *   - Resolves RTLD_NEXT function pointers with atomic load/store (zero C11 data race,
 *     zero strict-aliasing UB) while preserving caller errno.
 *   - Hooks BOTH SSL_CTX_ctrl and SSL_ctrl (plus SSL_set_cipher_list / SSL_set_ciphersuites)
 *     so OpenSSL 1.1/3.x macro-expanded per-connection group settings are captured.
 *   - Reports mode="enforce" ONLY when OpenSSL accepts the override (res > 0).
 *
 * Build:
 *   cc -shared -fPIC -O2 -Wall -Wextra -Werror pqcanary_preload.c -ldl -o libpqcanary_preload.so
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/auxv.h>
#endif

/* OpenSSL SSL_CTX_ctrl / SSL_ctrl command code for SSL_CTRL_SET_GROUPS_LIST */
#define PQCANARY_SSL_CTRL_SET_GROUPS_LIST 92

static __thread int pqcanary_in_hook = 0;

/* Cached once in constructor (thread-safe; empty in setuid/AT_SECURE processes) */
static char g_trace_file[512];
static char g_enforce_groups[512];
static int  g_config_initialized = 0;

static const char *pqcanary_safe_getenv(const char *name) {
#ifdef __linux__
    if (getauxval(AT_SECURE) != 0) {
        return NULL;
    }
#endif
    if (geteuid() != getuid() || getegid() != getgid()) {
        return NULL;
    }
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 17))
    return secure_getenv(name);
#else
    return getenv(name);
#endif
}

__attribute__((constructor))
static void pqcanary_init_config(void) {
    int saved = errno;
    g_trace_file[0] = '\0';
    g_enforce_groups[0] = '\0';
    const char *tf = pqcanary_safe_getenv("PQCANARY_TRACE_FILE");
    if (tf && tf[0] != '\0') {
        snprintf(g_trace_file, sizeof(g_trace_file), "%s", tf);
    }
    const char *eg = pqcanary_safe_getenv("PQCANARY_ENFORCE_GROUPS");
    if (eg && eg[0] != '\0') {
        snprintf(g_enforce_groups, sizeof(g_enforce_groups), "%s", eg);
    }
    __atomic_store_n(&g_config_initialized, 1, __ATOMIC_RELEASE);
    errno = saved;
}

static void *pqcanary_resolve_next(void **slot, const char *symbol) {
    void *fn = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (!fn) {
        int saved = errno;
        fn = dlsym(RTLD_NEXT, symbol);
        errno = saved;
        if (fn) {
            __atomic_store_n(slot, fn, __ATOMIC_RELEASE);
        }
    }
    return fn;
}

static uint64_t pqcanary_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
}

static void pqcanary_read_comm(char *buf, size_t cap) {
    if (cap == 0) return;
    buf[0] = '\0';
    int fd = open("/proc/self/comm", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(buf, cap, "unknown");
        return;
    }
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) {
        snprintf(buf, cap, "unknown");
        return;
    }
    buf[n] = '\0';
    for (ssize_t i = 0; i < n; i++) {
        if (buf[i] == '\n' || buf[i] == '\r') {
            buf[i] = '\0';
            break;
        }
    }
}

/* Always emits valid ASCII/UTF-8 JSON by escaping control bytes and non-ASCII bytes as \u00XX */
static size_t pqcanary_json_escape(char *dst, size_t dst_cap, const char *src) {
    size_t out = 0;
    if (!src) src = "";
    for (size_t i = 0; src[i] != '\0' && out + 7 < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[out++] = '\\';
            dst[out++] = (char)c;
        } else if (c == '\n') {
            dst[out++] = '\\'; dst[out++] = 'n';
        } else if (c == '\r') {
            dst[out++] = '\\'; dst[out++] = 'r';
        } else if (c == '\t') {
            dst[out++] = '\\'; dst[out++] = 't';
        } else if (c < 0x20 || c >= 0x7F) {
            int w = snprintf(dst + out, dst_cap - out, "\\u%04x", (unsigned int)c);
            if (w > 0) out += (size_t)w;
        } else {
            dst[out++] = (char)c;
        }
    }
    if (dst_cap > 0) dst[out < dst_cap ? out : dst_cap - 1] = '\0';
    return out;
}

static void pqcanary_emit_event(
    const char *api,
    const char *algorithm,
    const char *provider,
    const char *mode,
    const char *enforced_override
) {
    int saved_errno = errno;
    if (!__atomic_load_n(&g_config_initialized, __ATOMIC_ACQUIRE)) {
        pqcanary_init_config();
    }

    char comm_raw[128];
    char comm_esc[256];
    char api_esc[128];
    char alg_esc[512];
    char prov_esc[256];
    char mode_esc[64];
    char ovr_esc[512];
    char line[2048];

    pqcanary_read_comm(comm_raw, sizeof(comm_raw));
    pqcanary_json_escape(comm_esc, sizeof(comm_esc), comm_raw);
    pqcanary_json_escape(api_esc, sizeof(api_esc), api ? api : "unknown");
    pqcanary_json_escape(alg_esc, sizeof(alg_esc), algorithm ? algorithm : "unknown");
    pqcanary_json_escape(prov_esc, sizeof(prov_esc), provider ? provider : "openssl");
    pqcanary_json_escape(mode_esc, sizeof(mode_esc), mode ? mode : "observe");

    int len;
    if (enforced_override && enforced_override[0] != '\0') {
        pqcanary_json_escape(ovr_esc, sizeof(ovr_esc), enforced_override);
        len = snprintf(
            line, sizeof(line),
            "{\"ts_unix_ms\":%llu,\"pid\":%ld,\"comm\":\"%s\",\"agent\":\"native-preload\","
            "\"api\":\"%s\",\"algorithm\":\"%s\",\"provider\":\"%s\",\"mode\":\"%s\","
            "\"enforced_override\":\"%s\"}\n",
            (unsigned long long)pqcanary_now_ms(),
            (long)getpid(),
            comm_esc, api_esc, alg_esc, prov_esc, mode_esc, ovr_esc
        );
    } else {
        len = snprintf(
            line, sizeof(line),
            "{\"ts_unix_ms\":%llu,\"pid\":%ld,\"comm\":\"%s\",\"agent\":\"native-preload\","
            "\"api\":\"%s\",\"algorithm\":\"%s\",\"provider\":\"%s\",\"mode\":\"%s\","
            "\"enforced_override\":null}\n",
            (unsigned long long)pqcanary_now_ms(),
            (long)getpid(),
            comm_esc, api_esc, alg_esc, prov_esc, mode_esc
        );
    }

    if (len > 0) {
        size_t write_len = (size_t)len < sizeof(line) ? (size_t)len : sizeof(line) - 1;
        if (g_trace_file[0] != '\0') {
            int fd = open(g_trace_file, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
            if (fd >= 0) {
                ssize_t ignored = write(fd, line, write_len);
                (void)ignored;
                close(fd);
            }
        } else {
            ssize_t ignored = write(STDERR_FILENO, line, write_len);
            (void)ignored;
        }
    }

    errno = saved_errno;
}

static const char *pqcanary_enforce_override(void) {
    if (!__atomic_load_n(&g_config_initialized, __ATOMIC_ACQUIRE)) {
        pqcanary_init_config();
    }
    return g_enforce_groups[0] != '\0' ? g_enforce_groups : NULL;
}

/* ─── OpenSSL 3.x Provider Fetch & Legacy Digest/Cipher Hooks ─────────────── */

#define PQCANARY_DEF_FETCH_HOOK(SYM) \
void *SYM(void *ctx, const char *algorithm, const char *properties) { \
    static void *real_slot = NULL; \
    union { void *p; void *(*f)(void *, const char *, const char *); } u; \
    u.p = pqcanary_resolve_next(&real_slot, #SYM); \
    if (!u.f) return NULL; \
    int nested = pqcanary_in_hook; \
    pqcanary_in_hook = 1; \
    void *res = u.f(ctx, algorithm, properties); \
    if (!nested && res != NULL && algorithm) { \
        pqcanary_emit_event(#SYM, algorithm, properties ? properties : "openssl-default", "observe", NULL); \
    } \
    pqcanary_in_hook = nested; \
    return res; \
}

PQCANARY_DEF_FETCH_HOOK(EVP_MD_fetch)
PQCANARY_DEF_FETCH_HOOK(EVP_CIPHER_fetch)
PQCANARY_DEF_FETCH_HOOK(EVP_PKEY_CTX_new_from_name)
PQCANARY_DEF_FETCH_HOOK(EVP_SIGNATURE_fetch)
PQCANARY_DEF_FETCH_HOOK(EVP_KEM_fetch)
PQCANARY_DEF_FETCH_HOOK(EVP_KEYMGMT_fetch)
PQCANARY_DEF_FETCH_HOOK(EVP_MAC_fetch)
PQCANARY_DEF_FETCH_HOOK(EVP_KDF_fetch)

const void *EVP_get_digestbyname(const char *name) {
    static void *real_slot = NULL;
    union { void *p; const void *(*f)(const char *); } u;
    u.p = pqcanary_resolve_next(&real_slot, "EVP_get_digestbyname");
    if (!u.f) return NULL;
    int nested = pqcanary_in_hook;
    pqcanary_in_hook = 1;
    const void *res = u.f(name);
    if (!nested && res != NULL && name) {
        pqcanary_emit_event("EVP_get_digestbyname", name, "openssl-legacy", "observe", NULL);
    }
    pqcanary_in_hook = nested;
    return res;
}

const void *EVP_get_cipherbyname(const char *name) {
    static void *real_slot = NULL;
    union { void *p; const void *(*f)(const char *); } u;
    u.p = pqcanary_resolve_next(&real_slot, "EVP_get_cipherbyname");
    if (!u.f) return NULL;
    int nested = pqcanary_in_hook;
    pqcanary_in_hook = 1;
    const void *res = u.f(name);
    if (!nested && res != NULL && name) {
        pqcanary_emit_event("EVP_get_cipherbyname", name, "openssl-legacy", "observe", NULL);
    }
    pqcanary_in_hook = nested;
    return res;
}

/* ─── TLS Group & Cipher Suite Hooks + Verified Active PQC Enforcement ────── */

long SSL_CTX_ctrl(void *ctx, int cmd, long larg, void *parg) {
    static void *real_slot = NULL;
    union { void *p; long (*f)(void *, int, long, void *); } u;
    u.p = pqcanary_resolve_next(&real_slot, "SSL_CTX_ctrl");
    if (!u.f) return 0;

    int nested = pqcanary_in_hook;
    pqcanary_in_hook = 1;

    if (cmd == PQCANARY_SSL_CTRL_SET_GROUPS_LIST && parg != NULL) {
        const char *orig_list = (const char *)parg;
        const char *override_groups = pqcanary_enforce_override();
        void *effective_parg = override_groups ? (void *)override_groups : parg;
        long res = u.f(ctx, cmd, larg, effective_parg);
        if (!nested) {
            if (override_groups && res > 0) {
                pqcanary_emit_event("SSL_CTX_ctrl(SET_GROUPS_LIST)", orig_list, "libssl", "enforce", override_groups);
            } else if (override_groups) {
                pqcanary_emit_event("SSL_CTX_ctrl(SET_GROUPS_LIST)", orig_list, "libssl", "enforce-failed", NULL);
            } else {
                pqcanary_emit_event("SSL_CTX_ctrl(SET_GROUPS_LIST)", orig_list, "libssl", "observe", NULL);
            }
        }
        pqcanary_in_hook = nested;
        return res;
    }

    long res = u.f(ctx, cmd, larg, parg);
    pqcanary_in_hook = nested;
    return res;
}

long SSL_ctrl(void *ssl, int cmd, long larg, void *parg) {
    static void *real_slot = NULL;
    union { void *p; long (*f)(void *, int, long, void *); } u;
    u.p = pqcanary_resolve_next(&real_slot, "SSL_ctrl");
    if (!u.f) return 0;

    int nested = pqcanary_in_hook;
    pqcanary_in_hook = 1;

    if (cmd == PQCANARY_SSL_CTRL_SET_GROUPS_LIST && parg != NULL) {
        const char *orig_list = (const char *)parg;
        const char *override_groups = pqcanary_enforce_override();
        void *effective_parg = override_groups ? (void *)override_groups : parg;
        long res = u.f(ssl, cmd, larg, effective_parg);
        if (!nested) {
            if (override_groups && res > 0) {
                pqcanary_emit_event("SSL_ctrl(SET_GROUPS_LIST)", orig_list, "libssl", "enforce", override_groups);
            } else if (override_groups) {
                pqcanary_emit_event("SSL_ctrl(SET_GROUPS_LIST)", orig_list, "libssl", "enforce-failed", NULL);
            } else {
                pqcanary_emit_event("SSL_ctrl(SET_GROUPS_LIST)", orig_list, "libssl", "observe", NULL);
            }
        }
        pqcanary_in_hook = nested;
        return res;
    }

    long res = u.f(ssl, cmd, larg, parg);
    pqcanary_in_hook = nested;
    return res;
}

int SSL_CTX_set1_groups_list(void *ctx, const char *list) {
    static void *real_slot = NULL;
    union { void *p; int (*f)(void *, const char *); } u;
    u.p = pqcanary_resolve_next(&real_slot, "SSL_CTX_set1_groups_list");
    if (!u.f) {
        return (int)SSL_CTX_ctrl(ctx, PQCANARY_SSL_CTRL_SET_GROUPS_LIST, 0, (void *)list);
    }
    int nested = pqcanary_in_hook;
    pqcanary_in_hook = 1;
    const char *override_groups = pqcanary_enforce_override();
    const char *effective = override_groups ? override_groups : list;
    int res = u.f(ctx, effective);
    if (!nested && list) {
        if (override_groups && res > 0) {
            pqcanary_emit_event("SSL_CTX_set1_groups_list", list, "libssl", "enforce", override_groups);
        } else if (override_groups) {
            pqcanary_emit_event("SSL_CTX_set1_groups_list", list, "libssl", "enforce-failed", NULL);
        } else {
            pqcanary_emit_event("SSL_CTX_set1_groups_list", list, "libssl", "observe", NULL);
        }
    }
    pqcanary_in_hook = nested;
    return res;
}

int SSL_set1_groups_list(void *ssl, const char *list) {
    static void *real_slot = NULL;
    union { void *p; int (*f)(void *, const char *); } u;
    u.p = pqcanary_resolve_next(&real_slot, "SSL_set1_groups_list");
    if (!u.f) {
        return (int)SSL_ctrl(ssl, PQCANARY_SSL_CTRL_SET_GROUPS_LIST, 0, (void *)list);
    }
    int nested = pqcanary_in_hook;
    pqcanary_in_hook = 1;
    const char *override_groups = pqcanary_enforce_override();
    const char *effective = override_groups ? override_groups : list;
    int res = u.f(ssl, effective);
    if (!nested && list) {
        if (override_groups && res > 0) {
            pqcanary_emit_event("SSL_set1_groups_list", list, "libssl", "enforce", override_groups);
        } else if (override_groups) {
            pqcanary_emit_event("SSL_set1_groups_list", list, "libssl", "enforce-failed", NULL);
        } else {
            pqcanary_emit_event("SSL_set1_groups_list", list, "libssl", "observe", NULL);
        }
    }
    pqcanary_in_hook = nested;
    return res;
}

#define PQCANARY_DEF_SSL_STR_HOOK(SYM) \
int SYM(void *obj, const char *str) { \
    static void *real_slot = NULL; \
    union { void *p; int (*f)(void *, const char *); } u; \
    u.p = pqcanary_resolve_next(&real_slot, #SYM); \
    if (!u.f) return 0; \
    int nested = pqcanary_in_hook; \
    pqcanary_in_hook = 1; \
    int res = u.f(obj, str); \
    if (!nested && str) { \
        pqcanary_emit_event(#SYM, str, "libssl", "observe", NULL); \
    } \
    pqcanary_in_hook = nested; \
    return res; \
}

PQCANARY_DEF_SSL_STR_HOOK(SSL_CTX_set_cipher_list)
PQCANARY_DEF_SSL_STR_HOOK(SSL_set_cipher_list)
PQCANARY_DEF_SSL_STR_HOOK(SSL_CTX_set_ciphersuites)
PQCANARY_DEF_SSL_STR_HOOK(SSL_set_ciphersuites)

/* ─── Direct Legacy OpenSSL 1.1/3.x Hash, RSA Keygen & NID Hooks ──────────── */

int MD5_Init(void *ctx) {
    static void *real_slot = NULL;
    union { void *p; int (*f)(void *); } u;
    u.p = pqcanary_resolve_next(&real_slot, "MD5_Init");
    if (!u.f) return 0;
    int nested = pqcanary_in_hook;
    pqcanary_in_hook = 1;
    int res = u.f(ctx);
    if (!nested && res > 0) {
        pqcanary_emit_event("MD5_Init", "MD5", "libcrypto-legacy", "observe", NULL);
    }
    pqcanary_in_hook = nested;
    return res;
}

int SHA1_Init(void *ctx) {
    static void *real_slot = NULL;
    union { void *p; int (*f)(void *); } u;
    u.p = pqcanary_resolve_next(&real_slot, "SHA1_Init");
    if (!u.f) return 0;
    int nested = pqcanary_in_hook;
    pqcanary_in_hook = 1;
    int res = u.f(ctx);
    if (!nested && res > 0) {
        pqcanary_emit_event("SHA1_Init", "SHA-1", "libcrypto-legacy", "observe", NULL);
    }
    pqcanary_in_hook = nested;
    return res;
}

int RSA_generate_key_ex(void *rsa, int bits, void *e, void *cb) {
    static void *real_slot = NULL;
    union { void *p; int (*f)(void *, int, void *, void *); } u;
    u.p = pqcanary_resolve_next(&real_slot, "RSA_generate_key_ex");
    if (!u.f) return 0;
    int nested = pqcanary_in_hook;
    pqcanary_in_hook = 1;
    int res = u.f(rsa, bits, e, cb);
    if (!nested && res > 0) {
        char alg_buf[48];
        snprintf(alg_buf, sizeof(alg_buf), "RSA-%d", bits);
        pqcanary_emit_event("RSA_generate_key_ex", alg_buf, "libcrypto-legacy", "observe", NULL);
    }
    pqcanary_in_hook = nested;
    return res;
}

void *EVP_PKEY_CTX_new_id(int id, void *engine) {
    static void *real_slot = NULL;
    union { void *p; void *(*f)(int, void *); } u;
    u.p = pqcanary_resolve_next(&real_slot, "EVP_PKEY_CTX_new_id");
    if (!u.f) return NULL;
    int nested = pqcanary_in_hook;
    pqcanary_in_hook = 1;
    void *res = u.f(id, engine);
    if (!nested && res != NULL) {
        const char *alg = "EVP-PKEY-NID";
        switch (id) {
            case 6:    alg = "RSA"; break;
            case 912:  alg = "RSA-PSS"; break;
            case 28:   alg = "DH"; break;
            case 116:  alg = "DSA"; break;
            case 408:  alg = "EC"; break;
            case 1034: alg = "X25519"; break;
            case 1035: alg = "X448"; break;
            case 1087: alg = "Ed25519"; break;
            case 1088: alg = "Ed448"; break;
            default: break;
        }
        pqcanary_emit_event("EVP_PKEY_CTX_new_id", alg, "libcrypto", "observe", NULL);
    }
    pqcanary_in_hook = nested;
    return res;
}

void *EC_KEY_new_by_curve_name(int nid) {
    static void *real_slot = NULL;
    union { void *p; void *(*f)(int); } u;
    u.p = pqcanary_resolve_next(&real_slot, "EC_KEY_new_by_curve_name");
    if (!u.f) return NULL;
    int nested = pqcanary_in_hook;
    pqcanary_in_hook = 1;
    void *res = u.f(nid);
    if (!nested && res != NULL) {
        const char *curve = "EC-Curve";
        switch (nid) {
            case 415: curve = "secp256r1"; break;
            case 715: curve = "secp384r1"; break;
            case 716: curve = "secp521r1"; break;
            case 714: curve = "secp256k1"; break;
            default: break;
        }
        pqcanary_emit_event("EC_KEY_new_by_curve_name", curve, "libcrypto-legacy", "observe", NULL);
    }
    pqcanary_in_hook = nested;
    return res;
}
