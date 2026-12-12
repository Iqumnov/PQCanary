/*
 * PQCanary Native Windows Cryptographic Telemetry DLL Agent (Win32 CNG / CryptoAPI / Schannel)
 *
 * Zero-third-party-dependency Win32/Win64 DLL that patches the host process PE Import Address
 * Table (IAT) on DLL_PROCESS_ATTACH to intercept live Windows cryptographic calls and emit
 * valid UTF-8 JSONL telemetry compatible with `pqcanary telemetry-ingest` & `POST /runtime/ingest`.
 *
 * Security & Stability Hardening:
 *   - Pins itself with GET_MODULE_HANDLE_EX_FLAG_PIN so FreeLibrary cannot dangle IAT hooks.
 *   - Protects the handle->algorithm cache with Win32 SRWLOCK, evicts handles on
 *     BCryptCloseAlgorithmProvider, and copies resolved names into caller stack buffers.
 *   - Saves & restores GetLastError() across every hook invocation.
 *   - Uses Unicode Win32 APIs (GetModuleFileNameW, GetEnvironmentVariableW, CreateFileW) +
 *     UTF-8 conversion so non-ASCII Windows paths never corrupt JSONL ingestion.
 *   - Patches IAT slots atomically via InterlockedExchangePointer with self-hook prevention.
 *
 * Build (MSVC):
 *   cl /O2 /LD /W4 /WX pqcanary_win_agent.c /link /OUT:pqcanary_win_agent.dll
 * Build (MinGW-w64 cross-compile from Linux):
 *   x86_64-w64-mingw32-gcc -shared -O2 -Wall -Wextra -Werror pqcanary_win_agent.c -o pqcanary_win_agent.dll
 */

#ifdef _WIN32

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS 1
#endif
#ifndef __USE_MINGW_ANSI_STDIO
#define __USE_MINGW_ANSI_STDIO 1
#endif

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef PVOID BCRYPT_ALG_HANDLE;
typedef PVOID BCRYPT_KEY_HANDLE;
typedef ULONG_PTR HCRYPTPROV_PQ;
typedef ULONG_PTR HCRYPTHASH_PQ;
typedef ULONG_PTR HCRYPTKEY_PQ;
typedef unsigned int ALG_ID_PQ;

/* Native Win32 TLS slot for per-thread re-entrancy protection */
static DWORD g_tls_in_hook = TLS_OUT_OF_INDEXES;

static int pqcanary_enter_hook(void) {
    if (g_tls_in_hook == TLS_OUT_OF_INDEXES) return 0;
    if (TlsGetValue(g_tls_in_hook) != NULL) return 0;
    TlsSetValue(g_tls_in_hook, (LPVOID)(uintptr_t)1);
    return 1;
}

static void pqcanary_leave_hook(void) {
    if (g_tls_in_hook != TLS_OUT_OF_INDEXES) {
        TlsSetValue(g_tls_in_hook, NULL);
    }
}

/* SRWLOCK-protected handle->algorithm cache so BCryptGenerateKeyPair reports exact algorithm names safely */
#define PQCANARY_ALG_CACHE_SIZE 64
typedef struct {
    BCRYPT_ALG_HANDLE handle;
    char name[64];
} pqcanary_alg_entry_t;

static pqcanary_alg_entry_t g_alg_cache[PQCANARY_ALG_CACHE_SIZE];
static unsigned int g_alg_cache_idx = 0;
static SRWLOCK g_alg_lock = SRWLOCK_INIT;

static void pqcanary_cache_alg(BCRYPT_ALG_HANDLE h, const char *name) {
    if (!h || !name || !name[0]) return;
    AcquireSRWLockExclusive(&g_alg_lock);
    int slot = -1;
    for (int i = 0; i < PQCANARY_ALG_CACHE_SIZE; i++) {
        if (g_alg_cache[i].handle == h) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        slot = (int)(g_alg_cache_idx++ & (PQCANARY_ALG_CACHE_SIZE - 1));
    }
    g_alg_cache[slot].handle = h;
    snprintf(g_alg_cache[slot].name, sizeof(g_alg_cache[slot].name), "%s", name);
    g_alg_cache[slot].name[sizeof(g_alg_cache[slot].name) - 1] = '\0';
    ReleaseSRWLockExclusive(&g_alg_lock);
}

static void pqcanary_evict_alg(BCRYPT_ALG_HANDLE h) {
    if (!h) return;
    AcquireSRWLockExclusive(&g_alg_lock);
    for (int i = 0; i < PQCANARY_ALG_CACHE_SIZE; i++) {
        if (g_alg_cache[i].handle == h) {
            g_alg_cache[i].handle = NULL;
            g_alg_cache[i].name[0] = '\0';
        }
    }
    ReleaseSRWLockExclusive(&g_alg_lock);
}

static int pqcanary_lookup_alg(BCRYPT_ALG_HANDLE h, char *out, size_t cap) {
    if (!h || !out || cap == 0) return 0;
    int found = 0;
    AcquireSRWLockShared(&g_alg_lock);
    for (int i = 0; i < PQCANARY_ALG_CACHE_SIZE; i++) {
        if (g_alg_cache[i].handle == h && g_alg_cache[i].name[0] != '\0') {
            snprintf(out, cap, "%s", g_alg_cache[i].name);
            out[cap - 1] = '\0';
            found = 1;
            break;
        }
    }
    ReleaseSRWLockShared(&g_alg_lock);
    return found;
}

typedef NTSTATUS (WINAPI *pfn_BCryptOpenAlgorithmProvider)(
    BCRYPT_ALG_HANDLE *phAlgorithm,
    LPCWSTR pszAlgId,
    LPCWSTR pszImplementation,
    ULONG dwFlags
);

typedef NTSTATUS (WINAPI *pfn_BCryptCloseAlgorithmProvider)(
    BCRYPT_ALG_HANDLE hAlgorithm,
    ULONG dwFlags
);

typedef NTSTATUS (WINAPI *pfn_BCryptGenerateKeyPair)(
    BCRYPT_ALG_HANDLE hAlgorithm,
    BCRYPT_KEY_HANDLE *phKey,
    ULONG dwLength,
    ULONG dwFlags
);

typedef BOOL (WINAPI *pfn_CryptCreateHash)(
    HCRYPTPROV_PQ hProv,
    ALG_ID_PQ Algid,
    HCRYPTKEY_PQ hKey,
    DWORD dwFlags,
    HCRYPTHASH_PQ *phHash
);

typedef LONG (WINAPI *pfn_AcquireCredentialsHandleW)(
    LPWSTR pszPrincipal,
    LPWSTR pszPackage,
    ULONG fCredentialUse,
    PVOID pvLogonId,
    PVOID pAuthData,
    PVOID pGetKeyFn,
    PVOID pvGetKeyArgument,
    PVOID phCredential,
    PVOID ptsExpiry
);

static pfn_BCryptOpenAlgorithmProvider  g_orig_BCryptOpenAlgorithmProvider  = NULL;
static pfn_BCryptCloseAlgorithmProvider g_orig_BCryptCloseAlgorithmProvider = NULL;
static pfn_BCryptGenerateKeyPair        g_orig_BCryptGenerateKeyPair        = NULL;
static pfn_CryptCreateHash              g_orig_CryptCreateHash              = NULL;
static pfn_AcquireCredentialsHandleW    g_orig_AcquireCredentialsHandleW    = NULL;

static uint64_t pqcanary_now_unix_ms(void) {
    FILETIME ft;
    ULARGE_INTEGER uli;
    GetSystemTimeAsFileTime(&ft);
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    if (uli.QuadPart < 116444736000000000ULL) return 0;
    return (uli.QuadPart - 116444736000000000ULL) / 10000ULL;
}

static void pqcanary_wide_to_utf8(LPCWSTR wide, char *dst, size_t cap) {
    if (cap == 0) return;
    if (!wide) {
        dst[0] = '\0';
        return;
    }
    int n = WideCharToMultiByte(CP_UTF8, 0, wide, -1, dst, (int)cap, NULL, NULL);
    if (n <= 0) {
        dst[0] = '\0';
    } else {
        dst[cap - 1] = '\0';
    }
}

static size_t pqcanary_json_escape(char *dst, size_t cap, const char *src) {
    size_t out = 0;
    if (!src) src = "";
    for (size_t i = 0; src[i] != '\0' && out + 7 < cap; i++) {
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
            int w = snprintf(dst + out, cap - out, "\\u%04x", (unsigned int)c);
            if (w > 0) out += (size_t)w;
        } else {
            dst[out++] = (char)c;
        }
    }
    if (cap > 0) dst[out < cap ? out : cap - 1] = '\0';
    return out;
}

static void pqcanary_read_proc_name(char *buf, size_t cap) {
    WCHAR full_path[MAX_PATH];
    DWORD len = GetModuleFileNameW(NULL, full_path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        snprintf(buf, cap, "windows-proc");
        return;
    }
    const WCHAR *base = wcsrchr(full_path, L'\\');
    const WCHAR *name = base ? (base + 1) : full_path;
    pqcanary_wide_to_utf8(name, buf, cap);
    if (buf[0] == '\0') {
        snprintf(buf, cap, "windows-proc");
    }
}

static void pqcanary_emit_event(const char *api, const char *algorithm, const char *provider) {
    char comm_raw[128];
    char comm_esc[256];
    char api_esc[128];
    char alg_esc[512];
    char prov_esc[256];
    char line[2048];
    WCHAR trace_path[MAX_PATH];

    pqcanary_read_proc_name(comm_raw, sizeof(comm_raw));
    pqcanary_json_escape(comm_esc, sizeof(comm_esc), comm_raw);
    pqcanary_json_escape(api_esc, sizeof(api_esc), api ? api : "unknown");
    pqcanary_json_escape(alg_esc, sizeof(alg_esc), algorithm ? algorithm : "unknown");
    pqcanary_json_escape(prov_esc, sizeof(prov_esc), provider ? provider : "win32-cng");

    int len = snprintf(
        line, sizeof(line),
        "{\"ts_unix_ms\":%" PRIu64 ",\"pid\":%lu,\"comm\":\"%s\",\"agent\":\"windows-agent\","
        "\"api\":\"%s\",\"algorithm\":\"%s\",\"provider\":\"%s\",\"mode\":\"observe\","
        "\"enforced_override\":null}\n",
        pqcanary_now_unix_ms(),
        (unsigned long)GetCurrentProcessId(),
        comm_esc, api_esc, alg_esc, prov_esc
    );
    if (len <= 0) return;
    DWORD write_len = (DWORD)((size_t)len < sizeof(line) ? (size_t)len : sizeof(line) - 1);

    DWORD env_len = GetEnvironmentVariableW(L"PQCANARY_TRACE_FILE", trace_path, MAX_PATH);
    if (env_len > 0 && env_len < MAX_PATH) {
        HANDLE hFile = CreateFileW(
            trace_path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL
        );
        if (hFile != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(hFile, line, write_len, &written, NULL);
            CloseHandle(hFile);
        }
    } else {
        OutputDebugStringA(line);
    }
}

static const char *pqcanary_algid_name(ALG_ID_PQ alg_id) {
    switch (alg_id) {
        case 0x8001: return "MD2";
        case 0x8002: return "MD4";
        case 0x8003: return "MD5";
        case 0x8004: return "SHA-1";
        case 0x800C: return "SHA-256";
        case 0x800D: return "SHA-384";
        case 0x800E: return "SHA-512";
        default:     return "CryptoAPI-Hash";
    }
}

/* ─── Hooked Windows Cryptographic Functions ───────────────────────────────── */

static NTSTATUS WINAPI hook_BCryptOpenAlgorithmProvider(
    BCRYPT_ALG_HANDLE *phAlgorithm,
    LPCWSTR pszAlgId,
    LPCWSTR pszImplementation,
    ULONG dwFlags
) {
    NTSTATUS st = g_orig_BCryptOpenAlgorithmProvider
        ? g_orig_BCryptOpenAlgorithmProvider(phAlgorithm, pszAlgId, pszImplementation, dwFlags)
        : (NTSTATUS)0xC0000001L;
    DWORD saved_err = GetLastError();
    if (st >= 0 && pszAlgId && pqcanary_enter_hook()) {
        char alg[256];
        char prov[256];
        pqcanary_wide_to_utf8(pszAlgId, alg, sizeof(alg));
        pqcanary_wide_to_utf8(pszImplementation, prov, sizeof(prov));
        if (phAlgorithm && *phAlgorithm) {
            pqcanary_cache_alg(*phAlgorithm, alg);
        }
        pqcanary_emit_event(
            "BCryptOpenAlgorithmProvider",
            alg,
            prov[0] ? prov : "MS_PRIMITIVE_PROVIDER"
        );
        pqcanary_leave_hook();
    }
    SetLastError(saved_err);
    return st;
}

static NTSTATUS WINAPI hook_BCryptCloseAlgorithmProvider(
    BCRYPT_ALG_HANDLE hAlgorithm,
    ULONG dwFlags
) {
    NTSTATUS st = g_orig_BCryptCloseAlgorithmProvider
        ? g_orig_BCryptCloseAlgorithmProvider(hAlgorithm, dwFlags)
        : (NTSTATUS)0xC0000001L;
    DWORD saved_err = GetLastError();
    if (st >= 0 && hAlgorithm) {
        pqcanary_evict_alg(hAlgorithm);
    }
    SetLastError(saved_err);
    return st;
}

static NTSTATUS WINAPI hook_BCryptGenerateKeyPair(
    BCRYPT_ALG_HANDLE hAlgorithm,
    BCRYPT_KEY_HANDLE *phKey,
    ULONG dwLength,
    ULONG dwFlags
) {
    NTSTATUS st = g_orig_BCryptGenerateKeyPair
        ? g_orig_BCryptGenerateKeyPair(hAlgorithm, phKey, dwLength, dwFlags)
        : (NTSTATUS)0xC0000001L;
    DWORD saved_err = GetLastError();
    if (st >= 0 && pqcanary_enter_hook()) {
        char alg_name[64];
        char desc[128];
        if (pqcanary_lookup_alg(hAlgorithm, alg_name, sizeof(alg_name))) {
            snprintf(desc, sizeof(desc), "%s-%lu", alg_name, (unsigned long)dwLength);
        } else {
            snprintf(desc, sizeof(desc), "CNG-KeyPair-%lu", (unsigned long)dwLength);
        }
        desc[sizeof(desc) - 1] = '\0';
        pqcanary_emit_event("BCryptGenerateKeyPair", desc, "bcrypt.dll");
        pqcanary_leave_hook();
    }
    SetLastError(saved_err);
    return st;
}

static BOOL WINAPI hook_CryptCreateHash(
    HCRYPTPROV_PQ hProv,
    ALG_ID_PQ Algid,
    HCRYPTKEY_PQ hKey,
    DWORD dwFlags,
    HCRYPTHASH_PQ *phHash
) {
    BOOL ok = g_orig_CryptCreateHash
        ? g_orig_CryptCreateHash(hProv, Algid, hKey, dwFlags, phHash)
        : FALSE;
    DWORD saved_err = GetLastError();
    if (ok && pqcanary_enter_hook()) {
        pqcanary_emit_event("CryptCreateHash", pqcanary_algid_name(Algid), "advapi32.dll");
        pqcanary_leave_hook();
    }
    SetLastError(saved_err);
    return ok;
}

static LONG WINAPI hook_AcquireCredentialsHandleW(
    LPWSTR pszPrincipal,
    LPWSTR pszPackage,
    ULONG fCredentialUse,
    PVOID pvLogonId,
    PVOID pAuthData,
    PVOID pGetKeyFn,
    PVOID pvGetKeyArgument,
    PVOID phCredential,
    PVOID ptsExpiry
) {
    LONG st = g_orig_AcquireCredentialsHandleW
        ? g_orig_AcquireCredentialsHandleW(
            pszPrincipal, pszPackage, fCredentialUse, pvLogonId,
            pAuthData, pGetKeyFn, pvGetKeyArgument, phCredential, ptsExpiry
        )
        : -1L;
    DWORD saved_err = GetLastError();
    if (st == 0 && pszPackage && pqcanary_enter_hook()) {
        char pkg[256];
        pqcanary_wide_to_utf8(pszPackage, pkg, sizeof(pkg));
        pqcanary_emit_event("AcquireCredentialsHandleW", pkg, "schannel-sspi");
        pqcanary_leave_hook();
    }
    SetLastError(saved_err);
    return st;
}

/* ─── Zero-Dependency PE Import Address Table (IAT) Patcher ────────────────── */

static int pqcanary_patch_iat(const char *target_func, void *hook_fn, void **orig_out) {
    HMODULE base = GetModuleHandleW(NULL);
    if (!base) return 0;

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return 0;

    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE *)base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT) return 0;

    IMAGE_DATA_DIRECTORY imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress == 0 || imp_dir.Size == 0) return 0;

    int patched = 0;
    PIMAGE_IMPORT_DESCRIPTOR desc = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE *)base + imp_dir.VirtualAddress);
    for (; desc->Name != 0; desc++) {
        if (desc->OriginalFirstThunk == 0 || desc->FirstThunk == 0) continue;
        PIMAGE_THUNK_DATA orig_thunk = (PIMAGE_THUNK_DATA)((BYTE *)base + desc->OriginalFirstThunk);
        PIMAGE_THUNK_DATA iat_thunk  = (PIMAGE_THUNK_DATA)((BYTE *)base + desc->FirstThunk);

        for (; orig_thunk->u1.AddressOfData != 0; orig_thunk++, iat_thunk++) {
            if (IMAGE_SNAP_BY_ORDINAL(orig_thunk->u1.Ordinal)) continue;
            PIMAGE_IMPORT_BY_NAME ibn = (PIMAGE_IMPORT_BY_NAME)((BYTE *)base + orig_thunk->u1.AddressOfData);
            if (strcmp((const char *)ibn->Name, target_func) == 0) {
                void *current = (void *)(uintptr_t)iat_thunk->u1.Function;
                if (current == hook_fn) continue;
                DWORD old_prot = 0;
                if (VirtualProtect(&iat_thunk->u1.Function, sizeof(void *), PAGE_READWRITE, &old_prot)) {
                    if (orig_out && *orig_out == NULL) {
                        InterlockedCompareExchangePointer(orig_out, current, NULL);
                    }
                    InterlockedExchangePointer((PVOID volatile *)&iat_thunk->u1.Function, hook_fn);
                    VirtualProtect(&iat_thunk->u1.Function, sizeof(void *), old_prot, &old_prot);
                    patched++;
                }
            }
        }
    }
    return patched;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        /* Pin DLL in address space so FreeLibrary can never unmap live IAT hook targets */
        HMODULE pinned = NULL;
        (void)GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            (LPCWSTR)(const void *)DllMain,
            &pinned
        );
        g_tls_in_hook = TlsAlloc();
        pqcanary_patch_iat("BCryptOpenAlgorithmProvider",  (void *)hook_BCryptOpenAlgorithmProvider,  (void **)&g_orig_BCryptOpenAlgorithmProvider);
        pqcanary_patch_iat("BCryptCloseAlgorithmProvider", (void *)hook_BCryptCloseAlgorithmProvider, (void **)&g_orig_BCryptCloseAlgorithmProvider);
        pqcanary_patch_iat("BCryptGenerateKeyPair",        (void *)hook_BCryptGenerateKeyPair,        (void **)&g_orig_BCryptGenerateKeyPair);
        pqcanary_patch_iat("CryptCreateHash",              (void *)hook_CryptCreateHash,              (void **)&g_orig_CryptCreateHash);
        pqcanary_patch_iat("AcquireCredentialsHandleW",    (void *)hook_AcquireCredentialsHandleW,    (void **)&g_orig_AcquireCredentialsHandleW);
    } else if (fdwReason == DLL_PROCESS_DETACH && lpvReserved == NULL) {
        if (g_tls_in_hook != TLS_OUT_OF_INDEXES) {
            TlsFree(g_tls_in_hook);
            g_tls_in_hook = TLS_OUT_OF_INDEXES;
        }
    }
    return TRUE;
}

#else
/* Non-Windows compile guard */
typedef int pqcanary_win_agent_requires_windows_target;
#endif
