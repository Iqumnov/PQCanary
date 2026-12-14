// PQCanary Platform Capability Detection, WASM Bridge Loader & Local Daemon Transport

export function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

/** Detect iOS / iPadOS / Android mobile & tablet web browsers (false in Tauri desktop). */
export function detectMobileBrowser(): boolean {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') return false;
  if (isTauri()) return false;
  if ((navigator as any).userAgentData?.mobile === true) return true;
  const ua = navigator.userAgent || '';
  if (/Android|iPhone|iPad|iPod|IEMobile|Opera Mini|Mobile/i.test(ua)) return true;
  // iPadOS 13+ requests desktop Safari UA ("Macintosh") with multi-touch hardware
  if (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1) return true;
  return false;
}

/** Detect iOS / iPadOS WebKit browsers specifically. */
export function isIosBrowser(): boolean {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') return false;
  if (isTauri()) return false;
  const ua = navigator.userAgent || '';
  if (/iPhone|iPad|iPod/i.test(ua)) return true;
  if (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1) return true;
  return false;
}

/** Detect if running as an installed standalone Home Screen PWA. */
export function isStandalonePwa(): boolean {
  if (typeof window === 'undefined') return false;
  if ((window.navigator as any)?.standalone === true) return true;
  if (typeof window.matchMedia === 'function' && window.matchMedia('(display-mode: standalone)').matches) {
    return true;
  }
  return false;
}

/** Returns true only when a local Rust API daemon (`localhost:8080`) or Tauri IPC can exist. */
export function canUseLocalDaemon(): boolean {
  if (typeof window === 'undefined') return false;
  if (isTauri()) return true;
  if (detectMobileBrowser()) return false;
  return true;
}

export async function safeInvoke<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauri()) {
    throw new Error(`Tauri environment unavailable for native command '${command}'`);
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return await invoke<T>(command, args);
}

export type WasmScannerApi = Record<string, ((...args: any[]) => string) | undefined>;
let cachedWasmScanner: WasmScannerApi | undefined;
let wasmInitPromise: Promise<WasmScannerApi | undefined> | null = null;

export async function ensureWasmScannerLoaded(): Promise<WasmScannerApi | undefined> {
  if (typeof window === 'undefined') return undefined;
  if (cachedWasmScanner) return cachedWasmScanner;
  if ((globalThis as any).__PQCANARY_WASM__?.WasmScanner) {
    cachedWasmScanner = (globalThis as any).__PQCANARY_WASM__.WasmScanner;
    return cachedWasmScanner;
  }
  if (!wasmInitPromise) {
    wasmInitPromise = (async () => {
      try {
        const mod = await import('../../../core/pkg/pqcanary_core.js');
        if (typeof mod.default === 'function') {
          await mod.default();
        }
        const scanner = (mod as any).WasmScanner as WasmScannerApi | undefined;
        if (scanner) {
          (globalThis as any).__PQCANARY_WASM__ = { WasmScanner: scanner };
          cachedWasmScanner = scanner;
        }
        return scanner;
      } catch (err) {
        console.warn('[PQCanary] WebAssembly engine init failed; will retry on next request:', err);
        wasmInitPromise = null;
        return undefined;
      }
    })();
  }
  return await wasmInitPromise;
}

if (typeof window !== 'undefined') {
  void ensureWasmScannerLoaded();
}

export const wasmModule: { readonly WasmScanner?: WasmScannerApi } = {
  get WasmScanner(): WasmScannerApi | undefined {
    if (typeof globalThis !== 'undefined' && (globalThis as any).__PQCANARY_WASM__?.WasmScanner) {
      return (globalThis as any).__PQCANARY_WASM__.WasmScanner;
    }
    return cachedWasmScanner;
  },
};

export function compileRuleRegex(rawPattern: string): RegExp | null {
  try {
    const flagSet = new Set<string>(['g']);
    let pattern = rawPattern.replace(/\(\?([imsx-]+)\)/g, (_, spec: string) => {
      let enable = true;
      for (const ch of spec) {
        if (ch === '-') {
          enable = false;
          continue;
        }
        if ((ch === 'i' || ch === 'm' || ch === 's') && enable) {
          flagSet.add(ch);
        }
      }
      return '';
    });
    if (/\(\?[imsx-]+:/i.test(pattern)) {
      return null;
    }
    return new RegExp(pattern, Array.from(flagSet).join(''));
  } catch {
    return null;
  }
}

export const getApiBase = () => {
  if (typeof window !== 'undefined' && (window as any).__PQCANARY_API_URL__) {
    return (window as any).__PQCANARY_API_URL__;
  }
  return 'http://localhost:8080';
};

export async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  if (!canUseLocalDaemon()) {
    throw new Error('Local API daemon unavailable on mobile browser');
  }
  return await fetch(`${getApiBase()}${path}`, init);
}

export const getAuthHeaders = (extraHeaders?: Record<string, string>): Record<string, string> => {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(extraHeaders || {}),
  };
  if (typeof window !== 'undefined' && (window as any).__PQCANARY_API_TOKEN__) {
    headers['Authorization'] = `Bearer ${(window as any).__PQCANARY_API_TOKEN__}`;
  }
  return headers;
};
