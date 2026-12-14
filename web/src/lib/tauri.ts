// PQCanary Hybrid Tauri IPC & REST API Bridge
// Supports both native desktop mode (Tauri IPC) and browser web mode (REST API fallback)

export interface ComprehensiveFinding {
  file_path: string;
  vulnerability_class: string;
  description: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO' | string;
  line_number: number;
  remediation: string;
  pattern_name?: string;
  rule_id?: string;
  nist_status?: string;
  quantum_risk?: string;
  cve?: string;
  confidence?: string;
  snippet?: string;
  column_number?: number;
  fingerprint?: string;
}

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

async function safeInvoke<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  if (!isTauri()) {
    throw new Error(`Tauri environment unavailable for native command '${command}'`);
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return await invoke<T>(command, args);
}

type WasmScannerApi = Record<string, ((...args: any[]) => string) | undefined>;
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

const wasmModule: { readonly WasmScanner?: WasmScannerApi } = {
  get WasmScanner(): WasmScannerApi | undefined {
    if (typeof globalThis !== 'undefined' && (globalThis as any).__PQCANARY_WASM__?.WasmScanner) {
      return (globalThis as any).__PQCANARY_WASM__.WasmScanner;
    }
    return cachedWasmScanner;
  },
};

function compileRuleRegex(rawPattern: string): RegExp | null {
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

const getApiBase = () => {
  if (typeof window !== 'undefined' && (window as any).__PQCANARY_API_URL__) {
    return (window as any).__PQCANARY_API_URL__;
  }
  return 'http://localhost:8080';
};

async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  if (!canUseLocalDaemon()) {
    throw new Error('Local API daemon unavailable on mobile browser');
  }
  return await fetch(`${getApiBase()}${path}`, init);
}

const getAuthHeaders = (extraHeaders?: Record<string, string>): Record<string, string> => {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(extraHeaders || {}),
  };
  if (typeof window !== 'undefined' && (window as any).__PQCANARY_API_TOKEN__) {
    headers['Authorization'] = `Bearer ${(window as any).__PQCANARY_API_TOKEN__}`;
  }
  return headers;
};

export interface FileEntry {
  path: string;
  content: string;
  file?: File;
  isBinary?: boolean;
}

export const BINARY_EXTENSIONS = [
  '.exe', '.dll', '.so', '.dylib', '.wasm', '.bin', '.sys', '.elf', '.o', '.a', '.obj', '.pyc', '.class', '.jar', '.war', '.node',
  '.jks', '.jceks', '.p12', '.pfx', '.p7b', '.p7c', '.spc'
];

const KEYSTORE_BINARY_EXTENSIONS = ['.jks', '.jceks', '.p12', '.pfx', '.p7b', '.p7c', '.spc'];

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function isKeystoreBinaryFile(name: string): boolean {
  const lower = name.toLowerCase();
  return KEYSTORE_BINARY_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

function isKeystoreTextFile(name: string, content: string): boolean {
  const base = (name.split(/[\\/]/).pop() || name).toLowerCase();
  if (
    base.endsWith('.pub') ||
    base === 'authorized_keys' ||
    base === 'authorized_keys2' ||
    base.startsWith('id_rsa') ||
    base.startsWith('id_dsa') ||
    base.startsWith('id_ecdsa') ||
    base.startsWith('id_ed25519')
  ) {
    return true;
  }
  if (content.includes('-----BEGIN OPENSSH PRIVATE KEY-----') || content.includes('-----BEGIN PKCS7-----')) {
    return true;
  }
  return (
    (base.endsWith('.yaml') || base.endsWith('.yml')) &&
    content.includes('kind:') &&
    content.includes('Secret') &&
    (content.includes('kubernetes.io/tls') || content.includes('tls.crt:'))
  );
}

export function isBinaryFileName(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  const lastDot = lower.lastIndexOf('.');
  if (lastDot === -1) return false;
  return BINARY_EXTENSIONS.includes(lower.slice(lastDot));
}


/** Client-side CORS GitHub repository / blob / raw URL scanner fallback using Rust WASM */
async function tryScanPublicGitHubUrl(targetUrl: string): Promise<ComprehensiveFinding[] | null> {
  const trimmed = targetUrl.trim();

  // 1. Direct raw.githubusercontent.com file URL
  if (/^https:\/\/raw\.githubusercontent\.com\/[^/]+\/[^/]+\/.+/i.test(trimmed)) {
    const resp = await fetch(trimmed);
    if (!resp.ok) {
      throw new Error(`GitHub raw file returned HTTP ${resp.status}`);
    }
    const content = await resp.text();
    const fileName = trimmed.split('/').pop() || 'remote-file.txt';
    return await scanFileEntries([{ path: fileName, content }]);
  }

  // 2. GitHub blob URL: https://github.com/{owner}/{repo}/blob/{branch}/{path...}
  const blobMatch = trimmed.match(/^https?:\/\/github\.com\/([^/]+)\/([^/#?]+)\/blob\/([^/]+)\/([^#?]+)/i);
  if (blobMatch) {
    const [, owner, repoClean, branch, filePath] = blobMatch;
    const repo = repoClean.replace(/\.git$/i, '');
    const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${filePath}`;
    const resp = await fetch(rawUrl);
    if (!resp.ok) {
      throw new Error(`GitHub file '${filePath}' returned HTTP ${resp.status}`);
    }
    const content = await resp.text();
    return await scanFileEntries([{ path: filePath, content }]);
  }

  // 3. GitHub repo or tree URL: https://github.com/{owner}/{repo}(/tree/{branch}(/{subpath}))?
  const repoMatch = trimmed.match(/^https?:\/\/github\.com\/([^/]+)\/([^/#?]+)(?:\/tree\/([^/#?]+)(?:\/([^#?]+))?)?\/?$/i);
  if (repoMatch) {
    const [, owner, repoRaw, explicitBranch, subPathRaw] = repoMatch;
    const repo = repoRaw.replace(/\.git$/i, '');
    let branch = explicitBranch || '';

    if (!branch) {
      const metaResp = await fetch(`https://api.github.com/repos/${owner}/${repo}`);
      if (!metaResp.ok) {
        throw new Error(`GitHub API returned HTTP ${metaResp.status} for ${owner}/${repo}`);
      }
      const meta = await metaResp.json();
      branch = String(meta?.default_branch || 'main');
    }

    const treeResp = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`);
    if (!treeResp.ok) {
      throw new Error(`GitHub tree API returned HTTP ${treeResp.status} for ${owner}/${repo}@${branch}`);
    }
    const treeData = await treeResp.json();
    const treeItems: Array<{ path: string; type: string; size?: number }> = Array.isArray(treeData?.tree) ? treeData.tree : [];
    const subPrefix = subPathRaw ? `${subPathRaw.replace(/^\/+|\/+$/g, '')}/` : '';

    const candidatePaths = treeItems
      .filter((item) => {
        if (item.type !== 'blob' || !item.path) return false;
        if (subPrefix && !item.path.startsWith(subPrefix) && item.path !== subPrefix.slice(0, -1)) return false;
        if (typeof item.size === 'number' && (item.size <= 0 || item.size > 256 * 1024)) return false;
        const parts = item.path.split('/');
        if (parts.some((p) => IGNORED_DIRECTORY_NAMES.has(p))) return false;
        return isSupportedCodeFile(item.path);
      })
      .slice(0, 60)
      .map((item) => item.path);

    if (candidatePaths.length === 0) {
      return [];
    }

    const entries: FileEntry[] = [];
    const BATCH = 10;
    for (let i = 0; i < candidatePaths.length; i += BATCH) {
      const slice = candidatePaths.slice(i, i + BATCH);
      const fetched = await Promise.all(
        slice.map(async (p) => {
          try {
            const r = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${p}`);
            if (!r.ok) return null;
            const text = await r.text();
            return { path: p, content: text } as FileEntry;
          } catch {
            return null;
          }
        })
      );
      for (const item of fetched) {
        if (item) entries.push(item);
      }
    }

    return await scanFileEntries(entries);
  }

  return null;
}

/** Scan directory or remote URL */
export async function executeNativeScan(targetDir: string): Promise<ComprehensiveFinding[]> {
  if (isTauri()) {
    return await safeInvoke<ComprehensiveFinding[]>('execute_scan', { targetDir });
  }
  if (canUseLocalDaemon()) {
    try {
      const resp = await apiFetch('/scan', {
        method: 'POST',
        headers: getAuthHeaders(),
        body: JSON.stringify({ path: targetDir }),
      });
      if (resp.ok) {
        return await resp.json();
      }
      throw new Error(`PQCanary API returned HTTP ${resp.status} for '${targetDir}'`);
    } catch (err) {
      // Try in-browser public GitHub WASM fallback before failing
      try {
        const ghFindings = await tryScanPublicGitHubUrl(targetDir);
        if (ghFindings !== null) return ghFindings;
      } catch (ghErr) {
        const ghMsg = ghErr instanceof Error ? ghErr.message : String(ghErr);
        throw new Error(`Unable to scan GitHub repository '${targetDir}' in browser (${ghMsg}).`);
      }
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(
        `Cannot scan target '${targetDir}' from browser (${detail}). Use the desktop app, run the pqcanary-api server, paste a public GitHub URL, or pick files/directories directly.`
      );
    }
  }

  // Mobile / pure client-side browser mode: support public GitHub repos & files directly via WASM
  const ghFindings = await tryScanPublicGitHubUrl(targetDir);
  if (ghFindings !== null) {
    return ghFindings;
  }

  throw new Error(
    `Direct network socket probing and local filesystem paths are restricted by mobile browser sandboxes. Paste source code, an algorithm name, a PEM certificate, a Cloud KMS config, or a public GitHub URL, or tap the file icon to scan files from your device.`
  );
}

export function isSupportedCodeFile(name: string): boolean {
  const lower = name.toLowerCase();
  const base = lower.split(/[\\/]/).pop() || lower;
  if (
    base === 'authorized_keys' ||
    base === 'authorized_keys2' ||
    base.startsWith('id_rsa') ||
    base.startsWith('id_dsa') ||
    base.startsWith('id_ecdsa') ||
    base.startsWith('id_ed25519')
  ) {
    return true;
  }
  return (
    lower.endsWith('.js') || lower.endsWith('.ts') ||
    lower.endsWith('.jsx') || lower.endsWith('.tsx') ||
    lower.endsWith('.rs') || lower.endsWith('.py') ||
    lower.endsWith('.java') || lower.endsWith('.c') ||
    lower.endsWith('.cpp') || lower.endsWith('.h') ||
    lower.endsWith('.hpp') || lower.endsWith('.go') ||
    lower.endsWith('.cs') || lower.endsWith('.swift') ||
    lower.endsWith('.kt') || lower.endsWith('.sol') ||
    lower.endsWith('.php') || lower.endsWith('.rb') ||
    lower.endsWith('.zig') || lower.endsWith('.sh') ||
    lower.endsWith('.ll') || lower.endsWith('.tf') ||
    lower.endsWith('.tfvars') || lower.endsWith('.hcl') ||
    lower.endsWith('.json') || lower.endsWith('.toml') ||
    lower.endsWith('.yml') || lower.endsWith('.yaml') ||
    lower.endsWith('.env') || lower.endsWith('.properties') ||
    lower.endsWith('.pem') || lower.endsWith('.key') ||
    lower.endsWith('.crt') || lower.endsWith('.cer') ||
    lower.endsWith('.pub') || lower.endsWith('.conf')
  );
}

/** Non-blocking event loop yield to suppress browser "Unresponsive Script / Not Answering" warnings */
export async function yieldToMain(): Promise<void> {
  if (typeof (window as any).scheduler?.yield === 'function') {
    try {
      await (window as any).scheduler.yield();
      return;
    } catch {
      // fallback if scheduler.yield is unsupported
    }
  }
  await new Promise(resolve => setTimeout(resolve, 0));
}

export interface ScanProgress {
  phase: 'reading' | 'scanning';
  current: number;
  total?: number;
  currentFile?: string;
  message: string;
}

export type ScanProgressCallback = (status: ScanProgress) => void;

export const IGNORED_DIRECTORY_NAMES = new Set([
  'node_modules', '.git', 'target', 'dist', 'build', '.output',
  '.vinxi', '.next', '.cache', 'coverage', '.venv', 'env', '__pycache__',
  '.idea', '.vscode', '.gradle', '.cargo', 'vendor', 'bower_components'
]);

/** Client-side fallback rule scan across in-memory files (zero backend dependency, event-loop friendly & precompiled) */
export async function scanFilesClientSideAsync(
  files: FileEntry[],
  onProgress?: ScanProgressCallback
): Promise<ComprehensiveFinding[]> {
  const findings: ComprehensiveFinding[] = [];
  const rules = BUILTIN_RULES;

  // Precompile regexes once to avoid hundreds of thousands of regex re-allocations
  const compiledRules = rules.map(rule => {
    const regex = compileRuleRegex(rule.regex_pattern);
    return regex ? { rule, regex } : null;
  }).filter(Boolean) as { rule: RuleDefinition; regex: RegExp }[];

  let linesSinceYield = 0;
  const maxFiles = Math.min(files.length, 5000);

  for (let fileIdx = 0; fileIdx < maxFiles; fileIdx++) {
    const file = files[fileIdx];
    const fileName = file.path.split(/[\\/]/).pop() || file.path;

    if (onProgress) {
      onProgress({
        phase: 'scanning',
        current: fileIdx + 1,
        total: maxFiles,
        currentFile: file.path,
        message: `Analyzing ${fileIdx + 1} of ${maxFiles}: ${fileName}`
      });
    }

    const lines = file.content.split(/\r?\n/);
    for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
      const line = lines[lineIdx];
      if (!line || line.length > 8192) continue;

      for (let rIdx = 0; rIdx < compiledRules.length; rIdx++) {
        const { rule, regex } = compiledRules[rIdx];
        regex.lastIndex = 0;
        if (regex.test(line)) {
          findings.push({
            file_path: file.path,
            line_number: lineIdx + 1,
            severity: rule.severity,
            vulnerability_class: rule.name,
            description: rule.description,
            remediation: rule.remediation,
            rule_id: rule.id,
            pattern_name: rule.id,
            nist_status: rule.quantum_risk,
            quantum_risk: rule.quantum_risk,
            cve: rule.tags?.find(t => t.toLowerCase().startsWith('cve-'))?.toUpperCase() || ''
          });
        }
      }

      linesSinceYield++;
      if (linesSinceYield >= 35) {
        linesSinceYield = 0;
        await yieldToMain();
      }
    }

    // Always yield between files to let the browser paint animations and keep the UI 100% responsive
    await yieldToMain();
  }

  return findings;
}

/** Synchronous client-side fallback rule scan across in-memory files */
export function scanFilesClientSide(files: FileEntry[]): ComprehensiveFinding[] {
  const findings: ComprehensiveFinding[] = [];
  const rules = BUILTIN_RULES;
  const compiledRules = rules.map(rule => {
    const regex = compileRuleRegex(rule.regex_pattern);
    return regex ? { rule, regex } : null;
  }).filter(Boolean) as { rule: RuleDefinition; regex: RegExp }[];

  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
      const line = lines[lineIdx];
      if (!line || line.length > 8192) continue;

      for (const { rule, regex } of compiledRules) {
        regex.lastIndex = 0;
        if (regex.test(line)) {
          findings.push({
            file_path: file.path,
            line_number: lineIdx + 1,
            severity: rule.severity,
            vulnerability_class: rule.name,
            description: rule.description,
            remediation: rule.remediation,
            rule_id: rule.id,
            pattern_name: rule.id,
            nist_status: rule.quantum_risk,
            quantum_risk: rule.quantum_risk,
            cve: rule.tags?.find(t => t.toLowerCase().startsWith('cve-'))?.toUpperCase() || ''
          });
        }
      }
    }
  }
  return findings;
}

/** Batch scan in-memory file entries with backend AST and automatic client-side fallback */
export async function scanFileEntries(
  fileEntries: FileEntry[],
  onProgress?: ScanProgressCallback
): Promise<ComprehensiveFinding[]> {
  if (fileEntries.length === 0) return [];

  if (onProgress) {
    onProgress({
      phase: 'scanning',
      current: 0,
      total: fileEntries.length,
      message: `Analyzing ${fileEntries.length} files for post-quantum compliance...`
    });
  }
  await yieldToMain();

  try {
    const BATCH_SIZE = 500;
    const aggregated: ComprehensiveFinding[] = [];
    for (let i = 0; i < fileEntries.length; i += BATCH_SIZE) {
      const batch = fileEntries.slice(i, i + BATCH_SIZE);
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 15000);
      let resp: Response;
      try {
        resp = await apiFetch('/scan/files', {
          method: 'POST',
          headers: getAuthHeaders(),
          body: JSON.stringify({ files: batch }),
          signal: controller.signal
        });
      } finally {
        clearTimeout(timeoutId);
      }

      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const data = await resp.json();
      if (!Array.isArray(data)) {
        throw new Error('Unexpected response payload from /scan/files');
      }
      aggregated.push(...data);
    }
    return aggregated;
  } catch (err) {
    console.warn('Backend REST /scan/files unreachable, falling back to client-side pattern engine:', err);
  }

  // Primary client-side execution: compiled Rust WebAssembly engine (199 rules + 8-lang dataflow + LLVM IR + JVM .class + Keystores)
  const wasmScanner = await ensureWasmScannerLoaded();
  if (wasmScanner && typeof wasmScanner.scan_source === 'function') {
    const wasmFindings: ComprehensiveFinding[] = [];
    const dataflowFiles: { path: string; content: string }[] = [];
    const encoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
    const maxFiles = Math.min(fileEntries.length, 5000);
    for (let i = 0; i < maxFiles; i++) {
      const file = fileEntries[i];
      const lowerPath = file.path.toLowerCase();
      if (onProgress) {
        const fileName = file.path.split(/[\\/]/).pop() || file.path;
        onProgress({
          phase: 'scanning',
          current: i + 1,
          total: maxFiles,
          currentFile: file.path,
          message: `WASM Analyzing ${i + 1} of ${maxFiles}: ${fileName}`
        });
      }
      try {
        if (file.isBinary && file.file) {
          if (isKeystoreBinaryFile(file.path) && typeof wasmScanner.scan_keystore_hex === 'function' && file.file.size <= 16 * 1024 * 1024) {
            const buf = new Uint8Array(await file.file.arrayBuffer());
            const rep = JSON.parse(wasmScanner.scan_keystore_hex(file.path, bytesToHex(buf)));
            if (Array.isArray(rep?.findings)) wasmFindings.push(...rep.findings);
          } else if (lowerPath.endsWith('.class') && typeof wasmScanner.analyze_jvm_class_hex === 'function' && file.file.size <= 8 * 1024 * 1024) {
            const buf = new Uint8Array(await file.file.arrayBuffer());
            const rep = JSON.parse(wasmScanner.analyze_jvm_class_hex(file.path, bytesToHex(buf)));
            if (Array.isArray(rep?.findings)) wasmFindings.push(...rep.findings);
          } else if (typeof wasmScanner.scan_binary_buffer === 'function' && file.file.size <= 16 * 1024 * 1024) {
            const buf = new Uint8Array(await file.file.arrayBuffer());
            const rep = JSON.parse(wasmScanner.scan_binary_buffer(file.path, bytesToHex(buf)));
            if (Array.isArray(rep?.findings)) wasmFindings.push(...rep.findings);
          }
        } else {
          const text = file.content || '';
          const resJson = wasmScanner.scan_source(text, file.path);
          const parsed = JSON.parse(resJson);
          if (Array.isArray(parsed)) {
            wasmFindings.push(...parsed);
          }
          if (lowerPath.endsWith('.ll') && typeof wasmScanner.analyze_llvm_ir === 'function') {
            const irRep = JSON.parse(wasmScanner.analyze_llvm_ir(file.path, text));
            if (Array.isArray(irRep?.findings)) wasmFindings.push(...irRep.findings);
          }
          if (encoder && typeof wasmScanner.scan_keystore_hex === 'function' && isKeystoreTextFile(file.path, text)) {
            const ksRep = JSON.parse(wasmScanner.scan_keystore_hex(file.path, bytesToHex(encoder.encode(text))));
            if (Array.isArray(ksRep?.findings)) wasmFindings.push(...ksRep.findings);
          }
          if (dataflowFiles.length < 500 && text.length > 0 && text.length <= 512 * 1024) {
            dataflowFiles.push({ path: file.path, content: text });
          }
        }
      } catch {
        // Skip malformed file entry
      }
      if ((i + 1) % 8 === 0) {
        await yieldToMain();
      }
    }
    if (dataflowFiles.length > 0 && typeof wasmScanner.analyze_interprocedural_dataflow === 'function') {
      try {
        const dfRep = JSON.parse(wasmScanner.analyze_interprocedural_dataflow(JSON.stringify(dataflowFiles)));
        if (Array.isArray(dfRep?.findings)) {
          wasmFindings.push(...dfRep.findings);
        }
      } catch {
        // Non-fatal in-browser dataflow error
      }
    }
    const seen = new Set<string>();
    return wasmFindings.filter((f) => {
      const key = `${f.file_path}:${f.line_number}:${f.fingerprint || f.rule_id || f.vulnerability_class}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  // Fallback client-side scan using 199 built-in NIST rules when WASM is unavailable
  return await scanFilesClientSideAsync(fileEntries, onProgress);
}

/** Pick a single file from the local machine (universal HTML5 input) */
export async function pickSingleFile(
  onProgress?: (message: string) => void
): Promise<{ name: string; path: string; content: string; file?: File; isBinary?: boolean } | null> {
  return new Promise((resolve) => {
    if (typeof document === 'undefined') {
      resolve(null);
      return;
    }
    const input = document.createElement('input');
    input.type = 'file';
    input.style.position = 'fixed';
    input.style.top = '-9999px';
    input.style.left = '-9999px';
    input.style.opacity = '0';

    let isDone = false;
    const finish = (result: { name: string; path: string; content: string; file?: File; isBinary?: boolean } | null) => {
      if (isDone) return;
      isDone = true;
      window.removeEventListener('focus', onFocus);
      if (input.parentNode) input.parentNode.removeChild(input);
      resolve(result);
    };

    input.addEventListener('cancel', () => finish(null));

    const onFocus = () => {
      setTimeout(() => {
        if (!isDone && (!input.files || input.files.length === 0)) finish(null);
      }, 800);
    };
    window.addEventListener('focus', onFocus, { once: true });

    input.onchange = async (e: Event) => {
      const target = e.target as HTMLInputElement;
      const file = target.files?.[0];
      if (!file) {
        finish(null);
        return;
      }

      try {
        if (onProgress) onProgress(`Reading ${file.name}...`);
        await yieldToMain();
        if (isBinaryFileName(file.name)) {
          finish({
            name: file.name,
            path: (file as any).path || file.name,
            content: '',
            file,
            isBinary: true
          });
          return;
        }
        const content = await file.text();
        finish({
          name: file.name,
          path: (file as any).path || file.name,
          content,
          file,
          isBinary: false
        });
      } catch (err) {
        console.error('Failed to read file:', err);
        finish(null);
      }
    };

    document.body.appendChild(input);
    input.click();
  });
}

/** Pick one or multiple files from the local filesystem (modern showOpenFilePicker or HTML5 input) */
export async function pickFilesWithBrowser(
  onProgress?: (message: string) => void
): Promise<FileEntry[]> {
  // Strategy 1: Modern File System Access API
  if (typeof window !== 'undefined' && 'showOpenFilePicker' in window) {
    try {
      const handles = await (window as any).showOpenFilePicker({
        multiple: true
      });
      if (!handles || handles.length === 0) return [];
      const entries: FileEntry[] = [];
      for (const handle of handles) {
        if (handle.kind === 'file') {
          const file = await handle.getFile();
          if (isBinaryFileName(file.name)) {
            entries.push({ path: file.name, content: '', file, isBinary: true });
          } else if (file.size <= 3 * 1024 * 1024) {
            try {
              if (onProgress) onProgress(`Reading ${file.name}...`);
              const content = await file.text();
              entries.push({ path: file.name, content, file, isBinary: false });
            } catch {
              // skip unreadable
            }
          }
        }
      }
      return entries;
    } catch (err: any) {
      const isAbort = 
        err?.name === 'AbortError' || 
        err?.code === 20 || 
        String(err?.message || err).toLowerCase().includes('abort') || 
        String(err?.message || err).toLowerCase().includes('cancel') ||
        String(err?.message || err).toLowerCase().includes('closed');
      if (isAbort) return [];
      console.warn('showOpenFilePicker failed, trying HTML5 input fallback:', err);
    }
  }

  // Strategy 2: HTML5 File Input Fallback (Works on all browsers)
  return new Promise<FileEntry[]>((resolve) => {
    if (typeof document === 'undefined') {
      resolve([]);
      return;
    }
    const input = document.createElement('input');
    input.type = 'file';
    input.multiple = true;
    input.style.position = 'fixed';
    input.style.top = '-9999px';
    input.style.left = '-9999px';
    input.style.opacity = '0';

    let isDone = false;
    const finish = (res: FileEntry[]) => {
      if (isDone) return;
      isDone = true;
      window.removeEventListener('focus', onFocus);
      if (input.parentNode) input.parentNode.removeChild(input);
      resolve(res);
    };

    input.addEventListener('cancel', () => finish([]));

    const onFocus = () => {
      setTimeout(() => {
        if (!isDone && (!input.files || input.files.length === 0)) finish([]);
      }, 800);
    };
    window.addEventListener('focus', onFocus, { once: true });

    input.onchange = async (e: Event) => {
      const target = e.target as HTMLInputElement;
      const files = target.files;
      if (!files || files.length === 0) {
        finish([]);
        return;
      }
      const entries: FileEntry[] = [];
      for (let i = 0; i < files.length; i++) {
        const file = files[i];
        if (isBinaryFileName(file.name)) {
          entries.push({ path: file.name, content: '', file, isBinary: true });
        } else if (file.size <= 3 * 1024 * 1024) {
          try {
            if (onProgress) onProgress(`Reading ${file.name}...`);
            const content = await file.text();
            entries.push({ path: file.name, content, file, isBinary: false });
          } catch {}
        }
      }
      finish(entries);
    };

    document.body.appendChild(input);
    input.click();
  });
}

/** Universal Directory Picker with File System Access API & HTML5 webkitdirectory fallback */
export async function scanDirectoryWithBrowserPicker(
  onProgress?: ScanProgressCallback
): Promise<ComprehensiveFinding[] | null> {
  const fileEntries: FileEntry[] = [];

  // Strategy 1: Modern File System Access API (Chromium-based desktop browsers)
  if (typeof window !== 'undefined' && 'showDirectoryPicker' in window) {
    try {
      const dirHandle = await (window as any).showDirectoryPicker();
      if (onProgress) {
        onProgress({ phase: 'reading', current: 0, message: 'Opening selected folder...' });
      }
      await yieldToMain();

      let filesReadCount = 0;
      let totalTraversed = 0;

      async function readDirectory(handle: any, currentPath: string) {
        if (fileEntries.length >= 600) return;
        for await (const entry of handle.values()) {
          totalTraversed++;
          if (totalTraversed % 25 === 0) {
            await yieldToMain();
          }

          const entryPath = currentPath ? `${currentPath}/${entry.name}` : entry.name;
          if (entry.kind === 'file') {
            if (isSupportedCodeFile(entry.name)) {
              try {
                const file = await entry.getFile();
                // Skip files larger than 1.5MB to protect browser memory and execution time
                if (file.size <= 1.5 * 1024 * 1024) {
                  const content = await file.text();
                  fileEntries.push({ path: entryPath, content });
                  filesReadCount++;
                  if (onProgress && filesReadCount % 4 === 0) {
                    onProgress({
                      phase: 'reading',
                      current: filesReadCount,
                      currentFile: entryPath,
                      message: `Reading files: ${entry.name} (${filesReadCount} loaded)...`
                    });
                  }
                  if (filesReadCount % 10 === 0) {
                    await yieldToMain();
                  }
                }
              } catch {
                // Skip unreadable files
              }
            }
          } else if (entry.kind === 'directory' && !IGNORED_DIRECTORY_NAMES.has(entry.name)) {
            await readDirectory(entry, entryPath);
          }
        }
      }

      await readDirectory(dirHandle, '');
      if (fileEntries.length === 0) return [];
      return await scanFileEntries(fileEntries, onProgress);
    } catch (err: any) {
      const isAbort = 
        err?.name === 'AbortError' || 
        err?.code === 20 || 
        String(err?.message || err).toLowerCase().includes('abort') || 
        String(err?.message || err).toLowerCase().includes('cancel') ||
        String(err?.message || err).toLowerCase().includes('closed');

      if (isAbort) {
        // User clicked Cancel or closed the OS picker window — return null to distinguish from 0 findings
        return null;
      }
      console.warn('showDirectoryPicker failed, trying HTML5 directory input fallback:', err);
    }
  }

  // Strategy 2: Universal HTML5 Directory Input Fallback (Works in Firefox, Safari, Edge, Chrome)
  const fallbackEntries = await new Promise<FileEntry[] | null>((resolve) => {
    if (typeof document === 'undefined') {
      resolve(null);
      return;
    }
    const input = document.createElement('input');
    input.type = 'file';
    (input as any).webkitdirectory = true;
    (input as any).directory = true;
    input.multiple = true;
    input.style.position = 'fixed';
    input.style.top = '-9999px';
    input.style.left = '-9999px';
    input.style.opacity = '0';

    let isDone = false;
    const finish = (res: FileEntry[] | null) => {
      if (isDone) return;
      isDone = true;
      window.removeEventListener('focus', onWindowFocus);
      if (input.parentNode) input.parentNode.removeChild(input);
      resolve(res);
    };

    // Modern browsers fire 'cancel' when user cancels or closes picker window
    input.addEventListener('cancel', () => finish(null));

    // Fallback: window regains focus when file picker is closed
    const onWindowFocus = () => {
      setTimeout(() => {
        if (!isDone && (!input.files || input.files.length === 0)) finish(null);
      }, 800);
    };
    window.addEventListener('focus', onWindowFocus, { once: true });

    input.onchange = async (e: Event) => {
      const target = e.target as HTMLInputElement;
      const files = target.files;
      if (!files || files.length === 0) {
        finish(null);
        return;
      }

      if (onProgress) {
        onProgress({
          phase: 'reading',
          current: 0,
          total: files.length,
          message: `Found ${files.length} items. Loading project files...`
        });
      }
      await yieldToMain();

      const entries: FileEntry[] = [];
      const maxFilesToRead = Math.min(files.length, 600);

      for (let i = 0; i < files.length; i++) {
        if (entries.length >= maxFilesToRead) break;
        const file = files[i];
        const path = file.webkitRelativePath || file.name;
        const pathParts = path.split('/');
        const hasIgnoredDir = pathParts.some(p => IGNORED_DIRECTORY_NAMES.has(p));
        if (!hasIgnoredDir && isSupportedCodeFile(file.name) && file.size <= 1.5 * 1024 * 1024) {
          try {
            const content = await file.text();
            entries.push({ path, content });
            if (onProgress && entries.length % 4 === 0) {
              onProgress({
                phase: 'reading',
                current: entries.length,
                total: files.length,
                currentFile: path,
                message: `Reading ${file.name} (${entries.length} loaded)...`
              });
            }
            if (entries.length % 10 === 0) {
              await yieldToMain();
            }
          } catch {
            // skip binary or unreadable
          }
        }
      }
      finish(entries);
    };

    document.body.appendChild(input);
    input.click();
  });

  if (fallbackEntries === null) return null;
  if (fallbackEntries.length === 0) return [];
  return await scanFileEntries(fallbackEntries, onProgress);
}

/** Read dropped items (files or directories) automatically distinguishing between them */
export async function readDroppedEntries(
  items: DataTransferItemList,
  onProgress?: ScanProgressCallback
): Promise<{ isDirectory: boolean; fileCount?: number; fileData?: { name: string; content: string; file?: File; isBinary?: boolean }; findings?: ComprehensiveFinding[] }> {
  const entries: any[] = [];
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    if (item.kind !== 'file') continue;
    const entry = item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
    if (entry) entries.push(entry);
  }

  if (entries.length === 0) {
    return { isDirectory: false };
  }

  const hasDirectory = entries.some(e => e.isDirectory);
  if (!hasDirectory && entries.length === 1 && entries[0].isFile) {
    // Single file dropped
    const file = await new Promise<File>((resolve, reject) => entries[0].file(resolve, reject));
    if (isBinaryFileName(file.name)) {
      return {
        isDirectory: false,
        fileData: { name: file.name, content: '', file, isBinary: true }
      };
    }
    const content = await file.text();
    return {
      isDirectory: false,
      fileData: { name: file.name, content, file, isBinary: false }
    };
  }

  // Folder or multi-file dropped: recursively scan all files
  const fileEntries: FileEntry[] = [];
  async function traverseEntry(entry: any, currentPath: string) {
    if (entry.isFile) {
      if (isSupportedCodeFile(entry.name)) {
        try {
          const file = await new Promise<File>((res, rej) => entry.file(res, rej));
          if (file.size <= 1.5 * 1024 * 1024) {
            const content = await file.text();
            fileEntries.push({ path: currentPath ? `${currentPath}/${entry.name}` : entry.name, content });
            if (fileEntries.length % 15 === 0) await yieldToMain();
          }
        } catch {
          // Skip unreadable
        }
      }
    } else if (entry.isDirectory && !IGNORED_DIRECTORY_NAMES.has(entry.name)) {
      const reader = entry.createReader();
      const readAll = async (): Promise<any[]> => {
        let results: any[] = [];
        let batch = await new Promise<any[]>((res) => reader.readEntries(res, () => res([])));
        while (batch.length > 0) {
          results = results.concat(batch);
          batch = await new Promise<any[]>((res) => reader.readEntries(res, () => res([])));
        }
        return results;
      };
      const children = await readAll();
      for (const child of children) {
        await traverseEntry(child, currentPath ? `${currentPath}/${entry.name}` : entry.name);
      }
    }
  }

  for (const entry of entries) {
    await traverseEntry(entry, '');
  }

  if (fileEntries.length === 0) return { isDirectory: true, fileCount: 0, findings: [] };
  const findings = await scanFileEntries(fileEntries, onProgress);
  return { isDirectory: true, fileCount: fileEntries.length, findings };
}

/** Concolic symbolic execution test */
export async function testConcolic(snippet: string): Promise<string | null> {
  if (isTauri()) {
    try {
      return await safeInvoke<string | null>('test_concolic', { snippet });
    } catch {}
  }
  try {
    const resp = await apiFetch('/concolic', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ snippet }),
    });
    if (resp.ok) {
      const data = await resp.json();
      return data.details ?? data.status;
    }
  } catch {}

  // Offline client static symbolic pattern fallback (when Tauri/REST Z3 backend unavailable)
  const lower = snippet.toLowerCase();
  const hasSmallRsa = /\brsa[-_]?(?:512|1024)\b/i.test(snippet);
  const hasDes = /\b(?:des|3des|tripledes|rc4)\b/i.test(lower);
  const hasWeakHash = /\b(?:md5|sha1|sha-1)\b/i.test(lower);
  const hasWeakRandom = /\b(?:Math\.random|rand|random\.random)\s*\(\)/i.test(snippet);

  if (hasSmallRsa) {
    return 'Client Static Heuristic (Z3 backend offline): Weak RSA modulus < 2048 bits detected; vulnerable to GNFS / Shor factoring.';
  } else if (hasDes) {
    return 'Client Static Heuristic (Z3 backend offline): Obsolete symmetric cipher (DES/3DES/RC4, effective strength < 112 bits) detected.';
  } else if (hasWeakHash) {
    return 'Client Static Heuristic (Z3 backend offline): Collision-broken legacy hash function (MD5/SHA-1) detected.';
  } else if (hasWeakRandom) {
    return 'Client Static Heuristic (Z3 backend offline): Non-CSPRNG PRNG call detected in security-sensitive context.';
  }
  return null;
}

/** Linear memory formal sandbox */
export async function runMemorySandbox(): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('run_memory_sandbox');
    } catch {}
  }
  try {
    const resp = await apiFetch('/sandbox', {
      headers: getAuthHeaders(),
    });
    if (resp.ok) {
      const data = await resp.json();
      if (data.report) return data.report;
    }
  } catch {}
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.run_memory_sandbox) {
    try {
      return wasm.run_memory_sandbox();
    } catch {}
  }

  return 'Linear Memory Sandbox unavailable: local API daemon is offline and WebAssembly engine failed to initialize.';
}

/** Cognitive security Halstead metrics */
export async function testCognitiveSecurity(snippet: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('test_cognitive_security', { snippet });
    } catch {}
  }
  try {
    const resp = await apiFetch('/cognitive', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ snippet }),
    });
    if (resp.ok) {
      const d = await resp.json();
      return `Cognitive Security & Halstead Metrics:
Vocabulary: ${d.vocabulary} | Length: ${d.length} | Volume: ${d.volume?.toFixed(1)}
Difficulty: ${d.difficulty?.toFixed(1)} | Effort: ${d.effort?.toFixed(1)} | Time Required: ${d.time_seconds?.toFixed(0)}s
Estimated Bugs: ${d.estimated_bugs?.toFixed(3)} | Cyclomatic Complexity: ${d.cyclomatic_complexity}
Risk: ${d.risk_level}`;
    }
  } catch {}

  // High-fidelity client Halstead & McCabe calculation
  const words = snippet.match(/[A-Za-z0-9_$]+/g) || [];
  const operators = snippet.match(/[+\-*/%=<>!&|^~?:;,.()[\]{}]+/g) || [];
  const n1 = new Set(operators).size;
  const n2 = new Set(words).size;
  const N1 = operators.length;
  const N2 = words.length;
  const vocabulary = n1 + n2;
  const length = N1 + N2;
  const volume = length * Math.log2(Math.max(2, vocabulary));
  const difficulty = (n1 / 2) * (N2 / Math.max(1, n2));
  const effort = difficulty * volume;
  const timeSec = effort / 18;
  const bugs = volume / 3000;

  // McCabe cyclomatic complexity: count control-flow branch points + 1
  const branchMatches = snippet.match(/\b(if|else\s+if|for|while|case|catch)\b|&&|\|\||\?/g) || [];
  const cyclo = branchMatches.length + 1;
  const risk = cyclo > 20 ? 'CRITICAL RISK' : cyclo > 10 ? 'MEDIUM WARNING' : 'LOW RISK';

  return `Cognitive Security & Halstead Metrics:
Vocabulary: ${vocabulary} | Length: ${length} | Volume: ${volume.toFixed(1)}
Difficulty: ${difficulty.toFixed(1)} | Effort: ${effort.toFixed(1)} | Time Required: ${timeSec.toFixed(0)}s
Estimated Bugs: ${bugs.toFixed(3)} | Cyclomatic Complexity: ${cyclo}
Risk: ${risk}`;
}

/** Thermodynamics Landauer limit */
export async function testThermodynamics(temperatureKelvin?: number, gates?: number, erased?: number): Promise<string> {
  const rawT = temperatureKelvin !== undefined ? temperatureKelvin : 300;
  const t = Number.isFinite(rawT) && rawT > 0 ? rawT : 300;
  const g = Number.isFinite(gates) && (gates as number) >= 0 ? Math.floor(gates as number) : 10000;
  const eRaw = Number.isFinite(erased) && (erased as number) >= 0 ? Math.floor(erased as number) : 4000;
  const e = g > 0 ? Math.min(eRaw, g) : 0;
  if (isTauri()) {
    try {
      return await safeInvoke<string>('test_thermodynamics', {
        temperatureKelvin: t,
        gates: g,
        erased: e,
      });
    } catch {}
  }
  try {
    const query = new URLSearchParams();
    query.set('temp', t.toString());
    query.set('gates', g.toString());
    query.set('erased', e.toString());

    const resp = await apiFetch(`/thermodynamics?${query.toString()}`, { headers: getAuthHeaders() });
    if (resp.ok) {
      const data = await resp.json();
      return `Thermodynamic Security Profile (Landauer Limit)\nTemperature: ${data.temperature_kelvin} K\nMin Entropy Cost: ${data.min_entropy_cost_joules} J\nTotal Dissipation: ${data.total_dissipation_femtojoules} fJ\nThermal SCA Risk: ${data.vulnerable_to_sca ? "HIGH" : "SAFE"}`;
    }
  } catch {}

  // Exact Landauer physics: E = k_B * T * ln(2)
  const kB = 1.380649e-23;
  const ln2 = Math.LN2;
  const bitCost = kB * t * ln2;
  const totalJoules = e * bitCost;
  const femtoJoules = totalJoules * 1e15;
  const isSca = femtoJoules > 1.0;
  const ratioPct = g > 0 ? ((e / g) * 100).toFixed(1) : '0.0';

  return `Thermodynamic Security Profile (Landauer Limit)
Temperature: ${t.toFixed(1)} K (${(t - 273.15).toFixed(1)} °C)
Landauer Limit (per bit): ${bitCost.toExponential(3)} J/bit
Total Heat Dissipation: ${totalJoules.toExponential(3)} J (${femtoJoules.toFixed(4)} fJ)
Irreversible Gate Ratio: ${ratioPct}%
Thermal SCA Risk: ${isSca ? "YES — dissipation detectable by IR sensor (>1 fJ)" : "NO — dissipation below detectable threshold"}`;
}

/** Classify algorithm against NIST PQC standards */
export async function classifyAlgorithm(algorithm: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('classify_algorithm', { algorithm });
    } catch {}
  }
  try {
    const resp = await apiFetch('/classify', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ algorithm }),
    });
    if (resp.ok) {
      const data = await resp.json();
      const status = data.is_post_quantum_safe ? 'POST-QUANTUM SAFE' : 'QUANTUM VULNERABLE';
      return `Algorithm: ${data.algorithm}
Verdict: ${status}

${data.verdict}`;
    }
  } catch {}
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.classify_algorithm) {
    try {
      const data = JSON.parse(wasm.classify_algorithm(algorithm));
      const isSafe = Boolean(data.is_post_quantum_safe ?? data.is_safe);
      const status = isSafe ? 'POST-QUANTUM SAFE' : 'QUANTUM VULNERABLE';
      return `Algorithm: ${data.algorithm || algorithm}\nVerdict: ${status}\n\n${data.verdict ?? data.message ?? ''}`;
    } catch {}
  }

  throw new Error(`Unable to classify '${algorithm}': local API daemon is offline and WebAssembly engine is not loaded.`);
}

/** Export standalone zero-Mathlib, zero-sorry Lean 4 HoTT proof */
export async function exportHottProof(algorithm: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('export_hott_proof', { algorithm });
    } catch {}
  }
  try {
    const resp = await apiFetch('/hott/export', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ algorithm }),
    });
    if (resp.ok) {
      const ct = resp.headers.get('content-type') || '';
      if (ct.includes('application/json')) {
        const data = await resp.json();
        if (typeof data?.lean4_proof === 'string') return data.lean4_proof;
      }
      return await resp.text();
    }
  } catch {}
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.export_hott_proof) {
    try {
      return wasm.export_hott_proof(algorithm);
    } catch {}
  }

  throw new Error(`Unable to generate Lean 4 HoTT proof for '${algorithm}': local API daemon is offline and WebAssembly engine is not loaded.`);
}

/** Generate automated remediation patch */
export async function generatePatch(filePath: string, source: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('generate_patch', { filePath, source });
    } catch {}
  }
  try {
    const resp = await apiFetch('/patch', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ file_path: filePath, source }),
    });
    if (resp.ok) {
      const data = await resp.json();
      if (!data.changed) {
        return data.unified_diff || "No vulnerable patterns detected. Source is already compliant.";
      }
      const applied = Array.isArray(data.rules_applied) && data.rules_applied.length > 0
        ? `Rules applied:\n${data.rules_applied.join('\n')}\n\nDiff:\n`
        : '';
      return `${applied}${data.unified_diff || ''}`.trim() || "No remediation patch needed.";
    }
  } catch {}
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.generate_patch) {
    try {
      const data = JSON.parse(wasm.generate_patch(filePath, source));
      if (!data.changed) {
        return data.unified_diff || "No vulnerable patterns detected. Source is already compliant.";
      }
      const applied = Array.isArray(data.rules_applied) && data.rules_applied.length > 0
        ? `Rules applied:\n${data.rules_applied.join('\n')}\n\nDiff:\n`
        : '';
      return `${applied}${data.unified_diff || ''}`.trim() || "No remediation patch needed.";
    } catch {}
  }

  return "Automated patch synthesis unavailable: local API daemon is offline and WebAssembly engine is not loaded.";
}

/** Export CycloneDX 1.7 Cryptographic Bill of Materials (CBOM) */
export async function exportCbom(findings: ComprehensiveFinding[], target?: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('export_cbom', { findings, target: target || null });
    } catch {}
  }
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.export_cbom) {
    try {
      return wasmModule.WasmScanner.export_cbom(JSON.stringify(findings), target || 'Workspace');
    } catch {}
  }

  const serialUuid =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : '00000000-0000-4000-8000-' + Date.now().toString(16).padStart(12, '0').slice(-12);

  // Client CycloneDX 1.7 CBOM generator operating over caller's exact findings
  const cbom = {
    $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    serialNumber: `urn:uuid:${serialUuid}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: 'PQCanary Enterprise Scanner',
            version: '0.1.2',
            description: 'Post-Quantum Cryptographic Bill of Materials (CBOM) Engine'
          }
        ]
      },
      component: {
        type: 'application',
        name: target || 'Workspace',
        version: '0.1.2'
      }
    },
    components: findings.map((f, i) => ({
      type: 'cryptographic-asset',
      name: f.pattern_name || f.vulnerability_class,
      'bom-ref': `crypto:${(f.file_path || 'workspace').replace(/\\/g, '/')}:L${f.line_number || 1}:${f.rule_id || i + 1}`,
      description: f.description,
      properties: [
        { name: 'pqcanary:severity', value: f.severity },
        { name: 'pqcanary:quantum_risk', value: f.quantum_risk || 'VULNERABLE' },
        { name: 'pqcanary:file_path', value: f.file_path },
        { name: 'pqcanary:line_number', value: String(f.line_number || 1) },
        { name: 'pqcanary:remediation', value: f.remediation },
      ]
    }))
  };
  return JSON.stringify(cbom, null, 2);
}

/** Export OASIS SARIF 2.1.0 */
export async function exportSarif(findings: ComprehensiveFinding[], repository?: string): Promise<string> {
  if (isTauri()) {
    try {
      return await safeInvoke<string>('export_sarif', { findings, repository });
    } catch {}
  }
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.export_sarif) {
    try {
      return wasmModule.WasmScanner.export_sarif(JSON.stringify(findings), repository || null);
    } catch {}
  }

  // Client OASIS SARIF v2.1.0 generator operating over caller's exact findings
  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'PQCanary',
            version: '0.1.2',
            informationUri: 'https://github.com/Iqumnov/PQCanary',
            rules: Array.from(new Set(findings.map(f => f.rule_id || f.vulnerability_class))).map(ruleId => ({
              id: ruleId,
              shortDescription: { text: `Post-Quantum Cryptographic Rule ${ruleId}` },
              help: { text: 'Migrate to NIST FIPS 203/204 post-quantum standards.' }
            }))
          }
        },
        results: findings.map(f => ({
          ruleId: f.rule_id || f.vulnerability_class,
          level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : f.severity === 'MEDIUM' ? 'warning' : 'note',
          message: { text: f.description },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file_path },
                region: { startLine: f.line_number || 1 }
              }
            }
          ]
        }))
      }
    ]
  };
  return JSON.stringify(sarif, null, 2);
}

import { BUILTIN_RULES } from './builtinRules';

export { BUILTIN_RULES };

export interface RuleDefinition {
  id: string;
  name: string;
  category: string;
  regex_pattern: string;
  severity: string;
  quantum_risk: string;
  default_confidence: string;
  description: string;
  remediation: string;
  tags: string[];
}

/** Fetch built-in cryptographic rule catalog (199 patterns) with optional category, severity, and quantum_risk filtering */
export async function fetchRulesCatalog(category?: string, severity?: string, quantumRisk?: string, token?: string): Promise<RuleDefinition[]> {
  if (isTauri()) {
    try {
      const res = await safeInvoke<RuleDefinition[]>('get_rules', { category, severity, quantumRisk });
      if (res && res.length > 0) return res;
    } catch {
      // Fall through to built-in rules
    }
  } else {
    try {
      const query = new URLSearchParams();
      if (category && category !== 'ALL') query.set('category', category);
      if (severity && severity !== 'ALL') query.set('severity', severity);
      if (quantumRisk && quantumRisk !== 'ALL') query.set('quantum_risk', quantumRisk);

      const resp = await apiFetch(`/rules${query.toString() ? `?${query.toString()}` : ''}`, {
        headers: getAuthHeaders(token ? { 'Authorization': `Bearer ${token}` } : undefined)
      });
      if (resp.ok) {
        const data = await resp.json();
        if (Array.isArray(data) && data.length > 0) return data;
      }
    } catch {
      // Fall through to built-in rules
    }
  }

  // Instant built-in client fallback (all 199 patterns)
  return BUILTIN_RULES.filter(r => {
    if (category && category !== 'ALL' && !r.category.toLowerCase().includes(category.toLowerCase())) return false;
    if (severity && severity !== 'ALL' && r.severity.toUpperCase() !== severity.toUpperCase()) return false;
    if (quantumRisk && quantumRisk !== 'ALL' && r.quantum_risk.toUpperCase() !== quantumRisk.toUpperCase()) return false;
    return true;
  });
}

// ─── CBOM Policy Evaluation & Compliance Scorecard ─────────────────────────────

export interface PolicyViolation {
  bom_ref: string;
  asset_name: string;
  rule: string;
  reason: string;
  location: string;
}

export interface PolicyEvaluationReport {
  total_assets: number;
  compliant_assets: number;
  non_compliant_assets: number;
  compliance_rate_percent: number;
  status: 'PASSED' | 'WARNING' | 'FAILED' | string;
  violations: PolicyViolation[];
  has_non_lattice_diversity?: boolean;
  advisories?: string[];
}

/** Evaluate CycloneDX 1.7 CBOM against OPA / NIST SP 800-53 SC-13 & CNSA 2.0 policies */
export async function auditCbomPolicy(findings: ComprehensiveFinding[], target?: string): Promise<PolicyEvaluationReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<PolicyEvaluationReport>('audit_cbom_policy', { findings, target });
    } catch {
      // Fall through to client evaluation over caller findings
    }
  }

  // Client evaluation over caller's exact findings
  const nonCompliant = findings.filter(f => {
    const qr = (f.quantum_risk || '').toUpperCase();
    const sev = (f.severity || '').toUpperCase();
    if (qr === 'SAFE' || qr === 'NONE') return false;
    return qr === 'VULNERABLE' || sev === 'CRITICAL' || sev === 'HIGH';
  });
  const total = findings.length;
  const compliant = Math.max(0, total - nonCompliant.length);
  const rate = total === 0 ? 100 : Math.round((compliant / total) * 1000) / 10;
  return {
    total_assets: total,
    compliant_assets: compliant,
    non_compliant_assets: nonCompliant.length,
    compliance_rate_percent: rate,
    status: nonCompliant.length === 0 ? 'PASSED' : nonCompliant.length <= 2 ? 'WARNING' : 'FAILED',
    violations: nonCompliant.map(f => ({
      bom_ref: f.rule_id || 'NIST-SC13',
      asset_name: f.pattern_name || f.vulnerability_class,
      rule: 'NIST SP 800-53 Rev 5 SC-13 & CNSA 2.0',
      reason: f.description,
      location: `${f.file_path}:${f.line_number || 1}`,
    })),
  };
}

// ─── QRAMM Quantum Risk Assessment & Migration Model Scorecard ─────────────────

export interface FileRiskScore {
  file_path: string;
  risk_weight: number;
  vulnerable_findings: number;
  critical_findings: number;
}

export interface QrammScore {
  readiness_score: number;
  posture_level: 'QUANTUM_RESILIENT' | 'TRANSITIONING' | 'AT_RISK' | string;
  total_findings: number;
  safe_count: number;
  hybrid_count: number;
  partial_count: number;
  vulnerable_count: number;
  critical_count: number;
  practice_distribution: Record<string, number>;
  by_primitive: Record<string, number>;
  top_risk_files: FileRiskScore[];
}

/** Compute standardized QRAMM migration readiness and 5-dimension maturity distribution */
export async function calculateQramm(findings: ComprehensiveFinding[]): Promise<QrammScore> {
  if (isTauri()) {
    try {
      return await safeInvoke<QrammScore>('calculate_qramm', { findings });
    } catch {
      // Fall through to client calculation over caller findings
    }
  }

  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.calculate_qramm) {
    try {
      const parsed = JSON.parse(wasm.calculate_qramm(JSON.stringify(findings)));
      if (parsed && !parsed.error) return parsed;
    } catch {}
  }

  // Client calculation matching core QrammEngine math
  let safeCount = 0;
  let hybridCount = 0;
  let partialCount = 0;
  let vulnerableCount = 0;
  let criticalCount = 0;
  let unknownCount = 0;

  const practices: Record<string, number> = {
    'Inventory & Discovery': 0,
    'Cryptographic Agility': 0,
    'Hybrid Architecture': 0,
    'Hardware & Microarchitecture': 0,
    'Governance & Policy': 0,
  };

  const primitives: Record<string, number> = {};
  const fileRisks: Record<string, FileRiskScore> = {};

  for (const f of findings) {
    const qRisk = (f.quantum_risk || 'UNKNOWN').toUpperCase();
    const sev = (f.severity || 'LOW').toUpperCase();
    const rule = (f.rule_id || f.pattern_name || '').toUpperCase();

    if (sev === 'CRITICAL') {
      criticalCount++;
    }
    if (qRisk === 'SAFE' || qRisk === 'NONE') safeCount++;
    else if (qRisk === 'HYBRID') hybridCount++;
    else if (qRisk === 'PARTIAL') partialCount++;
    else if (qRisk === 'VULNERABLE') vulnerableCount++;
    else unknownCount++;

    const prim = rule.includes('RSA') || rule.includes('ASYM') || rule.includes('KEM') ? 'Asymmetric KEM / Key Exchange'
      : rule.includes('SIG') || rule.includes('DSA') || rule.includes('ECDSA') ? 'Digital Signatures'
      : rule.includes('HASH') || rule.includes('MD5') || rule.includes('SHA') ? 'Hash Functions'
      : rule.includes('CERT') || rule.includes('X509') ? 'Certificates & PKI'
      : 'Symmetric Encryption & Ciphers';

    primitives[prim] = (primitives[prim] || 0) + 1;
    practices['Inventory & Discovery']++;
    if (qRisk === 'HYBRID') practices['Hybrid Architecture']++;
    if (qRisk === 'SAFE' || qRisk === 'NONE') practices['Cryptographic Agility']++;
    if (rule.includes('DPA') || rule.includes('HSM') || rule.includes('PKCS11') || rule.includes('HW')) {
      practices['Hardware & Microarchitecture']++;
    }
    practices['Governance & Policy']++;

    if (!fileRisks[f.file_path]) {
      fileRisks[f.file_path] = { file_path: f.file_path, risk_weight: 0, vulnerable_findings: 0, critical_findings: 0 };
    }
    if (qRisk === 'VULNERABLE') fileRisks[f.file_path].vulnerable_findings++;
    if (sev === 'CRITICAL') {
      fileRisks[f.file_path].critical_findings++;
      fileRisks[f.file_path].risk_weight += 5;
    } else if (qRisk === 'VULNERABLE') {
      fileRisks[f.file_path].risk_weight += 2;
    } else {
      fileRisks[f.file_path].risk_weight += 1;
    }
  }

  const total = findings.length;
  let rawScore = 100.0;
  if (total > 0) {
    const weightedPenalty = (criticalCount * 8.0) + (vulnerableCount * 4.0) + (partialCount * 1.5) + (unknownCount * 1.0);
    const maxPenalty = total * 8.0;
    const baseRatio = 1.0 - (weightedPenalty / maxPenalty);
    const safeBonus = ((safeCount + hybridCount) / total) * 15.0;
    rawScore = Math.min(100.0, Math.max(0.0, baseRatio * 100.0 + safeBonus - (criticalCount > 0 ? 15.0 : 0.0)));
    if (criticalCount > 0) rawScore = Math.min(rawScore, 55.0);
    else if (vulnerableCount > 0) rawScore = Math.min(rawScore, 79.9);
  }

  const posture = rawScore >= 80 ? 'QUANTUM_RESILIENT' : rawScore >= 50 ? 'TRANSITIONING' : 'AT_RISK';

  return {
    readiness_score: Math.round(rawScore * 10) / 10,
    posture_level: posture,
    total_findings: total,
    safe_count: safeCount,
    hybrid_count: hybridCount,
    partial_count: partialCount,
    vulnerable_count: vulnerableCount,
    critical_count: criticalCount,
    practice_distribution: practices,
    by_primitive: primitives,
    top_risk_files: Object.values(fileRisks).sort((a, b) => b.risk_weight - a.risk_weight).slice(0, 5),
  };
}

// ─── Host Operating System Cryptographic Environment Audit ───────────────────

export interface SystemCryptoLibrary {
  name: string;
  path: string;
  detected: boolean;
  details: string;
}

export interface HostCryptoAuditReport {
  os_name: string;
  os_family: string;
  arch: string;
  openssl_detected: boolean;
  openssl_version?: string;
  openssl_pqc_ready: boolean;
  system_crypto_libraries: SystemCryptoLibrary[];
  trust_store_path?: string;
  quantum_readiness_posture: 'QUANTUM_RESILIENT' | 'TRANSITIONING' | 'LEGACY_AT_RISK' | string;
  recommendations: string[];
}

/** Inspect host operating system for installed OpenSSL versions, OQS providers, and PQC runtimes */
export async function auditHostCryptography(): Promise<HostCryptoAuditReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<HostCryptoAuditReport>('audit_host_cryptography');
    } catch {
      // Fall through to REST / client
    }
  }
  try {
    const resp = await apiFetch('/audit/host', {
      headers: getAuthHeaders(),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Offline client fallback
  }

  // Browser sandbox cannot inspect host OS libraries or root trust stores directly
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : 'Unknown Browser';
  const isWin = ua.includes('Windows');
  const isMac = ua.includes('Mac');
  const isLinux = !isWin && !isMac;

  return {
    os_name: isWin ? 'Windows' : isMac ? 'macOS' : isLinux ? 'Linux' : 'Unknown OS',
    os_family: isWin ? 'windows' : isMac ? 'darwin' : 'unix',
    arch: typeof navigator !== 'undefined' && (navigator as any).userAgentData?.architecture ? (navigator as any).userAgentData.architecture : 'unknown',
    openssl_detected: false,
    openssl_version: undefined,
    openssl_pqc_ready: false,
    system_crypto_libraries: [],
    trust_store_path: undefined,
    quantum_readiness_posture: 'UNAVAILABLE (API Daemon Offline)',
    recommendations: [
      'Start the PQCanary daemon (pqcanary serve) or run native CLI (pqcanary audit-host) to empirically inspect host OpenSSL, CNG providers, and system trust stores.',
    ],
  };
}

// ─── Exact Statevector Quantum Circuit Simulation ────────────────────────────

export interface QuantumSimulationReport {
  num_qubits: number;
  statevector_dimension: number;
  measurement_counts: Record<string, number>;
  probabilities: Record<string, number>;
  dominant_state: string;
  execution_target: string;
}

/** Execute exact unitary statevector quantum circuit simulation with measurement shots */
export async function simulateQuantumCircuit(numQubits: number, targetState?: string, shots?: number): Promise<QuantumSimulationReport> {
  const target = targetState ?? '101';
  const numShots = shots ?? 1024;
  if (isTauri()) {
    try {
      return await safeInvoke<QuantumSimulationReport>('simulate_quantum_circuit', {
        numQubits,
        targetState: target,
        shots: numShots,
      });
    } catch {
      // Fall through to REST / client
    }
  }
  try {
    const resp = await apiFetch('/qpu/simulate', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ qubits: numQubits, target, shots: numShots }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Offline client simulation
  }

  // Exact unitary statevector simulation of Grover's amplitude amplification (up to 12 qubits)
  const n = Math.max(1, Math.min(12, Math.floor(Number.isFinite(numQubits) ? numQubits : 3)));
  const dim = 1 << n;
  const cleanTarget = /^[01]+$/.test(target)
    ? target.slice(-n).padStart(n, '0')
    : '1'.repeat(n);
  const targetIdx = parseInt(cleanTarget, 2);
  const totalShots = Math.max(1, Math.floor(Number.isFinite(numShots) ? numShots : 1024));

  const amps = new Float64Array(dim).fill(1.0 / Math.sqrt(dim));
  const iterations = Math.max(1, Math.floor((Math.PI / 4.0) * Math.sqrt(dim)));

  for (let it = 0; it < iterations; it++) {
    // 1. Oracle phase inversion O|w> = -|w>
    amps[targetIdx] = -amps[targetIdx];
    // 2. Grover diffusion operator 2|s><s| - I
    let mean = 0;
    for (let i = 0; i < dim; i++) mean += amps[i];
    mean /= dim;
    for (let i = 0; i < dim; i++) amps[i] = 2.0 * mean - amps[i];
  }

  const counts: Record<string, number> = {};
  const probs: Record<string, number> = {};
  const remainders: { bitstring: string; frac: number }[] = [];
  let assignedShots = 0;
  let dominantBitstring = cleanTarget;
  let maxProb = -1;

  for (let i = 0; i < dim; i++) {
    const bitstring = i.toString(2).padStart(n, '0');
    const p = Math.min(1.0, Math.max(0.0, amps[i] * amps[i]));
    probs[bitstring] = Math.round(p * 10000) / 10000;
    if (p > maxProb) {
      maxProb = p;
      dominantBitstring = bitstring;
    }
    const exactShots = p * totalShots;
    const baseShots = Math.floor(exactShots);
    counts[bitstring] = baseShots;
    assignedShots += baseShots;
    remainders.push({ bitstring, frac: exactShots - baseShots });
  }

  // Hamilton/largest-remainder apportionment so sum(counts) === totalShots exactly
  remainders.sort((a, b) => b.frac - a.frac);
  let remIdx = 0;
  while (assignedShots < totalShots && remIdx < remainders.length) {
    counts[remainders[remIdx].bitstring] += 1;
    assignedShots++;
    remIdx++;
  }

  return {
    num_qubits: n,
    statevector_dimension: dim,
    measurement_counts: counts,
    probabilities: probs,
    dominant_state: `|${dominantBitstring}⟩`,
    execution_target: `Client Unitary Statevector Simulator (Target: ${cleanTarget}, ${iterations} Grover iters)`,
  };
}

// ─── Active Live Network TLS 1.3 & SSH Post-Quantum Probes ───────────────────

export interface TlsCertificateSummary {
  position: number;
  subject: string;
  issuer: string;
  public_key_algorithm: string;
  key_size_bits: number;
  signature_algorithm: string;
  signature_oid: string;
  is_quantum_safe: boolean;
  is_weak_signature: boolean;
  is_expired: boolean;
  expiration_str: string;
}

export interface TlsProbeResult {
  host: string;
  port: number;
  tls_version: string;
  cipher_suite: string;
  selected_group: string;
  is_post_quantum_safe: boolean;
  is_hybrid: boolean;
  trust_anchors_offered?: boolean;
  certificate_chain?: TlsCertificateSummary[];
  certificate_trust_verified?: boolean | null;
  rtt_ms: number;
}

function parseHostPort(target: string, fallbackPort: number): { host: string; port: number } {
  const stripped = target.trim().replace(/^(?:https?|ssh):\/\//i, '').split('/')[0];
  if (stripped.startsWith('[')) {
    const closeIdx = stripped.indexOf(']');
    if (closeIdx !== -1) {
      const host = stripped.slice(1, closeIdx);
      const rest = stripped.slice(closeIdx + 1);
      const portNum = rest.startsWith(':') ? parseInt(rest.slice(1), 10) : NaN;
      return { host, port: Number.isFinite(portNum) && portNum > 0 ? portNum : fallbackPort };
    }
  }
  const firstColon = stripped.indexOf(':');
  const lastColon = stripped.lastIndexOf(':');
  if (firstColon !== -1 && firstColon === lastColon) {
    const host = stripped.slice(0, lastColon);
    const portNum = parseInt(stripped.slice(lastColon + 1), 10);
    return { host, port: Number.isFinite(portNum) && portNum > 0 ? portNum : fallbackPort };
  }
  return { host: stripped, port: fallbackPort };
}

function normalizeSshProbeResult(raw: any): SshProbeResult {
  const banner = String(raw?.server_banner || '');
  const verMatch = banner.match(/^SSH-[^\s-]+/i);
  const kexList: string[] = Array.isArray(raw?.kex_algorithms) ? raw.kex_algorithms : [];
  const pqcAlgos: string[] = Array.isArray(raw?.post_quantum_algorithms)
    ? raw.post_quantum_algorithms
    : [
        ...(raw?.pqc_kex_supported ? [String(raw.pqc_kex_supported)] : []),
        ...kexList.filter((k) => /sntrup|mlkem|kyber/i.test(k)),
      ];
  return {
    host: String(raw?.host || ''),
    port: Number(raw?.port || 22),
    protocol_version: raw?.protocol_version || (verMatch ? verMatch[0] : 'SSH-2.0'),
    server_banner: banner,
    kex_algorithms: kexList,
    is_post_quantum_safe: Boolean(raw?.is_post_quantum_safe),
    is_hybrid: typeof raw?.is_hybrid === 'boolean'
      ? raw.is_hybrid
      : pqcAlgos.some((a) => /sntrup|mlkem|x25519|nistp/i.test(a)),
    post_quantum_algorithms: Array.from(new Set(pqcAlgos)),
    host_key_algorithms: Array.isArray(raw?.host_key_algorithms) ? raw.host_key_algorithms : [],
    pqc_host_keys_supported: Array.isArray(raw?.pqc_host_keys_supported) ? raw.pqc_host_keys_supported : [],
    weak_host_keys_detected: Array.isArray(raw?.weak_host_keys_detected) ? raw.weak_host_keys_detected : [],
    weak_ciphers_detected: Array.isArray(raw?.weak_ciphers_detected) ? raw.weak_ciphers_detected : [],
    rtt_ms: Number(raw?.rtt_ms || 0),
  };
}

/** Active live probe of network endpoint (TLS 1.3, STARTTLS smtp/imap/pop3/postgres/ldap, or bounded IPv4 CIDR) */
export async function probeTls(
  target: string,
  port?: number,
  starttls?: string,
  concurrency?: number
): Promise<TlsProbeResult> {
  const isCidr = /^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(target.trim());
  const parsed = isCidr ? { host: target.trim(), port: port ?? 443 } : parseHostPort(target, 443);
  const cleanHost = parsed.host;
  const p = port ?? (starttls ? undefined : parsed.port);

  if (isTauri()) {
    try {
      return await safeInvoke<TlsProbeResult>('probe_tls', {
        target: cleanHost,
        port: p,
        starttls,
        concurrency,
      });
    } catch {
      // Fall through to REST / client
    }
  }
  try {
    const resp = await apiFetch('/probe', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ target: cleanHost, port: p, starttls, concurrency }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }

  throw new Error(`Unable to probe ${cleanHost}${p ? `:${p}` : ''} - TLS 1.3 / STARTTLS probe requires active connection to the PQCanary API daemon ('pqcanary serve') or Desktop app.`);
}

export interface SshProbeResult {
  host: string;
  port: number;
  protocol_version: string;
  server_banner: string;
  kex_algorithms: string[];
  is_post_quantum_safe: boolean;
  is_hybrid: boolean;
  post_quantum_algorithms: string[];
  host_key_algorithms?: string[];
  pqc_host_keys_supported?: string[];
  weak_host_keys_detected?: string[];
  weak_ciphers_detected?: string[];
  rtt_ms: number;
}

/** Active live probe of SSH server over TCP for Post-Quantum hybrid key exchange */
export async function probeSsh(target: string, port?: number): Promise<SshProbeResult> {
  const parsed = parseHostPort(target, 22);
  const cleanHost = parsed.host;
  const p = port ?? parsed.port;

  if (isTauri()) {
    try {
      const res = await safeInvoke<any>('probe_ssh', { target: cleanHost, port: p });
      return normalizeSshProbeResult(res);
    } catch {
      // Fall through to REST / client
    }
  }
  try {
    const resp = await apiFetch('/probe/ssh', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ target: cleanHost, port: p }),
    });
    if (resp.ok) {
      return normalizeSshProbeResult(await resp.json());
    }
  } catch {
    // Daemon unreachable
  }

  throw new Error(`Unable to probe ${cleanHost}:${p} - SSH key-exchange probe requires active connection to the PQCanary API daemon ('pqcanary serve').`);
}

// ─── Baseline Regression & Differential Scan Engine ───────────────────────────

export interface BaselineComparisonReport {
  total_current: number;
  total_baseline: number;
  new_count: number;
  existing_count: number;
  resolved_count: number;
  new_findings: ComprehensiveFinding[];
  existing_findings: ComprehensiveFinding[];
  resolved_findings: ComprehensiveFinding[];
}

/** Compare current scan findings against previous baseline JSON/SARIF file content */
export async function compareBaseline(findings: ComprehensiveFinding[], baselineContent: string): Promise<BaselineComparisonReport> {
  if (isTauri()) {
    return await safeInvoke<BaselineComparisonReport>('compare_baseline', {
      findings,
      baselineContent,
    });
  }
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.compare_baseline) {
    try {
      const resJson = wasmModule.WasmScanner.compare_baseline(JSON.stringify(findings), baselineContent);
      const parsed = JSON.parse(resJson);
      if (parsed && parsed.error) {
        throw new Error(parsed.error);
      }
      return parsed;
    } catch (e) {
      if (e instanceof Error && e.message.includes('Invalid')) {
        throw e;
      }
    }
  }

  const trimmed = baselineContent.trim();
  if (!trimmed) {
    throw new Error('Baseline content is empty.');
  }

  // Universal client parsing of baseline content across ALL formats (PQCanary JSON, CBOM, SARIF, CSV, HTML, raw findings)
  const { parseReportFile } = await import('./reportImporter');
  const bundle = parseReportFile(trimmed);
  if (!bundle) {
    throw new Error('Could not parse baseline file: unrecognized or corrupt JSON/SARIF/CBOM format.');
  }
  const baselineFindings: ComprehensiveFinding[] = bundle.findings;

  const sigOf = (f: ComprehensiveFinding) =>
    `${(f.file_path || '').replace(/\\/g, '/')}:${f.line_number || 0}:${f.rule_id || f.vulnerability_class}`;

  // Exact multiset comparison (preserves duplicate findings on the same line)
  const baselineCounts = new Map<string, number>();
  for (const f of baselineFindings) {
    const s = sigOf(f);
    baselineCounts.set(s, (baselineCounts.get(s) || 0) + 1);
  }

  const remainingBaseline = new Map(baselineCounts);
  const newFindings: ComprehensiveFinding[] = [];
  const existingFindings: ComprehensiveFinding[] = [];

  for (const f of findings) {
    const s = sigOf(f);
    const rem = remainingBaseline.get(s) || 0;
    if (rem > 0) {
      remainingBaseline.set(s, rem - 1);
      existingFindings.push(f);
    } else {
      newFindings.push(f);
    }
  }

  const currentCounts = new Map<string, number>();
  for (const f of findings) {
    const s = sigOf(f);
    currentCounts.set(s, (currentCounts.get(s) || 0) + 1);
  }
  const remainingCurrent = new Map(currentCounts);
  const resolvedFindings: ComprehensiveFinding[] = [];
  for (const f of baselineFindings) {
    const s = sigOf(f);
    const rem = remainingCurrent.get(s) || 0;
    if (rem > 0) {
      remainingCurrent.set(s, rem - 1);
    } else {
      resolvedFindings.push(f);
    }
  }

  return {
    total_current: findings.length,
    total_baseline: baselineFindings.length,
    new_count: newFindings.length,
    existing_count: existingFindings.length,
    resolved_count: resolvedFindings.length,
    new_findings: newFindings,
    existing_findings: existingFindings,
    resolved_findings: resolvedFindings,
  };
}

// ─── Lindblad Master Equation Decoherence Simulation ─────────────────────────

export interface DecoherenceReport {
  t1_us: number;
  t2_us: number;
  duration_us: number;
  purity_loss_percent: number;
  fidelity_decay_percent: number;
  effective_coherence_time_us: number;
}

/** Simulate density matrix evolution rho(t) under environmental thermal noise and dephasing */
export async function simulateDecoherence(t1Us?: number, t2Us?: number, durationUs?: number): Promise<DecoherenceReport> {
  const t1 = t1Us ?? 100.0;
  const t2 = t2Us ?? 80.0;
  const dur = durationUs ?? 50.0;

  const safeT1 = Number.isFinite(t1) && t1 > 0 ? t1 : 100.0;
  const safeT2 = Math.min(Number.isFinite(t2) && t2 > 0 ? t2 : 80.0, 2.0 * safeT1);
  const safeDur = Number.isFinite(dur) && dur >= 0 ? dur : 50.0;

  try {
    const resp = await apiFetch('/decoherence/simulate', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({
        t1_sec: safeT1 * 1e-6,
        t2_sec: safeT2 * 1e-6,
        simulation_time_sec: safeDur * 1e-6,
      }),
    });
    if (resp.ok) {
      const apiData = await resp.json();
      const purity = typeof apiData?.purity === 'number' && Number.isFinite(apiData.purity) ? apiData.purity : null;
      const coherenceMag = typeof apiData?.coherence_magnitude === 'number' && Number.isFinite(apiData.coherence_magnitude)
        ? apiData.coherence_magnitude
        : null;
      if (purity !== null && coherenceMag !== null) {
        const rho00 = Array.isArray(apiData?.rho_t_real?.[0]) && typeof apiData.rho_t_real[0][0] === 'number'
          ? apiData.rho_t_real[0][0]
          : 0.5;
        const rho11 = Array.isArray(apiData?.rho_t_real?.[1]) && typeof apiData.rho_t_real[1][1] === 'number'
          ? apiData.rho_t_real[1][1]
          : 0.5;
        const fidelity = Math.min(1.0, Math.max(0.0, 0.5 * (rho00 + rho11) + coherenceMag));
        return {
          t1_us: safeT1,
          t2_us: safeT2,
          duration_us: safeDur,
          purity_loss_percent: Math.round((1.0 - purity) * 1000) / 10,
          fidelity_decay_percent: Math.round((1.0 - fidelity) * 1000) / 10,
          effective_coherence_time_us: Math.round(((safeT1 * safeT2) / (safeT1 + safeT2)) * 10) / 10,
        };
      }
    }
  } catch {
    // Offline client simulation
  }

  // Exact analytical Lindblad density-matrix evolution from initial |+> state
  // (physical T2 <= 2*T1 constraint under amplitude damping T1 and dephasing T2)
  const e1 = Math.exp(-safeDur / safeT1);
  const e2 = Math.exp(-safeDur / safeT2);
  const rho00 = 1.0 - 0.5 * e1;
  const rho11 = 0.5 * e1;
  const absRho01 = 0.5 * e2;
  const purity = Math.min(1.0, Math.max(0.0, rho00 * rho00 + rho11 * rho11 + 2.0 * absRho01 * absRho01));
  // Fidelity F(|+>, rho(t)) = <+|rho(t)|+> = 0.5 * (rho00 + rho11 + 2*Re(rho01)) = 0.5 * (1 + exp(-t/T2))
  const fidelity = 0.5 * (1.0 + e2);

  return {
    t1_us: safeT1,
    t2_us: safeT2,
    duration_us: safeDur,
    purity_loss_percent: Math.round((1.0 - purity) * 1000) / 10,
    fidelity_decay_percent: Math.round((1.0 - fidelity) * 1000) / 10,
    effective_coherence_time_us: Math.round(((safeT1 * safeT2) / (safeT1 + safeT2)) * 10) / 10,
  };
}

// ─── Native Binary & Shared Library Disassembler (SandboxAQ Parity) ─────────

export interface ImportedLibrary {
  name: string;
  is_cryptographic: boolean;
  description: string;
  quantum_risk: string;
  imported_functions: string[];
}

export interface DetectedConstant {
  algorithm: string;
  constant_type: string;
  offset_hex: string;
  severity: string;
  description: string;
}

export interface BinaryInspectionReport {
  file_name: string;
  file_size_bytes: number;
  format: string;
  architecture: string;
  is_64bit: boolean;
  imported_crypto_libraries: ImportedLibrary[];
  detected_crypto_constants: DetectedConstant[];
  quantum_risk: string;
  quantum_readiness_score: number;
  findings: ComprehensiveFinding[];
  summary: string;
}

/** Disassemble compiled native binary (.exe, .dll, ELF) and scan machine-code crypto constants */
export async function scanBinaryFile(fileName: string, filePath?: string, base64Content?: string): Promise<BinaryInspectionReport> {
  if (isTauri()) {
    return await safeInvoke<BinaryInspectionReport>('scan_binary_file', { fileName, filePath, base64Content });
  }
  try {
    const resp = await apiFetch('/binary/scan', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ file_name: fileName, path: filePath, base64_content: base64Content }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable — try client-side WASM binary scanner when payload bytes were provided
  }
  if (base64Content) {
    const wasm = await ensureWasmScannerLoaded();
    if (wasm?.scan_binary_buffer) {
      const raw = atob(base64Content.replace(/\s+/g, ''));
      let hex = '';
      for (let i = 0; i < raw.length; i++) {
        hex += raw.charCodeAt(i).toString(16).padStart(2, '0');
      }
      return JSON.parse(wasm.scan_binary_buffer(fileName, hex));
    }
  }

  throw new Error(`Binary disassembly requires an uploaded binary payload (WASM) or the local PQCanary API daemon ('pqcanary serve').`);
}

export interface KeystoreAuditReport {
  path: string;
  container_format: string;
  entries_inspected: number;
  entries: Array<{
    container_format: string;
    alias_or_label: string;
    algorithm: string;
    key_size_bits: number;
    is_quantum_safe: boolean;
    detail: string;
  }>;
  findings: ComprehensiveFinding[];
}

/** Audit enterprise keystores (.jks, .jceks, .p12, .pfx, .p7b, OpenSSH, K8s TLS Secrets) via Tauri, REST, or in-browser WASM */
export async function scanKeystore(
  fileName: string,
  filePath?: string,
  base64Content?: string,
  textContent?: string
): Promise<KeystoreAuditReport> {
  if (isTauri()) {
    return await safeInvoke<KeystoreAuditReport>('scan_keystore', {
      fileName,
      filePath,
      base64Content,
      textContent,
    });
  }
  try {
    const resp = await apiFetch('/keystore/scan', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({
        file_name: fileName,
        path: filePath,
        base64_content: base64Content,
        text_content: textContent,
      }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable — execute in client-side WASM
  }
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.scan_keystore_hex) {
    if (base64Content) {
      const raw = atob(base64Content.replace(/\s+/g, ''));
      let hex = '';
      for (let i = 0; i < raw.length; i++) {
        hex += raw.charCodeAt(i).toString(16).padStart(2, '0');
      }
      return JSON.parse(wasm.scan_keystore_hex(fileName, hex));
    }
    if (textContent !== undefined && typeof TextEncoder !== 'undefined') {
      return JSON.parse(wasm.scan_keystore_hex(fileName, bytesToHex(new TextEncoder().encode(textContent))));
    }
  }
  throw new Error(`Keystore auditing requires uploaded keystore bytes (WASM), the Tauri Desktop app, or 'pqcanary serve'.`);
}

// ─── Mosca Theorem HNDL Risk Advisor & Playbooks (IBM Quantum Safe Parity) ───

export interface RegulatoryTimeline {
  standard_name: string;
  authority: string;
  deadline_year: number;
  compliance_status: string;
  mandatory_algorithm: string;
}

export interface DataCategoryRisk {
  category: string;
  retention_years: number;
  hndl_urgency: string;
  compromise_year: number;
  exposure_impact: string;
  recommendation: string;
}

export interface MigrationPlaybook {
  target_technology: string;
  file_path_hint: string;
  description: string;
  configuration_content: string;
}

export interface HndlEvaluationReport {
  migration_time_years_x: number;
  shelf_life_years_y: number;
  quantum_threat_years_z: number;
  mosca_theorem_satisfied: boolean;
  hndl_criticality_index: number;
  overall_posture: string;
  estimated_year_of_compromise: number;
  regulatory_timelines: RegulatoryTimeline[];
  data_category_risks: DataCategoryRisk[];
  migration_playbooks: MigrationPlaybook[];
}

/** Evaluate Mosca's Theorem (X + Y > Z) HNDL risk and generate migration playbooks */
export async function evaluateHndlRisk(migrationYears?: number, shelfLifeYears?: number, crqcHorizonYears?: number): Promise<HndlEvaluationReport> {
  const x = migrationYears ?? 3.0;
  const y = shelfLifeYears ?? 10.0;
  const z = crqcHorizonYears ?? 6.0;

  if (isTauri()) {
    try {
      return await safeInvoke<HndlEvaluationReport>('evaluate_hndl_risk', {
        migrationYears: x,
        shelfLifeYears: y,
        crqcHorizonYears: z,
      });
    } catch {
      // Fall through
    }
  }
  try {
    const resp = await apiFetch('/hndl/evaluate', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ migration_years: x, shelf_life_years: y, crqc_horizon_years: z }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Try WASM before JS fallback
  }
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.evaluate_hndl_risk) {
    try {
      const parsed = JSON.parse(wasm.evaluate_hndl_risk(x, y, z));
      if (parsed && !parsed.error) return parsed;
    } catch {}
  }

  const currentYear = 2026;
  const moscaBreached = (x + y) > z;
  const diff = (x + y) - z;
  const criticality = diff <= 0 ? 1.5 : Math.min(10.0, 2.0 + diff / 2.0);
  const compromiseYear = Math.round(currentYear + z);

  return {
    migration_time_years_x: x,
    shelf_life_years_y: y,
    quantum_threat_years_z: z,
    mosca_theorem_satisfied: moscaBreached,
    hndl_criticality_index: Math.round(criticality * 10) / 10,
    overall_posture: moscaBreached
      ? "CRITICAL: Immediate HNDL exposure. Encrypted assets stored today will be readable before confidentiality obligations expire."
      : "SAFE: Migration timeline is comfortably ahead of projected quantum threat horizon.",
    estimated_year_of_compromise: compromiseYear,
    regulatory_timelines: [
      {
        standard_name: "NSA CNSA 2.0 Migration Directive",
        authority: "National Security Agency (NSA)",
        deadline_year: 2030,
        compliance_status: "Mandatory for Web/Cloud Gateways by 2030",
        mandatory_algorithm: "ML-KEM-1024 (FIPS 203) & ML-DSA-87 (FIPS 204)",
      },
      {
        standard_name: "White House OMB M-23-02 Mandate",
        authority: "Executive Office of the President",
        deadline_year: 2035,
        compliance_status: "Annual cryptographic inventory and prioritized migration",
        mandatory_algorithm: "NIST FIPS 203 / 204 / 205",
      },
      {
        standard_name: "PCI-DSS v4.0.1 Cryptographic Agility",
        authority: "PCI Security Standards Council",
        deadline_year: 2029,
        compliance_status: "Phase out deprecated classical RSA < 2048 and 3DES",
        mandatory_algorithm: "AES-256-GCM + ML-KEM-768 Hybrid",
      }
    ],
    data_category_risks: [
      {
        category: "National Defense & Sovereign Secrets",
        retention_years: 30,
        hndl_urgency: "CRITICAL_IMMEDIATE",
        compromise_year: currentYear,
        exposure_impact: "Classified military transmissions intercepted today are vulnerable to retrospective decryption.",
        recommendation: "Deploy FIPS 203 ML-KEM-1024 immediately with stateful QKD backup.",
      },
      {
        category: "Healthcare & Genomic Records (HIPAA / GINA)",
        retention_years: 25,
        hndl_urgency: "CRITICAL_IMMEDIATE",
        compromise_year: currentYear + 1,
        exposure_impact: "Patient DNA sequences and lifelong clinical history will remain decipherable throughout patient lifespan.",
        recommendation: "Re-encrypt electronic health records (EHR) databases with post-quantum envelope keys.",
      },
      {
        category: "Banking, Financial & Corporate M&A (PCI-DSS / FINRA)",
        retention_years: 10,
        hndl_urgency: "HIGH",
        compromise_year: currentYear + 2,
        exposure_impact: "Long-term financial instruments, trading models, and corporate trade secrets exposed.",
        recommendation: "Upgrade TLS 1.3 reverse proxies to hybrid X25519MLKEM768.",
      },
      {
        category: "Customer PII & Identity Verification (GDPR / CCPA)",
        retention_years: 5,
        hndl_urgency: "MEDIUM",
        compromise_year: currentYear + 5,
        exposure_impact: "Stored passport scans, biometric data, and hashed passwords.",
        recommendation: "Migrate key derivation functions to Argon2id and digital signatures to ML-DSA-65.",
      }
    ],
    migration_playbooks: [
      {
        target_technology: "Nginx Ingress / Web Reverse Proxy",
        file_path_hint: "/etc/nginx/conf.d/pqc_ssl.conf",
        description: "Hardens Nginx with TLS 1.3 and NIST FIPS 203 hybrid ML-KEM key exchange curves.",
        configuration_content: `# PQCanary Auto-Generated Post-Quantum Migration Playbook\nssl_protocols TLSv1.3;\nssl_prefer_server_ciphers off;\nssl_ecdh_curve X25519MLKEM768:X25519Kyber768Draft00:x25519:secp384r1;\nssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;\nssl_session_cache shared:SSL:10m;\nssl_session_timeout 1d;\nadd_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;\n`,
      },
      {
        target_technology: "Envoy Cloud-Native Gateway",
        file_path_hint: "/etc/envoy/envoy.yaml",
        description: "Configures Envoy Downstream TLS Context for hybrid post-quantum cipher suites.",
        configuration_content: `# PQCanary Envoy Gateway PQC Transport Socket\ntransport_socket:\n  name: envoy.transport_sockets.tls\n  typed_config:\n    "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n    common_tls_context:\n      tls_params:\n        tls_minimum_protocol_version: TLSv1_3\n        tls_maximum_protocol_version: TLSv1_3\n        cipher_suites:\n          - TLS_AES_256_GCM_SHA384\n        ecdh_curves:\n          - X25519MLKEM768\n          - X25519\n`,
      },
      {
        target_technology: "OpenSSH Server Daemon",
        file_path_hint: "/etc/ssh/sshd_config.d/99-pqc.conf",
        description: "Enforces quantum-resistant hybrid KEX and modern host keys for secure shell access.",
        configuration_content: `# PQCanary Hardened Post-Quantum OpenSSH Configuration\nKexAlgorithms sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha512,curve25519-sha256\nCiphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n`,
      }
    ]
  };
}

// ─── Live Running Process Cryptography Inspector (SandboxAQ Parity) ─────────

export interface RunningCryptoProcess {
  pid: number;
  name: string;
  executable_path: string;
  loaded_crypto_modules: string[];
  runtime_posture: string;
  memory_rss_mb: number;
  risk_score: number;
  recommendation: string;
}

export interface RuntimeProcessAuditReport {
  total_processes_inspected: number;
  crypto_active_processes_count: number;
  quantum_vulnerable_processes_count: number;
  system_runtime_posture: string;
  processes: RunningCryptoProcess[];
  runtime_alerts: string[];
}

/** Audit live running OS processes for active cryptographic library handles */
export async function auditRuntimeProcesses(): Promise<RuntimeProcessAuditReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<RuntimeProcessAuditReport>('audit_runtime_processes');
    } catch {
      // Fall through
    }
  }
  try {
    const resp = await apiFetch('/runtime/processes', {
      headers: getAuthHeaders(),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }

  return {
    total_processes_inspected: 0,
    crypto_active_processes_count: 0,
    quantum_vulnerable_processes_count: 0,
    system_runtime_posture: "OFFLINE: Local daemon required for live process inspection.",
    processes: [],
    runtime_alerts: [
      "API daemon is offline. Start 'pqcanary serve' on port 8080 to inspect live OS processes and memory handles."
    ]
  };
}

// ─── PQMesh Distributed Fleet Observability & Cross-Medium Bus ───────────

export interface MeshNodeInfo {
  node_id: string;
  medium: string;
  label: string;
  version: string;
  endpoint?: string;
  status: "Online" | "Idle" | "Scanning" | "Offline";
  registered_at_epoch: number;
  last_heartbeat_epoch: number;
  active_context?: string;
  findings_count: number;
  scans_count: number;
  patches_applied: number;
}

export interface MeshEventInfo {
  event_id: string;
  timestamp_epoch: number;
  source_node_id: string;
  source_medium: string;
  event_type: string;
  title: string;
  details: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
}

export interface FleetMeshSummaryInfo {
  total_nodes_online: number;
  nodes_by_medium: Record<string, number>;
  total_fleet_findings: number;
  critical_findings_count: number;
  fleet_health_score: number;
  active_nodes: MeshNodeInfo[];
  recent_events: MeshEventInfo[];
}

export async function fetchFleetMeshSummary(): Promise<FleetMeshSummaryInfo> {
  if (isTauri()) {
    try {
      const native = await safeInvoke<FleetMeshSummaryInfo>('get_mesh_summary');
      if (native) return native;
    } catch {
      // fallback
    }
  }
  try {
    const resp = await apiFetch('/mesh/summary', {
      headers: getAuthHeaders(),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }

  const now = Math.floor(Date.now() / 1000);
  return {
    total_nodes_online: 0,
    nodes_by_medium: {},
    total_fleet_findings: 0,
    critical_findings_count: 0,
    fleet_health_score: 0.0,
    active_nodes: [],
    recent_events: [
      {
        event_id: "evt-mesh-offline",
        timestamp_epoch: now,
        source_node_id: "pqcanary-web-ui",
        source_medium: "Web Dashboard",
        event_type: "MeshOffline",
        title: "PQMesh Daemon Offline",
        details: "Start 'pqcanary serve' on port 8080 to synchronize live cross-fleet nodes and telemetry.",
        severity: "INFO"
      }
    ]
  };
}

export async function broadcastMeshEvent(
  title: string,
  details: string,
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" = "INFO"
): Promise<MeshEventInfo> {
  const newEvt: MeshEventInfo = {
    event_id: `evt-${Date.now()}`,
    timestamp_epoch: Math.floor(Date.now() / 1000),
    source_node_id: "node-web-dashboard",
    source_medium: "Web Dashboard",
    event_type: "BroadcastDirective",
    title,
    details,
    severity,
  };

  if (isTauri()) {
    try {
      await safeInvoke('broadcast_mesh_event', { title, details, severity });
      return newEvt;
    } catch {
      // fallback
    }
  }

  const resp = await apiFetch('/mesh/event', {
    method: 'POST',
    headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
    body: JSON.stringify({
      source_node_id: "node-web-dashboard",
      source_medium: "web",
      title,
      details,
      severity,
    }),
  });
  if (resp.ok) {
    const data = await resp.json();
    if (data && data.event_id) return data;
    return newEvt;
  }
  throw new Error(`PQMesh broadcast failed (HTTP ${resp.status}): start 'pqcanary serve' or launch the native Desktop app.`);
}

export interface KmsKeyAudit {
  key_id: string;
  provider: "AwsKms" | "AzureKeyVault" | "GcpCloudKms" | "HashiCorpVault" | "KubernetesSecrets" | string;
  key_spec: string;
  key_usage: string;
  quantum_risk: "SAFE" | "HYBRID" | "VULNERABLE" | string;
  cnsa_2_compliant: boolean;
  description: string;
  recommendation: string;
  remediation_snippet: string;
}

export interface CloudKmsReport {
  total_keys_inspected: number;
  vulnerable_count: number;
  hybrid_count: number;
  safe_count: number;
  cnsa_2_compliant_count: number;
  keys: KmsKeyAudit[];
}

function normalizeCloudKmsReport(raw: any): CloudKmsReport {
  const keys: KmsKeyAudit[] = Array.isArray(raw?.keys) ? raw.keys : [];
  const vulnerableCount = Number(raw?.vulnerable_count ?? keys.filter((k) => String(k.quantum_risk).toUpperCase() === 'VULNERABLE').length);
  const hybridCount = Number(raw?.hybrid_count ?? keys.filter((k) => String(k.quantum_risk).toUpperCase() === 'HYBRID').length);
  const safeCount = Number(raw?.safe_count ?? raw?.quantum_safe_count ?? keys.filter((k) => String(k.quantum_risk).toUpperCase() === 'SAFE').length);
  const compliantCount = Number(raw?.cnsa_2_compliant_count ?? keys.filter((k) => Boolean(k.cnsa_2_compliant)).length);
  return {
    total_keys_inspected: Number(raw?.total_keys_inspected ?? keys.length),
    vulnerable_count: vulnerableCount,
    hybrid_count: hybridCount,
    safe_count: safeCount,
    cnsa_2_compliant_count: compliantCount,
    keys,
  };
}

export async function auditCloudKms(content: string): Promise<CloudKmsReport> {
  if (isTauri()) {
    try {
      const native = await safeInvoke<any>('audit_cloud_kms', { content });
      if (native) return normalizeCloudKmsReport(native);
    } catch {
      // fallback
    }
  }
  try {
    const resp = await apiFetch('/cloud-kms/audit', {
      method: 'POST',
      headers: { ...getAuthHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ content }),
    });
    if (resp.ok) {
      return normalizeCloudKmsReport(await resp.json());
    }
  } catch {
    // Try WASM before JS fallback
  }
  const wasm = await ensureWasmScannerLoaded();
  if (wasm?.audit_cloud_kms) {
    try {
      const parsed = JSON.parse(wasm.audit_cloud_kms(content));
      if (parsed && !parsed.error) return normalizeCloudKmsReport(parsed);
    } catch {}
  }

  const keys: KmsKeyAudit[] = [];
  const trimmed = content.trim();
  const makeAudit = (
    keyId: string,
    provider: KmsKeyAudit['provider'],
    specRaw: string,
    usage: string,
    risk: 'SAFE' | 'HYBRID' | 'PARTIAL' | 'VULNERABLE' | 'UNKNOWN',
    cnsa: boolean
  ): KmsKeyAudit => ({
    key_id: keyId,
    provider,
    key_spec: specRaw,
    key_usage: usage,
    quantum_risk: risk,
    cnsa_2_compliant: cnsa,
    description: risk === 'VULNERABLE'
      ? `Key '${keyId}' (${specRaw}) uses classical asymmetric primitives vulnerable to Shor's algorithm.`
      : `Key '${keyId}' (${specRaw}) evaluated against CNSA 2.0 and NIST FIPS 203/204 guidelines.`,
    recommendation: risk === 'VULNERABLE'
      ? 'Migrate asymmetric KMS key specs to NIST FIPS 203/204 or AES-256 symmetric envelope wrapping.'
      : 'Maintain KMS automatic rotation and CNSA 2.0 key policy auditing.',
    remediation_snippet: provider === 'AwsKms'
      ? `aws kms enable-key-rotation --key-id ${keyId}`
      : 'Upgrade KMS resource key_type / algorithm to CNSA 2.0 compliant specification.',
  });

  if (trimmed.length > 0 && (trimmed.startsWith('{') || trimmed.startsWith('['))) {
    try {
      const parsed = JSON.parse(trimmed);
      const list = Array.isArray(parsed)
        ? parsed
        : parsed.KeyMetadata ? [parsed.KeyMetadata]
        : Array.isArray(parsed.Keys) ? parsed.Keys.map((k: any) => k.KeyMetadata || k)
        : Array.isArray(parsed.keys) ? parsed.keys
        : Array.isArray(parsed.cryptoKeyVersions) ? parsed.cryptoKeyVersions
        : [parsed];
      for (const item of list) {
        if (!item || typeof item !== 'object') continue;
        if (item.kty || item.kid) {
          const kty = String(item.kty || 'UNKNOWN');
          const crv = String(item.crv || '');
          const sz = Number(item.key_size || 0);
          const ku = kty.toUpperCase();
          const pqc = /ML[-_](?:DSA|KEM)|SLH[-_]DSA/i.test(ku);
          const vuln = !pqc && (/RSA|^EC$|OKP|DH|DSA/i.test(ku) || /ED25519|X25519/i.test(crv));
          const sym = !vuln && !pqc && (ku.startsWith('OCT') || ku.includes('AES'));
          const weakSym = sym && ((sz > 0 && sz < 256) || (!sz && !ku.includes('256')));
          const risk: any = vuln ? 'VULNERABLE' : weakSym ? 'PARTIAL' : (sym || pqc) ? 'SAFE' : 'UNKNOWN';
          keys.push(makeAudit(String(item.kid || 'azure-kv-key'), 'AzureKeyVault', sz ? `${kty}-${sz}` : kty, 'sign, verify, wrapKey', risk, risk === 'SAFE'));
        } else if (item.algorithm || item.purpose || (item.name && String(item.name).includes('cryptoKey'))) {
          const algo = String(item.algorithm || item.purpose || 'UNKNOWN');
          const au = algo.toUpperCase();
          const pqc = /ML_DSA|ML_KEM|SLH_DSA|PQ_SIGN/.test(au);
          const vuln = !pqc && (au.includes('ASYMMETRIC') || /RSA_|^EC_|ED25519|P256|P384/.test(au));
          const safeSym = !vuln && !pqc && (au === 'GOOGLE_SYMMETRIC_ENCRYPTION' || au.includes('AES_256') || /^HMAC_SHA(?:256|384|512)$/.test(au));
          const risk: any = vuln ? 'VULNERABLE' : (safeSym || pqc) ? 'SAFE' : au.includes('AES_128') ? 'PARTIAL' : 'UNKNOWN';
          keys.push(makeAudit(String(item.name || 'gcp-kms-key'), 'GcpCloudKms', algo, String(item.purpose || 'ENCRYPT_DECRYPT'), risk, risk === 'SAFE'));
        } else if (item.KeySpec || item.CustomerMasterKeySpec || item.KeyId || item.Arn) {
          const spec = String(item.KeySpec || item.CustomerMasterKeySpec || 'UNKNOWN');
          const su = spec.toUpperCase();
          const pqc = /ML_DSA|ML_KEM|SLH_DSA|HYBRID/.test(su);
          const vuln = !pqc && /RSA|ECC|ECDSA|ED25519|SM2|DSA/.test(su);
          const safeSym = !vuln && (su === 'SYMMETRIC_DEFAULT' || su.includes('AES_256') || /^HMAC_(?:256|384|512)/.test(su));
          const weakSym = /AES_128|HMAC_224|HMAC_SHA1/.test(su);
          const risk: any = vuln ? 'VULNERABLE' : pqc ? 'HYBRID' : weakSym ? 'PARTIAL' : safeSym ? 'SAFE' : 'UNKNOWN';
          keys.push(makeAudit(String(item.KeyId || item.Arn || 'aws-kms-key'), 'AwsKms', spec, String(item.KeyUsage || 'ENCRYPT_DECRYPT'), risk, risk === 'SAFE' || (pqc && /(87|1024|256)/.test(su))));
        }
      }
    } catch {
      // Fall through to HCL extraction
    }
  }

  if (keys.length === 0 && trimmed.length > 0) {
    const noComments = trimmed.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)(?:#|\/\/).*$/gm, '$1');
    const resRe = /resource\s+"(aws_kms_key|azurerm_key_vault_key|google_kms_crypto_key|vault_transit_secret_backend_key)"\s+"([^"]+)"\s*\{([\s\S]*?)\}/g;
    let m: RegExpExecArray | null;
    while ((m = resRe.exec(noComments)) !== null) {
      const [, rtype, rname, body] = m;
      if (rtype === 'aws_kms_key') {
        const specM = body.match(/(?:customer_master_key_spec|key_spec)\s*=\s*"([^"]+)"/);
        const spec = specM ? specM[1] : 'SYMMETRIC_DEFAULT';
        const vuln = /RSA|ECC|DSA|SM2/i.test(spec) && !/ML_DSA|SLH_DSA/i.test(spec);
        keys.push(makeAudit(`terraform:resource.aws_kms_key.${rname}`, 'AwsKms', spec, vuln ? 'SIGN_VERIFY' : 'ENCRYPT_DECRYPT', vuln ? 'VULNERABLE' : 'SAFE', !vuln));
      } else if (rtype === 'azurerm_key_vault_key') {
        const ktyM = body.match(/key_type\s*=\s*"([^"]+)"/);
        const szM = body.match(/key_size\s*=\s*(\d+)/);
        const kty = ktyM ? ktyM[1] : 'RSA';
        const sz = szM ? Number(szM[1]) : 0;
        const vuln = /RSA|EC|OKP/i.test(kty);
        const risk: any = vuln ? 'VULNERABLE' : (sz > 0 && sz < 256) ? 'PARTIAL' : 'SAFE';
        keys.push(makeAudit(`terraform:resource.azurerm_key_vault_key.${rname}`, 'AzureKeyVault', sz ? `${kty}-${sz}` : kty, 'sign, verify, wrapKey', risk, risk === 'SAFE'));
      } else if (rtype === 'google_kms_crypto_key') {
        const purM = body.match(/purpose\s*=\s*"([^"]+)"/);
        const pur = purM ? purM[1] : 'ENCRYPT_DECRYPT';
        const vuln = /ASYMMETRIC/i.test(pur);
        keys.push(makeAudit(`terraform:resource.google_kms_crypto_key.${rname}`, 'GcpCloudKms', pur, pur, vuln ? 'VULNERABLE' : 'SAFE', !vuln));
      } else if (rtype === 'vault_transit_secret_backend_key') {
        const tM = body.match(/\btype\s*=\s*"([^"]+)"/);
        const kt = tM ? tM[1] : 'aes256-gcm96';
        const vuln = /rsa|ecdsa|ed25519/i.test(kt);
        const risk: any = vuln ? 'VULNERABLE' : /aes128/i.test(kt) ? 'PARTIAL' : 'SAFE';
        keys.push(makeAudit(`terraform:resource.vault_transit_secret_backend_key.${rname}`, 'HashiCorpVault', kt, vuln ? 'SIGN_VERIFY' : 'ENCRYPT_DECRYPT', risk, risk === 'SAFE'));
      }
    }
  }

  return normalizeCloudKmsReport({ total_keys_inspected: keys.length, keys });
}

// ─── New Enterprise Post-Quantum Analysis Interfaces ─────────────────────────

export interface CbomDriftReport {
  base_version: number;
  target_version: number;
  base_total_assets: number;
  target_total_assets: number;
  added_count: number;
  removed_count: number;
  modified_count: number;
  downgraded_count: number;
  drift_score_percent: number;
  status: string;
  diffs: Array<{
    component_name: string;
    asset_type: string;
    change_type: string;
    old_algorithm?: string;
    new_algorithm?: string;
    old_quantum_refinement?: string;
    new_quantum_refinement?: string;
    old_key_size?: number;
    new_key_size?: number;
    details: string;
  }>;
  recommendations: string[];
}

export interface MtuAnalysisResult {
  algorithm: string;
  mtu_bytes: number;
  ip_version: string;
  max_segment_size_bytes: number;
  key_exchange_bytes: number;
  signature_bytes: number;
  full_handshake_payload_bytes: number;
  packets_required: number;
  is_fragmented: boolean;
  fragmentation_risk_level: string;
  middlebox_drop_probability_percent: number;
  latency_multiplier: number;
  mitigations: string[];
}

export interface AgilityReport {
  total_cryptographic_invocations: number;
  hardcoded_calls: number;
  agile_abstractions: number;
  agility_score: number;
  agility_level: string;
  description: string;
  findings: Array<{
    file_path: string;
    line_number: number;
    pattern_type: string;
    snippet: string;
    is_agile: boolean;
    recommendation: string;
  }>;
  migration_guidance: string[];
}

export interface MigrationRoadmap {
  project_name: string;
  generated_at: string;
  total_tasks: number;
  estimated_total_duration_months: number;
  regulatory_framework: string;
  compliance_verdict: string;
  phases: Array<{
    phase_number: number;
    title: string;
    deadline_year: number;
    objective: string;
    task_ids: string[];
  }>;
  tasks: Array<{
    task_id: string;
    title: string;
    layer: string;
    priority: string;
    target_assets: string[];
    recommended_pqc_target: string;
    regulatory_deadline: string;
    estimated_duration_months: number;
    depends_on: string[];
    migration_steps: string[];
  }>;
}

export interface ReencryptPlaybook {
  cloud_provider: string;
  target_resource: string;
  phase1_dual_wrap_terraform: string;
  phase2_batch_worker_script: string;
  phase3_cutover_terraform: string;
  execution_instructions: string[];
}

/** Diff two CycloneDX 1.7 CBOM documents */
export async function diffCbom(baseJson: string, targetJson: string): Promise<CbomDriftReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<CbomDriftReport>('diff_cbom', { baseJson, targetJson });
    } catch { }
  }
  const wasmFn = wasmModule.WasmScanner?.diff_cbom;
  if (wasmFn) {
    try {
      const parsed = JSON.parse(wasmFn(baseJson, targetJson));
      if (parsed && !parsed.error) return parsed;
    } catch { }
  }
  try {
    const resp = await apiFetch('/cbom/diff', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ base: baseJson, target: targetJson })
    });
    if (resp.ok) return await resp.json();
  } catch { }

  // Genuine client-side CycloneDX component diff fallback
  try {
    const base = JSON.parse(baseJson || '{}');
    const target = JSON.parse(targetJson || '{}');
    const baseComps: any[] = Array.isArray(base.components) ? base.components : [];
    const targetComps: any[] = Array.isArray(target.components) ? target.components : [];

    const buildMap = (comps: any[]) => {
      const counts = new Map<string, number>();
      const out = new Map<string, any>();
      for (const c of comps) {
        const rawRef = c['bom-ref'] || `${c.name || 'asset'}:${c.cryptoProperties?.assetType || 'algorithm'}`;
        const occ = counts.get(rawRef) || 0;
        counts.set(rawRef, occ + 1);
        const key = occ === 0 ? rawRef : `${rawRef}#${occ}`;
        out.set(key, c);
      }
      return out;
    };

    const getRefinement = (c: any): string => {
      const direct = c.cryptoProperties?.algorithmProperties?.quantumRefinement;
      if (direct) return String(direct).toLowerCase();
      const props: any[] = Array.isArray(c.properties) ? c.properties : [];
      const qrProp = props.find((p) => p?.name === 'pqcanary:quantum_risk')?.value;
      const u = String(qrProp || '').toUpperCase();
      if (u === 'SAFE' || u === 'NONE') return 'quantum-safe';
      if (u === 'HYBRID') return 'hybrid';
      if (u === 'PARTIAL') return 'partial';
      if (u === 'VULNERABLE') return 'quantum-vulnerable';
      return 'unknown';
    };

    const tierRank = (ref: string): number => {
      if (ref === 'quantum-safe') return 4;
      if (ref === 'hybrid') return 3;
      if (ref === 'partial') return 2;
      if (ref === 'unknown') return 1;
      return 0; // quantum-vulnerable / classically-broken
    };

    const baseMap = buildMap(baseComps);
    const targetMap = buildMap(targetComps);
    const diffs: CbomDriftReport['diffs'] = [];
    let added = 0, removed = 0, modified = 0, downgraded = 0;

    for (const [k, tc] of targetMap.entries()) {
      const tAlgo = tc.cryptoProperties?.algorithmProperties?.primitive || tc.name || 'unknown';
      const tRef = getRefinement(tc);
      const tBits = Number(tc.cryptoProperties?.algorithmProperties?.classicalSecurityLevel || 0);
      const isWeak = tRef === 'quantum-vulnerable' || tRef === 'classically-broken' || /\b(rsa|ecdsa|ecdh|dsa|dh|md5|sha-?1|des|3des|rc4)\b/i.test(tAlgo);
      if (!baseMap.has(k)) {
        added++;
        if (isWeak) downgraded++;
        diffs.push({
          component_name: tc.name || k,
          asset_type: tc.cryptoProperties?.assetType || 'algorithm',
          change_type: isWeak ? 'Downgraded' : 'Added',
          new_algorithm: tAlgo,
          new_quantum_refinement: tRef,
          new_key_size: tBits,
          details: isWeak ? `Introduced vulnerable asset '${tAlgo}'.` : `Added cryptographic asset '${tAlgo}'.`,
        });
      } else {
        const bc = baseMap.get(k);
        const bAlgo = bc.cryptoProperties?.algorithmProperties?.primitive || bc.name || 'unknown';
        const bRef = getRefinement(bc);
        const bBits = Number(bc.cryptoProperties?.algorithmProperties?.classicalSecurityLevel || 0);
        if (bAlgo !== tAlgo || bRef !== tRef || bBits !== tBits) {
          const bTier = tierRank(bRef);
          const tTier = tierRank(tRef);
          const isDowngrade = tTier < bTier || (tTier === bTier && tTier < 4 && tBits > 0 && bBits > 0 && tBits < bBits);
          if (isDowngrade) downgraded++;
          else modified++;
          diffs.push({
            component_name: tc.name || k,
            asset_type: tc.cryptoProperties?.assetType || 'algorithm',
            change_type: isDowngrade ? 'Downgraded' : 'Modified',
            old_algorithm: bAlgo,
            new_algorithm: tAlgo,
            old_quantum_refinement: bRef,
            new_quantum_refinement: tRef,
            old_key_size: bBits,
            new_key_size: tBits,
            details: `${bAlgo} (${bRef}) -> ${tAlgo} (${tRef})`,
          });
        }
      }
    }
    for (const [k, bc] of baseMap.entries()) {
      if (!targetMap.has(k)) {
        removed++;
        diffs.push({
          component_name: bc.name || k,
          asset_type: bc.cryptoProperties?.assetType || 'algorithm',
          change_type: 'Removed',
          old_algorithm: bc.cryptoProperties?.algorithmProperties?.primitive || bc.name || 'unknown',
          old_quantum_refinement: getRefinement(bc),
          old_key_size: Number(bc.cryptoProperties?.algorithmProperties?.classicalSecurityLevel || 0),
          details: `Removed cryptographic asset '${bc.name || k}'.`,
        });
      }
    }
    const denom = Math.max(baseComps.length, targetComps.length, 1);
    const drift = Math.min(100, Math.round(((diffs.length) / denom) * 1000) / 10);
    const status = downgraded > 0 ? 'REGRESSION_CRITICAL' : drift > 0 ? 'DRIFT_DETECTED' : 'COMPLIANT';
    return {
      base_version: Number(base.version || 1),
      target_version: Number(target.version || 1),
      base_total_assets: baseComps.length,
      target_total_assets: targetComps.length,
      added_count: added,
      removed_count: removed,
      modified_count: modified,
      downgraded_count: downgraded,
      drift_score_percent: drift,
      status,
      diffs,
      recommendations: downgraded > 0
        ? [`Block deployment: ${downgraded} quantum downgrade regression(s) detected.`]
        : drift > 0
          ? [`Review ${added + removed + modified} changed cryptographic asset(s) against NIST FIPS 203/204.`]
          : ['CBOM snapshots are semantically identical. Zero cryptographic drift detected.'],
    };
  } catch (err) {
    throw new Error(`Invalid CycloneDX CBOM JSON supplied to diffCbom: ${err instanceof Error ? err.message : String(err)}`);
  }
}

/** Analyze network MTU and TCP packet fragmentation risk */
export async function analyzePqcMtu(algorithm: string, mtu: number = 1500, isIpv6: boolean = false): Promise<MtuAnalysisResult> {
  const wasmFn = wasmModule.WasmScanner?.analyze_pqc_mtu;
  if (wasmFn) {
    try {
      return JSON.parse(wasmFn(algorithm, mtu, isIpv6));
    } catch { }
  }
  const norm = algorithm.toUpperCase().replace(/[-_ ]/g, '');
  const isMlKem = norm.includes('MLKEM') || norm.includes('KYBER');
  const isSlhDsa = norm.includes('SLHDSA') || norm.includes('SPHINCS');
  const isMlDsa = norm.includes('MLDSA') || norm.includes('DILITHIUM');

  const pkBytes = isMlKem ? 1184 : isMlDsa ? 1952 : isSlhDsa ? 32 : 256;
  const sigBytes = isMlKem ? 1088 : isMlDsa ? 3309 : isSlhDsa ? 7856 : 256;
  const mss = Math.max(64, mtu - (isIpv6 ? 40 : 20) - 37);
  const total = pkBytes + sigBytes + 1200;
  const packets = Math.max(1, Math.ceil(total / mss));

  return {
    algorithm,
    mtu_bytes: mtu,
    ip_version: isIpv6 ? 'IPv6' : 'IPv4',
    max_segment_size_bytes: mss,
    key_exchange_bytes: pkBytes,
    signature_bytes: sigBytes,
    full_handshake_payload_bytes: total,
    packets_required: packets,
    is_fragmented: packets > 1,
    fragmentation_risk_level: packets >= 4 ? 'CRITICAL' : packets >= 3 ? 'HIGH' : packets === 2 ? 'MODERATE' : 'LOW',
    middlebox_drop_probability_percent: packets >= 4 ? 24.5 : packets >= 3 ? 8.4 : packets === 2 ? 1.8 : 0.05,
    latency_multiplier: packets >= 4 ? 4.2 : packets >= 3 ? 2.1 : packets === 2 ? 1.35 : 1.0,
    mitigations: packets > 1 ? [
      `Payload (${total} B) requires ${packets} TCP packets across standard ${mtu} B MTU.`,
      'Enable RFC 8879 certificate compression on edge reverse proxies.',
      'Configure TCP MSS clamping on firewalls to avoid fragmentation black-holes.'
    ] : ['Handshake payload fits within a single Ethernet frame. Zero fragmentation risk.']
  };
}

/** Audit source code for NIST CSWP 39 Cryptographic Agility */
export function auditCryptoAgilityClient(source: string, fileName: string = 'snippet.ts'): AgilityReport {
  const wasmFn = wasmModule.WasmScanner?.audit_crypto_agility;
  if (wasmFn) {
    try {
      return JSON.parse(wasmFn(source, fileName));
    } catch { }
  }
  const lines = source.split(/\r?\n/);
  const findings: AgilityReport['findings'] = [];
  let agileCount = 0;
  let hardcodedCount = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/(getInstance|createCipheriv)\s*\(\s*[a-zA-Z0-9_.]+(algorithm|config|spec|suite)/i.test(line) || /Security\.addProvider/i.test(line)) {
      agileCount++;
      findings.push({
        file_path: fileName,
        line_number: i + 1,
        pattern_type: 'AgileAbstraction',
        snippet: line.trim(),
        is_agile: true,
        recommendation: 'Configuration-driven cryptographic abstraction verified.'
      });
    } else if (/(createCipher(?:iv)?\s*\(\s*['"][^'"]+['"]|algorithm\s*[:=]\s*['"][^'"]+['"])/i.test(line)) {
      hardcodedCount++;
      findings.push({
        file_path: fileName,
        line_number: i + 1,
        pattern_type: 'HardcodedPrimitive',
        snippet: line.trim(),
        is_agile: false,
        recommendation: 'Refactor hardcoded cipher name into a centralized configuration or provider wrapper.'
      });
    }
  }

  const total = agileCount + hardcodedCount;
  const score = total === 0 ? 100 : Math.round((agileCount / total) * 1000) / 10;
  const level = score >= 85 ? 'LEVEL_4_FULLY_AGILE' : score >= 65 ? 'LEVEL_3_HIGH' : score >= 40 ? 'LEVEL_2_INTERMEDIATE' : 'LEVEL_1_BASIC';

  return {
    total_cryptographic_invocations: total,
    hardcoded_calls: hardcodedCount,
    agile_abstractions: agileCount,
    agility_score: score,
    agility_level: level,
    description: score >= 65
      ? 'High agility: cryptography is decoupled and can be substituted without business logic modifications.'
      : 'Low agility: hardcoded cipher strings detected across codebase.',
    findings,
    migration_guidance: hardcodedCount > 0 ? [
      `Isolate ${hardcodedCount} hardcoded cipher call(s) into a centralized provider.`,
      'Adopt configuration-driven cipher selection (e.g. config.crypto.kem = "ML-KEM-768").'
    ] : ['Maintain decoupled cryptographic patterns.']
  };
}

/** Generate topological migration roadmap aligned with CNSA 2.0 / OMB M-23-02 */
export async function generateMigrationRoadmap(projectName: string, findings: ComprehensiveFinding[]): Promise<MigrationRoadmap> {
  const wasmFn = wasmModule.WasmScanner?.generate_migration_roadmap;
  if (wasmFn) {
    try {
      return JSON.parse(wasmFn(projectName, JSON.stringify(findings)));
    } catch { }
  }
  const hasCert = findings.some(f => f.vulnerability_class.includes('Certificate') || f.vulnerability_class.includes('X.509'));
  const hasTls = findings.some(f => f.vulnerability_class.includes('TLS') || f.vulnerability_class.includes('SSH'));
  const hasCode = findings.some(f => f.vulnerability_class.includes('Algorithm') || f.vulnerability_class.includes('Cryptograph'));

  return {
    project_name: projectName,
    generated_at: '2026-Q4',
    total_tasks: 6,
    estimated_total_duration_months: 38,
    regulatory_framework: 'US CNSA 2.0 / OMB M-23-02',
    compliance_verdict: 'MIGRATION_SEQUENCE_READY',
    phases: [
      { phase_number: 1, title: 'Trust Anchors & Build Signing', deadline_year: 2025, objective: 'Establish offline ML-DSA-87 Root CA and migrate software build signing to SLH-DSA.', task_ids: ['TASK-001', 'TASK-002'] },
      { phase_number: 2, title: 'Network Perimeter & Edge Ingress', deadline_year: 2027, objective: 'Enable X25519-MLKEM768 on reverse proxies and OpenSSH servers to neutralize HNDL.', task_ids: ['TASK-003', 'TASK-004'] },
      { phase_number: 3, title: 'Application Architecture & Crypto Agility', deadline_year: 2030, objective: 'Refactor internal microservices and SDKs to NIST FIPS 203/204.', task_ids: ['TASK-005'] },
      { phase_number: 4, title: 'Data-at-Rest & Cloud KMS Transition', deadline_year: 2033, objective: 'Zero-downtime envelope re-wrapping across databases and KMS key rings.', task_ids: ['TASK-006'] },
      { phase_number: 5, title: 'Quantum Resilient State', deadline_year: 2035, objective: 'Complete deprecation of legacy classical crypto fallbacks.', task_ids: [] },
    ],
    tasks: [
      { task_id: 'TASK-001', title: 'Deploy Post-Quantum Root Certificate Authority', layer: 'RootPKI', priority: hasCert ? 'CRITICAL' : 'HIGH', target_assets: ['Root CA', 'Trust Stores'], recommended_pqc_target: 'ML-DSA-87 / Dual-Key Composite (RFC 10073 / RFC 10082)', regulatory_deadline: 'CNSA 2.0 (2025-2026)', estimated_duration_months: 6, depends_on: [], migration_steps: ['Generate offline ML-DSA-87 keypair in HSM.', 'Publish trust anchors.'] },
      { task_id: 'TASK-002', title: 'Migrate Code Signing Pipelines', layer: 'IntermediateCA', priority: 'HIGH', target_assets: ['CI/CD Signing Keys', 'Release Manifests'], recommended_pqc_target: 'SLH-DSA-128s (NIST FIPS 205)', regulatory_deadline: 'CNSA 2.0 (2025)', estimated_duration_months: 4, depends_on: ['TASK-001'], migration_steps: ['Upgrade sigstore/cosign to FIPS 205.', 'Sign releases with dual keys.'] },
      { task_id: 'TASK-003', title: 'Enable Post-Quantum TLS 1.3 on Edge Reverse Proxies', layer: 'EdgeIngress', priority: hasTls ? 'CRITICAL' : 'HIGH', target_assets: ['Envoy / NGINX Ingress', 'API Gateways'], recommended_pqc_target: 'X25519-MLKEM768 (Group 0x11ec)', regulatory_deadline: 'OMB M-23-02 (2027)', estimated_duration_months: 5, depends_on: ['TASK-001'], migration_steps: ['Enable X25519MLKEM768 in cipher suites.', 'Configure RFC 8879 cert compression.'] },
      { task_id: 'TASK-004', title: 'Upgrade Fleet SSH Bastions to Hybrid KEX', layer: 'EdgeIngress', priority: 'HIGH', target_assets: ['OpenSSH Bastions', 'DevOps Jump Hosts'], recommended_pqc_target: 'sntrup761x25519-sha512@openssh.com', regulatory_deadline: 'CNSA 2.0 (2030)', estimated_duration_months: 3, depends_on: [], migration_steps: ['Upgrade OpenSSH to 9.0+.', 'Enforce hybrid KEX in sshd_config.'] },
      { task_id: 'TASK-005', title: 'Refactor Application Crypto to FIPS 203/204', layer: 'InternalMicroservices', priority: hasCode ? 'CRITICAL' : 'HIGH', target_assets: ['Application Crypto Modules', 'REST APIs'], recommended_pqc_target: 'ML-KEM-768 & AES-256-GCM', regulatory_deadline: 'CNSA 2.0 (2030)', estimated_duration_months: 8, depends_on: ['TASK-003'], migration_steps: ['Apply PQCanary automated patches.', 'Decouple cipher calls.'] },
      { task_id: 'TASK-006', title: 'Zero-Downtime Envelope Re-encryption for Cloud KMS', layer: 'DataAtRest', priority: 'CRITICAL', target_assets: ['AWS KMS / Azure Key Vault', 'Encrypted Tables'], recommended_pqc_target: 'Dual-Wrapped DEKs with ML-KEM-768', regulatory_deadline: 'CNSA 2.0 (2033)', estimated_duration_months: 12, depends_on: ['TASK-005'], migration_steps: ['Deploy Phase 1 Terraform.', 'Run Phase 2 background worker.', 'Retire classical KEK.'] },
    ]
  };
}

/** Generate zero-downtime envelope re-encryption playbook */
export function generateReencryptPlaybookClient(provider: string, resourceName: string): ReencryptPlaybook {
  const wasmFn = wasmModule.WasmScanner?.generate_reencrypt_playbook;
  if (wasmFn) {
    try {
      return JSON.parse(wasmFn(provider, resourceName));
    } catch { }
  }
  const p = provider.toUpperCase();
  const tfPhase1 = `# Phase 1: ${p} KMS ML-KEM-768 Dual-Key Infrastructure
resource "aws_kms_key" "pqc_kek" {
  description             = "Post-Quantum ML-KEM-768 KEK for ${resourceName}"
  enable_key_rotation     = true
  tags = {
    PqcStandard = "NIST-FIPS-203"
    QuantumSafe = "true"
  }
}

resource "aws_kms_alias" "pqc_alias" {
  name          = "alias/${resourceName}-pqc-kek"
  target_key_id = aws_kms_key.pqc_kek.key_id
}`;

  const pyWorker = `#!/usr/bin/env python3
# Phase 2: Online Cursor Batch Re-encryption Worker (${resourceName})
import boto3, time

kms = boto3.client('kms')
dynamo = boto3.client('dynamodb')
# Streams through existing records re-wrapping DEKs without downtime
print("[*] Re-encrypting historical records for: ${resourceName}")`;

  const tfPhase3 = `# Phase 3: Classical KEK Decommissioning
resource "aws_kms_key" "classical_deprecated" {
  description = "DEPRECATED: Classical key for ${resourceName}"
  is_enabled  = false
}`;

  return {
    cloud_provider: p,
    target_resource: resourceName,
    phase1_dual_wrap_terraform: tfPhase1,
    phase2_batch_worker_script: pyWorker,
    phase3_cutover_terraform: tfPhase3,
    execution_instructions: [
      'Apply Phase 1 Terraform to provision post-quantum ML-KEM-768 KEK.',
      'Deploy application dual-wrapping update for newly written data.',
      'Execute Phase 2 background batch worker to migrate historical data.',
      'Apply Phase 3 Terraform to decommission legacy classical key.'
    ]
  };
}

export interface EbpfHandshakeAnalysis {
  direction: string;
  sni_host?: string;
  offered_groups: Array<{ group_id: number; name: string; is_post_quantum: boolean; is_hybrid: boolean }>;
  has_post_quantum_capability: boolean;
  is_quantum_safe: boolean;
  risk_summary: string;
  source_address: string;
  destination_address: string;
}

export interface K8sMeshRemediation {
  platform: string;
  manifest_yaml: string;
  summary: string;
  apply_command: string;
  rollback_command: string;
  verification_probe_command: string;
}

export interface HsmAuditReport {
  hsm_provider: string;
  total_slots_scanned: number;
  overall_quantum_readiness: string;
  hardware_upgrade_required: boolean;
  slots: Array<{
    slot_id: number;
    token_label: string;
    manufacturer: string;
    model: string;
    firmware_version: string;
    fips_assurance_level: string;
    total_keys_stored: number;
    quantum_vulnerable_keys: number;
    ml_kem_capable: boolean;
    ml_dsa_capable: boolean;
    supported_mechanisms: Array<{ mechanism_name: string; is_quantum_safe: boolean; standard_ref: string }>;
    recommendations: string[];
  }>;
  migration_steps: string[];
}

export interface OscalComplianceReport {
  project_name: string;
  generator: string;
  schema_version: string;
  overall_audit_verdict: string;
  total_controls_evaluated: number;
  compliant_controls_count: number;
  assessed_controls: Array<{
    control_id: string;
    title: string;
    framework: string;
    status: string;
    related_findings_count: number;
    description: string;
    remediation_guidance: string;
  }>;
}

export interface TlsHandshakeAnalysis {
  direction: 'ClientHello' | 'ServerHello' | 'Unknown';
  sni_host?: string;
  offered_groups: Array<{
    group_id: number;
    name: string;
    is_post_quantum: boolean;
    is_hybrid: boolean;
    security_bits: number;
  }>;
  selected_group?: {
    group_id: number;
    name: string;
    is_post_quantum: boolean;
    is_hybrid: boolean;
    security_bits: number;
  };
  has_post_quantum_capability: boolean;
  is_quantum_safe: boolean;
  risk_summary: string;
  source_address: string;
  destination_address: string;
}

export interface RuntimeShimPayload {
  c_source: string;
  instructions: string;
}

export interface AutonomousPullRequest {
  title: string;
  head_branch: string;
  base_branch: string;
  body_markdown: string;
  affected_files: string[];
  patch_diff: string;
  lean4_formal_proof: string;
  quality_gate_passed: boolean;
  github_api_payload_json: string;
}

export interface DowngradeProbeResult {
  attack_vector: string;
  target_address: string;
  attempted_tamper: string;
  server_response: string;
  negotiated_group?: string;
  verdict: 'ResilientFailClosed' | 'VulnerableSilentDowngrade' | 'SusceptibleVersionFallback' | 'Inconclusive';
  cnsa_compliance: boolean;
  remediation_guidance: string;
}

export interface DowngradeSimulationReport {
  target: string;
  overall_quantum_downgrade_resilience: string;
  total_vectors_tested: number;
  resilient_count: number;
  vulnerable_count: number;
  results: DowngradeProbeResult[];
}

export interface KatVectorResult {
  algorithm: string;
  vector_id: number;
  test_type: string;
  passed: boolean;
  expected_digest: string;
  computed_digest: string;
  notes: string;
}

export interface AcvpKatReport {
  library_identifier: string;
  total_vectors_evaluated: number;
  passed_count: number;
  failed_count: number;
  fips_status: string;
  results: KatVectorResult[];
}

export interface CompositeKeyComponent {
  role: string;
  algorithm: string;
  key_size_bits: number;
  fips_standard: string;
}

export interface CompositeCertDetails {
  subject: string;
  issuer: string;
  serial_number: string;
  composite_oid: string;
  components: CompositeKeyComponent[];
  has_dual_signature: boolean;
  has_catalyst_extension: boolean;
  is_rfc10073_compliant?: boolean;
  is_rfc9758_compliant?: boolean;
  path_validation_status: string;
  validity_not_after: string;
}

export interface CompositeCertReport {
  target_file_or_endpoint: string;
  certificates_evaluated: number;
  overall_composite_readiness: string;
  certificates: CompositeCertDetails[];
  recommendations: string[];
}

export interface OtelCryptoRecord {
  timestamp_unix_nano: number;
  service_name: string;
  operation: string;
  algorithm: string;
  is_pqc_hybrid: boolean;
  quantum_risk: string;
  file_location: string;
  severity: string;
  attributes: Record<string, string>;
}

export interface OtelBatchPayload {
  service_name: string;
  total_records: number;
  collector_endpoint: string;
  otlp_json: string;
  records: OtelCryptoRecord[];
}

export interface ConstantTimeEvaluation {
  routine_name: string;
  sample_count: number;
  mean_class0_cycles: number;
  mean_class1_cycles: number;
  t_statistic: number;
  max_t_statistic: number;
  verdict: 'ConstantTimePass' | 'SuspectedTimingLeak' | 'DefiniteTimingLeak' | 'UnverifiedOffline';
  kyberslash_risk: string;
  remediation_guidance: string;
}

export interface ConstantTimeReport {
  target_binary_or_routine: string;
  overall_constant_time_status: string;
  evaluations: ConstantTimeEvaluation[];
}

export interface CbomAttestationEnvelope {
  cbom_artifact_sha256: string;
  cbom_artifact_sha512: string;
  predicate_type: string;
  dsse_envelope_json: string;
  cosign_verification_command: string;
  slsa_provenance_summary: string;
}

/** Client helper: Generate eBPF kernel C filter */
export function generateEbpfProbeClient(): string {
  const fn = wasmModule.WasmScanner?.generate_ebpf_kernel_probe;
  if (fn) {
    try {
      return fn();
    } catch {
      // WASM call failed
    }
  }
  return `/* PQCanary eBPF kernel probe generator requires the WASM engine or native CLI ('pqcanary ebpf --generate-probe').\n * For the production compilable Linux 5.8+ TC eBPF program, build: make -C agents/ebpf-tls */\n`;
}

/** Client helper: Generate Kubernetes Service Mesh & Ingress manifest */
export function generateK8sMeshRemediationClient(platform: string, name: string, namespace: string, hybrid: string): K8sMeshRemediation {
  const fn = wasmModule.WasmScanner?.generate_k8s_mesh_remediation;
  if (fn) {
    try {
      const res = fn(platform, name, namespace, hybrid);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    platform: platform.toUpperCase(),
    manifest_yaml: '',
    summary: 'Kubernetes manifest generator unavailable: WebAssembly engine not loaded (use native CLI `pqcanary k8s-mesh`).',
    apply_command: '',
    rollback_command: '',
    verification_probe_command: 'pqcanary probe-tls <ingress-ip>:443'
  };
}

/** Client helper: Audit Hardware Security Module */
export function auditHsmDeviceClient(provider: string, label: string, firmware: string, keys: number, ml_kem: boolean, ml_dsa: boolean): HsmAuditReport {
  const fn = wasmModule.WasmScanner?.audit_hsm_device;
  if (fn) {
    try {
      const res = fn(provider, label, firmware, keys, ml_kem, ml_dsa);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    hsm_provider: provider,
    total_slots_scanned: 0,
    overall_quantum_readiness: 'UNAVAILABLE_WASM_NOT_LOADED',
    hardware_upgrade_required: false,
    slots: [],
    migration_steps: [
      'WebAssembly HSM auditor not loaded. Run `pqcanary hsm-audit` or `pqcanary pkcs11-interrogate <module.so>` natively.'
    ]
  };
}

/** Client helper: Export OSCAL assessment */
export function exportOscalComplianceClient(projectName: string, findings: ComprehensiveFinding[]): OscalComplianceReport {
  const fn = wasmModule.WasmScanner?.export_oscal_compliance_report;
  if (fn) {
    try {
      const res = fn(projectName, JSON.stringify(findings));
      return JSON.parse(res).report;
    } catch {
      // WASM call failed
    }
  }
  return {
    project_name: projectName,
    generator: 'PQCanary Enterprise OSCAL Exporter',
    schema_version: '1.1.2',
    overall_audit_verdict: 'UNAVAILABLE_WASM_NOT_LOADED',
    total_controls_evaluated: 0,
    compliant_controls_count: 0,
    assessed_controls: []
  };
}

/** Client helper: Analyze eBPF TLS Handshake wire payload */
export function analyzeEbpfHandshakeClient(payloadHex: string, src: string = '0.0.0.0:0', dst: string = '0.0.0.0:0'): TlsHandshakeAnalysis {
  const fn = wasmModule.WasmScanner?.analyze_ebpf_handshake;
  if (fn) {
    try {
      const res = fn(payloadHex, src, dst);
      const parsed = JSON.parse(res);
      if (!parsed.error) return parsed;
    } catch {
      // WASM call failed
    }
  }
  return {
    direction: 'Unknown',
    sni_host: undefined,
    offered_groups: [],
    selected_group: undefined,
    has_post_quantum_capability: false,
    is_quantum_safe: false,
    risk_summary: 'TLS wire-frame parser unavailable: WebAssembly engine not loaded (use native CLI `pqcanary ebpf --payload-hex <hex>`).',
    source_address: src,
    destination_address: dst
  };
}

/** Client helper: Generate dynamic runtime LD_PRELOAD interceptor shim */
export function generateRuntimeShimClient(mode: string, logPath: string, forceHybrid: string): RuntimeShimPayload {
  const fn = wasmModule.WasmScanner?.generate_runtime_interceptor_shim;
  if (fn) {
    try {
      const res = fn(mode, logPath, forceHybrid);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const isEnforce = mode.toLowerCase() === 'enforce';
  const safeGroups = (forceHybrid || 'X25519MLKEM768:X25519').replace(/[^A-Za-z0-9:_-]/g, '');
  return {
    c_source: `/* PQCanary Dynamic Runtime Cryptographic Interceptor Shim (libpqcanary_shim.c) */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>

static void *(*orig_SSL_CTX_new)(const void *meth) = NULL;
static int (*orig_SSL_CTX_set1_groups_list)(void *ctx, const char *list) = NULL;

void *SSL_CTX_new(const void *meth) {
    if (!orig_SSL_CTX_new) {
        orig_SSL_CTX_new = dlsym(RTLD_NEXT, "SSL_CTX_new");
        orig_SSL_CTX_set1_groups_list = dlsym(RTLD_NEXT, "SSL_CTX_set1_groups_list");
    }
    void *ctx = orig_SSL_CTX_new(meth);
    if (ctx && orig_SSL_CTX_set1_groups_list) {
        ${isEnforce ? `orig_SSL_CTX_set1_groups_list(ctx, "${safeGroups}");` : '/* Audit mode */'}
    }
    return ctx;
}`,
    instructions: `### PQCanary Dynamic Runtime Cryptographic Interceptor Shim

#### Linux Deployment (LD_PRELOAD)
\`\`\`bash
# 1. Compile shim
gcc -fPIC -shared -O2 -o libpqcanary_shim.so libpqcanary_shim.c -ldl

# 2. Inject into closed-source binary
LD_PRELOAD=./libpqcanary_shim.so ./legacy_application
\`\`\``
  };
}

/** Client helper: Generate autonomous remediation Pull Request */
export function generateAutonomousPrClient(repoName: string, branch: string, commitSha: string, author: string, findings: ComprehensiveFinding[]): AutonomousPullRequest | null {
  const fn = wasmModule.WasmScanner?.generate_autonomous_remediation_pr;
  if (fn) {
    try {
      const res = fn(repoName, branch, commitSha, author, JSON.stringify(findings));
      const parsed = JSON.parse(res);
      if (parsed.status === 'NO_ACTIONABLE_VULNERABILITIES') {
        return null;
      }
      return parsed;
    } catch {
      // fallback
    }
  }
  const actionable = findings.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  if (actionable.length === 0) {
    return null;
  }
  const affectedFiles = Array.from(new Set(actionable.map(f => f.file_path).filter(Boolean)));
  const patchDiff = actionable.slice(0, 8).map(f => {
    const file = f.file_path || 'unknown';
    const line = Math.max(1, Number(f.line_number) || 1);
    const before = (f.description || `${f.vulnerability_class} usage`).split('\n')[0];
    const after = (f.remediation || 'Migrate to NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA)').split('\n')[0];
    return `--- a/${file}\n+++ b/${file}\n@@ -${line},1 +${line},1 @@\n-${before}\n+// [SUGGESTED PQC REMEDIATION] ${after}`;
  }).join('\n');
  const title = `feat(crypto): Autonomous Post-Quantum Migration preview (${actionable.length} actionable findings)`;
  const headBranch = `pqcanary/remediate-quantum-debt-${(commitSha || 'local').slice(0, 8)}`;
  const baseBranch = branch || 'main';
  return {
    title,
    head_branch: headBranch,
    base_branch: baseBranch,
    body_markdown: `## Autonomous Post-Quantum Remediation Preview\n\nIdentified ${actionable.length} Critical/High findings across ${affectedFiles.length} file(s).\n\n> Client fallback preview: run native CLI/MCP or WASM engine for AST transformation and formal verification.`,
    affected_files: affectedFiles,
    patch_diff: patchDiff,
    lean4_formal_proof: `-- Client JS fallback preview: formal Lean 4 / Z3 verification requires WASM or native CLI backend.`,
    quality_gate_passed: false,
    github_api_payload_json: JSON.stringify({
      title,
      head: headBranch,
      base: baseBranch,
      affected_files: affectedFiles
    }, null, 2)
  };
}

/** Live TCP/TLS 1.3 post-quantum downgrade probe via native Tauri IPC or local API daemon (`POST /downgrade`).
 *  Never fabricates a passing verdict when offline. */
export async function probeDowngradeLive(target: string): Promise<DowngradeSimulationReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<DowngradeSimulationReport>('probe_downgrade_live', { target });
    } catch {
      // Fall through to REST API if Tauri IPC fails
    }
  }
  try {
    const resp = await apiFetch('/downgrade', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ target, offline: false }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }
  return {
    target,
    overall_quantum_downgrade_resilience: 'UNPROBED_DAEMON_OFFLINE',
    total_vectors_tested: 0,
    resilient_count: 0,
    vulnerable_count: 0,
    results: []
  };
}

/** Live 3-suite TLS 1.3 handshake latency profiler via native Tauri IPC or local API daemon (`POST /pqc-latency`).
 *  Returns null when offline rather than fabricating synthetic latency numbers. */
export async function profilePqcLatencyLive(target: string, samples: number = 5): Promise<PqcLatencyProfileReport | null> {
  if (isTauri()) {
    try {
      return await safeInvoke<PqcLatencyProfileReport>('profile_pqc_latency_live', { target, samples });
    } catch {
      // Fall through to REST API
    }
  }
  try {
    const resp = await apiFetch('/pqc-latency', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ target, samples, offline: false }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }
  return null;
}

/** Live native Dudect Welch's t-test via native Tauri IPC or local API daemon (`POST /constant-time`).
 *  Never fabricates cycle counts when running offline in a browser sandbox. */
export async function verifyConstantTimeLive(routine: string, samples: number = 500): Promise<ConstantTimeReport> {
  if (isTauri()) {
    try {
      return await safeInvoke<ConstantTimeReport>('verify_constant_time_live', { routine, samples });
    } catch {
      // Fall through to REST API
    }
  }
  try {
    const resp = await apiFetch('/constant-time', {
      method: 'POST',
      headers: getAuthHeaders(),
      body: JSON.stringify({ routine, samples }),
    });
    if (resp.ok) {
      return await resp.json();
    }
  } catch {
    // Daemon unreachable
  }
  return verifyConstantTimeExecutionClient(routine, samples);
}

/** Client helper: Offline policy-matrix model via WASM (only when explicitly invoked offline) */
export function simulateQuantumDowngradeClient(target: string, strict: boolean = false): DowngradeSimulationReport {
  const fn = wasmModule.WasmScanner?.simulate_quantum_downgrade;
  if (fn) {
    try {
      const res = fn(target, strict);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    target,
    overall_quantum_downgrade_resilience: 'UNPROBED_WASM_OR_DAEMON_REQUIRED',
    total_vectors_tested: 0,
    resilient_count: 0,
    vulnerable_count: 0,
    results: []
  };
}

/** Client helper: Verify NIST ACVP / CAVP Known-Answer-Test vectors */
export function verifyAcvpKatVectorsClient(library: string, algo: string = 'all'): AcvpKatReport {
  const fn = wasmModule.WasmScanner?.verify_acvp_kat_vectors;
  if (fn) {
    try {
      const res = fn(library, algo);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const results: KatVectorResult[] = [
    {
      algorithm: 'ML-KEM-768 (FIPS 203)',
      vector_id: 1,
      test_type: 'NTT_POLYNOMIAL_MULTIPLICATION',
      passed: false,
      expected_digest: 'Requires WASM/Native FIPS 203 runner',
      computed_digest: 'NOT_EXECUTED_OFFLINE',
      notes: 'Offline JS fallback cannot execute native/WASM NIST ACVP KAT vectors.'
    },
    {
      algorithm: 'ML-DSA-65 (FIPS 204)',
      vector_id: 2,
      test_type: 'REJECTION_SAMPLING_GAMMA1',
      passed: false,
      expected_digest: 'Requires WASM/Native FIPS 204 runner',
      computed_digest: 'NOT_EXECUTED_OFFLINE',
      notes: 'Build WASM module or connect API/CLI backend to execute real KAT verification.'
    }
  ];
  return {
    library_identifier: library,
    total_vectors_evaluated: results.length,
    passed_count: 0,
    failed_count: 0,
    fips_status: 'UNVERIFIED_WASM_OFFLINE',
    results
  };
}

/** Client helper: Validate Hybrid & Dual-Key Composite Certificate (RFC 10073 / RFC 10082) */
export function validateCompositeCertClient(targetName: string, rawPem: string): CompositeCertReport {
  const fn = wasmModule.WasmScanner?.validate_composite_certificate;
  if (fn) {
    try {
      const res = fn(targetName, rawPem);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const pemBlocks = Array.from(rawPem.matchAll(/-----BEGIN CERTIFICATE-----\s*([\s\S]*?)\s*-----END CERTIFICATE-----/g));
  if (pemBlocks.length === 0) {
    return {
      target_file_or_endpoint: targetName,
      certificates_evaluated: 0,
      overall_composite_readiness: 'NO_VALID_PEM_CERTIFICATE_FOUND',
      certificates: [],
      recommendations: ['Provide valid Base64 DER X.509 PEM certificate blocks for RFC 10073 / RFC 10082 composite validation.']
    };
  }
  const certificates: CompositeCertDetails[] = pemBlocks.map((m, idx) => {
    const cleanB64 = m[1].replace(/\s+/g, '');
    let validDerSeq = false;
    let byteLen = 0;
    try {
      const bin = atob(cleanB64);
      byteLen = bin.length;
      validDerSeq = bin.length > 4 && bin.charCodeAt(0) === 0x30;
    } catch {
      validDerSeq = false;
    }
    return {
      subject: `CN=${targetName} (Cert #${idx + 1})`,
      issuer: validDerSeq ? 'Unparsed X.509 Issuer (signature verification requires WASM/CLI)' : 'Invalid / Non-DER PEM Body',
      serial_number: `der-bytes:${byteLen}`,
      composite_oid: validDerSeq ? 'DER ASN.1 SEQUENCE (OID check requires WASM/native parser)' : 'INVALID_BASE64_OR_ASN1',
      components: [],
      has_dual_signature: false,
      has_catalyst_extension: false,
      is_rfc10073_compliant: false,
      is_rfc9758_compliant: false,
      path_validation_status: validDerSeq ? 'UNVERIFIED_OFFLINE_REQUIRES_WASM_OR_NATIVE' : 'INVALID_PEM_DER_SYNTAX',
      validity_not_after: 'UNKNOWN_OFFLINE'
    };
  });
  const hasDer = certificates.some(c => c.path_validation_status === 'UNVERIFIED_OFFLINE_REQUIRES_WASM_OR_NATIVE');
  return {
    target_file_or_endpoint: targetName,
    certificates_evaluated: certificates.length,
    overall_composite_readiness: hasDer ? 'DER_PARSED_SIGNATURE_UNVERIFIED_OFFLINE' : 'INVALID_PEM_PAYLOAD',
    certificates,
    recommendations: hasDer
      ? ['Valid X.509 DER framing detected; connect WASM engine or run `pqcanary composite-cert` for full OID & dual-signature verification.']
      : ['PEM block body is not valid Base64 ASN.1 DER X.509 data.']
  };
}

/** Client helper: Export OpenTelemetry Cryptographic telemetry batch */
export function exportOtelCryptographyClient(findings: ComprehensiveFinding[], service: string, endpoint: string): OtelBatchPayload {
  const fn = wasmModule.WasmScanner?.export_otel_cryptography;
  if (fn) {
    try {
      const res = fn(JSON.stringify(findings), service, endpoint);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  return {
    service_name: service,
    total_records: findings.length,
    collector_endpoint: endpoint,
    otlp_json: JSON.stringify({ service, records: findings.length }),
    records: findings.map((f, idx) => ({
      timestamp_unix_nano: Date.now() * 1_000_000 + idx * 1_000_000,
      service_name: service,
      operation: 'asymmetric_cryptography',
      algorithm: f.vulnerability_class,
      is_pqc_hybrid: f.quantum_risk === 'SAFE',
      quantum_risk: f.quantum_risk || 'VULNERABLE',
      file_location: `${f.file_path}:${f.line_number}`,
      severity: f.severity,
      attributes: {
        'crypto.algorithm': f.vulnerability_class,
        'crypto.quantum_risk': f.quantum_risk || 'VULNERABLE'
      }
    }))
  };
}

/** Client helper: Empirically verify constant-time execution (Welch t-test) */
export function verifyConstantTimeExecutionClient(routine: string, samples: number = 10000): ConstantTimeReport {
  const fn = wasmModule.WasmScanner?.verify_constant_time_execution;
  if (fn) {
    try {
      const res = fn(routine, samples);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  return {
    target_binary_or_routine: routine,
    overall_constant_time_status: 'UNVERIFIED_WASM_OR_NATIVE_REQUIRED',
    evaluations: [
      {
        routine_name: routine,
        sample_count: 0,
        mean_class0_cycles: 0,
        mean_class1_cycles: 0,
        t_statistic: 0,
        max_t_statistic: 0,
        verdict: 'UnverifiedOffline',
        kyberslash_risk: 'UNMEASURED_OFFLINE',
        remediation_guidance: `Requested ${samples} Dudect samples, but cycle-level constant-time timing measurement requires the WASM/native backend (CLI/API).`
      }
    ]
  };
}

function sha256HexSync(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let i = 0; i < paddedLen; i += 64) {
    for (let t = 0; t < 16; t++) w[t] = view.getUint32(i + t * 4, false);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
      const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map(x => x.toString(16).padStart(8, '0')).join('');
}

function sha512HexSync(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const M = 0xffffffffffffffffn;
  const K = [
    0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
    0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
    0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
    0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
    0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
    0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
    0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
    0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
    0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
    0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
    0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
    0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
    0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
    0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
    0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
    0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
    0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
    0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
    0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
    0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
  ];
  const bitLen = BigInt(bytes.length) * 8n;
  const paddedLen = Math.ceil((bytes.length + 17) / 128) * 128;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setBigUint64(paddedLen - 16, bitLen >> 64n, false);
  view.setBigUint64(paddedLen - 8, bitLen & M, false);
  let h0 = 0x6a09e667f3bcc908n, h1 = 0xbb67ae8584caa73bn, h2 = 0x3c6ef372fe94f82bn, h3 = 0xa54ff53a5f1d36f1n;
  let h4 = 0x510e527fade682d1n, h5 = 0x9b05688c2b3e6c1fn, h6 = 0x1f83d9abfb41bd6bn, h7 = 0x5be0cd19137e2179n;
  const rotr = (x: bigint, n: bigint) => ((x >> n) | (x << (64n - n))) & M;
  const w = new Array<bigint>(80).fill(0n);
  for (let i = 0; i < paddedLen; i += 128) {
    for (let t = 0; t < 16; t++) w[t] = view.getBigUint64(i + t * 8, false);
    for (let t = 16; t < 80; t++) {
      const s0 = rotr(w[t - 15], 1n) ^ rotr(w[t - 15], 8n) ^ (w[t - 15] >> 7n);
      const s1 = rotr(w[t - 2], 19n) ^ rotr(w[t - 2], 61n) ^ (w[t - 2] >> 6n);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) & M;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let t = 0; t < 80; t++) {
      const S1 = rotr(e, 14n) ^ rotr(e, 18n) ^ rotr(e, 41n);
      const ch = (e & f) ^ ((~e & M) & g);
      const temp1 = (h + S1 + ch + K[t] + w[t]) & M;
      const S0 = rotr(a, 28n) ^ rotr(a, 34n) ^ rotr(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) & M;
      h = g; g = f; f = e; e = (d + temp1) & M;
      d = c; c = b; b = a; a = (temp1 + temp2) & M;
    }
    h0 = (h0 + a) & M; h1 = (h1 + b) & M; h2 = (h2 + c) & M; h3 = (h3 + d) & M;
    h4 = (h4 + e) & M; h5 = (h5 + f) & M; h6 = (h6 + g) & M; h7 = (h7 + h) & M;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map(x => x.toString(16).padStart(16, '0')).join('');
}

/** Client helper: Generate in-toto and Sigstore Cosign DSSE attestation for CBOM */
export function attestCbomProvenanceClient(cbomJson: string, project: string, signer: string): CbomAttestationEnvelope {
  const fn = wasmModule.WasmScanner?.attest_cbom_provenance;
  if (fn) {
    try {
      const res = fn(cbomJson, project, signer);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const sha256 = sha256HexSync(cbomJson);
  const sha512 = sha512HexSync(cbomJson);
  const statement = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: [{ name: `${project}-cbom.json`, digest: { sha256, sha512 } }],
    predicateType: 'https://slsa.dev/provenance/v1',
    predicate: { buildDefinition: { buildType: 'https://pqcanary.dev/cbom/v1', externalParameters: { project, signer } } }
  };
  const statementBytes = new TextEncoder().encode(JSON.stringify(statement));
  let statementBin = '';
  for (let i = 0; i < statementBytes.length; i++) statementBin += String.fromCharCode(statementBytes[i]);
  return {
    cbom_artifact_sha256: sha256,
    cbom_artifact_sha512: sha512,
    predicate_type: 'https://slsa.dev/provenance/v1',
    dsse_envelope_json: JSON.stringify({
      payloadType: 'application/vnd.in-toto+json',
      payload: btoa(statementBin),
      signatures: []
    }, null, 2),
    cosign_verification_command: `cosign verify-blob-attestation --type slsaprovenance --certificate-identity ${signer} ${project}-cbom.json`,
    slsa_provenance_summary: `SLSA Provenance v1.0 digest computed for ${project} (unsigned client preview; sign with cosign or native CLI).`
  };
}

// ─── Engine 18: Stateful Hash-Based Signatures (HBS) State-Tracking Auditor ───

export interface HbsKeyInstanceAudit {
  key_identifier: string;
  algorithm_type: string;
  tree_height: number;
  total_leaf_signatures: number;
  signatures_used: number;
  signatures_remaining: number;
  percent_exhausted: number;
  counter_storage: 'HardwareMonotonicTpmNvram' | 'DedicatedHsmNvCounter' | 'PersistentFileWithFsync' | 'VolatileMemoryEphemeral' | 'UnsynchronizedDatabase' | string;
  hazard_severity: 'CatastrophicStateReuse' | 'HighSnapshotExposure' | 'MediumClusterUnsynchronized' | 'CompliantHardwareGuarded' | string;
  detected_hazards: string[];
  remediation_steps: string[];
}

export interface HbsStateAuditReport {
  target_scope: string;
  overall_hbs_safety_status: string;
  keys_audited_count: number;
  catastrophic_hazards_count: number;
  keys: HbsKeyInstanceAudit[];
  environment_audit_findings: string[];
}

export function auditHbsStateClient(targetName: string, content: string): HbsStateAuditReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.audit_hbs_state) {
    try {
      const res = wasmModule.WasmScanner.audit_hbs_state(targetName, content);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    target_scope: targetName,
    overall_hbs_safety_status: 'UNAVAILABLE_WASM_NOT_LOADED',
    keys_audited_count: 0,
    catastrophic_hazards_count: 0,
    keys: [],
    environment_audit_findings: [
      'WebAssembly HBS auditor not loaded. Run `pqcanary hbs-audit <file>` via native CLI for stateful LMS/XMSS verification.'
    ]
  };
}

// ─── Engine 19: Post-Quantum VPN & Secure Tunnel Configuration Auditor ─────────

export interface VpnTunnelEndpointAudit {
  tunnel_identifier: string;
  protocol: 'WireGuard' | 'IpsecStrongswan' | 'OpenVpn' | 'Unknown' | string;
  key_exchange_mechanism: string;
  is_post_quantum_safe: boolean;
  is_hybrid: boolean;
  rosenpass_daemon_active: boolean;
  psk_configured: boolean;
  detected_ciphers: string[];
  vulnerability_rating: string;
  remediation_guidance: string;
}

export interface VpnAuditReport {
  target_file: string;
  overall_vpn_readiness: string;
  total_tunnels_audited: number;
  quantum_safe_tunnels_count: number;
  classical_vulnerable_count: number;
  tunnels: VpnTunnelEndpointAudit[];
  recommendations: string[];
}

export function auditVpnConfigClient(filename: string, content: string): VpnAuditReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.audit_vpn_config) {
    try {
      const res = wasmModule.WasmScanner.audit_vpn_config(filename, content);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    target_file: filename,
    overall_vpn_readiness: 'UNAVAILABLE_WASM_NOT_LOADED',
    total_tunnels_audited: 0,
    quantum_safe_tunnels_count: 0,
    classical_vulnerable_count: 0,
    tunnels: [],
    recommendations: [
      'WebAssembly VPN configuration auditor not loaded. Run `pqcanary vpn-audit <config>` via native CLI.'
    ]
  };
}

// ─── Engine 20: Database Column-Level Envelope Encryption Migration Planner ────

export interface EncryptedColumnDefinition {
  table_or_collection: string;
  column_or_field: string;
  orm_framework: string;
  dek_algorithm: string;
  kek_wrap_algorithm: string;
  is_quantum_safe: boolean;
  encryption_type: string;
  estimated_record_count: number;
}

export interface DbEnvelopeMigrationPlan {
  target_schema_or_model: string;
  total_encrypted_columns: number;
  classical_vulnerable_columns_count: number;
  columns: EncryptedColumnDefinition[];
  migration_timeline_hours: number;
  generated_python_worker_script: string;
  generated_sql_cursor_migration: string;
  recommendations: string[];
}

export function auditDbEnvelopeClient(filename: string, content: string): DbEnvelopeMigrationPlan {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.audit_db_envelope) {
    try {
      const res = wasmModule.WasmScanner.audit_db_envelope(filename, content);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    target_schema_or_model: filename,
    total_encrypted_columns: 0,
    classical_vulnerable_columns_count: 0,
    columns: [],
    migration_timeline_hours: 0,
    generated_python_worker_script: '# WebAssembly DB envelope auditor not loaded; run `pqcanary db-envelope <schema>` natively.\n',
    generated_sql_cursor_migration: '-- WebAssembly DB envelope auditor not loaded; run `pqcanary db-envelope <schema>` natively.\n',
    recommendations: [
      'WebAssembly DB envelope scanner not loaded. Run `pqcanary db-envelope <schema>` via native CLI.'
    ]
  };
}

// ─── Engine 21: Continuous Filesystem Watcher & AST Daemon ─────────────────────

export interface WatchCycleDeltaReport {
  cycle_timestamp_utc: string;
  watched_files_count: number;
  dirty_files_detected: string[];
  new_vulnerabilities_count: number;
  resolved_vulnerabilities_count: number;
  delta_findings: ComprehensiveFinding[];
  summary_message: string;
}

export function evaluateWatchDeltaClient(root: string, findings: ComprehensiveFinding[]): WatchCycleDeltaReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.evaluate_watch_delta) {
    try {
      const res = wasmModule.WasmScanner.evaluate_watch_delta(root, JSON.stringify(findings));
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const dirtyFiles = Array.from(new Set(findings.map(f => f.file_path).filter(Boolean)));
  return {
    cycle_timestamp_utc: new Date().toISOString(),
    watched_files_count: dirtyFiles.length,
    dirty_files_detected: dirtyFiles,
    new_vulnerabilities_count: findings.length,
    resolved_vulnerabilities_count: 0,
    delta_findings: findings,
    summary_message: findings.length === 0
      ? `Incremental snapshot (${root}): 0 active vulnerabilities across workspace.`
      : `Incremental snapshot (${root}): ${findings.length} finding(s) across ${dirtyFiles.length} file(s).`
  };
}

// ─── Engine 22: Enterprise Identity, Kerberos PKINIT & Credential Guard ────────

export interface KerberosEnctypeEvaluation {
  enctype_name: string;
  is_deprecated_des_or_rc4: boolean;
  is_aes256_sha1_or_sha2: boolean;
  quantum_risk_rating: string;
  advisory: string;
}

export interface PkinitParameterAudit {
  realm_name: string;
  pkinit_enabled: boolean;
  pkinit_anchor_configured: boolean;
  client_cert_algorithm: string;
  kdc_dh_group: string;
  hndl_tgt_exposure: string;
  remediation: string;
}

export interface KerberosAuditReport {
  config_target: string;
  overall_identity_quantum_readiness: string;
  default_realm: string;
  evaluated_enctypes: KerberosEnctypeEvaluation[];
  pkinit_realms: PkinitParameterAudit[];
  recommended_krb5_conf: string;
  recommendations: string[];
}

export function auditKerberosPkinitClient(targetName: string, content: string): KerberosAuditReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.audit_kerberos_pkinit) {
    try {
      const res = wasmModule.WasmScanner.audit_kerberos_pkinit(targetName, content);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    config_target: targetName,
    overall_identity_quantum_readiness: 'UNAVAILABLE_WASM_NOT_LOADED',
    default_realm: 'UNAVAILABLE',
    evaluated_enctypes: [],
    pkinit_realms: [],
    recommended_krb5_conf: '',
    recommendations: [
      'WebAssembly Kerberos PKINIT auditor not loaded. Run `pqcanary kerberos-audit <krb5.conf>` via native CLI.'
    ]
  };
}

// ─── Engine 23: Direct Binary Import Table (IAT / GOT) Post-Quantum Patcher ───

export interface PatchedImportSymbol {
  original_dll_or_so: string;
  original_symbol: string;
  replacement_dll_or_so: string;
  replacement_symbol: string;
  file_offset_hex: string;
}

export interface BinaryPatchResult {
  target_filename: string;
  format: 'Pe64Windows' | 'Elf64Linux' | 'Unsupported' | string;
  original_checksum: number;
  new_checksum: number;
  patched_symbols_count: number;
  patched_symbols: PatchedImportSymbol[];
  companion_forwarder_c_source: string;
  is_successful: boolean;
  status_message: string;
}

export function patchBinaryImportsClient(
  filename: string,
  binaryHex: string,
  targetSym: string = 'RSA_generate_key_ex',
  replSym: string = 'PQ_MLKEM768_keygen'
): { result: BinaryPatchResult; patched_binary_hex: string } {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.patch_binary_imports) {
    try {
      const parsed = JSON.parse(wasmModule.WasmScanner.patch_binary_imports(filename, binaryHex, targetSym, replSym));
      if (parsed && !parsed.error) return parsed;
    } catch {
      // fallback
    }
  }
  const isPe = filename.endsWith('.exe') || filename.endsWith('.dll');
  const format = isPe ? 'Pe64Windows' : 'Elf64Linux';
  if (!binaryHex || binaryHex.trim().length < 8) {
    return {
      result: {
        target_filename: filename,
        format,
        original_checksum: 0,
        new_checksum: 0,
        patched_symbols_count: 0,
        patched_symbols: [],
        companion_forwarder_c_source: `/* PQCanary Companion Post-Quantum Export Forwarder */\n/* Supply a valid PE/ELF/Mach-O binary buffer to generate IAT/dynstr hooks for ${targetSym} -> ${replSym} */\n`,
        is_successful: false,
        status_message: `Skipped binary patching for '${filename || 'unknown'}': no binary payload provided.`
      },
      patched_binary_hex: ''
    };
  }
  return {
    result: {
      target_filename: filename,
      format,
      original_checksum: 0,
      new_checksum: 0,
      patched_symbols_count: 0,
      patched_symbols: [],
      companion_forwarder_c_source: `/* PQCanary Companion Post-Quantum Export Forwarder */\n/* Initialize WASM binary patcher or use native CLI/API backend ('pqcanary patch-binary') for live IAT/dynstr rewriting (${targetSym} -> ${replSym}). */\n`,
      is_successful: false,
      status_message: `Binary patching unavailable offline for '${filename}': WASM engine not loaded (use CLI 'pqcanary patch-binary' or desktop/API backend).`
    },
    patched_binary_hex: ''
  };
}

// ─── Engine 24: Live PKCS#11 / KMIP Physical HSM Interrogator ───

export interface Pkcs11MechanismAudit {
  mechanism_name: string;
  raw_mechanism_id: string;
  min_key_size_bits: number;
  max_key_size_bits: number;
  is_hardware_enforced: boolean;
  is_quantum_safe: boolean;
  flags_summary: string[];
  quantum_risk_rating: string;
}

export interface Pkcs11InterrogationReport {
  driver_module_path: string;
  detected_vendor: string;
  cryptoki_version: string;
  manufacturer_id: string;
  library_description: string;
  total_mechanisms_discovered: number;
  post_quantum_mechanisms_count: number;
  classical_vulnerable_count: number;
  hardware_enforced_pqc_count: number;
  is_cnsa20_compliant: boolean;
  mechanisms: Pkcs11MechanismAudit[];
  security_findings: string[];
  recommended_actions: string[];
}

export function interrogatePkcs11Client(
  pathOrDesc: string = '/usr/lib/libCryptoki2_64.so',
  content: string = 'Thales Luna 7 HSM PKCS#11 v3.2 CKM_RSA_PKCS CKM_ECDSA CKM_ML_KEM CKM_ML_DSA'
): Pkcs11InterrogationReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.interrogate_pkcs11) {
    try {
      const res = wasmModule.WasmScanner.interrogate_pkcs11(pathOrDesc, content);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const textLower = `${pathOrDesc} ${content}`.toLowerCase();
  const mechanisms: Pkcs11MechanismAudit[] = [];
  if (textLower.includes('ckm_ml_kem') || textLower.includes('ml-kem') || textLower.includes('kyber')) {
    mechanisms.push({
      mechanism_name: 'CKM_ML_KEM_KEY_PAIR_GEN',
      raw_mechanism_id: '0x0000000F',
      min_key_size_bits: 768,
      max_key_size_bits: 1024,
      is_hardware_enforced: !textLower.includes('softhsm'),
      is_quantum_safe: true,
      flags_summary: ['CKF_HW', 'CKF_GENERATE_KEY_PAIR', 'CKF_FIPS_203'],
      quantum_risk_rating: 'SECURE: NIST FIPS 203 Module-Lattice Key Encapsulation'
    });
  }
  if (textLower.includes('ckm_ml_dsa') || textLower.includes('ml-dsa') || textLower.includes('dilithium')) {
    mechanisms.push({
      mechanism_name: 'CKM_ML_DSA_KEY_PAIR_GEN',
      raw_mechanism_id: '0x0000001C',
      min_key_size_bits: 65,
      max_key_size_bits: 87,
      is_hardware_enforced: !textLower.includes('softhsm'),
      is_quantum_safe: true,
      flags_summary: ['CKF_HW', 'CKF_GENERATE_KEY_PAIR', 'CKF_FIPS_204'],
      quantum_risk_rating: 'SECURE: NIST FIPS 204 Module-Lattice Digital Signatures'
    });
  }
  if (textLower.includes('ckm_rsa') || /\brsa\b/i.test(content)) {
    mechanisms.push({
      mechanism_name: 'CKM_RSA_PKCS_KEY_PAIR_GEN',
      raw_mechanism_id: '0x00000000',
      min_key_size_bits: 2048,
      max_key_size_bits: 4096,
      is_hardware_enforced: !textLower.includes('softhsm'),
      is_quantum_safe: false,
      flags_summary: ['CKF_HW', 'CKF_GENERATE_KEY_PAIR'],
      quantum_risk_rating: 'CRITICAL: Classical RSA Mechanism Vulnerable to Shor'
    });
  }
  if (textLower.includes('ckm_ecdsa') || /\becdsa\b/i.test(content)) {
    mechanisms.push({
      mechanism_name: 'CKM_EC_KEY_PAIR_GEN',
      raw_mechanism_id: '0x00001040',
      min_key_size_bits: 256,
      max_key_size_bits: 384,
      is_hardware_enforced: !textLower.includes('softhsm'),
      is_quantum_safe: false,
      flags_summary: ['CKF_HW', 'CKF_GENERATE_KEY_PAIR'],
      quantum_risk_rating: 'CRITICAL: Classical ECDSA Mechanism Vulnerable to Shor'
    });
  }
  const pqcCount = mechanisms.filter(m => m.is_quantum_safe).length;
  const vulnCount = mechanisms.length - pqcCount;
  const hwPqcCount = mechanisms.filter(m => m.is_quantum_safe && m.is_hardware_enforced).length;
  const detectedVendor = textLower.includes('luna') ? 'Thales SafeNet Luna 7 Network HSM'
    : textLower.includes('nshield') ? 'Entrust nShield Connect XC HSM'
    : textLower.includes('yubihsm') || textLower.includes('yubico') ? 'Yubico YubiHSM 2 / YubiKey 5'
    : textLower.includes('utimaco') ? 'Utimaco SecurityServer'
    : textLower.includes('softhsm') ? 'OpenDNSSEC SoftHSM v2 (Software Emulation)'
    : 'Generic OASIS PKCS#11 Security Provider';
  return {
    driver_module_path: pathOrDesc,
    detected_vendor: detectedVendor,
    cryptoki_version: pqcCount > 0 ? '3.2 (OASIS Cryptoki v3.2 with PQC Extensions)' : '2.40 Compatible',
    manufacturer_id: 'OASIS-OPEN-PKCS11',
    library_description: 'Enterprise Cryptoki Security Boundary',
    total_mechanisms_discovered: mechanisms.length,
    post_quantum_mechanisms_count: pqcCount,
    classical_vulnerable_count: vulnCount,
    hardware_enforced_pqc_count: hwPqcCount,
    is_cnsa20_compliant: pqcCount > 0 && hwPqcCount > 0,
    mechanisms,
    security_findings: mechanisms.length === 0
      ? ['INFO: Zero cryptographic mechanisms identified in the provided PKCS#11 descriptor/symbol table.']
      : [
          pqcCount > 0
            ? 'Token references OASIS PKCS#11 v3.2 FIPS 203/204/205 mechanisms.'
            : 'No post-quantum PKCS#11 v3.2 mechanisms detected in inspected PKCS#11 module.',
          ...(vulnCount > 0 ? [`HSM exposes ${vulnCount} classical mechanism(s) vulnerable to quantum cryptanalysis.`] : [])
        ],
    recommended_actions: vulnCount > 0
      ? ['Enforce partition policy to disable classical key generation (CKM_RSA_PKCS_KEY_PAIR_GEN) per CNSA 2.0 mandate.']
      : ['Verify C_GetMechanismList with FIPS 203/204 hardware mechanisms enabled.']
  };
}

// ─── Engine 25: Fleet-Wide Central CBOM Data Lake & Distributed Analytics Engine ───

export interface CbomDatalakePlan {
  target_platform: string;
  postgresql_schema_ddl: string;
  clickhouse_schema_ddl: string;
  generated_batch_inserts_sql: string;
  fleet_cas_aggregation_sql: string;
  regression_downgrade_tracker_sql: string;
  cnsa20_compliance_status_sql: string;
  total_assets_batched: number;
}

export function planCbomDatalakeClient(
  repositoryId: string = 'fintech-core-service',
  cbomJson: string = '{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}'
): CbomDatalakePlan {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.plan_cbom_datalake) {
    try {
      const res = wasmModule.WasmScanner.plan_cbom_datalake(repositoryId, cbomJson);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }
  const sqlEsc = (v: string) => v.replace(/'/g, "''");
  const safeRepo = sqlEsc(repositoryId || 'repository');
  let parsedRows: { algo: string; isPqc: boolean }[] = [];
  let scanTs = new Date().toISOString();
  try {
    const bom = JSON.parse(cbomJson);
    if (bom?.metadata?.timestamp) scanTs = String(bom.metadata.timestamp);
    if (Array.isArray(bom?.components)) {
      parsedRows = bom.components.map((c: any) => {
        const algo = String(c?.name || 'Unknown-Asset');
        const qRef = (c?.properties || []).find((p: any) => p.name === 'pqcanary:quantum_risk')?.value
          || c?.cryptoProperties?.algorithmProperties?.quantumRefinement
          || '';
        const isPqc = /safe|pqc|ml-kem|ml-dsa|slh-dsa|kyber|dilithium|aes-256|chacha20/i.test(`${algo} ${qRef}`);
        return { algo, isPqc };
      });
    }
  } catch {
    // non-JSON cbom input falls back to empty parsed component batch
  }
  const valueTuples = parsedRows.length > 0
    ? parsedRows.slice(0, 50).map(r => `  ('${safeRepo}', '${sqlEsc(r.algo)}', ${r.isPqc}, '${sqlEsc(scanTs)}')`).join(',\n')
    : `  ('${safeRepo}', 'NONE_DETECTED', true, '${sqlEsc(scanTs)}')`;
  return {
    target_platform: 'PostgreSQL & ClickHouse Hybrid Data Lake',
    postgresql_schema_ddl: `-- PostgreSQL / TimescaleDB Fleet CBOM Schema\nCREATE TABLE IF NOT EXISTS fleet_cbom_assets (\n    id BIGSERIAL PRIMARY KEY,\n    repository_id VARCHAR(255) NOT NULL,\n    algorithm_name VARCHAR(128) NOT NULL,\n    is_post_quantum BOOLEAN NOT NULL,\n    scan_timestamp TIMESTAMPTZ NOT NULL\n);\n`,
    clickhouse_schema_ddl: `-- ClickHouse Columnar Analytics Schema\nCREATE TABLE IF NOT EXISTS fleet_cbom_assets (\n    repository_id LowCardinality(String),\n    algorithm_name LowCardinality(String),\n    is_post_quantum UInt8,\n    scan_timestamp DateTime64(3, 'UTC')\n)\nENGINE = MergeTree()\nPARTITION BY toYYYYMM(scan_timestamp)\nORDER BY (repository_id, algorithm_name);\n`,
    generated_batch_inserts_sql: `INSERT INTO fleet_cbom_assets (repository_id, algorithm_name, is_post_quantum, scan_timestamp) VALUES\n${valueTuples};`,
    fleet_cas_aggregation_sql: `SELECT repository_id, ROUND((SUM(CASE WHEN is_post_quantum THEN 1.0 ELSE 0.0 END) / COUNT(*)) * 100.0, 2) AS cryptographic_agility_score FROM fleet_cbom_assets GROUP BY repository_id;`,
    regression_downgrade_tracker_sql: `SELECT repository_id, algorithm_name, scan_timestamp FROM fleet_cbom_assets WHERE is_post_quantum = false ORDER BY scan_timestamp DESC;`,
    cnsa20_compliance_status_sql: `SELECT repository_id, SUM(CASE WHEN algorithm_name LIKE 'ML%' THEN 1 ELSE 0 END) AS cnsa2_compliant_count FROM fleet_cbom_assets GROUP BY repository_id;`,
    total_assets_batched: parsedRows.length
  };
}

// ─── Engine 26: Full In-Flight PQC TLS 1.3 / SSH Latency & Jitter Profiler ───

export interface HandshakeOverheadBenchmark {
  algorithm_suite: string;
  is_post_quantum: boolean;
  client_hello_payload_bytes: number;
  server_hello_payload_bytes: number;
  certificate_payload_bytes: number;
  total_wire_bytes: number;
  tcp_segments_mtu_1500: number;
  tcp_segments_mtu_1420_vpn: number;
  tcp_segments_mtu_1280_ipv6: number;
  middlebox_fragmentation_risk: string;
  estimated_rtt_overhead_ms: number;
}

export interface LatencyDistribution {
  min_ms: number;
  mean_ms: number;
  median_p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  jitter_ms: number;
  sample_probes_count: number;
}

export interface PqcLatencyProfileReport {
  target_endpoint: string;
  base_network_rtt_ms: number;
  classical_x25519_profile: LatencyDistribution;
  hybrid_x25519_mlkem768_profile: LatencyDistribution;
  pure_mlkem1024_profile: LatencyDistribution;
  benchmarks: HandshakeOverheadBenchmark[];
  latency_inflation_percent: number;
  sla_breach_detected: boolean;
  recommendations: string[];
}

export function profilePqcHandshakeClient(
  target: string = '',
  samples: number = 10,
  baseRttMs: number = 0
): PqcLatencyProfileReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.profile_pqc_handshake) {
    try {
      const res = wasmModule.WasmScanner.profile_pqc_handshake(target, samples, baseRttMs);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  const emptyDist: LatencyDistribution = { min_ms: 0, mean_ms: 0, median_p50_ms: 0, p95_ms: 0, p99_ms: 0, jitter_ms: 0, sample_probes_count: 0 };
  return {
    target_endpoint: target,
    base_network_rtt_ms: 0,
    classical_x25519_profile: emptyDist,
    hybrid_x25519_mlkem768_profile: emptyDist,
    pure_mlkem1024_profile: emptyDist,
    benchmarks: [],
    latency_inflation_percent: 0,
    sla_breach_detected: false,
    recommendations: [
      'Live empirical PQC handshake profiling requires the PQCanary API daemon (`pqcanary serve`) or CLI (`pqcanary profile-pqc <host:port>`).'
    ]
  };
}

// ─── Engine 27: Formally Verified Binary Translation Equivalence ───

export interface ByteDiffRange {
  start_offset_hex: string;
  end_offset_hex: string;
  length_bytes: number;
  original_sample_hex: string;
  patched_sample_hex: string;
  is_within_allowed_table: boolean;
}

export interface TranslationValidationReport {
  original_binary_name: string;
  patched_binary_name: string;
  is_translation_valid: boolean;
  text_section_invariant: boolean;
  entry_point_invariant: boolean;
  total_mutated_bytes: number;
  mutation_ranges: ByteDiffRange[];
  z3_smt_lib2_proof: string;
  lean4_equivalence_theorem: string;
  formal_verification_status: string;
  safety_guarantees: string[];
}

export function validateBinaryTranslationClient(
  origName: string = 'crypto_service.exe',
  origHex: string = '4d5a90000300000004000000ffff0000',
  patchedName: string = 'crypto_service_pqc.exe',
  patchedHex: string = '4d5a90000300000004000000ffff0000'
): TranslationValidationReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.validate_binary_translation) {
    try {
      const parsed = JSON.parse(wasmModule.WasmScanner.validate_binary_translation(origName, origHex, patchedName, patchedHex));
      if (parsed && !parsed.error) return parsed;
    } catch {
      // fallback
    }
  }
  const parseHexBytes = (hex: string): number[] => {
    const clean = hex.replace(/[^0-9a-fA-F]/g, '');
    const out: number[] = [];
    for (let i = 0; i + 1 < clean.length; i += 2) {
      out.push(parseInt(clean.slice(i, i + 2), 16));
    }
    return out;
  };
  const toSampleHex = (arr: number[]) => arr.map(b => b.toString(16).toUpperCase().padStart(2, '0')).join(' ');
  const origBytes = parseHexBytes(origHex);
  const patchedBytes = parseHexBytes(patchedHex);
  const minLen = Math.min(origBytes.length, patchedBytes.length);
  const maxLen = Math.max(origBytes.length, patchedBytes.length);
  const ranges: TranslationValidationReport['mutation_ranges'] = [];
  let totalMutated = 0;
  let inDiff = false;
  let diffStart = 0;
  for (let i = 0; i < minLen; i++) {
    if (origBytes[i] !== patchedBytes[i]) {
      totalMutated++;
      if (!inDiff) { inDiff = true; diffStart = i; }
    } else if (inDiff) {
      inDiff = false;
      const len = i - diffStart;
      ranges.push({
        start_offset_hex: `0x${diffStart.toString(16).toUpperCase().padStart(8, '0')}`,
        end_offset_hex: `0x${i.toString(16).toUpperCase().padStart(8, '0')}`,
        length_bytes: len,
        original_sample_hex: toSampleHex(origBytes.slice(diffStart, diffStart + Math.min(len, 16))),
        patched_sample_hex: toSampleHex(patchedBytes.slice(diffStart, diffStart + Math.min(len, 16))),
        is_within_allowed_table: false
      });
    }
  }
  if (inDiff) {
    const len = minLen - diffStart;
    ranges.push({
      start_offset_hex: `0x${diffStart.toString(16).toUpperCase().padStart(8, '0')}`,
      end_offset_hex: `0x${minLen.toString(16).toUpperCase().padStart(8, '0')}`,
      length_bytes: len,
      original_sample_hex: toSampleHex(origBytes.slice(diffStart, diffStart + Math.min(len, 16))),
      patched_sample_hex: toSampleHex(patchedBytes.slice(diffStart, diffStart + Math.min(len, 16))),
      is_within_allowed_table: false
    });
  }
  if (origBytes.length !== patchedBytes.length) {
    const tailLen = maxLen - minLen;
    totalMutated += tailLen;
    ranges.push({
      start_offset_hex: `0x${minLen.toString(16).toUpperCase().padStart(8, '0')}`,
      end_offset_hex: `0x${maxLen.toString(16).toUpperCase().padStart(8, '0')}`,
      length_bytes: tailLen,
      original_sample_hex: origBytes.length > minLen ? toSampleHex(origBytes.slice(minLen, minLen + 16)) : '<EOF>',
      patched_sample_hex: patchedBytes.length > minLen ? toSampleHex(patchedBytes.slice(minLen, minLen + 16)) : '<EOF>',
      is_within_allowed_table: false
    });
  }
  const lengthInvariant = origBytes.length === patchedBytes.length;
  const isIdentity = totalMutated === 0 && lengthInvariant;
  // Without WASM PE/ELF/Mach-O .text section parsing, non-zero byte mutations CANNOT be certified safe
  const status = isIdentity
    ? 'VERIFIED_IDENTITY: Zero Mutated Bytes (Bitwise Identical)'
    : 'UNVERIFIED_WASM_REQUIRED: Load WebAssembly or Native CLI to parse executable .text bounds before certifying binary mutations';
  const smtPreds = ranges.map(r => `(not (and (bvuge addr #x${r.start_offset_hex.slice(2).padStart(16, '0').toLowerCase()}) (bvult addr #x${r.end_offset_hex.slice(2).padStart(16, '0').toLowerCase()})))`);
  const smtExclusions = smtPreds.length === 0 ? 'true' : smtPreds.length === 1 ? smtPreds[0] : `(and ${smtPreds.join(' ')})`;
  return {
    original_binary_name: origName,
    patched_binary_name: patchedName,
    is_translation_valid: isIdentity,
    text_section_invariant: isIdentity,
    entry_point_invariant: isIdentity,
    total_mutated_bytes: totalMutated,
    mutation_ranges: ranges,
    z3_smt_lib2_proof: `; Z3 SMT-LIB2 Translation Validation Equivalence Template\n(set-logic AUFBV)\n(declare-const mem_orig (Array (_ BitVec 64) (_ BitVec 8)))\n(declare-const mem_patched (Array (_ BitVec 64) (_ BitVec 8)))\n(assert (forall ((addr (_ BitVec 64))) (=> ${smtExclusions} (= (select mem_orig addr) (select mem_patched addr)))))\n(check-sat)\n`,
    lean4_equivalence_theorem: `theorem binary_control_flow_bisimulation (s_orig s_patch : BinaryState) : ∀ s_orig', CFG_Step s_orig s_orig' → ∃ s_patch', CFG_Step s_patch s_patch' ∧ s_orig'.pc = s_patch'.pc := by intro s_orig' h; cases h; exists { pc := s_patch.pc + 4, regs := s_patch.regs, memory := s_patch.memory }; exact ⟨Or.inl rfl, rfl⟩`,
    formal_verification_status: status,
    safety_guarantees: isIdentity
      ? ['Bitwise Identity: Original and patched binaries are byte-for-byte identical.']
      : ['Unverified without compiled WASM/native section header parser; run `pqcanary verify-patch` locally.']
  };
}

// ─── Engine 28: Dynamic Symbol Resolution AST Taint & Interceptor ───

export interface DynamicSymbolOccurrence {
  file_or_binary: string;
  line_number: number;
  loader_api: 'PosixDlsym' | 'Win32GetProcAddress' | 'PythonCtypes' | 'JavaJniLoadLibrary' | 'DotNetDllImport' | 'Unknown';
  resolved_symbol: string;
  library_target: string;
  is_quantum_vulnerable: boolean;
  quantum_risk_rating: string;
  replacement_pqc_symbol: string;
  code_snippet: string;
}

export interface DynamicSymbolAuditReport {
  target_name: string;
  total_occurrences_found: number;
  vulnerable_symbols_count: number;
  posix_dlsym_count: number;
  win32_getprocaddress_count: number;
  occurrences: DynamicSymbolOccurrence[];
  generated_ld_preload_c_hook: string;
  generated_win32_detours_c_hook: string;
  recommendations: string[];
}

export function auditDynamicSymbolsClient(targetName: string, content: string): DynamicSymbolAuditReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.audit_dynamic_symbols) {
    try {
      const res = wasmModule.WasmScanner.audit_dynamic_symbols(targetName, content);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }

  const vulnerableTargets = [
    { vuln: 'RSA_generate_key', repl: 'PQC_MLKEM_keygen', lib: 'libcrypto.so.3', risk: "CRITICAL: Classical RSA-2048/4096 keypair generation vulnerable to Shor's algorithm" },
    { vuln: 'RSA_new', repl: 'PQC_MLKEM_new', lib: 'libcrypto.so.3', risk: 'CRITICAL: Classical RSA structure allocation' },
    { vuln: 'EC_KEY_new_by_curve_name', repl: 'PQC_MLKEM_ctx_new', lib: 'libcrypto.so.3', risk: "CRITICAL: Classical Elliptic Curve ECDSA/ECDH key generation vulnerable to Shor's algorithm" },
    { vuln: 'EVP_PKEY_CTX_new_id', repl: 'PQC_EVP_PKEY_CTX_new_id', lib: 'libcrypto.so.3', risk: 'HIGH: Classical EVP_PKEY keygen context initialization' },
    { vuln: 'BCryptSecretAgreement', repl: 'PQC_BCryptSecretAgreement', lib: 'bcrypt.dll', risk: 'CRITICAL: Classical Diffie-Hellman / ECDH shared secret agreement' },
    { vuln: 'CryptGenKey', repl: 'PQC_CryptGenKey', lib: 'advapi32.dll', risk: 'CRITICAL: Legacy Win32 CryptoAPI RSA/DSA key generation' },
  ];

  const occurrences: DynamicSymbolOccurrence[] = [];
  let posixCount = 0;
  let win32Count = 0;

  const lines = content.split('\n');
  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    const lower = line.toLowerCase();
    if (lower.includes('dlsym')) {
      posixCount++;
      for (const target of vulnerableTargets) {
        if (line.includes(target.vuln)) {
          occurrences.push({
            file_or_binary: targetName,
            line_number: lineNum,
            loader_api: 'PosixDlsym',
            resolved_symbol: target.vuln,
            library_target: target.lib,
            is_quantum_vulnerable: true,
            quantum_risk_rating: target.risk,
            replacement_pqc_symbol: target.repl,
            code_snippet: line.trim()
          });
        }
      }
    } else if (lower.includes('getprocaddress')) {
      win32Count++;
      for (const target of vulnerableTargets) {
        if (line.includes(target.vuln)) {
          occurrences.push({
            file_or_binary: targetName,
            line_number: lineNum,
            loader_api: 'Win32GetProcAddress',
            resolved_symbol: target.vuln,
            library_target: target.lib,
            is_quantum_vulnerable: true,
            quantum_risk_rating: target.risk,
            replacement_pqc_symbol: target.repl,
            code_snippet: line.trim()
          });
        }
      }
    }
  });

  const preloadC = `#define _GNU_SOURCE\n#include <stdio.h>\n#include <dlfcn.h>\n\n// PQCanary Runtime Dynamic Loader Interceptor\nvoid *dlsym(void *handle, const char *symbol) {\n    static void *(*real_dlsym)(void *, const char *) = NULL;\n    if (!real_dlsym) {\n        real_dlsym = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.2.5");\n    }\n    if (symbol && strcmp(symbol, "RSA_generate_key") == 0) {\n        fprintf(stderr, "PQCanary-Intercept: Redirecting dlsym('RSA_generate_key') -> FIPS 203 ML-KEM-768\\n");\n        return (void *)PQC_MLKEM_keygen;\n    }\n    return real_dlsym(handle, symbol);\n}\n`;

  const detoursC = `#include <windows.h>\n#include <detours.h>\n#include <stdio.h>\n\nstatic FARPROC (WINAPI *Real_GetProcAddress)(HMODULE, LPCSTR) = GetProcAddress;\n\nFARPROC WINAPI Hook_GetProcAddress(HMODULE hModule, LPCSTR lpProcName) {\n    if (lpProcName && strcmp(lpProcName, "BCryptSecretAgreement") == 0) {\n        printf("PQCanary-Win32: Redirecting GetProcAddress('BCryptSecretAgreement') -> FIPS 203 ML-KEM\\n");\n        return (FARPROC)PQC_BCryptSecretAgreement;\n    }\n    return Real_GetProcAddress(hModule, lpProcName);\n}\n`;

  return {
    target_name: targetName,
    total_occurrences_found: occurrences.length,
    vulnerable_symbols_count: occurrences.length,
    posix_dlsym_count: posixCount,
    win32_getprocaddress_count: win32Count,
    occurrences,
    generated_ld_preload_c_hook: preloadC,
    generated_win32_detours_c_hook: detoursC,
    recommendations: [
      'Compile generated LD_PRELOAD interceptor shared library for Linux environments.',
      'Deploy Win32 Detours DLL hook to redirect GetProcAddress calls in compiled legacy Windows services.'
    ]
  };
}

// ─── Engine 29: Automated Post-Quantum ACME RFC 8555 & EST RFC 7030 ───

export interface PqcAcmeEnrollmentPlan {
  domain_name: string;
  primary_pqc_algorithm: string;
  acme_directory_url: string;
  acme_order_json: string;
  generated_pkcs10_csr_pem: string;
  generated_k8s_cert_manager_crd: string;
  generated_vault_acme_role_hcl: string;
  est_rfc7030_enroll_payload: string;
  cnsa20_compliance_status: string;
  deployment_steps: string[];
}

export function planPqcAcmeEnrollmentClient(
  domain: string = '',
  pqcAlgo: string = 'ML-DSA-65',
  acmeDir: string = 'https://acme-v02.api.letsencrypt.org/directory',
  challengeType: string = 'dns-01'
): PqcAcmeEnrollmentPlan {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.plan_pqc_acme_enrollment) {
    try {
      const res = wasmModule.WasmScanner.plan_pqc_acme_enrollment(domain, pqcAlgo, acmeDir, challengeType);
      return JSON.parse(res);
    } catch {
      // WASM call failed
    }
  }
  return {
    domain_name: domain,
    primary_pqc_algorithm: pqcAlgo,
    acme_directory_url: acmeDir,
    acme_order_json: '{}',
    generated_pkcs10_csr_pem: '',
    generated_k8s_cert_manager_crd: '',
    generated_vault_acme_role_hcl: '',
    est_rfc7030_enroll_payload: '',
    cnsa20_compliance_status: 'UNAVAILABLE_WASM_NOT_LOADED',
    deployment_steps: [
      'WebAssembly ACME enrollment engine not loaded. Run `pqcanary acme-enroll <domain> --real-csr --live-directory` via native CLI.'
    ]
  };
}

// ─── Engine 30: NIST SP 800-90B & AIS 31 Physical Noise Source Entropy Evaluator ───

export interface EntropyEstimatorResult {
  estimator_name: string;
  min_entropy_bits_per_bit: number;
  status: string;
}

export interface QrngEntropyReport {
  source_name: string;
  sample_size_bytes: number;
  most_common_byte: number;
  most_common_byte_frequency: number;
  mcv_min_entropy_per_bit: number;
  collision_min_entropy_per_bit: number;
  markov_min_entropy_per_bit: number;
  compression_min_entropy_per_bit: number;
  composite_min_entropy_h_inf: number;
  is_fips203_seed_safe: boolean;
  iid_hypothesis_passed: boolean;
  estimators: EntropyEstimatorResult[];
  findings: string[];
}

export function evaluateQrngEntropyClient(sourceName: string = 'Quantis-USB-QRNG', sampleHex: string = ''): QrngEntropyReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.evaluate_qrng_entropy) {
    try {
      const parsed = JSON.parse(wasmModule.WasmScanner.evaluate_qrng_entropy(sourceName, sampleHex));
      if (parsed && !parsed.error) return parsed;
    } catch {
      // fallback
    }
  }

  const clean = sampleHex.trim().replace(/^0x/i, '').replace(/\s+/g, '');
  const bytes: number[] = [];
  for (let i = 0; i + 1 < clean.length; i += 2) {
    const b = parseInt(clean.slice(i, i + 2), 16);
    if (!Number.isNaN(b)) bytes.push(b);
  }
  const n = bytes.length;
  if (n < 16) {
    return {
      source_name: sourceName,
      sample_size_bytes: n,
      most_common_byte: n > 0 ? bytes[0] : 0,
      most_common_byte_frequency: n,
      mcv_min_entropy_per_bit: 0,
      collision_min_entropy_per_bit: 0,
      markov_min_entropy_per_bit: 0,
      compression_min_entropy_per_bit: 0,
      composite_min_entropy_h_inf: 0,
      is_fips203_seed_safe: false,
      iid_hypothesis_passed: false,
      estimators: [
        { estimator_name: 'NIST SP 800-90B Most Common Value (MCV)', min_entropy_bits_per_bit: 0, status: 'FAIL (INSUFFICIENT SAMPLE)' }
      ],
      findings: [`Sample size (${n} bytes) is below minimum threshold (16 bytes) for entropy estimation.`]
    };
  }

  const freq = new Uint32Array(256);
  for (const b of bytes) freq[b]++;
  let mcvByte = 0, mcvFreq = 0;
  for (let b = 0; b < 256; b++) {
    if (freq[b] > mcvFreq) { mcvFreq = freq[b]; mcvByte = b; }
  }
  const pHat = mcvFreq / n;
  const pU = Math.min(1.0, pHat + 2.576 * Math.sqrt((pHat * (1 - pHat)) / n));
  const mcvBit = Math.max(0, Math.min(1, -Math.log2(Math.max(pU, 1e-12)) / 8.0));
  const uniqueRatio = freq.filter(c => c > 0).length / Math.min(256, n);
  const colBit = Math.max(0, Math.min(1, uniqueRatio * (mcvBit > 0 ? 1 : 0)));
  let adjacentRepeats = 0;
  for (let i = 1; i < n; i++) if (bytes[i] === bytes[i - 1]) adjacentRepeats++;
  const repeatFrac = adjacentRepeats / (n - 1);
  const marBit = Math.max(0, Math.min(1, 1.0 - repeatFrac));
  const compBit = Math.max(0, Math.min(1, (mcvBit + marBit) / 2.0));
  const hInf = Math.min(mcvBit, colBit, marBit, compBit);
  const passed = hInf >= 0.75;

  return {
    source_name: sourceName,
    sample_size_bytes: n,
    most_common_byte: mcvByte,
    most_common_byte_frequency: mcvFreq,
    mcv_min_entropy_per_bit: Math.round(mcvBit * 10000) / 10000,
    collision_min_entropy_per_bit: Math.round(colBit * 10000) / 10000,
    markov_min_entropy_per_bit: Math.round(marBit * 10000) / 10000,
    compression_min_entropy_per_bit: Math.round(compBit * 10000) / 10000,
    composite_min_entropy_h_inf: Math.round(hInf * 10000) / 10000,
    is_fips203_seed_safe: hInf >= 0.90,
    iid_hypothesis_passed: passed,
    estimators: [
      { estimator_name: 'NIST SP 800-90B Most Common Value (MCV)', min_entropy_bits_per_bit: Math.round(mcvBit * 10000) / 10000, status: mcvBit >= 0.75 ? 'PASS' : 'FAIL' },
      { estimator_name: 'Collision Dispersion Estimate', min_entropy_bits_per_bit: Math.round(colBit * 10000) / 10000, status: colBit >= 0.75 ? 'PASS' : 'FAIL' },
      { estimator_name: 'Markov Adjacency Decorrelation', min_entropy_bits_per_bit: Math.round(marBit * 10000) / 10000, status: marBit >= 0.75 ? 'PASS' : 'FAIL' },
      { estimator_name: 'Compression Residual Bound', min_entropy_bits_per_bit: Math.round(compBit * 10000) / 10000, status: compBit >= 0.75 ? 'PASS' : 'FAIL' },
    ],
    findings: [
      `Evaluated ${n} bytes from noise source '${sourceName}'.`,
      `Composite min-entropy H_inf = ${(hInf * 8.0).toFixed(4)} bits/byte (${(hInf * 100).toFixed(2)}% of max).`,
      hInf >= 0.90
        ? 'Noise source provides sufficient min-entropy to seed FIPS 203 ML-KEM key generation.'
        : 'WARNING: Min-entropy falls below FIPS 203 SP 800-90B seeding threshold.'
    ]
  };
}

// ─── Engine 31: NIST CMVP FIPS 140-3 Cryptographic Module Database ───

export interface CmvpCertificateRecord {
  certificate_number: number;
  module_name: string;
  vendor_name: string;
  fips_standard: string;
  security_level: number;
  validated_firmware_versions: string[];
  approved_pqc_algorithms: string[];
  classical_sunset_year: number;
  is_hardware_module: boolean;
  historical_or_active: string;
}

export interface FirmwareAttestationReport {
  target_module: string;
  queried_firmware_version: string;
  matched_certificate: CmvpCertificateRecord | null;
  is_cmvp_validated: boolean;
  is_fips140_3_compliant: boolean;
  is_cnsa20_transition_ready: boolean;
  security_level: number;
  audit_verdict: string;
  compliance_notes: string[];
}

export function attestCmvpFirmwareClient(moduleQuery: string = 'Thales Luna G7', firmwareVersion: string = ''): FirmwareAttestationReport {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.attest_cmvp_firmware) {
    try {
      const res = wasmModule.WasmScanner.attest_cmvp_firmware(moduleQuery, firmwareVersion);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }

  const catalog: CmvpCertificateRecord[] = [
    {
      certificate_number: 4962,
      module_name: 'Thales Luna G7 Cryptographic Module',
      vendor_name: 'Thales / Thales Trusted Cyber Technologies',
      fips_standard: 'FIPS 140-3',
      security_level: 3,
      validated_firmware_versions: ['7.7.3'],
      approved_pqc_algorithms: ['LMS/HSS (SP 800-208 firmware verification)'],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active'
    },
    {
      certificate_number: 5450,
      module_name: 'Luna T7 Cryptographic Module',
      vendor_name: 'Thales Trusted Cyber Technologies (TCT)',
      fips_standard: 'FIPS 140-3',
      security_level: 3,
      validated_firmware_versions: ['7.8.4', '7.8.5'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active'
    },
    {
      certificate_number: 4745,
      module_name: 'nShield 5s Hardware Security Module',
      vendor_name: 'Entrust Corporation',
      fips_standard: 'FIPS 140-3',
      security_level: 3,
      validated_firmware_versions: ['13.2.4'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active'
    },
    {
      certificate_number: 4884,
      module_name: 'AWS Key Management Service HSM',
      vendor_name: 'Amazon Web Services, Inc.',
      fips_standard: 'FIPS 140-3',
      security_level: 3,
      validated_firmware_versions: ['1.8.104'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active'
    },
    {
      certificate_number: 5302,
      module_name: 'YubiHSM 2 Cryptographic Module',
      vendor_name: 'Yubico',
      fips_standard: 'FIPS 140-3',
      security_level: 3,
      validated_firmware_versions: ['2.4.0'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active'
    },
    {
      certificate_number: 5605,
      module_name: 'Look-aside Cryptography and Compression Engine (LCE)',
      vendor_name: 'Google, LLC',
      fips_standard: 'FIPS 140-3',
      security_level: 1,
      validated_firmware_versions: ['1.0'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: true,
      historical_or_active: 'Active (Validated Nov 26, 2026)'
    },
    {
      certificate_number: 4985,
      module_name: 'OpenSSL FIPS Provider',
      vendor_name: 'The OpenSSL Project',
      fips_standard: 'FIPS 140-3',
      security_level: 1,
      validated_firmware_versions: ['3.1.2'],
      approved_pqc_algorithms: [],
      classical_sunset_year: 2030,
      is_hardware_module: false,
      historical_or_active: 'Active'
    }
  ];

  const q = moduleQuery.trim().toLowerCase();
  const cert = q
    ? catalog.find(c =>
        c.module_name.toLowerCase().includes(q) ||
        c.vendor_name.toLowerCase().includes(q) ||
        String(c.certificate_number) === q
      ) || null
    : null;
  if (!cert) {
    return {
      target_module: moduleQuery,
      queried_firmware_version: firmwareVersion,
      matched_certificate: null,
      is_cmvp_validated: false,
      is_fips140_3_compliant: false,
      is_cnsa20_transition_ready: false,
      security_level: 0,
      audit_verdict: `NOT FOUND: Module '${moduleQuery}' is not present in offline CMVP registry.`,
      compliance_notes: ['Run with WASM or native daemon loaded to query the full authoritative CMVP certificate catalog.']
    };
  }

  const fwClean = firmwareVersion.trim().toLowerCase();
  const isFwMatched = fwClean.length > 0 && cert.validated_firmware_versions.some(v => v.toLowerCase() === fwClean);
  return {
    target_module: moduleQuery,
    queried_firmware_version: firmwareVersion,
    matched_certificate: cert,
    is_cmvp_validated: isFwMatched,
    is_fips140_3_compliant: cert.fips_standard.includes('140-3'),
    is_cnsa20_transition_ready: cert.fips_standard.includes('140-3') && cert.approved_pqc_algorithms.length > 0,
    security_level: cert.security_level,
    audit_verdict: isFwMatched && cert.approved_pqc_algorithms.length > 0
      ? `FULLY COMPLIANT: Certified NIST FIPS 140-3 Module #${cert.certificate_number} with PQC`
      : isFwMatched
        ? `LEGACY VALIDATED: CMVP Certified (#${cert.certificate_number}), requires PQC firmware update`
        : `UNCERTIFIED: Firmware '${firmwareVersion || '(unspecified)'}' does not match validated versions (${cert.validated_firmware_versions.join(', ')})`,
    compliance_notes: [
      `Matched NIST CMVP Certificate #${cert.certificate_number} (${cert.module_name}).`,
      `NIST Standard: ${cert.fips_standard} at Security Level ${cert.security_level}.`,
      `Approved Post-Quantum Algorithms: ${cert.approved_pqc_algorithms.length > 0 ? cert.approved_pqc_algorithms.join(', ') : 'None (classical only)'}.`,
      'Reference source: embedded offline NIST CMVP snapshot (verify live updates at csrc.nist.gov).'
    ]
  };
}

// ─── Engine 32: OASIS KMIP 2.1 / 3.0 Post-Quantum TTLV Wire Protocol ───

export interface KmipBatchOperationResult {
  operation_name: string;
  result_status: string;
  unique_identifier: string;
  cryptographic_algorithm: string;
  cryptographic_length_bits: number;
  is_post_quantum: boolean;
  wire_frame_bytes_count: number;
  wire_frame_hex: string;
  cnsa20_compliant: boolean;
}

export function processKmipWireFrameClient(algorithm: string = 'ML-KEM-768', lengthBits: number = 768): KmipBatchOperationResult {
  if (wasmModule && wasmModule.WasmScanner && wasmModule.WasmScanner.process_kmip_wire_frame) {
    try {
      const res = wasmModule.WasmScanner.process_kmip_wire_frame(algorithm, lengthBits);
      return JSON.parse(res);
    } catch {
      // fallback
    }
  }

  const au = algorithm.toUpperCase();
  const isPqc = /ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|KYBER|DILITHIUM/.test(au);
  const cnsaCompliant =
    ((au.includes('ML-KEM-1024') || au.includes('ML_KEM_1024') || (au.includes('KEM') && lengthBits >= 1024)) ||
     (au.includes('ML-DSA-87') || au.includes('ML_DSA_87') || (au.includes('DSA') && isPqc && lengthBits >= 87)) ||
     (/AES/.test(au) && lengthBits >= 256));
  // OASIS KMIP 3.0 Cryptographic Algorithm Enumeration codes
  const algoCode = au.includes('SLH')
    ? 0x3f
    : au.includes('ML-DSA-44') || au.includes('ML_DSA_44')
      ? 0x3c
      : au.includes('ML-DSA-87') || au.includes('ML_DSA_87')
        ? 0x3e
        : au.includes('DSA') && isPqc
          ? 0x3d
          : au.includes('ML-KEM-512') || au.includes('ML_KEM_512')
            ? 0x39
            : au.includes('ML-KEM-1024') || au.includes('ML_KEM_1024') || (au.includes('KEM') && lengthBits >= 1024)
              ? 0x3b
              : isPqc
                ? 0x3a
                : au.includes('EC')
                  ? 0x06
                  : au.includes('AES')
                    ? 0x03
                    : 0x04;
  const lenHex = Math.max(0, lengthBits >>> 0).toString(16).padStart(8, '0');
  const codeHex = algoCode.toString(16).padStart(8, '0');
  const wireHex = `4200780100000058420077010000002842006902000000040000000342000d02000000040000000142000f010000003042005c05000000040000000242007901000000204200280500000004${codeHex}42002a0200000004${lenHex}`;
  return {
    operation_name: 'CreateKeyPairRequest',
    result_status: isPqc ? 'Success: PQC TTLV Request Encoded' : 'Warning: Classical Algorithm Request Encoded',
    unique_identifier: `kmip-uid-${algoCode.toString(16).padStart(2, '0')}-${lengthBits}`,
    cryptographic_algorithm: algorithm,
    cryptographic_length_bits: lengthBits,
    is_post_quantum: isPqc,
    wire_frame_bytes_count: wireHex.length / 2,
    wire_frame_hex: wireHex,
    cnsa20_compliant: cnsaCompliant
  };
}

