// PQCanary Browser File/Folder Pickers, Drag-and-Drop Walkers & Client WASM File Scanner

import { BUILTIN_RULES } from './builtinRules';
import { isTauri, safeInvoke, ensureWasmScannerLoaded, compileRuleRegex, apiFetch, getAuthHeaders, canUseLocalDaemon } from './wasmRuntime';
import type { ComprehensiveFinding, FileEntry, RuleDefinition, ScanProgressCallback } from './types';

export const BINARY_EXTENSIONS = [
  '.exe', '.dll', '.so', '.dylib', '.wasm', '.bin', '.sys', '.elf', '.o', '.a', '.obj', '.pyc', '.class', '.jar', '.war', '.node',
  '.jks', '.jceks', '.p12', '.pfx', '.p7b', '.p7c', '.spc'
];

const KEYSTORE_BINARY_EXTENSIONS = ['.jks', '.jceks', '.p12', '.pfx', '.p7b', '.p7c', '.spc'];

export function bytesToHex(bytes: Uint8Array): string {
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
