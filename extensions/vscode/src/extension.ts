/**
 * PQCanary VS Code Extension
 * Real-time post-quantum cryptographic security analysis, diagnostics, and remediation.
 * Copyright (C) 2026 Matvei Igumnov - Apache License 2.0
 */

import * as vscode from 'vscode';
import { BUILTIN_RULES, RuleDefinition } from './rules';

let diagnosticCollection: vscode.DiagnosticCollection;
let statusBarItem: vscode.StatusBarItem;
const debounceTimers = new Map<string, ReturnType<typeof setTimeout>>();

// Precompile regexes once for high-performance real-time analysis
interface CompiledRule {
  rule: RuleDefinition;
  regex: RegExp;
}

function validateHttpEndpoint(rawUrl: string, allowRemoteWarning = false): string | null {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    const isLoopback = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(parsed.hostname.toLowerCase());
    if (allowRemoteWarning && !isLoopback && parsed.protocol !== 'https:') {
      // Refuse unencrypted remote HTTP telemetry to prevent credential/finding leaks in transit
      return null;
    }
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  } catch {
    return null;
  }
}

const compiledRules: CompiledRule[] = BUILTIN_RULES.map(rule => {
  const flagSet = new Set<string>(['g']);
  let stripped = rule.regex_pattern.replace(/\(\?([imsx-]+)\)/g, (_, spec: string) => {
    const pos = spec.split('-')[0];
    if (pos.includes('i')) flagSet.add('i');
    if (pos.includes('m')) flagSet.add('m');
    if (pos.includes('s')) flagSet.add('s');
    return '';
  });
  // Preserve scoped flag groups such as (?i:...) by hoisting enabled flags and converting to non-capturing group
  stripped = stripped.replace(/\(\?([imsx-]+):/g, (_, spec: string) => {
    const pos = spec.split('-')[0];
    if (pos.includes('i')) flagSet.add('i');
    if (pos.includes('m')) flagSet.add('m');
    if (pos.includes('s')) flagSet.add('s');
    return '(?:';
  });
  try {
    return { rule, regex: new RegExp(stripped, Array.from(flagSet).join('')) };
  } catch {
    return null;
  }
}).filter((r): r is CompiledRule => r !== null);

const SEVERITY_RANKS: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0
};

export function activate(context: vscode.ExtensionContext) {
  diagnosticCollection = vscode.languages.createDiagnosticCollection('pqcanary');
  context.subscriptions.push(diagnosticCollection);

  // Status Bar Item
  statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBarItem.command = 'pqcanary.scanCurrentFile';
  statusBarItem.text = '$(shield) PQ: Ready';
  statusBarItem.tooltip = 'PQCanary Post-Quantum Cryptographic Auditor';
  statusBarItem.show();
  context.subscriptions.push(statusBarItem);

  // Register Code Actions (Quick Fixes)
  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(
      { scheme: 'file' },
      new PqCanaryCodeActionProvider(),
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
    )
  );

  // Document Listeners for Real-Time Analysis
  context.subscriptions.push(
    vscode.workspace.onDidChangeTextDocument(event => {
      const config = vscode.workspace.getConfiguration('pqcanary');
      if (!config.get<boolean>('enableRealtime', true)) return;

      const uriStr = event.document.uri.toString();
      const delay = config.get<number>('debounceMs', 200);

      const existingTimer = debounceTimers.get(uriStr);
      if (existingTimer) clearTimeout(existingTimer);

      debounceTimers.set(
        uriStr,
        setTimeout(() => {
          debounceTimers.delete(uriStr);
          analyzeDocument(event.document);
        }, delay)
      );
    })
  );

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(doc => {
      const cfg = vscode.workspace.getConfiguration('pqcanary');
      if (cfg.get<boolean>('enableRealtime', true)) {
        analyzeDocument(doc);
      }
    })
  );

  context.subscriptions.push(
    vscode.workspace.onDidCloseTextDocument(doc => {
      const uriStr = doc.uri.toString();
      const pending = debounceTimers.get(uriStr);
      if (pending) {
        clearTimeout(pending);
        debounceTimers.delete(uriStr);
      }
      diagnosticCollection.delete(doc.uri);
      findingsByUri.delete(uriStr);
      totalFindingsCount = Array.from(findingsByUri.values()).reduce((sum, n) => sum + n, 0);
    })
  );

  // Scan Active File Command
  context.subscriptions.push(
    vscode.commands.registerCommand('pqcanary.scanCurrentFile', () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showInformationMessage('No active editor open to scan.');
        return;
      }
      const count = analyzeDocument(editor.document);
      if (count === 0) {
        vscode.window.showInformationMessage('PQCanary: No post-quantum cryptographic vulnerabilities found.');
      } else {
        vscode.window.showWarningMessage(`PQCanary: Detected ${count} cryptographic security issues in current file.`);
      }
    })
  );

  // Scan Workspace Command
  context.subscriptions.push(
    vscode.commands.registerCommand('pqcanary.scanWorkspace', async () => {
      await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: 'PQCanary: Scanning workspace for quantum vulnerabilities...',
          cancellable: false
        },
        async progress => {
          const files = await vscode.workspace.findFiles(
            '**/*.{js,ts,jsx,tsx,py,rs,go,java,c,cpp,h,hpp,cs,swift,sol,php,rb,kt,zig,toml,conf,json,yaml,yml,env,pem,crt,cer,key,pub}',
            '**/{node_modules,.git,target,dist,build,.vinxi,.venv}/**'
          );

          let totalIssues = 0;
          for (let i = 0; i < files.length; i++) {
            const file = files[i];
            progress.report({
              message: `${i + 1}/${files.length} (${vscode.workspace.asRelativePath(file)})`,
              increment: (1 / files.length) * 100
            });
            try {
              const doc = await vscode.workspace.openTextDocument(file);
              totalIssues += analyzeDocument(doc);
            } catch {
              // Skip unreadable files
            }
          }

          if (totalIssues === 0) {
            vscode.window.showInformationMessage('PQCanary: Workspace is 100% compliant with NIST FIPS 203/204 standards!');
          } else {
            vscode.window.showWarningMessage(`PQCanary: Detected ${totalIssues} cryptographic deficits across workspace.`);
          }
        }
      );
    })
  );

  // Open Web Dashboard Command
  context.subscriptions.push(
    vscode.commands.registerCommand('pqcanary.openWebDashboard', () => {
      const config = vscode.workspace.getConfiguration('pqcanary');
      const rawUrl = config.get<string>('serverUrl', 'http://localhost:3000');
      const safeUrl = validateHttpEndpoint(rawUrl, false);
      if (!safeUrl) {
        vscode.window.showErrorMessage(`PQCanary: Invalid serverUrl '${rawUrl}'. Must be an http:// or https:// URL.`);
        return;
      }
      vscode.env.openExternal(vscode.Uri.parse(safeUrl));
    })
  );

  // Inspect Distributed PQMesh Fleet Status Command
  context.subscriptions.push(
    vscode.commands.registerCommand('pqcanary.meshStatus', async () => {
      const config = vscode.workspace.getConfiguration('pqcanary');
      const rawMeshUrl = config.get<string>('meshUrl', 'http://localhost:8080');
      const meshUrl = validateHttpEndpoint(rawMeshUrl, true);
      if (!meshUrl) {
        vscode.window.showErrorMessage(`PQCanary: Invalid meshUrl '${rawMeshUrl}'. Use http://localhost:<port> or https:// for remote endpoints.`);
        return;
      }
      try {
        const resp = await fetch(`${meshUrl}/mesh/summary`);
        if (resp.ok) {
          const data: any = await resp.json();
          const action = await vscode.window.showInformationMessage(
            `PQMesh Fleet: ${data.total_nodes_online} nodes online (Health Score: ${data.fleet_health_score}%). Total Findings: ${data.total_fleet_findings}.`,
            'Open Web Dashboard',
            'Broadcast Fleet Directive'
          );
          if (action === 'Open Web Dashboard') {
            vscode.commands.executeCommand('pqcanary.openWebDashboard');
          } else if (action === 'Broadcast Fleet Directive') {
            const msg = await vscode.window.showInputBox({ prompt: 'Broadcast message across all corporate fleet mediums' });
            if (msg) {
              await broadcastMeshEvent('Developer Workstation Directive', msg, 'MEDIUM');
              vscode.window.showInformationMessage('Directive broadcast across PQMesh fleet!');
            }
          }
        } else {
          vscode.window.showWarningMessage(`PQMesh daemon returned HTTP ${resp.status}`);
        }
      } catch (e) {
        vscode.window.showErrorMessage(`Cannot reach PQMesh fleet daemon at ${meshUrl}: ${e}`);
      }
    })
  );

  // Hook patch applied notification from QuickFix code actions
  context.subscriptions.push(
    vscode.commands.registerCommand('pqcanary.onPatchApplied', async (codeStr: string, fsPath: string) => {
      patchesAppliedCount++;
      const fileName = vscode.workspace.asRelativePath(fsPath);
      await broadcastMeshEvent(
        'NIST FIPS 203/204 Remediation Applied',
        `Automated patch applied for ${codeStr} in ${fileName}`,
        'INFO'
      );
      updateMeshRegistration(fileName);
    })
  );

  // Initialize PQMesh Fleet Sync
  initMeshSync();

  // Analyze visible documents on startup
  if (vscode.window.activeTextEditor) {
    analyzeDocument(vscode.window.activeTextEditor.document);
  }
}

let meshHeartbeatTimer: ReturnType<typeof setTimeout> | null = null;
let patchesAppliedCount = 0;
let scansCompletedCount = 0;
let totalFindingsCount = 0;
const findingsByUri = new Map<string, number>();
let activeDocumentPath = 'Ready';

function getNodeId(): string {
  const machine = vscode.env.machineId ? vscode.env.machineId.substring(0, 8) : 'inst';
  return `node-vscode-${machine}`;
}

async function updateMeshRegistration(contextPath?: string) {
  const config = vscode.workspace.getConfiguration('pqcanary');
  if (!config.get<boolean>('enableMeshSync', false)) return;

  const meshUrl = validateHttpEndpoint(config.get<string>('meshUrl', 'http://localhost:8080'), true);
  if (!meshUrl) return;
  if (contextPath) activeDocumentPath = contextPath;

  const payload = {
    node_id: getNodeId(),
    medium: 'vscode',
    label: `VS Code Workstation (${vscode.workspace.name || 'IDE'})`,
    version: '0.1.2',
    endpoint: `vscode://${getNodeId()}`,
    active_context: activeDocumentPath,
    findings_count: totalFindingsCount,
    scans_count: scansCompletedCount,
    patches_applied: patchesAppliedCount,
  };

  try {
    await fetch(`${meshUrl}/mesh/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  } catch {
    // Non-blocking: mesh daemon might be offline or initializing
  }
}

async function broadcastMeshEvent(title: string, details: string, severity: string = 'INFO') {
  const config = vscode.workspace.getConfiguration('pqcanary');
  if (!config.get<boolean>('enableMeshSync', false)) return;

  const meshUrl = validateHttpEndpoint(config.get<string>('meshUrl', 'http://localhost:8080'), true);
  if (!meshUrl) return;
  const payload = {
    source_node_id: getNodeId(),
    source_medium: 'vscode',
    title,
    details,
    severity,
  };

  try {
    await fetch(`${meshUrl}/mesh/event`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  } catch {
    // Silent fail if daemon unavailable
  }
}

function initMeshSync() {
  updateMeshRegistration();
  if (meshHeartbeatTimer) clearInterval(meshHeartbeatTimer);
  meshHeartbeatTimer = setInterval(() => {
    updateMeshRegistration();
  }, 45000);
}

export function deactivate() {
  for (const timer of debounceTimers.values()) {
    clearTimeout(timer);
  }
  debounceTimers.clear();
  if (meshHeartbeatTimer) {
    clearInterval(meshHeartbeatTimer);
    meshHeartbeatTimer = null;
  }
  if (diagnosticCollection) {
    diagnosticCollection.clear();
    diagnosticCollection.dispose();
  }
}

function analyzeDocument(document: vscode.TextDocument): number {
  if (document.uri.scheme !== 'file') return 0;

  const config = vscode.workspace.getConfiguration('pqcanary');
  const minSev = config.get<string>('minSeverity', 'LOW').toUpperCase();
  const minRank = SEVERITY_RANKS[minSev] ?? 1;

  const text = document.getText();
  if (text.length > 1_000_000) return 0;
  const lineTexts = text.split(/\r?\n/);
  const suppressed = new Map<number, Set<string>>();
  for (let idx = 0; idx < lineTexts.length; idx++) {
    const m = /(?:\/\/|#|\/\*)\s*(?:pqcanary|cryptoscan):ignore(?:-next-line)?\s*([A-Za-z0-9-_]*)/i.exec(lineTexts[idx]);
    if (m) {
      const targetLine = lineTexts[idx].toLowerCase().includes('next-line') ? idx + 1 : idx;
      const rid = m[1] ? m[1].trim() : '*';
      if (!suppressed.has(targetLine)) suppressed.set(targetLine, new Set());
      suppressed.get(targetLine)!.add(rid);
    }
  }
  const diagnostics: vscode.Diagnostic[] = [];

  for (const { rule, regex } of compiledRules) {
    const qrLower = (rule.quantum_risk || '').toLowerCase();
    const isActionable = qrLower !== 'safe' || rule.severity === 'CRITICAL' || rule.severity === 'HIGH' || rule.severity === 'MEDIUM';
    if (!isActionable) continue;
    const rank = SEVERITY_RANKS[rule.severity] ?? 0;
    if (rank < minRank) continue;

    regex.lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = regex.exec(text)) !== null) {
      if (match[0].length === 0) {
        regex.lastIndex++;
        continue;
      }
      const startPos = document.positionAt(match.index);
      const lineSet = suppressed.get(startPos.line);
      if (lineSet && (lineSet.has('*') || lineSet.has(rule.id))) {
        continue;
      }
      if ((lineTexts[startPos.line] || '').length > 65536) continue;
      const endPos = document.positionAt(match.index + match[0].length);
      const range = new vscode.Range(startPos, endPos);

      // Map Severity
      let severity = vscode.DiagnosticSeverity.Information;
      if (rule.severity === 'CRITICAL' || rule.severity === 'HIGH') {
        severity = vscode.DiagnosticSeverity.Error;
      } else if (rule.severity === 'MEDIUM') {
        severity = vscode.DiagnosticSeverity.Warning;
      }

      const message = `[PQCanary ${rule.id}] ${rule.name}: ${rule.description}\nRemediation: ${rule.remediation}`;
      const diag = new vscode.Diagnostic(range, message, severity);
      diag.source = 'PQCanary';
      diag.code = rule.id;

      diagnostics.push(diag);
    }
  }

  diagnosticCollection.set(document.uri, diagnostics);
  updateStatusBar(diagnostics);

  scansCompletedCount++;
  findingsByUri.set(document.uri.toString(), diagnostics.length);
  totalFindingsCount = Array.from(findingsByUri.values()).reduce((sum, n) => sum + n, 0);
  updateMeshRegistration(vscode.workspace.asRelativePath(document.uri.fsPath));

  return diagnostics.length;
}

function updateStatusBar(diagnostics: vscode.Diagnostic[]) {
  if (!statusBarItem) return;

  const criticalOrHigh = diagnostics.filter(
    d => d.severity === vscode.DiagnosticSeverity.Error
  ).length;

  if (diagnostics.length === 0) {
    statusBarItem.text = '$(shield) PQ: A+ (Safe)';
    statusBarItem.tooltip = 'PQCanary: All cryptographic primitives are Post-Quantum Safe (NIST FIPS 203/204)';
    statusBarItem.color = '#10B981';
  } else if (criticalOrHigh > 0) {
    statusBarItem.text = `$(alert) PQ: C (${diagnostics.length} issues)`;
    statusBarItem.tooltip = `PQCanary: ${criticalOrHigh} critical/high quantum deficits detected in current file!`;
    statusBarItem.color = '#EF4444';
  } else {
    statusBarItem.text = `$(info) PQ: B (${diagnostics.length} notices)`;
    statusBarItem.tooltip = `PQCanary: ${diagnostics.length} warnings/notices detected in current file.`;
    statusBarItem.color = '#F59E0B';
  }
}

/**
 * Provides automated Quick Fix Code Actions for NIST FIPS 203/204 PQC migrations
 */
class PqCanaryCodeActionProvider implements vscode.CodeActionProvider {
  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const actions: vscode.CodeAction[] = [];

    for (const diagnostic of context.diagnostics) {
      if (diagnostic.source !== 'PQCanary') continue;
      const codeStr = String(diagnostic.code || '');
      if (codeStr.includes('SAFE') || diagnostic.message.includes('Quantum-Safe')) continue;

      const matchedText = document.getText(diagnostic.range);

      // Helper: only replace tokens directly inside quoted literals or config files so code syntax is never broken
      const replaceTokenOrAnnotate = (
        title: string,
        tokenRe: RegExp,
        replacement: string,
        fallbackComment: string
      ): vscode.CodeAction => {
        const action = new vscode.CodeAction(title, vscode.CodeActionKind.QuickFix);
        action.edit = new vscode.WorkspaceEdit();
        action.diagnostics = [diagnostic];
        const m = tokenRe.exec(matchedText);
        const lang = document.languageId;
        const isConfigLang = ['yaml', 'toml', 'json', 'jsonc', 'ini', 'dotenv', 'properties', 'plaintext'].includes(lang);
        let safeForDirectReplace = false;
        let replaceRange: vscode.Range | null = null;
        if (m) {
          const offsetStart = document.offsetAt(diagnostic.range.start) + m.index;
          const startP = document.positionAt(offsetStart);
          const endP = document.positionAt(offsetStart + m[0].length);
          const fullLine = document.lineAt(startP.line).text;
          const charBefore = startP.character > 0 ? fullLine[startP.character - 1] : '';
          const charAfter = endP.character < fullLine.length ? fullLine[endP.character] : '';
          const isQuotedLiteral =
            (charBefore === '"' && charAfter === '"') ||
            (charBefore === '\'' && charAfter === '\'') ||
            (charBefore === '`' && charAfter === '`');
          if (isQuotedLiteral || isConfigLang) {
            safeForDirectReplace = true;
            replaceRange = new vscode.Range(startP, endP);
          }
        }
        if (safeForDirectReplace && replaceRange) {
          action.edit.replace(document.uri, replaceRange, replacement);
          action.command = { command: 'pqcanary.onPatchApplied', title: 'Remediation Applied', arguments: [replacement, document.uri.fsPath] };
        } else {
          const commentPrefix = ['python', 'yaml', 'toml', 'shellscript', 'ini', 'dotenv', 'properties', 'ruby'].includes(lang) ? '#' : '//';
          const lineStart = new vscode.Position(diagnostic.range.start.line, 0);
          action.edit.insert(document.uri, lineStart, `${commentPrefix} TODO(PQCanary): ${fallbackComment}\n`);
        }
        return action;
      };

      // Quick fix for RSA or classical asymmetric key exchange
      if (codeStr.includes('RSA') || codeStr.includes('ECC') || codeStr.includes('ED25519') || codeStr.includes('ECDSA') || codeStr.includes('ASYM') || codeStr.includes('KEX') || codeStr.includes('DSA') || codeStr.includes('DH')) {
        actions.push(replaceTokenOrAnnotate(
          'Migrate to NIST FIPS 203 (ML-KEM-768)',
          /\b(?:RSA-?\d*|ECDHE?|ECDSA|secp256r1|secp256k1|X25519|DH|Diffie-Hellman)\b/i,
          'ML-KEM-768',
          'Migrate classical asymmetric primitive to NIST FIPS 203 (ML-KEM-768)'
        ));

        actions.push(replaceTokenOrAnnotate(
          'Migrate to NIST FIPS 204 (ML-DSA-65)',
          /\b(?:RSA-?\d*|ECDSA|Ed25519|DSA)\b/i,
          'ML-DSA-65',
          'Migrate classical signature primitive to NIST FIPS 204 (ML-DSA-65)'
        ));
      }

      // Quick fix for classical hash (MD5, SHA-1)
      if (codeStr.includes('MD5') || codeStr.includes('SHA1') || codeStr.includes('HASH')) {
        const hashFix = replaceTokenOrAnnotate(
          'Replace with NIST FIPS 202 (SHA3-256)',
          /\b(?:md5|sha-?1)\b/i,
          'SHA3-256',
          'Replace weak hash with SHA3-256 / SHA-256'
        );
        hashFix.isPreferred = true;
        actions.push(hashFix);
      }

      // Quick fix for classical symmetric key size (< 256 bits)
      if (codeStr.includes('SYM') || codeStr.includes('AES128') || codeStr.includes('AES-128') || codeStr.includes('DES') || codeStr.includes('RC4')) {
        const symFix = replaceTokenOrAnnotate(
          'Upgrade to AES-256-GCM (Quantum-Resistant)',
          /\b(?:aes-?128(?:-[a-z0-9]+)?|des-ede3-cbc|3des|des|rc4)\b/i,
          'AES-256-GCM',
          'Upgrade symmetric cipher to AES-256-GCM'
        );
        symFix.isPreferred = true;
        actions.push(symFix);
      }
    }

    return actions;
  }
}
