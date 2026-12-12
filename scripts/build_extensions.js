const fs = require('fs');
const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
process.chdir(ROOT_DIR);

// Ensure directories
['extensions/browser', 'extensions/vscode/src', 'extensions/neovim/lua/pqcanary', 'extensions/neovim/plugin'].forEach(dir => {
  fs.mkdirSync(dir, { recursive: true });
});

const tsContent = fs.readFileSync('web/src/lib/builtinRules.ts', 'utf8');

// Extract the array literal
const equalsBracketIdx = tsContent.indexOf('= [');
const startIdx = equalsBracketIdx !== -1 ? equalsBracketIdx + 2 : tsContent.indexOf('[');
const endIdx = tsContent.lastIndexOf(']');
const rulesArrayStr = tsContent.substring(startIdx, endIdx + 1);

// Generate browser rules.js
const browserRulesJs = `/**
 * PQCanary Rule Catalog for Browser Extension
 * Auto-generated from core/src/scanner/patterns.rs
 * Copyright (C) 2026 Matvei Igumnov - Apache License 2.0
 */
const BUILTIN_RULES = ${rulesArrayStr};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { BUILTIN_RULES };
}
`;
fs.writeFileSync('extensions/browser/rules.js', browserRulesJs);

// Generate VS Code rules.ts
const vscodeRulesTs = `/**
 * PQCanary Rule Catalog for VS Code Extension
 * Auto-generated from core/src/scanner/patterns.rs
 * Copyright (C) 2026 Matvei Igumnov - Apache License 2.0
 */

export interface RuleDefinition {
  id: string;
  name: string;
  category: string;
  severity: string;
  quantum_risk: string;
  default_confidence: string;
  description: string;
  remediation: string;
  regex_pattern: string;
  tags: string[];
}

export const BUILTIN_RULES: RuleDefinition[] = ${rulesArrayStr};
`;
fs.writeFileSync('extensions/vscode/src/rules.ts', vscodeRulesTs);

// Generate Neovim rules.lua (translates Rust regex into valid Neovim very-magic \v patterns)
function convertToVimRegex(raw) {
  let isCaseInsensitive = false;
  let p = raw;
  const inlineMatch = p.match(/^\(\?([imsx-]+)\)/);
  if (inlineMatch) {
    if (inlineMatch[1].includes('i')) {
      isCaseInsensitive = true;
    }
    p = p.slice(inlineMatch[0].length);
  }
  // Escape Vim \v magic operators that act as quantifiers/atoms (`=` means `{0,1}`, `@`, `~`, `&`)
  // while converting PCRE non-capturing `(?:` -> `%(`, word boundaries `\b` -> `<` / `>`, and bracket `\s`
  let out = '';
  let inCharClass = false;
  for (let i = 0; i < p.length; i++) {
    const ch = p[i];
    if (ch === '\\') {
      const next = p[i + 1] || '';
      if (inCharClass) {
        if (next === 's') {
          out += ' \\t';
          i++;
          continue;
        }
        if (next === 'd') {
          out += '0-9';
          i++;
          continue;
        }
        if (next === 'w') {
          out += '0-9A-Za-z_';
          i++;
          continue;
        }
        out += '\\' + next;
        i++;
        continue;
      } else {
        if (next === 'b') {
          const prev = i > 0 ? p[i - 1] : '';
          const after = p[i + 2] || '';
          if (i === 0 || '(|:='.includes(prev)) {
            out += '<';
          } else if (i + 2 === p.length || ')|'.includes(after)) {
            out += '>';
          } else {
            out += '(<|>)';
          }
          i++;
          continue;
        }
        out += '\\' + next;
        i++;
        continue;
      }
    }
    if (ch === '[' && !inCharClass) {
      inCharClass = true;
      out += ch;
      continue;
    }
    if (ch === ']' && inCharClass) {
      inCharClass = false;
      out += ch;
      continue;
    }
    if (!inCharClass && p.slice(i, i + 3) === '(?:') {
      out += '%(';
      i += 2;
      continue;
    }
    if (!inCharClass && (ch === '<' || ch === '>' || ch === '=' || ch === '@' || ch === '~' || ch === '&' || ch === '%')) {
      out += '\\' + ch;
      continue;
    }
    out += ch;
  }
  const prefix = isCaseInsensitive ? '\\v\\c' : '\\v\\C';
  return prefix + out;
}

const parsedRules = JSON.parse(rulesArrayStr);
const luaEntries = parsedRules.map(r => {
  const vimPattern = convertToVimRegex(r.regex_pattern);
  const tagsLua = '{ ' + (r.tags || []).map(t => JSON.stringify(t)).join(', ') + ' }';
  return `    {
      id = ${JSON.stringify(r.id)},
      name = ${JSON.stringify(r.name)},
      category = ${JSON.stringify(r.category)},
      severity = ${JSON.stringify(r.severity)},
      quantum_risk = ${JSON.stringify(r.quantum_risk)},
      default_confidence = ${JSON.stringify(r.default_confidence)},
      description = ${JSON.stringify(r.description)},
      remediation = ${JSON.stringify(r.remediation)},
      vim_pattern = ${JSON.stringify(vimPattern)},
      raw_pattern = ${JSON.stringify(r.regex_pattern)},
      tags = ${tagsLua}
    }`;
}).join(',\n');

const luaRulesContent = `-- PQCanary Rule Catalog for Neovim / Vim
-- Copyright (C) 2026 Matvei Igumnov - Apache License 2.0
-- Auto-generated from core/src/scanner/patterns.rs

local M = {}

M.rules = {
${luaEntries}
}

return M
`;
fs.writeFileSync('extensions/neovim/lua/pqcanary/rules.lua', luaRulesContent);

console.log('Successfully generated rules for browser, vscode, and neovim extensions!');

