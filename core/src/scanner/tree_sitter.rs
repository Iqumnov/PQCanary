use tree_sitter::{Language, Parser, Query, QueryCursor};
use rayon::prelude::*;
use std::path::Path;
use std::collections::HashSet;
use crate::scanner::patterns::{ALL_PATTERNS, SuppressionEngine, extract_code_snippet, compute_finding_fingerprint};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SecurityFinding {
    pub file_path: String,
    pub pattern_name: String,
    pub line_number: u32,
    pub column_number: u32,
    pub severity: String,
    pub rule_id: String,
    pub category: String,
    pub quantum_risk: String,
    pub confidence: String,
    pub description: String,
    pub remediation: String,
    pub snippet: String,
    pub fingerprint: String,
}

/// Compute Shannon entropy of a string (bits per character).
/// High-entropy strings (> 4.5) are likely secrets, tokens, or private keys.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() { return 0.0; }
    let len = s.len() as f64;
    let mut freq = [0u32; 256];
    for b in s.bytes() {
        freq[b as usize] += 1;
    }
    freq.iter().filter(|&&c| c > 0).fold(0.0, |acc, &c| {
        let p = c as f64 / len;
        acc - p * p.log2()
    })
}

/// Detects if a line looks like logging statements, CLI help/usage text, or docstring notes
/// that frequently mention crypto algorithms without being functional crypto usage.
pub fn is_log_or_help_text(line: &str) -> bool {
    let lower = line.to_lowercase();
    let trimmed = lower.trim();
    if trimmed.starts_with("log.")
        || trimmed.starts_with("logger.")
        || trimmed.starts_with("console.log")
        || trimmed.starts_with("console.info")
        || trimmed.starts_with("println!")
        || trimmed.starts_with("eprintln!")
        || trimmed.starts_with("print(")
        || trimmed.starts_with("logging.")
        || trimmed.starts_with("info!(")
        || trimmed.starts_with("debug!(")
    {
        return true;
    }
    let help_patterns = [
        "usage:", "options:", "flags:", "--help", "-help", "synopsis:",
        "supported algorithms", "available algorithms", "choose from:",
        "@param", "@return", "@deprecated", "@see", "todo:", "note:"
    ];
    help_patterns.iter().any(|p| trimmed.contains(p))
}

fn is_test_path(path: &Path) -> bool {
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if file_name.contains(".test.")
        || file_name.contains(".spec.")
        || file_name.ends_with("_test.rs")
        || file_name.ends_with("_test.go")
        || file_name.ends_with("_test.py")
        || file_name.starts_with("test_")
    {
        return true;
    }
    path.components().rev().skip(1).take(6).any(|comp| {
        let s = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        matches!(s.as_str(), "test" | "tests" | "__tests__" | "spec" | "specs" | "fixtures" | "mocks")
    })
}

fn is_doc_path(path: &Path, ext: &str) -> bool {
    if matches!(ext, "md" | "txt" | "rst" | "adoc") {
        return true;
    }
    path.components().rev().skip(1).take(6).any(|comp| {
        let s = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        matches!(s.as_str(), "doc" | "docs")
    })
}

/// The enterprise multi-layer AST and pattern scanning engine.
pub struct CoreAstEngine {}

impl Default for CoreAstEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl CoreAstEngine {
    pub fn new() -> Self {
        Self {}
    }

    /// Recursively scans a list of files using Rayon for parallel execution.
    /// Combines 199 detection patterns, Tree-sitter AST validation with intra-file & cross-file
    /// constant/variable propagation, inline suppression, and Shannon entropy secret extraction.
    pub fn scan_monorepo(&self, files: Vec<(&Path, &str)>) -> Vec<SecurityFinding> {
        static CONST_BINDING_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let const_binding_re = CONST_BINDING_RE.get_or_init(|| {
            regex::Regex::new(r#"(?m)^[ \t]*(?:(?:export|pub(?:\([^)]*\))?|private|public|protected|static|final|readonly|const|let|var|mut)\s+)*([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^=]+)?=\s*["'`]([^"'`\r\n]+)["'`]|^[ \t]*#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+["']([^"'\r\n]+)["']"#).unwrap()
        });

        let mut global_const_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for (path, content) in &files {
            let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
            if is_doc_path(path, &ext) {
                continue;
            }
            for cap in const_binding_re.captures_iter(content) {
                if let (Some(k), Some(v)) = (cap.get(1).or_else(|| cap.get(3)), cap.get(2).or_else(|| cap.get(4))) {
                    let key = k.as_str();
                    // Only index uppercase/exported-style constants globally to avoid cross-file local name collisions
                    if key.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit()) && key.len() >= 3 {
                        global_const_map.insert(key.to_string(), v.as_str().to_string());
                    }
                }
            }
        }

        files.into_par_iter()
            .flat_map(|(path, content)| {
                let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                let path_str = path.to_string_lossy().to_string();
                let is_test_file = is_test_path(path);

                if is_doc_path(path, &ext) {
                    // Skip documentation files from reporting false positive findings
                    return vec![];
                }

                let mut local_const_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
                for line in content.lines() {
                    let t = line.trim();
                    if let Some(cap) = const_binding_re.captures(t) {
                        if let (Some(k), Some(v)) = (cap.get(1).or_else(|| cap.get(3)), cap.get(2).or_else(|| cap.get(4))) {
                            local_const_map.insert(k.as_str().to_string(), v.as_str().to_string());
                        }
                    }
                }

                let lines: Vec<&str> = content.lines().collect();
                let mut extracted = Vec::new();
                let mut deduplication_set: HashSet<(u32, &'static str)> = HashSet::new();
                let mut in_block_comment = false;

                // ── 1. 199-Rule Pattern Catalog Line-by-Line Scanner ───────
                for (line_idx, line) in lines.iter().enumerate() {
                    let line_trim = line.trim();
                    if line_trim.is_empty() {
                        continue;
                    }
                    let line_num = line_idx as u32 + 1;
                    let starts_block = !in_block_comment && line_trim.starts_with("/*");
                    let ends_block = (in_block_comment || starts_block) && line_trim.contains("*/");
                    let is_comment = in_block_comment
                        || line_trim.starts_with("//")
                        || line_trim.starts_with('#')
                        || line_trim.starts_with("/*")
                        || line_trim.starts_with("*/")
                        || line_trim == "*"
                        || line_trim.starts_with("* ")
                        || line_trim.starts_with("<!--");
                    if starts_block && !ends_block {
                        in_block_comment = true;
                    } else if in_block_comment && ends_block {
                        in_block_comment = false;
                    }

                    let is_log_or_help = is_log_or_help_text(line);

                    for pat in ALL_PATTERNS.iter() {
                        if let Some(m) = pat.regex.find(line) {
                            // Check inline suppression (// pqcanary:ignore)
                            if SuppressionEngine::is_suppressed(&lines, line_num, pat.def.id, pat.def.category) {
                                continue;
                            }

                            let key = (line_num, pat.def.id);
                            if deduplication_set.contains(&key) {
                                continue;
                            }
                            deduplication_set.insert(key);

                            let col = line[..m.start()].chars().count() as u32 + 1;

                            let confidence = if is_comment || is_log_or_help {
                                "LOW"
                            } else if is_test_file {
                                "MEDIUM"
                            } else {
                                pat.def.default_confidence.as_str()
                            };

                            let snippet = extract_code_snippet(&lines, line_num, 2);
                            let fingerprint = compute_finding_fingerprint(&path_str, pat.def.id, line);

                            extracted.push(SecurityFinding {
                                file_path: path_str.clone(),
                                pattern_name: pat.def.name.to_string(),
                                line_number: line_num,
                                column_number: col,
                                severity: pat.def.severity.to_string(),
                                rule_id: pat.def.id.to_string(),
                                category: pat.def.category.to_string(),
                                quantum_risk: pat.def.quantum_risk.as_str().to_string(),
                                confidence: confidence.to_string(),
                                description: pat.def.description.to_string(),
                                remediation: pat.def.remediation.to_string(),
                                snippet,
                                fingerprint,
                            });
                        }
                    }

                    // ── 2. Shannon High-Entropy Token Detection (Hardcoded Secrets: Base64 + Hex) ─
                    if !is_comment {
                        let line_lower = line.to_ascii_lowercase();
                        let has_secret_context = line_lower.contains("secret")
                            || line_lower.contains("key")
                            || line_lower.contains("token")
                            || line_lower.contains("pass")
                            || line_lower.contains("hmac")
                            || line_lower.contains("priv")
                            || line_lower.contains("seed")
                            || line_lower.contains("api_")
                            || line_lower.contains("auth");

                        for raw_word in line.split_whitespace() {
                            // Extract candidate token from quoted literal or assignment RHS, skipping code expressions
                            let rhs = raw_word.split_once('=').map(|(_, v)| v).unwrap_or(raw_word);
                            let clean = rhs.trim_matches(|c: char| {
                                matches!(c, '"' | '\'' | '`' | '=' | ';' | ',' | '(' | ')' | '[' | ']' | '{' | '}' | ':')
                            });
                            let looks_like_code_expr = clean.contains("::")
                                || clean.contains("->")
                                || clean.contains("=>")
                                || clean.contains('(')
                                || clean.contains(')')
                                || clean.contains('!')
                                || clean.contains('"')
                                || clean.contains('\'');
                            let has_digit = clean.bytes().any(|b| b.is_ascii_digit());
                            let has_alpha = clean.bytes().any(|b| b.is_ascii_alphabetic());
                            let has_upper = clean.bytes().any(|b| b.is_ascii_uppercase());
                            let has_lower = clean.bytes().any(|b| b.is_ascii_lowercase());
                            let valid_secret_charset = clean.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'=' | b'.')
                            });
                            let slash_count = clean.bytes().filter(|&b| b == b'/').count();
                            let looks_like_path = clean.starts_with('/')
                                || clean.starts_with("./")
                                || clean.starts_with("../")
                                || clean.contains('\\')
                                || clean.starts_with("http")
                                || clean.starts_with("file:")
                                || (slash_count > 0 && !(has_upper && has_lower && has_digit && slash_count <= 3 && !clean.contains('.')));

                            let is_hex_secret = clean.len() >= 32
                                && clean.len() <= 256
                                && clean.bytes().all(|b| b.is_ascii_hexdigit())
                                && has_digit
                                && has_alpha
                                && has_secret_context;

                            if clean.len() >= 24
                                && !looks_like_code_expr
                                && valid_secret_charset
                                && has_digit
                                && has_alpha
                                && !looks_like_path
                            {
                                let entropy = shannon_entropy(clean);
                                let threshold = if is_hex_secret { 3.55 } else { 4.65 };
                                if entropy > threshold {
                                    if SuppressionEngine::is_suppressed(&lines, line_num, "SECRET-ENTROPY-001", "Secrets") {
                                        continue;
                                    }

                                    let key = (line_num, "SECRET-ENTROPY-001");
                                    if !deduplication_set.contains(&key) {
                                        deduplication_set.insert(key);
                                        let raw_snippet = extract_code_snippet(&lines, line_num, 2);
                                        let snippet = raw_snippet.replace(clean, "[MASKED_HIGH_ENTROPY_SECRET]");
                                        let fingerprint = compute_finding_fingerprint(&path_str, "SECRET-ENTROPY-001", clean);

                                        extracted.push(SecurityFinding {
                                            file_path: path_str.clone(),
                                            pattern_name: format!("High-Entropy Hardcoded Secret (entropy={:.2} bits/char, len={})", entropy, clean.chars().count()),
                                            line_number: line_num,
                                            column_number: line.find(clean).map(|b| line[..b].chars().count() as u32 + 1).unwrap_or(1),
                                            severity: "CRITICAL".to_string(),
                                            rule_id: "SECRET-ENTROPY-001".to_string(),
                                            category: "Key Material & Secrets".to_string(),
                                            quantum_risk: "PARTIAL".to_string(),
                                            confidence: "HIGH".to_string(),
                                            description: "Detected token with high Shannon entropy (> 4.65 bits/char), indicating an unencrypted secret or key.".to_string(),
                                            remediation: "Move credentials into environment variables or a secrets manager like HashiCorp Vault or AWS Secrets Manager.".to_string(),
                                            snippet,
                                            fingerprint,
                                        });
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }

                // ── 3. Tree-sitter Semantic AST Queries ────────────────────────────
                let language_opt: Option<Language> = match ext.as_str() {
                    "ts"  => Some(tree_sitter_typescript::language_typescript()),
                    "tsx" => Some(tree_sitter_typescript::language_tsx()),
                    "js" | "jsx" => Some(tree_sitter_javascript::language()),
                    "rs"         => Some(tree_sitter_rust::language()),
                    "py"         => Some(tree_sitter_python::language()),
                    _            => None,
                };

                if let Some(language) = language_opt {
                    let mut parser = Parser::new();
                    if parser.set_language(&language).is_ok() {
                        if let Some(tree) = parser.parse(content, None) {
                            let call_query_str = match ext.as_str() {
                                "ts" | "tsx" | "js" | "jsx" => {
                                    r#"
                                    (call_expression
                                      function: [
                                        (member_expression property: (property_identifier) @fn_name)
                                        (identifier) @fn_name
                                      ]
                                      arguments: (arguments [
                                        (string (string_fragment) @algo_arg)
                                        (template_string) @algo_arg
                                        (identifier) @algo_var
                                      ]?)
                                    )
                                    "#
                                }
                                "py" => {
                                    r#"
                                    (call
                                      function: [
                                        (attribute attribute: (identifier) @fn_name)
                                        (identifier) @fn_name
                                      ]
                                      arguments: (argument_list [
                                        (string) @algo_arg
                                        (identifier) @algo_var
                                      ]?)
                                    )
                                    "#
                                }
                                "rs" => {
                                    r#"
                                    (call_expression
                                      function: [
                                        (scoped_identifier name: (identifier) @fn_name)
                                        (field_expression field: (field_identifier) @fn_name)
                                        (identifier) @fn_name
                                      ]
                                      arguments: (arguments [
                                        (string_literal) @algo_arg
                                        (raw_string_literal) @algo_arg
                                        (identifier) @algo_var
                                      ]?)
                                    )
                                    "#
                                }
                                _ => ""
                            };

                            static TS_QUERY: std::sync::OnceLock<Option<Query>> = std::sync::OnceLock::new();
                            static TSX_QUERY: std::sync::OnceLock<Option<Query>> = std::sync::OnceLock::new();
                            static JS_QUERY: std::sync::OnceLock<Option<Query>> = std::sync::OnceLock::new();
                            static PY_QUERY: std::sync::OnceLock<Option<Query>> = std::sync::OnceLock::new();
                            static RS_QUERY: std::sync::OnceLock<Option<Query>> = std::sync::OnceLock::new();

                            let query_opt = match ext.as_str() {
                                "ts" => TS_QUERY.get_or_init(|| Query::new(&tree_sitter_typescript::language_typescript(), call_query_str).ok()),
                                "tsx" => TSX_QUERY.get_or_init(|| Query::new(&tree_sitter_typescript::language_tsx(), call_query_str).ok()),
                                "js" | "jsx" => JS_QUERY.get_or_init(|| Query::new(&tree_sitter_javascript::language(), call_query_str).ok()),
                                "py" => PY_QUERY.get_or_init(|| Query::new(&tree_sitter_python::language(), call_query_str).ok()),
                                "rs" => RS_QUERY.get_or_init(|| Query::new(&tree_sitter_rust::language(), call_query_str).ok()),
                                _ => &None,
                            };

                            if let Some(query) = query_opt.as_ref() {
                                let mut cursor = QueryCursor::new();
                                let matches = cursor.matches(query, tree.root_node(), content.as_bytes());

                                static WEAK_FN_RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
                                static WEAK_ALGO_RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
                                static EXACT_WEAK_ALGO_RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
                                static FACTORY_FN_RE: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
                                let weak_fn_re = WEAK_FN_RE.get_or_init(|| {
                                    regex::Regex::new(r"(?i)^(?:createcipher|createdecipher|creatediffiehellman|createecdh|generatekeypair|generatekeypairsync|generate_private_key|md5|sha1|rc4|rc2|des_ecb_encrypt|des_cbc_encrypt|hmac_md5|hmac_sha1|new_md5|new_sha1|rsa_generate_key|rsa_generate_key_ex)$").ok()
                                });
                                let weak_algo_re = WEAK_ALGO_RE.get_or_init(|| {
                                    regex::Regex::new(r"(?i)\b(?:md5|sha1|sha-1|des|3des|des-ede3|rc4|rc2|blowfish|ecb|aes-128-ecb|aes-128-cbc|rsa|rsassa-pkcs1-v1_5|rsa-oaep|rsa-pss|ecdsa|ecdh|ed25519|x25519|secp256k1|prime256v1|dsa)\b").ok()
                                });
                                let exact_weak_algo_re = EXACT_WEAK_ALGO_RE.get_or_init(|| {
                                    regex::Regex::new(r"(?i)^(?:md5|sha1|sha-1|des|3des|des-ede3|rc4|rc2|blowfish|aes-128-ecb|aes-128-cbc|rsa|ecdsa|ecdh|ed25519|x25519|dsa)$").ok()
                                });
                                let factory_fn_re = FACTORY_FN_RE.get_or_init(|| {
                                    regex::Regex::new(r"(?i)^(?:createhash|createhmac|createcipheriv|createdecipheriv|createsign|createverify|generatekey|importkey|getinstance|new|digest)$").ok()
                                });

                                for m in matches {
                                    let fn_capture = m.captures.iter()
                                        .find(|c| query.capture_names().get(c.index as usize).copied() == Some("fn_name"));
                                    let fn_name = fn_capture.and_then(|c| {
                                        content.get(c.node.start_byte()..c.node.end_byte())
                                    });

                                    // Collect argument captures sorted in source order so first-arg literal/var binding is accurate
                                    let mut arg_captures: Vec<(usize, bool, &str)> = m.captures.iter()
                                        .filter_map(|c| {
                                            let cname = query.capture_names().get(c.index as usize).copied()?;
                                            if cname == "algo_arg" || cname == "algo_var" {
                                                let txt = content.get(c.node.start_byte()..c.node.end_byte())?;
                                                Some((c.node.start_byte(), cname == "algo_arg", txt))
                                            } else {
                                                None
                                            }
                                        })
                                        .collect();
                                    arg_captures.sort_by_key(|(pos, _, _)| *pos);

                                    if let Some(fn_name) = fn_name {
                                        fn strip_lit(a: &str) -> &str {
                                            let s = a.trim();
                                            let s = s.strip_prefix("br#").or_else(|| s.strip_prefix("rb#"))
                                                .or_else(|| s.strip_prefix("r#"))
                                                .unwrap_or(s);
                                            let s = if (s.starts_with('b') || s.starts_with('r') || s.starts_with('u') || s.starts_with('f') || s.starts_with('B') || s.starts_with('R'))
                                                && s.get(1..2).is_some_and(|q| q == "\"" || q == "'")
                                            {
                                                &s[1..]
                                            } else {
                                                s
                                            };
                                            s.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '#')).trim()
                                        }
                                        // Resolve first matching argument (literal or cross-file const identifier) in true source order
                                        let resolved_args: Vec<&str> = arg_captures
                                            .iter()
                                            .filter_map(|(_, is_lit, raw)| {
                                                if *is_lit {
                                                    Some(strip_lit(raw))
                                                } else {
                                                    local_const_map.get(*raw).or_else(|| global_const_map.get(*raw)).map(String::as_str)
                                                }
                                            })
                                            .collect();
                                        let algo_clean = resolved_args
                                            .iter()
                                            .copied()
                                            .find(|a| weak_algo_re.as_ref().is_some_and(|re| re.is_match(a)))
                                            .or_else(|| resolved_args.first().copied())
                                            .unwrap_or("");
                                        let is_weak_fn = weak_fn_re.as_ref().map(|re| re.is_match(fn_name)).unwrap_or(false);
                                        let is_generic_factory = fn_name.eq_ignore_ascii_case("new") || fn_name.eq_ignore_ascii_case("digest");
                                        let algo_matches = if is_generic_factory {
                                            exact_weak_algo_re.as_ref().map(|re| re.is_match(algo_clean)).unwrap_or(false)
                                        } else {
                                            weak_algo_re.as_ref().map(|re| re.is_match(algo_clean)).unwrap_or(false)
                                        };
                                        let is_factory_with_weak_algo = factory_fn_re.as_ref().map(|re| re.is_match(fn_name)).unwrap_or(false)
                                            && !algo_clean.is_empty()
                                            && algo_matches;
                                        if is_weak_fn || is_factory_with_weak_algo {
                                            let anchor_node = match fn_capture.map(|c| c.node).or_else(|| m.captures.first().map(|c| c.node)) {
                                                Some(n) => n,
                                                None => continue,
                                            };
                                            let line_num = anchor_node.start_position().row as u32 + 1;
                                            let col = anchor_node.start_position().column as u32 + 1;

                                            if SuppressionEngine::is_suppressed(&lines, line_num, "AST-CRYPTO-CALL-001", "AST Calls") {
                                                continue;
                                            }

                                            let key = (line_num, "AST-CRYPTO-CALL-001");
                                            if !deduplication_set.contains(&key) {
                                                deduplication_set.insert(key);
                                                let snippet = extract_code_snippet(&lines, line_num, 2);
                                                let fingerprint = compute_finding_fingerprint(&path_str, "AST-CRYPTO-CALL-001", &format!("{}({})", fn_name, algo_clean));

                                                extracted.push(SecurityFinding {
                                                    file_path: path_str.clone(),
                                                    pattern_name: format!("Semantic AST Crypto Call: {}('{}')", fn_name, algo_clean),
                                                    line_number: line_num,
                                                    column_number: col,
                                                    severity: "HIGH".to_string(),
                                                    rule_id: "AST-CRYPTO-CALL-001".to_string(),
                                                    category: "Semantic AST".to_string(),
                                                    quantum_risk: "VULNERABLE".to_string(),
                                                    confidence: "HIGH".to_string(),
                                                    description: format!("Tree-sitter AST verified invocation of cryptographic function {}('{}').", fn_name, algo_clean),
                                                    remediation: "Replace deprecated cryptographic primitive with NIST Post-Quantum standard or AES-256-GCM.".to_string(),
                                                    snippet,
                                                    fingerprint,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                extracted
            })
            .collect()
    }
}
