// ============================================================
// LCS-based Unified Diff Engine
// ============================================================

/// A single line-level edit operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditOp {
    /// Keep this line unchanged (it exists in both old and new)
    Keep(String),
    /// Delete this line (it exists only in the old version)
    Delete(String),
    /// Insert this line (it exists only in the new version)
    Insert(String),
}

/// A unified diff hunk — a contiguous region of changes with surrounding context lines.
#[derive(Debug, Clone)]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_count: usize,
    pub new_start: usize,
    pub new_count: usize,
    pub ops: Vec<EditOp>,
}

impl DiffHunk {
    pub fn to_unified_string(&self) -> String {
        let old_start_display = if self.old_count == 0 { self.old_start } else { self.old_start + 1 };
        let new_start_display = if self.new_count == 0 { self.new_start } else { self.new_start + 1 };
        let mut out = format!(
            "@@ -{},{} +{},{} @@\n",
            old_start_display, self.old_count,
            new_start_display, self.new_count
        );
        for op in &self.ops {
            match op {
                EditOp::Keep(line)   => out.push_str(&format!(" {}\n", line)),
                EditOp::Delete(line) => out.push_str(&format!("-{}\n", line)),
                EditOp::Insert(line) => out.push_str(&format!("+{}\n", line)),
            }
        }
        out
    }
}

/// Compute the LCS (Longest Common Subsequence) dynamic programming matrix.
/// O(m × n) time and space using a contiguous 1D vector to minimize heap allocations and maximize CPU cache locality.
fn compute_lcs_table(a: &[&str], b: &[&str]) -> (Vec<usize>, usize) {
    let m = a.len();
    let n = b.len();
    let stride = n + 1;
    let mut dp = vec![0usize; (m + 1) * stride];
    for i in 1..=m {
        for j in 1..=n {
            dp[i * stride + j] = if a[i - 1] == b[j - 1] {
                dp[(i - 1) * stride + (j - 1)] + 1
            } else {
                dp[(i - 1) * stride + j].max(dp[i * stride + (j - 1)])
            };
        }
    }
    (dp, stride)
}

/// Backtrack the flat LCS table to produce the minimal edit sequence.
fn backtrack_edits(dp: &[usize], stride: usize, a: &[&str], b: &[&str], mut i: usize, mut j: usize) -> Vec<EditOp> {
    let mut ops = Vec::new();
    while i > 0 || j > 0 {
        if i > 0 && j > 0 && a[i - 1] == b[j - 1] {
            ops.push(EditOp::Keep(a[i - 1].to_string()));
            i -= 1;
            j -= 1;
        } else if j > 0 && (i == 0 || dp[i * stride + (j - 1)] >= dp[(i - 1) * stride + j]) {
            ops.push(EditOp::Insert(b[j - 1].to_string()));
            j -= 1;
        } else {
            ops.push(EditOp::Delete(a[i - 1].to_string()));
            i -= 1;
        }
    }
    ops.reverse();
    ops
}

/// Split a flat edit sequence into context-wrapped hunks (standard unified diff format).
/// `context` lines: number of unchanged lines to include before/after each change region.
fn split_into_hunks(ops: &[EditOp], context: usize) -> Vec<DiffHunk> {
    // Find indices of all change operations
    let change_indices: Vec<usize> = ops.iter().enumerate()
        .filter(|(_, op)| !matches!(op, EditOp::Keep(_)))
        .map(|(i, _)| i)
        .collect();

    if change_indices.is_empty() {
        return Vec::new();
    }

    // Group change indices into contiguous hunk regions (separated by >2*context keep lines)
    let mut hunk_regions: Vec<(usize, usize)> = Vec::new();
    let mut hunk_start = change_indices[0].saturating_sub(context);
    let mut hunk_end = (change_indices[0] + context).min(ops.len() - 1);

    for &idx in change_indices.iter().skip(1) {
        let gap_start = hunk_end;
        let new_start = idx.saturating_sub(context);
        if new_start <= gap_start + 1 {
            // Merge into current hunk
            hunk_end = (idx + context).min(ops.len() - 1);
        } else {
            hunk_regions.push((hunk_start, hunk_end));
            hunk_start = new_start;
            hunk_end = (idx + context).min(ops.len() - 1);
        }
    }
    hunk_regions.push((hunk_start, hunk_end));

    // Build DiffHunk structs from each region
    let mut hunks = Vec::new();

    // First pass: compute line offsets
    let mut old_offsets = Vec::new();
    let mut new_offsets = Vec::new();
    let mut o = 0;
    let mut n = 0;
    for op in ops {
        old_offsets.push(o);
        new_offsets.push(n);
        match op {
            EditOp::Keep(_)   => { o += 1; n += 1; }
            EditOp::Delete(_) => { o += 1; }
            EditOp::Insert(_) => { n += 1; }
        }
    }

    for (start, end) in hunk_regions {
        let region = &ops[start..=end];
        let old_count = region.iter().filter(|op| !matches!(op, EditOp::Insert(_))).count();
        let new_count = region.iter().filter(|op| !matches!(op, EditOp::Delete(_))).count();

        hunks.push(DiffHunk {
            old_start: old_offsets[start],
            old_count,
            new_start: new_offsets[start],
            new_count,
            ops: region.to_vec(),
        });
    }

    hunks
}

// ============================================================
// GitHub REST API Payload Builder
// ============================================================

/// A structured GitHub Pull Request payload.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GithubPrPayload {
    pub title: String,
    pub body: String,
    #[serde(rename = "head")]
    pub head_branch: String,
    #[serde(rename = "base")]
    pub base_branch: String,
    pub labels: Vec<String>,
    pub draft: bool,
}

impl GithubPrPayload {
    /// Serialize to a valid GitHub REST API JSON payload (POST /repos/{owner}/{repo}/pulls).
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }
}

// ============================================================
// Vulnerability Remediation Patch Generator
// ============================================================

/// A known cryptographic vulnerability pattern and its automated fix.
#[derive(Debug, Clone)]
pub struct RemediationRule {
    pub id: &'static str,
    pub description: &'static str,
    /// Line-level pattern to detect (exact line match after trimming)
    pub detect_pattern: &'static str,
    /// The replacement line(s) to substitute
    pub replacement: &'static str,
}

/// The built-in remediation rules for known cryptographic vulnerabilities.
/// These rules are applied by the SemanticAstPatcher.
pub fn builtin_remediation_rules() -> Vec<RemediationRule> {
    vec![
        // ── JavaScript / TypeScript ──
        RemediationRule {
            id: "CWE-327-MD5-JS",
            description: "Broken cryptographic hash function MD5. Replace with SHA-256.",
            detect_pattern: "createHash('md5')",
            replacement: "createHash('sha256')",
        },
        RemediationRule {
            id: "CWE-327-SHA1-JS",
            description: "Broken cryptographic hash function SHA-1. Replace with SHA-256.",
            detect_pattern: "createHash('sha1')",
            replacement: "createHash('sha256')",
        },
        RemediationRule {
            id: "CWE-327-DES-JS",
            description: "Broken symmetric cipher DES. Replace with AES-256-GCM.",
            detect_pattern: "createCipheriv('des'",
            replacement: "createCipheriv('aes-256-gcm'",
        },
        RemediationRule {
            id: "CWE-327-RC4-JS",
            description: "Broken stream cipher RC4. Replace with ChaCha20-Poly1305.",
            detect_pattern: "createCipheriv('rc4'",
            replacement: "createCipheriv('chacha20-poly1305'",
        },
        RemediationRule {
            id: "CWE-327-AES-ECB-JS",
            description: "AES in ECB mode leaks block patterns. Replace with AES-256-GCM.",
            detect_pattern: "createCipheriv('aes-256-ecb'",
            replacement: "createCipheriv('aes-256-gcm'",
        },
        RemediationRule {
            id: "CWE-330-MATH-RANDOM-JS",
            description: "Math.random() is not cryptographically secure. Replace with crypto.getRandomValues().",
            detect_pattern: "Math.random()",
            replacement: "(crypto.getRandomValues(new Uint32Array(1))[0] / 4294967296)",
        },
        RemediationRule {
            id: "CWE-261-PLAINTEXT-JWT",
            description: "JWT algorithm set to 'none' allows signature bypass. Enforce RS256 or ES256.",
            detect_pattern: "algorithm: 'none'",
            replacement: "algorithm: 'ES256'",
        },

        // ── Python ──
        RemediationRule {
            id: "CWE-327-MD5-PY",
            description: "Python hashlib.md5() is broken. Replace with hashlib.sha256().",
            detect_pattern: "hashlib.md5(",
            replacement: "hashlib.sha256(",
        },
        RemediationRule {
            id: "CWE-327-SHA1-PY",
            description: "Python hashlib.sha1() is vulnerable to collision attacks. Replace with hashlib.sha256().",
            detect_pattern: "hashlib.sha1(",
            replacement: "hashlib.sha256(",
        },
        RemediationRule {
            id: "CWE-330-RANDOM-PY",
            description: "Python random.random() is predictable Mersenne Twister. Replace with secrets.randbelow().",
            detect_pattern: "random.random()",
            replacement: "secrets.randbelow(1_000_000) / 1_000_000",
        },

        // ── Java ──
        RemediationRule {
            id: "CWE-327-MD5-JAVA",
            description: "Java MessageDigest MD5 is broken. Replace with MessageDigest.getInstance(\"SHA-256\").",
            detect_pattern: "MessageDigest.getInstance(\"MD5\")",
            replacement: "MessageDigest.getInstance(\"SHA-256\")",
        },
        RemediationRule {
            id: "CWE-327-DES-JAVA",
            description: "Java Cipher DES is insecure. Replace with AES/GCM/NoPadding.",
            detect_pattern: "Cipher.getInstance(\"DES\")",
            replacement: "Cipher.getInstance(\"AES/GCM/NoPadding\")",
        },
        RemediationRule {
            id: "CWE-330-RANDOM-JAVA",
            description: "Java java.util.Random is non-secure PRNG. Replace with java.security.SecureRandom.",
            detect_pattern: "new Random()",
            replacement: "new SecureRandom()",
        },

        // ── C / C++ ──
        RemediationRule {
            id: "CWE-330-RAND-C",
            description: "C standard rand() is weak non-cryptographic PRNG. Replace with arc4random().",
            detect_pattern: "rand()",
            replacement: "arc4random()",
        },

        // ── Go (stdlib crypto & Go 1.24+ TLS 1.3 X25519MLKEM768) ──
        RemediationRule {
            id: "PQC-MIGRATE-TLS-CURVE-GO",
            description: "Go classical tls.CurveP256 lacks post-quantum key exchange. Upgrade to Go 1.24+ tls.X25519MLKEM768.",
            detect_pattern: "tls.CurveP256",
            replacement: "tls.X25519MLKEM768",
        },
        RemediationRule {
            id: "CWE-327-MD5-GO",
            description: "Go md5.New() is collision-broken. Replace with sha256.New().",
            detect_pattern: "md5.New()",
            replacement: "sha256.New()",
        },
        RemediationRule {
            id: "CWE-327-SHA1-GO",
            description: "Go sha1.New() is collision-broken. Replace with sha256.New().",
            detect_pattern: "sha1.New()",
            replacement: "sha256.New()",
        },

        // ── Post-Quantum Cryptography Migrations (complete balanced call expressions only) ──
        RemediationRule {
            id: "PQC-MIGRATE-RSA-RS",
            description: "Rust Rsa::generate(2048) is vulnerable to Shor's algorithm. Migrate to NIST FIPS 203 ml_kem::MlKem768.",
            detect_pattern: "Rsa::generate(2048)",
            replacement: "ml_kem::MlKem768::generate(&mut rand_core::OsRng)",
        },
    ]
}

// ============================================================
// Semantic Line-Level AST Patcher
// ============================================================

/// Result of applying a remediation patch.
#[derive(Debug, Clone)]
pub struct PatchResult {
    pub file_path: String,
    pub rules_applied: Vec<String>,
    pub original_source: String,
    pub patched_source: String,
    pub unified_diff: String,
}

impl PatchResult {
    pub fn is_changed(&self) -> bool {
        self.original_source != self.patched_source
    }
}

/// The semantic patch engine.
///
/// Applies known remediation rules on a line-by-line basis, then generates
/// the full unified diff and GitHub PR payload for review.
pub struct SemanticPatcher {
    rules: Vec<RemediationRule>,
    context_lines: usize,
}

impl Default for SemanticPatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl SemanticPatcher {
    pub fn new() -> Self {
        Self {
            rules: builtin_remediation_rules(),
            context_lines: 3,
        }
    }

    pub fn with_context_lines(mut self, n: usize) -> Self {
        self.context_lines = n;
        self
    }

    /// Apply all remediation rules to the given source file.
    /// Returns a full PatchResult describing all changes made.
    pub fn patch_file(&self, file_path: &str, source: &str) -> PatchResult {
        // Fast-path: check if any remediation rule pattern exists before line-splitting & allocation
        if !self.rules.iter().any(|r| source.contains(r.detect_pattern)) {
            return PatchResult {
                file_path: file_path.to_string(),
                rules_applied: Vec::new(),
                original_source: source.to_string(),
                patched_source: source.to_string(),
                unified_diff: String::from("(no changes)"),
            };
        }

        let mut patched_lines: Vec<String> = source.lines().map(str::to_string).collect();
        let mut rules_applied = Vec::new();
        let mut in_block_comment = vec![false; patched_lines.len()];
        {
            let mut inside_comment = false;
            for (i, line) in patched_lines.iter().enumerate() {
                in_block_comment[i] = inside_comment;
                let mut idx = 0usize;
                let bytes = line.as_bytes();
                let mut str_delim: Option<u8> = None;
                while idx < bytes.len() {
                    if inside_comment {
                        if idx + 1 < bytes.len() && bytes[idx] == b'*' && bytes[idx + 1] == b'/' {
                            inside_comment = false;
                            idx += 2;
                        } else {
                            idx += 1;
                        }
                    } else if let Some(q) = str_delim {
                        if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
                            idx += 2;
                        } else if bytes[idx] == q {
                            str_delim = None;
                            idx += 1;
                        } else {
                            idx += 1;
                        }
                    } else if bytes[idx] == b'"' || bytes[idx] == b'\'' {
                        str_delim = Some(bytes[idx]);
                        idx += 1;
                    } else if idx + 1 < bytes.len() && bytes[idx] == b'/' && bytes[idx + 1] == b'*' {
                        inside_comment = true;
                        in_block_comment[i] = true;
                        idx += 2;
                    } else if idx + 1 < bytes.len() && bytes[idx] == b'/' && bytes[idx + 1] == b'/' {
                        break;
                    } else {
                        idx += 1;
                    }
                }
            }
        }

        for rule in &self.rules {
            let needs_word_boundary = rule.detect_pattern.as_bytes().first().is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
            for (line_idx, line) in patched_lines.iter_mut().enumerate() {
                if in_block_comment[line_idx] {
                    continue;
                }
                let trimmed = line.trim_start();
                if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*") || trimmed.starts_with('*') {
                    continue;
                }
                if line.contains(rule.detect_pattern) {
                    let original_line = line.clone();
                    // Locate inline comment boundary (outside string literals) so we never rewrite trailing comments
                    let mut code_limit = line.len();
                    {
                        let bytes = line.as_bytes();
                        let mut k = 0;
                        let mut q: Option<u8> = None;
                        while k < bytes.len() {
                            if let Some(delim) = q {
                                if bytes[k] == b'\\' && k + 1 < bytes.len() {
                                    k += 2;
                                    continue;
                                }
                                if bytes[k] == delim {
                                    q = None;
                                }
                            } else if bytes[k] == b'"' || bytes[k] == b'\'' {
                                q = Some(bytes[k]);
                            } else if bytes[k] == b'#'
                                || (k + 1 < bytes.len() && bytes[k] == b'/' && (bytes[k + 1] == b'/' || bytes[k + 1] == b'*'))
                            {
                                code_limit = k;
                                break;
                            }
                            k += 1;
                        }
                    }
                    let mut new_line = String::with_capacity(line.len());
                    let mut scan = 0usize;
                    while scan < code_limit {
                        let Some(rel) = line[scan..code_limit].find(rule.detect_pattern) else { break };
                        let abs = scan + rel;
                        let boundary_ok = !needs_word_boundary || abs == 0 || {
                            let prev = line.as_bytes()[abs - 1];
                            !prev.is_ascii_alphanumeric() && prev != b'_'
                        };
                        if boundary_ok {
                            new_line.push_str(&line[scan..abs]);
                            new_line.push_str(rule.replacement);
                            scan = abs + rule.detect_pattern.len();
                        } else {
                            let step = line[abs..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                            new_line.push_str(&line[scan..abs + step]);
                            scan = abs + step;
                        }
                    }
                    new_line.push_str(&line[scan..]);
                    *line = new_line;
                    if *line != original_line {
                        rules_applied.push(format!("[{}] {}", rule.id, rule.description));
                    }
                }
            }
        }

        let patched_source = if rules_applied.is_empty() {
            source.to_string()
        } else {
            let mut joined = patched_lines.join("\n");
            if source.ends_with('\n') {
                joined.push('\n');
            }
            joined
        };
        let unified_diff = if rules_applied.is_empty() || source == patched_source {
            String::from("(no changes)")
        } else {
            self.generate_unified_diff(source, &patched_source, file_path)
        };

        PatchResult {
            file_path: file_path.to_string(),
            rules_applied,
            original_source: source.to_string(),
            patched_source,
            unified_diff,
        }
    }

    /// Generate a complete unified diff between original and patched source.
    pub fn generate_unified_diff(&self, original: &str, patched: &str, filename: &str) -> String {
        if original == patched {
            return String::from("(no changes)");
        }
        let old_lines: Vec<&str> = original.lines().collect();
        let new_lines: Vec<&str> = patched.lines().collect();

        // Guard against quadratic memory explosion on massive files (>10M cell matrix)
        if old_lines.len().saturating_mul(new_lines.len()) > 10_000_000 {
            return format!("--- a/{filename}\n+++ b/{filename}\n@@ -1,{} +1,{} @@\n(diff omitted: file size exceeds dynamic programming memory threshold)\n", old_lines.len(), new_lines.len());
        }

        let (dp, stride) = compute_lcs_table(&old_lines, &new_lines);
        let ops = backtrack_edits(&dp, stride, &old_lines, &new_lines, old_lines.len(), new_lines.len());
        let hunks = split_into_hunks(&ops, self.context_lines);

        if hunks.is_empty() {
            return String::from("(no changes)");
        }

        let mut diff = format!("--- a/{filename}\n+++ b/{filename}\n");
        for hunk in &hunks {
            diff.push_str(&hunk.to_unified_string());
        }
        diff
    }

    /// Build the GitHub PR body from a set of patch results.
    pub fn build_pr_payload(
        &self,
        patch_results: &[PatchResult],
        head_branch: &str,
        base_branch: &str,
    ) -> GithubPrPayload {
        let changed_files: Vec<&PatchResult> = patch_results.iter().filter(|r| r.is_changed()).collect();

        let file_list = changed_files.iter()
            .map(|r| format!("- `{}`", r.file_path))
            .collect::<Vec<_>>()
            .join("\n");

        let rule_list: Vec<String> = changed_files.iter()
            .flat_map(|r| r.rules_applied.iter().cloned())
            .collect::<std::collections::HashSet<String>>()
            .into_iter()
            .collect();

        let findings_block = rule_list.iter()
            .map(|r| format!("- {}", r))
            .collect::<Vec<_>>()
            .join("\n");

        let diff_block = changed_files.iter()
            .map(|r| format!("```diff\n# {}\n{}\n```", r.file_path, r.unified_diff))
            .collect::<Vec<_>>()
            .join("\n\n");

        let body = format!(
"## PQCanary Autonomous Cryptographic Remediation

This Pull Request was generated automatically by the PQCanary engine after detecting \
post-quantum unsafe cryptographic patterns in the following files:

{}

### Vulnerabilities Remediated

{}

### Unified Diff

{}

---
*This PR was generated by PQCanary. Please review the changes and verify CI/CD passes before merging.*",
            file_list, findings_block, diff_block
        );

        GithubPrPayload {
            title: format!("SECURITY: PQCanary: Remediate {} cryptographic vulnerability findings", rule_list.len()),
            body,
            head_branch: head_branch.to_string(),
            base_branch: base_branch.to_string(),
            labels: vec!["security".to_string(), "automated".to_string(), "pqcanary".to_string()],
            draft: false,
        }
    }
}

// ============================================================
// The Autonomous PR Generator Entry Point
// ============================================================

/// Full autonomous PR generator.
/// Takes raw source files, applies semantic patches, generates unified diffs,
/// and serializes the complete GitHub PR payload.
pub struct AutonomousPrGenerator {
    patcher: SemanticPatcher,
}

impl Default for AutonomousPrGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl AutonomousPrGenerator {
    pub fn new() -> Self {
        Self { patcher: SemanticPatcher::new() }
    }

    /// Analyze and patch multiple source files, then generate the PR payload.
    pub fn generate_pr(
        &self,
        files: &[(&str, &str)],  // (file_path, source_code)
        head_branch: &str,
        base_branch: &str,
    ) -> Option<GithubPrPayload> {
        let results: Vec<PatchResult> = files.iter()
            .map(|(path, source)| self.patcher.patch_file(path, source))
            .collect();

        let has_changes = results.iter().any(|r| r.is_changed());
        if !has_changes {
            return None;
        }

        Some(self.patcher.build_pr_payload(&results, head_branch, base_branch))
    }

    /// Generate a unified diff string between two source strings (direct access).
    pub fn generate_unified_diff(&self, original: &str, modified: &str, filename: &str) -> String {
        self.patcher.generate_unified_diff(original, modified, filename)
    }

    /// Serialize the GitHub PR payload to JSON.
    pub fn generate_github_pr_payload(
        &self,
        title: &str,
        diff_body: &str,
        branch: &str,
        base: &str,
    ) -> String {
        GithubPrPayload {
            title: title.to_string(),
            body: diff_body.to_string(),
            head_branch: branch.to_string(),
            base_branch: base.to_string(),
            labels: vec!["security".to_string(), "pqcanary".to_string()],
            draft: false,
        }.to_json()
    }

    /// Physically execute the POST request to the GitHub REST API using reqwest.
    /// Requires a valid GitHub Personal Access Token (PAT).
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn execute_github_pr(
        &self,
        repo_owner: &str,
        repo_name: &str,
        payload: &GithubPrPayload,
        github_token: &str,
    ) -> Result<String, String> {
        let owner = repo_owner.trim();
        let repo = repo_name.trim();
        let is_valid_ident = |s: &str| -> bool {
            !s.is_empty()
                && s != "."
                && s != ".."
                && !s.contains("..")
                && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        };
        if !is_valid_ident(owner) || !is_valid_ident(repo) {
            return Err("Invalid repo_owner or repo_name: must be valid GitHub identifiers without path traversal or URL special characters".to_string());
        }
        let url = format!("https://api.github.com/repos/{}/{}/pulls", owner, repo);
        
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| format!("HTTP client error: {}", e))?;
        let json_body = payload.to_json();

        let response = client
            .post(&url)
            .header("Accept", "application/vnd.github.v3+json")
            .header("User-Agent", "PQCanary-Autonomous-Agent")
            .header("Authorization", format!("token {}", github_token))
            .header("Content-Type", "application/json")
            .body(json_body)
            .send()
            .await
            .map_err(|e| format!("Reqwest network error: {}", e))?;

        if response.status().is_success() {
            let response_text = response.text().await.unwrap_or_default();
            Ok(format!("Successfully created PR. API Response: {}", response_text))
        } else {
            let status = response.status();
            let err_text = response.text().await.unwrap_or_default();
            Err(format!("GitHub API Error {}: {}", status, err_text))
        }
    }
}
