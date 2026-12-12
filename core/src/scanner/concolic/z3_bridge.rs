use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The result of a single Z3 satisfiability check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Z3Result {
    /// Constraints are satisfiable — a witness (exploit input) exists.
    Sat(HashMap<String, String>),
    /// Constraints are unsatisfiable — the path is mathematically safe.
    Unsat,
    /// Z3 exceeded the per-query time budget.
    Timeout,
    /// Z3 returned an unexpected error.
    Unknown(String),
}

/// Performance statistics for a single solver query.
#[derive(Debug, Clone)]
pub struct SolverStats {
    pub query_duration_ms: u64,
    pub variable_count: usize,
    pub assertion_count: usize,
}

/// Long-running Z3 session over a persistent IPC pipe.
/// Rather than spawning a new process per query (expensive), we hold one instance
/// open and reset the scope between queries with (push)/(pop).
pub struct Z3SolverSession {
    process: Child,
    stdout_reader: BufReader<std::process::ChildStdout>,
    timeout: Duration,
}

impl Z3SolverSession {
    /// Spawn one Z3 daemon and hold the IPC pipe open for the lifetime of the scan session.
    /// `-in`       → interactive SMT-LIB2 mode (reads from stdin)
    /// `-t:5000`   → per-check-sat timeout in milliseconds (passed via scripting)
    pub fn new() -> Result<Self, String> {
        let mut process = Command::new("z3")
            .args(["-in", "-smt2", "-t:10000"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!(
                "Failed to spawn Z3 daemon: {}. Ensure 'z3' is installed and in PATH.", e
            ))?;

        let mut stdin = process.stdin.take()
            .ok_or_else(|| "Z3 IPC stdin pipe is broken".to_string())?;
        // Configure global solver options once at session startup (SMT-LIB2 forbids
        // re-issuing set-logic / produce-models inside push/pop scopes).
        stdin
            .write_all(b"(set-option :produce-models true)\n(set-option :pp.single-line true)\n")
            .map_err(|e| format!("Failed to initialize Z3 session options: {}", e))?;
        stdin
            .flush()
            .map_err(|e| format!("Failed to flush Z3 startup options: {}", e))?;
        process.stdin = Some(stdin);

        let stdout = process.stdout.take()
            .ok_or_else(|| "Z3 IPC stdout pipe is broken".to_string())?;
        let stdout_reader = BufReader::new(stdout);

        Ok(Self {
            process,
            stdout_reader,
            timeout: Duration::from_secs(10),
        })
    }

    /// Set the per-query solver timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Send a complete SMT-LIB2 script to Z3 and collect the full response.
    ///
    /// The script MUST NOT include `(check-sat)` / `(get-model)` (appended automatically).
    /// Standalone preamble lines (`(set-logic ...)`, `(set-option :produce-models ...)`, `(exit)`)
    /// are stripped before wrapping in `(push 1)` / `(pop 1)` so persistent IPC sessions stay valid.
    pub fn query(&mut self, smt_script: &str) -> Result<Z3Result, String> {
        let start = Instant::now();

        let stdin = self.process.stdin.as_mut()
            .ok_or("Z3 IPC stdin pipe is broken")?;

        let scoped_body: String = smt_script
            .lines()
            .filter(|line| {
                let t = line.trim();
                !(t.starts_with("(set-logic ")
                    || t.starts_with("(set-option :produce-models")
                    || t == "(exit)"
                    || t == "(check-sat)"
                    || t == "(get-model)")
            })
            .collect::<Vec<_>>()
            .join("\n");

        // Push a scope frame so declarations don't persist across queries,
        // and send `(check-sat)` BEFORE deciding whether to request `(get-model)` so unsat/unknown never desync stdout.
        let timeout_ms = self.timeout.as_millis();
        let check_script = format!(
            "(set-option :timeout {})\n(push 1)\n{}\n(check-sat)\n",
            timeout_ms,
            scoped_body
        );

        stdin.write_all(check_script.as_bytes())
            .map_err(|e| format!("Failed to write to Z3 stdin: {}", e))?;
        stdin.flush()
            .map_err(|e| format!("Failed to flush Z3 stdin: {}", e))?;

        let mut sat_line = String::new();
        let mut attempts = 0;
        loop {
            sat_line.clear();
            let bytes = self.stdout_reader.read_line(&mut sat_line)
                .map_err(|e| format!("Failed to read Z3 check-sat response: {}", e))?;
            if bytes == 0 {
                return Ok(Z3Result::Unknown("Z3 process stdout closed unexpectedly (EOF)".to_string()));
            }
            attempts += 1;
            let trimmed = sat_line.trim();
            if trimmed.is_empty() || trimmed.starts_with("(:warning") || trimmed.starts_with("; ") {
                if attempts > 30 {
                    return Ok(Z3Result::Unknown("Z3 emitted excessive diagnostic warnings".to_string()));
                }
                continue;
            }
            break;
        }

        let elapsed = start.elapsed();
        let mut status = sat_line.trim().to_string();
        if status.starts_with('(') {
            let mut err_depth = status.chars().fold(0i32, |acc, c| match c {
                '(' => acc + 1,
                ')' => acc - 1,
                _ => acc,
            });
            let mut extra = String::new();
            let mut drain_lines = 0;
            while err_depth > 0 && drain_lines < 64 {
                extra.clear();
                match self.stdout_reader.read_line(&mut extra) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        for c in extra.chars() {
                            match c {
                                '(' => err_depth += 1,
                                ')' => err_depth -= 1,
                                _ => {}
                            }
                        }
                        status.push(' ');
                        status.push_str(extra.trim());
                        drain_lines += 1;
                    }
                }
            }
        }
        let result = match status.as_str() {
            "sat" => {
                if let Some(stdin_mut) = self.process.stdin.as_mut() {
                    stdin_mut.write_all(b"(get-model)\n")
                        .map_err(|e| format!("Failed to request Z3 model: {}", e))?;
                    stdin_mut.flush()
                        .map_err(|e| format!("Failed to flush Z3 get-model: {}", e))?;
                }
                let model_vars = Z3SolverSession::read_model_from_reader(&mut self.stdout_reader)?;
                Ok(Z3Result::Sat(model_vars))
            }
            "unsat" => Ok(Z3Result::Unsat),
            "unknown" => {
                if elapsed > self.timeout {
                    Ok(Z3Result::Timeout)
                } else {
                    Ok(Z3Result::Unknown("Z3 returned unknown (resource limits hit)".to_string()))
                }
            }
            other => Ok(Z3Result::Unknown(format!("Unexpected Z3 output: '{}'", other))),
        };

        // Always pop scope frame so subsequent queries stay isolated
        if let Some(stdin_mut) = self.process.stdin.as_mut() {
            let _ = stdin_mut.write_all(b"(pop 1)\n");
            let _ = stdin_mut.flush();
        }

        result
    }

    /// Reads and parses a Z3 `(model ...)` block from the persistent stdout reader.
    /// Returns a map of variable name → concrete value string.
    fn read_model_from_reader<R: BufRead>(reader: &mut R) -> Result<HashMap<String, String>, String> {
        let mut model = HashMap::new();
        let mut buffer = String::new();
        let mut depth = 0i32;
        let mut started = false;
        let mut lines_read = 0;
        let mut line = String::new();

        loop {
            lines_read += 1;
            if lines_read > 5000 {
                // Drain remaining lines until model block closes or EOF so subsequent queries stay aligned
                let mut extra = 0;
                while started && depth > 0 && extra < 5000 {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            for ch in line.chars() {
                                match ch {
                                    '(' => depth += 1,
                                    ')' => depth -= 1,
                                    _ => {}
                                }
                            }
                            extra += 1;
                        }
                    }
                }
                if started && depth > 0 {
                    return Err("Z3 model output exceeded line limit before closing parenthesis".to_string());
                }
                break;
            }

            line.clear();
            let bytes = reader.read_line(&mut line)
                .map_err(|e| format!("Failed to read Z3 model: {}", e))?;
            if bytes == 0 {
                // EOF reached
                break;
            }

            if line.trim().is_empty() {
                continue;
            }

            // Track parenthesis depth to know when the model block ends
            for ch in line.chars() {
                match ch {
                    '(' => { depth += 1; started = true; }
                    ')' => { depth -= 1; }
                    _ => {}
                }
            }
            buffer.push_str(&line);

            if started && depth <= 0 {
                break;
            }
        }

        // Extract balanced `(define-fun ...)` S-expressions directly so the outer
        // closing parenthesis of `(model ...)` never leaks into the final definition.
        let mut normalized_definitions: Vec<String> = Vec::new();
        let mut search_pos = 0usize;
        while let Some(rel_idx) = buffer[search_pos..].find("(define-fun") {
            let start = search_pos + rel_idx;
            let after_kw = buffer[start + "(define-fun".len()..].chars().next();
            if !after_kw.is_some_and(|c| c.is_whitespace()) {
                search_pos = start + "(define-fun".len();
                continue;
            }
            let mut def_depth = 0i32;
            let mut def_end = None;
            for (rel_end, ch) in buffer[start..].char_indices() {
                match ch {
                    '(' => def_depth += 1,
                    ')' => {
                        def_depth -= 1;
                        if def_depth == 0 {
                            def_end = Some(start + rel_end + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(end) = def_end {
                let single_line = buffer[start..end].split_whitespace().collect::<Vec<_>>().join(" ");
                normalized_definitions.push(single_line);
                search_pos = end;
            } else {
                break;
            }
        }

        // Parse `(define-fun VARNAME () SORT VALUE)` lines from the model block
        for def_line in normalized_definitions {
            if let Some(parsed) = Self::parse_define_fun_line(&def_line) {
                model.insert(parsed.0, parsed.1);
            }
        }

        Ok(model)
    }

    fn parse_define_fun_line(def_line: &str) -> Option<(String, String)> {
        let rest = def_line.trim().strip_prefix("(define-fun ")?.trim_start();
        let mut name_end = 0;
        for (idx, ch) in rest.char_indices() {
            if ch.is_whitespace() || ch == '(' {
                name_end = idx;
                break;
            }
        }
        if name_end == 0 {
            return None;
        }
        let var_name = rest[..name_end].to_string();
        let after_name = rest[name_end..].trim_start();
        let after_params = after_name.strip_prefix("()")?.trim_start();
        // Skip sort expression (atom or balanced S-expr)
        let after_sort = if after_params.starts_with('(') {
            let mut depth = 0i32;
            let mut end_idx = None;
            for (idx, ch) in after_params.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = Some(idx + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            after_params[end_idx?..].trim_start()
        } else {
            let split_idx = after_params.find(char::is_whitespace)?;
            after_params[split_idx..].trim_start()
        };
        let raw_val = after_sort.strip_suffix(')').unwrap_or(after_sort).trim();
        let normalized_val = if let Some(inner) = raw_val.strip_prefix("(_ bv").and_then(|s| s.strip_suffix(')')) {
            inner.split_whitespace().next().unwrap_or(raw_val).to_string()
        } else {
            raw_val.to_string()
        };
        Some((var_name, normalized_val))
    }

    /// Evaluate a set of independent constraints in batch,
    /// using push/pop to avoid repeated process spawning overhead.
    pub fn batch_query(&mut self, scripts: Vec<String>) -> Vec<(usize, Z3Result)> {
        scripts.into_iter().enumerate().map(|(idx, script)| {
            let result = self.query(&script).unwrap_or(Z3Result::Unknown("IPC failure".to_string()));
            (idx, result)
        }).collect()
    }

    /// Gracefully terminate the Z3 daemon.
    pub fn shutdown(mut self) {
        if let Some(mut stdin) = self.process.stdin.take() {
            let _ = stdin.write_all(b"(exit)\n");
        }
        let _ = self.process.wait();
    }
}

impl Drop for Z3SolverSession {
    fn drop(&mut self) {
        // Send exit signal to Z3 if it's still running
        if let Some(mut stdin) = self.process.stdin.take() {
            let _ = stdin.write_all(b"(exit)\n");
        }
        // Force-kill if still alive to prevent zombie processes and thread hangs
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_z3_model_parser_handles_bare_literals_without_trailing_paren() {
        let raw = "(define-fun x () (_ BitVec 8) #x01)";
        assert_eq!(
            Z3SolverSession::parse_define_fun_line(raw),
            Some(("x".to_string(), "#x01".to_string()))
        );
        let bv_raw = "(define-fun b () (_ BitVec 64) (_ bv42 64))";
        assert_eq!(
            Z3SolverSession::parse_define_fun_line(bv_raw),
            Some(("b".to_string(), "42".to_string()))
        );
    }

    #[test]
    fn test_read_model_strips_outer_model_closing_paren() {
        let z3_out = b"(\n  (define-fun user_input_0 () (_ BitVec 8)\n    #x01)\n  (define-fun cond_flag () Bool\n    true)\n)\n";
        let mut cursor = std::io::Cursor::new(&z3_out[..]);
        let model = Z3SolverSession::read_model_from_reader(&mut cursor).expect("parse ok");
        assert_eq!(model.get("user_input_0").map(String::as_str), Some("#x01"));
        assert_eq!(model.get("cond_flag").map(String::as_str), Some("true"));
    }
}
