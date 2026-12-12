//! Pure-Rust LLVM IR (`.ll`) SSA Cryptographic Dataflow Analyzer (`#![forbid(unsafe_code)]`)
//!
//! Analyzes compiler-emitted LLVM 14–20 textual IR (`clang -S -emit-llvm -g` or
//! `rustc --emit=llvm-ir -g`) after full compiler macro expansion, template instantiation,
//! SFINAE, overload resolution, constant folding, and devirtualization.
//!
//! Capabilities:
//! - Decodes global string constants (`@.str = ... c"MD5\00"`, `\XX` hex escapes) & integer globals.
//! - Tracks SSA value flow across `alloca`, `store`, `load`, `getelementptr`, `bitcast`,
//!   `phi`, `select`, `llvm.memcpy`, C++ `std::string` / Rust `String` constructors, and
//!   cross-function `call`/`invoke`/`ret` summaries.
//! - Maps `!dbg !N` -> `!DILocation` -> `!DIFile` metadata back to exact original C/C++/Rust
//!   source file and line numbers, emitting structured provenance chains for SARIF 2.1.0 `codeFlows`.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use crate::scanner::orchestrator::ComprehensiveFinding;
use crate::scanner::patterns::compute_finding_fingerprint;

#[derive(Debug, Clone, PartialEq, Eq)]
enum IrTaintKind {
    WeakHash(&'static str),
    WeakCipher(&'static str),
    QuantumVulnerableAsymmetric(&'static str),
    WeakKeySize(u64),
}

impl IrTaintKind {
    fn label(&self) -> String {
        match self {
            Self::WeakHash(s) | Self::WeakCipher(s) | Self::QuantumVulnerableAsymmetric(s) => (*s).to_string(),
            Self::WeakKeySize(bits) => format!("{}-bit key", bits),
        }
    }

    fn is_key_size(&self) -> bool {
        matches!(self, Self::WeakKeySize(_))
    }

    fn metadata(&self, sink: &str) -> (&'static str, &'static str, String) {
        match self {
            Self::WeakHash(h) => (
                "CRITICAL",
                "BROKEN",
                format!(
                    "Compiler-IR verified {} reaching `{}`. Replace with SHA-256, SHA-384, or SHA3-256.",
                    h, sink
                ),
            ),
            Self::WeakCipher(c) => (
                "CRITICAL",
                "BROKEN",
                format!(
                    "Compiler-IR verified broken cipher {} reaching `{}`. Replace with AES-256-GCM or ChaCha20-Poly1305.",
                    c, sink
                ),
            ),
            Self::QuantumVulnerableAsymmetric(a) => (
                "HIGH",
                "VULNERABLE",
                format!(
                    "Compiler-IR verified quantum-vulnerable {} reaching `{}`. Migrate to NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA).",
                    a, sink
                ),
            ),
            Self::WeakKeySize(bits) => (
                if *bits < 2048 { "CRITICAL" } else { "HIGH" },
                "VULNERABLE",
                format!(
                    "Compiler-IR verified weak {}-bit asymmetric key reaching `{}`. Upgrade to >= 3072-bit RSA/ECDSA temporarily and migrate to ML-KEM / ML-DSA.",
                    bits, sink
                ),
            ),
        }
    }
}

#[derive(Debug, Clone)]
struct IrTaint {
    kind: IrTaintKind,
    trace: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlvmIrFinding {
    pub ir_file: String,
    pub source_file: String,
    pub source_line: u32,
    pub function_name: String,
    pub sink_api: String,
    pub taint_label: String,
    pub severity: String,
    pub quantum_risk: String,
    pub provenance_chain: Vec<String>,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlvmIrAuditReport {
    pub ir_files_analyzed: usize,
    pub functions_analyzed: usize,
    pub global_constants_decoded: usize,
    pub debug_locations_resolved: usize,
    pub findings: Vec<LlvmIrFinding>,
}

pub struct LlvmIrAnalyzer;

impl LlvmIrAnalyzer {
    /// Analyzes a single textual LLVM IR (`.ll`) module.
    pub fn analyze_ir(ir_file: &str, ir_source: &str) -> LlvmIrAuditReport {
        Self::analyze_modules(&[(ir_file.to_string(), ir_source.to_string())])
    }

    /// Analyzes one or more textual LLVM IR (`.ll`) modules with cross-function return summaries.
    pub fn analyze_modules(modules: &[(String, String)]) -> LlvmIrAuditReport {
        let mut findings = Vec::new();
        let mut seen = HashSet::new();
        let mut total_funcs = 0usize;
        let mut total_globals = 0usize;
        let mut total_dbg = 0usize;

        for (ir_file, src) in modules {
            let (globals, int_globals) = Self::extract_global_constants(ir_file, src);
            total_globals += globals.len() + int_globals.len();

            let dbg_map = Self::parse_debug_metadata(src);
            total_dbg += dbg_map.len();

            let parsed_funcs = Self::extract_functions(src);
            total_funcs += parsed_funcs.len();

            // 1. Cross-function return taint fixed-point (4 rounds)
            let mut func_returns: HashMap<String, IrTaint> = HashMap::new();
            let mut func_param_passthrough: HashMap<String, Vec<usize>> = HashMap::new();
            for _ in 0..4 {
                let mut changed = false;
                for f in &parsed_funcs {
                    let (ret_taint, pt_params, _) = Self::analyze_function(
                        ir_file,
                        f,
                        &globals,
                        &int_globals,
                        &func_returns,
                        &func_param_passthrough,
                        &dbg_map,
                        false,
                    );
                    if let Some(rt) = ret_taint {
                        if !func_returns.contains_key(&f.name) {
                            func_returns.insert(f.name.clone(), rt);
                            changed = true;
                        }
                    }
                    if !pt_params.is_empty() {
                        let entry = func_param_passthrough.entry(f.name.clone()).or_default();
                        for p in pt_params {
                            if !entry.contains(&p) {
                                entry.push(p);
                                changed = true;
                            }
                        }
                    }
                }
                if !changed {
                    break;
                }
            }

            // 2. Final pass collecting all verified sink findings
            for f in &parsed_funcs {
                let (_, _, f_findings) = Self::analyze_function(
                    ir_file,
                    f,
                    &globals,
                    &int_globals,
                    &func_returns,
                    &func_param_passthrough,
                    &dbg_map,
                    true,
                );
                for ff in f_findings {
                    let key = format!("{}:{}:{}:{}", ff.source_file, ff.source_line, ff.sink_api, ff.taint_label);
                    if seen.insert(key) {
                        findings.push(ff);
                    }
                }
            }
        }

        findings.sort_by(|a, b| {
            a.source_file
                .cmp(&b.source_file)
                .then_with(|| a.source_line.cmp(&b.source_line))
                .then_with(|| a.sink_api.cmp(&b.sink_api))
        });

        LlvmIrAuditReport {
            ir_files_analyzed: modules.len(),
            functions_analyzed: total_funcs,
            global_constants_decoded: total_globals,
            debug_locations_resolved: total_dbg,
            findings,
        }
    }

    pub fn to_comprehensive_findings(report: &LlvmIrAuditReport) -> Vec<ComprehensiveFinding> {
        report
            .findings
            .iter()
            .map(|f| {
                let rule_id = if f.taint_label.contains("-bit key") {
                    "PQC-LLVM-IR-KEYSIZE-001"
                } else {
                    "PQC-LLVM-IR-001"
                };
                let chain = f.provenance_chain.join(" => ");
                let fp = compute_finding_fingerprint(
                    &f.source_file,
                    rule_id,
                    &format!("{}:{}:{}", f.function_name, f.sink_api, f.taint_label),
                );
                ComprehensiveFinding {
                    file_path: f.source_file.clone(),
                    vulnerability_class: "Compiler-IR (LLVM SSA) Cryptographic Vulnerability".to_string(),
                    description: format!(
                        "LLVM IR SSA analysis in `{}`: compiler-resolved {} flows into `{}` via [{}].",
                        f.function_name, f.taint_label, f.sink_api, chain
                    ),
                    severity: f.severity.clone(),
                    line_number: f.source_line,
                    remediation: f.remediation.clone(),
                    rule_id: Some(rule_id.to_string()),
                    quantum_risk: Some(f.quantum_risk.clone()),
                    confidence: Some("HIGH".to_string()),
                    snippet: Some(chain),
                    column_number: Some(1),
                    fingerprint: Some(fp),
                }
            })
            .collect()
    }

    // ─── Global Constant & String Escape Decoding ───────────────────────────

    fn extract_global_constants(ir_file: &str, src: &str) -> (HashMap<String, IrTaint>, HashMap<String, u64>) {
        let mut taints = HashMap::new();
        let mut ints = HashMap::new();
        for (line_idx, raw_line) in src.lines().enumerate() {
            let line = raw_line.trim();
            if !line.starts_with('@') {
                continue;
            }
            let Some(eq_pos) = line.find('=') else { continue };
            let sym = line[..eq_pos].trim().to_string();
            let rhs = &line[eq_pos + 1..];

            if let Some(c_pos) = rhs.find("c\"") {
                if let Some(decoded) = Self::decode_llvm_c_string(&rhs[c_pos + 2..]) {
                    if let Some(kind) = Self::classify_algo_str(&decoded) {
                        taints.insert(
                            sym.clone(),
                            IrTaint {
                                kind,
                                trace: vec![format!("{}:{} (global {} = \"{}\")", ir_file, line_idx + 1, sym, decoded)],
                            },
                        );
                    }
                }
            } else if rhs.contains(" constant ") || rhs.contains(" global ") {
                for int_ty in ["i32 ", "i64 ", "i16 "] {
                    if let Some(pos) = rhs.find(int_ty) {
                        let after = rhs[pos + int_ty.len()..].trim_start();
                        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                        if let Ok(v) = digits.parse::<u64>() {
                            ints.insert(sym.clone(), v);
                            if let Some(kind) = Self::classify_keysize(v) {
                                taints.insert(
                                    sym.clone(),
                                    IrTaint {
                                        kind,
                                        trace: vec![format!("{}:{} (global {} = {})", ir_file, line_idx + 1, sym, v)],
                                    },
                                );
                            }
                            break;
                        }
                    }
                }
            }
        }
        (taints, ints)
    }

    fn decode_llvm_c_string(after_open_quote: &str) -> Option<String> {
        let bytes = after_open_quote.as_bytes();
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'"' {
                break;
            }
            if b == b'\\' && i + 2 < bytes.len() {
                if bytes[i + 1] == b'\\' {
                    out.push(b'\\');
                    i += 2;
                    continue;
                }
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                        if val != 0 {
                            out.push(val);
                        }
                        i += 3;
                        continue;
                    }
                }
            }
            out.push(b);
            i += 1;
        }
        String::from_utf8(out).ok().map(|s| s.trim_end_matches('\0').to_string())
    }

    // ─── DWARF Debug Metadata (`!dbg !N` -> `(source_file, line)`) ──────────

    fn parse_debug_metadata(src: &str) -> HashMap<u32, (String, u32)> {
        let mut files: HashMap<u32, String> = HashMap::new();
        let mut scope_file: HashMap<u32, u32> = HashMap::new();
        let mut scope_parent: HashMap<u32, u32> = HashMap::new();
        let mut raw_locs: HashMap<u32, (u32, Option<u32>)> = HashMap::new();

        for raw_line in src.lines() {
            let line = raw_line.trim();
            if !line.starts_with('!') {
                continue;
            }
            let Some(eq_pos) = line.find('=') else { continue };
            let id_str = line[1..eq_pos].trim();
            let Ok(id) = id_str.parse::<u32>() else { continue };
            let rhs = line[eq_pos + 1..].trim();

            if rhs.contains("!DIFile(") {
                if let Some(fname) = Self::extract_md_string_field(rhs, "filename:") {
                    files.insert(id, fname);
                }
            } else if rhs.contains("!DILocation(") {
                let ln = Self::extract_md_u32_field(rhs, "line:").unwrap_or(1);
                let scope = Self::extract_md_ref_field(rhs, "scope:");
                raw_locs.insert(id, (ln, scope));
            } else if rhs.contains("!DISubprogram(")
                || rhs.contains("!DILexicalBlock(")
                || rhs.contains("!DILexicalBlockFile(")
                || rhs.contains("!DICompileUnit(")
            {
                if let Some(fref) = Self::extract_md_ref_field(rhs, "file:") {
                    scope_file.insert(id, fref);
                }
                if let Some(sref) = Self::extract_md_ref_field(rhs, "scope:") {
                    scope_parent.insert(id, sref);
                }
            }
        }

        let mut resolved = HashMap::new();
        for (loc_id, (ln, scope_opt)) in raw_locs {
            let mut cur_scope = scope_opt;
            let mut found_file = None;
            for _ in 0..16 {
                let Some(sid) = cur_scope else { break };
                if let Some(&fid) = scope_file.get(&sid) {
                    if let Some(fname) = files.get(&fid) {
                        found_file = Some(fname.clone());
                        break;
                    }
                }
                cur_scope = scope_parent.get(&sid).copied();
            }
            if let Some(fname) = found_file {
                resolved.insert(loc_id, (fname, ln));
            }
        }
        resolved
    }

    fn extract_md_string_field(s: &str, key: &str) -> Option<String> {
        let pos = s.find(key)?;
        let rest = s[pos + key.len()..].trim_start();
        let after_q = rest.strip_prefix('"')?;
        let end_q = after_q.find('"')?;
        Some(after_q[..end_q].to_string())
    }

    fn extract_md_u32_field(s: &str, key: &str) -> Option<u32> {
        let pos = s.find(key)?;
        let rest = s[pos + key.len()..].trim_start();
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u32>().ok()
    }

    fn extract_md_ref_field(s: &str, key: &str) -> Option<u32> {
        let pos = s.find(key)?;
        let rest = s[pos + key.len()..].trim_start();
        let after_bang = rest.strip_prefix('!')?;
        let digits: String = after_bang.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u32>().ok()
    }

    // ─── Function Extraction & SSA Abstract Interpretation ──────────────────

    fn extract_functions(src: &str) -> Vec<IrFunc> {
        let mut funcs = Vec::new();
        let lines: Vec<&str> = src.lines().collect();
        let mut i = 0usize;
        while i < lines.len() {
            let trimmed = lines[i].trim();
            if trimmed.starts_with("define ") {
                if let Some(at_pos) = trimmed.find('@') {
                    let after_at = &trimmed[at_pos..];
                    let open_paren = after_at.find('(').unwrap_or(after_at.len());
                    let name = after_at[..open_paren].trim().to_string();
                    let params = if let Some(cp) = after_at.find(')') {
                        if open_paren < cp {
                            Self::extract_param_regs(&after_at[open_paren + 1..cp])
                        } else {
                            Vec::new()
                        }
                    } else {
                        Vec::new()
                    };
                    let mut body = Vec::new();
                    i += 1;
                    while i < lines.len() {
                        let bline = lines[i].trim();
                        if bline == "}" {
                            break;
                        }
                        if !bline.is_empty() && !bline.starts_with(';') {
                            body.push((i as u32 + 1, bline.to_string()));
                        }
                        i += 1;
                    }
                    funcs.push(IrFunc { name, params, body });
                }
            }
            i += 1;
        }
        funcs
    }

    fn extract_param_regs(param_str: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (idx, part) in param_str.split(',').enumerate() {
            if let Some(pct) = part.rfind('%') {
                let reg: String = part[pct..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '%' | '_' | '.' | '"'))
                    .collect();
                out.push(reg);
            } else if !part.trim().is_empty() {
                out.push(format!("%{}", idx));
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn analyze_function(
        ir_file: &str,
        func: &IrFunc,
        globals: &HashMap<String, IrTaint>,
        int_globals: &HashMap<String, u64>,
        func_returns: &HashMap<String, IrTaint>,
        func_param_passthrough: &HashMap<String, Vec<usize>>,
        dbg_map: &HashMap<u32, (String, u32)>,
        collect_findings: bool,
    ) -> (Option<IrTaint>, Vec<usize>, Vec<LlvmIrFinding>) {
        let mut reg_taint: HashMap<String, IrTaint> = HashMap::new();
        let mut reg_int: HashMap<String, u64> = HashMap::new();
        let mut reg_param: HashMap<String, usize> = HashMap::new();
        for (idx, p) in func.params.iter().enumerate() {
            reg_param.insert(p.clone(), idx);
        }

        let mut ret_taint: Option<IrTaint> = None;
        let mut passthrough_params: Vec<usize> = Vec::new();
        let mut findings = Vec::new();

        for (ir_line, instr) in &func.body {
            let (src_file, src_line) = Self::resolve_instr_location(ir_file, *ir_line, instr, dbg_map);

            // Split optional LHS SSA assignment `%dst = <op>`
            let (lhs_reg, op_str) = if instr.starts_with('%') {
                if let Some(eq_pos) = instr.find(" = ") {
                    (Some(instr[..eq_pos].trim().to_string()), instr[eq_pos + 3..].trim())
                } else {
                    (None, instr.as_str())
                }
            } else {
                (None, instr.as_str())
            };

            // 1. `store <ty> <val>, ptr <dst>`
            if op_str.starts_with("store ") {
                if let Some((val_tok, dst_tok)) = Self::parse_store_operands(op_str) {
                    if let Some(t) = Self::resolve_operand_taint(&val_tok, &reg_taint, globals) {
                        reg_taint.insert(dst_tok.clone(), t);
                    }
                    if let Some(v) = Self::resolve_operand_int(&val_tok, &reg_int, int_globals) {
                        reg_int.insert(dst_tok.clone(), v);
                    }
                    if let Some(&pidx) = reg_param.get(&val_tok) {
                        reg_param.insert(dst_tok, pidx);
                    }
                }
                continue;
            }

            // 2. `load`, `getelementptr`, `bitcast`, `ptrtoint`, `inttoptr`, `phi`, `select`, `zext`, `sext`, `trunc`
            if let Some(ref dst) = lhs_reg {
                if op_str.starts_with("load ")
                    || op_str.starts_with("getelementptr ")
                    || op_str.starts_with("bitcast ")
                    || op_str.starts_with("addrspacecast ")
                    || op_str.starts_with("phi ")
                    || op_str.starts_with("select ")
                    || op_str.starts_with("zext ")
                    || op_str.starts_with("sext ")
                    || op_str.starts_with("trunc ")
                {
                    let refs = Self::extract_value_refs(op_str);
                    for r in &refs {
                        if let Some(t) = Self::resolve_operand_taint(r, &reg_taint, globals) {
                            reg_taint.insert(dst.clone(), t);
                            break;
                        }
                    }
                    for r in &refs {
                        if let Some(v) = Self::resolve_operand_int(r, &reg_int, int_globals) {
                            reg_int.insert(dst.clone(), v);
                            break;
                        }
                    }
                    for r in &refs {
                        if let Some(&pidx) = reg_param.get(r) {
                            reg_param.insert(dst.clone(), pidx);
                            break;
                        }
                    }
                    // Also check direct integer constants in `phi`/`select`
                    if !reg_int.contains_key(dst) {
                        if let Some(v) = Self::extract_direct_int_operand(op_str) {
                            reg_int.insert(dst.clone(), v);
                        }
                    }
                    continue;
                }
            }

            // 3. `ret <ty> <val>`
            if op_str.starts_with("ret ") {
                let refs = Self::extract_value_refs(op_str);
                for r in &refs {
                    if ret_taint.is_none() {
                        if let Some(mut t) = Self::resolve_operand_taint(r, &reg_taint, globals) {
                            t.trace.push(format!("{}:{} (LLVM ret from {})", src_file, src_line, func.name));
                            ret_taint = Some(t);
                        }
                    }
                    if let Some(&pidx) = reg_param.get(r) {
                        if !passthrough_params.contains(&pidx) {
                            passthrough_params.push(pidx);
                        }
                    }
                }
                continue;
            }

            // 4. `call` / `tail call` / `musttail call` / `invoke`
            if let Some((callee, args)) = Self::parse_call_or_invoke(op_str) {
                let callee_bare = callee.trim_start_matches('@').trim_matches('"');
                let callee_low = callee_bare.to_ascii_lowercase();

                // 4a. `llvm.memcpy.*(dst, src, len, ...)` propagates taint from src -> dst
                if callee_low.starts_with("llvm.memcpy.") && args.len() >= 2 {
                    if let (Some(dst_r), Some(src_r)) = (Self::extract_arg_symbol(&args[0]), Self::extract_arg_symbol(&args[1])) {
                        if let Some(t) = Self::resolve_operand_taint(&src_r, &reg_taint, globals) {
                            reg_taint.insert(dst_r.clone(), t);
                        }
                        if let Some(&pidx) = reg_param.get(&src_r) {
                            reg_param.insert(dst_r, pidx);
                        }
                    }
                    continue;
                }

                // 4b. C++ `std::string` / Rust `String` constructor / `c_str` / `as_ptr` propagation
                if (callee_low.contains("basic_string") || callee_low.contains("string") || callee_low.contains("c_str"))
                    && !args.is_empty()
                {
                    // `basic_string::basic_string(this_ptr, cstr_ptr)` -> taint flows arg[1] -> arg[0]
                    if args.len() >= 2 {
                        if let (Some(a0), Some(a1)) = (Self::extract_arg_symbol(&args[0]), Self::extract_arg_symbol(&args[1])) {
                            if let Some(t) = Self::resolve_operand_taint(&a1, &reg_taint, globals) {
                                reg_taint.insert(a0.clone(), t);
                            }
                            if let Some(&pidx) = reg_param.get(&a1) {
                                reg_param.insert(a0, pidx);
                            }
                        }
                    }
                    // `c_str(this_ptr)` / `data(this_ptr)` -> taint flows arg[0] -> lhs_reg
                    if let Some(ref dst) = lhs_reg {
                        if let Some(a0) = Self::extract_arg_symbol(&args[0]) {
                            if let Some(t) = Self::resolve_operand_taint(&a0, &reg_taint, globals) {
                                reg_taint.insert(dst.clone(), t);
                            }
                            if let Some(&pidx) = reg_param.get(&a0) {
                                reg_param.insert(dst.clone(), pidx);
                            }
                        }
                    }
                }

                // 4c. Direct OpenSSL/C broken factory calls (`@EVP_md5()`, `@EVP_sha1()`, `@EVP_des_cbc()`, `@EVP_rc4()`, `@MD5_Init`, `@SHA1_Init`)
                if let Some(factory_kind) = Self::classify_direct_callee_factory(&callee_low) {
                    let factory_taint = IrTaint {
                        kind: factory_kind.clone(),
                        trace: vec![format!("{}:{} (LLVM call @{})", src_file, src_line, callee_bare)],
                    };
                    if let Some(ref dst) = lhs_reg {
                        reg_taint.insert(dst.clone(), factory_taint.clone());
                    }
                    if collect_findings && Self::is_direct_broken_sink(&callee_low) {
                        let (sev, qr, rem) = factory_kind.metadata(callee_bare);
                        findings.push(LlvmIrFinding {
                            ir_file: ir_file.to_string(),
                            source_file: src_file.clone(),
                            source_line: src_line,
                            function_name: func.name.clone(),
                            sink_api: callee_bare.to_string(),
                            taint_label: factory_kind.label(),
                            severity: sev.to_string(),
                            quantum_risk: qr.to_string(),
                            provenance_chain: factory_taint.trace,
                            remediation: rem,
                        });
                    }
                }

                // 4d. Cross-function return summary or param passthrough
                if let Some(ref dst) = lhs_reg {
                    if let Some(rt) = func_returns.get(&callee) {
                        let mut t = rt.clone();
                        t.trace.push(format!("{}:{} (call {})", src_file, src_line, callee));
                        reg_taint.insert(dst.clone(), t);
                    } else if let Some(pt_idxs) = func_param_passthrough.get(&callee) {
                        for &pidx in pt_idxs {
                            if let Some(arg) = args.get(pidx) {
                                if let Some(sym) = Self::extract_arg_symbol(arg) {
                                    if let Some(mut t) = Self::resolve_operand_taint(&sym, &reg_taint, globals) {
                                        t.trace.push(format!("{}:{} (passthrough {})", src_file, src_line, callee));
                                        reg_taint.insert(dst.clone(), t);
                                        break;
                                    }
                                    if let Some(&caller_p) = reg_param.get(&sym) {
                                        reg_param.insert(dst.clone(), caller_p);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }

                // 4e. Cryptographic Sink Evaluation
                if collect_findings {
                    if let Some(is_keysize_sink) = Self::classify_sink(&callee_low) {
                        for arg in &args {
                            let resolved_taint = Self::extract_arg_symbol(arg)
                                .and_then(|sym| Self::resolve_operand_taint(&sym, &reg_taint, globals))
                                .or_else(|| {
                                    if is_keysize_sink {
                                        Self::extract_arg_int(arg, &reg_int, int_globals)
                                            .and_then(Self::classify_keysize)
                                            .map(|kind| IrTaint {
                                                kind,
                                                trace: vec![format!("{}:{} (LLVM constant arg)", src_file, src_line)],
                                            })
                                    } else {
                                        None
                                    }
                                });

                            if let Some(t) = resolved_taint {
                                if is_keysize_sink == t.kind.is_key_size() {
                                    let mut chain = t.trace.clone();
                                    chain.push(format!("{}:{} [LLVM SINK: {}]", src_file, src_line, callee_bare));
                                    let (sev, qr, rem) = t.kind.metadata(callee_bare);
                                    findings.push(LlvmIrFinding {
                                        ir_file: ir_file.to_string(),
                                        source_file: src_file.clone(),
                                        source_line: src_line,
                                        function_name: func.name.clone(),
                                        sink_api: callee_bare.to_string(),
                                        taint_label: t.kind.label(),
                                        severity: sev.to_string(),
                                        quantum_risk: qr.to_string(),
                                        provenance_chain: chain,
                                        remediation: rem,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        (ret_taint, passthrough_params, findings)
    }

    fn resolve_instr_location(
        ir_file: &str,
        ir_line: u32,
        instr: &str,
        dbg_map: &HashMap<u32, (String, u32)>,
    ) -> (String, u32) {
        if let Some(pos) = instr.find("!dbg !") {
            let rest = &instr[pos + 6..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(dbg_id) = digits.parse::<u32>() {
                if let Some((sf, sl)) = dbg_map.get(&dbg_id) {
                    return (sf.clone(), *sl);
                }
            }
        }
        (ir_file.to_string(), ir_line)
    }

    fn parse_store_operands(op_str: &str) -> Option<(String, String)> {
        let rest = op_str.strip_prefix("store ")?;
        let comma = rest.find(',')?;
        let lhs_part = rest[..comma].trim();
        let rhs_part = rest[comma + 1..].trim();
        let rhs_part = rhs_part.split(',').next().unwrap_or(rhs_part).trim();
        let val_tok = lhs_part.split_whitespace().last()?.to_string();
        let dst_tok = rhs_part.split_whitespace().last()?.to_string();
        Some((val_tok, dst_tok))
    }

    fn parse_call_or_invoke(op_str: &str) -> Option<(String, Vec<String>)> {
        let call_pos = op_str.find("call ").or_else(|| op_str.find("invoke "))?;
        let after = &op_str[call_pos..];
        let at_pos = after.find('@')?;
        let from_at = &after[at_pos..];
        let open_p = from_at.find('(')?;
        let callee = from_at[..open_p].trim().to_string();
        let bytes = from_at.as_bytes();
        let mut depth = 0usize;
        let mut close_p = None;
        for (idx, &b) in bytes.iter().enumerate().skip(open_p) {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close_p = Some(idx);
                    break;
                }
            }
        }
        let cp = close_p?;
        let args_raw = &from_at[open_p + 1..cp];
        let mut args = Vec::new();
        let mut d = 0usize;
        let mut start = 0usize;
        for (idx, ch) in args_raw.char_indices() {
            match ch {
                '(' | '[' | '{' => d += 1,
                ')' | ']' | '}' => d = d.saturating_sub(1),
                ',' if d == 0 => {
                    args.push(args_raw[start..idx].trim().to_string());
                    start = idx + 1;
                }
                _ => {}
            }
        }
        if start < args_raw.len() {
            let tail = args_raw[start..].trim();
            if !tail.is_empty() {
                args.push(tail.to_string());
            }
        }
        Some((callee, args))
    }

    fn extract_value_refs(s: &str) -> Vec<String> {
        let mut refs = Vec::new();
        let bytes = s.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'%' || bytes[i] == b'@' {
                let start = i;
                i += 1;
                if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'"' {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                } else {
                    while i < bytes.len()
                        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.' | b'-' | b'$'))
                    {
                        i += 1;
                    }
                }
                if i > start + 1 {
                    refs.push(s[start..i].to_string());
                }
            } else {
                i += 1;
            }
        }
        refs
    }

    fn extract_arg_symbol(arg: &str) -> Option<String> {
        Self::extract_value_refs(arg).into_iter().next()
    }

    fn extract_direct_int_operand(s: &str) -> Option<u64> {
        for tok in s.split(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '(' | ')')) {
            if !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(v) = tok.parse::<u64>() {
                    if v >= 512 {
                        return Some(v);
                    }
                }
            }
        }
        None
    }

    fn extract_arg_int(arg: &str, reg_int: &HashMap<String, u64>, int_globals: &HashMap<String, u64>) -> Option<u64> {
        if let Some(sym) = Self::extract_arg_symbol(arg) {
            if let Some(&v) = reg_int.get(&sym).or_else(|| int_globals.get(&sym)) {
                return Some(v);
            }
        }
        let last = arg.split_whitespace().last()?;
        last.parse::<u64>().ok()
    }

    fn resolve_operand_taint(
        tok: &str,
        reg_taint: &HashMap<String, IrTaint>,
        globals: &HashMap<String, IrTaint>,
    ) -> Option<IrTaint> {
        reg_taint.get(tok).or_else(|| globals.get(tok)).cloned()
    }

    fn resolve_operand_int(
        tok: &str,
        reg_int: &HashMap<String, u64>,
        int_globals: &HashMap<String, u64>,
    ) -> Option<u64> {
        reg_int
            .get(tok)
            .or_else(|| int_globals.get(tok))
            .copied()
            .or_else(|| tok.parse::<u64>().ok())
    }

    fn classify_algo_str(raw: &str) -> Option<IrTaintKind> {
        let up = raw.trim().to_ascii_uppercase();
        if up.is_empty() || up.len() > 64 {
            return None;
        }
        match up.as_str() {
            "MD5" | "MD4" | "MD2" | "HMACMD5" | "HMAC-MD5" | "MD5WITHRSA" => Some(IrTaintKind::WeakHash("MD5")),
            "SHA1" | "SHA-1" | "SHA_1" | "HMACSHA1" | "HMAC-SHA1" | "SHA1WITHRSA" => Some(IrTaintKind::WeakHash("SHA-1")),
            "RIPEMD160" | "RIPEMD-160" => Some(IrTaintKind::WeakHash("RIPEMD-160")),
            "DES" | "DES-CBC" | "DES-ECB" | "DES/ECB/PKCS5PADDING" | "DES/CBC/PKCS5PADDING" => {
                Some(IrTaintKind::WeakCipher("DES"))
            }
            "3DES" | "DES3" | "DES-EDE3" | "DES-EDE3-CBC" | "TRIPLEDES" | "DESEDE" => {
                Some(IrTaintKind::WeakCipher("3DES"))
            }
            "RC4" | "ARC4" | "ARCFOUR" => Some(IrTaintKind::WeakCipher("RC4")),
            "RC2" | "RC2-CBC" => Some(IrTaintKind::WeakCipher("RC2")),
            "BLOWFISH" | "BF-CBC" => Some(IrTaintKind::WeakCipher("Blowfish")),
            "RSA" | "RSA-2048" | "RSA-1024" => Some(IrTaintKind::QuantumVulnerableAsymmetric("RSA")),
            "DSA" => Some(IrTaintKind::QuantumVulnerableAsymmetric("DSA")),
            "ECDSA" | "EC" | "SECP256R1" | "P-256" => Some(IrTaintKind::QuantumVulnerableAsymmetric("ECDSA")),
            "DH" | "ECDH" => Some(IrTaintKind::QuantumVulnerableAsymmetric("DH/ECDH")),
            _ => None,
        }
    }

    fn classify_keysize(bits: u64) -> Option<IrTaintKind> {
        if matches!(bits, 512 | 768 | 1024 | 1536 | 2048) {
            Some(IrTaintKind::WeakKeySize(bits))
        } else {
            None
        }
    }

    fn classify_direct_callee_factory(low: &str) -> Option<IrTaintKind> {
        if low == "evp_md5" || low == "md5_init" || low == "md5" {
            Some(IrTaintKind::WeakHash("MD5"))
        } else if low == "evp_sha1" || low == "sha1_init" || low == "sha1" {
            Some(IrTaintKind::WeakHash("SHA-1"))
        } else if low.starts_with("evp_des_ede3") {
            Some(IrTaintKind::WeakCipher("3DES"))
        } else if low.starts_with("evp_des_") {
            Some(IrTaintKind::WeakCipher("DES"))
        } else if low.starts_with("evp_rc4") {
            Some(IrTaintKind::WeakCipher("RC4"))
        } else if low.starts_with("evp_bf_") {
            Some(IrTaintKind::WeakCipher("Blowfish"))
        } else {
            None
        }
    }

    fn is_direct_broken_sink(low: &str) -> bool {
        matches!(low, "md5_init" | "md5" | "sha1_init" | "sha1")
    }

    /// Returns `Some(true)` for key-size sinks, `Some(false)` for algorithm sinks.
    fn classify_sink(callee_low: &str) -> Option<bool> {
        if callee_low.contains("rsa_generate_key")
            || callee_low.contains("evp_rsa_gen")
            || callee_low.contains("bcryptgeneratekeypair")
            || (callee_low.contains("rsa") && callee_low.contains("generate"))
        {
            return Some(true);
        }
        if callee_low.contains("evp_get_digestbyname")
            || callee_low.contains("evp_md_fetch")
            || callee_low.contains("evp_get_cipherbyname")
            || callee_low.contains("evp_cipher_fetch")
            || callee_low.contains("evp_digestinit")
            || callee_low.contains("evp_encryptinit")
            || callee_low.contains("evp_decryptinit")
            || callee_low.contains("evp_cipherinit")
            || callee_low.contains("evp_pkey_ctx_new_from_name")
            || callee_low.contains("ssl_ctx_set_cipher_list")
            || callee_low.contains("ssl_ctx_set1_groups_list")
            || callee_low.contains("bcryptopenalgorithmprovider")
            || callee_low.contains("messagedigest") && callee_low.contains("from_name")
        {
            return Some(false);
        }
        None
    }
}

struct IrFunc {
    name: String,
    params: Vec<String>,
    body: Vec<(u32, String)>,
}
