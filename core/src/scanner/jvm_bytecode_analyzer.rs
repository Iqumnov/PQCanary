//! Pure-Rust JVM `.class` / `.jar` / `.war` Bytecode Cryptographic Analyzer (`#![forbid(unsafe_code)]`)
//!
//! Directly parses binary JVM Class Files (JVMS §4: magic `0xCAFEBABE`, full Constant Pool,
//! `ConstantValue` static final fields, `BootstrapMethods` Java 9+ `StringConcatFactory`,
//! `Code` attributes, `LineNumberTable`, and `SourceFile`) and runs a bounded operand-stack
//! and local-variable abstract interpreter over JCA/JCE invocations — resolving `javac` /
//! `kotlinc` / `scalac` generics, overloads, constant-inlined fields, and third-party JARs
//! with zero Java source files or external JVM required.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use crate::scanner::orchestrator::ComprehensiveFinding;
use crate::scanner::patterns::compute_finding_fingerprint;

#[derive(Debug, Clone, PartialEq, Eq)]
enum JvmValue {
    Str(String),
    Int(i64),
    Unknown,
}

#[derive(Debug, Clone)]
enum CpEntry {
    Empty,
    Utf8(String),
    Integer(i32),
    Long(i64),
    Class(u16),
    StringRef(u16),
    MemberRef { class_idx: u16, nat_idx: u16 },
    NameAndType { name_idx: u16, desc_idx: u16 },
    InvokeDynamic { bsm_idx: u16, nat_idx: u16 },
    Other,
}

#[derive(Debug, Clone)]
struct ParsedClass {
    archive_or_path: String,
    class_name: String,
    source_file: String,
    cp: Vec<CpEntry>,
    bsm_concat_recipes: HashMap<u16, String>,
    static_constants: HashMap<String, JvmValue>,
    methods: Vec<ParsedMethod>,
}

#[derive(Debug, Clone)]
struct ParsedMethod {
    name: String,
    descriptor: String,
    code: Vec<u8>,
    line_table: Vec<(u16, u16)>, // (start_pc, line_number)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JvmBytecodeFinding {
    pub artifact_path: String,
    pub class_name: String,
    pub source_file: String,
    pub method_name: String,
    pub line_number: u32,
    pub sink_api: String,
    pub detected_value: String,
    pub severity: String,
    pub quantum_risk: String,
    pub provenance_chain: Vec<String>,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JvmBytecodeAuditReport {
    pub classes_analyzed: usize,
    pub methods_analyzed: usize,
    pub findings: Vec<JvmBytecodeFinding>,
}

pub struct JvmBytecodeAnalyzer;

impl JvmBytecodeAnalyzer {
    /// Analyzes a single raw JVM `.class` binary buffer (WASM & native compatible).
    pub fn analyze_class_bytes(path: &str, bytes: &[u8]) -> Result<JvmBytecodeAuditReport, String> {
        let cls = Self::parse_class(path, bytes)?;
        Ok(Self::analyze_parsed_classes(&[cls]))
    }

    /// Analyzes a `.jar` / `.war` ZIP archive on native targets with strict zip-bomb guards.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn analyze_jar_bytes(archive_path: &str, zip_bytes: &[u8]) -> Result<JvmBytecodeAuditReport, String> {
        use std::io::Read;
        const MAX_CLASSES: usize = 2000;
        const MAX_CLASS_BYTES: u64 = 4 * 1024 * 1024;
        const MAX_TOTAL_DECOMPRESSED: u64 = 50 * 1024 * 1024;

        let cursor = std::io::Cursor::new(zip_bytes);
        let mut archive = zip::ZipArchive::new(cursor).map_err(|e| format!("Invalid JAR/ZIP archive: {}", e))?;
        let mut classes = Vec::new();
        let mut total_bytes = 0u64;

        for idx in 0..archive.len() {
            if classes.len() >= MAX_CLASSES || total_bytes >= MAX_TOTAL_DECOMPRESSED {
                break;
            }
            let Ok(mut entry) = archive.by_index(idx) else { continue };
            let name = entry.name().to_string();
            if !name.ends_with(".class") || entry.is_dir() {
                continue;
            }
            if entry.size() > MAX_CLASS_BYTES || total_bytes.saturating_add(entry.size()) > MAX_TOTAL_DECOMPRESSED {
                continue;
            }
            let mut buf = Vec::with_capacity((entry.size() as usize).min(MAX_CLASS_BYTES as usize));
            let mut limited = (&mut entry).take(MAX_CLASS_BYTES + 1);
            if limited.read_to_end(&mut buf).is_ok() && (buf.len() as u64) <= MAX_CLASS_BYTES {
                total_bytes = total_bytes.saturating_add(buf.len() as u64);
                let label = format!("{}!/{}", archive_path, name);
                if let Ok(parsed) = Self::parse_class(&label, &buf) {
                    classes.push(parsed);
                }
            }
        }
        Ok(Self::analyze_parsed_classes(&classes))
    }

    pub fn to_comprehensive_findings(report: &JvmBytecodeAuditReport) -> Vec<ComprehensiveFinding> {
        report
            .findings
            .iter()
            .map(|f| {
                let rule_id = if f.detected_value.contains("-bit key") {
                    "PQC-JVM-BYTECODE-KEYSIZE-001"
                } else {
                    "PQC-JVM-BYTECODE-001"
                };
                let chain = f.provenance_chain.join(" => ");
                let fp = compute_finding_fingerprint(
                    &f.artifact_path,
                    rule_id,
                    &format!("{}:{}:{}:{}", f.class_name, f.method_name, f.sink_api, f.detected_value),
                );
                ComprehensiveFinding {
                    file_path: f.artifact_path.clone(),
                    vulnerability_class: "JVM Bytecode Cryptographic Vulnerability".to_string(),
                    description: format!(
                        "Compiled JVM bytecode in `{}.{}` ({}:{}): compiler-resolved `{}` flows into `{}` via [{}].",
                        f.class_name, f.method_name, f.source_file, f.line_number, f.detected_value, f.sink_api, chain
                    ),
                    severity: f.severity.clone(),
                    line_number: f.line_number,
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

    // ─── Cross-Class Interprocedural Bytecode Interpretation ────────────────

    fn analyze_parsed_classes(classes: &[ParsedClass]) -> JvmBytecodeAuditReport {
        // 1. Collect static final field constants + cross-method constant return values
        let mut global_fields: HashMap<(String, String), JvmValue> = HashMap::new();
        let mut method_returns: HashMap<(String, String, String), JvmValue> = HashMap::new();
        let mut total_methods = 0usize;

        for cls in classes {
            total_methods += cls.methods.len();
            for (fname, val) in &cls.static_constants {
                global_fields.insert((cls.class_name.clone(), fname.clone()), val.clone());
            }
        }

        // Fixed-point 3 rounds for `<clinit>` static initializers & helper method return values
        for _ in 0..3 {
            let mut changed = false;
            for cls in classes {
                for m in &cls.methods {
                    let (ret_val, new_fields, _) = Self::interpret_method(
                        cls,
                        m,
                        &global_fields,
                        &method_returns,
                        false,
                    );
                    for ((c, f), v) in new_fields {
                        if !matches!(v, JvmValue::Unknown) && !global_fields.contains_key(&(c.clone(), f.clone())) {
                            global_fields.insert((c, f), v);
                            changed = true;
                        }
                    }
                    if !matches!(ret_val, JvmValue::Unknown) {
                        let key = (cls.class_name.clone(), m.name.clone(), m.descriptor.clone());
                        if let std::collections::hash_map::Entry::Vacant(e) = method_returns.entry(key) {
                            e.insert(ret_val);
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // 2. Final pass collecting all JCA/JCE sink findings
        let mut findings = Vec::new();
        let mut seen = HashSet::new();
        for cls in classes {
            for m in &cls.methods {
                let (_, _, m_findings) = Self::interpret_method(
                    cls,
                    m,
                    &global_fields,
                    &method_returns,
                    true,
                );
                for f in m_findings {
                    let key = format!("{}:{}:{}:{}:{}", f.class_name, f.method_name, f.line_number, f.sink_api, f.detected_value);
                    if seen.insert(key) {
                        findings.push(f);
                    }
                }
            }
        }

        findings.sort_by(|a, b| {
            a.artifact_path
                .cmp(&b.artifact_path)
                .then_with(|| a.line_number.cmp(&b.line_number))
                .then_with(|| a.sink_api.cmp(&b.sink_api))
        });

        JvmBytecodeAuditReport {
            classes_analyzed: classes.len(),
            methods_analyzed: total_methods,
            findings,
        }
    }

    #[allow(clippy::type_complexity)]
    fn interpret_method(
        cls: &ParsedClass,
        method: &ParsedMethod,
        global_fields: &HashMap<(String, String), JvmValue>,
        method_returns: &HashMap<(String, String, String), JvmValue>,
        collect_findings: bool,
    ) -> (JvmValue, Vec<((String, String), JvmValue)>, Vec<JvmBytecodeFinding>) {
        let code = &method.code;
        let n = code.len();
        let mut stack: Vec<JvmValue> = Vec::with_capacity(32);
        let mut locals: HashMap<usize, JvmValue> = HashMap::new();
        let mut written_fields: Vec<((String, String), JvmValue)> = Vec::new();
        let mut ret_val = JvmValue::Unknown;
        let mut findings = Vec::new();
        let mut pc = 0usize;
        let mut steps = 0usize;

        while pc < n && steps < 10_000 {
            steps += 1;
            let op_pc = pc;
            let op = code[pc];
            pc += 1;

            match op {
                0x00 => {} // nop
                0x01 => stack.push(JvmValue::Unknown), // aconst_null
                0x02 => stack.push(JvmValue::Int(-1)),
                0x03 => stack.push(JvmValue::Int(0)),
                0x04 => stack.push(JvmValue::Int(1)),
                0x05 => stack.push(JvmValue::Int(2)),
                0x06 => stack.push(JvmValue::Int(3)),
                0x07 => stack.push(JvmValue::Int(4)),
                0x08 => stack.push(JvmValue::Int(5)),
                0x09..=0x0f => stack.push(JvmValue::Unknown), // lconst/fconst/dconst
                0x10 => {
                    // bipush
                    if pc < n {
                        stack.push(JvmValue::Int(code[pc] as i8 as i64));
                        pc += 1;
                    }
                }
                0x11 => {
                    // sipush
                    if pc + 1 < n {
                        let v = i16::from_be_bytes([code[pc], code[pc + 1]]) as i64;
                        stack.push(JvmValue::Int(v));
                        pc += 2;
                    }
                }
                0x12 => {
                    // ldc (u8 index)
                    if pc < n {
                        let idx = code[pc] as u16;
                        pc += 1;
                        stack.push(Self::cp_const_value(&cls.cp, idx));
                    }
                }
                0x13 | 0x14 => {
                    // ldc_w / ldc2_w (u16 index)
                    if pc + 1 < n {
                        let idx = u16::from_be_bytes([code[pc], code[pc + 1]]);
                        pc += 2;
                        stack.push(Self::cp_const_value(&cls.cp, idx));
                    }
                }
                0x15..=0x19 => {
                    // iload/lload/fload/dload/aload
                    if pc < n {
                        let idx = code[pc] as usize;
                        pc += 1;
                        stack.push(locals.get(&idx).cloned().unwrap_or(JvmValue::Unknown));
                    }
                }
                0x1a..=0x1d => {
                    let idx = (op - 0x1a) as usize;
                    stack.push(locals.get(&idx).cloned().unwrap_or(JvmValue::Unknown));
                }
                0x2a..=0x2d => {
                    let idx = (op - 0x2a) as usize;
                    stack.push(locals.get(&idx).cloned().unwrap_or(JvmValue::Unknown));
                }
                0x1e..=0x29 => stack.push(JvmValue::Unknown), // lload_*/fload_*/dload_*
                0x2e..=0x35 => {
                    let _ = stack.pop();
                    let _ = stack.pop();
                    stack.push(JvmValue::Unknown);
                }
                0x36..=0x3a => {
                    // istore..astore
                    if pc < n {
                        let idx = code[pc] as usize;
                        pc += 1;
                        let val = stack.pop().unwrap_or(JvmValue::Unknown);
                        locals.insert(idx, val);
                    }
                }
                0x3b..=0x3e => {
                    let idx = (op - 0x3b) as usize;
                    let val = stack.pop().unwrap_or(JvmValue::Unknown);
                    locals.insert(idx, val);
                }
                0x4b..=0x4e => {
                    let idx = (op - 0x4b) as usize;
                    let val = stack.pop().unwrap_or(JvmValue::Unknown);
                    locals.insert(idx, val);
                }
                0x3f..=0x4a => {
                    let _ = stack.pop();
                }
                0x4f..=0x56 => {
                    let _ = stack.pop();
                    let _ = stack.pop();
                    let _ = stack.pop();
                }
                0x57 => {
                    let _ = stack.pop();
                }
                0x58 => {
                    let _ = stack.pop();
                    let _ = stack.pop();
                }
                0x59 => {
                    // dup
                    if let Some(top) = stack.last().cloned() {
                        stack.push(top);
                    }
                }
                0x5a..=0x5e => {
                    if let Some(top) = stack.last().cloned() {
                        stack.push(top);
                    }
                }
                0x5f => {
                    // swap
                    let len = stack.len();
                    if len >= 2 {
                        stack.swap(len - 1, len - 2);
                    }
                }
                // Integer arithmetic / shift folding (iadd, isub, imul, idiv, ishl, ishr)
                0x60 | 0x64 | 0x68 | 0x6c | 0x78 | 0x7a => {
                    let b = stack.pop().unwrap_or(JvmValue::Unknown);
                    let a = stack.pop().unwrap_or(JvmValue::Unknown);
                    let res = match (a, b) {
                        (JvmValue::Int(x), JvmValue::Int(y)) => match op {
                            0x60 => x.checked_add(y).map(JvmValue::Int).unwrap_or(JvmValue::Unknown),
                            0x64 => x.checked_sub(y).map(JvmValue::Int).unwrap_or(JvmValue::Unknown),
                            0x68 => x.checked_mul(y).map(JvmValue::Int).unwrap_or(JvmValue::Unknown),
                            0x6c if y != 0 => x.checked_div(y).map(JvmValue::Int).unwrap_or(JvmValue::Unknown),
                            0x78 => x.checked_shl((y & 0x1f) as u32).map(JvmValue::Int).unwrap_or(JvmValue::Unknown),
                            0x7a => x.checked_shr((y & 0x1f) as u32).map(JvmValue::Int).unwrap_or(JvmValue::Unknown),
                            _ => JvmValue::Unknown,
                        },
                        _ => JvmValue::Unknown,
                    };
                    stack.push(res);
                }
                0x84 => {
                    // iinc (index u8, const i8)
                    pc = (pc + 2).min(n);
                }
                0x99..=0xa8 => {
                    // Branch opcodes (2-byte offset): skip offset linearly for sound over-approx path scan
                    pc = (pc + 2).min(n);
                }
                0xaa => {
                    // tableswitch: pad to 4-byte boundary + default(4) + low(4) + high(4) + 4*(high-low+1)
                    let pad = (4 - (pc % 4)) % 4;
                    pc = (pc + pad).min(n);
                    if pc + 12 <= n {
                        let low = i32::from_be_bytes([code[pc + 4], code[pc + 5], code[pc + 6], code[pc + 7]]);
                        let high = i32::from_be_bytes([code[pc + 8], code[pc + 9], code[pc + 10], code[pc + 11]]);
                        let count = if high >= low { (high as i64 - low as i64 + 1).min(4096) as usize } else { 0 };
                        pc = pc.saturating_add(12 + count * 4).min(n);
                    } else {
                        break;
                    }
                }
                0xab => {
                    // lookupswitch: pad + default(4) + npairs(4) + 8*npairs
                    let pad = (4 - (pc % 4)) % 4;
                    pc = (pc + pad).min(n);
                    if pc + 8 <= n {
                        let npairs = i32::from_be_bytes([code[pc + 4], code[pc + 5], code[pc + 6], code[pc + 7]]).max(0) as usize;
                        pc = pc.saturating_add(8 + npairs.min(4096) * 8).min(n);
                    } else {
                        break;
                    }
                }
                0xac | 0xb0 => {
                    // ireturn / areturn
                    if let Some(v) = stack.pop() {
                        if !matches!(v, JvmValue::Unknown) {
                            ret_val = v;
                        }
                    }
                }
                0xb2 => {
                    // getstatic (u16 fieldref)
                    if pc + 1 < n {
                        let idx = u16::from_be_bytes([code[pc], code[pc + 1]]);
                        pc += 2;
                        let val = Self::resolve_member_ref(&cls.cp, idx)
                            .and_then(|(owner, name, _)| global_fields.get(&(owner, name)).cloned())
                            .unwrap_or(JvmValue::Unknown);
                        stack.push(val);
                    }
                }
                0xb3 => {
                    // putstatic (u16 fieldref)
                    if pc + 1 < n {
                        let idx = u16::from_be_bytes([code[pc], code[pc + 1]]);
                        pc += 2;
                        let val = stack.pop().unwrap_or(JvmValue::Unknown);
                        if let Some((owner, name, _)) = Self::resolve_member_ref(&cls.cp, idx) {
                            written_fields.push(((owner, name), val));
                        }
                    }
                }
                0xb4 => {
                    // getfield (u16 fieldref)
                    if pc + 1 < n {
                        let idx = u16::from_be_bytes([code[pc], code[pc + 1]]);
                        pc += 2;
                        let _ = stack.pop(); // objectref
                        let val = Self::resolve_member_ref(&cls.cp, idx)
                            .and_then(|(owner, name, _)| global_fields.get(&(owner, name)).cloned())
                            .unwrap_or(JvmValue::Unknown);
                        stack.push(val);
                    }
                }
                0xb5 => {
                    // putfield (u16 fieldref)
                    if pc + 1 < n {
                        let idx = u16::from_be_bytes([code[pc], code[pc + 1]]);
                        pc += 2;
                        let val = stack.pop().unwrap_or(JvmValue::Unknown);
                        let _ = stack.pop(); // objectref
                        if let Some((owner, name, _)) = Self::resolve_member_ref(&cls.cp, idx) {
                            written_fields.push(((owner, name), val));
                        }
                    }
                }
                0xb6..=0xb9 => {
                    // invokevirtual (0xb6), invokespecial (0xb7), invokestatic (0xb8), invokeinterface (0xb9)
                    if pc + 1 < n {
                        let idx = u16::from_be_bytes([code[pc], code[pc + 1]]);
                        pc += if op == 0xb9 { 4 } else { 2 };
                        if let Some((owner, mname, mdesc)) = Self::resolve_member_ref(&cls.cp, idx) {
                            let arg_count = Self::count_descriptor_params(&mdesc);
                            let mut popped_args = Vec::with_capacity(arg_count);
                            for _ in 0..arg_count {
                                popped_args.push(stack.pop().unwrap_or(JvmValue::Unknown));
                            }
                            popped_args.reverse();
                            let receiver = if op != 0xb8 {
                                stack.pop().unwrap_or(JvmValue::Unknown)
                            } else {
                                JvmValue::Unknown
                            };

                            // Inspect JCA/JCE sinks
                            if collect_findings {
                                let line_no = Self::lookup_line(&method.line_table, op_pc as u16);
                                Self::check_jvm_sink(
                                    cls,
                                    method,
                                    line_no,
                                    &owner,
                                    &mname,
                                    &popped_args,
                                    &mut findings,
                                );
                            }

                            // Push return value for non-void methods
                            if !mdesc.ends_with(")V") {
                                let pushed = if owner == "java/lang/String"
                                    && matches!(mname.as_str(), "toLowerCase" | "toUpperCase" | "trim" | "strip" | "toString")
                                {
                                    receiver
                                } else if owner == "java/lang/StringBuilder" && mname == "append" {
                                    match (receiver, popped_args.first()) {
                                        (JvmValue::Str(a), Some(JvmValue::Str(b))) => JvmValue::Str(format!("{}{}", a, b)),
                                        (_, Some(JvmValue::Str(b))) => JvmValue::Str(b.clone()),
                                        (JvmValue::Str(a), _) => JvmValue::Str(a),
                                        _ => JvmValue::Unknown,
                                    }
                                } else if owner == "java/lang/StringBuilder" && mname == "toString" {
                                    receiver
                                } else if let Some(ret) = method_returns.get(&(owner, mname, mdesc)) {
                                    ret.clone()
                                } else {
                                    JvmValue::Unknown
                                };
                                stack.push(pushed);
                            }
                        }
                    }
                }
                0xba => {
                    // invokedynamic (u16 index + 0 + 0) — handles Java 9+ StringConcatFactory!
                    if pc + 3 < n {
                        let idx = u16::from_be_bytes([code[pc], code[pc + 1]]);
                        pc += 4;
                        if let Some(CpEntry::InvokeDynamic { bsm_idx, nat_idx }) = cls.cp.get(idx as usize) {
                            let desc = Self::resolve_nat(&cls.cp, *nat_idx).map(|(_, d)| d).unwrap_or_default();
                            let arg_count = Self::count_descriptor_params(&desc);
                            let mut dyn_args = Vec::with_capacity(arg_count);
                            for _ in 0..arg_count {
                                dyn_args.push(stack.pop().unwrap_or(JvmValue::Unknown));
                            }
                            dyn_args.reverse();
                            let res = if let Some(recipe) = cls.bsm_concat_recipes.get(bsm_idx) {
                                let mut out = String::new();
                                let mut a_idx = 0usize;
                                for ch in recipe.chars() {
                                    if ch == '\u{0001}' {
                                        match dyn_args.get(a_idx) {
                                            Some(JvmValue::Str(s)) => out.push_str(s),
                                            Some(JvmValue::Int(v)) => out.push_str(&v.to_string()),
                                            _ => {}
                                        }
                                        a_idx += 1;
                                    } else {
                                        out.push(ch);
                                    }
                                }
                                JvmValue::Str(out)
                            } else {
                                JvmValue::Unknown
                            };
                            if !desc.ends_with(")V") {
                                stack.push(res);
                            }
                        }
                    }
                }
                0xbb | 0xbd | 0xc0 | 0xc1 => {
                    // new / anewarray / checkcast / instanceof (u16)
                    pc = (pc + 2).min(n);
                    if op == 0xbb {
                        stack.push(JvmValue::Unknown);
                    }
                }
                0xbc => {
                    // newarray (u8)
                    pc = (pc + 1).min(n);
                }
                0xc4 => {
                    // wide
                    if pc < n {
                        let sub = code[pc];
                        pc = (pc + if sub == 0x84 { 5 } else { 3 }).min(n);
                    }
                }
                0xc5 => {
                    // multianewarray (u16 + u8)
                    pc = (pc + 3).min(n);
                }
                0xc6 | 0xc7 => {
                    // ifnull / ifnonnull (2 bytes)
                    let _ = stack.pop();
                    pc = (pc + 2).min(n);
                }
                0xc8 | 0xc9 => {
                    // goto_w / jsr_w (4 bytes)
                    pc = (pc + 4).min(n);
                }
                _ => {}
            }
        }

        (ret_val, written_fields, findings)
    }

    fn check_jvm_sink(
        cls: &ParsedClass,
        method: &ParsedMethod,
        line_number: u32,
        owner: &str,
        mname: &str,
        args: &[JvmValue],
        findings: &mut Vec<JvmBytecodeFinding>,
    ) {
        let is_jca_get_instance = mname == "getInstance"
            && matches!(
                owner,
                "java/security/MessageDigest"
                    | "javax/crypto/Cipher"
                    | "java/security/Signature"
                    | "java/security/KeyPairGenerator"
                    | "javax/crypto/KeyGenerator"
                    | "javax/crypto/Mac"
                    | "javax/crypto/SecretKeyFactory"
                    | "javax/net/ssl/SSLContext"
                    | "java/security/KeyAgreement"
            );

        let is_kpg_init = owner == "java/security/KeyPairGenerator" && mname == "initialize";

        if is_jca_get_instance {
            if let Some(JvmValue::Str(alg)) = args.first() {
                if let Some((label, sev, qr, rem)) = Self::classify_jca_algorithm(alg, owner) {
                    let api = format!("{}.{}", owner.replace('/', "."), mname);
                    findings.push(JvmBytecodeFinding {
                        artifact_path: cls.archive_or_path.clone(),
                        class_name: cls.class_name.replace('/', "."),
                        source_file: cls.source_file.clone(),
                        method_name: method.name.clone(),
                        line_number,
                        sink_api: api.clone(),
                        detected_value: label.clone(),
                        severity: sev.to_string(),
                        quantum_risk: qr.to_string(),
                        provenance_chain: vec![
                            format!("{}:{} (JVM constant pool/stack \"{}\")", cls.source_file, line_number, alg),
                            format!("{}:{} [JVM BYTECODE SINK: {}]", cls.source_file, line_number, api),
                        ],
                        remediation: rem,
                    });
                }
            }
        } else if is_kpg_init {
            if let Some(JvmValue::Int(bits)) = args.first() {
                if matches!(*bits, 512 | 768 | 1024 | 1536 | 2048) {
                    let sev = if *bits < 2048 { "CRITICAL" } else { "HIGH" };
                    let api = "java.security.KeyPairGenerator.initialize".to_string();
                    findings.push(JvmBytecodeFinding {
                        artifact_path: cls.archive_or_path.clone(),
                        class_name: cls.class_name.replace('/', "."),
                        source_file: cls.source_file.clone(),
                        method_name: method.name.clone(),
                        line_number,
                        sink_api: api.clone(),
                        detected_value: format!("{}-bit key", bits),
                        severity: sev.to_string(),
                        quantum_risk: "VULNERABLE".to_string(),
                        provenance_chain: vec![
                            format!("{}:{} (JVM integer operand {})", cls.source_file, line_number, bits),
                            format!("{}:{} [JVM BYTECODE SINK: {}]", cls.source_file, line_number, api),
                        ],
                        remediation: format!(
                            "Compiled JVM bytecode initializes KeyPairGenerator with {}-bit key. Upgrade to >= 3072-bit RSA temporarily and migrate to ML-KEM / ML-DSA.",
                            bits
                        ),
                    });
                }
            }
        }
    }

    fn classify_jca_algorithm(raw: &str, owner: &str) -> Option<(String, &'static str, &'static str, String)> {
        let up = raw.trim().to_ascii_uppercase();
        let base = up.split('/').next().unwrap_or(&up);
        if matches!(base, "MD5" | "MD4" | "MD2") || up.contains("MD5WITH") || up == "HMACMD5" {
            return Some((
                "MD5".to_string(),
                "CRITICAL",
                "BROKEN",
                format!("Replace broken MD5 in `{}` with SHA-256 / SHA-384 / SHA3-256.", owner.replace('/', ".")),
            ));
        }
        if matches!(base, "SHA-1" | "SHA1" | "SHA") || up.contains("SHA1WITH") || up == "HMACSHA1" {
            return Some((
                "SHA-1".to_string(),
                "CRITICAL",
                "BROKEN",
                format!("Replace deprecated SHA-1 in `{}` with SHA-256 or SHA-384.", owner.replace('/', ".")),
            ));
        }
        if base == "DES" || base == "DESEDE" || base == "RC4" || base == "ARCFOUR" || base == "RC2" || base == "BLOWFISH" {
            return Some((
                base.to_string(),
                "CRITICAL",
                "BROKEN",
                format!("Replace broken symmetric cipher `{}` with `AES/GCM/NoPadding` (256-bit) or `ChaCha20-Poly1305`.", raw),
            ));
        }
        if up.contains("/ECB/") {
            return Some((
                format!("{} (ECB)", base),
                "HIGH",
                "VULNERABLE",
                format!("Replace insecure ECB mode `{}` with authenticated `AES/GCM/NoPadding`.", raw),
            ));
        }
        if matches!(up.as_str(), "SSLV3" | "TLSV1" | "TLSV1.0" | "TLSV1.1" | "SSL") {
            return Some((
                raw.to_string(),
                "CRITICAL",
                "BROKEN",
                "Upgrade SSLContext protocol to `TLSv1.3` with hybrid PQC named groups (X25519MLKEM768).".to_string(),
            ));
        }
        if matches!(base, "RSA" | "DSA" | "EC" | "ECDSA" | "DH" | "DIFFIEHELLMAN" | "ECDH")
            || up.ends_with("WITHRSA")
            || up.ends_with("WITHECDSA")
            || up.ends_with("WITHDSA")
        {
            return Some((
                raw.to_string(),
                "HIGH",
                "VULNERABLE",
                format!("Quantum-vulnerable `{}` in compiled JVM bytecode. Plan migration to NIST FIPS 203/204/205 (ML-KEM / ML-DSA / SLH-DSA).", raw),
            ));
        }
        None
    }

    // ─── JVMS §4 Binary Class File Parser ───────────────────────────────────

    fn parse_class(path: &str, bytes: &[u8]) -> Result<ParsedClass, String> {
        let mut r = ByteReader::new(bytes);
        let magic = r.u32()?;
        if magic != 0xCAFE_BABE {
            return Err("Not a valid JVM classfile (missing 0xCAFEBABE magic)".to_string());
        }
        let _minor = r.u16()?;
        let _major = r.u16()?;
        let cp_count = r.u16()? as usize;
        if cp_count == 0 || cp_count > 65535 {
            return Err("Invalid JVM constant pool count".to_string());
        }
        let mut cp = vec![CpEntry::Empty; cp_count];
        let mut idx = 1usize;
        while idx < cp_count {
            let tag = r.u8()?;
            match tag {
                1 => {
                    let len = r.u16()? as usize;
                    let raw = r.slice(len)?;
                    cp[idx] = CpEntry::Utf8(String::from_utf8_lossy(raw).into_owned());
                }
                3 => cp[idx] = CpEntry::Integer(r.u32()? as i32),
                4 => {
                    let _ = r.u32()?;
                    cp[idx] = CpEntry::Other;
                }
                5 => {
                    let hi = r.u32()? as u64;
                    let lo = r.u32()? as u64;
                    cp[idx] = CpEntry::Long(((hi << 32) | lo) as i64);
                    idx += 1; // 8-byte constants occupy 2 CP slots (JVMS §4.4.5)
                }
                6 => {
                    let _ = r.u32()?;
                    let _ = r.u32()?;
                    cp[idx] = CpEntry::Other;
                    idx += 1;
                }
                7 => cp[idx] = CpEntry::Class(r.u16()?),
                8 => cp[idx] = CpEntry::StringRef(r.u16()?),
                9..=11 => {
                    let class_idx = r.u16()?;
                    let nat_idx = r.u16()?;
                    cp[idx] = CpEntry::MemberRef { class_idx, nat_idx };
                }
                12 => {
                    let name_idx = r.u16()?;
                    let desc_idx = r.u16()?;
                    cp[idx] = CpEntry::NameAndType { name_idx, desc_idx };
                }
                15 => {
                    let _ref_kind = r.u8()?;
                    let _ref_idx = r.u16()?;
                    cp[idx] = CpEntry::Other;
                }
                16 | 19 | 20 => {
                    let _ = r.u16()?;
                    cp[idx] = CpEntry::Other;
                }
                17 | 18 => {
                    let bsm_idx = r.u16()?;
                    let nat_idx = r.u16()?;
                    cp[idx] = CpEntry::InvokeDynamic { bsm_idx, nat_idx };
                }
                other => return Err(format!("Unsupported JVM constant pool tag {}", other)),
            }
            idx += 1;
        }

        let _access_flags = r.u16()?;
        let this_class_idx = r.u16()?;
        let _super_class_idx = r.u16()?;
        let class_name = Self::resolve_class_name(&cp, this_class_idx).unwrap_or_else(|| "UnknownClass".to_string());

        let iface_count = r.u16()? as usize;
        for _ in 0..iface_count {
            let _ = r.u16()?;
        }

        // Fields (`ConstantValue` attribute extracts javac compile-time `static final` constants)
        let mut static_constants = HashMap::new();
        let field_count = r.u16()? as usize;
        for _ in 0..field_count {
            let _f_flags = r.u16()?;
            let name_idx = r.u16()?;
            let _desc_idx = r.u16()?;
            let fname = Self::resolve_utf8(&cp, name_idx).unwrap_or_default();
            let attr_count = r.u16()? as usize;
            for _ in 0..attr_count {
                let aname = Self::resolve_utf8(&cp, r.u16()?).unwrap_or_default();
                let alen = r.u32()? as usize;
                let adata = r.slice(alen)?;
                if aname == "ConstantValue" && adata.len() == 2 {
                    let cv_idx = u16::from_be_bytes([adata[0], adata[1]]);
                    let val = Self::cp_const_value(&cp, cv_idx);
                    if !matches!(val, JvmValue::Unknown) {
                        static_constants.insert(fname.clone(), val);
                    }
                }
            }
        }

        // Methods (`Code` attribute + `LineNumberTable`)
        let mut methods = Vec::new();
        let method_count = r.u16()? as usize;
        for _ in 0..method_count {
            let _m_flags = r.u16()?;
            let name_idx = r.u16()?;
            let desc_idx = r.u16()?;
            let mname = Self::resolve_utf8(&cp, name_idx).unwrap_or_default();
            let mdesc = Self::resolve_utf8(&cp, desc_idx).unwrap_or_default();
            let attr_count = r.u16()? as usize;
            let mut code_bytes = Vec::new();
            let mut line_table = Vec::new();
            for _ in 0..attr_count {
                let aname = Self::resolve_utf8(&cp, r.u16()?).unwrap_or_default();
                let alen = r.u32()? as usize;
                let adata = r.slice(alen)?;
                if aname == "Code" && adata.len() >= 12 {
                    let mut cr = ByteReader::new(adata);
                    let _max_stack = cr.u16()?;
                    let _max_locals = cr.u16()?;
                    let clen = cr.u32()? as usize;
                    code_bytes = cr.slice(clen)?.to_vec();
                    let ex_len = cr.u16()? as usize;
                    let _ = cr.slice(ex_len.saturating_mul(8))?;
                    let sub_attrs = cr.u16()? as usize;
                    for _ in 0..sub_attrs {
                        let sname = Self::resolve_utf8(&cp, cr.u16()?).unwrap_or_default();
                        let slen = cr.u32()? as usize;
                        let sdata = cr.slice(slen)?;
                        if sname == "LineNumberTable" && sdata.len() >= 2 {
                            let mut lr = ByteReader::new(sdata);
                            let lcount = lr.u16()? as usize;
                            for _ in 0..lcount {
                                if let (Ok(spc), Ok(lno)) = (lr.u16(), lr.u16()) {
                                    line_table.push((spc, lno));
                                }
                            }
                        }
                    }
                }
            }
            if !code_bytes.is_empty() {
                methods.push(ParsedMethod {
                    name: mname,
                    descriptor: mdesc,
                    code: code_bytes,
                    line_table,
                });
            }
        }

        // Class attributes (`SourceFile` & `BootstrapMethods` for Java 9+ StringConcatFactory)
        let mut source_file = format!("{}.java", class_name.rsplit('/').next().unwrap_or(&class_name));
        let mut bsm_concat_recipes = HashMap::new();
        let cls_attr_count = r.u16()? as usize;
        for _ in 0..cls_attr_count {
            let aname = Self::resolve_utf8(&cp, r.u16()?).unwrap_or_default();
            let alen = r.u32()? as usize;
            let adata = r.slice(alen)?;
            if aname == "SourceFile" && adata.len() == 2 {
                let sf_idx = u16::from_be_bytes([adata[0], adata[1]]);
                if let Some(sf) = Self::resolve_utf8(&cp, sf_idx) {
                    source_file = sf;
                }
            } else if aname == "BootstrapMethods" && adata.len() >= 2 {
                let mut br = ByteReader::new(adata);
                if let Ok(num_bsm) = br.u16() {
                    for b_idx in 0..num_bsm {
                        let Ok(_ref_idx) = br.u16() else { break };
                        let Ok(num_args) = br.u16() else { break };
                        for arg_i in 0..num_args {
                            let Ok(arg_cp_idx) = br.u16() else { break };
                            if arg_i == 0 {
                                if let JvmValue::Str(recipe) = Self::cp_const_value(&cp, arg_cp_idx) {
                                    bsm_concat_recipes.insert(b_idx, recipe);
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(ParsedClass {
            archive_or_path: path.to_string(),
            class_name,
            source_file,
            cp,
            bsm_concat_recipes,
            static_constants,
            methods,
        })
    }

    fn resolve_utf8(cp: &[CpEntry], idx: u16) -> Option<String> {
        match cp.get(idx as usize) {
            Some(CpEntry::Utf8(s)) => Some(s.clone()),
            _ => None,
        }
    }

    fn resolve_class_name(cp: &[CpEntry], idx: u16) -> Option<String> {
        match cp.get(idx as usize) {
            Some(CpEntry::Class(name_idx)) => Self::resolve_utf8(cp, *name_idx),
            _ => None,
        }
    }

    fn resolve_nat(cp: &[CpEntry], idx: u16) -> Option<(String, String)> {
        match cp.get(idx as usize) {
            Some(CpEntry::NameAndType { name_idx, desc_idx }) => {
                Some((Self::resolve_utf8(cp, *name_idx)?, Self::resolve_utf8(cp, *desc_idx)?))
            }
            _ => None,
        }
    }

    fn resolve_member_ref(cp: &[CpEntry], idx: u16) -> Option<(String, String, String)> {
        match cp.get(idx as usize) {
            Some(CpEntry::MemberRef { class_idx, nat_idx }) => {
                let owner = Self::resolve_class_name(cp, *class_idx)?;
                let (name, desc) = Self::resolve_nat(cp, *nat_idx)?;
                Some((owner, name, desc))
            }
            _ => None,
        }
    }

    fn cp_const_value(cp: &[CpEntry], idx: u16) -> JvmValue {
        match cp.get(idx as usize) {
            Some(CpEntry::StringRef(u_idx)) => Self::resolve_utf8(cp, *u_idx)
                .map(JvmValue::Str)
                .unwrap_or(JvmValue::Unknown),
            Some(CpEntry::Utf8(s)) => JvmValue::Str(s.clone()),
            Some(CpEntry::Integer(v)) => JvmValue::Int(*v as i64),
            Some(CpEntry::Long(v)) => JvmValue::Int(*v),
            _ => JvmValue::Unknown,
        }
    }

    fn count_descriptor_params(desc: &str) -> usize {
        let Some(open) = desc.find('(') else { return 0 };
        let Some(close) = desc.find(')') else { return 0 };
        let bytes = &desc.as_bytes()[open + 1..close];
        let mut count = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'[' => i += 1,
                b'L' => {
                    count += 1;
                    while i < bytes.len() && bytes[i] != b';' {
                        i += 1;
                    }
                    i += 1;
                }
                _ => {
                    count += 1;
                    i += 1;
                }
            }
        }
        count
    }

    fn lookup_line(table: &[(u16, u16)], pc: u16) -> u32 {
        let mut best = 1u32;
        for &(start_pc, line) in table {
            if start_pc <= pc {
                best = line as u32;
            }
        }
        best
    }
}

struct ByteReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn slice(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(len).ok_or_else(|| "JVM bytecode length overflow".to_string())?;
        if end > self.data.len() {
            return Err("Unexpected EOF parsing JVM classfile".to_string());
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.slice(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        let s = self.slice(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let s = self.slice(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
}
