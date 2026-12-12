//! Multi-Language Interprocedural Cross-File Dataflow & Taint Analysis Engine
//!
//! Performs lexical + balanced-scope structural analysis across all 8 core languages
//! (Rust, TypeScript, JavaScript, Python, Go, Java, C, C++) to track cryptographic
//! algorithm identifiers and asymmetric key sizes across:
//!   1. Multi-hop local variable aliases (fixed-point intra-procedural closure)
//!   2. Cross-file global/module constants & configuration bindings
//!   3. Cross-file function return-value propagation (`getAlgo() -> "DES"`)
//!   4. Cross-file multi-hop interprocedural parameter passing (`fileA -> fileB -> fileC -> sink`)
//!   5. Guard/sanitizer sensitivity (ignores rejection checks like `if alg == "MD5" { return Err(...) }`)
//!
//! 100% `#![forbid(unsafe_code)]`, zero external parser dependencies, works identically
//! on native Linux/macOS/Windows and `wasm32-unknown-unknown`.

use std::collections::{HashMap, HashSet, VecDeque};
use serde::{Deserialize, Serialize};
use crate::scanner::orchestrator::ComprehensiveFinding;
use crate::scanner::patterns::compute_finding_fingerprint;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceLang {
    Rust,
    TypeScript,
    JavaScript,
    Python,
    Go,
    Java,
    C,
    Cpp,
}

impl SourceLang {
    pub fn from_path(path: &str) -> Option<Self> {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".rs") {
            Some(Self::Rust)
        } else if lower.ends_with(".ts") || lower.ends_with(".tsx") || lower.ends_with(".mts") {
            Some(Self::TypeScript)
        } else if lower.ends_with(".js") || lower.ends_with(".jsx") || lower.ends_with(".mjs") || lower.ends_with(".cjs") {
            Some(Self::JavaScript)
        } else if lower.ends_with(".py") {
            Some(Self::Python)
        } else if lower.ends_with(".go") {
            Some(Self::Go)
        } else if lower.ends_with(".java") {
            Some(Self::Java)
        } else if lower.ends_with(".c") || lower.ends_with(".h") {
            Some(Self::C)
        } else if lower.ends_with(".cpp") || lower.ends_with(".cc") || lower.ends_with(".cxx") || lower.ends_with(".hpp") || lower.ends_with(".hh") {
            Some(Self::Cpp)
        } else {
            None
        }
    }

    pub fn is_python(self) -> bool {
        matches!(self, Self::Python)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::TypeScript => "TypeScript",
            Self::JavaScript => "JavaScript",
            Self::Python => "Python",
            Self::Go => "Go",
            Self::Java => "Java",
            Self::C => "C",
            Self::Cpp => "C++",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokKind {
    Ident(String),
    StrLit(String),
    IntLit(u64),
    Punct(char),
    Op(String), // ==, !=, <=, >=, :=, =>, ::, ->, &&, ||
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokKind,
    line: u32,
    indent: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaintKind {
    WeakAlgorithm {
        normalized: String,
        severity: String,
        quantum_risk: String,
        remediation: String,
    },
    WeakKeyBits {
        bits: u64,
        severity: String,
    },
}

impl TaintKind {
    fn label(&self) -> String {
        match self {
            Self::WeakAlgorithm { normalized, .. } => format!("\"{}\"", normalized),
            Self::WeakKeyBits { bits, .. } => format!("{}-bit key", bits),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SinkKind {
    AlgorithmSink,
    KeySizeSink,
}

#[derive(Debug, Clone)]
struct TaintOrigin {
    kind: TaintKind,
    trace: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum TemplateArg {
    Type(String),
    Int(u64),
}

impl TemplateArg {
    fn display(&self) -> String {
        match self {
            Self::Type(t) => t.clone(),
            Self::Int(v) => v.to_string(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct TypeHierarchy {
    /// child -> direct parent classes / interfaces / traits
    parents: HashMap<String, Vec<String>>,
    /// parent -> direct subclasses / implementers
    subtypes: HashMap<String, Vec<String>>,
    /// All discovered user-defined class / struct / interface / trait names
    known_types: HashSet<String>,
    /// Go interface name -> required method names (for implicit structural satisfaction)
    go_interfaces: HashMap<String, Vec<String>>,
    /// Template/generic type parameter lists: `ClassName -> ["T", "Policy", ...]`
    type_template_params: HashMap<String, Vec<String>>,
    /// Generic inheritance clauses: `(DerivedClass, BaseTemplate, [TemplateArg...])`
    generic_bases: Vec<(String, String, Vec<TemplateArg>)>,
    /// Declared class/struct field types: `(OwnerClass, field_name) -> DeclaredTypeName`
    class_field_types: HashMap<(String, String), String>,
    /// Constructor parameter-to-field injection bindings: `(OwnerClass, param_idx) -> field_name`
    ctor_field_params: HashMap<(String, usize), String>,
    /// Observed concrete types injected into class fields across constructor calls: `(OwnerClass, field_name) -> [ConcreteType...]`
    ctor_injected_field_types: HashMap<(String, String), Vec<String>>,
    /// Class-scoped field taints (e.g. `this.alg = "MD5"` inside class `C`)
    class_field_taints: HashMap<(String, String), TaintOrigin>,
    /// Param-to-return passthrough summaries: `func_name -> [param_indices flowing to return]`
    param_return_passthrough: HashMap<String, Vec<usize>>,
    /// Class-qualified param-to-return passthrough: `(OwnerClass, method_name) -> [param_indices]`
    qualified_param_return_passthrough: HashMap<(String, String), Vec<usize>>,
}

impl TypeHierarchy {
    fn register_type(&mut self, ty: &str) {
        if !ty.is_empty() {
            self.known_types.insert(ty.to_string());
        }
    }

    fn add_edge(&mut self, child: &str, parent: &str) {
        if child.is_empty() || parent.is_empty() || child == parent {
            return;
        }
        self.register_type(child);
        self.register_type(parent);
        let p_list = self.parents.entry(child.to_string()).or_default();
        if !p_list.iter().any(|x| x == parent) {
            p_list.push(parent.to_string());
        }
        let s_list = self.subtypes.entry(parent.to_string()).or_default();
        if !s_list.iter().any(|x| x == child) {
            s_list.push(child.to_string());
        }
    }

    /// Links Go structs to Go interfaces via structural method-set satisfaction.
    fn resolve_go_structural_interfaces(&mut self, funcs: &[FuncDef]) {
        if self.go_interfaces.is_empty() {
            return;
        }
        let mut struct_methods: HashMap<String, HashSet<String>> = HashMap::new();
        for f in funcs {
            if matches!(f.lang, SourceLang::Go) {
                if let Some(ref owner) = f.enclosing_type {
                    struct_methods.entry(owner.clone()).or_default().insert(f.name.clone());
                }
            }
        }
        let ifaces: Vec<(String, Vec<String>)> = self
            .go_interfaces
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (iface, req_methods) in ifaces {
            if req_methods.is_empty() {
                continue;
            }
            for (st, methods) in &struct_methods {
                if st != &iface && req_methods.iter().all(|m| methods.contains(m)) {
                    self.add_edge(st, &iface);
                }
            }
        }
    }

    /// Returns `[ty, ...all transitive superclasses/interfaces]` in BFS order.
    fn ancestors(&self, ty: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut q = VecDeque::new();
        q.push_back(ty.to_string());
        seen.insert(ty.to_string());
        while let Some(cur) = q.pop_front() {
            out.push(cur.clone());
            if let Some(ps) = self.parents.get(&cur) {
                for p in ps {
                    if seen.insert(p.clone()) {
                        q.push_back(p.clone());
                    }
                }
            }
        }
        out
    }

    /// Returns `[ty, ...all transitive subclasses/implementers]` in BFS order (CHA virtual dispatch).
    fn descendants(&self, ty: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut q = VecDeque::new();
        q.push_back(ty.to_string());
        seen.insert(ty.to_string());
        while let Some(cur) = q.pop_front() {
            out.push(cur.clone());
            if let Some(subs) = self.subtypes.get(&cur) {
                for s in subs {
                    if seen.insert(s.clone()) {
                        q.push_back(s.clone());
                    }
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
struct FuncDef {
    name: String,        // bare function/method name (or specialized `name<Arg>`)
    enclosing_type: Option<String>,
    file: String,
    lang: SourceLang,
    params: Vec<String>,
    param_types: Vec<Option<String>>,
    template_params: Vec<String>,
    body: Vec<Token>,
}

#[derive(Debug, Clone)]
struct ParamSideEffect {
    param_idx: usize,
    /// `None` = direct pointer dereference write (`*param = taint`);
    /// `Some(field)` = field or container write (`param.field = taint` / `param->field = taint` / `param.put(k, taint)`).
    field: Option<String>,
    origin: TaintOrigin,
}

#[derive(Debug, Clone, Default)]
struct AliasEnv {
    /// Andersen points-to graph: `var -> { target_var_or_heap_id, ... }` (capped at 32 targets/var)
    points_to: HashMap<String, Vec<String>>,
    /// Field/container taint store: `(heap_or_var_loc, field_or_key) -> TaintOrigin`
    heap_fields: HashMap<(String, String), TaintOrigin>,
    /// Field concrete runtime types: `(heap_or_var_loc, field) -> (TypeName, is_concrete)`
    heap_field_types: HashMap<(String, String), (String, bool)>,
    /// Counter for fresh allocation IDs in this function
    next_alloc_id: usize,
    /// Count of points-to / alias edges recorded
    aliases_resolved: usize,
}

impl AliasEnv {
    fn alloc_object(&mut self, prefix: &str) -> String {
        self.next_alloc_id += 1;
        format!("{}#{}", prefix, self.next_alloc_id)
    }

    fn set_singleton(&mut self, var: &str, loc: String) {
        self.points_to.insert(var.to_string(), vec![loc]);
        self.aliases_resolved += 1;
    }

    fn add_points_to(&mut self, var: &str, target: &str) {
        if var == target {
            return;
        }
        let entry = self.points_to.entry(var.to_string()).or_default();
        if entry.len() < 32 && !entry.iter().any(|t| t == target) {
            entry.push(target.to_string());
            self.aliases_resolved += 1;
        }
    }

    /// Andersen inclusion constraint: `pts(lhs) ⊇ pts(rhs)`.
    fn copy_points_to(&mut self, lhs: &str, rhs: &str) {
        if lhs == rhs {
            return;
        }
        let targets = if let Some(existing) = self.points_to.get(rhs).cloned() {
            existing
        } else {
            // Ensure `rhs` has a canonical object/location anchor so `alias = cfg; alias.alg = "MD5"` links back to `cfg`
            let loc = self.alloc_object(rhs);
            self.points_to.insert(rhs.to_string(), vec![loc.clone()]);
            vec![loc]
        };
        let entry = self.points_to.entry(lhs.to_string()).or_default();
        for t in targets {
            if entry.len() < 32 && !entry.iter().any(|e| e == &t) {
                entry.push(t);
                self.aliases_resolved += 1;
            }
        }
    }

    /// Ensure `var` has at least one heap/object location and return all locations it may point to.
    fn ensure_locations(&mut self, var: &str) -> Vec<String> {
        if let Some(locs) = self.points_to.get(var) {
            if !locs.is_empty() {
                return locs.clone();
            }
        }
        let loc = self.alloc_object(var);
        self.points_to.insert(var.to_string(), vec![loc.clone()]);
        vec![loc]
    }

    fn locations_for(&self, var: &str) -> Vec<String> {
        self.points_to.get(var).cloned().unwrap_or_default()
    }

    /// Follow `depth` levels of pointer dereference (`*p` = 1, `**pp` = 2) with cycle protection.
    /// Returns empty if the chain breaks before completing `depth` hops or hits a synthetic heap anchor (`#`).
    fn resolve_deref_targets(&self, var: &str, depth: usize) -> Vec<String> {
        if depth == 0 {
            return vec![var.to_string()];
        }
        let mut current = vec![var.to_string()];
        let mut visited = HashSet::new();
        visited.insert(var.to_string());
        for _ in 0..depth.min(8) {
            let mut next = Vec::new();
            for v in &current {
                if let Some(pts) = self.points_to.get(v) {
                    for t in pts {
                        if t.contains('#') {
                            continue;
                        }
                        if next.len() < 32 && visited.insert(t.clone()) {
                            next.push(t.clone());
                        }
                    }
                }
            }
            if next.is_empty() {
                return Vec::new();
            }
            current = next;
        }
        current
    }

    fn write_field(&mut self, obj_var: &str, field: &str, origin: TaintOrigin) {
        let locs = self.ensure_locations(obj_var);
        for loc in locs {
            self.heap_fields.insert((loc, field.to_string()), origin.clone());
        }
        self.aliases_resolved += 1;
    }

    fn clear_field_if_singleton(&mut self, obj_var: &str, field: &str) {
        let locs = self.locations_for(obj_var);
        if locs.len() == 1 {
            self.heap_fields.remove(&(locs[0].clone(), field.to_string()));
        }
    }

    fn lookup_field(&self, obj_var: &str, field: &str) -> Option<TaintOrigin> {
        if let Some(locs) = self.points_to.get(obj_var) {
            for loc in locs {
                if let Some(t) = self.heap_fields.get(&(loc.clone(), field.to_string())) {
                    return Some(t.clone());
                }
                // Wildcard container fallback (e.g. `vec.push("MD5"); vec[0]`)
                if field.starts_with('[') {
                    if let Some(t) = self.heap_fields.get(&(loc.clone(), "[*]".to_string())) {
                        return Some(t.clone());
                    }
                }
            }
        }
        None
    }

    fn set_field_type(&mut self, obj_var: &str, field: &str, ty: String, is_concrete: bool) {
        let locs = self.ensure_locations(obj_var);
        for loc in locs {
            self.heap_field_types.insert((loc, field.to_string()), (ty.clone(), is_concrete));
        }
    }

    fn lookup_field_type(&self, obj_var: &str, field: &str) -> Option<(String, bool)> {
        if let Some(locs) = self.points_to.get(obj_var) {
            for loc in locs {
                if let Some(ty) = self.heap_field_types.get(&(loc.clone(), field.to_string())) {
                    return Some(ty.clone());
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
enum LhsTarget {
    Var(String),
    Deref(String, usize),
    Field(String, String),
    Index(String, String),
}

#[derive(Debug, Clone)]
struct DirectSink {
    param_idx: usize,
    sink_name: String,
    sink_kind: SinkKind,
    file: String,
    line: u32,
    active_guards: Vec<Option<String>>,
}

#[derive(Debug, Clone)]
struct ParamEdge {
    from_param: usize,
    to_func_name: String,
    receiver_type: Option<(String, bool)>, // (TypeName, is_concrete)
    to_param: usize,
    call_arg_count: usize,
    caller_lang: SourceLang,
    call_file: String,
    call_line: u32,
    active_guards: Vec<Option<String>>,
}

#[derive(Debug, Clone)]
struct SeedCall {
    callee_name: String,
    receiver_type: Option<(String, bool)>,
    param_idx: usize,
    call_arg_count: usize,
    caller_lang: SourceLang,
    origin: TaintOrigin,
    call_file: String,
    call_line: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataflowFinding {
    pub sink_file: String,
    pub sink_line: u32,
    pub sink_api: String,
    pub language: String,
    pub taint_label: String,
    pub severity: String,
    pub quantum_risk: String,
    pub hops: usize,
    pub provenance_chain: Vec<String>,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataflowAuditReport {
    pub files_analyzed: usize,
    pub functions_indexed: usize,
    pub global_tainted_bindings: usize,
    pub call_graph_edges: usize,
    #[serde(default)]
    pub types_indexed: usize,
    #[serde(default)]
    pub virtual_dispatch_edges: usize,
    #[serde(default)]
    pub templates_instantiated: usize,
    #[serde(default)]
    pub points_to_aliases_resolved: usize,
    pub findings: Vec<DataflowFinding>,
}

pub struct InterproceduralDataflowEngine;

impl InterproceduralDataflowEngine {
    /// Analyze an in-memory set of `(file_path, source_code)` pairs across all 8 supported languages.
    pub fn analyze_files(files: &[(String, String)]) -> DataflowAuditReport {
        let c_macros = Self::collect_c_cpp_macros(files);
        let mut parsed_files: Vec<(String, SourceLang, Vec<Token>)> = Vec::new();
        for (path, src) in files {
            if let Some(lang) = SourceLang::from_path(path) {
                let effective_src = if matches!(lang, SourceLang::C | SourceLang::Cpp) && !c_macros.is_empty() {
                    Self::expand_c_cpp_macros(src, &c_macros)
                } else {
                    src.clone()
                };
                let tokens = Self::tokenize(&effective_src, lang);
                parsed_files.push((path.clone(), lang, tokens));
            }
        }

        // 1. Extract all class/interface/trait hierarchies, function definitions, and global/module bindings
        let mut hierarchy = TypeHierarchy::default();
        let mut funcs: Vec<FuncDef> = Vec::new();
        let mut global_taints: HashMap<String, TaintOrigin> = HashMap::new();
        let mut global_aliases: Vec<(String, String, String, u32)> = Vec::new(); // (lhs, rhs_ident, file, line)

        let mut file_extracted_ranges: Vec<Vec<(usize, usize)>> = Vec::with_capacity(parsed_files.len());
        for (file, lang, tokens) in &parsed_files {
            Self::extract_global_bindings(file, *lang, tokens, &mut global_taints, &mut global_aliases);
            let (mut file_funcs, ranges) = Self::extract_type_hierarchy_and_functions(file, *lang, tokens, &mut hierarchy);
            file_extracted_ranges.push(ranges);
            funcs.append(&mut file_funcs);
        }

        // Resolve Go implicit structural interface satisfaction before template/return/call-graph passes
        hierarchy.resolve_go_structural_interfaces(&funcs);

        // Monomorphize C++/Java/Rust/TS class & function templates (multi-round for nested templates)
        let templates_instantiated = Self::monomorphize_templates(&parsed_files, &mut hierarchy, &mut funcs);

        // Aggregate interprocedural constructor DI concrete field types across all call sites
        Self::collect_ctor_di_injections(&parsed_files, &mut hierarchy);

        // Compute interprocedural param-to-return passthrough summaries (e.g. `normalize(alg) -> alg.toLowerCase()`)
        Self::collect_param_return_passthroughs(&funcs, &mut hierarchy);

        // Fixed-point closure on cross-file global aliases (e.g. `const A = "MD5"; const B = A;`)
        for _ in 0..8 {
            let mut changed = false;
            for (lhs, rhs, file, line) in &global_aliases {
                if !global_taints.contains_key(lhs) {
                    if let Some(src_taint) = global_taints.get(rhs).cloned() {
                        let mut trace = src_taint.trace;
                        trace.push(format!("{}:{} (alias {} = {})", file, line, lhs, rhs));
                        global_taints.insert(lhs.clone(), TaintOrigin { kind: src_taint.kind, trace });
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // 2. Compute cross-file qualified & bare function return-value summaries AND out-parameter
        //    / pointer-mutator side-effect summaries (fixed point up to 6 hops)
        let mut func_returns: HashMap<String, TaintOrigin> = HashMap::new();
        let mut qualified_returns: HashMap<(String, String), TaintOrigin> = HashMap::new();
        let mut func_side_effects: HashMap<String, Vec<ParamSideEffect>> = HashMap::new();
        let mut qualified_side_effects: HashMap<(String, String), Vec<ParamSideEffect>> = HashMap::new();
        let mut method_owners: HashMap<String, HashSet<String>> = HashMap::new();
        for f in &funcs {
            if let Some(ref ty) = f.enclosing_type {
                method_owners.entry(f.name.clone()).or_default().insert(ty.clone());
            }
        }
        for _ in 0..6 {
            let mut changed = false;
            for f in &funcs {
                // Skip uninstantiated generic/template definitions when computing concrete summaries
                if !f.template_params.is_empty() {
                    continue;
                }
                if let Some(ref ty) = f.enclosing_type {
                    if hierarchy.type_template_params.contains_key(ty) {
                        continue;
                    }
                }

                // 2a. Return-value summary
                let already_ret = if let Some(ref ty) = f.enclosing_type {
                    qualified_returns.contains_key(&(ty.clone(), f.name.clone()))
                } else {
                    func_returns.contains_key(&f.name)
                };
                if !already_ret {
                    if let Some(ret) = Self::infer_function_return_taint(
                        f,
                        &global_taints,
                        &func_returns,
                        &qualified_returns,
                        &func_side_effects,
                        &qualified_side_effects,
                        &hierarchy,
                    ) {
                        if let Some(ref ty) = f.enclosing_type {
                            qualified_returns.insert((ty.clone(), f.name.clone()), ret.clone());
                            // Only populate bare func_returns if this method name is not ambiguously owned by multiple classes
                            if method_owners.get(&f.name).map(|s| s.len()).unwrap_or(0) <= 1 {
                                func_returns.entry(f.name.clone()).or_insert(ret);
                            }
                        } else {
                            func_returns.insert(f.name.clone(), ret);
                        }
                        changed = true;
                    }
                }

                // 2b. Interprocedural out-parameter / pointer-mutation / field-mutation side-effect summary
                let new_effects = Self::infer_param_side_effects(
                    f,
                    &global_taints,
                    &func_returns,
                    &qualified_returns,
                    &func_side_effects,
                    &qualified_side_effects,
                    &hierarchy,
                );
                if !new_effects.is_empty() {
                    let target_vec = if let Some(ref ty) = f.enclosing_type {
                        qualified_side_effects.entry((ty.clone(), f.name.clone())).or_default()
                    } else {
                        func_side_effects.entry(f.name.clone()).or_default()
                    };
                    for eff in new_effects {
                        let dup = target_vec.iter().any(|e| {
                            e.param_idx == eff.param_idx
                                && e.field == eff.field
                                && e.origin.kind == eff.origin.kind
                        });
                        if !dup {
                            target_vec.push(eff.clone());
                            changed = true;
                        }
                    }
                    if let Some(ref ty) = f.enclosing_type {
                        if method_owners.get(&f.name).map(|s| s.len()).unwrap_or(0) <= 1 {
                            let cloned = qualified_side_effects
                                .get(&(ty.clone(), f.name.clone()))
                                .cloned()
                                .unwrap_or_default();
                            let bare_vec = func_side_effects.entry(f.name.clone()).or_default();
                            for eff in cloned {
                                if !bare_vec.iter().any(|e| {
                                    e.param_idx == eff.param_idx
                                        && e.field == eff.field
                                        && e.origin.kind == eff.origin.kind
                                }) {
                                    bare_vec.push(eff);
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // 3. Build per-function local dataflow, direct sinks, call-graph parameter transfer edges,
        //    and top-level/intra-procedural seed calls
        let mut func_by_name: HashMap<String, Vec<usize>> = HashMap::new();
        let mut func_by_type_method: HashMap<(String, String), Vec<usize>> = HashMap::new();
        for (idx, f) in funcs.iter().enumerate() {
            // Exclude uninstantiated templates from callee lookup tables so monomorphized
            // specializations (`Base<WeakPolicy>::run`) are never shadowed by raw `Base::run`.
            let is_uninstantiated_tpl = !f.template_params.is_empty()
                || f.enclosing_type
                    .as_ref()
                    .is_some_and(|ty| hierarchy.type_template_params.contains_key(ty));
            if is_uninstantiated_tpl {
                continue;
            }
            func_by_name.entry(f.name.clone()).or_default().push(idx);
            if let Some(ref ty) = f.enclosing_type {
                func_by_type_method
                    .entry((ty.clone(), f.name.clone()))
                    .or_default()
                    .push(idx);
            }
        }

        let mut direct_sinks: HashMap<usize, Vec<DirectSink>> = HashMap::new();
        let mut param_edges: HashMap<usize, Vec<ParamEdge>> = HashMap::new();
        let mut seed_calls: Vec<SeedCall> = Vec::new();
        let mut findings: Vec<DataflowFinding> = Vec::new();
        let mut seen_findings: HashSet<String> = HashSet::new();
        let mut total_edges = 0usize;
        let mut virtual_edges = 0usize;
        let mut total_aliases_resolved = 0usize;

        for (f_idx, f) in funcs.iter().enumerate() {
            // Skip uninstantiated template/generic definitions from firing spurious uninstantiated direct sinks
            // (specialized monomorphizations have empty `template_params` and specialized `enclosing_type`)
            let is_uninstantiated_template = !f.template_params.is_empty()
                || f.enclosing_type
                    .as_ref()
                    .is_some_and(|ty| hierarchy.type_template_params.contains_key(ty));
            if is_uninstantiated_template {
                continue;
            }
            let analysis = Self::analyze_function_body(
                f,
                &global_taints,
                &func_returns,
                &qualified_returns,
                &func_side_effects,
                &qualified_side_effects,
                &hierarchy,
            );
            total_edges += analysis.param_edges.len();
            virtual_edges += analysis
                .param_edges
                .iter()
                .filter(|e| matches!(e.receiver_type, Some((_, false))))
                .count();
            total_aliases_resolved += analysis.aliases_resolved;
            direct_sinks.insert(f_idx, analysis.direct_sinks);
            param_edges.insert(f_idx, analysis.param_edges);
            seed_calls.extend(analysis.seed_calls);
            for df in analysis.local_findings {
                let dedup = format!("{}:{}:{}:{}", df.sink_file, df.sink_line, df.sink_api, df.taint_label);
                if seen_findings.insert(dedup) {
                    findings.push(df);
                }
            }
        }

        // Also scan ONLY top-level script statements (JS/TS/Python) outside extracted function/class bodies
        for ((file, lang, tokens), ranges) in parsed_files.iter().zip(file_extracted_ranges.iter()) {
            if !matches!(lang, SourceLang::JavaScript | SourceLang::TypeScript | SourceLang::Python) {
                continue;
            }
            let top_tokens: Vec<Token> = tokens
                .iter()
                .enumerate()
                .filter(|(idx, _)| !ranges.iter().any(|(s, e)| *idx >= *s && *idx < *e))
                .map(|(_, tok)| tok.clone())
                .collect();
            if top_tokens.is_empty() {
                continue;
            }
            let top_fn = FuncDef {
                name: "<top>".to_string(),
                enclosing_type: None,
                file: file.clone(),
                lang: *lang,
                params: Vec::new(),
                param_types: Vec::new(),
                template_params: Vec::new(),
                body: top_tokens,
            };
            let analysis = Self::analyze_function_body(
                &top_fn,
                &global_taints,
                &func_returns,
                &qualified_returns,
                &func_side_effects,
                &qualified_side_effects,
                &hierarchy,
            );
            total_aliases_resolved += analysis.aliases_resolved;
            seed_calls.extend(analysis.seed_calls);
            for df in analysis.local_findings {
                // Only emit cross-file / alias / return-resolved findings
                if df.hops >= 1 {
                    let dedup = format!("{}:{}:{}:{}", df.sink_file, df.sink_line, df.sink_api, df.taint_label);
                    if seen_findings.insert(dedup) {
                        findings.push(df);
                    }
                }
            }
        }

        // 4. Interprocedural BFS Fixed-Point Propagation across Call Graph (up to 12 hops, CHA virtual-dispatch aware)
        const MAX_HOPS: usize = 12;
        let mut queue: VecDeque<(usize, usize, TaintOrigin, usize)> = VecDeque::new();
        let mut visited: HashSet<(usize, usize, String)> = HashSet::new();

        for seed in seed_calls {
            let target_indices = Self::resolve_callee_indices(
                &seed.callee_name,
                seed.receiver_type.as_ref(),
                seed.caller_lang,
                seed.call_arg_count,
                &funcs,
                &func_by_name,
                &func_by_type_method,
                &hierarchy,
            );
            for f_idx in target_indices {
                if seed.param_idx < funcs[f_idx].params.len() {
                    let taint_key = seed.origin.kind.label();
                    if visited.insert((f_idx, seed.param_idx, taint_key)) {
                        let mut trace = seed.origin.trace.clone();
                        let fn_label = match &funcs[f_idx].enclosing_type {
                            Some(ty) => format!("{}::{}", ty, funcs[f_idx].name),
                            None => funcs[f_idx].name.clone(),
                        };
                        trace.push(format!(
                            "{}:{} -> {}({} := {})",
                            seed.call_file,
                            seed.call_line,
                            fn_label,
                            funcs[f_idx].params[seed.param_idx],
                            seed.origin.kind.label()
                        ));
                        queue.push_back((
                            f_idx,
                            seed.param_idx,
                            TaintOrigin { kind: seed.origin.kind.clone(), trace },
                            1,
                        ));
                    }
                }
            }
        }

        while let Some((f_idx, p_idx, origin, hops)) = queue.pop_front() {
            // Check direct sinks reachable from (f_idx, p_idx)
            if let Some(sinks) = direct_sinks.get(&f_idx) {
                for sink in sinks {
                    if sink.param_idx != p_idx {
                        continue;
                    }
                    if Self::taint_blocked_by_guards(&sink.active_guards, &origin.kind) {
                        continue;
                    }
                    if !Self::taint_matches_sink(&origin.kind, sink.sink_kind) {
                        continue;
                    }
                    let mut full_trace = origin.trace.clone();
                    full_trace.push(format!("{}:{} [SINK: {}]", sink.file, sink.line, sink.sink_api_name()));
                    let (sev, qr, rem) = Self::taint_metadata(&origin.kind, &sink.sink_name);
                    let df = DataflowFinding {
                        sink_file: sink.file.clone(),
                        sink_line: sink.line,
                        sink_api: sink.sink_name.clone(),
                        language: funcs[f_idx].lang.as_str().to_string(),
                        taint_label: origin.kind.label(),
                        severity: sev,
                        quantum_risk: qr,
                        hops,
                        provenance_chain: full_trace,
                        remediation: rem,
                    };
                    let dedup = format!("{}:{}:{}:{}", df.sink_file, df.sink_line, df.sink_api, df.taint_label);
                    if seen_findings.insert(dedup) {
                        findings.push(df);
                    }
                }
            }

            if hops >= MAX_HOPS {
                continue;
            }

            // Propagate along outgoing call edges to callees (respecting concrete vs virtual receiver types)
            if let Some(edges) = param_edges.get(&f_idx) {
                for edge in edges {
                    if edge.from_param != p_idx {
                        continue;
                    }
                    if Self::taint_blocked_by_guards(&edge.active_guards, &origin.kind) {
                        continue;
                    }
                    let callee_indices = Self::resolve_callee_indices(
                        &edge.to_func_name,
                        edge.receiver_type.as_ref(),
                        edge.caller_lang,
                        edge.call_arg_count,
                        &funcs,
                        &func_by_name,
                        &func_by_type_method,
                        &hierarchy,
                    );
                    for callee_idx in callee_indices {
                        if edge.to_param < funcs[callee_idx].params.len() {
                            let key = origin.kind.label();
                            if visited.insert((callee_idx, edge.to_param, key)) {
                                let mut next_trace = origin.trace.clone();
                                let fn_label = match &funcs[callee_idx].enclosing_type {
                                    Some(ty) => format!("{}::{}", ty, funcs[callee_idx].name),
                                    None => funcs[callee_idx].name.clone(),
                                };
                                next_trace.push(format!(
                                    "{}:{} -> {}({})",
                                    edge.call_file,
                                    edge.call_line,
                                    fn_label,
                                    funcs[callee_idx].params[edge.to_param]
                                ));
                                queue.push_back((
                                    callee_idx,
                                    edge.to_param,
                                    TaintOrigin { kind: origin.kind.clone(), trace: next_trace },
                                    hops + 1,
                                ));
                            }
                        }
                    }
                }
            }
        }

        // Deterministic sort by (file, line, sink_api)
        findings.sort_by(|a, b| {
            a.sink_file
                .cmp(&b.sink_file)
                .then_with(|| a.sink_line.cmp(&b.sink_line))
                .then_with(|| a.sink_api.cmp(&b.sink_api))
        });

        DataflowAuditReport {
            files_analyzed: parsed_files.len(),
            functions_indexed: funcs.len(),
            global_tainted_bindings: global_taints.len(),
            call_graph_edges: total_edges,
            types_indexed: hierarchy.known_types.len(),
            virtual_dispatch_edges: virtual_edges,
            templates_instantiated,
            points_to_aliases_resolved: total_aliases_resolved,
            findings,
        }
    }

    fn lang_compatible(a: SourceLang, b: SourceLang) -> bool {
        match (a, b) {
            (SourceLang::C | SourceLang::Cpp, SourceLang::C | SourceLang::Cpp) => true,
            (SourceLang::JavaScript | SourceLang::TypeScript, SourceLang::JavaScript | SourceLang::TypeScript) => true,
            _ => a == b,
        }
    }

    /// Resolves callee function indices using concrete class inheritance or CHA virtual dispatch,
    /// scoped by compatible language family and preferring exact parameter-arity matches on overloads.
    #[allow(clippy::too_many_arguments)]
    fn resolve_callee_indices(
        callee_name: &str,
        receiver_type: Option<&(String, bool)>,
        caller_lang: SourceLang,
        call_arg_count: usize,
        funcs: &[FuncDef],
        func_by_name: &HashMap<String, Vec<usize>>,
        func_by_type_method: &HashMap<(String, String), Vec<usize>>,
        hierarchy: &TypeHierarchy,
    ) -> Vec<usize> {
        let filter_lang_and_arity = |cands: Vec<usize>| -> Vec<usize> {
            let lang_matched: Vec<usize> = cands
                .into_iter()
                .filter(|&idx| Self::lang_compatible(funcs[idx].lang, caller_lang))
                .collect();
            if lang_matched.len() <= 1 {
                return lang_matched;
            }
            let exact_arity: Vec<usize> = lang_matched
                .iter()
                .copied()
                .filter(|&idx| funcs[idx].params.len() == call_arg_count)
                .collect();
            if !exact_arity.is_empty() {
                exact_arity
            } else {
                lang_matched
            }
        };

        if let Some((ty, is_concrete)) = receiver_type {
            let mut resolved = Vec::new();
            let candidate_types = if *is_concrete {
                hierarchy.ancestors(ty)
            } else {
                let mut all = hierarchy.descendants(ty);
                for anc in hierarchy.ancestors(ty) {
                    if !all.contains(&anc) {
                        all.push(anc);
                    }
                }
                all
            };
            for c_ty in candidate_types {
                if let Some(idxs) = func_by_type_method.get(&(c_ty, callee_name.to_string())) {
                    for &idx in idxs {
                        if Self::lang_compatible(funcs[idx].lang, caller_lang) && !resolved.contains(&idx) {
                            resolved.push(idx);
                        }
                    }
                    // For concrete receiver lookup, stop at the nearest overriding class in the superclass chain
                    if *is_concrete && !resolved.is_empty() {
                        return filter_lang_and_arity(resolved);
                    }
                }
            }
            if !resolved.is_empty() {
                return filter_lang_and_arity(resolved);
            }
            // Known concrete type that has NO matching method override should not fall back to unrelated sibling classes
            if *is_concrete && hierarchy.known_types.contains(ty) {
                return Vec::new();
            }
        }
        filter_lang_and_arity(func_by_name.get(callee_name).cloned().unwrap_or_default())
    }

    /// Converts interprocedural dataflow findings into standard PQCanary `ComprehensiveFinding`s.
    pub fn to_comprehensive_findings(report: &DataflowAuditReport) -> Vec<ComprehensiveFinding> {
        report
            .findings
            .iter()
            .map(|df| {
                let rule_id = if df.taint_label.contains("-bit key") {
                    "PQC-DATAFLOW-KEYSIZE-001"
                } else {
                    "PQC-DATAFLOW-INTERPROC-001"
                };
                let chain_str = df.provenance_chain.join(" => ");
                let desc = format!(
                    "Interprocedural {} dataflow ({} hop(s)): tainted cryptographic parameter {} flows into `{}` via [{}].",
                    df.language, df.hops, df.taint_label, df.sink_api, chain_str
                );
                let fp = compute_finding_fingerprint(&df.sink_file, rule_id, &format!("{}:{}", df.sink_api, df.taint_label));
                ComprehensiveFinding {
                    file_path: df.sink_file.clone(),
                    vulnerability_class: "Interprocedural Cryptographic Dataflow".to_string(),
                    description: desc,
                    severity: df.severity.clone(),
                    line_number: df.sink_line,
                    remediation: df.remediation.clone(),
                    rule_id: Some(rule_id.to_string()),
                    quantum_risk: Some(df.quantum_risk.clone()),
                    confidence: Some("HIGH".to_string()),
                    snippet: Some(chain_str),
                    column_number: Some(1),
                    fingerprint: Some(fp),
                }
            })
            .collect()
    }

    // ─── Classification Helpers ──────────────────────────────────────────────

    fn classify_algorithm_literal(raw: &str) -> Option<TaintKind> {
        let s = raw.trim();
        if s.len() < 2 || s.len() > 64 {
            return None;
        }
        let low = s.to_ascii_lowercase();
        let make = |norm: &str, sev: &str, qr: &str, rem: &str| {
            Some(TaintKind::WeakAlgorithm {
                normalized: norm.to_string(),
                severity: sev.to_string(),
                quantum_risk: qr.to_string(),
                remediation: rem.to_string(),
            })
        };
        if low == "md5" || low == "md4" || low == "md2" || low.starts_with("md5with")
            || low == "evp_md5" || low == "evp_md4"
        {
            return make(&low.to_uppercase(), "CRITICAL", "VULNERABLE", "Replace MD5/MD4 with SHA-384, SHA-512, or SHA3-256/384.");
        }
        if low == "sha1" || low == "sha-1" || low.starts_with("sha1with") || low == "ripemd160"
            || low == "evp_sha1"
        {
            let norm = if low == "sha1" || low == "sha-1" || low == "evp_sha1" {
                "SHA-1".to_string()
            } else {
                low.to_uppercase()
            };
            return make(&norm, "HIGH", "VULNERABLE", "Replace SHA-1/RIPEMD160 with SHA-384 or SHA3-384 (CNSA 2.0).");
        }
        if low == "des" || low == "3des" || low == "desede" || low == "des-cbc" || low == "des-ede3-cbc"
            || low.starts_with("des/") || low.starts_with("desede/")
            || low == "evp_des_ecb" || low == "evp_des_cbc" || low == "des_ecb_encrypt"
        {
            return make(&low.to_uppercase(), "CRITICAL", "VULNERABLE", "Replace DES/3DES with AES-256-GCM or ChaCha20-Poly1305.");
        }
        if low == "rc4" || low == "arcfour" || low == "rc2" || low == "blowfish" || low.starts_with("rc4/")
            || low == "evp_rc4"
        {
            return make(&low.to_uppercase(), "CRITICAL", "VULNERABLE", "Replace RC4/Blowfish with AES-256-GCM or ChaCha20-Poly1305.");
        }
        if low.contains("/ecb/") || low.ends_with("-ecb") || low == "aes-ecb" || low == "ecb" {
            return make(&low.to_uppercase(), "HIGH", "VULNERABLE", "Replace deterministic ECB mode with authenticated AES-256-GCM.");
        }
        if low == "rsa" || low == "rsa-1024" || low == "rsa-2048" || low.starts_with("rsa/ecb/pkcs1")
            || low == "rs256" || low == "rs384" || low == "rs512" || low == "ps256"
            || low == "rsa_generate_key" || low == "rsa_generate_key_ex"
        {
            let sev = if low.contains("1024") || low.contains("pkcs1") { "CRITICAL" } else { "HIGH" };
            return make(&low.to_uppercase(), sev, "VULNERABLE", "Migrate RSA operations to NIST FIPS 203 (ML-KEM-768/1024) or FIPS 204 (ML-DSA-65/87).");
        }
        if low == "dsa" || low == "ecdsa" || low == "ecdh" || low == "ec" || low == "secp256k1"
            || low == "secp256r1" || low == "prime256v1" || low == "p-256" || low == "es256" || low == "ed25519"
        {
            let sev = if low == "dsa" { "CRITICAL" } else { "HIGH" };
            return make(&low.to_uppercase(), sev, "VULNERABLE", "Transition classical ECC/DSA to hybrid X25519MLKEM768 or NIST FIPS 204 ML-DSA / FIPS 205 SLH-DSA.");
        }
        if low == "sslv2" || low == "sslv3" || low == "tlsv1" || low == "tlsv1.0" || low == "tlsv1.1" {
            return make(&low.to_uppercase(), "CRITICAL", "VULNERABLE", "Enforce TLS 1.3 (RFC 8446) with X25519MLKEM768 hybrid key exchange.");
        }
        None
    }

    fn classify_keysize_literal(n: u64) -> Option<TaintKind> {
        match n {
            512 | 768 | 1024 => Some(TaintKind::WeakKeyBits {
                bits: n,
                severity: "CRITICAL".to_string(),
            }),
            2048 => Some(TaintKind::WeakKeyBits {
                bits: n,
                severity: "HIGH".to_string(),
            }),
            _ => None,
        }
    }

    fn classify_sink(call_name: &str) -> Option<SinkKind> {
        let low = call_name.to_ascii_lowercase();
        let tail = Self::member_tail(&low);

        // Key-size sinks (asymmetric key generation)
        if low.ends_with("rsa.generatekey")
            || low.ends_with("rsa::generate")
            || low.ends_with("rsaprivatekey::new")
            || low.ends_with("rsa_generate_key")
            || low.ends_with("rsa_generate_key_ex")
            || low.ends_with("evp_rsa_gen")
            || low.ends_with("keypairgenerator.initialize")
            || tail == "generate_private_key"
            || tail == "rsa_generate_key"
            || tail == "rsa_generate_key_ex"
            || (tail == "initialize"
                && (low.contains("keypair") || low.contains("keygen") || low.contains("kpg") || low.contains("rsa")))
            || (tail == "generatekey" && low.contains("rsa"))
        {
            return Some(SinkKind::KeySizeSink);
        }

        // Algorithm string sinks across all 8 languages
        let is_crypto_get_instance = tail == "getinstance"
            && (low.contains("cipher")
                || low.contains("messagedigest")
                || low.contains("digest")
                || low.contains("signature")
                || low.contains("keypairgenerator")
                || low.contains("keygenerator")
                || low.contains("keyagreement")
                || low.contains("secretkeyfactory")
                || low.contains("sslcontext")
                || low.contains("mac")
                || low.contains("crypto")
                || !low.contains('.'));
        if is_crypto_get_instance
            || matches!(
            tail,
            "createhash"
                | "createhmac"
                | "createcipher"
                | "createcipheriv"
                | "createdecipher"
                | "createdecipheriv"
                | "createsign"
                | "createverify"
                | "generatekeypairsync"
                | "generatekeypair"
                | "evp_get_digestbyname"
                | "evp_md_fetch"
                | "evp_get_cipherbyname"
                | "evp_cipher_fetch"
                | "evp_digestinit_ex"
                | "evp_digestinit"
                | "evp_encryptinit_ex"
                | "evp_decryptinit_ex"
                | "evp_cipherinit_ex"
                | "evp_digestsigninit"
                | "evp_digestverifyinit"
                | "bcryptopenalgorithmprovider"
                | "evp_pkey_ctx_new_from_name"
                | "evp_pkey_q_keygen"
                | "ssl_ctx_set_cipher_list"
                | "ssl_ctx_set1_groups_list"
                | "ssl_set1_groups_list"
                | "pbkdf2"
                | "pbkdf2sync"
                | "pbkdf2_hmac"
                | "dlsym"
                | "getprocaddress"
        ) || low == "hashlib.new"
            || low.ends_with(".hashlib.new")
            || low.ends_with("messagedigest::from_name")
            || low.ends_with("cipher::from_name")
            || low.ends_with("subtle.digest")
            || low.ends_with("subtle.sign")
            || low.ends_with("subtle.encrypt")
            || low.ends_with("subtle.generatekey")
            || low.ends_with("jwt.sign")
            || low.ends_with("jwt.encode")
            || low.ends_with("sslcontext.getinstance")
            || low.ends_with("cipher.getinstance")
            || low.ends_with("messagedigest.getinstance")
            || low.ends_with("signature.getinstance")
            || low.ends_with("keypairgenerator.getinstance")
            || low.ends_with("keygenerator.getinstance")
            || low.ends_with("mac.getinstance")
        {
            return Some(SinkKind::AlgorithmSink);
        }

        None
    }

    fn taint_matches_sink(taint: &TaintKind, sink: SinkKind) -> bool {
        matches!(
            (taint, sink),
            (TaintKind::WeakAlgorithm { .. }, SinkKind::AlgorithmSink)
                | (TaintKind::WeakKeyBits { .. }, SinkKind::KeySizeSink)
        )
    }

    fn taint_metadata(taint: &TaintKind, sink_name: &str) -> (String, String, String) {
        match taint {
            TaintKind::WeakAlgorithm { severity, quantum_risk, remediation, .. } => {
                (severity.clone(), quantum_risk.clone(), remediation.clone())
            }
            TaintKind::WeakKeyBits { bits, severity } => (
                severity.clone(),
                "VULNERABLE".to_string(),
                format!(
                    "Eliminate {}-bit classical asymmetric key generation flowing into `{}`; migrate to NIST FIPS 203 ML-KEM-768/1024 or FIPS 204 ML-DSA-65/87.",
                    bits, sink_name
                ),
            ),
        }
    }

    // ─── Lexical Tokenizer (All 8 Languages) ─────────────────────────────────

    fn tokenize(src: &str, lang: SourceLang) -> Vec<Token> {
        let bytes = src.as_bytes();
        let n = bytes.len();
        let mut tokens = Vec::new();
        let mut i = 0usize;
        let mut line = 1u32;
        let mut cur_indent = 0usize;
        let mut at_line_start = true;

        while i < n {
            let b = bytes[i];
            if b == b'\n' {
                line += 1;
                i += 1;
                cur_indent = 0;
                at_line_start = true;
                continue;
            }
            if b == b' ' || b == b'\t' || b == b'\r' {
                if at_line_start {
                    cur_indent += if b == b'\t' { 4 } else { 1 };
                }
                i += 1;
                continue;
            }
            at_line_start = false;

            // Comments
            if lang.is_python() && b == b'#' {
                while i < n && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if !lang.is_python() && b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
                while i < n && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if !lang.is_python() && b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                i += 2;
                let mut depth = 1usize;
                let allow_nested = matches!(lang, SourceLang::Rust);
                while i < n && depth > 0 {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    if allow_nested && i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                        continue;
                    }
                    if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                        continue;
                    }
                    i += 1;
                }
                continue;
            }

            // Rust raw strings r#"..."#
            if matches!(lang, SourceLang::Rust) && b == b'r' && i + 1 < n && (bytes[i + 1] == b'#' || bytes[i + 1] == b'"') {
                let mut hashes = 0usize;
                let mut k = i + 1;
                while k < n && bytes[k] == b'#' {
                    hashes += 1;
                    k += 1;
                }
                if k < n && bytes[k] == b'"' {
                    k += 1;
                    let start = k;
                    while k < n {
                        if bytes[k] == b'\n' {
                            line += 1;
                        }
                        if bytes[k] == b'"' && k + hashes < n && bytes[k + 1..=k + hashes].iter().all(|&c| c == b'#') {
                            let lit = String::from_utf8_lossy(&bytes[start..k]).into_owned();
                            tokens.push(Token { kind: TokKind::StrLit(lit), line, indent: cur_indent });
                            i = k + 1 + hashes;
                            break;
                        }
                        k += 1;
                    }
                    if i <= start {
                        i = k;
                    }
                    continue;
                }
            }

            // String literals ("...", '...', `...`)
            if b == b'"' || b == b'\'' || b == b'`' {
                // Skip Rust lifetimes like `'a` or `'static`
                if matches!(lang, SourceLang::Rust)
                    && b == b'\''
                    && i + 2 < n
                    && bytes[i + 2] != b'\''
                    && bytes[i + 1] != b'\\'
                {
                    i += 1;
                    while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                        i += 1;
                    }
                    continue;
                }
                let quote = b;
                // Python triple quotes
                if lang.is_python() && i + 2 < n && bytes[i + 1] == quote && bytes[i + 2] == quote {
                    i += 3;
                    let start = i;
                    while i + 2 < n && !(bytes[i] == quote && bytes[i + 1] == quote && bytes[i + 2] == quote) {
                        if bytes[i] == b'\n' {
                            line += 1;
                        }
                        i += 1;
                    }
                    let lit = String::from_utf8_lossy(&bytes[start..i.min(n)]).into_owned();
                    tokens.push(Token { kind: TokKind::StrLit(lit), line, indent: cur_indent });
                    i = (i + 3).min(n);
                    continue;
                }
                i += 1;
                let mut lit = Vec::new();
                let is_go_raw = matches!(lang, SourceLang::Go) && quote == b'`';
                while i < n && bytes[i] != quote {
                    if !is_go_raw && bytes[i] == b'\\' && i + 1 < n {
                        i += 1;
                        lit.push(bytes[i]);
                        i += 1;
                        continue;
                    }
                    if bytes[i] == b'\n' {
                        line += 1;
                        if quote != b'`' {
                            break;
                        }
                    }
                    lit.push(bytes[i]);
                    i += 1;
                }
                if i < n && bytes[i] == quote {
                    i += 1;
                }
                tokens.push(Token {
                    kind: TokKind::StrLit(String::from_utf8_lossy(&lit).into_owned()),
                    line,
                    indent: cur_indent,
                });
                continue;
            }

            // Integer literals (supports Rust/C suffixes like 0x400u32, 1024usize, 2048ULL)
            if b.is_ascii_digit() {
                let start = i;
                while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let raw: String = String::from_utf8_lossy(&bytes[start..i])
                    .chars()
                    .filter(|&c| c != '_')
                    .collect();
                let parsed = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                    let hex_digits: String = hex.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
                    u64::from_str_radix(&hex_digits, 16).ok()
                } else {
                    raw.trim_end_matches(|c: char| !c.is_ascii_digit()).parse::<u64>().ok()
                };
                if let Some(val) = parsed {
                    tokens.push(Token { kind: TokKind::IntLit(val), line, indent: cur_indent });
                }
                continue;
            }

            // Identifiers
            if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
                let start = i;
                while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$') {
                    i += 1;
                }
                let ident = String::from_utf8_lossy(&bytes[start..i]).into_owned();
                tokens.push(Token { kind: TokKind::Ident(ident), line, indent: cur_indent });
                continue;
            }

            // Two-char operators
            if i + 1 < n {
                let pair = [b, bytes[i + 1]];
                if matches!(
                    &pair,
                    b"==" | b"!=" | b"<=" | b">=" | b":=" | b"=>" | b"::" | b"->" | b"&&" | b"||"
                ) {
                    tokens.push(Token {
                        kind: TokKind::Op(String::from_utf8_lossy(&pair).into_owned()),
                        line,
                        indent: cur_indent,
                    });
                    i += 2;
                    continue;
                }
            }

            tokens.push(Token { kind: TokKind::Punct(b as char), line, indent: cur_indent });
            i += 1;
        }
        tokens
    }

    // ─── Global Constant & Macro Extraction ──────────────────────────────────

    fn extract_global_bindings(
        file: &str,
        lang: SourceLang,
        tokens: &[Token],
        global_taints: &mut HashMap<String, TaintOrigin>,
        global_aliases: &mut Vec<(String, String, String, u32)>,
    ) {
        let mut brace_depth = 0usize;
        let mut i = 0usize;
        while i < tokens.len() {
            match &tokens[i].kind {
                TokKind::Punct('{') => {
                    brace_depth += 1;
                    i += 1;
                    continue;
                }
                TokKind::Punct('}') => {
                    brace_depth = brace_depth.saturating_sub(1);
                    i += 1;
                    continue;
                }
                _ => {}
            }

            // C/C++ `#define NAME "MD5"`, `#define KEY_BITS (1024)`, `#define KEY_BITS (512 * 2)`, `#define ALIAS OTHER`
            if matches!(lang, SourceLang::C | SourceLang::Cpp)
                && matches!(tokens[i].kind, TokKind::Punct('#'))
                && i + 3 < tokens.len()
                && matches!(&tokens[i + 1].kind, TokKind::Ident(k) if k == "define")
            {
                if let TokKind::Ident(name) = &tokens[i + 2].kind {
                    let ln = tokens[i + 2].line;
                    let mut end_line = i + 3;
                    while end_line < tokens.len() && tokens[end_line].line == ln {
                        end_line += 1;
                    }
                    let mut body_slice = &tokens[i + 3..end_line];
                    // Strip balanced outer parentheses: `#define KEY_BITS (1024)` / `#define ALG ("MD5")`
                    while body_slice.len() >= 2
                        && body_slice.first().is_some_and(|t| t.kind == TokKind::Punct('('))
                        && Self::find_matching(body_slice, 0, '(', ')') == Some(body_slice.len() - 1)
                    {
                        body_slice = &body_slice[1..body_slice.len() - 1];
                    }
                    if let Some(folded) = Self::eval_const_int_expr(body_slice) {
                        if let Some(kind) = Self::classify_keysize_literal(folded) {
                            global_taints.insert(name.clone(), TaintOrigin {
                                kind,
                                trace: vec![format!("{}:{} (#define {} {})", file, ln, name, folded)],
                            });
                        }
                    } else if let Some(first_tok) = body_slice.first() {
                        match &first_tok.kind {
                            TokKind::StrLit(_) => {
                                let combined: String = body_slice
                                    .iter()
                                    .take_while(|t| matches!(t.kind, TokKind::StrLit(_)))
                                    .filter_map(|t| match &t.kind {
                                        TokKind::StrLit(s) => Some(s.as_str()),
                                        _ => None,
                                    })
                                    .collect();
                                if let Some(kind) = Self::classify_algorithm_literal(&combined) {
                                    global_taints.insert(name.clone(), TaintOrigin {
                                        kind,
                                        trace: vec![format!("{}:{} (#define {} \"{}\")", file, ln, name, combined)],
                                    });
                                }
                            }
                            TokKind::Ident(rhs) if body_slice.len() == 1 => {
                                global_aliases.push((name.clone(), rhs.clone(), file.to_string(), ln));
                            }
                            _ => {}
                        }
                    }
                }
                i += 1;
                continue;
            }

            // Top-level module bindings & Java static constants (instance `this.field` is tracked per-class in `class_field_taints`)
            let in_binding_scope = if lang.is_python() {
                tokens[i].indent == 0
            } else if matches!(lang, SourceLang::Java) {
                brace_depth == 0
                    || (brace_depth == 1
                        && tokens[i.saturating_sub(5)..i]
                            .iter()
                            .any(|t| matches!(&t.kind, TokKind::Ident(k) if k == "static") && t.line == tokens[i].line))
            } else {
                brace_depth == 0
            };

            if in_binding_scope {
                if let TokKind::Ident(lhs) = &tokens[i].kind {
                    if !Self::is_keyword(lhs) {
                        // Look ahead for `=` or `:=` (skipping optional `: Type` annotation)
                        let mut k = i + 1;
                        if k < tokens.len() && matches!(tokens[k].kind, TokKind::Punct(':')) {
                            k += 1;
                            while k < tokens.len()
                                && !matches!(tokens[k].kind, TokKind::Punct('=') | TokKind::Punct(';') | TokKind::Punct('{'))
                                && tokens[k].line == tokens[i].line
                            {
                                k += 1;
                            }
                        }
                        if k < tokens.len()
                            && (matches!(tokens[k].kind, TokKind::Punct('='))
                                || matches!(&tokens[k].kind, TokKind::Op(op) if op == ":="))
                            && k + 1 < tokens.len()
                        {
                            let rhs_idx = k + 1;
                            let ln = tokens[i].line;
                            match &tokens[rhs_idx].kind {
                                TokKind::StrLit(s) => {
                                    if let Some(kind) = Self::classify_algorithm_literal(s) {
                                        global_taints.insert(lhs.clone(), TaintOrigin {
                                            kind,
                                            trace: vec![format!("{}:{} ({} = \"{}\")", file, ln, lhs, s)],
                                        });
                                    }
                                }
                                TokKind::IntLit(v) => {
                                    if let Some(kind) = Self::classify_keysize_literal(*v) {
                                        global_taints.insert(lhs.clone(), TaintOrigin {
                                            kind,
                                            trace: vec![format!("{}:{} ({} = {})", file, ln, lhs, v)],
                                        });
                                    }
                                }
                                TokKind::Ident(rhs) if !Self::is_keyword(rhs) => {
                                    // Avoid treating `x = foo(...)` as bare alias
                                    let is_call = rhs_idx + 1 < tokens.len()
                                        && matches!(tokens[rhs_idx + 1].kind, TokKind::Punct('('));
                                    if !is_call {
                                        global_aliases.push((lhs.clone(), rhs.clone(), file.to_string(), ln));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            i += 1;
        }
    }

    // ─── Type Hierarchy, Templates & Function Definition Extraction ──────────

    /// Extracts template parameter names from a slice inside `< ... >`, handling:
    /// - C++: `typename P, class Q, int KeyBits` -> `["P", "Q", "KeyBits"]`
    /// - Java/TS: `T extends Policy, U = DefaultPolicy` -> `["T", "U"]`
    /// - Rust: `'a, P: CipherPolicy, const N: usize` -> `["P", "N"]`
    fn parse_template_param_names(inner: &[Token]) -> Vec<String> {
        let mut names = Vec::new();
        let mut depth = 0usize;
        let mut start = 0usize;
        for idx in 0..=inner.len() {
            let is_comma = if idx < inner.len() {
                match inner[idx].kind {
                    TokKind::Punct('(' | '[' | '<' | '{') => {
                        depth += 1;
                        false
                    }
                    TokKind::Punct(')' | ']' | '>' | '}') => {
                        depth = depth.saturating_sub(1);
                        false
                    }
                    TokKind::Punct(',') if depth == 0 => true,
                    _ => false,
                }
            } else {
                true
            };
            if is_comma {
                let seg = &inner[start..idx];
                start = idx + 1;
                if seg.is_empty() {
                    continue;
                }
                // Stop before default `=` or Java `extends` or Rust/TS `:` constraint
                let prefix: Vec<&Token> = seg
                    .iter()
                    .take_while(|t| {
                        !matches!(t.kind, TokKind::Punct('=') | TokKind::Punct(':'))
                            && !matches!(&t.kind, TokKind::Ident(k) if k == "extends" || k == "implements")
                    })
                    .collect();
                // Pick the last identifier after skipping C++/Rust template keywords (`typename`, `class`, `int`, `size_t`, `const`, `unsigned`, `auto`)
                let param = prefix.iter().rev().find_map(|t| match &t.kind {
                    TokKind::Ident(s)
                        if !matches!(
                            s.as_str(),
                            "typename" | "class" | "struct" | "const" | "int" | "long" | "unsigned" | "signed"
                                | "size_t" | "uint32_t" | "uint64_t" | "usize" | "u32" | "u64" | "auto"
                        ) && !Self::is_keyword(s) =>
                    {
                        Some(s.clone())
                    }
                    _ => None,
                });
                if let Some(p) = param {
                    if !names.contains(&p) {
                        names.push(p);
                    }
                }
            }
        }
        names
    }

    /// Parses concrete template arguments inside `< ... >` (e.g. `<WeakPolicy, 1024>`).
    fn parse_template_args(inner: &[Token]) -> Option<Vec<TemplateArg>> {
        if inner.is_empty() || inner.len() > 32 {
            return None;
        }
        // Reject comparison/statement tokens that cannot appear in a template argument list
        if inner.iter().any(|t| {
            matches!(
                t.kind,
                TokKind::Punct(';') | TokKind::Punct('{') | TokKind::Punct('}') | TokKind::Punct('=')
            ) || matches!(&t.kind, TokKind::Op(op) if matches!(op.as_str(), "==" | "!=" | "<=" | ">=" | "&&" | "||" | "=>"))
        }) {
            return None;
        }
        let mut args = Vec::new();
        let mut depth = 0usize;
        let mut start = 0usize;
        for idx in 0..=inner.len() {
            let is_comma = if idx < inner.len() {
                match inner[idx].kind {
                    TokKind::Punct('(' | '[' | '<' | '{') => {
                        depth += 1;
                        false
                    }
                    TokKind::Punct(')' | ']' | '>' | '}') => {
                        depth = depth.saturating_sub(1);
                        false
                    }
                    TokKind::Punct(',') if depth == 0 => true,
                    _ => false,
                }
            } else {
                true
            };
            if is_comma {
                let seg = &inner[start..idx];
                start = idx + 1;
                if seg.is_empty() {
                    return None;
                }
                if seg.len() == 1 {
                    if let TokKind::IntLit(v) = seg[0].kind {
                        args.push(TemplateArg::Int(v));
                        continue;
                    }
                }
                // Handle nested template arg or qualified type `ns::WeakPolicy` / `const WeakPolicy*`
                let ty_name = Self::extract_type_expr_name(seg)?;
                args.push(TemplateArg::Type(ty_name));
            }
        }
        if args.is_empty() { None } else { Some(args) }
    }

    /// Formats a specialized type/function identifier like `DigestEngine<WeakPolicy>` or `make_key<1024>`.
    fn format_specialized_name(base: &str, args: &[TemplateArg]) -> String {
        let joined: Vec<String> = args.iter().map(TemplateArg::display).collect();
        format!("{}<{}>", base, joined.join(","))
    }

    /// Extracts a normalized type name from a type-expression slice, unwrapping smart pointers
    /// (`unique_ptr<T>`, `shared_ptr<T>`, `Optional<T>`, `Box<T>`, `Arc<T>`, `Rc<T>`, `Option<T>`)
    /// while preserving user-defined template specializations (`DigestEngine<WeakPolicy>`) and
    /// built-in primitive type names (`int`, `char`, `String`, `bool`, `void`, `u32`, ...).
    fn extract_type_expr_name(seg: &[Token]) -> Option<String> {
        let is_wrapper = |s: &str| {
            matches!(
                s,
                "unique_ptr" | "shared_ptr" | "weak_ptr" | "reference_wrapper" | "optional" | "Optional"
                    | "Box" | "Arc" | "Rc" | "RefCell" | "Mutex" | "RwLock" | "Option" | "Pin"
                    | "std" | "alloc" | "core" | "sync" | "rc" | "boxed"
            )
        };
        let mut i = 0usize;
        let mut best: Option<String> = None;
        while i < seg.len() {
            if let TokKind::Ident(s) = &seg[i].kind {
                if matches!(
                    s.as_str(),
                    "const" | "final" | "volatile" | "unsigned" | "signed" | "struct" | "class"
                        | "static" | "typename" | "dyn" | "impl" | "mut" | "ref" | "readonly"
                        | "public" | "private" | "protected" | "virtual"
                ) || (Self::is_keyword(s) && !Self::is_builtin_type_name(s))
                {
                    i += 1;
                    continue;
                }
                if is_wrapper(s) {
                    // If followed by `<Inner>`, recurse into the first type argument of the wrapper!
                    if i + 1 < seg.len() && matches!(seg[i + 1].kind, TokKind::Punct('<')) {
                        if let Some(gt) = Self::find_matching_angle(seg, i + 1) {
                            let inner = &seg[i + 2..gt];
                            // For `unique_ptr<BaseCipher, CustomDeleter>`, take only the first comma-separated arg
                            let first_arg_end = {
                                let mut d = 0usize;
                                let mut pos = inner.len();
                                for (k, tk) in inner.iter().enumerate() {
                                    match tk.kind {
                                        TokKind::Punct('<' | '(' | '[') => d += 1,
                                        TokKind::Punct('>' | ')' | ']') => d = d.saturating_sub(1),
                                        TokKind::Punct(',') if d == 0 => {
                                            pos = k;
                                            break;
                                        }
                                        _ => {}
                                    }
                                }
                                pos
                            };
                            if let Some(unwrapped) = Self::extract_type_expr_name(&inner[..first_arg_end]) {
                                return Some(unwrapped);
                            }
                            i = gt + 1;
                            continue;
                        }
                    }
                    i += 1;
                    continue;
                }
                // User-defined type: check if followed by concrete `<Args>`
                if i + 1 < seg.len() && matches!(seg[i + 1].kind, TokKind::Punct('<')) {
                    if let Some(gt) = Self::find_matching_angle(seg, i + 1) {
                        if let Some(targs) = Self::parse_template_args(&seg[i + 2..gt]) {
                            best = Some(Self::format_specialized_name(s, &targs));
                        } else {
                            best = Some(s.clone());
                        }
                        i = gt + 1;
                        continue;
                    }
                }
                best = Some(s.clone());
            }
            i += 1;
        }
        best
    }

    /// Scans backwards from `decl_idx` (e.g. `class` or function name) to extract a preceding C++ `template<...>` header.
    fn extract_preceding_cpp_template_params(tokens: &[Token], decl_idx: usize) -> Vec<String> {
        let mut scan = decl_idx;
        let min_scan = decl_idx.saturating_sub(48);
        while scan > min_scan {
            scan -= 1;
            match &tokens[scan].kind {
                TokKind::Punct(';') | TokKind::Punct('{') | TokKind::Punct('}') => break,
                TokKind::Ident(k) if k == "template" => {
                    if scan + 1 < decl_idx && matches!(tokens[scan + 1].kind, TokKind::Punct('<')) {
                        if let Some(gt) = Self::find_matching_angle(tokens, scan + 1) {
                            if gt < decl_idx {
                                return Self::parse_template_param_names(&tokens[scan + 2..gt]);
                            }
                        }
                    }
                    break;
                }
                _ => {}
            }
        }
        Vec::new()
    }

    /// Scans a class/struct body at brace depth 0 for declared field types and field literal taints (Java/C++/TS/Rust/Go).
    fn extract_class_field_types(
        file: &str,
        ty_name: &str,
        lang: SourceLang,
        body: &[Token],
        hierarchy: &mut TypeHierarchy,
    ) {
        let n = body.len();
        let mut depth = 0usize;
        let mut stmt_start = 0usize;
        for i in 0..=n {
            let at_end = if i < n {
                match body[i].kind {
                    TokKind::Punct('{') => {
                        depth += 1;
                        false
                    }
                    TokKind::Punct('}') => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            stmt_start = i + 1;
                        }
                        false
                    }
                    TokKind::Punct(';') if depth == 0 => true,
                    TokKind::Punct(',') if depth == 0 && matches!(lang, SourceLang::Rust) => true,
                    _ if depth == 0
                        && matches!(lang, SourceLang::TypeScript)
                        && i > stmt_start
                        && body[i].line > body[i - 1].line =>
                    {
                        // TypeScript semicolon-less class field terminated by newline
                        true
                    }
                    _ => false,
                }
            } else {
                depth == 0
            };

            if at_end && i > stmt_start {
                let is_ts_newline_split = i < n
                    && matches!(lang, SourceLang::TypeScript)
                    && body[i].kind != TokKind::Punct(';')
                    && body[i].line > body[i - 1].line;
                let stmt = &body[stmt_start..i];
                stmt_start = if is_ts_newline_split { i } else { i + 1 };
                // Skip method declarations (`(...)` before `=`)
                let eq_pos = stmt.iter().position(|t| t.kind == TokKind::Punct('='));
                let pre_eq = if let Some(ep) = eq_pos { &stmt[..ep] } else { stmt };
                if pre_eq.iter().any(|t| matches!(t.kind, TokKind::Punct('('))) {
                    continue;
                }
                let mut extracted_field_name: Option<String> = None;
                match lang {
                    SourceLang::Java | SourceLang::Cpp | SourceLang::C => {
                        // e.g. `private final HashProvider provider` or `std::unique_ptr<BaseCipher> cipher`
                        if let Some((last_idx, TokKind::Ident(field_name))) = pre_eq
                            .iter()
                            .enumerate()
                            .rev()
                            .find(|(_, t)| matches!(t.kind, TokKind::Ident(_)))
                            .map(|(idx, t)| (idx, &t.kind))
                        {
                            if last_idx > 0 && !Self::is_keyword(field_name) {
                                extracted_field_name = Some(field_name.clone());
                                if let Some(field_ty) = Self::extract_type_expr_name(&pre_eq[..last_idx]) {
                                    hierarchy
                                        .class_field_types
                                        .insert((ty_name.to_string(), field_name.clone()), field_ty);
                                }
                            }
                        }
                    }
                    SourceLang::Rust | SourceLang::TypeScript => {
                        // e.g. `pub provider: Box<dyn HashProvider>` or `private provider: HashProvider`
                        if let Some(colon_pos) = pre_eq.iter().position(|t| t.kind == TokKind::Punct(':')) {
                            if colon_pos > 0 && colon_pos + 1 < pre_eq.len() {
                                if let TokKind::Ident(field_name) = &pre_eq[colon_pos - 1].kind {
                                    if !Self::is_keyword(field_name) {
                                        extracted_field_name = Some(field_name.clone());
                                        if let Some(field_ty) = Self::extract_type_expr_name(&pre_eq[colon_pos + 1..]) {
                                            hierarchy
                                                .class_field_types
                                                .insert((ty_name.to_string(), field_name.clone()), field_ty);
                                        }
                                    }
                                }
                            }
                        } else if matches!(lang, SourceLang::TypeScript) {
                            if let Some(TokKind::Ident(field_name)) = pre_eq.last().map(|t| &t.kind) {
                                if !Self::is_keyword(field_name) {
                                    extracted_field_name = Some(field_name.clone());
                                }
                            }
                        }
                    }
                    _ => {}
                }
                // Record class-scoped field literal initializers (`String alg = "MD5";`) without polluting global_taints
                if let (Some(fname), Some(ep)) = (extracted_field_name, eq_pos) {
                    if let Some(rhs_tok) = stmt.get(ep + 1) {
                        match &rhs_tok.kind {
                            TokKind::StrLit(s) => {
                                if let Some(kind) = Self::classify_algorithm_literal(s) {
                                    hierarchy.class_field_taints.insert(
                                        (ty_name.to_string(), fname.clone()),
                                        TaintOrigin {
                                            kind,
                                            trace: vec![format!("{}:{} (class {} field {} = \"{}\")", file, rhs_tok.line, ty_name, fname, s)],
                                        },
                                    );
                                }
                            }
                            TokKind::IntLit(v) => {
                                if let Some(kind) = Self::classify_keysize_literal(*v) {
                                    hierarchy.class_field_taints.insert(
                                        (ty_name.to_string(), fname.clone()),
                                        TaintOrigin {
                                            kind,
                                            trace: vec![format!("{}:{} (class {} field {} = {})", file, rhs_tok.line, ty_name, fname, v)],
                                        },
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    /// Monomorphizes C++/Java/Rust/TS class, free-function, and member-method templates across
    /// up to 3 worklist rounds (supporting nested templates like `Outer<Inner<WeakPolicy>>`).
    fn monomorphize_templates(
        parsed_files: &[(String, SourceLang, Vec<Token>)],
        hierarchy: &mut TypeHierarchy,
        funcs: &mut Vec<FuncDef>,
    ) -> usize {
        const MAX_INSTANTIATIONS: usize = 128;

        let templated_funcs: HashMap<String, Vec<usize>> = {
            let mut m: HashMap<String, Vec<usize>> = HashMap::new();
            for (idx, f) in funcs.iter().enumerate() {
                if !f.template_params.is_empty() {
                    m.entry(f.name.clone()).or_default().push(idx);
                }
            }
            m
        };

        if hierarchy.type_template_params.is_empty() && templated_funcs.is_empty() {
            return 0;
        }

        // Collect all known formal template parameter names so uninstantiated nested refs like `Inner<Q>` inside `Outer<Q>` are skipped
        let mut all_formal_tparams: HashSet<String> = HashSet::new();
        for ps in hierarchy.type_template_params.values() {
            for p in ps {
                all_formal_tparams.insert(p.clone());
            }
        }
        for f in funcs.iter() {
            for p in &f.template_params {
                all_formal_tparams.insert(p.clone());
            }
        }
        let arg_has_unbound_tparam = |arg: &TemplateArg, known_types: &HashSet<String>| -> bool {
            match arg {
                TemplateArg::Int(_) => false,
                TemplateArg::Type(t) => {
                    if all_formal_tparams.contains(t) && !known_types.contains(t) {
                        return true;
                    }
                    // Also check nested args inside `Inner<Q>`
                    if let (Some(lt), Some(gt)) = (t.find('<'), t.rfind('>')) {
                        if gt > lt + 1 {
                            return t[lt + 1..gt]
                                .split(',')
                                .any(|sub| all_formal_tparams.contains(sub.trim()) && !known_types.contains(sub.trim()));
                        }
                    }
                    false
                }
            }
        };

        let mut seen_class_insts: HashSet<(String, Vec<TemplateArg>)> = HashSet::new();
        let mut seen_func_insts: HashSet<(String, Vec<TemplateArg>)> = HashSet::new();
        let mut total_instantiated = 0usize;

        // Helper closure to scan a token slice for concrete template instantiations
        let scan_tokens_for_insts = |tokens: &[Token],
                                     hierarchy: &TypeHierarchy,
                                     funcs_ref: &[FuncDef],
                                     seen_cls: &mut HashSet<(String, Vec<TemplateArg>)>,
                                     seen_fn: &mut HashSet<(String, Vec<TemplateArg>)>,
                                     out_cls: &mut Vec<(String, Vec<TemplateArg>)>,
                                     out_fn: &mut Vec<(String, Vec<TemplateArg>)>| {
            let n = tokens.len();
            for i in 0..n {
                let TokKind::Ident(name) = &tokens[i].kind else {
                    continue;
                };
                let is_class_tpl = hierarchy.type_template_params.contains_key(name);
                let is_func_tpl = templated_funcs.contains_key(name);
                if !is_class_tpl && !is_func_tpl {
                    continue;
                }
                let lt_idx = if i + 1 < n && tokens[i + 1].kind == TokKind::Punct('<') {
                    Some(i + 1)
                } else if i + 2 < n
                    && matches!(&tokens[i + 1].kind, TokKind::Op(op) if op == "::")
                    && tokens[i + 2].kind == TokKind::Punct('<')
                {
                    Some(i + 2)
                } else {
                    None
                };
                let Some(lt) = lt_idx else { continue };
                let Some(gt) = Self::find_matching_angle(tokens, lt) else { continue };
                // Skip ONLY actual template definitions (`class Name<T> {` / `fn name<T>(` / `impl<T> Name<T> {`),
                // NOT C++ elaborated variable declarations (`struct DigestEngine<WeakPolicy> eng;`)!
                if i > 0 {
                    let prev_decl = matches!(
                        &tokens[i - 1].kind,
                        TokKind::Ident(k) if matches!(k.as_str(), "fn" | "function" | "impl" | "interface")
                    );
                    let prev_type_def = matches!(
                        &tokens[i - 1].kind,
                        TokKind::Ident(k) if matches!(k.as_str(), "class" | "struct")
                    ) && tokens
                        .get(gt + 1)
                        .is_some_and(|t| matches!(t.kind, TokKind::Punct('{') | TokKind::Punct(':')) || matches!(&t.kind, TokKind::Ident(k) if k == "extends" || k == "implements"));
                    if prev_decl || prev_type_def {
                        continue;
                    }
                }
                let Some(args) = Self::parse_template_args(&tokens[lt + 1..gt]) else { continue };

                // Recursively register nested concrete class template args inside `Outer<Inner<WeakPolicy>>`
                for a in &args {
                    if let TemplateArg::Type(t_str) = a {
                        if let (Some(sub_lt), Some(sub_gt)) = (t_str.find('<'), t_str.rfind('>')) {
                            let sub_base = &t_str[..sub_lt];
                            if let Some(sub_params) = hierarchy.type_template_params.get(sub_base) {
                                let sub_args: Vec<TemplateArg> = t_str[sub_lt + 1..sub_gt]
                                    .split(',')
                                    .map(|s| {
                                        let st = s.trim();
                                        if let Ok(v) = st.parse::<u64>() {
                                            TemplateArg::Int(v)
                                        } else {
                                            TemplateArg::Type(st.to_string())
                                        }
                                    })
                                    .collect();
                                if sub_params.len() == sub_args.len()
                                    && !sub_args.iter().any(|sa| arg_has_unbound_tparam(sa, &hierarchy.known_types))
                                    && seen_cls.insert((sub_base.to_string(), sub_args.clone()))
                                {
                                    out_cls.push((sub_base.to_string(), sub_args));
                                }
                            }
                        }
                    }
                }

                if is_class_tpl {
                    if let Some(params) = hierarchy.type_template_params.get(name) {
                        let has_unbound = args.iter().any(|a| arg_has_unbound_tparam(a, &hierarchy.known_types));
                        if params.len() == args.len()
                            && !has_unbound
                            && seen_cls.insert((name.clone(), args.clone()))
                        {
                            out_cls.push((name.clone(), args.clone()));
                        }
                    }
                }
                if is_func_tpl && gt + 1 < n && tokens[gt + 1].kind == TokKind::Punct('(') {
                    if let Some(idxs) = templated_funcs.get(name) {
                        let has_unbound = args.iter().any(|a| arg_has_unbound_tparam(a, &hierarchy.known_types));
                        let matches_arity = idxs.iter().any(|&idx| funcs_ref[idx].template_params.len() == args.len());
                        if matches_arity
                            && !has_unbound
                            && seen_fn.insert((name.clone(), args.clone()))
                        {
                            out_fn.push((name.clone(), args));
                        }
                    }
                }
            }
        };

        // Round 0 seed: generic bases + all source files; rounds 1..3 scan newly generated specialized bodies
        let mut pending_bodies: Vec<Vec<Token>> = parsed_files.iter().map(|(_, _, t)| t.clone()).collect();
        let mut initial_cls: Vec<(String, Vec<TemplateArg>)> = Vec::new();
        for (_derived, base, args) in &hierarchy.generic_bases {
            if let Some(params) = hierarchy.type_template_params.get(base) {
                if params.len() == args.len()
                    && !args.iter().any(|a| arg_has_unbound_tparam(a, &hierarchy.known_types))
                    && seen_class_insts.insert((base.clone(), args.clone()))
                {
                    initial_cls.push((base.clone(), args.clone()));
                }
            }
        }

        for round in 0..3 {
            if total_instantiated >= MAX_INSTANTIATIONS {
                break;
            }
            let mut round_cls = if round == 0 {
                std::mem::take(&mut initial_cls)
            } else {
                Vec::new()
            };
            let mut round_fn = Vec::new();
            for toks in &pending_bodies {
                scan_tokens_for_insts(
                    toks,
                    hierarchy,
                    funcs,
                    &mut seen_class_insts,
                    &mut seen_func_insts,
                    &mut round_cls,
                    &mut round_fn,
                );
            }
            pending_bodies.clear();
            if round_cls.is_empty() && round_fn.is_empty() {
                break;
            }

            let mut new_funcs: Vec<FuncDef> = Vec::new();
            let base_funcs_len = funcs.len();

            // 1. Instantiate class/struct templates
            for (base_ty, args) in &round_cls {
                if total_instantiated >= MAX_INSTANTIATIONS {
                    break;
                }
                let Some(params) = hierarchy.type_template_params.get(base_ty).cloned() else {
                    continue;
                };
                if params.len() != args.len() {
                    continue;
                }
                let spec_ty = Self::format_specialized_name(base_ty, args);
                hierarchy.register_type(&spec_ty);
                hierarchy.add_edge(&spec_ty, base_ty);
                let subst: HashMap<String, TemplateArg> = params.into_iter().zip(args.iter().cloned()).collect();

                // Propagate substituted class field types into the specialization
                let base_fields: Vec<(String, String)> = hierarchy
                    .class_field_types
                    .iter()
                    .filter(|((owner, _), _)| owner == base_ty)
                    .map(|((_, fld), fty)| (fld.clone(), fty.clone()))
                    .collect();
                for (fld, fty) in base_fields {
                    let resolved_fty = match subst.get(&fty) {
                        Some(TemplateArg::Type(t)) => t.clone(),
                        _ => fty,
                    };
                    hierarchy.class_field_types.insert((spec_ty.clone(), fld), resolved_fty);
                }

                for f in &funcs[..base_funcs_len] {
                    if f.enclosing_type.as_deref() == Some(base_ty.as_str()) {
                        let mut cloned = f.clone();
                        cloned.enclosing_type = Some(spec_ty.clone());
                        cloned.template_params.clear();
                        cloned.body = Self::substitute_template_tokens(&f.body, &subst);
                        cloned.param_types = f
                            .param_types
                            .iter()
                            .map(|pt| {
                                pt.as_ref().map(|t| match subst.get(t) {
                                    Some(TemplateArg::Type(rep)) => rep.clone(),
                                    _ => t.clone(),
                                })
                            })
                            .collect();
                        pending_bodies.push(cloned.body.clone());
                        new_funcs.push(cloned);
                    }
                }
                total_instantiated += 1;
            }

            // 2. Instantiate free & member function templates
            for (fn_name, args) in &round_fn {
                if total_instantiated >= MAX_INSTANTIATIONS {
                    break;
                }
                if let Some(idxs) = templated_funcs.get(fn_name) {
                    let spec_fn_name = Self::format_specialized_name(fn_name, args);
                    for &idx in idxs {
                        let f = &funcs[idx];
                        if f.template_params.len() != args.len() {
                            continue;
                        }
                        let subst: HashMap<String, TemplateArg> = f
                            .template_params
                            .iter()
                            .cloned()
                            .zip(args.iter().cloned())
                            .collect();
                        let mut cloned = f.clone();
                        cloned.name = spec_fn_name.clone();
                        cloned.template_params.clear();
                        cloned.body = Self::substitute_template_tokens(&f.body, &subst);
                        cloned.param_types = f
                            .param_types
                            .iter()
                            .map(|pt| {
                                pt.as_ref().map(|t| match subst.get(t) {
                                    Some(TemplateArg::Type(rep)) => rep.clone(),
                                    _ => t.clone(),
                                })
                            })
                            .collect();
                        pending_bodies.push(cloned.body.clone());
                        new_funcs.push(cloned);
                        total_instantiated += 1;
                    }
                }
            }

            funcs.append(&mut new_funcs);
        }

        // Link generic derived classes (`class Derived : public Base<WeakPolicy>`) to their specialized base
        let gbases = hierarchy.generic_bases.clone();
        for (derived, base, args) in gbases {
            let spec_base = Self::format_specialized_name(&base, &args);
            if hierarchy.known_types.contains(&spec_base) {
                hierarchy.add_edge(&derived, &spec_base);
            } else {
                hierarchy.add_edge(&derived, &base);
            }
        }

        total_instantiated
    }

    /// Collects interprocedural constructor dependency-injection arguments across all files
    /// (`new DigestService(new SafeProvider())`, `DigestService::new(SafeProvider::new())`,
    /// `DigestService svc(safe);`, Python `DigestService(SafeProvider())`) so methods on
    /// `DigestService` resolve `this.provider` accurately against injected concrete types.
    fn collect_ctor_di_injections(
        parsed_files: &[(String, SourceLang, Vec<Token>)],
        hierarchy: &mut TypeHierarchy,
    ) {
        if hierarchy.ctor_field_params.is_empty() {
            return;
        }
        let ctor_classes: HashSet<String> = hierarchy
            .ctor_field_params
            .keys()
            .map(|(cls, _)| cls.clone())
            .collect();

        for (_file, _lang, tokens) in parsed_files {
            let n = tokens.len();
            // Quick per-file concrete local type table for variable arguments like `SafeProvider p = new SafeProvider(); new Svc(p);`
            let mut local_concrete: HashMap<String, String> = HashMap::new();
            for i in 0..n {
                if Self::is_assignment_at(tokens, i) {
                    if let Some(TokKind::Ident(lhs)) = tokens.get(i - 1).map(|t| &t.kind) {
                        if let Some(cty) = Self::infer_rhs_concrete_type(&tokens[i + 1..], &HashMap::new(), hierarchy) {
                            local_concrete.insert(lhs.clone(), cty);
                        }
                    }
                }
                // Stack decl `SafeProvider sp;`
                if i + 2 < n && matches!(tokens[i + 2].kind, TokKind::Punct(';') | TokKind::Punct('(')) {
                    if let (TokKind::Ident(ty), TokKind::Ident(var)) = (&tokens[i].kind, &tokens[i + 1].kind) {
                        if hierarchy.known_types.contains(ty) && !Self::is_keyword(var) {
                            local_concrete.insert(var.clone(), ty.clone());
                        }
                    }
                }

                // Detect `new C(args)`, `C::new(args)`, `C(args)` (or C++ `C var(args)`)
                let Some(TokKind::Ident(cls)) = tokens.get(i).map(|t| &t.kind) else {
                    continue;
                };
                if !ctor_classes.contains(cls) {
                    continue;
                }
                // Find the argument list `(` belonging to this constructor
                let open_p = if i + 1 < n && tokens[i + 1].kind == TokKind::Punct('(') {
                    Some(i + 1)
                } else if i + 3 < n
                    && matches!(&tokens[i + 1].kind, TokKind::Op(op) if op == "::")
                    && matches!(&tokens[i + 2].kind, TokKind::Ident(m) if m == "new")
                    && tokens[i + 3].kind == TokKind::Punct('(')
                {
                    Some(i + 3)
                } else if i + 2 < n
                    && matches!(tokens[i + 1].kind, TokKind::Ident(_))
                    && tokens[i + 2].kind == TokKind::Punct('(')
                {
                    // C++ direct constructor declaration: `DigestService svc(arg);`
                    Some(i + 2)
                } else {
                    None
                };
                let Some(op) = open_p else { continue };
                // Skip constructor definition itself (`DigestService(HashProvider p) {`)
                let Some(cp) = Self::find_matching(tokens, op, '(', ')') else { continue };
                if tokens.get(cp + 1).is_some_and(|t| matches!(t.kind, TokKind::Punct('{') | TokKind::Punct(':'))) {
                    continue;
                }
                let args = Self::split_call_args(&tokens[op + 1..cp]);
                let empty_vt = HashMap::new();
                for (a_idx, arg) in args.iter().enumerate() {
                    if let Some(field_name) = hierarchy.ctor_field_params.get(&(cls.clone(), a_idx)).cloned() {
                        let injected = Self::infer_rhs_concrete_type(arg, &empty_vt, hierarchy).or_else(|| {
                            arg.iter()
                                .find_map(|t| match &t.kind {
                                    TokKind::Ident(v) => local_concrete.get(v).cloned(),
                                    _ => None,
                                })
                        });
                        if let Some(inj_ty) = injected {
                            let entry = hierarchy
                                .ctor_injected_field_types
                                .entry((cls.clone(), field_name))
                                .or_default();
                            if !entry.contains(&inj_ty) {
                                entry.push(inj_ty);
                            }
                        }
                    }
                }
            }
        }
    }

    fn substitute_template_tokens(body: &[Token], subst: &HashMap<String, TemplateArg>) -> Vec<Token> {
        body.iter()
            .map(|tok| match &tok.kind {
                TokKind::Ident(id) => match subst.get(id) {
                    Some(TemplateArg::Type(rep)) => Token {
                        kind: TokKind::Ident(rep.clone()),
                        line: tok.line,
                        indent: tok.indent,
                    },
                    Some(TemplateArg::Int(v)) => Token {
                        kind: TokKind::IntLit(*v),
                        line: tok.line,
                        indent: tok.indent,
                    },
                    None => tok.clone(),
                },
                _ => tok.clone(),
            })
            .collect()
    }

    fn extract_type_hierarchy_and_functions(
        file: &str,
        lang: SourceLang,
        tokens: &[Token],
        hierarchy: &mut TypeHierarchy,
    ) -> (Vec<FuncDef>, Vec<(usize, usize)>) {
        // First pass: map enclosing type ranges `(start_tok_idx, end_tok_idx, type_name)`
        // and extract inheritance edges (`extends`, `implements`, C++ `:`, Python `(Base)`,
        // Rust `impl Trait for Type`, Go structural `type Name interface { ... }`), template params,
        // and class field types.
        let n = tokens.len();
        let mut type_scopes: Vec<(usize, usize, String)> = Vec::new();
        let mut extracted_ranges: Vec<(usize, usize)> = Vec::new();

        let mut scan = 0usize;
        while scan < n {
            if lang.is_python() {
                if matches!(&tokens[scan].kind, TokKind::Ident(k) if k == "class") && scan + 1 < n {
                    if let TokKind::Ident(cls_name) = &tokens[scan + 1].kind {
                        hierarchy.register_type(cls_name);
                        let cls_indent = tokens[scan].indent;
                        let mut cur = scan + 2;
                        if cur < n && matches!(tokens[cur].kind, TokKind::Punct('(')) {
                            if let Some(close_p) = Self::find_matching(tokens, cur, '(', ')') {
                                for tok in &tokens[cur + 1..close_p] {
                                    if let TokKind::Ident(base) = &tok.kind {
                                        if !Self::is_keyword(base) && base != "object" && base != "ABC" {
                                            hierarchy.add_edge(cls_name, base);
                                        }
                                    }
                                }
                                cur = close_p + 1;
                            }
                        }
                        while cur < n && !matches!(tokens[cur].kind, TokKind::Punct(':')) {
                            cur += 1;
                        }
                        if cur < n {
                            let body_start = cur + 1;
                            let mut body_end = body_start;
                            while body_end < n {
                                if tokens[body_end].line > tokens[cur].line && tokens[body_end].indent <= cls_indent {
                                    break;
                                }
                                body_end += 1;
                            }
                            type_scopes.push((body_start, body_end, cls_name.clone()));
                            extracted_ranges.push((scan, body_end));
                        }
                    }
                }
                scan += 1;
                continue;
            }

            // Go: `type Name interface { Method(...) ... }` and `type Name struct { ... }`
            if matches!(lang, SourceLang::Go)
                && matches!(&tokens[scan].kind, TokKind::Ident(k) if k == "type")
                && scan + 2 < n
            {
                if let TokKind::Ident(ty_name) = &tokens[scan + 1].kind {
                    if !Self::is_keyword(ty_name) {
                        let mut cur = scan + 2;
                        if cur < n && tokens[cur].kind == TokKind::Punct('[') {
                            if let Some(rb) = Self::find_matching(tokens, cur, '[', ']') {
                                cur = rb + 1;
                            }
                        }
                        if cur + 1 < n
                            && matches!(&tokens[cur].kind, TokKind::Ident(k) if k == "interface")
                            && tokens[cur + 1].kind == TokKind::Punct('{')
                        {
                            hierarchy.register_type(ty_name);
                            if let Some(b_close) = Self::find_matching(tokens, cur + 1, '{', '}') {
                                let mut methods = Vec::new();
                                let mut k = cur + 2;
                                while k + 1 < b_close {
                                    if let TokKind::Ident(m_name) = &tokens[k].kind {
                                        if tokens[k + 1].kind == TokKind::Punct('(') && !Self::is_keyword(m_name) {
                                            methods.push(m_name.clone());
                                            if let Some(cp) = Self::find_matching(tokens, k + 1, '(', ')') {
                                                k = cp + 1;
                                                continue;
                                            }
                                        }
                                    }
                                    k += 1;
                                }
                                if !methods.is_empty() {
                                    hierarchy.go_interfaces.insert(ty_name.clone(), methods);
                                }
                            }
                        } else if cur + 1 < n
                            && matches!(&tokens[cur].kind, TokKind::Ident(k) if k == "struct")
                            && tokens[cur + 1].kind == TokKind::Punct('{')
                        {
                            hierarchy.register_type(ty_name);
                            if let Some(b_close) = Self::find_matching(tokens, cur + 1, '{', '}') {
                                // Embedded struct inheritance & field types inside Go struct
                                let mut k = cur + 2;
                                while k < b_close {
                                    let line_no = tokens[k].line;
                                    let mut line_end = k;
                                    while line_end < b_close && tokens[line_end].line == line_no {
                                        line_end += 1;
                                    }
                                    let all_idents: Vec<String> = tokens[k..line_end]
                                        .iter()
                                        .filter_map(|t| match &t.kind {
                                            TokKind::Ident(s) => Some(s.clone()),
                                            _ => None,
                                        })
                                        .collect();
                                    // Embedded struct/interface has ONLY a single identifier on the line (no primitive type after it!)
                                    if all_idents.len() == 1 && !Self::is_keyword(&all_idents[0]) {
                                        hierarchy.add_edge(ty_name, &all_idents[0]);
                                    } else if all_idents.len() >= 2 && !Self::is_keyword(&all_idents[0]) {
                                        let fty = all_idents[all_idents.len() - 1].clone();
                                        hierarchy
                                            .class_field_types
                                            .insert((ty_name.clone(), all_idents[0].clone()), fty);
                                    }
                                    k = line_end;
                                }
                            }
                        }
                    }
                }
                scan += 1;
                continue;
            }

            if matches!(lang, SourceLang::Rust)
                && matches!(&tokens[scan].kind, TokKind::Ident(k) if k == "impl")
            {
                let mut cur = scan + 1;
                let mut impl_tparams = Vec::new();
                if cur < n && matches!(tokens[cur].kind, TokKind::Punct('<')) {
                    if let Some(gt) = Self::find_matching_angle(tokens, cur) {
                        impl_tparams = Self::parse_template_param_names(&tokens[cur + 1..gt]);
                        cur = gt + 1;
                    }
                }
                if cur < n {
                    if let TokKind::Ident(first_ty) = &tokens[cur].kind {
                        let mut p = cur + 1;
                        if p < n && matches!(tokens[p].kind, TokKind::Punct('<')) {
                            if let Some(gt) = Self::find_matching_angle(tokens, p) {
                                p = gt + 1;
                            }
                        }
                        let owner_ty = if p + 1 < n && matches!(&tokens[p].kind, TokKind::Ident(k) if k == "for") {
                            if let TokKind::Ident(target_ty) = &tokens[p + 1].kind {
                                hierarchy.add_edge(target_ty, first_ty);
                                p += 2;
                                target_ty.clone()
                            } else {
                                hierarchy.register_type(first_ty);
                                first_ty.clone()
                            }
                        } else {
                            hierarchy.register_type(first_ty);
                            first_ty.clone()
                        };
                        if !impl_tparams.is_empty() {
                            hierarchy.type_template_params.entry(owner_ty.clone()).or_insert(impl_tparams);
                        }
                        while p < n && !matches!(tokens[p].kind, TokKind::Punct('{') | TokKind::Punct(';')) {
                            p += 1;
                        }
                        if p < n && matches!(tokens[p].kind, TokKind::Punct('{')) {
                            if let Some(b_close) = Self::find_matching(tokens, p, '{', '}') {
                                type_scopes.push((p + 1, b_close, owner_ty));
                            }
                        }
                    }
                }
                scan += 1;
                continue;
            }

            // Java / TS / JS / C++ / Rust: `class|interface|struct|trait Name[<T>] [extends/implements/: Bases] { ... }`
            let is_type_kw = matches!(
                &tokens[scan].kind,
                TokKind::Ident(k) if matches!(k.as_str(), "class" | "interface" | "struct" | "trait")
            );
            if is_type_kw && scan + 1 < n {
                if let TokKind::Ident(ty_name) = &tokens[scan + 1].kind {
                    if !Self::is_keyword(ty_name) {
                        hierarchy.register_type(ty_name);
                        let mut tparams = if matches!(lang, SourceLang::Cpp) {
                            Self::extract_preceding_cpp_template_params(tokens, scan)
                        } else {
                            Vec::new()
                        };
                        let mut cur = scan + 2;
                        if cur < n && matches!(tokens[cur].kind, TokKind::Punct('<')) {
                            if let Some(gt) = Self::find_matching_angle(tokens, cur) {
                                if tparams.is_empty() {
                                    tparams = Self::parse_template_param_names(&tokens[cur + 1..gt]);
                                }
                                cur = gt + 1;
                            }
                        }
                        if !tparams.is_empty() {
                            hierarchy.type_template_params.insert(ty_name.clone(), tparams);
                        }
                        let mut b_open = cur;
                        let mut reading_bases = false;
                        while b_open < n && !matches!(tokens[b_open].kind, TokKind::Punct('{') | TokKind::Punct(';')) {
                            match &tokens[b_open].kind {
                                TokKind::Ident(k) if k == "extends" || k == "implements" => {
                                    reading_bases = true;
                                }
                                TokKind::Punct(':') if matches!(lang, SourceLang::Cpp) => {
                                    reading_bases = true;
                                }
                                TokKind::Ident(base)
                                    if reading_bases
                                        && !matches!(base.as_str(), "public" | "private" | "protected" | "virtual" | "final")
                                        && !Self::is_keyword(base) =>
                                {
                                    // If base is generic `Base<WeakPolicy>`, record in `generic_bases` so
                                    // `monomorphize_templates` links `Derived -> Base<WeakPolicy>` directly first
                                    if b_open + 1 < n && tokens[b_open + 1].kind == TokKind::Punct('<') {
                                        if let Some(gt) = Self::find_matching_angle(tokens, b_open + 1) {
                                            if let Some(targs) = Self::parse_template_args(&tokens[b_open + 2..gt]) {
                                                hierarchy.generic_bases.push((ty_name.clone(), base.clone(), targs));
                                            } else {
                                                hierarchy.add_edge(ty_name, base);
                                            }
                                            b_open = gt + 1;
                                            continue;
                                        }
                                    }
                                    hierarchy.add_edge(ty_name, base);
                                }
                                _ => {}
                            }
                            if b_open - cur > 48 {
                                break;
                            }
                            b_open += 1;
                        }
                        if b_open < n && matches!(tokens[b_open].kind, TokKind::Punct('{')) {
                            if let Some(b_close) = Self::find_matching(tokens, b_open, '{', '}') {
                                Self::extract_class_field_types(file, ty_name, lang, &tokens[b_open + 1..b_close], hierarchy);
                                type_scopes.push((b_open + 1, b_close, ty_name.clone()));
                                extracted_ranges.push((scan, b_close + 1));
                            }
                        }
                    }
                }
            }
            scan += 1;
        }

        let enclosing_for = |tok_idx: usize| -> Option<String> {
            // Innermost enclosing class/impl scope containing `tok_idx`
            type_scopes
                .iter()
                .filter(|(s, e, _)| tok_idx >= *s && tok_idx < *e)
                .min_by_key(|(s, e, _)| e - s)
                .map(|(_, _, name)| name.clone())
        };

        // Populate class-scoped field taints (`this.field = "MD5"`, `self.field = "MD5"`, `this->field = "MD5"`)
        // strictly keyed by `(enclosing_type, field)` so unrelated classes never bleed into each other.
        for idx in 0..n.saturating_sub(4) {
            if matches!(&tokens[idx].kind, TokKind::Ident(k) if k == "this" || k == "self")
                && (tokens[idx + 1].kind == TokKind::Punct('.')
                    || matches!(&tokens[idx + 1].kind, TokKind::Op(op) if op == "->"))
                && tokens[idx + 3].kind == TokKind::Punct('=')
            {
                if let Some(cls) = enclosing_for(idx) {
                    if let TokKind::Ident(field) = &tokens[idx + 2].kind {
                        if !Self::is_keyword(field) {
                            let ln = tokens[idx + 2].line;
                            match &tokens[idx + 4].kind {
                                TokKind::StrLit(s) => {
                                    if let Some(kind) = Self::classify_algorithm_literal(s) {
                                        hierarchy.class_field_taints.insert(
                                            (cls.clone(), field.clone()),
                                            TaintOrigin {
                                                kind,
                                                trace: vec![format!("{}:{} (class {} field {} = \"{}\")", file, ln, cls, field, s)],
                                            },
                                        );
                                    }
                                }
                                TokKind::IntLit(v) => {
                                    if let Some(kind) = Self::classify_keysize_literal(*v) {
                                        hierarchy.class_field_taints.insert(
                                            (cls.clone(), field.clone()),
                                            TaintOrigin {
                                                kind,
                                                trace: vec![format!("{}:{} (class {} field {} = {})", file, ln, cls, field, v)],
                                            },
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }

        let mut funcs = Vec::new();
        let mut i = 0usize;

        while i < n {
            // 1. Python: `def name(params): <indented body>`
            if lang.is_python() {
                if matches!(&tokens[i].kind, TokKind::Ident(k) if k == "def") && i + 2 < n {
                    if let TokKind::Ident(name) = &tokens[i + 1].kind {
                        if matches!(tokens[i + 2].kind, TokKind::Punct('(')) {
                            let def_indent = tokens[i].indent;
                            if let Some(close_paren) = Self::find_matching(tokens, i + 2, '(', ')') {
                                let (params, param_types) = Self::parse_params_with_types(&tokens[i + 3..close_paren], lang);
                                let mut colon_idx = close_paren + 1;
                                while colon_idx < n && !matches!(tokens[colon_idx].kind, TokKind::Punct(':')) {
                                    colon_idx += 1;
                                }
                                if colon_idx < n {
                                    let body_start = colon_idx + 1;
                                    let mut body_end = body_start;
                                    while body_end < n {
                                        if tokens[body_end].line > tokens[colon_idx].line
                                            && tokens[body_end].indent <= def_indent
                                        {
                                            break;
                                        }
                                        body_end += 1;
                                    }
                                    let enc = enclosing_for(i);
                                    // Record Python `__init__` constructor DI bindings: `self.field = param`
                                    if name == "__init__" {
                                        if let Some(ref cls) = enc {
                                            let body_slice = &tokens[body_start..body_end];
                                            for k in 0..body_slice.len().saturating_sub(4) {
                                                if matches!(&body_slice[k].kind, TokKind::Ident(s) if s == "self")
                                                    && body_slice[k + 1].kind == TokKind::Punct('.')
                                                    && body_slice[k + 3].kind == TokKind::Punct('=')
                                                {
                                                    if let (TokKind::Ident(fld), TokKind::Ident(rhs_p)) =
                                                        (&body_slice[k + 2].kind, &body_slice[k + 4].kind)
                                                    {
                                                        if let Some(pidx) = params.iter().position(|p| p == rhs_p) {
                                                            hierarchy.ctor_field_params.insert((cls.clone(), pidx), fld.clone());
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    extracted_ranges.push((i, body_end));
                                    funcs.push(FuncDef {
                                        name: name.clone(),
                                        enclosing_type: enc,
                                        file: file.to_string(),
                                        lang,
                                        params,
                                        param_types,
                                        template_params: Vec::new(),
                                        body: tokens[body_start..body_end].to_vec(),
                                    });
                                    i = body_start;
                                    continue;
                                }
                            }
                        }
                    }
                }
                i += 1;
                continue;
            }

            // 2. Rust `fn`, Go `func [(recv)]`, JS/TS `function`
            let kw_match = match &tokens[i].kind {
                TokKind::Ident(k) => {
                    (matches!(lang, SourceLang::Rust) && k == "fn")
                        || (matches!(lang, SourceLang::Go) && k == "func")
                        || (matches!(lang, SourceLang::JavaScript | SourceLang::TypeScript) && k == "function")
                }
                _ => false,
            };

            if kw_match {
                let mut cur = i + 1;
                let mut go_recv_type: Option<String> = None;
                if matches!(lang, SourceLang::Go) && cur < n && matches!(tokens[cur].kind, TokKind::Punct('(')) {
                    if let Some(rc_end) = Self::find_matching(tokens, cur, '(', ')') {
                        go_recv_type = tokens[cur + 1..rc_end].iter().rev().find_map(|t| match &t.kind {
                            TokKind::Ident(s) if !Self::is_keyword(s) => Some(s.clone()),
                            _ => None,
                        });
                        if let Some(ref rt) = go_recv_type {
                            hierarchy.register_type(rt);
                        }
                        cur = rc_end + 1;
                    }
                }
                if cur < n {
                    if let TokKind::Ident(name) = &tokens[cur].kind {
                        let mut p_open = cur + 1;
                        let mut fn_tparams = Vec::new();
                        if p_open < n && matches!(tokens[p_open].kind, TokKind::Punct('<')) {
                            if let Some(gt) = Self::find_matching_angle(tokens, p_open) {
                                fn_tparams = Self::parse_template_param_names(&tokens[p_open + 1..gt]);
                                p_open = gt + 1;
                            }
                        } else if matches!(lang, SourceLang::Go) && p_open < n && matches!(tokens[p_open].kind, TokKind::Punct('[')) {
                            if let Some(rb) = Self::find_matching(tokens, p_open, '[', ']') {
                                fn_tparams = Self::parse_template_param_names(&tokens[p_open + 1..rb]);
                                p_open = rb + 1;
                            }
                        }
                        if p_open < n && matches!(tokens[p_open].kind, TokKind::Punct('(')) {
                            if let Some(p_close) = Self::find_matching(tokens, p_open, '(', ')') {
                                let (params, param_types) = Self::parse_params_with_types(&tokens[p_open + 1..p_close], lang);
                                let mut b_open = p_close + 1;
                                while b_open < n
                                    && !matches!(tokens[b_open].kind, TokKind::Punct('{') | TokKind::Punct(';'))
                                {
                                    b_open += 1;
                                }
                                if b_open < n && matches!(tokens[b_open].kind, TokKind::Punct('{')) {
                                    if let Some(b_close) = Self::find_matching(tokens, b_open, '{', '}') {
                                        extracted_ranges.push((i, b_close + 1));
                                        funcs.push(FuncDef {
                                            name: name.clone(),
                                            enclosing_type: go_recv_type.or_else(|| enclosing_for(i)),
                                            file: file.to_string(),
                                            lang,
                                            params,
                                            param_types,
                                            template_params: fn_tparams,
                                            body: tokens[b_open + 1..b_close].to_vec(),
                                        });
                                        i = b_open + 1;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 3. JS/TS arrow functions
            if matches!(lang, SourceLang::JavaScript | SourceLang::TypeScript) {
                if let TokKind::Ident(name) = &tokens[i].kind {
                    if !Self::is_keyword(name)
                        && i + 2 < n
                        && matches!(tokens[i + 1].kind, TokKind::Punct('='))
                    {
                        let mut p_open = i + 2;
                        if p_open < n && matches!(&tokens[p_open].kind, TokKind::Ident(k) if k == "async") {
                            p_open += 1;
                        }
                        if p_open < n && matches!(tokens[p_open].kind, TokKind::Punct('(')) {
                            if let Some(p_close) = Self::find_matching(tokens, p_open, '(', ')') {
                                let mut arrow = p_close + 1;
                                if arrow < n && matches!(tokens[arrow].kind, TokKind::Punct(':')) {
                                    arrow += 1;
                                    while arrow < n && !matches!(&tokens[arrow].kind, TokKind::Op(op) if op == "=>") {
                                        arrow += 1;
                                    }
                                }
                                if arrow < n && matches!(&tokens[arrow].kind, TokKind::Op(op) if op == "=>") {
                                    let (params, param_types) = Self::parse_params_with_types(&tokens[p_open + 1..p_close], lang);
                                    if arrow + 1 < n && matches!(tokens[arrow + 1].kind, TokKind::Punct('{')) {
                                        if let Some(b_close) = Self::find_matching(tokens, arrow + 1, '{', '}') {
                                            extracted_ranges.push((i, b_close + 1));
                                            funcs.push(FuncDef {
                                                name: name.clone(),
                                                enclosing_type: enclosing_for(i),
                                                file: file.to_string(),
                                                lang,
                                                params,
                                                param_types,
                                                template_params: Vec::new(),
                                                body: tokens[arrow + 2..b_close].to_vec(),
                                            });
                                            i = arrow + 2;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 4. Java / C / C++ / TS class methods & free functions (including C++ `template<...>` and out-of-line `Cls<T>::method`)
            if matches!(
                lang,
                SourceLang::Java | SourceLang::C | SourceLang::Cpp | SourceLang::TypeScript | SourceLang::JavaScript
            ) {
                if let TokKind::Ident(name) = &tokens[i].kind {
                    if !Self::is_control_keyword(name)
                        && !Self::is_keyword(name)
                        && i + 1 < n
                        && (matches!(tokens[i + 1].kind, TokKind::Punct('('))
                            || (matches!(lang, SourceLang::TypeScript) && tokens[i + 1].kind == TokKind::Punct('<')))
                    {
                        let prev_blocks_def = i > 0
                            && matches!(
                                &tokens[i - 1].kind,
                                TokKind::Punct('.') | TokKind::Punct('=') | TokKind::Punct(',') | TokKind::Punct('(')
                            );
                        let prev_is_return = i > 0
                            && matches!(&tokens[i - 1].kind, TokKind::Ident(k) if k == "return" || k == "new" || k == "throw" || k == "await");
                        if !prev_blocks_def && !prev_is_return {
                            // Support C++ out-of-line method definitions: `ClassName::method(...)` or `ClassName<T>::method(...)`
                            let cpp_owner = if matches!(lang, SourceLang::Cpp)
                                && i >= 2
                                && matches!(&tokens[i - 1].kind, TokKind::Op(op) if op == "::")
                            {
                                if let TokKind::Ident(owner) = &tokens[i - 2].kind {
                                    hierarchy.register_type(owner);
                                    Some(owner.clone())
                                } else if tokens[i - 2].kind == TokKind::Punct('>') {
                                    // Walk back across `<...>` to find `ClassName`
                                    let mut depth = 0usize;
                                    let mut k = i - 2;
                                    let mut found_owner = None;
                                    while k > 0 {
                                        if tokens[k].kind == TokKind::Punct('>') {
                                            depth += 1;
                                        } else if tokens[k].kind == TokKind::Punct('<') {
                                            depth = depth.saturating_sub(1);
                                            if depth == 0 && k > 0 {
                                                if let TokKind::Ident(owner) = &tokens[k - 1].kind {
                                                    hierarchy.register_type(owner);
                                                    found_owner = Some(owner.clone());
                                                }
                                                break;
                                            }
                                        }
                                        k -= 1;
                                    }
                                    found_owner
                                } else {
                                    None
                                }
                            } else {
                                None
                            };

                            let mut p_open = i + 1;
                            let mut fn_tparams = if matches!(lang, SourceLang::Cpp) && cpp_owner.is_none() && enclosing_for(i).is_none() {
                                Self::extract_preceding_cpp_template_params(tokens, i)
                            } else {
                                Vec::new()
                            };
                            if matches!(lang, SourceLang::TypeScript) && tokens[p_open].kind == TokKind::Punct('<') {
                                if let Some(gt) = Self::find_matching_angle(tokens, p_open) {
                                    fn_tparams = Self::parse_template_param_names(&tokens[p_open + 1..gt]);
                                    p_open = gt + 1;
                                }
                            }

                            if p_open < n && matches!(tokens[p_open].kind, TokKind::Punct('(')) {
                                if let Some(p_close) = Self::find_matching(tokens, p_open, '(', ')') {
                                    let mut b_open = p_close + 1;
                                    let mut ok = true;
                                    // Track C++ constructor member initializer list `: field(param)`
                                    let mut ctor_init_start: Option<usize> = None;
                                    while b_open < n && !matches!(tokens[b_open].kind, TokKind::Punct('{')) {
                                        match &tokens[b_open].kind {
                                            TokKind::Punct(';') | TokKind::Punct('=') => {
                                                ok = false;
                                                break;
                                            }
                                            TokKind::Punct(':') if matches!(lang, SourceLang::Cpp) && ctor_init_start.is_none() => {
                                                ctor_init_start = Some(b_open + 1);
                                                b_open += 1;
                                            }
                                            TokKind::Op(op) if op == "=>" => {
                                                ok = false;
                                                break;
                                            }
                                            _ => {
                                                if b_open - p_close > 32 {
                                                    ok = false;
                                                    break;
                                                }
                                                b_open += 1;
                                            }
                                        }
                                    }
                                    if ok && b_open < n && matches!(tokens[b_open].kind, TokKind::Punct('{')) {
                                        if let Some(b_close) = Self::find_matching(tokens, b_open, '{', '}') {
                                            let (params, param_types) = Self::parse_params_with_types(&tokens[p_open + 1..p_close], lang);
                                            let enc = cpp_owner.or_else(|| enclosing_for(i));

                                            // Record constructor DI bindings (`this.field = param` or C++ `: field(param)`)
                                            if let Some(ref cls) = enc {
                                                let is_ctor = name == cls || name == "constructor" || name == "__init__";
                                                if is_ctor {
                                                    if let Some(init_s) = ctor_init_start {
                                                        let init_slice = &tokens[init_s..b_open];
                                                        for k in 0..init_slice.len().saturating_sub(3) {
                                                            if let (
                                                                TokKind::Ident(fld),
                                                                TokKind::Punct('('),
                                                                TokKind::Ident(arg_p),
                                                            ) = (&init_slice[k].kind, &init_slice[k + 1].kind, &init_slice[k + 2].kind)
                                                            {
                                                                if let Some(pidx) = params.iter().position(|p| p == arg_p) {
                                                                    hierarchy.ctor_field_params.insert((cls.clone(), pidx), fld.clone());
                                                                }
                                                            }
                                                        }
                                                    }
                                                    let body_slice = &tokens[b_open + 1..b_close];
                                                    for k in 0..body_slice.len().saturating_sub(4) {
                                                        if matches!(&body_slice[k].kind, TokKind::Ident(s) if s == "this" || s == "self")
                                                            && (body_slice[k + 1].kind == TokKind::Punct('.')
                                                                || matches!(&body_slice[k + 1].kind, TokKind::Op(op) if op == "->"))
                                                            && body_slice[k + 3].kind == TokKind::Punct('=')
                                                        {
                                                            if let (TokKind::Ident(fld), TokKind::Ident(rhs_p)) =
                                                                (&body_slice[k + 2].kind, &body_slice[k + 4].kind)
                                                            {
                                                                if let Some(pidx) = params.iter().position(|p| p == rhs_p) {
                                                                    hierarchy.ctor_field_params.insert((cls.clone(), pidx), fld.clone());
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }

                                            extracted_ranges.push((i, b_close + 1));
                                            funcs.push(FuncDef {
                                                name: name.clone(),
                                                enclosing_type: enc,
                                                file: file.to_string(),
                                                lang,
                                                params,
                                                param_types,
                                                template_params: fn_tparams,
                                                body: tokens[b_open + 1..b_close].to_vec(),
                                            });
                                            i = b_open + 1;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            i += 1;
        }

        (funcs, extracted_ranges)
    }

    fn parse_params_with_types(param_tokens: &[Token], lang: SourceLang) -> (Vec<String>, Vec<Option<String>>) {
        let mut params = Vec::new();
        let mut types = Vec::new();
        let mut depth = 0usize;
        let mut seg_start = 0usize;

        for idx in 0..=param_tokens.len() {
            let is_comma = if idx < param_tokens.len() {
                match param_tokens[idx].kind {
                    TokKind::Punct('(' | '[' | '<' | '{') => {
                        depth += 1;
                        false
                    }
                    TokKind::Punct(')' | ']' | '>' | '}') => {
                        depth = depth.saturating_sub(1);
                        false
                    }
                    TokKind::Punct(',') if depth == 0 => true,
                    _ => false,
                }
            } else {
                true
            };

            if is_comma {
                let seg = &param_tokens[seg_start..idx];
                seg_start = idx + 1;
                if seg.is_empty() {
                    continue;
                }
                let (name, ty) = match lang {
                    // `name: &dyn Trait` / `name: Box<dyn Trait>` / `name: DigestEngine<WeakPolicy>`
                    SourceLang::Rust | SourceLang::TypeScript | SourceLang::JavaScript | SourceLang::Python => {
                        let p_name = seg
                            .iter()
                            .take_while(|t| !matches!(t.kind, TokKind::Punct(':') | TokKind::Punct('=')))
                            .filter_map(|t| match &t.kind {
                                TokKind::Ident(s) if !matches!(s.as_str(), "mut" | "ref" | "readonly" | "public" | "private" | "protected") => Some(s.clone()),
                                _ => None,
                            })
                            .next();
                        let p_ty = seg
                            .iter()
                            .position(|t| matches!(t.kind, TokKind::Punct(':')))
                            .and_then(|c_idx| {
                                let ty_end = seg[c_idx + 1..]
                                    .iter()
                                    .position(|t| matches!(t.kind, TokKind::Punct('=')))
                                    .map(|o| c_idx + 1 + o)
                                    .unwrap_or(seg.len());
                                Self::extract_type_expr_name(&seg[c_idx + 1..ty_end])
                            });
                        (p_name, p_ty)
                    }
                    // Go: `p HashProvider` or `p *LegacyHasher`
                    SourceLang::Go => {
                        let idents: Vec<String> = seg
                            .iter()
                            .filter_map(|t| match &t.kind {
                                TokKind::Ident(s) => Some(s.clone()),
                                _ => None,
                            })
                            .collect();
                        let p_name = idents.first().cloned();
                        let p_ty = if idents.len() >= 2 { idents.last().cloned() } else { None };
                        (p_name, p_ty)
                    }
                    // Java / C / C++: `const std::unique_ptr<BaseCipher>& p` / `DigestEngine<WeakPolicy> e` / `final HashProvider p`
                    SourceLang::Java | SourceLang::C | SourceLang::Cpp => {
                        let stop = seg
                            .iter()
                            .position(|t| matches!(t.kind, TokKind::Punct('=') | TokKind::Punct('[')))
                            .unwrap_or(seg.len());
                        let decl = &seg[..stop];
                        // Parameter name is the last Ident at angle-bracket depth 0
                        let mut ang = 0usize;
                        let mut last_top_ident: Option<(usize, String)> = None;
                        for (k, tok) in decl.iter().enumerate() {
                            match &tok.kind {
                                TokKind::Punct('<') => ang += 1,
                                TokKind::Punct('>') => ang = ang.saturating_sub(1),
                                TokKind::Ident(s) if ang == 0 && !Self::is_keyword(s) => {
                                    last_top_ident = Some((k, s.clone()));
                                }
                                _ => {}
                            }
                        }
                        if let Some((name_idx, p_name)) = last_top_ident {
                            let p_ty = if name_idx > 0 {
                                Self::extract_type_expr_name(&decl[..name_idx])
                            } else {
                                None
                            };
                            (Some(p_name), p_ty)
                        } else {
                            (None, None)
                        }
                    }
                };
                if let Some(p) = name {
                    if p != "self" && p != "this" && p != "cls" {
                        params.push(p);
                        types.push(ty);
                    }
                }
            }
        }
        (params, types)
    }

    // ─── Function Return-Value & Out-Parameter Side-Effect Inference ─────────

    #[allow(clippy::too_many_arguments)]
    fn infer_function_return_taint(
        func: &FuncDef,
        global_taints: &HashMap<String, TaintOrigin>,
        func_returns: &HashMap<String, TaintOrigin>,
        qualified_returns: &HashMap<(String, String), TaintOrigin>,
        func_side_effects: &HashMap<String, Vec<ParamSideEffect>>,
        qualified_side_effects: &HashMap<(String, String), Vec<ParamSideEffect>>,
        hierarchy: &TypeHierarchy,
    ) -> Option<TaintOrigin> {
        let mut var_types = Self::seed_var_types(func);
        let mut locals: HashMap<String, TaintOrigin> = HashMap::new();
        let mut alias_env = AliasEnv::default();
        let tokens = &func.body;
        let n = tokens.len();

        let mut paren_depth = 0usize;
        let mut branch_depth = 0usize;
        let py_base_indent = if func.lang.is_python() {
            tokens.iter().map(|t| t.indent).min().unwrap_or(0)
        } else {
            0
        };
        for i in 0..n {
            match tokens[i].kind {
                TokKind::Punct('(') => paren_depth += 1,
                TokKind::Punct(')') => paren_depth = paren_depth.saturating_sub(1),
                TokKind::Punct('{') if !func.lang.is_python() => branch_depth += 1,
                TokKind::Punct('}') if !func.lang.is_python() => branch_depth = branch_depth.saturating_sub(1),
                _ => {}
            }
            let allow_strong_clear = if func.lang.is_python() {
                tokens[i].indent <= py_base_indent
            } else {
                branch_depth == 0
            };
            if paren_depth == 0 {
                Self::try_register_typed_stack_decl(func, tokens, i, &mut var_types, &mut alias_env, hierarchy);
                if Self::is_assignment_at(tokens, i) {
                    Self::apply_assignment_at(
                        func,
                        tokens,
                        i,
                        allow_strong_clear,
                        &mut locals,
                        &mut var_types,
                        &mut alias_env,
                        global_taints,
                        func_returns,
                        qualified_returns,
                        hierarchy,
                    );
                } else {
                    Self::try_apply_call_mutations(
                        func,
                        tokens,
                        i,
                        &mut locals,
                        &var_types,
                        &mut alias_env,
                        global_taints,
                        func_returns,
                        qualified_returns,
                        func_side_effects,
                        qualified_side_effects,
                        hierarchy,
                    );
                }
            }
            if matches!(&tokens[i].kind, TokKind::Ident(k) if k == "return") && i + 1 < n {
                let ret_expr = Self::slice_statement_expr(&tokens[i + 1..], func.lang);
                if let Some(origin) = Self::eval_expr_taint(
                    ret_expr,
                    &func.file,
                    func.lang,
                    func.enclosing_type.as_deref(),
                    &locals,
                    &var_types,
                    &alias_env,
                    global_taints,
                    func_returns,
                    qualified_returns,
                    hierarchy,
                ) {
                    let mut trace = origin.trace;
                    let fn_label = match &func.enclosing_type {
                        Some(ty) => format!("{}::{}", ty, func.name),
                        None => func.name.clone(),
                    };
                    trace.push(format!("{}:{} (return from {})", func.file, tokens[i].line, fn_label));
                    return Some(TaintOrigin { kind: origin.kind, trace });
                }
            }
        }

        // Rust implicit final expression: `fn default_algo(&self) -> &'static str { "MD5" }`
        if matches!(func.lang, SourceLang::Rust) && !tokens.is_empty() {
            let last_idx = tokens.len() - 1;
            if !matches!(tokens[last_idx].kind, TokKind::Punct(';')) {
                let mut expr_start = last_idx;
                while expr_start > 0
                    && !matches!(tokens[expr_start - 1].kind, TokKind::Punct(';') | TokKind::Punct('{') | TokKind::Punct('}'))
                {
                    expr_start -= 1;
                }
                if let Some(origin) = Self::eval_expr_taint(
                    &tokens[expr_start..],
                    &func.file,
                    func.lang,
                    func.enclosing_type.as_deref(),
                    &locals,
                    &var_types,
                    &alias_env,
                    global_taints,
                    func_returns,
                    qualified_returns,
                    hierarchy,
                ) {
                    let mut trace = origin.trace;
                    let fn_label = match &func.enclosing_type {
                        Some(ty) => format!("{}::{}", ty, func.name),
                        None => func.name.clone(),
                    };
                    trace.push(format!("{}:{} (return from {})", func.file, tokens[expr_start].line, fn_label));
                    return Some(TaintOrigin { kind: origin.kind, trace });
                }
            }
        }
        None
    }

    /// Computes interprocedural out-parameter (`*out = "MD5"`) and parameter field/container mutation
    /// (`cfg.algo = "DES"`, `map.put("alg", "RC4")`, transitive `helper(cfg)`) summaries for `func`.
    #[allow(clippy::too_many_arguments)]
    fn infer_param_side_effects(
        func: &FuncDef,
        global_taints: &HashMap<String, TaintOrigin>,
        func_returns: &HashMap<String, TaintOrigin>,
        qualified_returns: &HashMap<(String, String), TaintOrigin>,
        func_side_effects: &HashMap<String, Vec<ParamSideEffect>>,
        qualified_side_effects: &HashMap<(String, String), Vec<ParamSideEffect>>,
        hierarchy: &TypeHierarchy,
    ) -> Vec<ParamSideEffect> {
        if func.params.is_empty() {
            return Vec::new();
        }
        let mut param_map: HashMap<String, usize> = HashMap::new();
        for (idx, p) in func.params.iter().enumerate() {
            param_map.insert(p.clone(), idx);
        }
        let mut var_types = Self::seed_var_types(func);
        let mut locals: HashMap<String, TaintOrigin> = HashMap::new();
        let mut alias_env = AliasEnv::default();
        let mut effects: Vec<ParamSideEffect> = Vec::new();
        let tokens = &func.body;
        let n = tokens.len();

        let mut paren_depth = 0usize;
        for i in 0..n {
            if tokens[i].kind == TokKind::Punct('(') {
                paren_depth += 1;
            } else if tokens[i].kind == TokKind::Punct(')') {
                paren_depth = paren_depth.saturating_sub(1);
            }
            if paren_depth != 0 {
                continue;
            }
            Self::try_register_typed_stack_decl(func, tokens, i, &mut var_types, &mut alias_env, hierarchy);

            if Self::is_assignment_at(tokens, i) {
                if let Some(target) = Self::extract_lhs_target(tokens, i, func.lang) {
                    let rhs = Self::slice_statement_expr(&tokens[i + 1..], func.lang);
                    // Track local alias to a parameter: `auto alias = param;`
                    if let LhsTarget::Var(ref lhs) = target {
                        if let Some(TokKind::Ident(rhs_id)) = rhs.first().map(|t| &t.kind) {
                            if let Some(&pidx) = param_map.get(rhs_id) {
                                param_map.insert(lhs.clone(), pidx);
                            }
                        }
                    }
                    if let Some(origin) = Self::eval_expr_taint(
                        rhs,
                        &func.file,
                        func.lang,
                        func.enclosing_type.as_deref(),
                        &locals,
                        &var_types,
                        &alias_env,
                        global_taints,
                        func_returns,
                        qualified_returns,
                        hierarchy,
                    ) {
                        match &target {
                            LhsTarget::Deref(ptr_var, _) => {
                                if let Some(&pidx) = param_map.get(ptr_var) {
                                    let mut trace = origin.trace.clone();
                                    trace.push(format!("{}:{} (*{} = ...)", func.file, tokens[i].line, ptr_var));
                                    effects.push(ParamSideEffect {
                                        param_idx: pidx,
                                        field: None,
                                        origin: TaintOrigin { kind: origin.kind.clone(), trace },
                                    });
                                }
                            }
                            LhsTarget::Field(obj_var, field) | LhsTarget::Index(obj_var, field) => {
                                if let Some(&pidx) = param_map.get(obj_var) {
                                    let mut trace = origin.trace.clone();
                                    trace.push(format!("{}:{} ({}.{} = ...)", func.file, tokens[i].line, obj_var, field));
                                    effects.push(ParamSideEffect {
                                        param_idx: pidx,
                                        field: Some(field.clone()),
                                        origin: TaintOrigin { kind: origin.kind.clone(), trace },
                                    });
                                }
                            }
                            LhsTarget::Var(_) => {}
                        }
                    }
                }
                Self::apply_assignment_at(
                    func,
                    tokens,
                    i,
                    false,
                    &mut locals,
                    &mut var_types,
                    &mut alias_env,
                    global_taints,
                    func_returns,
                    qualified_returns,
                    hierarchy,
                );
                continue;
            }

            // Detect container mutator calls on a parameter (`p.put("alg", "MD5")`) AND transitive callee side effects
            if matches!(tokens[i].kind, TokKind::Ident(_)) {
                let (qual_name, after_name) = Self::read_qualified_name(&tokens[i..]);
                let abs_open = i + after_name;
                if abs_open < n && tokens[abs_open].kind == TokKind::Punct('(') {
                    if let Some(abs_close) = Self::find_matching(tokens, abs_open, '(', ')') {
                        let args = Self::split_call_args(&tokens[abs_open + 1..abs_close]);
                        let bare = Self::member_tail(&qual_name);
                        let bare_low = bare.to_ascii_lowercase();

                        // Container mutator on parameter: `p.put("alg", "MD5")` / `p.push("DES")`
                        if let Some((recv, _)) = Self::split_last_member_sep(&qual_name) {
                            let recv_base = Self::member_tail(recv);
                            if let Some(&pidx) = param_map.get(recv_base) {
                                if matches!(bare_low.as_str(), "put" | "set" | "insert" | "emplace") && args.len() >= 2 {
                                    if let Some(key) = Self::extract_container_key(args[0]) {
                                        if let Some(origin) = Self::eval_expr_taint(
                                            args[1],
                                            &func.file,
                                            func.lang,
                                            func.enclosing_type.as_deref(),
                                            &locals,
                                            &var_types,
                                            &alias_env,
                                            global_taints,
                                            func_returns,
                                            qualified_returns,
                                            hierarchy,
                                        ) {
                                            let mut trace = origin.trace;
                                            trace.push(format!("{}:{} ({}.{}({}, ...))", func.file, tokens[i].line, recv_base, bare, key));
                                            effects.push(ParamSideEffect {
                                                param_idx: pidx,
                                                field: Some(key),
                                                origin: TaintOrigin { kind: origin.kind, trace },
                                            });
                                        }
                                    }
                                } else if matches!(bare_low.as_str(), "push" | "push_back" | "add" | "append") && !args.is_empty() {
                                    if let Some(origin) = Self::eval_expr_taint(
                                        args[0],
                                        &func.file,
                                        func.lang,
                                        func.enclosing_type.as_deref(),
                                        &locals,
                                        &var_types,
                                        &alias_env,
                                        global_taints,
                                        func_returns,
                                        qualified_returns,
                                        hierarchy,
                                    ) {
                                        let mut trace = origin.trace;
                                        trace.push(format!("{}:{} ({}.{}(...))", func.file, tokens[i].line, recv_base, bare));
                                        effects.push(ParamSideEffect {
                                            param_idx: pidx,
                                            field: Some("[*]".to_string()),
                                            origin: TaintOrigin { kind: origin.kind, trace },
                                        });
                                    }
                                }
                            }
                        }

                        // Transitive out-param / field-mutator propagation: `inner(param)`
                        let recv_ty = Self::resolve_receiver_type(&qual_name, &var_types, &alias_env, hierarchy);
                        let callee_effects = Self::lookup_side_effects(
                            bare,
                            recv_ty.as_ref(),
                            func_side_effects,
                            qualified_side_effects,
                            hierarchy,
                        );
                        for eff in callee_effects {
                            if let Some(arg_slice) = args.get(eff.param_idx) {
                                if let Some((_, caller_pidx)) = Self::resolve_param_arg(arg_slice, &param_map) {
                                    let mut trace = eff.origin.trace.clone();
                                    trace.push(format!("{}:{} (transitive side-effect via {})", func.file, tokens[i].line, bare));
                                    effects.push(ParamSideEffect {
                                        param_idx: caller_pidx,
                                        field: eff.field.clone(),
                                        origin: TaintOrigin { kind: eff.origin.kind.clone(), trace },
                                    });
                                }
                            }
                        }

                        Self::try_apply_call_mutations(
                            func,
                            tokens,
                            i,
                            &mut locals,
                            &var_types,
                            &mut alias_env,
                            global_taints,
                            func_returns,
                            qualified_returns,
                            func_side_effects,
                            qualified_side_effects,
                            hierarchy,
                        );
                    }
                }
            }
        }
        effects
    }

    fn lookup_side_effects(
        callee_bare: &str,
        receiver_type: Option<&(String, bool)>,
        func_side_effects: &HashMap<String, Vec<ParamSideEffect>>,
        qualified_side_effects: &HashMap<(String, String), Vec<ParamSideEffect>>,
        hierarchy: &TypeHierarchy,
    ) -> Vec<ParamSideEffect> {
        if let Some((ty, is_concrete)) = receiver_type {
            let candidates = if *is_concrete {
                hierarchy.ancestors(ty)
            } else {
                let mut all = hierarchy.descendants(ty);
                for a in hierarchy.ancestors(ty) {
                    if !all.contains(&a) {
                        all.push(a);
                    }
                }
                all
            };
            let mut out = Vec::new();
            for c_ty in candidates {
                if let Some(effs) = qualified_side_effects.get(&(c_ty, callee_bare.to_string())) {
                    out.extend(effs.iter().cloned());
                    if *is_concrete && !out.is_empty() {
                        return out;
                    }
                }
            }
            if !out.is_empty() || (*is_concrete && hierarchy.known_types.contains(ty)) {
                return out;
            }
        }
        func_side_effects.get(callee_bare).cloned().unwrap_or_default()
    }

    /// Detects statement-start typed variable / stack object declarations without `=`, e.g.:
    /// - C++: `DigestEngine<WeakPolicy> eng;` / `LegacyCipher cipher;` / `BaseCipher* p;`
    /// - C++ direct constructor: `DigestEngine<WeakPolicy> eng(arg);`
    /// - Java: `HashProvider p;` / `CryptoConfig cfg;`
    /// - Go: `var p HashProvider`
    fn try_register_typed_stack_decl(
        func: &FuncDef,
        tokens: &[Token],
        i: usize,
        var_types: &mut HashMap<String, (String, bool)>,
        alias_env: &mut AliasEnv,
        hierarchy: &TypeHierarchy,
    ) {
        if !matches!(func.lang, SourceLang::Cpp | SourceLang::C | SourceLang::Java | SourceLang::Go) {
            return;
        }
        let at_stmt_start = i == 0
            || matches!(
                tokens[i - 1].kind,
                TokKind::Punct(';') | TokKind::Punct('{') | TokKind::Punct('}') | TokKind::Punct(':')
            )
            || (matches!(func.lang, SourceLang::Go) && tokens[i].line > tokens[i - 1].line);
        if !at_stmt_start {
            return;
        }
        let n = tokens.len();
        // Go: `var name Type`
        if matches!(func.lang, SourceLang::Go) {
            if matches!(&tokens[i].kind, TokKind::Ident(k) if k == "var") && i + 2 < n {
                if let TokKind::Ident(var_name) = &tokens[i + 1].kind {
                    let mut ty_idx = i + 2;
                    let is_ptr = tokens.get(ty_idx).is_some_and(|t| t.kind == TokKind::Punct('*'));
                    if is_ptr {
                        ty_idx += 1;
                    }
                    if let Some(TokKind::Ident(ty_name)) = tokens.get(ty_idx).map(|t| &t.kind) {
                        if hierarchy.known_types.contains(ty_name) {
                            let is_concrete = !hierarchy.go_interfaces.contains_key(ty_name)
                                && !hierarchy.subtypes.contains_key(ty_name);
                            var_types.insert(var_name.clone(), (ty_name.clone(), is_concrete));
                            let loc = alias_env.alloc_object(var_name);
                            alias_env.set_singleton(var_name, loc);
                        }
                    }
                }
            }
            return;
        }

        // Skip leading qualifiers (`const`, `final`, `static`, `struct`, `class`)
        let mut cur = i;
        while cur < n
            && matches!(
                &tokens[cur].kind,
                TokKind::Ident(k) if matches!(k.as_str(), "const" | "final" | "static" | "struct" | "class" | "volatile")
            )
        {
            cur += 1;
        }
        if cur >= n {
            return;
        }
        // Scan until `;`, `=`, `(`, `{`, or line break (capped at 16 tokens)
        let mut end = cur;
        let mut ang = 0usize;
        while end < n && end - cur < 16 {
            match tokens[end].kind {
                TokKind::Punct('<') => ang += 1,
                TokKind::Punct('>') => ang = ang.saturating_sub(1),
                TokKind::Punct(';') | TokKind::Punct('=') | TokKind::Punct('(') | TokKind::Punct('{') if ang == 0 => {
                    break;
                }
                _ => {}
            }
            end += 1;
        }
        if end >= n || end <= cur + 1 {
            return;
        }
        // Handle declarations terminated by `;`, `(`, or C++11 uniform initialization `{`
        if !matches!(tokens[end].kind, TokKind::Punct(';') | TokKind::Punct('(') | TokKind::Punct('{')) {
            return;
        }
        let decl = &tokens[cur..end];
        let Some(TokKind::Ident(var_name)) = decl.last().map(|t| &t.kind) else {
            return;
        };
        if Self::is_keyword(var_name) || Self::is_control_keyword(var_name) {
            return;
        }
        let ty_part = &decl[..decl.len() - 1];
        let is_ptr_or_ref = ty_part.iter().any(|t| matches!(t.kind, TokKind::Punct('*') | TokKind::Punct('&')));
        let Some(ty_name) = Self::extract_type_expr_name(ty_part) else {
            return;
        };
        if hierarchy.known_types.contains(&ty_name) {
            // Stack value declaration `DigestEngine<WeakPolicy> eng;` or `LegacyCipher c;` is concrete;
            // uninitialized pointer/ref `BaseCipher* p;` is polymorphic until assigned.
            let is_concrete = !is_ptr_or_ref && !hierarchy.subtypes.contains_key(&ty_name)
                || (!is_ptr_or_ref && ty_name.contains('<'));
            var_types.insert(var_name.clone(), (ty_name.clone(), is_concrete));
            let loc = alias_env.alloc_object(var_name);
            alias_env.set_singleton(var_name, loc);

            // C++ direct constructor DI: `DigestService svc(new LegacyProvider());` or `DigestService svc(legacy);`
            if tokens[end].kind == TokKind::Punct('(') {
                if let Some(close_p) = Self::find_matching(tokens, end, '(', ')') {
                    let args = Self::split_call_args(&tokens[end + 1..close_p]);
                    Self::apply_ctor_di_bindings(&ty_name, var_name, &args, var_types, alias_env, hierarchy);
                }
            }
        }
    }

    fn apply_ctor_di_bindings(
        class_name: &str,
        obj_var: &str,
        args: &[&[Token]],
        var_types: &HashMap<String, (String, bool)>,
        alias_env: &mut AliasEnv,
        hierarchy: &TypeHierarchy,
    ) {
        let base_cls = class_name.split('<').next().unwrap_or(class_name);
        for (a_idx, arg) in args.iter().enumerate() {
            let field_opt = hierarchy
                .ctor_field_params
                .get(&(class_name.to_string(), a_idx))
                .or_else(|| hierarchy.ctor_field_params.get(&(base_cls.to_string(), a_idx)));
            if let Some(field_name) = field_opt {
                if let Some(concrete_ty) = Self::infer_rhs_concrete_type(arg, var_types, hierarchy) {
                    alias_env.set_field_type(obj_var, field_name, concrete_ty, true);
                } else if let Some(TokKind::Ident(arg_var)) = arg.first().map(|t| &t.kind) {
                    if let Some((arg_ty, is_conc)) = var_types.get(arg_var) {
                        alias_env.set_field_type(obj_var, field_name, arg_ty.clone(), *is_conc);
                    }
                }
            }
        }
    }

    fn extract_container_key(arg: &[Token]) -> Option<String> {
        match arg.first().map(|t| &t.kind) {
            Some(TokKind::StrLit(s)) => Some(format!("[{}]", s)),
            Some(TokKind::IntLit(v)) => Some(format!("[{}]", v)),
            Some(TokKind::Ident(id)) if !Self::is_keyword(id) => Some(format!("[var:{}]", id)),
            _ => None,
        }
    }

    /// Applies container mutator calls (`map.put("alg", "MD5")`, `vec.push("DES")`) and
    /// interprocedural out-parameter / pointer-mutator side effects (`set_legacy(&alg)`, `configure(cfg)`).
    #[allow(clippy::too_many_arguments)]
    fn try_apply_call_mutations(
        func: &FuncDef,
        tokens: &[Token],
        i: usize,
        locals: &mut HashMap<String, TaintOrigin>,
        var_types: &HashMap<String, (String, bool)>,
        alias_env: &mut AliasEnv,
        global_taints: &HashMap<String, TaintOrigin>,
        func_returns: &HashMap<String, TaintOrigin>,
        qualified_returns: &HashMap<(String, String), TaintOrigin>,
        func_side_effects: &HashMap<String, Vec<ParamSideEffect>>,
        qualified_side_effects: &HashMap<(String, String), Vec<ParamSideEffect>>,
        hierarchy: &TypeHierarchy,
    ) {
        if !matches!(tokens[i].kind, TokKind::Ident(_)) {
            return;
        }
        // Only trigger at the start of a call expression (not mid-qualified chain)
        if i > 0
            && (matches!(tokens[i - 1].kind, TokKind::Punct('.'))
                || matches!(&tokens[i - 1].kind, TokKind::Op(op) if op == "->" || op == "::"))
        {
            return;
        }
        let n = tokens.len();
        let (qual_name, after_name) = Self::read_qualified_name(&tokens[i..]);
        let abs_open = i + after_name;
        if abs_open >= n || tokens[abs_open].kind != TokKind::Punct('(') {
            return;
        }
        let Some(abs_close) = Self::find_matching(tokens, abs_open, '(', ')') else {
            return;
        };
        let args = Self::split_call_args(&tokens[abs_open + 1..abs_close]);
        let bare = Self::member_tail(&qual_name);
        let bare_low = bare.to_ascii_lowercase();
        let call_line = tokens[i].line;

        // 1. Container mutators: `map.put("alg", val)` / `map.set(...)` / `map.insert(...)` / `list.push(val)` / `list.add(val)`
        if let Some((recv, _)) = Self::split_last_member_sep(&qual_name) {
            let recv_base = Self::member_tail(recv);
            if matches!(bare_low.as_str(), "put" | "set" | "insert" | "emplace") && args.len() >= 2 {
                if let Some(key) = Self::extract_container_key(args[0]) {
                    if let Some(origin) = Self::eval_expr_taint(
                        args[1],
                        &func.file,
                        func.lang,
                        func.enclosing_type.as_deref(),
                        locals,
                        var_types,
                        alias_env,
                        global_taints,
                        func_returns,
                        qualified_returns,
                        hierarchy,
                    ) {
                        let mut trace = origin.trace;
                        trace.push(format!("{}:{} ({}.{}({}, ...))", func.file, call_line, recv_base, bare, key));
                        alias_env.write_field(recv_base, &key, TaintOrigin { kind: origin.kind, trace });
                    } else if matches!(args[1].first().map(|t| &t.kind), Some(TokKind::StrLit(s)) if Self::classify_algorithm_literal(s).is_none()) {
                        alias_env.clear_field_if_singleton(recv_base, &key);
                    }
                    return;
                }
            }
            if matches!(bare_low.as_str(), "push" | "push_back" | "add" | "append") && !args.is_empty() {
                if let Some(origin) = Self::eval_expr_taint(
                    args[0],
                    &func.file,
                    func.lang,
                    func.enclosing_type.as_deref(),
                    locals,
                    var_types,
                    alias_env,
                    global_taints,
                    func_returns,
                    qualified_returns,
                    hierarchy,
                ) {
                    let mut trace = origin.trace;
                    trace.push(format!("{}:{} ({}.{}(...))", func.file, call_line, recv_base, bare));
                    alias_env.write_field(recv_base, "[*]", TaintOrigin { kind: origin.kind, trace });
                    return;
                }
            }
        }

        // 2. Interprocedural out-parameter & field-mutation side effects (`set_legacy(&alg)`, `configure(cfg)`)
        let recv_ty = Self::resolve_receiver_type(&qual_name, var_types, alias_env, hierarchy);
        let effs = Self::lookup_side_effects(
            bare,
            recv_ty.as_ref(),
            func_side_effects,
            qualified_side_effects,
            hierarchy,
        );
        for eff in effs {
            let Some(arg_slice) = args.get(eff.param_idx) else { continue };
            let is_addr_of = arg_slice.first().is_some_and(|t| t.kind == TokKind::Punct('&'));
            let arg_ident = arg_slice
                .iter()
                .find_map(|t| match &t.kind {
                    TokKind::Ident(id) if !matches!(id.as_str(), "mut" | "ref") && !Self::is_keyword(id) => Some(id.clone()),
                    _ => None,
                });
            let Some(var) = arg_ident else { continue };
            let mut trace = eff.origin.trace.clone();
            match &eff.field {
                None => {
                    trace.push(format!("{}:{} (out-param write via {} -> {})", func.file, call_line, qual_name, var));
                    let tainted = TaintOrigin { kind: eff.origin.kind.clone(), trace };
                    if is_addr_of {
                        locals.insert(var.clone(), tainted.clone());
                        alias_env.aliases_resolved += 1;
                    } else {
                        // Argument itself may be a pointer variable pointing to another variable
                        let targets = alias_env.resolve_deref_targets(&var, 1);
                        if targets.is_empty() {
                            locals.insert(var.clone(), tainted);
                        } else {
                            for tgt in targets {
                                locals.insert(tgt, tainted.clone());
                            }
                        }
                        alias_env.aliases_resolved += 1;
                    }
                }
                Some(fld) => {
                    trace.push(format!("{}:{} (field mutation via {} -> {}.{})", func.file, call_line, qual_name, var, fld));
                    alias_env.write_field(&var, fld, TaintOrigin { kind: eff.origin.kind.clone(), trace });
                }
            }
        }
    }

    // ─── Point-in-Time Flow-Sensitive Assignments, Types & Alias Resolution ──

    fn seed_var_types(func: &FuncDef) -> HashMap<String, (String, bool)> {
        let mut var_types = HashMap::new();
        for (p, ty_opt) in func.params.iter().zip(func.param_types.iter()) {
            if let Some(ty) = ty_opt {
                // Parameters are polymorphic (is_concrete = false) -> triggers CHA virtual dispatch
                var_types.insert(p.clone(), (ty.clone(), false));
            }
        }
        if let Some(ref enc) = func.enclosing_type {
            var_types.insert("this".to_string(), (enc.clone(), true));
            var_types.insert("self".to_string(), (enc.clone(), true));
        }
        var_types
    }

    fn is_assignment_at(tokens: &[Token], i: usize) -> bool {
        (matches!(tokens[i].kind, TokKind::Punct('='))
            || matches!(&tokens[i].kind, TokKind::Op(op) if op == ":="))
            && i > 0
            && i + 1 < tokens.len()
    }

    fn extract_lhs_target(tokens: &[Token], eq_idx: usize, lang: SourceLang) -> Option<LhsTarget> {
        // 1. Subscript/index assignment: `map["alg"] = ...` / `arr[0] = ...`
        if eq_idx >= 4 && tokens[eq_idx - 1].kind == TokKind::Punct(']') {
            let mut depth = 0usize;
            let mut open_br = None;
            let mut k = eq_idx - 1;
            loop {
                match tokens[k].kind {
                    TokKind::Punct(']') => depth += 1,
                    TokKind::Punct('[') => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            open_br = Some(k);
                            break;
                        }
                    }
                    _ => {}
                }
                if k == 0 || tokens[k].line != tokens[eq_idx].line {
                    break;
                }
                k -= 1;
            }
            if let Some(ob) = open_br {
                if ob > 0 {
                    if let TokKind::Ident(container) = &tokens[ob - 1].kind {
                        if !Self::is_keyword(container) {
                            if let Some(key) = Self::extract_container_key(&tokens[ob + 1..eq_idx - 1]) {
                                return Some(LhsTarget::Index(container.clone(), key));
                            }
                        }
                    }
                }
            }
        }

        // 2. Locate base LHS identifier (skipping Rust/TS `: Type` annotations, avoiding `case "x": alg = ...`)
        let mut lhs_idx = eq_idx - 1;
        if matches!(lang, SourceLang::Rust | SourceLang::TypeScript) {
            let mut scan = eq_idx - 1;
            while scan > 0 && tokens[scan].line == tokens[eq_idx].line {
                if matches!(tokens[scan].kind, TokKind::Punct(':')) && scan > 0 {
                    // Only treat `:` as a type annotation if preceded by a variable identifier (not a switch `case "x":` or `default:`)
                    if let TokKind::Ident(prev_id) = &tokens[scan - 1].kind {
                        if prev_id != "default" && !Self::is_keyword(prev_id) {
                            lhs_idx = scan - 1;
                        }
                    }
                    break;
                }
                if matches!(tokens[scan].kind, TokKind::Punct(';') | TokKind::Punct('{')) {
                    break;
                }
                scan -= 1;
            }
        }
        let TokKind::Ident(lhs_name) = &tokens[lhs_idx].kind else {
            return None;
        };
        if Self::is_keyword(lhs_name) {
            return None;
        }

        // 3. Field assignment: `obj.field = ...` or `obj->field = ...`
        if lhs_idx >= 2
            && (tokens[lhs_idx - 1].kind == TokKind::Punct('.')
                || matches!(&tokens[lhs_idx - 1].kind, TokKind::Op(op) if op == "->"))
        {
            if let TokKind::Ident(obj) = &tokens[lhs_idx - 2].kind {
                return Some(LhsTarget::Field(obj.clone(), lhs_name.clone()));
            }
        }

        // 4. Pointer dereference assignment (`*ptr = ...` or `**pp = ...`) vs C/C++ pointer declaration (`const char *alg = ...`):
        //    Only treat leading `*` as a dereference write when the token immediately preceding the `*` chain is a
        //    statement boundary (`;`, `{`, `}`, `:`, `)`) or index 0!
        if lhs_idx >= 1 && tokens[lhs_idx - 1].kind == TokKind::Punct('*') {
            let mut star_count = 0usize;
            let mut k = lhs_idx;
            while k > 0 && tokens[k - 1].kind == TokKind::Punct('*') {
                star_count += 1;
                k -= 1;
            }
            let is_deref_stmt = k == 0
                || matches!(
                    tokens[k - 1].kind,
                    TokKind::Punct(';') | TokKind::Punct('{') | TokKind::Punct('}') | TokKind::Punct(':') | TokKind::Punct(')')
                );
            if is_deref_stmt && star_count > 0 {
                return Some(LhsTarget::Deref(lhs_name.clone(), star_count));
            }
        }

        Some(LhsTarget::Var(lhs_name.clone()))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_assignment_at(
        func: &FuncDef,
        tokens: &[Token],
        eq_idx: usize,
        allow_strong_clear: bool,
        locals: &mut HashMap<String, TaintOrigin>,
        var_types: &mut HashMap<String, (String, bool)>,
        alias_env: &mut AliasEnv,
        global_taints: &HashMap<String, TaintOrigin>,
        func_returns: &HashMap<String, TaintOrigin>,
        qualified_returns: &HashMap<(String, String), TaintOrigin>,
        hierarchy: &TypeHierarchy,
    ) {
        let Some(target) = Self::extract_lhs_target(tokens, eq_idx, func.lang) else {
            return;
        };
        let rhs = Self::slice_statement_expr(&tokens[eq_idx + 1..], func.lang);

        // Evaluate RHS taint before mutating alias state
        let rhs_origin = Self::eval_expr_taint(
            rhs,
            &func.file,
            func.lang,
            func.enclosing_type.as_deref(),
            locals,
            var_types,
            alias_env,
            global_taints,
            func_returns,
            qualified_returns,
            hierarchy,
        );

        let clears_taint = match rhs.first().map(|t| &t.kind) {
            Some(TokKind::StrLit(s)) => Self::classify_algorithm_literal(s).is_none(),
            Some(TokKind::IntLit(v)) => *v >= 3072,
            Some(TokKind::Ident(_)) => {
                // Reassigning to a clean variable or clean function/method call clears prior taint
                rhs_origin.is_none()
            }
            _ => false,
        };

        match target {
            LhsTarget::Var(lhs) => {
                // Track Andersen address-of (`ptr = &alg`, `pp = &ptr`, `Base* p = &legacy`)
                if rhs.first().is_some_and(|t| t.kind == TokKind::Punct('&')) {
                    let mut target_idx = 1usize;
                    if rhs.get(target_idx).is_some_and(|t| matches!(&t.kind, TokKind::Ident(k) if k == "mut")) {
                        target_idx += 1;
                    }
                    if let Some(TokKind::Ident(addr_target)) = rhs.get(target_idx).map(|t| &t.kind) {
                        if !Self::is_keyword(addr_target) {
                            // If taking address of a struct literal `&ConcreteType{}` handle as concrete allocation
                            let is_struct_lit = hierarchy.known_types.contains(addr_target)
                                && rhs.get(target_idx + 1).is_some_and(|t| matches!(t.kind, TokKind::Punct('{') | TokKind::Punct('(')));
                            if !is_struct_lit {
                                alias_env.add_points_to(&lhs, addr_target);
                                // Propagate concrete runtime type across `&legacy`: `Base* p = &legacy` -> `p` is concrete `Legacy`!
                                if let Some((ty, is_conc)) = var_types.get(addr_target).cloned() {
                                    var_types.insert(lhs.clone(), (ty, is_conc));
                                }
                            }
                        }
                    }
                }

                // Track concrete object allocation & smart-pointer construction on RHS:
                // `new Concrete(...)`, `new Concrete<Arg>(...)`, `std::make_unique<Concrete>(...)`, `Concrete::new(...)`
                if let Some(mut concrete_ty) = Self::infer_rhs_concrete_type(rhs, var_types, hierarchy) {
                    // Support Java diamond operator `CryptoRunner<WeakDesPolicy> r = new CryptoRunner<>(p);`
                    if !concrete_ty.contains('<') && eq_idx >= 2 {
                        let stmt_start = tokens[..eq_idx]
                            .iter()
                            .rposition(|t| matches!(t.kind, TokKind::Punct(';') | TokKind::Punct('{') | TokKind::Punct('}')))
                            .map(|p| p + 1)
                            .unwrap_or(0);
                        if eq_idx > stmt_start + 1 {
                            if let Some(lhs_decl_ty) = Self::extract_type_expr_name(&tokens[stmt_start..eq_idx - 1]) {
                                if lhs_decl_ty.starts_with(&format!("{}<", concrete_ty))
                                    && hierarchy.known_types.contains(&lhs_decl_ty)
                                {
                                    concrete_ty = lhs_decl_ty;
                                }
                            }
                        }
                    }
                    var_types.insert(lhs.clone(), (concrete_ty.clone(), true));
                    let obj_id = alias_env.alloc_object(&lhs);
                    alias_env.set_singleton(&lhs, obj_id);

                    // Check constructor DI arguments (`new DigestService(new LegacyProvider())`, `Box::new(DigestService::new(p))`)
                    let ctor_base = concrete_ty.split('<').next().unwrap_or(&concrete_ty);
                    let ctor_pos = rhs
                        .iter()
                        .take(16)
                        .position(|t| matches!(&t.kind, TokKind::Ident(id) if id == ctor_base))
                        .unwrap_or(0);
                    if let Some(rel_p) = rhs[ctor_pos..].iter().take(12).position(|t| t.kind == TokKind::Punct('(')) {
                        let open_p = ctor_pos + rel_p;
                        if let Some(close_p) = Self::find_matching(rhs, open_p, '(', ')') {
                            let args = Self::split_call_args(&rhs[open_p + 1..close_p]);
                            Self::apply_ctor_di_bindings(&concrete_ty, &lhs, &args, var_types, alias_env, hierarchy);
                        }
                    }
                } else {
                    // Record declared polymorphic static type on factory assignments (e.g. `HashProvider p = factory.create();`)
                    if eq_idx >= 2 && matches!(func.lang, SourceLang::Java | SourceLang::Cpp | SourceLang::C) {
                        let stmt_start = tokens[..eq_idx]
                            .iter()
                            .rposition(|t| matches!(t.kind, TokKind::Punct(';') | TokKind::Punct('{') | TokKind::Punct('}')))
                            .map(|p| p + 1)
                            .unwrap_or(0);
                        if eq_idx > stmt_start + 1 {
                            if let Some(lhs_decl_ty) = Self::extract_type_expr_name(&tokens[stmt_start..eq_idx - 1]) {
                                if hierarchy.known_types.contains(&lhs_decl_ty) {
                                    let is_conc = !hierarchy.subtypes.contains_key(&lhs_decl_ty)
                                        && !hierarchy.go_interfaces.contains_key(&lhs_decl_ty);
                                    var_types.entry(lhs.clone()).or_insert((lhs_decl_ty, is_conc));
                                }
                            }
                        }
                    }
                    if rhs.first().is_some_and(|t| matches!(t.kind, TokKind::Punct('{') | TokKind::Punct('['))) {
                        // Fresh map/array/object literal allocation: `cfg = {}` / `arr = []`
                        let obj_id = alias_env.alloc_object(&lhs);
                        alias_env.set_singleton(&lhs, obj_id);
                    } else if let Some(TokKind::Ident(rhs_id)) = rhs.first().map(|t| &t.kind) {
                        // Andersen copy/alias propagation: `alias = cfg` / `ptr2 = ptr` / `auto x = std::move(y)`
                        let is_bare_var = !Self::is_keyword(rhs_id)
                            && rhs.get(1).is_none_or(|t| {
                                matches!(t.kind, TokKind::Punct(';') | TokKind::Punct(',') | TokKind::Punct(')'))
                                    || t.line != rhs[0].line
                            });
                        if is_bare_var {
                            alias_env.copy_points_to(&lhs, rhs_id);
                            if let Some(vt) = var_types.get(rhs_id).cloned() {
                                var_types.insert(lhs.clone(), vt);
                            }
                        } else if rhs_id == "std"
                            && rhs.get(1).is_some_and(|t| matches!(&t.kind, TokKind::Op(op) if op == "::"))
                            && rhs.get(2).is_some_and(|t| matches!(&t.kind, TokKind::Ident(m) if m == "move" || m == "forward"))
                            && rhs.get(3).is_some_and(|t| t.kind == TokKind::Punct('('))
                        {
                            if let Some(TokKind::Ident(moved_var)) = rhs.get(4).map(|t| &t.kind) {
                                alias_env.copy_points_to(&lhs, moved_var);
                                if let Some(vt) = var_types.get(moved_var).cloned() {
                                    var_types.insert(lhs.clone(), vt);
                                }
                                if let Some(t) = locals.get(moved_var).cloned() {
                                    locals.insert(lhs.clone(), t);
                                }
                            }
                        }
                    }
                }

                if let Some(origin) = rhs_origin {
                    let mut trace = origin.trace;
                    trace.push(format!("{}:{} ({} = ...)", func.file, tokens[eq_idx].line, lhs));
                    locals.insert(lhs, TaintOrigin { kind: origin.kind, trace });
                } else if clears_taint && allow_strong_clear {
                    locals.remove(&lhs);
                }
            }
            LhsTarget::Deref(ptr_var, depth) => {
                // Pointer dereference store: `*ptr = "MD5"` or `**pp = "RC4"`
                let targets = alias_env.resolve_deref_targets(&ptr_var, depth);
                if let Some(origin) = rhs_origin {
                    let mut trace = origin.trace;
                    trace.push(format!(
                        "{}:{} ({}{} = ... -> alias {:?})",
                        func.file,
                        tokens[eq_idx].line,
                        "*".repeat(depth),
                        ptr_var,
                        targets
                    ));
                    let tainted = TaintOrigin { kind: origin.kind, trace };
                    for tgt in &targets {
                        locals.insert(tgt.clone(), tainted.clone());
                    }
                    // Also record on ptr_var itself if no points-to target was recorded (e.g. out-param)
                    if targets.is_empty() {
                        locals.insert(ptr_var, tainted);
                    }
                } else if clears_taint && allow_strong_clear && targets.len() == 1 {
                    // Strong update only when unconditionally dominating and pointing to a single variable
                    locals.remove(&targets[0]);
                }
            }
            LhsTarget::Field(obj_var, field) => {
                if let Some(concrete_ty) = Self::infer_rhs_concrete_type(rhs, var_types, hierarchy) {
                    alias_env.set_field_type(&obj_var, &field, concrete_ty, true);
                } else if let Some(TokKind::Ident(rhs_id)) = rhs.first().map(|t| &t.kind) {
                    if let Some((ty, is_conc)) = var_types.get(rhs_id).cloned() {
                        alias_env.set_field_type(&obj_var, &field, ty, is_conc);
                    }
                }
                if let Some(origin) = rhs_origin {
                    let mut trace = origin.trace;
                    trace.push(format!("{}:{} ({}.{} = ...)", func.file, tokens[eq_idx].line, obj_var, field));
                    alias_env.write_field(&obj_var, &field, TaintOrigin { kind: origin.kind, trace });
                } else if clears_taint && allow_strong_clear {
                    alias_env.clear_field_if_singleton(&obj_var, &field);
                }
            }
            LhsTarget::Index(container_var, key) => {
                if let Some(origin) = rhs_origin {
                    let mut trace = origin.trace;
                    trace.push(format!("{}:{} ({}{} = ...)", func.file, tokens[eq_idx].line, container_var, key));
                    alias_env.write_field(&container_var, &key, TaintOrigin { kind: origin.kind, trace });
                } else if clears_taint && allow_strong_clear {
                    alias_env.clear_field_if_singleton(&container_var, &key);
                }
            }
        }
    }

    fn infer_rhs_concrete_type(
        rhs: &[Token],
        var_types: &HashMap<String, (String, bool)>,
        hierarchy: &TypeHierarchy,
    ) -> Option<String> {
        let first = rhs.first()?;
        // 1. `new ConcreteClass(...)` / `new ConcreteClass<Arg1, ...>(...)` (Java / TS / JS / C++)
        if matches!(&first.kind, TokKind::Ident(k) if k == "new") {
            if let Some(Token { kind: TokKind::Ident(cls), .. }) = rhs.get(1) {
                if !Self::is_keyword(cls) {
                    if rhs.get(2).is_some_and(|t| t.kind == TokKind::Punct('<')) {
                        if let Some(gt) = Self::find_matching_angle(rhs, 2) {
                            if let Some(targs) = Self::parse_template_args(&rhs[3..gt]) {
                                let spec = Self::format_specialized_name(cls, &targs);
                                if hierarchy.known_types.contains(&spec) {
                                    return Some(spec);
                                }
                            }
                        }
                    }
                    return Some(cls.clone());
                }
            }
        }
        // 2. C++ `std::make_unique<Concrete>(...)` / `std::make_shared<Concrete>(...)` / `make_unique<Concrete>(...)`
        let make_pos = if matches!(&first.kind, TokKind::Ident(s) if s == "std")
            && rhs.get(1).is_some_and(|t| matches!(&t.kind, TokKind::Op(op) if op == "::"))
            && rhs.get(2).is_some_and(|t| matches!(&t.kind, TokKind::Ident(m) if m == "make_unique" || m == "make_shared"))
        {
            Some(3usize)
        } else if matches!(&first.kind, TokKind::Ident(m) if m == "make_unique" || m == "make_shared") {
            Some(1usize)
        } else {
            None
        };
        if let Some(lt_idx) = make_pos {
            if rhs.get(lt_idx).is_some_and(|t| t.kind == TokKind::Punct('<')) {
                if let Some(gt) = Self::find_matching_angle(rhs, lt_idx) {
                    if let Some(inner_ty) = Self::extract_type_expr_name(&rhs[lt_idx + 1..gt]) {
                        return Some(inner_ty);
                    }
                }
            }
        }
        // 3. Rust `Box::new(Concrete...)` / `Arc::new(Concrete...)` / `Rc::new(Concrete...)`
        if matches!(&first.kind, TokKind::Ident(w) if matches!(w.as_str(), "Box" | "Arc" | "Rc"))
            && rhs.get(1).is_some_and(|t| matches!(&t.kind, TokKind::Op(op) if op == "::"))
            && rhs.get(2).is_some_and(|t| matches!(&t.kind, TokKind::Ident(m) if m == "new"))
            && rhs.get(3).is_some_and(|t| t.kind == TokKind::Punct('('))
        {
            if let Some(close_p) = Self::find_matching(rhs, 3, '(', ')') {
                return Self::infer_rhs_concrete_type(&rhs[4..close_p], var_types, hierarchy);
            }
        }
        // 4. `ConcreteClass<Args>::new(...)` / `ConcreteClass::new(...)` / `ConcreteClass(...)` / `&ConcreteClass{}`
        let slice = if matches!(first.kind, TokKind::Punct('&') | TokKind::Punct('*')) {
            &rhs[1..]
        } else {
            rhs
        };
        if let Some(Token { kind: TokKind::Ident(cls), .. }) = slice.first() {
            if slice.get(1).is_some_and(|t| t.kind == TokKind::Punct('<')) {
                if let Some(gt) = Self::find_matching_angle(slice, 1) {
                    if let Some(targs) = Self::parse_template_args(&slice[2..gt]) {
                        let spec = Self::format_specialized_name(cls, &targs);
                        if hierarchy.known_types.contains(&spec)
                            && slice.get(gt + 1).is_some_and(|t| {
                                matches!(t.kind, TokKind::Punct('(') | TokKind::Punct('{'))
                                    || matches!(&t.kind, TokKind::Op(op) if op == "::")
                            })
                        {
                            return Some(spec);
                        }
                    }
                }
            }
            if hierarchy.known_types.contains(cls)
                && slice.get(1).is_some_and(|t| {
                    matches!(t.kind, TokKind::Punct('(') | TokKind::Punct('{'))
                        || matches!(&t.kind, TokKind::Op(op) if op == "::")
                })
            {
                return Some(cls.clone());
            }
            // C/C++ reference/pointer copy from an existing concretely typed variable: `&legacy`
            if matches!(first.kind, TokKind::Punct('&')) {
                if let Some((ty, true)) = var_types.get(cls) {
                    return Some(ty.clone());
                }
            }
        }
        None
    }

    fn resolve_receiver_type(
        qual_name: &str,
        var_types: &HashMap<String, (String, bool)>,
        alias_env: &AliasEnv,
        hierarchy: &TypeHierarchy,
    ) -> Option<(String, bool)> {
        let (recv, _method) = Self::split_last_member_sep(qual_name)?;
        // 1. Check chained field receiver: `this.provider.algo()` / `svc.provider.algo()` / `this->provider->algo()`
        if let Some((owner_expr, field_name)) = Self::split_last_member_sep(recv) {
            let owner_var = Self::member_tail(owner_expr);
            if let Some(ft) = alias_env.lookup_field_type(owner_var, field_name) {
                return Some(ft);
            }
            if let Some((owner_ty, _)) = var_types.get(owner_var) {
                for anc in hierarchy.ancestors(owner_ty) {
                    // Prefer interprocedurally observed constructor-injected concrete type(s) when present!
                    if let Some(injected) = hierarchy.ctor_injected_field_types.get(&(anc.clone(), field_name.to_string())) {
                        if injected.len() == 1 {
                            return Some((injected[0].clone(), true));
                        }
                    }
                    if let Some(decl_fty) = hierarchy.class_field_types.get(&(anc, field_name.to_string())) {
                        let is_conc = !hierarchy.subtypes.contains_key(decl_fty)
                            && !hierarchy.go_interfaces.contains_key(decl_fty);
                        return Some((decl_fty.clone(), is_conc));
                    }
                }
            }
        }
        // 2. Direct receiver variable or static class/template name (`p.algo()`, `Wrapper<WeakPolicy>::algo()`)
        let base_recv = Self::member_tail(recv);
        if let Some(vt) = var_types.get(base_recv) {
            return Some(vt.clone());
        }
        if hierarchy.known_types.contains(base_recv) {
            return Some((base_recv.to_string(), true));
        }
        // 3. Implicit `this.<field>.method()` inside Java/C++ methods (e.g. `policy.algorithm()`)
        if let Some(ft) = alias_env.lookup_field_type("this", base_recv) {
            return Some(ft);
        }
        if let Some((enc_ty, _)) = var_types.get("this") {
            for anc in hierarchy.ancestors(enc_ty) {
                if let Some(injected) = hierarchy.ctor_injected_field_types.get(&(anc.clone(), base_recv.to_string())) {
                    if injected.len() == 1 {
                        return Some((injected[0].clone(), true));
                    }
                }
                if let Some(decl_fty) = hierarchy.class_field_types.get(&(anc, base_recv.to_string())) {
                    let is_conc = !hierarchy.subtypes.contains_key(decl_fty)
                        && !hierarchy.go_interfaces.contains_key(decl_fty);
                    return Some((decl_fty.clone(), is_conc));
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_expr_taint(
        expr: &[Token],
        file: &str,
        lang: SourceLang,
        enclosing_type: Option<&str>,
        locals: &HashMap<String, TaintOrigin>,
        var_types: &HashMap<String, (String, bool)>,
        alias_env: &AliasEnv,
        globals: &HashMap<String, TaintOrigin>,
        func_returns: &HashMap<String, TaintOrigin>,
        qualified_returns: &HashMap<(String, String), TaintOrigin>,
        hierarchy: &TypeHierarchy,
    ) -> Option<TaintOrigin> {
        Self::eval_expr_taint_inner(
            expr,
            file,
            lang,
            enclosing_type,
            locals,
            var_types,
            alias_env,
            globals,
            func_returns,
            qualified_returns,
            hierarchy,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_expr_taint_inner(
        expr: &[Token],
        file: &str,
        lang: SourceLang,
        enclosing_type: Option<&str>,
        locals: &HashMap<String, TaintOrigin>,
        var_types: &HashMap<String, (String, bool)>,
        alias_env: &AliasEnv,
        globals: &HashMap<String, TaintOrigin>,
        func_returns: &HashMap<String, TaintOrigin>,
        qualified_returns: &HashMap<(String, String), TaintOrigin>,
        hierarchy: &TypeHierarchy,
        depth: usize,
    ) -> Option<TaintOrigin> {
        // Explicit recursion cap prevents stack-overflow DoS on adversarial inputs (e.g. &&&&...x)
        if depth >= 64 {
            return None;
        }
        let first = expr.first()?;

        // Unwrap Python keyword argument `name="md5"` / `key_size=1024`
        if matches!(first.kind, TokKind::Ident(_))
            && expr.get(1).is_some_and(|t| t.kind == TokKind::Punct('='))
            && expr.len() > 2
        {
            return Self::eval_expr_taint_inner(
                &expr[2..],
                file,
                lang,
                enclosing_type,
                locals,
                var_types,
                alias_env,
                globals,
                func_returns,
                qualified_returns,
                hierarchy,
                depth + 1,
            );
        }

        // Pointer dereference read (`*ptr`, `**pp`): resolve through Andersen points-to graph first!
        if first.kind == TokKind::Punct('*') {
            let mut stars = 0usize;
            while stars < expr.len() && expr[stars].kind == TokKind::Punct('*') && stars < 8 {
                stars += 1;
            }
            if let Some(TokKind::Ident(ptr_name)) = expr.get(stars).map(|t| &t.kind) {
                for tgt in alias_env.resolve_deref_targets(ptr_name, stars) {
                    if let Some(t) = locals.get(&tgt) {
                        return Some(t.clone());
                    }
                }
            }
            return Self::eval_expr_taint_inner(
                &expr[1..],
                file,
                lang,
                enclosing_type,
                locals,
                var_types,
                alias_env,
                globals,
                func_returns,
                qualified_returns,
                hierarchy,
                depth + 1,
            );
        }

        // Skip unary `&`, `await`
        if first.kind == TokKind::Punct('&')
            || matches!(&first.kind, TokKind::Ident(s) if s == "await")
        {
            return Self::eval_expr_taint_inner(
                &expr[1..],
                file,
                lang,
                enclosing_type,
                locals,
                var_types,
                alias_env,
                globals,
                func_returns,
                qualified_returns,
                hierarchy,
                depth + 1,
            );
        }

        // Unwrap parenthesized expression `(expr)` OR C/Java type cast `(const char *)"MD5"`
        if first.kind == TokKind::Punct('(') {
            if let Some(close_idx) = Self::find_matching(expr, 0, '(', ')') {
                if close_idx + 1 < expr.len() {
                    if let Some(after) = Self::eval_expr_taint_inner(
                        &expr[close_idx + 1..],
                        file,
                        lang,
                        enclosing_type,
                        locals,
                        var_types,
                        alias_env,
                        globals,
                        func_returns,
                        qualified_returns,
                        hierarchy,
                        depth + 1,
                    ) {
                        return Some(after);
                    }
                }
                if close_idx > 1 {
                    return Self::eval_expr_taint_inner(
                        &expr[1..close_idx],
                        file,
                        lang,
                        enclosing_type,
                        locals,
                        var_types,
                        alias_env,
                        globals,
                        func_returns,
                        qualified_returns,
                        hierarchy,
                        depth + 1,
                    );
                }
            }
        }

        // Handle JS/TS object literals `{ algorithm: "RS256" }`, `{ name: "SHA-1" }`, `{ modulusLength: 1024 }`
        if first.kind == TokKind::Punct('{') {
            if let Some(close_idx) = Self::find_matching(expr, 0, '{', '}') {
                let inner = &expr[1..close_idx];
                for j in 0..inner.len() {
                    if let TokKind::Ident(key) = &inner[j].kind {
                        let klow = key.to_ascii_lowercase();
                        if matches!(klow.as_str(), "algorithm" | "alg" | "name" | "hash" | "cipher" | "moduluslength" | "keysize")
                            && inner.get(j + 1).is_some_and(|t| t.kind == TokKind::Punct(':'))
                            && j + 2 < inner.len()
                        {
                            if let Some(t) = Self::eval_expr_taint_inner(
                                &inner[j + 2..],
                                file,
                                lang,
                                enclosing_type,
                                locals,
                                var_types,
                                alias_env,
                                globals,
                                func_returns,
                                qualified_returns,
                                hierarchy,
                                depth + 1,
                            ) {
                                return Some(t);
                            }
                        }
                    }
                }
            }
            return None;
        }

        // Handle depth-0 ternary `cond ? a : b` (non-Rust only; Rust `?` is error propagation, never ternary!)
        if !matches!(lang, SourceLang::Rust | SourceLang::Python | SourceLang::Go) {
            let mut d = 0usize;
            let mut q_idx = None;
            let mut c_idx = None;
            for (idx, tok) in expr.iter().enumerate() {
                match tok.kind {
                    TokKind::Punct('(' | '[' | '{') => d += 1,
                    TokKind::Punct(')' | ']' | '}') => d = d.saturating_sub(1),
                    TokKind::Punct('?') if d == 0 && q_idx.is_none() => q_idx = Some(idx),
                    TokKind::Punct(':') if d == 0 && q_idx.is_some() => {
                        c_idx = Some(idx);
                        break;
                    }
                    _ => {}
                }
            }
            if let (Some(qi), Some(ci)) = (q_idx, c_idx) {
                if let Some(t) = Self::eval_expr_taint_inner(
                    &expr[qi + 1..ci],
                    file,
                    lang,
                    enclosing_type,
                    locals,
                    var_types,
                    alias_env,
                    globals,
                    func_returns,
                    qualified_returns,
                    hierarchy,
                    depth + 1,
                ) {
                    return Some(t);
                }
                if ci + 1 < expr.len() {
                    return Self::eval_expr_taint_inner(
                        &expr[ci + 1..],
                        file,
                        lang,
                        enclosing_type,
                        locals,
                        var_types,
                        alias_env,
                        globals,
                        func_returns,
                        qualified_returns,
                        hierarchy,
                        depth + 1,
                    );
                }
            }
        }

        // Strip balanced outer parentheses: `(1024)`, `("MD5")`, `(1 << 10)`
        if first.kind == TokKind::Punct('(')
            && Self::find_matching(expr, 0, '(', ')') == Some(expr.len() - 1)
            && expr.len() >= 3
        {
            return Self::eval_expr_taint_inner(
                &expr[1..expr.len() - 1],
                file,
                lang,
                enclosing_type,
                locals,
                var_types,
                alias_env,
                globals,
                func_returns,
                qualified_returns,
                hierarchy,
                depth + 1,
            );
        }

        // Constant integer expression folding: `1 << 10`, `512 * 2`, `2048 / 2`, `512 + 512`
        if let Some(folded) = Self::eval_const_int_expr(expr) {
            if let Some(kind) = Self::classify_keysize_literal(folded) {
                return Some(TaintOrigin {
                    kind,
                    trace: vec![format!("{}:{} (const-folded {})", file, first.line, folded)],
                });
            }
        }

        // Handle C/C++ adjacent string literal concatenation (`"M" "D" "5"`) and `+` concatenation (`"MD" + "5"`)
        if let TokKind::StrLit(s1) = &first.kind {
            if matches!(lang, SourceLang::C | SourceLang::Cpp)
                && expr.get(1).is_some_and(|t| matches!(t.kind, TokKind::StrLit(_)))
            {
                let combined: String = expr
                    .iter()
                    .take_while(|t| matches!(t.kind, TokKind::StrLit(_)))
                    .filter_map(|t| match &t.kind {
                        TokKind::StrLit(s) => Some(s.as_str()),
                        _ => None,
                    })
                    .collect();
                if let Some(kind) = Self::classify_algorithm_literal(&combined) {
                    return Some(TaintOrigin {
                        kind,
                        trace: vec![format!("{}:{} (adjacent literal \"{}\")", file, first.line, combined)],
                    });
                }
            }
            if expr.get(1).is_some_and(|t| t.kind == TokKind::Punct('+')) {
                if let Some(Token { kind: TokKind::StrLit(s2), .. }) = expr.get(2) {
                    let combined = format!("{}{}", s1, s2);
                    if let Some(kind) = Self::classify_algorithm_literal(&combined) {
                        return Some(TaintOrigin {
                            kind,
                            trace: vec![format!("{}:{} (concat literal \"{}\")", file, first.line, combined)],
                        });
                    }
                }
            }
        }

        match &first.kind {
            TokKind::StrLit(s) => Self::classify_algorithm_literal(s).map(|kind| TaintOrigin {
                kind,
                trace: vec![format!("{}:{} (literal \"{}\")", file, first.line, s)],
            }),
            TokKind::IntLit(v) => Self::classify_keysize_literal(*v).map(|kind| TaintOrigin {
                kind,
                trace: vec![format!("{}:{} (literal {})", file, first.line, v)],
            }),
            TokKind::Ident(name) => {
                // Container subscript read: `map["alg"]` / `arr[0]`
                if expr.get(1).is_some_and(|t| t.kind == TokKind::Punct('[')) {
                    if let Some(br_close) = Self::find_matching(expr, 1, '[', ']') {
                        if let Some(key) = Self::extract_container_key(&expr[2..br_close]) {
                            return alias_env.lookup_field(name, &key);
                        }
                    }
                }

                let (full_name, next_idx) = Self::read_qualified_name(expr);
                let tail = Self::member_tail(&full_name);

                // Call expression `recv.method(...)` or `foo(...)` -> container getters, wrappers, & typed CHA/monomorphized return resolution
                if next_idx < expr.len() && matches!(expr[next_idx].kind, TokKind::Punct('(')) {
                    let tail_low = tail.to_ascii_lowercase();

                    // Container getter calls: `map.get("alg")`, `map.at("alg")`, `map.getOrDefault("alg", fallback)`
                    if matches!(tail_low.as_str(), "get" | "at" | "getordefault") {
                        if let Some((recv, _)) = Self::split_last_member_sep(&full_name) {
                            let recv_base = Self::member_tail(recv);
                            if let Some(close_idx) = Self::find_matching(expr, next_idx, '(', ')') {
                                let cargs = Self::split_call_args(&expr[next_idx + 1..close_idx]);
                                if let Some(first_arg) = cargs.first() {
                                    if let Some(key) = Self::extract_container_key(first_arg) {
                                        if let Some(t) = alias_env.lookup_field(recv_base, &key) {
                                            return Some(t);
                                        }
                                        if tail_low == "getordefault" && cargs.len() >= 2 {
                                            return Self::eval_expr_taint_inner(
                                                cargs[1],
                                                file,
                                                lang,
                                                enclosing_type,
                                                locals,
                                                var_types,
                                                alias_env,
                                                globals,
                                                func_returns,
                                                qualified_returns,
                                                hierarchy,
                                                depth + 1,
                                            );
                                        }
                                        if !alias_env.locations_for(recv_base).is_empty() {
                                            return None;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // OpenSSL / C broken primitive factory calls: `EVP_md5()`, `EVP_sha1()`, `EVP_des_cbc()`, `EVP_rc4()`, etc.
                    let factory_algo = match tail_low.as_str() {
                        "evp_md5" | "evp_md4" => Some("MD5"),
                        "evp_sha1" => Some("SHA-1"),
                        "evp_des_cbc" | "evp_des_ecb" | "evp_des_cfb" | "evp_des_ofb" => Some("DES"),
                        "evp_des_ede3_cbc" | "evp_des_ede3_ecb" => Some("3DES"),
                        "evp_rc4" | "evp_rc4_40" => Some("RC4"),
                        "evp_rc2_cbc" | "evp_rc2_ecb" => Some("RC2"),
                        "evp_bf_cbc" | "evp_bf_ecb" => Some("Blowfish"),
                        _ => None,
                    };
                    if let Some(kind) = factory_algo.and_then(Self::classify_algorithm_literal) {
                        return Some(TaintOrigin {
                            kind,
                            trace: vec![format!("{}:{} (factory {}())", file, first.line, full_name)],
                        });
                    }

                    // String wrapper constructors like `String::from("MD5")`, `std::string("MD5")`, `std::move(x)`
                    if matches!(tail_low.as_str(), "from" | "string" | "str" | "move" | "forward") {
                        if let Some(close_idx) = Self::find_matching(expr, next_idx, '(', ')') {
                            if close_idx > next_idx + 1 {
                                if let Some(inner_taint) = Self::eval_expr_taint_inner(
                                    &expr[next_idx + 1..close_idx],
                                    file,
                                    lang,
                                    enclosing_type,
                                    locals,
                                    var_types,
                                    alias_env,
                                    globals,
                                    func_returns,
                                    qualified_returns,
                                    hierarchy,
                                    depth + 1,
                                ) {
                                    return Some(inner_taint);
                                }
                            }
                        }
                    }
                    // Transparent string transform methods on a tainted local/global/field receiver (e.g. `alg.toLowerCase()`, `cfg.alg.c_str()`)
                    if (full_name.contains('.') || full_name.contains("->"))
                        && matches!(
                            tail_low.as_str(),
                            "tolowercase" | "touppercase" | "to_lowercase" | "to_uppercase" | "to_ascii_lowercase"
                                | "to_ascii_uppercase" | "trim" | "strip" | "as_str" | "to_string" | "to_owned"
                                | "clone" | "c_str" | "lower" | "upper"
                        )
                    {
                        if let Some((recv_expr, _)) = Self::split_last_member_sep(&full_name) {
                            if let Some((obj, fld)) = Self::split_last_member_sep(recv_expr) {
                                if let Some(t) = alias_env.lookup_field(Self::member_tail(obj), fld) {
                                    return Some(t);
                                }
                            }
                        }
                        if let Some(v) = locals.get(name).or_else(|| globals.get(name)) {
                            return Some(v.clone());
                        }
                    }
                    // Check multi-site constructor DI injected field types (`this.provider.algo()` when 2+ concrete types were injected)
                    if let Some((recv_expr, _)) = Self::split_last_member_sep(&full_name) {
                        let maybe_field = Self::split_last_member_sep(recv_expr)
                            .and_then(|(ow, fl)| {
                                let ow_base = Self::member_tail(ow);
                                if ow_base == "this" || ow_base == "self" {
                                    Some(fl)
                                } else {
                                    None
                                }
                            })
                            .or_else(|| {
                                if !var_types.contains_key(recv_expr) && !hierarchy.known_types.contains(recv_expr) {
                                    Some(recv_expr)
                                } else {
                                    None
                                }
                            });
                        if let (Some(enc_cls), Some(fld)) = (enclosing_type, maybe_field) {
                            for anc in hierarchy.ancestors(enc_cls) {
                                if let Some(injected) = hierarchy.ctor_injected_field_types.get(&(anc, fld.to_string())) {
                                    if !injected.is_empty() {
                                        for inj_ty in injected {
                                            for c_ty in hierarchy.ancestors(inj_ty) {
                                                if let Some(ret) = qualified_returns.get(&(c_ty.clone(), tail.to_string())) {
                                                    let mut t = ret.clone();
                                                    t.trace.push(format!(
                                                        "{}:{} (DI field {}.{} -> {}::{})",
                                                        file, first.line, enc_cls, fld, c_ty, tail
                                                    ));
                                                    return Some(t);
                                                }
                                            }
                                        }
                                        // Only concrete injected types were passed to this DI field — do NOT bleed from uninjected subclasses!
                                        return None;
                                    }
                                }
                            }
                        }
                    }
                    if let Some((recv_ty, is_concrete)) = Self::resolve_receiver_type(&full_name, var_types, alias_env, hierarchy) {
                        let candidate_types = if is_concrete {
                            hierarchy.ancestors(&recv_ty)
                        } else {
                            let mut all = hierarchy.descendants(&recv_ty);
                            for anc in hierarchy.ancestors(&recv_ty) {
                                if !all.contains(&anc) {
                                    all.push(anc);
                                }
                            }
                            all
                        };
                        for ty in &candidate_types {
                            if let Some(ret) = qualified_returns.get(&(ty.clone(), tail.to_string())) {
                                let mut t = ret.clone();
                                if !is_concrete {
                                    t.trace.push(format!(
                                        "{}:{} (virtual dispatch {}.{} -> {}::{})",
                                        file, first.line, recv_ty, tail, ty, tail
                                    ));
                                }
                                return Some(t);
                            }
                        }
                        // Concrete known type that does NOT return a tainted value must NOT bleed from a sibling class!
                        if is_concrete && hierarchy.known_types.contains(&recv_ty) {
                            return None;
                        }
                    }
                    if let Some(ret) = func_returns.get(&full_name).or_else(|| func_returns.get(tail)) {
                        return Some(ret.clone());
                    }
                    // Param-to-return flow passthrough: e.g. `let a = normalize("MD5");`
                    if let Some(close_idx) = Self::find_matching(expr, next_idx, '(', ')') {
                        let cargs = Self::split_call_args(&expr[next_idx + 1..close_idx]);
                        let mut passthrough_indices: Option<&Vec<usize>> = None;
                        if let Some((recv_ty, _)) = Self::resolve_receiver_type(&full_name, var_types, alias_env, hierarchy) {
                            for anc in hierarchy.ancestors(&recv_ty) {
                                if let Some(idxs) = hierarchy.qualified_param_return_passthrough.get(&(anc, tail.to_string())) {
                                    passthrough_indices = Some(idxs);
                                    break;
                                }
                            }
                        }
                        if passthrough_indices.is_none() {
                            passthrough_indices = hierarchy.param_return_passthrough.get(tail);
                        }
                        if let Some(p_indices) = passthrough_indices {
                            for &p_idx in p_indices {
                                if let Some(arg_slice) = cargs.get(p_idx) {
                                    if let Some(mut arg_origin) = Self::eval_expr_taint_inner(
                                        arg_slice,
                                        file,
                                        lang,
                                        enclosing_type,
                                        locals,
                                        var_types,
                                        alias_env,
                                        globals,
                                        func_returns,
                                        qualified_returns,
                                        hierarchy,
                                        depth + 1,
                                    ) {
                                        arg_origin.trace.push(format!(
                                            "{}:{} (return passthrough via {})",
                                            file, first.line, full_name
                                        ));
                                        return Some(arg_origin);
                                    }
                                }
                            }
                        }
                    }
                    return None;
                }

                // Field read (`obj.field` / `obj->field` / `this.field`): strictly isolated per object & class!
                if let Some((owner_expr, field_name)) = Self::split_last_member_sep(&full_name) {
                    let owner_var = Self::member_tail(owner_expr);
                    if let Some(t) = alias_env.lookup_field(owner_var, field_name) {
                        return Some(t);
                    }
                    if owner_var == "this" || owner_var == "self" {
                        if let Some(cls) = enclosing_type {
                            for anc in hierarchy.ancestors(cls) {
                                if let Some(t) = hierarchy.class_field_taints.get(&(anc, field_name.to_string())) {
                                    return Some(t.clone());
                                }
                            }
                        }
                        // Do NOT bleed `this.alg` across unrelated classes via globals
                        return None;
                    }
                    // Static class/namespace constant access (`Config.ALGO` / `Config::ALGO`)
                    if hierarchy.known_types.contains(owner_var) {
                        for anc in hierarchy.ancestors(owner_var) {
                            if let Some(t) = hierarchy.class_field_taints.get(&(anc, field_name.to_string())) {
                                return Some(t.clone());
                            }
                        }
                    }
                    // If `owner_var` is a known local/parameter object instance, do NOT bleed from unrelated global names
                    if var_types.contains_key(owner_var)
                        || locals.contains_key(owner_var)
                        || !alias_env.locations_for(owner_var).is_empty()
                    {
                        return None;
                    }
                    // Module-qualified constant fallback (e.g. `constants.LEGACY_ALGO` / `config.WEAK_HASH`)
                    return globals.get(field_name).cloned();
                }

                // Implicit `this.field` inside a class method if no local variable shadows it
                if let Some(v) = locals.get(name) {
                    return Some(v.clone());
                }
                if let Some(cls) = enclosing_type {
                    for anc in hierarchy.ancestors(cls) {
                        if let Some(t) = hierarchy.class_field_taints.get(&(anc, name.clone())) {
                            return Some(t.clone());
                        }
                    }
                }
                if let Some(v) = globals.get(name) {
                    return Some(v.clone());
                }
                None
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn analyze_function_body(
        func: &FuncDef,
        global_taints: &HashMap<String, TaintOrigin>,
        func_returns: &HashMap<String, TaintOrigin>,
        qualified_returns: &HashMap<(String, String), TaintOrigin>,
        func_side_effects: &HashMap<String, Vec<ParamSideEffect>>,
        qualified_side_effects: &HashMap<(String, String), Vec<ParamSideEffect>>,
        hierarchy: &TypeHierarchy,
    ) -> FunctionBodyAnalysis {
        let tokens = &func.body;
        let n = tokens.len();

        // 1. Seed parameter alias map & polymorphic parameter types
        let mut param_map: HashMap<String, usize> = HashMap::new();
        for (idx, p) in func.params.iter().enumerate() {
            param_map.insert(p.clone(), idx);
        }
        let mut var_types = Self::seed_var_types(func);
        let mut live_locals: HashMap<String, TaintOrigin> = HashMap::new();
        let mut alias_env = AliasEnv::default();

        // 2. Detect guarded/sanitized variables (`if alg == "MD5" { return Err / throw }`)
        let guarded_vars = Self::detect_rejection_guards(tokens);

        // Track whether Java reflection in this function previously targeted a crypto class
        let has_crypto_reflection_context = tokens.iter().any(|t| {
            matches!(&t.kind, TokKind::StrLit(s) if {
                let low = s.to_ascii_lowercase();
                low.contains("javax.crypto") || low.contains("messagedigest") || low == "getinstance" || low == "cipher"
            })
        });

        let mut direct_sinks = Vec::new();
        let mut param_edges = Vec::new();
        let mut seed_calls = Vec::new();
        let mut local_findings = Vec::new();

        // 3. Single-pass forward point-in-time symbolic + Andersen points-to scan over statements & calls
        //    with CFG branch-depth weak-update merging (conditional reassignments never erase pre-branch taint).
        let mut i = 0usize;
        let mut paren_depth = 0usize;
        let mut branch_depth = 0usize;
        let py_base_indent = if func.lang.is_python() {
            tokens.iter().map(|t| t.indent).min().unwrap_or(0)
        } else {
            0
        };
        while i < n {
            match tokens[i].kind {
                TokKind::Punct('(') => paren_depth += 1,
                TokKind::Punct(')') => paren_depth = paren_depth.saturating_sub(1),
                TokKind::Punct('{') if !func.lang.is_python() => branch_depth += 1,
                TokKind::Punct('}') if !func.lang.is_python() => branch_depth = branch_depth.saturating_sub(1),
                _ => {}
            }
            let allow_strong_clear = if func.lang.is_python() {
                tokens[i].indent <= py_base_indent
            } else {
                branch_depth == 0
            };

            // Register typed stack declarations without `=` (e.g. `DigestEngine<WeakPolicy> eng;`, `LegacyCipher c;`)
            if paren_depth == 0 {
                Self::try_register_typed_stack_decl(func, tokens, i, &mut var_types, &mut alias_env, hierarchy);
            }

            // Update local taint, concrete receiver types, points-to aliases, and parameter aliases ONLY at statement-level assignments
            // (paren_depth == 0 prevents Python keyword args like `hashlib.new(name="md5")` from polluting locals)
            if paren_depth == 0 && Self::is_assignment_at(tokens, i) {
                if let Some(LhsTarget::Var(lhs)) = Self::extract_lhs_target(tokens, i, func.lang) {
                    let rhs_stmt = Self::slice_statement_expr(&tokens[i + 1..], func.lang);
                    if let Some(rhs_tok) = rhs_stmt.first() {
                        match &rhs_tok.kind {
                            TokKind::Ident(rhs_id) => {
                                if let Some(&p_idx) = param_map.get(rhs_id) {
                                    param_map.insert(lhs.clone(), p_idx);
                                } else {
                                    // Track param-to-return passthrough across assignments (`let b = normalize(param);`)
                                    let (qname, after_q) = Self::read_qualified_name(rhs_stmt);
                                    if after_q < rhs_stmt.len() && rhs_stmt[after_q].kind == TokKind::Punct('(') {
                                        if let Some(c_close) = Self::find_matching(rhs_stmt, after_q, '(', ')') {
                                            let cargs = Self::split_call_args(&rhs_stmt[after_q + 1..c_close]);
                                            let tail = Self::member_tail(&qname);
                                            if let Some(p_idxs) = hierarchy.param_return_passthrough.get(tail) {
                                                for &pt_idx in p_idxs {
                                                    if let Some(arg_s) = cargs.get(pt_idx) {
                                                        if let Some((_, caller_pidx)) = Self::resolve_param_arg(arg_s, &param_map) {
                                                            param_map.insert(lhs.clone(), caller_pidx);
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            TokKind::StrLit(_) | TokKind::IntLit(_) => {
                                // Only clear parameter alias tracking on unconditional top-level reassignment
                                if allow_strong_clear {
                                    param_map.remove(&lhs);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Self::apply_assignment_at(
                    func,
                    tokens,
                    i,
                    allow_strong_clear,
                    &mut live_locals,
                    &mut var_types,
                    &mut alias_env,
                    global_taints,
                    func_returns,
                    qualified_returns,
                    hierarchy,
                );
                i += 1;
                continue;
            }

            // Detect JS/TS bracket-indexed dynamic reflection call: `crypto[method](arg)` / `subtle[op](arg)`
            if matches!(func.lang, SourceLang::JavaScript | SourceLang::TypeScript)
                && matches!(&tokens[i].kind, TokKind::Ident(obj) if obj == "crypto" || obj == "subtle")
                && i + 1 < n
                && matches!(tokens[i + 1].kind, TokKind::Punct('['))
            {
                if let Some(br_close) = Self::find_matching(tokens, i + 1, '[', ']') {
                    if br_close + 1 < n && matches!(tokens[br_close + 1].kind, TokKind::Punct('(')) {
                        if let Some(call_close) = Self::find_matching(tokens, br_close + 1, '(', ')') {
                            let call_line = tokens[i].line;
                            let args = Self::split_call_args(&tokens[br_close + 2..call_close]);
                            let sink_label = format!("{}[dynamic]", match &tokens[i].kind { TokKind::Ident(s) => s.as_str(), _ => "crypto" });
                            for arg_slice in args {
                                if let Some((var_name, p_idx)) = Self::resolve_param_arg(arg_slice, &param_map) {
                                    direct_sinks.push(DirectSink {
                                        param_idx: p_idx,
                                        sink_name: sink_label.clone(),
                                        sink_kind: SinkKind::AlgorithmSink,
                                        file: func.file.clone(),
                                        line: call_line,
                                        active_guards: Self::active_guards_for(&guarded_vars, &var_name, call_line),
                                    });
                                }
                                if let Some(origin) = Self::eval_expr_taint(
                                    arg_slice,
                                    &func.file,
                                    func.lang,
                                    func.enclosing_type.as_deref(),
                                    &live_locals,
                                    &var_types,
                                    &alias_env,
                                    global_taints,
                                    func_returns,
                                    qualified_returns,
                                    hierarchy,
                                ) {
                                    let arg_var_guarded = arg_slice
                                        .first()
                                        .map(|t| matches!(&t.kind, TokKind::Ident(v) if Self::is_var_guarded_at(&guarded_vars, v, call_line, &origin.kind)))
                                        .unwrap_or(false);
                                    if !arg_var_guarded && Self::taint_matches_sink(&origin.kind, SinkKind::AlgorithmSink) {
                                        let mut chain = origin.trace.clone();
                                        chain.push(format!("{}:{} [REFLECTION SINK: {}]", func.file, call_line, sink_label));
                                        let hops = chain.len().saturating_sub(1);
                                        let (sev, qr, rem) = Self::taint_metadata(&origin.kind, &sink_label);
                                        local_findings.push(DataflowFinding {
                                            sink_file: func.file.clone(),
                                            sink_line: call_line,
                                            sink_api: sink_label.clone(),
                                            language: func.lang.as_str().to_string(),
                                            taint_label: origin.kind.label(),
                                            severity: sev,
                                            quantum_risk: qr,
                                            hops,
                                            provenance_chain: chain,
                                            remediation: rem,
                                        });
                                    }
                                }
                            }
                            i = br_close + 2;
                            continue;
                        }
                    }
                }
            }

            // Inspect normal, templated, container-mutating, out-param-mutating, & reflection call expressions
            if matches!(tokens[i].kind, TokKind::Ident(_)) {
                let (qual_name, after_name) = Self::read_qualified_name(&tokens[i..]);
                let abs_open = i + after_name;
                if abs_open < n && matches!(tokens[abs_open].kind, TokKind::Punct('(')) {
                    let bare = Self::member_tail(&qual_name);
                    if Self::is_control_keyword(bare) || Self::is_comparison_helper(bare) {
                        i = abs_open + 1;
                        continue;
                    }
                    if let Some(abs_close) = Self::find_matching(tokens, abs_open, '(', ')') {
                        let args = Self::split_call_args(&tokens[abs_open + 1..abs_close]);
                        let call_line = tokens[i].line;

                        // Check standard sinks + Python `getattr(hashlib, alg)` + Java reflection `.invoke(..., alg)`
                        let mut sink_kind = Self::classify_sink(&qual_name);
                        let is_py_crypto_getattr = matches!(func.lang, SourceLang::Python)
                            && bare == "getattr"
                            && args.len() >= 2
                            && args[0].iter().any(|t| matches!(&t.kind, TokKind::Ident(s) if s == "hashlib" || s == "Crypto" || s == "cryptography"));
                        let is_java_crypto_invoke = matches!(func.lang, SourceLang::Java)
                            && bare == "invoke"
                            && has_crypto_reflection_context;
                        if sink_kind.is_none() && (is_py_crypto_getattr || is_java_crypto_invoke) {
                            sink_kind = Some(SinkKind::AlgorithmSink);
                        }

                        let recv_type = Self::resolve_receiver_type(&qual_name, &var_types, &alias_env, hierarchy);

                        for (arg_idx, arg_slice) in args.iter().enumerate() {
                            if arg_slice.is_empty() {
                                continue;
                            }
                            if arg_slice.iter().any(|t| matches!(&t.kind, TokKind::Op(op) if matches!(op.as_str(), "==" | "!=" | "<" | "<=" | ">" | ">="))) {
                                continue;
                            }

                            // Case A: Argument derives from one of this function's parameters
                            if let Some((var_name, p_idx)) = Self::resolve_param_arg(arg_slice, &param_map) {
                                let guards = Self::active_guards_for(&guarded_vars, &var_name, call_line);
                                if let Some(sk) = sink_kind {
                                    direct_sinks.push(DirectSink {
                                        param_idx: p_idx,
                                        sink_name: qual_name.clone(),
                                        sink_kind: sk,
                                        file: func.file.clone(),
                                        line: call_line,
                                        active_guards: guards,
                                    });
                                } else {
                                    param_edges.push(ParamEdge {
                                        from_param: p_idx,
                                        to_func_name: bare.to_string(),
                                        receiver_type: recv_type.clone(),
                                        to_param: arg_idx,
                                        call_arg_count: args.len(),
                                        caller_lang: func.lang,
                                        call_file: func.file.clone(),
                                        call_line,
                                        active_guards: guards,
                                    });
                                }
                            }

                            // Case B: Argument resolves to a concrete tainted value at THIS point in execution
                            if let Some(origin) = Self::eval_expr_taint(
                                arg_slice,
                                &func.file,
                                func.lang,
                                func.enclosing_type.as_deref(),
                                &live_locals,
                                &var_types,
                                &alias_env,
                                global_taints,
                                func_returns,
                                qualified_returns,
                                hierarchy,
                            ) {
                                let arg_var_guarded = matches!(&arg_slice[0].kind, TokKind::Ident(v) if Self::is_var_guarded_at(&guarded_vars, v, call_line, &origin.kind));
                                if arg_var_guarded {
                                    continue;
                                }
                                if let Some(sk) = sink_kind {
                                    if Self::taint_matches_sink(&origin.kind, sk) {
                                        let mut chain = origin.trace.clone();
                                        chain.push(format!("{}:{} [SINK: {}]", func.file, call_line, qual_name));
                                        let hops = chain.len().saturating_sub(1);
                                        let (sev, qr, rem) = Self::taint_metadata(&origin.kind, &qual_name);
                                        local_findings.push(DataflowFinding {
                                            sink_file: func.file.clone(),
                                            sink_line: call_line,
                                            sink_api: qual_name.clone(),
                                            language: func.lang.as_str().to_string(),
                                            taint_label: origin.kind.label(),
                                            severity: sev,
                                            quantum_risk: qr,
                                            hops,
                                            provenance_chain: chain,
                                            remediation: rem,
                                        });
                                    }
                                } else {
                                    seed_calls.push(SeedCall {
                                        callee_name: bare.to_string(),
                                        receiver_type: recv_type.clone(),
                                        param_idx: arg_idx,
                                        call_arg_count: args.len(),
                                        caller_lang: func.lang,
                                        origin,
                                        call_file: func.file.clone(),
                                        call_line,
                                    });
                                }
                            }
                        }

                        // Apply container mutator (`map.put`, `vec.push`) and interprocedural out-param side effects
                        if paren_depth == 0 {
                            Self::try_apply_call_mutations(
                                func,
                                tokens,
                                i,
                                &mut live_locals,
                                &var_types,
                                &mut alias_env,
                                global_taints,
                                func_returns,
                                qualified_returns,
                                func_side_effects,
                                qualified_side_effects,
                                hierarchy,
                            );
                        }

                        i = abs_open + 1;
                        continue;
                    }
                }
            }
            i += 1;
        }

        FunctionBodyAnalysis {
            direct_sinks,
            param_edges,
            seed_calls,
            local_findings,
            aliases_resolved: alias_env.aliases_resolved,
        }
    }

    /// Detects block-scoped, value-specific, line-ordered defensive rejection guards such as:
    /// - `if algo == "MD5" { return Err(...); }` (suppresses only `"MD5"` on lines strictly after the guard)
    /// - `if (algo.equals("RC4")) throw new IllegalArgumentException(...);`
    /// - `if bits < 2048 { return error }` (suppresses weak key sizes on lines strictly after the guard)
    ///
    /// Never leaks past `{ ... }` block boundaries and never treats a branch invoking a crypto sink as a guard.
    fn detect_rejection_guards(tokens: &[Token]) -> HashMap<String, Vec<(u32, Option<String>)>> {
        let mut guarded: HashMap<String, Vec<(u32, Option<String>)>> = HashMap::new();
        let n = tokens.len();
        let mut i = 0usize;
        while i < n {
            if matches!(&tokens[i].kind, TokKind::Ident(k) if k == "if") {
                let cond_start = i + 1;
                let mut cond_end = cond_start;
                let mut p_depth = 0usize;
                while cond_end < n {
                    match tokens[cond_end].kind {
                        TokKind::Punct('(') => p_depth += 1,
                        TokKind::Punct(')') => p_depth = p_depth.saturating_sub(1),
                        TokKind::Punct('{') | TokKind::Punct(':') if p_depth == 0 => break,
                        _ => {}
                    }
                    if cond_end - cond_start > 32 {
                        break;
                    }
                    cond_end += 1;
                }

                // Isolate the exact consequent block (`{ ... }` via find_matching, or single statement up to `;`/newline)
                let (branch_slice, guard_end_line) = if cond_end < n && tokens[cond_end].kind == TokKind::Punct('{') {
                    if let Some(close_brace) = Self::find_matching(tokens, cond_end, '{', '}') {
                        (&tokens[cond_end..=close_brace], tokens[close_brace].line)
                    } else {
                        (&tokens[cond_end..(cond_end + 12).min(n)], tokens[cond_end].line)
                    }
                } else {
                    let mut end = cond_end;
                    let start_line = tokens.get(cond_end).map(|t| t.line).unwrap_or(0);
                    while end < n && end < cond_end + 16 {
                        if tokens[end].kind == TokKind::Punct(';') {
                            end += 1;
                            break;
                        }
                        if end > cond_end + 1 && tokens[end].line > start_line + 1 {
                            break;
                        }
                        end += 1;
                    }
                    let end_line = tokens.get(end.saturating_sub(1)).map(|t| t.line).unwrap_or(start_line);
                    (&tokens[cond_end..end], end_line)
                };

                let has_reject_kw = branch_slice.iter().any(|t| {
                    matches!(
                        &t.kind,
                        TokKind::Ident(k)
                            if matches!(
                                k.as_str(),
                                "return" | "throw" | "raise" | "panic" | "Err" | "error" | "abort" | "exit"
                            )
                    )
                });
                // A branch like `if (alg == "MD5") { return createHash(alg); }` is a sink, NOT a rejection guard!
                let calls_crypto_sink = branch_slice.iter().any(|t| {
                    matches!(&t.kind, TokKind::Ident(k) if Self::classify_sink(k).is_some())
                });

                if has_reject_kw && !calls_crypto_sink {
                    let cond = &tokens[cond_start..cond_end];
                    let mut guarded_norms: Vec<Option<String>> = Vec::new();
                    for t in cond {
                        match &t.kind {
                            TokKind::StrLit(s) => {
                                if let Some(TaintKind::WeakAlgorithm { normalized, .. }) = Self::classify_algorithm_literal(s) {
                                    guarded_norms.push(Some(normalized));
                                }
                            }
                            TokKind::IntLit(v) if matches!(*v, 512 | 768 | 1024 | 2048 | 3072) => {
                                guarded_norms.push(None);
                            }
                            _ => {}
                        }
                    }
                    if !guarded_norms.is_empty() {
                        for t in cond {
                            if let TokKind::Ident(var) = &t.kind {
                                if !Self::is_keyword(var) && !Self::is_comparison_helper(var) {
                                    let entry = guarded.entry(var.clone()).or_default();
                                    for norm in &guarded_norms {
                                        entry.push((guard_end_line, norm.clone()));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            i += 1;
        }
        guarded
    }

    fn active_guards_for(
        guards: &HashMap<String, Vec<(u32, Option<String>)>>,
        var: &str,
        call_line: u32,
    ) -> Vec<Option<String>> {
        guards
            .get(var)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|(guard_line, _)| call_line > *guard_line)
                    .map(|(_, alg)| alg.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn taint_blocked_by_guards(active_guards: &[Option<String>], taint_kind: &TaintKind) -> bool {
        active_guards.iter().any(|specific_alg| match (taint_kind, specific_alg) {
            (TaintKind::WeakAlgorithm { normalized, .. }, Some(g_alg)) => normalized == g_alg,
            (TaintKind::WeakKeyBits { .. }, None) => true,
            _ => false,
        })
    }

    fn is_var_guarded_at(
        guards: &HashMap<String, Vec<(u32, Option<String>)>>,
        var: &str,
        call_line: u32,
        taint_kind: &TaintKind,
    ) -> bool {
        let active = Self::active_guards_for(guards, var, call_line);
        Self::taint_blocked_by_guards(&active, taint_kind)
    }

    fn resolve_param_arg(arg: &[Token], param_map: &HashMap<String, usize>) -> Option<(String, usize)> {
        let mut slice = arg;
        while let Some(first) = slice.first() {
            if matches!(first.kind, TokKind::Punct('&') | TokKind::Punct('*')) {
                slice = &slice[1..];
            } else {
                break;
            }
        }
        if slice.len() == 1 {
            if let TokKind::Ident(name) = &slice[0].kind {
                if let Some(&idx) = param_map.get(name) {
                    return Some((name.clone(), idx));
                }
            }
        }
        // Handle `arg.as_str()` / `arg.c_str()` / `arg.trim()`
        if slice.len() >= 3 {
            if let TokKind::Ident(name) = &slice[0].kind {
                if matches!(slice[1].kind, TokKind::Punct('.')) {
                    if let Some(&idx) = param_map.get(name) {
                        return Some((name.clone(), idx));
                    }
                }
            }
        }
        None
    }

    // ─── Token Utility Helpers ───────────────────────────────────────────────

    fn read_qualified_name(tokens: &[Token]) -> (String, usize) {
        let mut out = String::new();
        let mut idx = if let Some(Token { kind: TokKind::Ident(s), .. }) = tokens.first() {
            out.push_str(s);
            1usize
        } else {
            return (out, 0);
        };
        loop {
            // Consume template arguments attached to a type or function call:
            // `DigestEngine<WeakPolicy>::run` / `run_hash<WeakPolicy>()` / Rust `run_hash::<WeakPolicy>()`
            let lt_opt = if idx < tokens.len() && tokens[idx].kind == TokKind::Punct('<') {
                Some(idx)
            } else if idx + 1 < tokens.len()
                && matches!(&tokens[idx].kind, TokKind::Op(op) if op == "::")
                && tokens[idx + 1].kind == TokKind::Punct('<')
            {
                Some(idx + 1)
            } else {
                None
            };
            if let Some(lt) = lt_opt {
                if let Some(gt) = Self::find_matching_angle(tokens, lt) {
                    let after_gt = tokens.get(gt + 1).map(|t| &t.kind);
                    let valid_follow = matches!(
                        after_gt,
                        Some(TokKind::Punct('(') | TokKind::Punct('.'))
                    ) || matches!(after_gt, Some(TokKind::Op(op)) if op == "::" || op == "->");
                    if valid_follow {
                        if let Some(targs) = Self::parse_template_args(&tokens[lt + 1..gt]) {
                            let joined: Vec<String> = targs.iter().map(TemplateArg::display).collect();
                            out.push('<');
                            out.push_str(&joined.join(","));
                            out.push('>');
                            idx = gt + 1;
                        }
                    }
                }
            }
            if idx + 1 >= tokens.len() {
                break;
            }
            let sep = match &tokens[idx].kind {
                TokKind::Punct('.') => ".",
                TokKind::Op(op) if op == "::" => "::",
                TokKind::Op(op) if op == "->" => "->",
                _ => break,
            };
            if let TokKind::Ident(next) = &tokens[idx + 1].kind {
                out.push_str(sep);
                out.push_str(next);
                idx += 2;
            } else {
                break;
            }
        }
        (out, idx)
    }

    /// Splits `s` at the LAST member separator (`.`, `::`, `->`) outside `<...>` angle brackets
    /// so specialized template names like `Wrapper<WeakPolicy>` and `sink_wrap<int>` stay intact.
    fn split_last_member_sep(s: &str) -> Option<(&str, &str)> {
        let bytes = s.as_bytes();
        let mut ang = 0usize;
        let mut i = bytes.len();
        while i > 0 {
            i -= 1;
            if bytes[i] == b'>' {
                if i > 0 && bytes[i - 1] == b'-' && ang == 0 {
                    return Some((&s[..i - 1], &s[i + 1..]));
                }
                ang += 1;
            } else if bytes[i] == b'<' {
                ang = ang.saturating_sub(1);
            } else if ang == 0 {
                if bytes[i] == b'.' {
                    return Some((&s[..i], &s[i + 1..]));
                }
                if bytes[i] == b':' && i > 0 && bytes[i - 1] == b':' {
                    return Some((&s[..i - 1], &s[i + 1..]));
                }
            }
        }
        None
    }

    fn member_tail(s: &str) -> &str {
        Self::split_last_member_sep(s).map(|(_, t)| t).unwrap_or(s)
    }

    /// Slices a single statement expression starting at `tokens[0]`, stopping cleanly at depth-0 `;`, `}`,
    /// or statement-ending line breaks so downstream statements can never leak into RHS/return evaluation.
    fn slice_statement_expr(tokens: &[Token], lang: SourceLang) -> &[Token] {
        let mut p_depth = 0usize;
        let mut b_depth = 0usize;
        let mut c_depth = 0usize;
        for (i, tok) in tokens.iter().enumerate() {
            if i > 0 && p_depth == 0 && b_depth == 0 && c_depth == 0 && tok.line > tokens[i - 1].line {
                let prev_continues = matches!(
                    tokens[i - 1].kind,
                    TokKind::Punct('+' | '-' | '?' | ':' | ',' | '=' | '.')
                ) || matches!(&tokens[i - 1].kind, TokKind::Op(op) if matches!(op.as_str(), "&&" | "||" | "->" | "::"));
                let next_continues = matches!(tok.kind, TokKind::Punct('.' | '?' | ':'))
                    || matches!(&tok.kind, TokKind::Op(op) if matches!(op.as_str(), "&&" | "||" | "->"));
                if !prev_continues && !next_continues {
                    // Always split on newline for newline-delimited languages OR when next token starts a new statement keyword
                    if matches!(lang, SourceLang::Python | SourceLang::Go | SourceLang::JavaScript | SourceLang::TypeScript)
                        || matches!(&tok.kind, TokKind::Ident(k) if matches!(k.as_str(), "let" | "const" | "var" | "return" | "if" | "for" | "while"))
                    {
                        return &tokens[..i];
                    }
                }
            }
            match &tok.kind {
                TokKind::Punct('(') => p_depth += 1,
                TokKind::Punct(')') => {
                    if p_depth == 0 {
                        return &tokens[..i];
                    }
                    p_depth -= 1;
                }
                TokKind::Punct('[') => b_depth += 1,
                TokKind::Punct(']') => {
                    if b_depth == 0 {
                        return &tokens[..i];
                    }
                    b_depth -= 1;
                }
                TokKind::Punct('{') => {
                    // Allow `{` inside an expression (object/struct literal at start or after ident/operator),
                    // but stop if `{` opens a block after an expression in non-object position.
                    c_depth += 1;
                }
                TokKind::Punct('}') => {
                    if c_depth == 0 {
                        return &tokens[..i];
                    }
                    c_depth -= 1;
                }
                TokKind::Punct(';') if p_depth == 0 && b_depth == 0 && c_depth == 0 => {
                    return &tokens[..i];
                }
                _ => {}
            }
        }
        tokens
    }

    /// Bounded `<...>` matcher (max 48 tokens) that aborts immediately on statement/comparison delimiters
    /// so `for (i = 0; i < n; i++)` never triggers O(N^2) scans or false template parses.
    fn find_matching_angle(tokens: &[Token], open_idx: usize) -> Option<usize> {
        let mut depth = 0usize;
        let limit = tokens.len().min(open_idx + 48);
        for (idx, tok) in tokens.iter().enumerate().take(limit).skip(open_idx) {
            match &tok.kind {
                TokKind::Punct('<') => depth += 1,
                TokKind::Punct('>') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(idx);
                    }
                }
                TokKind::Punct(';' | '{' | '}' | '=') => return None,
                TokKind::Op(op) if matches!(op.as_str(), "==" | "!=" | "&&" | "||" | "=>") => return None,
                _ => {}
            }
        }
        None
    }

    fn is_builtin_type_name(s: &str) -> bool {
        matches!(
            s,
            "int" | "long" | "short" | "byte" | "char" | "bool" | "boolean" | "string" | "String"
                | "void" | "float" | "double" | "str" | "usize" | "isize" | "u8" | "u16" | "u32"
                | "u64" | "u128" | "i8" | "i16" | "i32" | "i64" | "i128" | "number" | "any" | "unknown"
        )
    }

    fn find_matching(tokens: &[Token], open_idx: usize, open_ch: char, close_ch: char) -> Option<usize> {
        let mut depth = 0usize;
        for (offset, tok) in tokens[open_idx..].iter().enumerate() {
            if tok.kind == TokKind::Punct(open_ch) {
                depth += 1;
            } else if tok.kind == TokKind::Punct(close_ch) {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(open_idx + offset);
                }
            }
        }
        None
    }

    fn split_call_args(tokens: &[Token]) -> Vec<&[Token]> {
        let mut args = Vec::new();
        let mut depth = 0usize;
        let mut start = 0usize;
        for (i, t) in tokens.iter().enumerate() {
            match t.kind {
                TokKind::Punct('(' | '[' | '{') => depth += 1,
                TokKind::Punct(')' | ']' | '}') => depth = depth.saturating_sub(1),
                TokKind::Punct(',') if depth == 0 => {
                    args.push(&tokens[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        if start < tokens.len() {
            args.push(&tokens[start..]);
        }
        args
    }

    fn is_keyword(s: &str) -> bool {
        matches!(
            s,
            "if" | "else" | "for" | "while" | "loop" | "match" | "switch" | "case" | "return"
                | "break" | "continue" | "fn" | "func" | "function" | "def" | "class" | "struct"
                | "enum" | "impl" | "trait" | "interface" | "type" | "pub" | "public" | "private"
                | "protected" | "static" | "final" | "const" | "let" | "var" | "mut" | "void"
                | "int" | "long" | "char" | "bool" | "boolean" | "string" | "String" | "auto"
                | "async" | "await" | "export" | "import" | "from" | "package" | "use" | "mod"
                | "try" | "catch" | "finally" | "throw" | "raise" | "new" | "true" | "false"
                | "null" | "nil" | "None" | "True" | "False" | "unsafe" | "extern"
        )
    }

    fn is_control_keyword(s: &str) -> bool {
        matches!(
            s,
            "if" | "for" | "while" | "switch" | "catch" | "match" | "sizeof" | "typeof" | "return"
        )
    }

    fn is_comparison_helper(s: &str) -> bool {
        matches!(
            s,
            "equals" | "equalsIgnoreCase" | "eq_ignore_ascii_case" | "strcmp" | "strcasecmp" | "strncmp" | "contains"
        )
    }

    // ─── C/C++ Bounded Preprocessor (Object & Function-Like Macros, `#`, `##`, Line Splicing) ─

    fn collect_c_cpp_macros(files: &[(String, String)]) -> HashMap<String, (Option<Vec<String>>, String)> {
        let mut macros: HashMap<String, (Option<Vec<String>>, String)> = HashMap::new();
        for (path, src) in files {
            if !matches!(SourceLang::from_path(path), Some(SourceLang::C | SourceLang::Cpp)) {
                continue;
            }
            let lines: Vec<&str> = src.lines().collect();
            let mut idx = 0usize;
            while idx < lines.len() {
                let trimmed = lines[idx].trim_start();
                if let Some(after_hash) = trimmed.strip_prefix('#') {
                    let after_hash = after_hash.trim_start();
                    if let Some(mut rest) = after_hash.strip_prefix("define") {
                        if rest.starts_with(char::is_whitespace) {
                            let mut joined = rest.trim_start().to_string();
                            while joined.ends_with('\\') && idx + 1 < lines.len() {
                                joined.pop();
                                idx += 1;
                                joined.push(' ');
                                joined.push_str(lines[idx].trim());
                            }
                            rest = joined.as_str();
                            let bytes = rest.as_bytes();
                            let mut name_end = 0usize;
                            while name_end < bytes.len()
                                && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'_')
                            {
                                name_end += 1;
                            }
                            if name_end > 0 {
                                let name = rest[..name_end].to_string();
                                let after_name = &rest[name_end..];
                                // Function-like macro ONLY when `(` immediately follows macro name with no whitespace
                                if let Some(after_open) = after_name.strip_prefix('(') {
                                    if let Some(close_pos) = after_open.find(')') {
                                        let params: Vec<String> = after_open[..close_pos]
                                            .split(',')
                                            .map(|p| p.trim().to_string())
                                            .filter(|p| !p.is_empty() && p != "...")
                                            .collect();
                                        let body = after_open[close_pos + 1..].trim().to_string();
                                        if !body.is_empty() && macros.len() < 4096 {
                                            macros.insert(name, (Some(params), body));
                                        }
                                    }
                                } else {
                                    let body = after_name.trim().to_string();
                                    if !body.is_empty() && macros.len() < 4096 {
                                        macros.insert(name, (None, body));
                                    }
                                }
                            }
                        }
                    }
                }
                idx += 1;
            }
        }
        macros
    }

    fn expand_c_cpp_macros(src: &str, macros: &HashMap<String, (Option<Vec<String>>, String)>) -> String {
        let max_out = src.len().saturating_mul(4).saturating_add(8192).min(4 * 1024 * 1024);
        let mut out = String::with_capacity(src.len().min(max_out));
        let lines: Vec<&str> = src.lines().collect();
        let mut in_block_comment = false;
        for (line_idx, line) in lines.iter().enumerate() {
            if line_idx > 0 {
                out.push('\n');
            }
            let trimmed = line.trim_start();
            // Keep `#define` and other preprocessor directives untouched so line numbers & `#define` extraction stay exact
            if !in_block_comment && trimmed.starts_with('#') {
                out.push_str(line);
                continue;
            }
            let mut active = HashSet::new();
            let expanded = Self::expand_c_line(line, macros, &mut active, 0, max_out.saturating_sub(out.len()), &mut in_block_comment);
            out.push_str(&expanded);
            if out.len() >= max_out {
                break;
            }
        }
        out
    }

    fn expand_c_line(
        input: &str,
        macros: &HashMap<String, (Option<Vec<String>>, String)>,
        active: &mut HashSet<String>,
        depth: usize,
        budget: usize,
        in_block_comment: &mut bool,
    ) -> String {
        if depth > 6 || budget == 0 {
            return input.to_string();
        }
        let bytes = input.as_bytes();
        let n = bytes.len();
        let mut out = String::with_capacity(n);
        let mut i = 0usize;

        while i < n && out.len() < budget {
            if *in_block_comment {
                if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    out.push_str("*/");
                    *in_block_comment = false;
                    i += 2;
                } else {
                    out.push(bytes[i] as char);
                    i += 1;
                }
                continue;
            }
            if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                out.push_str(&input[i..]);
                break;
            }
            if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                out.push_str("/*");
                *in_block_comment = true;
                i += 2;
                continue;
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let q = bytes[i];
                out.push(q as char);
                i += 1;
                while i < n {
                    let b = bytes[i];
                    out.push(b as char);
                    i += 1;
                    if b == b'\\' && i < n {
                        out.push(bytes[i] as char);
                        i += 1;
                    } else if b == q {
                        break;
                    }
                }
                continue;
            }
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &input[start..i];
                if !active.contains(ident) {
                    if let Some((params_opt, body)) = macros.get(ident) {
                        match params_opt {
                            None => {
                                active.insert(ident.to_string());
                                let mut dummy_comment = false;
                                let sub = Self::expand_c_line(
                                    body,
                                    macros,
                                    active,
                                    depth + 1,
                                    budget.saturating_sub(out.len()),
                                    &mut dummy_comment,
                                );
                                active.remove(ident);
                                out.push_str(&sub);
                                continue;
                            }
                            Some(params) => {
                                let mut j = i;
                                while j < n && matches!(bytes[j], b' ' | b'\t') {
                                    j += 1;
                                }
                                if j < n && bytes[j] == b'(' {
                                    // Parse balanced call arguments
                                    let mut pdepth = 0usize;
                                    let mut k = j + 1;
                                    let mut arg_start = k;
                                    let mut args: Vec<String> = Vec::new();
                                    let mut in_str: Option<u8> = None;
                                    let mut close_pos = None;
                                    while k < n {
                                        let b = bytes[k];
                                        if let Some(q) = in_str {
                                            if b == b'\\' && k + 1 < n {
                                                k += 2;
                                                continue;
                                            }
                                            if b == q {
                                                in_str = None;
                                            }
                                            k += 1;
                                            continue;
                                        }
                                        if b == b'"' || b == b'\'' {
                                            in_str = Some(b);
                                        } else if b == b'(' {
                                            pdepth += 1;
                                        } else if b == b')' {
                                            if pdepth == 0 {
                                                let piece = input[arg_start..k].trim();
                                                if !piece.is_empty() || !args.is_empty() {
                                                    args.push(piece.to_string());
                                                }
                                                close_pos = Some(k);
                                                break;
                                            }
                                            pdepth -= 1;
                                        } else if b == b',' && pdepth == 0 {
                                            args.push(input[arg_start..k].trim().to_string());
                                            arg_start = k + 1;
                                        }
                                        k += 1;
                                    }
                                    if let Some(cpos) = close_pos {
                                        let substituted = Self::substitute_macro_body(body, params, &args);
                                        active.insert(ident.to_string());
                                        let mut dummy_comment = false;
                                        let sub = Self::expand_c_line(
                                            &substituted,
                                            macros,
                                            active,
                                            depth + 1,
                                            budget.saturating_sub(out.len()),
                                            &mut dummy_comment,
                                        );
                                        active.remove(ident);
                                        out.push_str(&sub);
                                        i = cpos + 1;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                out.push_str(ident);
                continue;
            }
            // Copy UTF-8 character safely
            if let Some(ch) = input[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        out
    }

    fn substitute_macro_body(body: &str, params: &[String], args: &[String]) -> String {
        let param_map: HashMap<&str, &str> = params
            .iter()
            .enumerate()
            .filter_map(|(idx, p)| args.get(idx).map(|a| (p.as_str(), a.as_str())))
            .collect();
        // 1. Substitute `#param` stringification and bare `param` identifiers
        let bytes = body.as_bytes();
        let n = bytes.len();
        let mut stage1 = String::with_capacity(body.len() + 32);
        let mut i = 0usize;
        while i < n {
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let q = bytes[i];
                stage1.push(q as char);
                i += 1;
                while i < n {
                    let b = bytes[i];
                    stage1.push(b as char);
                    i += 1;
                    if b == b'\\' && i < n {
                        stage1.push(bytes[i] as char);
                        i += 1;
                    } else if b == q {
                        break;
                    }
                }
                continue;
            }
            if bytes[i] == b'#' && bytes.get(i + 1) == Some(&b'#') {
                stage1.push_str("##");
                i += 2;
                continue;
            }
            if bytes[i] == b'#' {
                let mut j = i + 1;
                while j < n && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                let start = j;
                while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                let pname = &body[start..j];
                if let Some(arg_val) = param_map.get(pname) {
                    stage1.push('"');
                    stage1.push_str(&arg_val.replace('\\', "\\\\").replace('"', "\\\""));
                    stage1.push('"');
                    i = j;
                    continue;
                }
            }
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let tok = &body[start..i];
                if let Some(arg_val) = param_map.get(tok) {
                    stage1.push_str(arg_val);
                } else {
                    stage1.push_str(tok);
                }
                continue;
            }
            if let Some(ch) = body[i..].chars().next() {
                stage1.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        // 2. Collapse C/C++ token-pasting operator `##` (stripping surrounding horizontal spaces)
        if !stage1.contains("##") {
            return stage1;
        }
        let mut pasted = String::with_capacity(stage1.len());
        let mut rest = stage1.as_str();
        while let Some(pos) = rest.find("##") {
            pasted.push_str(rest[..pos].trim_end_matches([' ', '\t']));
            rest = rest[pos + 2..].trim_start_matches([' ', '\t']);
        }
        pasted.push_str(rest);
        pasted
    }

    // ─── Constant Integer Expression Folding (`1 << 10`, `512 * 2`, `(1024)`) ─

    fn eval_const_int_expr(expr: &[Token]) -> Option<u64> {
        let mut slice = expr;
        while slice.len() >= 2
            && slice.first().is_some_and(|t| t.kind == TokKind::Punct('('))
            && Self::find_matching(slice, 0, '(', ')') == Some(slice.len() - 1)
        {
            slice = &slice[1..slice.len() - 1];
        }
        if slice.is_empty() {
            return None;
        }
        if slice.len() == 1 {
            return match slice[0].kind {
                TokKind::IntLit(v) => Some(v),
                _ => None,
            };
        }
        // Binary arithmetic/shift folding: find lowest-precedence operator at depth 0
        for pass in 0..3 {
            let mut depth = 0usize;
            for (idx, tok) in slice.iter().enumerate() {
                match &tok.kind {
                    TokKind::Punct('(') => depth += 1,
                    TokKind::Punct(')') => depth = depth.saturating_sub(1),
                    _ if depth == 0 && idx > 0 && idx + 1 < slice.len() => {
                        let matched = match (pass, &tok.kind) {
                            (0, TokKind::Op(op)) if op == "<<" || op == ">>" => Some(op.as_str()),
                            (1, TokKind::Punct('+')) => Some("+"),
                            (1, TokKind::Punct('-')) => Some("-"),
                            (2, TokKind::Punct('*')) => Some("*"),
                            (2, TokKind::Punct('/')) => Some("/"),
                            _ => None,
                        };
                        if let Some(op) = matched {
                            let lhs = Self::eval_const_int_expr(&slice[..idx])?;
                            let rhs = Self::eval_const_int_expr(&slice[idx + 1..])?;
                            return match op {
                                "<<" => (rhs < 64).then(|| lhs.checked_shl(rhs as u32)).flatten(),
                                ">>" => (rhs < 64).then(|| lhs.checked_shr(rhs as u32)).flatten(),
                                "+" => lhs.checked_add(rhs),
                                "-" => lhs.checked_sub(rhs),
                                "*" => lhs.checked_mul(rhs),
                                "/" => (rhs > 0).then(|| lhs / rhs),
                                _ => None,
                            };
                        }
                    }
                    _ => {}
                }
            }
        }
        None
    }

    // ─── Param-to-Return Flow Passthrough Summaries (`normalize(alg) -> alg.toLowerCase()`) ─

    fn collect_param_return_passthroughs(funcs: &[FuncDef], hierarchy: &mut TypeHierarchy) {
        let mut method_owners: HashMap<String, HashSet<String>> = HashMap::new();
        for f in funcs {
            if let Some(ref ty) = f.enclosing_type {
                method_owners.entry(f.name.clone()).or_default().insert(ty.clone());
            }
        }
        for _ in 0..4 {
            let mut changed = false;
            for f in funcs {
                if f.params.is_empty() || !f.template_params.is_empty() {
                    continue;
                }
                if let Some(ref ty) = f.enclosing_type {
                    if hierarchy.type_template_params.contains_key(ty) {
                        continue;
                    }
                }
                let mut pmap: HashMap<String, usize> = f
                    .params
                    .iter()
                    .enumerate()
                    .map(|(idx, p)| (p.clone(), idx))
                    .collect();
                let tokens = &f.body;
                let n = tokens.len();
                let mut pdepth = 0usize;
                let mut found_indices: Vec<usize> = Vec::new();

                let eval_ret_param = |expr: &[Token], pmap: &HashMap<String, usize>, hier: &TypeHierarchy| -> Option<usize> {
                    let first = expr.first()?;
                    if let TokKind::Ident(id) = &first.kind {
                        if let Some(&pidx) = pmap.get(id) {
                            return Some(pidx);
                        }
                        let (qname, after_q) = Self::read_qualified_name(expr);
                        if after_q < expr.len() && expr[after_q].kind == TokKind::Punct('(') {
                            if let Some(c_close) = Self::find_matching(expr, after_q, '(', ')') {
                                let cargs = Self::split_call_args(&expr[after_q + 1..c_close]);
                                let tail = Self::member_tail(&qname);
                                let tail_low = tail.to_ascii_lowercase();
                                // Wrapper constructors or known passthrough callees
                                if matches!(tail_low.as_str(), "from" | "string" | "str" | "move" | "forward") {
                                    if let Some(a0) = cargs.first() {
                                        if let Some((_, pidx)) = Self::resolve_param_arg(a0, pmap) {
                                            return Some(pidx);
                                        }
                                    }
                                }
                                if let Some(pt_idxs) = hier.param_return_passthrough.get(tail) {
                                    for &pt in pt_idxs {
                                        if let Some(a) = cargs.get(pt) {
                                            if let Some((_, pidx)) = Self::resolve_param_arg(a, pmap) {
                                                return Some(pidx);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    None
                };

                for i in 0..n {
                    if tokens[i].kind == TokKind::Punct('(') {
                        pdepth += 1;
                    } else if tokens[i].kind == TokKind::Punct(')') {
                        pdepth = pdepth.saturating_sub(1);
                    }
                    if pdepth == 0 && Self::is_assignment_at(tokens, i) {
                        if let Some(LhsTarget::Var(lhs)) = Self::extract_lhs_target(tokens, i, f.lang) {
                            let rhs = Self::slice_statement_expr(&tokens[i + 1..], f.lang);
                            if let Some(pidx) = eval_ret_param(rhs, &pmap, hierarchy) {
                                pmap.insert(lhs, pidx);
                            }
                        }
                    }
                    if matches!(&tokens[i].kind, TokKind::Ident(k) if k == "return") && i + 1 < n {
                        let ret_expr = Self::slice_statement_expr(&tokens[i + 1..], f.lang);
                        if let Some(pidx) = eval_ret_param(ret_expr, &pmap, hierarchy) {
                            if !found_indices.contains(&pidx) {
                                found_indices.push(pidx);
                            }
                        }
                    }
                }
                // Rust implicit trailing return expression
                if matches!(f.lang, SourceLang::Rust) && !tokens.is_empty() && tokens[n - 1].kind != TokKind::Punct(';') {
                    let mut expr_start = n - 1;
                    while expr_start > 0
                        && !matches!(tokens[expr_start - 1].kind, TokKind::Punct(';') | TokKind::Punct('{') | TokKind::Punct('}'))
                    {
                        expr_start -= 1;
                    }
                    if let Some(pidx) = eval_ret_param(&tokens[expr_start..], &pmap, hierarchy) {
                        if !found_indices.contains(&pidx) {
                            found_indices.push(pidx);
                        }
                    }
                }
                if !found_indices.is_empty() {
                    if let Some(ref ty) = f.enclosing_type {
                        let entry = hierarchy
                            .qualified_param_return_passthrough
                            .entry((ty.clone(), f.name.clone()))
                            .or_default();
                        for &pidx in &found_indices {
                            if !entry.contains(&pidx) {
                                entry.push(pidx);
                                changed = true;
                            }
                        }
                        if method_owners.get(&f.name).map(|s| s.len()).unwrap_or(0) <= 1 {
                            let bare = hierarchy.param_return_passthrough.entry(f.name.clone()).or_default();
                            for &pidx in &found_indices {
                                if !bare.contains(&pidx) {
                                    bare.push(pidx);
                                    changed = true;
                                }
                            }
                        }
                    } else {
                        let bare = hierarchy.param_return_passthrough.entry(f.name.clone()).or_default();
                        for &pidx in &found_indices {
                            if !bare.contains(&pidx) {
                                bare.push(pidx);
                                changed = true;
                            }
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }
}

impl DirectSink {
    fn sink_api_name(&self) -> &str {
        &self.sink_name
    }
}

struct FunctionBodyAnalysis {
    direct_sinks: Vec<DirectSink>,
    param_edges: Vec<ParamEdge>,
    seed_calls: Vec<SeedCall>,
    local_findings: Vec<DataflowFinding>,
    aliases_resolved: usize,
}

