use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// Static Single Assignment (SSA) IR Instruction.
#[derive(Debug, Clone, PartialEq)]
pub enum SsaInstruction {
    // Arithmetic
    Add(String, String, String),
    Sub(String, String, String),
    Mul(String, String, String),
    Div(String, String, String),
    Mod(String, String, String),

    // Bitwise
    Shl(String, String, String),
    Shr(String, String, String),
    BitAnd(String, String, String),
    BitOr(String, String, String),
    BitXor(String, String, String),

    // Memory operations
    Load(String, String),   // Target variable, source pointer/offset variable
    Store(String, String),  // Target pointer/offset variable, source variable
    Alloc(String, usize),   // Allocates a symbolic block of size

    // Assignments and Literals
    Assign(String, String),      // Target variable, source variable
    AssignLiteral(String, i64),  // Target variable, concrete integer

    // Control Flow
    Phi(String, Vec<String>),             // Target variable, list of source variables from branches
    Branch(String, String, String),       // Condition variable, True label, False label
    Label(String),                        // Control flow block label
    Jump(String),                         // Unconditional jump to label

    // Verification Assertions (Bound Checks)
    AssertLess(String, String),
    AssertGreaterEq(String, String),

    // Comparisons & Boolean Logic
    Lt(String, String, String),
    Le(String, String, String),
    Gt(String, String, String),
    Ge(String, String, String),
    Eq(String, String, String),
    Ne(String, String, String),
    LogicalAnd(String, String, String),
    LogicalOr(String, String, String),
}

/// Lexical scope block tracker for resolving variable names to their active SSA versions.
#[derive(Debug, Clone)]
pub struct Scope {
    pub bindings: HashMap<String, String>, // original_name -> active_ssa_name
}

/// The Engine that translates a raw Tree-Sitter AST into an exhaustive SSA format.
pub struct SsaLifter {
    // Tracks the count of variable versions globally (e.g., "x" -> 3 for "x_3")
    variable_version_counters: HashMap<String, u32>,
    // Stack of active lexical scopes
    scope_stack: Vec<Scope>,
    // List of generated instructions
    pub instructions: Vec<SsaInstruction>,
    // Label counters for control flow blocks
    label_counter: u32,
    // Temporary variable counter
    temp_counter: u32,
}

impl Default for SsaLifter {
    fn default() -> Self {
        Self::new()
    }
}

impl SsaLifter {
    pub fn new() -> Self {
        Self {
            variable_version_counters: HashMap::new(),
            scope_stack: vec![Scope { bindings: HashMap::new() }],
            instructions: Vec::new(),
            label_counter: 0,
            temp_counter: 0,
        }
    }

    /// Generates a fresh temporary variable name
    fn fresh_temp(&mut self) -> String {
        self.temp_counter += 1;
        format!("t_{}", self.temp_counter)
    }

    /// Generates a fresh control flow label name
    fn fresh_label(&mut self, prefix: &str) -> String {
        self.label_counter += 1;
        format!("label_{}_{}", prefix, self.label_counter)
    }

    /// Pushes a new lexical scope
    fn push_scope(&mut self) {
        self.scope_stack.push(Scope { bindings: HashMap::new() });
    }

    /// Pops the active lexical scope
    fn pop_scope(&mut self) {
        if self.scope_stack.len() > 1 {
            self.scope_stack.pop();
        }
    }

    /// Resolves the currently active SSA name for a given variable
    pub fn resolve_variable(&self, name: &str) -> String {
        for scope in self.scope_stack.iter().rev() {
            if let Some(ssa_name) = scope.bindings.get(name) {
                return ssa_name.clone();
            }
        }
        // Fallback for global or undeclared variables
        format!("{}_0", name)
    }

    /// Generates a new SSA version of a variable and binds it in the active scope
    pub fn define_variable(&mut self, name: &str) -> String {
        let counter = self.variable_version_counters.entry(name.to_string()).or_insert(0);
        *counter += 1;
        let ssa_name = format!("{}_{}", name, counter);
        
        if let Some(active_scope) = self.scope_stack.last_mut() {
            active_scope.bindings.insert(name.to_string(), ssa_name.clone());
        }
        ssa_name
    }

    /// Reassigns an existing variable in the nearest enclosing scope where it was declared,
    /// or defines it in the current scope if undeclared.
    pub fn reassign_variable(&mut self, name: &str) -> String {
        let counter = self.variable_version_counters.entry(name.to_string()).or_insert(0);
        *counter += 1;
        let ssa_name = format!("{}_{}", name, counter);

        for scope in self.scope_stack.iter_mut().rev() {
            if scope.bindings.contains_key(name) {
                scope.bindings.insert(name.to_string(), ssa_name.clone());
                return ssa_name;
            }
        }
        if let Some(active_scope) = self.scope_stack.last_mut() {
            active_scope.bindings.insert(name.to_string(), ssa_name.clone());
        }
        ssa_name
    }

    fn snapshot_scopes(&self) -> Vec<HashMap<String, String>> {
        self.scope_stack.iter().map(|s| s.bindings.clone()).collect()
    }

    fn restore_scopes(&mut self, snapshot: &[HashMap<String, String>]) {
        for (scope, saved) in self.scope_stack.iter_mut().zip(snapshot.iter()) {
            scope.bindings = saved.clone();
        }
    }

    fn try_extract_array_alloc(&self, val_node: Node, source: &str) -> Option<usize> {
        let kind = val_node.kind();
        if kind == "array" {
            return Some(val_node.named_child_count());
        }
        if kind == "new_expression" || kind == "call_expression" {
            let text = self.get_node_text(val_node, source);
            if text.contains("Uint8Array") || text.contains("Array") || text.contains("Buffer.alloc") {
                if let Some(args) = val_node.child_by_field_name("arguments") {
                    let mut c = args.walk();
                    for child in args.named_children(&mut c) {
                        if matches!(child.kind(), "number" | "integer") {
                            if let Ok(n) = parse_numeric_literal(self.get_node_text(child, source)) {
                                if (0..=16_777_216).contains(&n) {
                                    return Some(n as usize);
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Collect variable identifier names mutated inside an AST subtree so loops synthesize header Phi nodes.
    fn collect_assigned_names(&self, node: Node, source: &str, out: &mut HashSet<String>) {
        match node.kind() {
            "assignment_expression" | "augmented_assignment_expression" => {
                if let Some(left) = node.child_by_field_name("left") {
                    if left.kind() == "identifier" {
                        out.insert(self.get_node_text(left, source).to_string());
                    }
                }
            }
            "update_expression" => {
                if let Some(arg) = node.child_by_field_name("argument").or_else(|| node.named_child(0)) {
                    if arg.kind() == "identifier" {
                        out.insert(self.get_node_text(arg, source).to_string());
                    }
                }
            }
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.collect_assigned_names(child, source, out);
        }
    }

    /// Collect bound variable identifier leaves from an identifier or destructuring pattern.
    fn collect_pattern_idents(&self, node: Node, source: &str, out: &mut Vec<String>) {
        if node.kind() == "identifier" || node.kind() == "shorthand_property_identifier_pattern" {
            out.push(self.get_node_text(node, source).to_string());
            return;
        }
        if node.kind() == "pair_pattern" {
            if let Some(val) = node.child_by_field_name("value") {
                self.collect_pattern_idents(val, source, out);
                return;
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.collect_pattern_idents(child, source, out);
        }
    }

    /// Retrieves node text from source code
    fn get_node_text<'a>(&self, node: Node<'a>, source: &'a str) -> &'a str {
        &source[node.start_byte()..node.end_byte()]
    }

    /// Recursively walks the Tree-Sitter AST and lifts it to SSA instructions
    pub fn lift_ast(&mut self, root_node: Node, source: &str) -> Result<(), &'static str> {
        let node_kind = root_node.kind();
        
        match node_kind {
            "function_declaration" | "function_expression" | "arrow_function" => {
                self.push_scope();
                if let Some(params) = root_node.child_by_field_name("parameters") {
                    let mut p_idents = Vec::new();
                    let mut cursor = params.walk();
                    for child in params.named_children(&mut cursor) {
                        self.collect_pattern_idents(child, source, &mut p_idents);
                    }
                    for (idx, pname) in p_idents.into_iter().enumerate() {
                        let ssa = self.define_variable(&pname);
                        self.instructions.push(SsaInstruction::Assign(ssa, format!("arg_{}", idx)));
                    }
                } else if let Some(param) = root_node.child_by_field_name("parameter") {
                    let mut p_idents = Vec::new();
                    self.collect_pattern_idents(param, source, &mut p_idents);
                    for (idx, pname) in p_idents.into_iter().enumerate() {
                        let ssa = self.define_variable(&pname);
                        self.instructions.push(SsaInstruction::Assign(ssa, format!("arg_{}", idx)));
                    }
                }
                if let Some(body) = root_node.child_by_field_name("body") {
                    if body.kind() == "statement_block" {
                        let mut cursor = body.walk();
                        for child in body.children(&mut cursor) {
                            self.lift_ast(child, source)?;
                        }
                    } else {
                        let _ = self.lift_expression(body, source)?;
                    }
                }
                self.pop_scope();
            }
            "program" | "statement_block" => {
                self.push_scope();
                let mut cursor = root_node.walk();
                for child in root_node.children(&mut cursor) {
                    self.lift_ast(child, source)?;
                }
                self.pop_scope();
            }
            "lexical_declaration" | "variable_declaration" => {
                let mut cursor = root_node.walk();
                for child in root_node.children(&mut cursor) {
                    if child.kind() == "variable_declarator" {
                        self.lift_ast(child, source)?;
                    }
                }
            }
            "variable_declarator" => {
                let name_node = root_node.child_by_field_name("name").ok_or("Missing variable name")?;
                let value_node = root_node.child_by_field_name("value");

                let mut idents = Vec::new();
                self.collect_pattern_idents(name_node, source, &mut idents);
                if idents.is_empty() {
                    let sanitized: String = self
                        .get_node_text(name_node, source)
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
                        .collect();
                    idents.push(if sanitized.is_empty() { "anon".to_string() } else { sanitized });
                }

                if let Some(val_node) = value_node {
                    if idents.len() == 1 {
                        let ssa_target = self.define_variable(&idents[0]);
                        if let Some(alloc_len) = self.try_extract_array_alloc(val_node, source) {
                            self.instructions.push(SsaInstruction::Alloc(ssa_target.clone(), alloc_len));
                            self.instructions.push(SsaInstruction::AssignLiteral(
                                format!("{}_len", ssa_target),
                                alloc_len as i64,
                            ));
                        } else {
                            let val_var = self.lift_expression(val_node, source)?;
                            self.instructions.push(SsaInstruction::Assign(ssa_target, val_var));
                        }
                    } else {
                        let val_var = self.lift_expression(val_node, source)?;
                        for ident in idents {
                            let ssa_target = self.define_variable(&ident);
                            self.instructions.push(SsaInstruction::Load(ssa_target, val_var.clone()));
                        }
                    }
                } else {
                    for ident in idents {
                        let ssa_target = self.define_variable(&ident);
                        self.instructions.push(SsaInstruction::AssignLiteral(ssa_target, 0));
                    }
                }
            }
            "expression_statement" | "return_statement" => {
                let mut cursor = root_node.walk();
                for child in root_node.named_children(&mut cursor) {
                    self.lift_expression(child, source)?;
                }
            }
            "else_clause" => {
                let mut cursor = root_node.walk();
                for child in root_node.named_children(&mut cursor) {
                    self.lift_ast(child, source)?;
                }
            }
            "if_statement" => {
                let condition_node = root_node.child_by_field_name("condition").ok_or("Missing if condition")?;
                let consequence_node = root_node.child_by_field_name("consequence").ok_or("Missing if consequence block")?;
                let alternative_node = root_node.child_by_field_name("alternative");

                let cond_var = self.lift_expression(condition_node, source)?;

                let label_true = self.fresh_label("true");
                let label_false = self.fresh_label("false");
                let label_end = self.fresh_label("end");

                let actual_label_false = if alternative_node.is_some() {
                    label_false.clone()
                } else {
                    label_end.clone()
                };

                self.instructions.push(SsaInstruction::Branch(cond_var, label_true.clone(), actual_label_false));

                let pre_branch_scopes = self.snapshot_scopes();

                // Consequence block
                self.instructions.push(SsaInstruction::Label(label_true));
                self.lift_ast(consequence_node, source)?;
                self.instructions.push(SsaInstruction::Jump(label_end.clone()));
                let true_scopes = self.snapshot_scopes();

                // Restore outer scope before evaluating alternative branch
                self.restore_scopes(&pre_branch_scopes);
                if let Some(alt_node) = alternative_node {
                    self.instructions.push(SsaInstruction::Label(label_false));
                    self.lift_ast(alt_node, source)?;
                    self.instructions.push(SsaInstruction::Jump(label_end.clone()));
                }
                let false_scopes = self.snapshot_scopes();

                self.instructions.push(SsaInstruction::Label(label_end));

                // Synthesize SSA Phi merges for any outer-scope bindings reassigned in either branch
                for (scope_idx, pre_map) in pre_branch_scopes.iter().enumerate() {
                    for (var_name, orig_ssa) in pre_map {
                        let t_ssa = true_scopes
                            .get(scope_idx)
                            .and_then(|m| m.get(var_name))
                            .unwrap_or(orig_ssa);
                        let f_ssa = false_scopes
                            .get(scope_idx)
                            .and_then(|m| m.get(var_name))
                            .unwrap_or(orig_ssa);
                        if t_ssa != orig_ssa || f_ssa != orig_ssa {
                            let counter = self.variable_version_counters.entry(var_name.clone()).or_insert(0);
                            *counter += 1;
                            let merged = format!("{}_{}", var_name, counter);
                            if let Some(scope) = self.scope_stack.get_mut(scope_idx) {
                                scope.bindings.insert(var_name.clone(), merged.clone());
                            }
                            self.instructions.push(SsaInstruction::Phi(
                                merged,
                                vec![t_ssa.clone(), f_ssa.clone()],
                            ));
                        }
                    }
                }
            }
            "for_statement" | "while_statement" => {
                if node_kind == "for_statement" {
                    if let Some(init_node) = root_node.child_by_field_name("initializer") {
                        self.lift_ast(init_node, source)?;
                    }
                }

                let mut assigned_in_loop = HashSet::new();
                if let Some(c) = root_node.child_by_field_name("condition") {
                    self.collect_assigned_names(c, source, &mut assigned_in_loop);
                }
                if let Some(b) = root_node.child_by_field_name("body") {
                    self.collect_assigned_names(b, source, &mut assigned_in_loop);
                }
                if node_kind == "for_statement" {
                    if let Some(inc) = root_node.child_by_field_name("increment") {
                        self.collect_assigned_names(inc, source, &mut assigned_in_loop);
                    }
                }

                let label_loop_head = self.fresh_label("loop_head");
                let label_loop_body = self.fresh_label("loop_body");
                let label_loop_end = self.fresh_label("loop_end");

                self.instructions.push(SsaInstruction::Jump(label_loop_head.clone()));
                self.instructions.push(SsaInstruction::Label(label_loop_head.clone()));

                let pre_loop_scopes = self.snapshot_scopes();
                let mut loop_phis: Vec<(usize, usize, String, String, String)> = Vec::new();
                for (scope_idx, scope_map) in pre_loop_scopes.iter().enumerate() {
                    for (var_name, pre_ssa) in scope_map {
                        if assigned_in_loop.contains(var_name) {
                            let counter = self.variable_version_counters.entry(var_name.clone()).or_insert(0);
                            *counter += 1;
                            let hdr_ssa = format!("{}_{}", var_name, counter);
                            if let Some(scope) = self.scope_stack.get_mut(scope_idx) {
                                scope.bindings.insert(var_name.clone(), hdr_ssa.clone());
                            }
                            let phi_idx = self.instructions.len();
                            self.instructions.push(SsaInstruction::Phi(
                                hdr_ssa.clone(),
                                vec![pre_ssa.clone()],
                            ));
                            loop_phis.push((phi_idx, scope_idx, var_name.clone(), pre_ssa.clone(), hdr_ssa));
                        }
                    }
                }

                let cond_var = if node_kind == "while_statement" {
                    let condition_node = root_node.child_by_field_name("condition").ok_or("Missing loop condition")?;
                    self.lift_expression(condition_node, source)?
                } else if let Some(cond_stmt) = root_node.child_by_field_name("condition") {
                    if cond_stmt.kind() == "expression_statement" {
                        if let Some(expr) = cond_stmt.named_child(0) {
                            self.lift_expression(expr, source)?
                        } else {
                            let c = self.fresh_temp();
                            self.instructions.push(SsaInstruction::AssignLiteral(c.clone(), 1));
                            c
                        }
                    } else if cond_stmt.is_named() {
                        self.lift_expression(cond_stmt, source)?
                    } else {
                        let c = self.fresh_temp();
                        self.instructions.push(SsaInstruction::AssignLiteral(c.clone(), 1));
                        c
                    }
                } else {
                    let cond_name = self.fresh_temp();
                    self.instructions.push(SsaInstruction::AssignLiteral(cond_name.clone(), 1));
                    cond_name
                };

                self.instructions.push(SsaInstruction::Branch(cond_var, label_loop_body.clone(), label_loop_end.clone()));

                self.instructions.push(SsaInstruction::Label(label_loop_body));
                let body_node = root_node.child_by_field_name("body").ok_or("Missing loop body")?;
                self.lift_ast(body_node, source)?;
                if node_kind == "for_statement" {
                    if let Some(inc_node) = root_node.child_by_field_name("increment") {
                        self.lift_expression(inc_node, source)?;
                    }
                }

                for (phi_idx, scope_idx, var_name, pre_ssa, hdr_ssa) in &loop_phis {
                    let backedge_ssa = self.scope_stack
                        .get(*scope_idx)
                        .and_then(|s| s.bindings.get(var_name))
                        .cloned()
                        .unwrap_or_else(|| hdr_ssa.clone());
                    let mut sources = vec![pre_ssa.clone()];
                    if backedge_ssa != *hdr_ssa && backedge_ssa != *pre_ssa {
                        sources.push(backedge_ssa);
                    }
                    if let Some(instr) = self.instructions.get_mut(*phi_idx) {
                        *instr = SsaInstruction::Phi(hdr_ssa.clone(), sources);
                    }
                }

                self.instructions.push(SsaInstruction::Jump(label_loop_head));
                self.instructions.push(SsaInstruction::Label(label_loop_end));

                for (_, scope_idx, var_name, _, hdr_ssa) in loop_phis {
                    if let Some(scope) = self.scope_stack.get_mut(scope_idx) {
                        scope.bindings.insert(var_name, hdr_ssa);
                    }
                }
            }
            "(" | ")" | "{" | "}" | ";" | "," | "else" | "let" | "const" | "var" | "comment" => {}
            _ => {
                // Leaf/Unknown nodes - walk children recursively
                let mut cursor = root_node.walk();
                for child in root_node.children(&mut cursor) {
                    self.lift_ast(child, source)?;
                }
            }
        }
        Ok(())
    }

    /// Emit lower/upper bounds assertions for an indexed memory access (`arr[index]`).
    fn emit_bounds_assertions(&mut self, array_var: &str, index_var: &str) {
        let array_len_var = format!("{}_len", array_var);
        self.instructions.push(SsaInstruction::AssertGreaterEq(
            index_var.to_string(),
            "0_const".to_string(),
        ));
        self.instructions.push(SsaInstruction::AssertLess(
            index_var.to_string(),
            array_len_var,
        ));
    }

    /// Evaluates an AST expression and registers intermediate SSA variables
    pub fn lift_expression(&mut self, node: Node, source: &str) -> Result<String, &'static str> {
        let kind = node.kind();
        
        match kind {
            "parenthesized_expression" => {
                if let Some(inner) = node.named_child(0) {
                    self.lift_expression(inner, source)
                } else {
                    let temp = self.fresh_temp();
                    self.instructions.push(SsaInstruction::AssignLiteral(temp.clone(), 0));
                    Ok(temp)
                }
            }
            "member_expression" => {
                if let (Some(obj), Some(prop)) = (node.child_by_field_name("object"), node.child_by_field_name("property")) {
                    let obj_var = self.lift_expression(obj, source)?;
                    if self.get_node_text(prop, source) == "length" {
                        return Ok(format!("{}_len", obj_var));
                    }
                    return Ok(obj_var);
                }
                let temp = self.fresh_temp();
                self.instructions.push(SsaInstruction::AssignLiteral(temp.clone(), 0));
                Ok(temp)
            }
            "update_expression" => {
                let arg_node = node.child_by_field_name("argument")
                    .or_else(|| node.named_child(0))
                    .ok_or("Missing update expression operand")?;
                if arg_node.kind() == "identifier" {
                    let name_str = self.get_node_text(arg_node, source);
                    let prev_ssa = self.resolve_variable(name_str);
                    let one = self.fresh_temp();
                    self.instructions.push(SsaInstruction::AssignLiteral(one.clone(), 1));
                    let new_ssa = self.reassign_variable(name_str);
                    let text = self.get_node_text(node, source);
                    if text.contains("--") {
                        self.instructions.push(SsaInstruction::Sub(new_ssa.clone(), prev_ssa, one));
                    } else {
                        self.instructions.push(SsaInstruction::Add(new_ssa.clone(), prev_ssa, one));
                    }
                    Ok(new_ssa)
                } else {
                    self.lift_expression(arg_node, source)
                }
            }
            "augmented_assignment_expression" => {
                let left_node = node.child_by_field_name("left").ok_or("Missing augmented assignment LHS")?;
                let right_node = node.child_by_field_name("right").ok_or("Missing augmented assignment RHS")?;
                let right_var = self.lift_expression(right_node, source)?;
                let op_text = node.child(1).map(|n| self.get_node_text(n, source)).unwrap_or("+=");
                if left_node.kind() == "identifier" {
                    let name_str = self.get_node_text(left_node, source);
                    let prev_ssa = self.resolve_variable(name_str);
                    let new_ssa = self.reassign_variable(name_str);
                    let instr = match op_text {
                        "-=" => SsaInstruction::Sub(new_ssa.clone(), prev_ssa, right_var),
                        "*=" => SsaInstruction::Mul(new_ssa.clone(), prev_ssa, right_var),
                        "/=" => SsaInstruction::Div(new_ssa.clone(), prev_ssa, right_var),
                        "%=" => SsaInstruction::Mod(new_ssa.clone(), prev_ssa, right_var),
                        "&=" => SsaInstruction::BitAnd(new_ssa.clone(), prev_ssa, right_var),
                        "|=" => SsaInstruction::BitOr(new_ssa.clone(), prev_ssa, right_var),
                        "^=" => SsaInstruction::BitXor(new_ssa.clone(), prev_ssa, right_var),
                        "<<=" => SsaInstruction::Shl(new_ssa.clone(), prev_ssa, right_var),
                        ">>=" | ">>>=" => SsaInstruction::Shr(new_ssa.clone(), prev_ssa, right_var),
                        _ => SsaInstruction::Add(new_ssa.clone(), prev_ssa, right_var),
                    };
                    self.instructions.push(instr);
                    Ok(new_ssa)
                } else {
                    Ok(right_var)
                }
            }
            "number" | "integer" | "float" => {
                let number_str = self.get_node_text(node, source);
                let value = parse_numeric_literal(number_str)?;
                let temp = self.fresh_temp();
                self.instructions.push(SsaInstruction::AssignLiteral(temp.clone(), value));
                Ok(temp)
            }
            "true" | "false" => {
                let val = if node.kind() == "true" { 1 } else { 0 };
                let temp = self.fresh_temp();
                self.instructions.push(SsaInstruction::AssignLiteral(temp.clone(), val));
                Ok(temp)
            }
            "boolean" => {
                let text = self.get_node_text(node, source);
                let val = if text == "true" { 1 } else { 0 };
                let temp = self.fresh_temp();
                self.instructions.push(SsaInstruction::AssignLiteral(temp.clone(), val));
                Ok(temp)
            }
            "identifier" => {
                let name = self.get_node_text(node, source);
                Ok(self.resolve_variable(name))
            }
            "binary_expression" => {
                let left_node = node.child_by_field_name("left").ok_or("Missing left child")?;
                let right_node = node.child_by_field_name("right").ok_or("Missing right child")?;
                let operator_node = node
                    .child_by_field_name("operator")
                    .or_else(|| {
                        let mut c = node.walk();
                        let found = node
                            .children(&mut c)
                            .find(|ch| !ch.is_named() && ch.kind() != "comment");
                        found
                    })
                    .or_else(|| node.child(1))
                    .ok_or("Missing operator")?;
                let operator = self.get_node_text(operator_node, source);

                let left_var = self.lift_expression(left_node, source)?;
                let right_var = self.lift_expression(right_node, source)?;
                let temp_res = self.fresh_temp();

                let instr = match operator {
                    "+" => SsaInstruction::Add(temp_res.clone(), left_var, right_var),
                    "-" => SsaInstruction::Sub(temp_res.clone(), left_var, right_var),
                    "*" => SsaInstruction::Mul(temp_res.clone(), left_var, right_var),
                    "/" => SsaInstruction::Div(temp_res.clone(), left_var, right_var),
                    "%" => SsaInstruction::Mod(temp_res.clone(), left_var, right_var),
                    "<<" => SsaInstruction::Shl(temp_res.clone(), left_var, right_var),
                    ">>" => SsaInstruction::Shr(temp_res.clone(), left_var, right_var),
                    "&" => SsaInstruction::BitAnd(temp_res.clone(), left_var, right_var),
                    "|" => SsaInstruction::BitOr(temp_res.clone(), left_var, right_var),
                    "^" => SsaInstruction::BitXor(temp_res.clone(), left_var, right_var),
                    "<" => SsaInstruction::Lt(temp_res.clone(), left_var, right_var),
                    "<=" => SsaInstruction::Le(temp_res.clone(), left_var, right_var),
                    ">" => SsaInstruction::Gt(temp_res.clone(), left_var, right_var),
                    ">=" => SsaInstruction::Ge(temp_res.clone(), left_var, right_var),
                    "==" | "===" => SsaInstruction::Eq(temp_res.clone(), left_var, right_var),
                    "!=" | "!==" => SsaInstruction::Ne(temp_res.clone(), left_var, right_var),
                    "&&" => SsaInstruction::LogicalAnd(temp_res.clone(), left_var, right_var),
                    "||" => SsaInstruction::LogicalOr(temp_res.clone(), left_var, right_var),
                    _ => return Err("Unsupported binary operator encountered"),
                };

                self.instructions.push(instr);
                Ok(temp_res)
            }
            "assignment_expression" => {
                let left_node = node.child_by_field_name("left").ok_or("Missing left assignee")?;
                let right_node = node.child_by_field_name("right").ok_or("Missing right value")?;
                
                let right_var = self.lift_expression(right_node, source)?;

                if left_node.kind() == "identifier" {
                    let name_str = self.get_node_text(left_node, source);
                    let new_ssa = self.reassign_variable(name_str);
                    self.instructions.push(SsaInstruction::Assign(new_ssa.clone(), right_var));
                    Ok(new_ssa)
                } else if left_node.kind() == "subscript_expression" {
                    // Array element write operation arr[index] = val
                    let array_node = left_node.child_by_field_name("object").ok_or("Missing array base object")?;
                    let index_node = left_node.child_by_field_name("index").ok_or("Missing array index node")?;

                    let array_var = self.lift_expression(array_node, source)?;
                    let index_var = self.lift_expression(index_node, source)?;
                    self.emit_bounds_assertions(&array_var, &index_var);

                    self.instructions.push(SsaInstruction::Store(array_var, right_var.clone()));
                    Ok(right_var)
                } else {
                    Err("Unsupported LHS assignee pattern")
                }
            }
            "subscript_expression" => {
                let array_node = node.child_by_field_name("object").ok_or("Missing array base object")?;
                let index_node = node.child_by_field_name("index").ok_or("Missing array index node")?;

                let array_var = self.lift_expression(array_node, source)?;
                let index_var = self.lift_expression(index_node, source)?;
                
                // Construct implicit safety checks for memory bounds analysis
                self.emit_bounds_assertions(&array_var, &index_var);

                let target_temp = self.fresh_temp();
                self.instructions.push(SsaInstruction::Load(target_temp.clone(), array_var));
                Ok(target_temp)
            }
            "unary_expression" => {
                let op_node = node
                    .child_by_field_name("operator")
                    .or_else(|| node.child(0))
                    .ok_or("Missing unary operator")?;
                let arg_node = node
                    .child_by_field_name("argument")
                    .or_else(|| node.child(1))
                    .ok_or("Missing unary argument")?;
                let op = self.get_node_text(op_node, source).trim();
                let arg_var = self.lift_expression(arg_node, source)?;
                let temp = self.fresh_temp();
                match op {
                    "-" => {
                        let zero = self.fresh_temp();
                        self.instructions.push(SsaInstruction::AssignLiteral(zero.clone(), 0));
                        self.instructions.push(SsaInstruction::Sub(temp.clone(), zero, arg_var));
                        Ok(temp)
                    }
                    "!" => {
                        let zero = self.fresh_temp();
                        self.instructions.push(SsaInstruction::AssignLiteral(zero.clone(), 0));
                        self.instructions.push(SsaInstruction::Eq(temp.clone(), arg_var, zero));
                        Ok(temp)
                    }
                    "~" => {
                        let ones = self.fresh_temp();
                        self.instructions.push(SsaInstruction::AssignLiteral(ones.clone(), -1));
                        self.instructions.push(SsaInstruction::BitXor(temp.clone(), arg_var, ones));
                        Ok(temp)
                    }
                    _ => Ok(arg_var),
                }
            }
            _ => {
                // Skip pure syntax delimiter tokens and walk only named children for unmapped nodes
                let mut cursor = node.walk();
                let mut last_var = String::new();
                for child in node.named_children(&mut cursor) {
                    last_var = self.lift_expression(child, source)?;
                }
                if last_var.is_empty() {
                    let default_temp = self.fresh_temp();
                    self.instructions.push(SsaInstruction::AssignLiteral(default_temp.clone(), 0));
                    Ok(default_temp)
                } else {
                    Ok(last_var)
                }
            }
        }
    }
}

/// Robust numeric literal parser supporting hexadecimal, binary, octal, underscores, and suffixes.
pub(crate) fn parse_numeric_literal(s: &str) -> Result<i64, &'static str> {
    let clean = s.trim().replace('_', "");
    let clean = clean.trim_end_matches(['u', 'U', 'l', 'L', 'i', 'I', 'z', 'Z']);
    if clean.is_empty() {
        return Err("Failed to parse numeric literal: empty");
    }
    if let Some(stripped) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) {
        i64::from_str_radix(stripped, 16)
            .or_else(|_| u64::from_str_radix(stripped, 16).map(|v| v as i64))
            .map_err(|_| "Failed to parse numeric literal: invalid hex")
    } else if let Some(stripped) = clean.strip_prefix("0b").or_else(|| clean.strip_prefix("0B")) {
        i64::from_str_radix(stripped, 2)
            .or_else(|_| u64::from_str_radix(stripped, 2).map(|v| v as i64))
            .map_err(|_| "Failed to parse numeric literal: invalid bin")
    } else if let Some(stripped) = clean.strip_prefix("0o").or_else(|| clean.strip_prefix("0O")) {
        i64::from_str_radix(stripped, 8)
            .or_else(|_| u64::from_str_radix(stripped, 8).map(|v| v as i64))
            .map_err(|_| "Failed to parse numeric literal: invalid oct")
    } else if clean.starts_with('0') && clean.len() > 1 && clean.chars().all(|c| ('0'..='7').contains(&c)) {
        i64::from_str_radix(&clean[1..], 8)
            .or_else(|_| clean.parse::<i64>())
            .map_err(|_| "Failed to parse numeric literal")
    } else {
        clean.parse::<i64>()
            .or_else(|_| clean.parse::<u64>().map(|v| v as i64))
            .or_else(|_| {
                let f = clean.parse::<f64>().map_err(|_| "Failed to parse numeric literal")?;
                if f.is_finite() {
                    Ok(f as i64)
                } else {
                    Err("Failed to parse numeric literal: non-finite float")
                }
            })
    }
}

