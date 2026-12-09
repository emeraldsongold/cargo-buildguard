//! AST visitor implementing source based security detections.
mod ast_util;
mod calls;
mod compiler;
mod finding;
mod literals;
mod sinks;
use self::ast_util::*;
use super::{entropy::looks_like_payload, imports::ImportResolver, line_index::LineIndex};
use crate::model::{Finding, Severity, TargetKind};
use proc_macro2::Span;
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};
use syn::{
    spanned::Spanned,
    visit::{self, Visit},
};

/// Analyze a parsed Rust file.
pub fn analyze(
    file: &syn::File,
    line_index: &LineIndex<'_>,
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
) -> Vec<Finding> {
    let has_process_or_network_sink = sinks::has_process_or_network_sink(file);
    let mut v = Detector {
        path,
        crate_name,
        version,
        kind,
        imports: ImportResolver::new(),
        findings: Vec::new(),
        bindings: HashMap::new(),
        const_bindings: HashMap::new(),
        out_dir_helpers: HashSet::new(),
        line_index,
        has_process_or_network_sink,
    };
    v.precollect_items(&file.items);
    v.bindings = v.const_bindings.clone();
    v.visit_file(file);
    let mut seen = std::collections::HashSet::new();
    v.findings.retain(|f| {
        seen.insert((
            f.rule_id.clone(),
            f.location.file.clone(),
            f.location.line,
            f.location.column,
        ))
    });
    v.findings
}
pub(super) struct Detector<'a> {
    pub(super) path: &'a Path,
    pub(super) crate_name: &'a str,
    pub(super) version: &'a str,
    pub(super) kind: TargetKind,
    pub(super) imports: ImportResolver,
    pub(super) findings: Vec<Finding>,
    pub(super) bindings: HashMap<String, String>,
    pub(super) const_bindings: HashMap<String, String>,
    pub(super) out_dir_helpers: HashSet<String>,
    pub(super) line_index: &'a LineIndex<'a>,
    pub(super) has_process_or_network_sink: bool,
}

impl Detector<'_> {
    fn with_function_scope(&mut self, f: impl FnOnce(&mut Self)) {
        let previous = std::mem::replace(&mut self.bindings, self.const_bindings.clone());
        f(self);
        self.bindings = previous;
    }
    fn precollect_items(&mut self, items: &[syn::Item]) {
        for item in items {
            if let syn::Item::Use(import) = item {
                self.add_use(import);
            }
        }
        for _ in 0..items.len() {
            let mut changed = false;
            for item in items {
                let (name, expr) = match item {
                    syn::Item::Const(item) => (item.ident.to_string(), &*item.expr),
                    syn::Item::Static(item) => (item.ident.to_string(), &*item.expr),
                    _ => continue,
                };
                if let Some(value) = expr_string(expr, &self.const_bindings) {
                    if self.const_bindings.insert(name, value.clone()).as_ref() != Some(&value) {
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        for item in items {
            if let syn::Item::Fn(function) = item {
                if let Some(syn::Stmt::Expr(expression, _)) = function.block.stmts.last() {
                    if self
                        .expr_value(expression)
                        .is_some_and(|path| safe_out_dir_write(&path))
                    {
                        self.out_dir_helpers.insert(function.sig.ident.to_string());
                    }
                }
            }
        }
    }
    fn add_use(&mut self, item: &syn::ItemUse) {
        if !(self.kind == TargetKind::ProcMacro && cfg_test(&item.attrs)) {
            self.imports.add_use(item);
        }
    }
    fn expr_value(&self, expr: &syn::Expr) -> Option<String> {
        if let syn::Expr::Call(call) = expr {
            if let syn::Expr::Path(path) = &*call.func {
                if path
                    .path
                    .get_ident()
                    .is_some_and(|name| self.out_dir_helpers.contains(&name.to_string()))
                {
                    return Some("OUT_DIR".into());
                }
            }
        }
        expr_string(expr, &self.bindings)
    }
    fn resolved(&self, p: &syn::Path) -> String {
        self.imports.resolve(p).join(" ")
    }
    fn check_string(&mut self, s: &str, span: Span) {
        if sensitive_path(s) {
            self.add(
                "BG004",
                Severity::Critical,
                span,
                "string references a sensitive path".into(),
            );
        }
        let upper = s.to_ascii_uppercase();
        let cargo_env_name = (upper.starts_with("CARGO_") || upper.starts_with("RUST_LIBC_"))
            && upper
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if !cargo_env_name && !s.contains("://") && looks_like_payload(s) {
            self.add(
                "BG008",
                Severity::High,
                span,
                "long high-entropy string may contain an obfuscated payload".into(),
            );
        }
    }
}

impl<'ast> Visit<'ast> for Detector<'_> {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.check_expr_call(node);
        visit::visit_expr_call(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.check_expr_method_call(node);
        visit::visit_expr_method_call(self, node);
        self.lower_compiler_probe(node);
    }
    fn visit_expr_lit(&mut self, node: &'ast syn::ExprLit) {
        self.check_expr_lit(node);
        visit::visit_expr_lit(self, node);
    }
    fn visit_expr_array(&mut self, node: &'ast syn::ExprArray) {
        self.check_expr_array(node);
        visit::visit_expr_array(self, node);
    }
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.check_macro(node);
        visit::visit_macro(self, node);
    }
    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        self.check_attribute(node);
        visit::visit_attribute(self, node);
    }
    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        let matched_value = self.expr_value(&node.expr);
        self.visit_expr(&node.expr);
        for arm in &node.arms {
            let previous = self.bindings.clone();
            if let Some(value) = &matched_value {
                let mut names = Vec::new();
                collect_pattern_names(&arm.pat, &mut names);
                for name in names {
                    self.bindings.insert(name, value.clone());
                }
            }
            syn::visit::visit_arm(self, arm);
            self.bindings = previous;
        }
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        if let syn::Expr::Let(let_expr) = &*node.cond {
            let value = self.expr_value(&let_expr.expr);
            self.visit_expr(&let_expr.expr);
            let previous = self.bindings.clone();
            if let Some(value) = value {
                let mut names = Vec::new();
                collect_pattern_names(&let_expr.pat, &mut names);
                for name in names {
                    self.bindings.insert(name, value.clone());
                }
            }
            self.visit_block(&node.then_branch);
            self.bindings = previous;
            if let Some((_, else_branch)) = &node.else_branch {
                self.visit_expr(else_branch);
            }
        } else {
            syn::visit::visit_expr_if(self, node);
        }
    }

    fn visit_local(&mut self, n: &'ast syn::Local) {
        let binding = if let syn::Pat::Ident(pat) = &n.pat {
            Some((
                pat.ident.to_string(),
                n.init.as_ref().and_then(|init| self.expr_value(&init.expr)),
            ))
        } else {
            None
        };
        visit::visit_local(self, n);
        if let Some((name, value)) = binding {
            self.bindings.remove(&name);
            if let Some(value) = value {
                self.bindings.insert(name, value);
            }
        }
    }
    fn visit_block(&mut self, n: &'ast syn::Block) {
        let saved_bindings = self.bindings.clone();
        let saved_imports = self.imports.clone();
        for stmt in &n.stmts {
            if let syn::Stmt::Item(syn::Item::Use(item)) = stmt {
                self.add_use(item);
            }
        }
        visit::visit_block(self, n);
        self.bindings = saved_bindings;
        self.imports = saved_imports;
    }
    fn visit_item_use(&mut self, n: &'ast syn::ItemUse) {
        self.add_use(n);
        visit::visit_item_use(self, n)
    }
    fn visit_expr_unsafe(&mut self, n: &'ast syn::ExprUnsafe) {
        self.add("BG007", Severity::Medium, n.span(), "unsafe block".into());
        visit::visit_expr_unsafe(self, n)
    }
    fn visit_item_fn(&mut self, n: &'ast syn::ItemFn) {
        if self.kind == TargetKind::ProcMacro && cfg_test(&n.attrs) {
            return;
        }
        if n.sig.unsafety.is_some() {
            self.add(
                "BG007",
                Severity::Medium,
                n.span(),
                "unsafe function".into(),
            )
        }
        self.with_function_scope(|this| visit::visit_item_fn(this, n))
    }
    fn visit_impl_item_fn(&mut self, n: &'ast syn::ImplItemFn) {
        if self.kind == TargetKind::ProcMacro && cfg_test(&n.attrs) {
            return;
        }
        self.with_function_scope(|this| visit::visit_impl_item_fn(this, n))
    }
    fn visit_trait_item_fn(&mut self, n: &'ast syn::TraitItemFn) {
        if self.kind == TargetKind::ProcMacro && cfg_test(&n.attrs) {
            return;
        }
        self.with_function_scope(|this| visit::visit_trait_item_fn(this, n))
    }
    fn visit_item_mod(&mut self, n: &'ast syn::ItemMod) {
        if self.kind == TargetKind::ProcMacro && cfg_test(&n.attrs) {
            return;
        }
        let saved_imports = std::mem::replace(&mut self.imports, ImportResolver::new());
        let saved_bindings = std::mem::take(&mut self.bindings);
        let saved_constants = std::mem::take(&mut self.const_bindings);
        let saved_out_dir_helpers = std::mem::take(&mut self.out_dir_helpers);
        if let Some((_, items)) = &n.content {
            self.precollect_items(items);
            self.bindings = self.const_bindings.clone();
        }
        visit::visit_item_mod(self, n);
        self.imports = saved_imports;
        self.bindings = saved_bindings;
        self.const_bindings = saved_constants;
        self.out_dir_helpers = saved_out_dir_helpers;
    }
    fn visit_item_foreign_mod(&mut self, n: &'ast syn::ItemForeignMod) {
        self.add(
            "BG007",
            Severity::Medium,
            n.span(),
            "foreign function interface".into(),
        );
        visit::visit_item_foreign_mod(self, n)
    }
}
