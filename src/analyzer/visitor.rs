//! AST visitor implementing source based security detections.
use super::{
    entropy::{looks_like_payload, shannon_entropy},
    imports::ImportResolver,
};
use crate::{
    model::{Finding, Location, Severity, TargetKind, compute_fingerprint},
    rules::RULES,
};
use proc_macro2::Span;
use quote::ToTokens;
use std::{collections::HashMap, path::Path};
use syn::{
    spanned::Spanned,
    visit::{self, Visit},
};

/// Analyze a parsed Rust file.
pub fn analyze(
    file: &syn::File,
    source: &str,
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
) -> Vec<Finding> {
    let mut v = Detector {
        path,
        crate_name,
        version,
        kind,
        imports: ImportResolver::new(),
        findings: Vec::new(),
        bindings: HashMap::new(),
        const_bindings: HashMap::new(),
        lines: source.lines().collect(),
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
struct Detector<'a> {
    path: &'a Path,
    crate_name: &'a str,
    version: &'a str,
    kind: TargetKind,
    imports: ImportResolver,
    findings: Vec<Finding>,
    bindings: HashMap<String, String>,
    const_bindings: HashMap<String, String>,
    lines: Vec<&'a str>,
}
impl Detector<'_> {
    fn add(&mut self, id: &str, sev: Severity, span: Span, msg: String) {
        let meta = RULES.iter().find(|r| r.id == id);
        let sl = span.start();
        let en = span.end();
        let line = sl.line.max(1);
        let col = Self::source_column(sl.column);
        let end_line = en.line.max(line);
        let end_column = Self::source_column(en.column);
        let snippet = self
            .lines
            .get(line.saturating_sub(1))
            .map(|s| s.trim().to_owned());
        let rel = self.path.display().to_string();
        let normalized = snippet.as_deref().unwrap_or(&msg);
        let fingerprint = compute_fingerprint(self.crate_name, id, &rel, normalized);
        self.findings.push(Finding {
            rule_id: id.into(),
            slug: meta.map(|m| m.slug).unwrap_or("unknown").into(),
            severity: sev,
            crate_name: self.crate_name.into(),
            crate_version: self.version.into(),
            target_kind: self.kind,
            location: Location {
                file: self.path.to_path_buf(),
                line,
                column: col,
                end_line,
                end_column,
            },
            message: msg,
            snippet,
            rationale: meta.map(|m| m.description).unwrap_or("").into(),
            fingerprint,
            suppressed: false,
            suppression_reason: None,
        })
    }
    fn source_column(column: usize) -> usize {
        column + 1
    }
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
    }
    fn add_use(&mut self, item: &syn::ItemUse) {
        if !(self.kind == TargetKind::ProcMacro && cfg_test(&item.attrs)) {
            self.imports.add_use(item);
        }
    }
    fn expr_value(&self, expr: &syn::Expr) -> Option<String> {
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
        if looks_like_payload(s) {
            self.add(
                "BG008",
                Severity::High,
                span,
                "long high-entropy string may contain an obfuscated payload".into(),
            );
        }
    }
    fn path_arg(args: &syn::Expr) -> String {
        args.to_token_stream().to_string()
    }
}
const SENSITIVE_PATH_MARKERS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".cargo/credentials",
    ".cargo\\credentials",
    ".npmrc",
    ".netrc",
    ".git-credentials",
    "/etc/passwd",
    "/etc/shadow",
    "id_rsa",
    "id_ed25519",
    ".bashrc",
    ".zshrc",
    ".bash_profile",
    ".profile",
    "login data",
    "keychain",
];
fn has_path_suffix(candidates: &str, penultimate: &str, last: &str) -> bool {
    candidates.split_whitespace().any(|candidate| {
        let mut segments = candidate.rsplit("::");
        segments.next() == Some(last) && segments.next() == Some(penultimate)
    })
}
fn has_libc_exec_path(candidates: &str) -> bool {
    candidates.split_whitespace().any(|candidate| {
        let mut segments = candidate.rsplit("::");
        segments
            .next()
            .is_some_and(|segment| segment.starts_with("exec"))
            && segments.next() == Some("libc")
    })
}
fn has_final_path_segment(candidates: &str, expected: &str) -> bool {
    candidates.split_whitespace().any(|candidate| {
        candidate
            .rsplit("::")
            .next()
            .is_some_and(|segment| segment == expected)
    })
}
fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}
fn sensitive_path(s: &str) -> bool {
    SENSITIVE_PATH_MARKERS
        .iter()
        .any(|marker| contains_ascii_case_insensitive(s, marker))
}
fn path_ends_with(expr: &syn::Expr, penultimate: &str, last: &str) -> bool {
    let syn::Expr::Path(path) = expr else {
        return false;
    };
    let mut segments = path.path.segments.iter().rev();
    segments.next().is_some_and(|segment| segment.ident == last)
        && segments
            .next()
            .is_some_and(|segment| segment.ident == penultimate)
}
fn expr_string(expr: &syn::Expr, bindings: &HashMap<String, String>) -> Option<String> {
    match expr {
        syn::Expr::Lit(l) => {
            if let syn::Lit::Str(s) = &l.lit {
                Some(s.value())
            } else {
                None
            }
        }
        syn::Expr::Path(p) => p
            .path
            .get_ident()
            .and_then(|i| bindings.get(&i.to_string()).cloned()),
        syn::Expr::Macro(m) if m.mac.path.is_ident("concat") => {
            let mut values = Vec::new();
            string_literals(m.mac.tokens.clone(), &mut values);
            Some(values.concat())
        }
        syn::Expr::Try(t) => expr_string(&t.expr, bindings),
        syn::Expr::Reference(r) => expr_string(&r.expr, bindings),
        syn::Expr::Call(c) if path_ends_with(&c.func, "env", "var") => c
            .args
            .first()
            .and_then(|a| expr_string(a, bindings))
            .filter(|v| v == "OUT_DIR"),
        syn::Expr::Call(c) if path_ends_with(&c.func, "PathBuf", "from") => {
            c.args.iter().find_map(|a| expr_string(a, bindings))
        }
        syn::Expr::MethodCall(m) => {
            let base = expr_string(&m.receiver, bindings);
            let arg = m.args.first().and_then(|a| expr_string(a, bindings));
            match (base, arg) {
                (Some(base), Some(arg)) => Some(format!("{base}/{arg}")),
                (Some(base), None) => Some(base),
                (None, Some(arg)) => Some(arg),
                (None, None) => None,
            }
        }
        _ => None,
    }
}
fn cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg") && attr.parse_args::<syn::Meta>().is_ok_and(meta_mentions_test)
    })
}
fn meta_mentions_test(meta: syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(path) => path.is_ident("test"),
        syn::Meta::List(list) if list.path.is_ident("not") => false,
        syn::Meta::List(list) => syn::parse::Parser::parse2(
            syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            list.tokens,
        )
        .is_ok_and(|nested| nested.into_iter().any(meta_mentions_test)),
        syn::Meta::NameValue(_) => false,
    }
}
fn string_literals(tokens: proc_macro2::TokenStream, output: &mut Vec<String>) {
    for token in tokens {
        match token {
            proc_macro2::TokenTree::Literal(literal) => {
                if let Ok(value) = syn::parse_str::<syn::LitStr>(&literal.to_string()) {
                    output.push(value.value());
                }
            }
            proc_macro2::TokenTree::Group(group) => string_literals(group.stream(), output),
            _ => {}
        }
    }
}
impl<'ast> Visit<'ast> for Detector<'_> {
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
    fn visit_expr_call(&mut self, n: &'ast syn::ExprCall) {
        if let syn::Expr::Path(cp) = &*n.func {
            let p = self.resolved(&cp.path).to_ascii_lowercase();
            if [
                "syscall",
                "mmap",
                "mprotect",
                "memfd_create",
                "execveat",
                "virtualalloc",
                "virtualallocex",
                "virtualprotect",
                "ntallocatevirtualmemory",
                "createremotethread",
                "writeprocessmemory",
            ]
            .iter()
            .any(|name| has_final_path_segment(&p, name))
            {
                self.add(
                    "BG014",
                    Severity::Critical,
                    n.span(),
                    "raw syscall or executable-memory primitive".into(),
                );
            }
            if self.kind == TargetKind::ProcMacro
                && [
                    "fs::read",
                    "fs::read_to_string",
                    "fs::read_dir",
                    "file::open",
                    "openoptions::open",
                ]
                .iter()
                .any(|x| p.ends_with(x))
            {
                let arg = n
                    .args
                    .first()
                    .and_then(|a| self.expr_value(a))
                    .unwrap_or_default();
                let call_text = n.to_token_stream().to_string();
                let local_manifest = (contains_ascii_case_insensitive(&arg, "CARGO_MANIFEST_DIR")
                    || contains_ascii_case_insensitive(&call_text, "CARGO_MANIFEST_DIR"))
                    && !contains_ascii_case_insensitive(&arg, ".ssh")
                    && !contains_ascii_case_insensitive(&arg, "credentials")
                    && !contains_ascii_case_insensitive(&call_text, ".ssh")
                    && !contains_ascii_case_insensitive(&call_text, "credentials");
                self.add(
                    "BG015",
                    if local_manifest {
                        Severity::Low
                    } else {
                        Severity::High
                    },
                    n.span(),
                    "proc-macro filesystem read".into(),
                );
            }
            if has_path_suffix(&p, "command", "new")
                || has_final_path_segment(&p, "cmd")
                || has_path_suffix(&p, "libc", "system")
                || has_libc_exec_path(&p)
            {
                let mut sev = Severity::High;
                let mut what = "external process execution".to_string();
                if let Some(arg) = n.args.first() {
                    if let Some(value) = self.expr_value(arg) {
                        let b = value
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if [
                            "sh",
                            "bash",
                            "zsh",
                            "dash",
                            "cmd",
                            "cmd.exe",
                            "powershell",
                            "powershell.exe",
                            "pwsh",
                            "curl",
                            "wget",
                            "python",
                            "python3",
                            "node",
                            "nc",
                            "ncat",
                            "netcat",
                        ]
                        .contains(&b.as_str())
                        {
                            sev = Severity::Critical
                        }
                        what = format!("external process execution via {}", value)
                    }
                }
                self.add("BG001", sev, n.span(), what)
            }
            if [
                "std::net::tcpstream",
                "std::net::tcplistener",
                "std::net::udpsocket",
                "std::net::tosocketaddrs",
            ]
            .iter()
            .any(|x| p.contains(x))
                || [
                    "tokio::net::",
                    "reqwest::",
                    "ureq::",
                    "hyper::",
                    "curl::",
                    "attohttpc::",
                    "isahc::",
                    "minreq::",
                    "surf::",
                ]
                .iter()
                .any(|x| p.contains(x))
            {
                self.add(
                    "BG002",
                    Severity::Critical,
                    n.span(),
                    "network API use".into(),
                )
            }
            if p.contains("env::vars") || p.contains("env::vars_os") {
                self.add(
                    "BG003",
                    Severity::High,
                    n.span(),
                    "reads all environment variables".into(),
                )
            } else if p.contains("env::var") || p.contains("env::var_os") {
                let key = n.args.first().and_then(|x| self.expr_value(x));
                let safe = key.as_deref().is_some_and(|k| {
                    [
                        "OUT_DIR",
                        "CARGO",
                        "CARGO_MANIFEST_DIR",
                        "CARGO_MANIFEST_PATH",
                        "CARGO_MANIFEST_LINKS",
                        "CARGO_PKG_VERSION",
                        "CARGO_PKG_VERSION_MAJOR",
                        "CARGO_PKG_VERSION_MINOR",
                        "CARGO_PKG_VERSION_PATCH",
                        "CARGO_PKG_VERSION_PRE",
                        "CARGO_PKG_AUTHORS",
                        "CARGO_PKG_NAME",
                        "CARGO_PKG_DESCRIPTION",
                        "CARGO_PKG_HOMEPAGE",
                        "CARGO_PKG_REPOSITORY",
                        "CARGO_PKG_LICENSE",
                        "CARGO_PKG_LICENSE_FILE",
                        "CARGO_PKG_RUST_VERSION",
                        "CARGO_MAKEFLAGS",
                        "CARGO_ENCODED_RUSTFLAGS",
                        "TARGET",
                        "HOST",
                        "NUM_JOBS",
                        "OPT_LEVEL",
                        "DEBUG",
                        "PROFILE",
                        "RUSTC",
                        "RUSTDOC",
                        "RUSTC_LINKER",
                        "RUSTC_WRAPPER",
                        "RUSTC_WORKSPACE_WRAPPER",
                        "DOCS_RS",
                        "CC",
                        "CXX",
                        "CFLAGS",
                        "CXXFLAGS",
                        "AR",
                        "PKG_CONFIG",
                        "PKG_CONFIG_PATH",
                        "PKG_CONFIG_SYSROOT_DIR",
                    ]
                    .contains(&k)
                        || ["CARGO_CFG_", "CARGO_FEATURE_", "DEP_", "CARGO_BIN_FILE_"]
                            .iter()
                            .any(|p| k.starts_with(p))
                });
                if !safe {
                    let sensitive = key.as_deref().is_some_and(|k| {
                        [
                            "TOKEN",
                            "SECRET",
                            "KEY",
                            "PASS",
                            "PWD",
                            "AUTH",
                            "AWS_",
                            "GCP_",
                            "AZURE_",
                            "GITHUB_",
                            "GITLAB_",
                            "SSH_",
                            "CREDENTIAL",
                            "HOME",
                            "USERPROFILE",
                            "APPDATA",
                            "OPENAI_",
                            "ANTHROPIC_",
                            "NPM_",
                            "PYPI_",
                        ]
                        .iter()
                        .any(|p| k.to_ascii_uppercase().contains(p))
                    });
                    self.add(
                        "BG003",
                        if sensitive {
                            Severity::Critical
                        } else {
                            Severity::High
                        },
                        n.span(),
                        format!(
                            "reads environment variable {}",
                            key.unwrap_or_else(|| "<dynamic>".into())
                        ),
                    )
                }
            }
            if [
                "path::new",
                "pathbuf::from",
                "fs::read",
                "fs::read_to_string",
                "file::open",
            ]
            .iter()
            .any(|x| p.ends_with(x))
            {
                if let Some(value) = n.args.first().and_then(|a| self.expr_value(a)) {
                    if sensitive_path(&value) {
                        self.add(
                            "BG004",
                            Severity::Critical,
                            n.span(),
                            "accesses a sensitive path through a binding".into(),
                        );
                    }
                }
            }
            if [
                "fs::write",
                "fs::remove_file",
                "fs::remove_dir",
                "fs::remove_dir_all",
                "fs::rename",
                "fs::copy",
                "fs::set_permissions",
                "fs::hard_link",
                "file::create",
                "file::create_new",
            ]
            .iter()
            .any(|x| p.ends_with(x))
            {
                let arg = n
                    .args
                    .first()
                    .map(|a| self.expr_value(a).unwrap_or_else(|| Self::path_arg(a)))
                    .unwrap_or_default();
                self.add(
                    "BG005",
                    if contains_ascii_case_insensitive(&arg, "out_dir")
                        || contains_ascii_case_insensitive(&arg, "outdir")
                    {
                        Severity::Low
                    } else {
                        Severity::High
                    },
                    n.span(),
                    "filesystem modification".into(),
                )
            }
            if p.contains("libloading::")
                || p.contains("dlopen::")
                || p.contains("libc::dlopen")
                || ["loadlibrarya", "loadlibraryw", "loadlibraryexw"]
                    .iter()
                    .any(|x| p.contains(x))
            {
                self.add(
                    "BG006",
                    Severity::High,
                    n.span(),
                    "dynamic library loading".into(),
                )
            }
        }
        visit::visit_expr_call(self, n)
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
        if let Some((_, items)) = &n.content {
            self.precollect_items(items);
            self.bindings = self.const_bindings.clone();
        }
        visit::visit_item_mod(self, n);
        self.imports = saved_imports;
        self.bindings = saved_bindings;
        self.const_bindings = saved_constants;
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
    fn visit_expr_lit(&mut self, n: &'ast syn::ExprLit) {
        match &n.lit {
            syn::Lit::Str(s) => self.check_string(&s.value(), n.span()),
            syn::Lit::ByteStr(b) => {
                let bytes = b.value();
                if bytes.len() >= 64 && shannon_entropy(&bytes) >= 4.2 {
                    self.add(
                        "BG008",
                        Severity::High,
                        n.span(),
                        "high-entropy byte payload".into(),
                    );
                }
                self.check_string(&String::from_utf8_lossy(&bytes), n.span());
            }
            _ => {}
        }
        visit::visit_expr_lit(self, n)
    }
    fn visit_expr_array(&mut self, n: &'ast syn::ExprArray) {
        if n.elems.len() >= 64 {
            let mut bytes = Vec::new();
            for e in &n.elems {
                if let syn::Expr::Lit(l) = e {
                    if let syn::Lit::Int(i) = &l.lit {
                        if let Ok(b) = i.base10_parse::<u8>() {
                            bytes.push(b)
                        }
                    }
                }
            }
            if bytes.len() >= 64 && shannon_entropy(&bytes) >= 4.2 {
                self.add(
                    "BG008",
                    Severity::High,
                    n.span(),
                    "high-entropy numeric payload".into(),
                )
            }
        }
        visit::visit_expr_array(self, n)
    }
    fn visit_expr_method_call(&mut self, n: &'ast syn::ExprMethodCall) {
        let method = n.method.to_string();
        if method == "join"
            && n.args
                .first()
                .and_then(|arg| self.expr_value(arg))
                .is_some_and(|value| sensitive_path(&value))
        {
            self.add(
                "BG004",
                Severity::Critical,
                n.span(),
                "joins a sensitive path resolved through a binding".into(),
            );
        }
        if self.kind == TargetKind::ProcMacro && method == "open" {
            let receiver = n.receiver.to_token_stream().to_string();
            let chain = format!("{receiver} open");
            if contains_ascii_case_insensitive(&chain, "openoptions") {
                let local = contains_ascii_case_insensitive(&chain, "cargo_manifest_dir")
                    && !contains_ascii_case_insensitive(&chain, ".ssh")
                    && !contains_ascii_case_insensitive(&chain, "credentials");
                self.add(
                    "BG015",
                    if local { Severity::Low } else { Severity::High },
                    n.span(),
                    "proc-macro filesystem read".into(),
                );
            }
        }
        let write_mode = ["write", "create", "create_new", "append"].contains(&method.as_str())
            && n.args.iter().any(|arg| {
                matches!(
                    arg,
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Bool(syn::LitBool { value: true, .. }),
                        ..
                    })
                )
            });
        if write_mode {
            let chain = n.to_token_stream().to_string().to_ascii_lowercase();
            if chain.contains("openoptions") || chain.contains(".open(") {
                let safe = chain.contains("out_dir") || chain.contains("outdir");
                self.add(
                    "BG005",
                    if safe { Severity::Low } else { Severity::High },
                    n.span(),
                    "filesystem write enabled through OpenOptions".into(),
                );
            }
        }
        visit::visit_expr_method_call(self, n)
    }
    fn visit_macro(&mut self, n: &'ast syn::Macro) {
        let name = n
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        let mut literals = Vec::new();
        string_literals(n.tokens.clone(), &mut literals);
        for literal in &literals {
            self.check_string(literal, n.span());
        }
        let combined_literals = literals.concat();
        if name == "concat" && !combined_literals.is_empty() {
            self.check_string(&combined_literals, n.span());
        }
        if name == "syscall" {
            self.add(
                "BG014",
                Severity::Critical,
                n.span(),
                "raw syscall macro".into(),
            );
        }
        if matches!(name.as_str(), "asm" | "global_asm") {
            self.add(
                "BG007",
                Severity::Medium,
                n.span(),
                "inline assembly".into(),
            )
        }
        if matches!(name.as_str(), "include" | "include_bytes" | "include_str") {
            if let Ok(lit) = syn::parse2::<syn::LitStr>(n.tokens.clone()) {
                let p = lit.value();
                if p.contains("..")
                    || p.starts_with('/')
                    || p.starts_with('\\')
                    || p.as_bytes().get(1) == Some(&b':')
                {
                    self.add(
                        "BG009",
                        Severity::High,
                        n.span(),
                        format!("include path traverses outside source tree: {p}"),
                    )
                }
                if matches!(name.as_str(), "include_bytes" | "include_str")
                    && [
                        ".exe", ".dll", ".so", ".dylib", ".bin", ".sh", ".ps1", ".bat", ".cmd",
                        ".enc", ".wasm",
                    ]
                    .iter()
                    .any(|e| p.to_ascii_lowercase().ends_with(e))
                {
                    self.add(
                        "BG008",
                        Severity::High,
                        n.span(),
                        format!("includes opaque payload file {p}"),
                    )
                }
            }
        }
        if matches!(name.as_str(), "env" | "option_env") {
            if let Ok(l) = syn::parse2::<syn::LitStr>(n.tokens.clone()) {
                let k = l.value();
                let upper = k.to_ascii_uppercase();
                let safe = [
                    "OUT_DIR",
                    "CARGO",
                    "CARGO_MANIFEST_DIR",
                    "CARGO_MANIFEST_PATH",
                    "CARGO_MANIFEST_LINKS",
                    "CARGO_PKG_VERSION",
                    "CARGO_PKG_VERSION_MAJOR",
                    "CARGO_PKG_VERSION_MINOR",
                    "CARGO_PKG_VERSION_PATCH",
                    "CARGO_PKG_VERSION_PRE",
                    "CARGO_PKG_AUTHORS",
                    "CARGO_PKG_NAME",
                    "CARGO_PKG_DESCRIPTION",
                    "CARGO_PKG_HOMEPAGE",
                    "CARGO_PKG_REPOSITORY",
                    "CARGO_PKG_LICENSE",
                    "CARGO_PKG_LICENSE_FILE",
                    "CARGO_PKG_RUST_VERSION",
                    "CARGO_MAKEFLAGS",
                    "CARGO_ENCODED_RUSTFLAGS",
                    "TARGET",
                    "HOST",
                    "NUM_JOBS",
                    "OPT_LEVEL",
                    "DEBUG",
                    "PROFILE",
                    "RUSTC",
                    "RUSTDOC",
                    "RUSTC_LINKER",
                    "RUSTC_WRAPPER",
                    "RUSTC_WORKSPACE_WRAPPER",
                    "DOCS_RS",
                    "CC",
                    "CXX",
                    "CFLAGS",
                    "CXXFLAGS",
                    "AR",
                    "PKG_CONFIG",
                    "PKG_CONFIG_PATH",
                    "PKG_CONFIG_SYSROOT_DIR",
                ]
                .contains(&k.as_str())
                    || ["CARGO_CFG_", "CARGO_FEATURE_", "DEP_", "CARGO_BIN_FILE_"]
                        .iter()
                        .any(|p| upper.starts_with(p));
                if !safe {
                    let sensitive = [
                        "TOKEN",
                        "SECRET",
                        "KEY",
                        "PASS",
                        "PWD",
                        "AUTH",
                        "AWS_",
                        "GCP_",
                        "AZURE_",
                        "GITHUB_",
                        "SSH_",
                        "CREDENTIAL",
                        "HOME",
                        "OPENAI_",
                        "ANTHROPIC_",
                    ]
                    .iter()
                    .any(|p| upper.contains(p));
                    self.add(
                        "BG003",
                        if sensitive {
                            Severity::Critical
                        } else {
                            Severity::High
                        },
                        n.span(),
                        format!("reads environment variable {k}"),
                    )
                }
            }
        }
        let cargo_directive = [
            "cargo:rustc-link-arg",
            "cargo::rustc-link-arg",
            "cargo:rustc-env",
            "cargo::rustc-env",
            "cargo:rustc-cdylib-link-arg",
            "cargo::rustc-cdylib-link-arg",
        ];
        if ["println", "eprintln", "print"].contains(&name.as_str())
            && cargo_directive
                .iter()
                .any(|x| combined_literals.contains(x) || n.tokens.to_string().contains(x))
        {
            self.add(
                "BG010",
                Severity::Medium,
                n.span(),
                "emits rustc-affecting Cargo directive".into(),
            )
        }
        visit::visit_macro(self, n)
    }
    fn visit_attribute(&mut self, n: &'ast syn::Attribute) {
        if n.path().is_ident("path") {
            if let Ok(s) = n.parse_args::<syn::LitStr>() {
                let p = s.value();
                if p.contains("..")
                    || p.starts_with('/')
                    || p.starts_with('\\')
                    || p.as_bytes().get(1) == Some(&b':')
                {
                    self.add(
                        "BG009",
                        Severity::High,
                        n.span(),
                        format!("module path traverses outside source tree: {p}"),
                    )
                }
            }
        }
        visit::visit_attribute(self, n)
    }
}
