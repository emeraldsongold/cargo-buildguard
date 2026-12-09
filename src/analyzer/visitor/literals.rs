//! Literal, macro, attribute, and payload checks.
use super::super::entropy::shannon_entropy;
use super::{Detector, ast_util::*};
use crate::model::Severity;
use syn::spanned::Spanned;

impl Detector<'_> {
    pub(super) fn check_expr_lit(&mut self, n: &syn::ExprLit) {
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
    }
    pub(super) fn check_expr_array(&mut self, n: &syn::ExprArray) {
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
    }
    pub(super) fn check_macro(&mut self, n: &syn::Macro) {
        let name = n
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        let mut literals = Vec::new();
        string_literals(n.tokens.clone(), &mut literals);
        if !matches!(
            name.as_str(),
            "format" | "panic" | "compile_error" | "abort"
        ) {
            for literal in &literals {
                self.check_string(literal, n.span());
            }
        }
        let combined_literals = literals.concat();
        if name == "concat" {
            let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
            let args = syn::parse::Parser::parse2(parser, n.tokens.clone());
            if let Ok(args) = args {
                let values = args
                    .iter()
                    .map(|expr| match expr {
                        syn::Expr::Lit(lit) => match &lit.lit {
                            syn::Lit::Str(value) => Some(value.value()),
                            _ => None,
                        },
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>();
                if let Some(values) = values {
                    let combined = values.concat();
                    self.check_string(&combined, n.span());
                }
            }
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
                let standard_doc = name == "include_str" && standard_doc_include(&p);
                if !standard_doc
                    && (p.split(['/', '\\']).any(|part| part == "..")
                        || p.starts_with('/')
                        || p.starts_with('\\')
                        || p.as_bytes().get(1) == Some(&b':'))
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
                .any(|x| combined_literals.contains(x))
        {
            self.add(
                "BG010",
                Severity::Medium,
                n.span(),
                "emits rustc-affecting Cargo directive".into(),
            )
        }
    }
    pub(super) fn check_attribute(&mut self, n: &syn::Attribute) {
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
    }
}
