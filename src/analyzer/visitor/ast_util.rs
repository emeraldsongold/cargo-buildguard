//! Shared AST and token helpers used by the visitor passes.
use std::collections::HashMap;
pub(super) fn describe_expr(expr: &syn::Expr) -> String {
    match expr {
        syn::Expr::Path(path) => path
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::"),
        syn::Expr::Lit(lit) => match &lit.lit {
            syn::Lit::Str(value) => value.value(),
            syn::Lit::ByteStr(value) => String::from_utf8_lossy(&value.value()).into_owned(),
            syn::Lit::Byte(value) => value.value().to_string(),
            syn::Lit::Char(value) => value.value().to_string(),
            syn::Lit::Int(value) => value.base10_digits().to_owned(),
            syn::Lit::Float(value) => value.base10_digits().to_owned(),
            syn::Lit::Bool(value) => value.value.to_string(),
            syn::Lit::Verbatim(_) => String::new(),
            _ => String::new(),
        },
        syn::Expr::MethodCall(call) => format!(
            "{}.{}({})",
            describe_expr(&call.receiver),
            call.method,
            call.args
                .iter()
                .map(describe_expr)
                .collect::<Vec<_>>()
                .join(",")
        ),
        syn::Expr::Call(call) => format!(
            "{}({})",
            describe_expr(&call.func),
            call.args
                .iter()
                .map(describe_expr)
                .collect::<Vec<_>>()
                .join(",")
        ),
        syn::Expr::Reference(reference) => describe_expr(&reference.expr),
        syn::Expr::Paren(paren) => describe_expr(&paren.expr),
        syn::Expr::Macro(m) => m
            .mac
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::"),
        _ => String::new(),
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
pub(super) fn has_path_suffix(candidates: &str, penultimate: &str, last: &str) -> bool {
    candidates.split_whitespace().any(|candidate| {
        let mut segments = candidate.rsplit("::");
        segments.next() == Some(last) && segments.next() == Some(penultimate)
    })
}
pub(super) fn has_libc_exec_path(candidates: &str) -> bool {
    candidates.split_whitespace().any(|candidate| {
        let mut segments = candidate.rsplit("::");
        segments
            .next()
            .is_some_and(|segment| segment.starts_with("exec"))
            && segments.next() == Some("libc")
    })
}
pub(super) fn has_final_path_segment(candidates: &str, expected: &str) -> bool {
    candidates.split_whitespace().any(|candidate| {
        candidate
            .rsplit("::")
            .next()
            .is_some_and(|segment| segment == expected)
    })
}
pub(super) fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}
pub(super) fn sensitive_path(s: &str) -> bool {
    SENSITIVE_PATH_MARKERS
        .iter()
        .any(|marker| contains_ascii_case_insensitive(s, marker))
}
pub(super) fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASS",
        "KEY",
        "CREDENTIAL",
        "AWS_",
        "GITHUB_",
        "SSH_",
        "GCP_",
        "AZURE_",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "OPENAI_",
        "ANTHROPIC_",
        "NPM_",
        "PYPI_",
    ]
    .iter()
    .any(|marker| upper.contains(marker))
}
pub(super) fn safe_out_dir_write(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let components = path.split(['/', '\\']);
    lower.contains("out_dir")
        && !components.clone().any(|part| part == "..")
        && ![
            "cargo_manifest_dir",
            "$home",
            "/home/",
            "\\users\\",
            "/tmp",
            "/etc",
            ".cargo",
            ".ssh",
        ]
        .iter()
        .any(|marker| lower.contains(marker))
}
pub(super) fn standard_doc_include(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with('\\') || path.as_bytes().get(1) == Some(&b':') {
        return false;
    }
    let mut parents = 0;
    let mut filename = "";
    for component in path.split(['/', '\\']) {
        match component {
            "" | "." => continue,
            ".." => parents += 1,
            other => filename = other,
        }
    }
    if parents > 2 || filename.starts_with('.') {
        return false;
    }
    let lower = filename.to_ascii_lowercase();
    let stem = [".md", ".txt"]
        .iter()
        .find_map(|ext| lower.strip_suffix(ext))
        .unwrap_or(&lower);
    ["readme", "changelog", "license"]
        .iter()
        .any(|prefix| stem.starts_with(prefix))
}
pub(super) fn path_ends_with(expr: &syn::Expr, penultimate: &str, last: &str) -> bool {
    let syn::Expr::Path(path) = expr else {
        return false;
    };
    let mut segments = path.path.segments.iter().rev();
    segments.next().is_some_and(|segment| segment.ident == last)
        && segments
            .next()
            .is_some_and(|segment| segment.ident == penultimate)
}
pub(super) fn expr_string(expr: &syn::Expr, bindings: &HashMap<String, String>) -> Option<String> {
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
        syn::Expr::Call(c)
            if is_environment_read(&c.func) || path_has_last_segment(&c.func, "cargo_env_var") =>
        {
            c.args.first().and_then(|a| expr_string(a, bindings))
        }
        syn::Expr::Call(c)
            if path_ends_with(&c.func, "PathBuf", "from")
                || path_ends_with(&c.func, "Path", "new") =>
        {
            c.args.iter().find_map(|a| expr_string(a, bindings))
        }
        syn::Expr::MethodCall(m) => {
            let base = expr_string(&m.receiver, bindings);
            let arg = m.args.first().and_then(|a| expr_string(a, bindings));
            if matches!(
                m.method.to_string().as_str(),
                "unwrap"
                    | "expect"
                    | "ok"
                    | "unwrap_or"
                    | "unwrap_or_else"
                    | "to_owned"
                    | "as_ref"
                    | "as_os_str"
            ) {
                base
            } else if m.method == "join" {
                match (base, arg) {
                    (Some(base), Some(arg)) => Some(format!("{base}/{arg}")),
                    (Some(base), None) => Some(base),
                    (None, Some(arg)) => Some(arg),
                    (None, None) => None,
                }
            } else {
                base
            }
        }
        _ => None,
    }
}
pub(super) fn is_environment_read(expr: &syn::Expr) -> bool {
    let syn::Expr::Path(path) = expr else {
        return false;
    };
    path.path
        .segments
        .last()
        .is_some_and(|segment| segment.ident == "var" || segment.ident == "var_os")
}
pub(super) fn path_has_last_segment(expr: &syn::Expr, expected: &str) -> bool {
    let syn::Expr::Path(path) = expr else {
        return false;
    };
    path.path
        .segments
        .last()
        .is_some_and(|segment| segment.ident == expected)
}
pub(super) fn cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg") && attr.parse_args::<syn::Meta>().is_ok_and(meta_mentions_test)
    })
}
pub(super) fn meta_mentions_test(meta: syn::Meta) -> bool {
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
pub(super) fn string_literals(tokens: proc_macro2::TokenStream, output: &mut Vec<String>) {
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

pub(super) fn collect_pattern_names(pattern: &syn::Pat, names: &mut Vec<String>) {
    match pattern {
        syn::Pat::Ident(pattern) => {
            names.push(pattern.ident.to_string());
            if let Some((_, subpattern)) = &pattern.subpat {
                collect_pattern_names(subpattern, names);
            }
        }
        syn::Pat::Tuple(pattern) => pattern
            .elems
            .iter()
            .for_each(|p| collect_pattern_names(p, names)),
        syn::Pat::TupleStruct(pattern) => pattern
            .elems
            .iter()
            .for_each(|p| collect_pattern_names(p, names)),
        syn::Pat::Struct(pattern) => pattern
            .fields
            .iter()
            .for_each(|field| collect_pattern_names(&field.pat, names)),
        syn::Pat::Reference(pattern) => collect_pattern_names(&pattern.pat, names),
        syn::Pat::Type(pattern) => collect_pattern_names(&pattern.pat, names),
        syn::Pat::Paren(pattern) => collect_pattern_names(&pattern.pat, names),
        syn::Pat::Slice(pattern) => pattern
            .elems
            .iter()
            .for_each(|p| collect_pattern_names(p, names)),
        syn::Pat::Or(pattern) => pattern
            .cases
            .iter()
            .for_each(|p| collect_pattern_names(p, names)),
        _ => {}
    }
}

pub(super) fn source_column(column: usize) -> usize {
    column + 1
}

pub(super) fn path_arg(expr: &syn::Expr) -> String {
    describe_expr(expr)
}
