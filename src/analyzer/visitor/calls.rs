//! Process, environment, filesystem, and method-call checks.
use super::{Detector, ast_util::*};
use crate::model::{Severity, TargetKind};
use syn::spanned::Spanned;

impl Detector<'_> {
    pub(super) fn check_expr_call(&mut self, n: &syn::ExprCall) {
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
                let call_text = n
                    .args
                    .iter()
                    .map(describe_expr)
                    .collect::<Vec<_>>()
                    .join(" ");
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
                        what = format!("external process execution via {}", value);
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
                let sensitive = key.as_deref().is_some_and(is_sensitive_env_key);
                let safe = !sensitive
                    && key.as_deref().is_some_and(|k| {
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
                            || ["CARGO_", "RUSTC_", "RUSTDOC", "DEP_", "RUST_LIBC_"]
                                .iter()
                                .any(|p| k.starts_with(p))
                    });
                if !safe {
                    self.add(
                        "BG003",
                        if sensitive {
                            Severity::Critical
                        } else if key.is_none() && !self.has_process_or_network_sink {
                            Severity::Low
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
                    .map(|a| self.expr_value(a).unwrap_or_else(|| path_arg(a)))
                    .unwrap_or_default();
                self.add(
                    "BG005",
                    if !p.ends_with("fs::set_permissions") && safe_out_dir_write(&arg) {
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
    }
    pub(super) fn check_expr_method_call(&mut self, n: &syn::ExprMethodCall) {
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
            let receiver = describe_expr(&n.receiver);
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
            let chain = format!("{}.{}", describe_expr(&n.receiver), n.method).to_ascii_lowercase();
            if chain.contains("openoptions") || chain.contains(".open(") {
                let safe = safe_out_dir_write(&chain);
                self.add(
                    "BG005",
                    if safe { Severity::Low } else { Severity::High },
                    n.span(),
                    "filesystem write enabled through OpenOptions".into(),
                );
            }
        }
    }
}
