//! Narrow compiler-probe recognition over complete AST method chains.
use super::{Detector, ast_util::*};
use crate::model::Severity;
use syn::spanned::Spanned;

#[derive(Clone)]
pub(super) struct CommandProbeState {
    locations: Vec<(usize, usize)>,
    safe: bool,
    saw_probe_flag: bool,
    remaining_compiler_iterator: Option<String>,
}

impl Detector<'_> {
    pub(super) fn register_command_probe(&mut self, name: &str, initializer: &syn::Expr) {
        let mut specs = Vec::new();
        collect_command_specs(initializer, &self.bindings, &mut specs);
        if specs.is_empty()
            || specs
                .iter()
                .any(|(executable, _)| !trusted_compiler(executable))
        {
            return;
        }
        self.command_probes.insert(
            name.to_owned(),
            CommandProbeState {
                locations: specs.into_iter().map(|(_, location)| location).collect(),
                safe: true,
                saw_probe_flag: false,
                remaining_compiler_iterator: compiler_iterator_name(initializer),
            },
        );
    }

    pub(super) fn observe_command_method(&mut self, expression: &syn::ExprMethodCall) {
        let Some(name) = command_receiver_name(&expression.receiver) else {
            return;
        };
        let method = expression.method.to_string();
        let remaining_iterator = self
            .command_probes
            .get(&name)
            .and_then(|state| state.remaining_compiler_iterator.as_deref());
        let values = if method == "arg" || method == "args" {
            expression
                .args
                .iter()
                .map(|argument| match argument {
                    syn::Expr::Path(path)
                        if method == "args"
                            && path.path.get_ident().is_some_and(|ident| {
                                remaining_iterator == Some(ident.to_string().as_str())
                            }) =>
                    {
                        Some(("<remaining-compiler-iterator>".to_owned(), false))
                    }
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(value),
                        ..
                    }) => Some((value.value(), true)),
                    _ => self.expr_value(argument).map(|value| (value, false)),
                })
                .collect::<Option<Vec<_>>>()
        } else {
            Some(Vec::new())
        };
        let Some(state) = self.command_probes.get_mut(&name) else {
            return;
        };
        if method == "arg" || method == "args" {
            let Some(values) = values else {
                state.safe = false;
                return;
            };
            for (value, is_literal) in values {
                if value == "<remaining-compiler-iterator>" {
                    continue;
                }
                let lower = value.to_ascii_lowercase();
                if is_compiler_flag(&lower) {
                    state.saw_probe_flag = true;
                } else if !is_traced_probe_value(&lower)
                    && !(is_literal && static_compiler_argument(&lower))
                    && !(lower.contains('/') && static_compiler_argument(&lower))
                {
                    state.safe = false;
                    return;
                }
            }
        } else if matches!(method.as_str(), "output" | "status" | "spawn")
            && state.safe
            && state.saw_probe_flag
        {
            for (line, column) in &state.locations {
                if let Some(finding) = self.findings.iter_mut().find(|finding| {
                    finding.rule_id == "BG001"
                        && finding.location.line == *line
                        && finding.location.column == *column
                }) {
                    finding.severity = Severity::Low;
                }
            }
        }
    }

    pub(super) fn lower_compiler_probe(&mut self, expression: &syn::ExprMethodCall) {
        let mut arguments = Vec::new();
        let Some(command) = command_chain(expression, &mut arguments) else {
            return;
        };
        let Some(executable) = command.args.first() else {
            return;
        };
        let executable = self
            .expr_value(executable)
            .unwrap_or_else(|| describe_expr(executable));
        let executable = executable.to_ascii_uppercase();
        if !(matches!(executable.as_str(), "RUSTC" | "RUSTDOC")
            || executable.contains("RUSTC_WRAPPER")
            || executable.contains("RUSTDOC"))
        {
            return;
        }
        let mut saw_probe_flag = false;
        for argument in arguments {
            let value = self.expr_value(argument).or_else(|| match argument {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(value),
                    ..
                }) => Some(value.value()),
                _ => None,
            });
            let Some(value) = value else { return };
            let lower = value.to_ascii_lowercase();
            let compiler_flag = [
                "--version",
                "--print",
                "--crate-type",
                "--emit",
                "--cfg",
                "--edition",
                "--cap-lints",
                "--target",
                "-o",
                "--rustc",
            ]
            .iter()
            .any(|flag| lower == *flag || lower.starts_with(&format!("{flag}=")));
            let out_dir_argument =
                lower.contains("out_dir") && !lower.split(['/', '\\']).any(|part| part == "..");
            let wrapper_argument = lower.contains("rustc_wrapper")
                || lower.contains("rustc_workspace_wrapper")
                || matches!(lower.as_str(), "rustc" | "rustdoc" | "target" | "host");
            if compiler_flag || out_dir_argument {
                saw_probe_flag = true;
            } else if !wrapper_argument {
                return;
            }
        }
        if !saw_probe_flag {
            return;
        }
        let start = command.span().start();
        let line = start.line.max(1);
        let column = source_column(start.column);
        for finding in &mut self.findings {
            if finding.rule_id == "BG001"
                && finding.location.line == line
                && finding.location.column == column
            {
                finding.severity = Severity::Low;
            }
        }
    }
}

fn compiler_iterator_name(initializer: &syn::Expr) -> Option<String> {
    let syn::Expr::Call(command) = initializer else {
        return None;
    };
    let syn::Expr::Path(function) = &*command.func else {
        return None;
    };
    if !function.path.segments.last()?.ident.to_string().eq("new") {
        return None;
    }
    iterator_name(command.args.first()?)
}

fn iterator_name(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::MethodCall(call) if call.method == "unwrap" => iterator_name(&call.receiver),
        syn::Expr::MethodCall(call) if call.method == "next" => {
            let syn::Expr::Path(path) = &*call.receiver else {
                return None;
            };
            path.path.get_ident().map(ToString::to_string)
        }
        _ => None,
    }
}

fn command_receiver_name(expression: &syn::Expr) -> Option<String> {
    match expression {
        syn::Expr::Path(path) => path.path.get_ident().map(ToString::to_string),
        syn::Expr::MethodCall(method) => command_receiver_name(&method.receiver),
        syn::Expr::Paren(paren) => command_receiver_name(&paren.expr),
        _ => None,
    }
}

fn collect_command_specs(
    expression: &syn::Expr,
    bindings: &std::collections::HashMap<String, String>,
    output: &mut Vec<(String, (usize, usize))>,
) {
    match expression {
        syn::Expr::Call(call) => {
            if is_command_new(&call.func) {
                if let Some(argument) = call.args.first() {
                    let value = expr_string(argument, bindings).or_else(|| match argument {
                        syn::Expr::Lit(syn::ExprLit {
                            lit: syn::Lit::Str(value),
                            ..
                        }) => Some(value.value()),
                        _ => iterator_name(argument).map(|name| format!("{name}.next().unwrap()")),
                    });
                    if let Some(value) = value {
                        let start = call.span().start();
                        output.push((value, (start.line.max(1), source_column(start.column))));
                    }
                }
            }
            for argument in &call.args {
                collect_command_specs(argument, bindings, output);
            }
        }
        syn::Expr::Match(expression) => {
            let matched = expr_string(&expression.expr, bindings);
            for arm in &expression.arms {
                let mut arm_bindings = bindings.clone();
                if let Some(value) = &matched {
                    let mut names = Vec::new();
                    super::collect_pattern_names(&arm.pat, &mut names);
                    for name in names {
                        arm_bindings.insert(name, value.clone());
                    }
                }
                collect_command_specs(&arm.body, &arm_bindings, output);
            }
        }
        syn::Expr::If(expression) => {
            if let syn::Expr::Let(let_expression) = &*expression.cond {
                let value = expr_string(&let_expression.expr, bindings);
                let mut then_bindings = bindings.clone();
                if let Some(value) = value {
                    let mut names = Vec::new();
                    super::collect_pattern_names(&let_expression.pat, &mut names);
                    for name in names {
                        then_bindings.insert(name, value.clone());
                    }
                }
                collect_command_specs_in_block(&expression.then_branch, &then_bindings, output);
            } else {
                collect_command_specs_in_block(&expression.then_branch, bindings, output);
            }
            if let Some((_, otherwise)) = &expression.else_branch {
                collect_command_specs(otherwise, bindings, output);
            }
        }
        syn::Expr::Block(expression) => {
            collect_command_specs_in_block(&expression.block, bindings, output)
        }
        syn::Expr::MethodCall(expression) => {
            collect_command_specs(&expression.receiver, bindings, output);
            for argument in &expression.args {
                collect_command_specs(argument, bindings, output);
            }
        }
        syn::Expr::Paren(expression) => collect_command_specs(&expression.expr, bindings, output),
        syn::Expr::Reference(expression) => {
            collect_command_specs(&expression.expr, bindings, output)
        }
        syn::Expr::Try(expression) => collect_command_specs(&expression.expr, bindings, output),
        _ => {}
    }
}

fn collect_command_specs_in_block(
    block: &syn::Block,
    bindings: &std::collections::HashMap<String, String>,
    output: &mut Vec<(String, (usize, usize))>,
) {
    for statement in &block.stmts {
        match statement {
            syn::Stmt::Expr(expression, _) => collect_command_specs(expression, bindings, output),
            syn::Stmt::Local(local) => {
                if let Some(initializer) = &local.init {
                    collect_command_specs(&initializer.expr, bindings, output);
                }
            }
            _ => {}
        }
    }
}

fn is_command_new(expression: &syn::Expr) -> bool {
    let syn::Expr::Path(path) = expression else {
        return false;
    };
    let mut segments = path.path.segments.iter().rev();
    segments
        .next()
        .is_some_and(|segment| segment.ident == "new")
        && segments
            .next()
            .is_some_and(|segment| segment.ident.to_string().eq_ignore_ascii_case("command"))
}

fn trusted_compiler(executable: &str) -> bool {
    let lower = executable.to_ascii_lowercase();
    !matches!(
        lower.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "pwsh"
            | "curl"
            | "wget"
            | "python"
            | "python3"
            | "node"
            | "nc"
            | "ncat"
            | "netcat"
    ) && (lower == "rustc"
        || lower == "rustdoc"
        || lower == "rustc_wrapper"
        || lower.contains("rustc_wrapper")
        || lower.contains("rustc_workspace_wrapper")
        || (lower.contains("rustc") && lower.contains("next") && lower.contains("unwrap"))
        || lower == "rustc/failed to get rustc version: missing rustc env")
}

fn is_compiler_flag(value: &str) -> bool {
    [
        "--version",
        "--print",
        "--crate-type",
        "--emit",
        "--cfg",
        "--edition",
        "--cap-lints",
        "--target",
        "--crate-name",
        "--out-dir",
        "-o",
        "-",
        "--rustc",
    ]
    .iter()
    .any(|flag| value == *flag || value.starts_with(&format!("{flag}=")))
}

fn is_traced_probe_value(value: &str) -> bool {
    value.contains("out_dir")
        || value.contains("target")
        || value.contains("host")
        || value == "rustc"
        || value == "rustdoc"
        || value.contains("rustc_wrapper")
        || value.contains("rustc_workspace_wrapper")
        || value.contains("cargo_encoded_rustflags")
}

fn static_compiler_argument(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'_' | b'-' | b'=' | b',' | b'.' | b'/' | b':')
        })
}

fn command_chain<'a>(
    expression: &'a syn::ExprMethodCall,
    arguments: &mut Vec<&'a syn::Expr>,
) -> Option<&'a syn::ExprCall> {
    let command = command_chain_from(&expression.receiver, arguments)?;
    if expression.method == "arg" || expression.method == "args" {
        arguments.extend(expression.args.iter());
    }
    Some(command)
}

fn command_chain_from<'a>(
    expression: &'a syn::Expr,
    arguments: &mut Vec<&'a syn::Expr>,
) -> Option<&'a syn::ExprCall> {
    match expression {
        syn::Expr::MethodCall(method) => {
            let command = command_chain_from(&method.receiver, arguments)?;
            if method.method == "arg" || method.method == "args" {
                arguments.extend(method.args.iter());
            }
            Some(command)
        }
        syn::Expr::Call(call)
            if path_ends_with(&call.func, "Command", "new")
                || path_ends_with(&call.func, "command", "new") =>
        {
            Some(call)
        }
        _ => None,
    }
}
