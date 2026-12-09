//! Narrow compiler-probe recognition over complete AST method chains.
use super::{Detector, ast_util::*};
use crate::model::Severity;
use syn::spanned::Spanned;

impl Detector<'_> {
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
