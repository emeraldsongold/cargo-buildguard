//! Prepass to keep dynamic environment reads high-risk when executable/network sinks exist.
use syn::visit::{self, Visit};
#[derive(Default)]
struct SinkScanner {
    found: bool,
}
impl<'ast> Visit<'ast> for SinkScanner {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            let name = path
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::")
                .to_ascii_lowercase();
            self.found |= name.ends_with("command::new")
                || [
                    "reqwest::",
                    "ureq::",
                    "hyper::",
                    "tokio::net::",
                    "std::net::",
                    "curl::",
                    "isahc::",
                    "surf::",
                ]
                .iter()
                .any(|marker| name.contains(marker));
        }
        visit::visit_expr_call(self, call);
    }
}

pub(super) fn has_process_or_network_sink(file: &syn::File) -> bool {
    let mut scanner = SinkScanner::default();
    scanner.visit_file(file);
    scanner.found
}
