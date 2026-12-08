//! Conservative import alias resolver.
use std::collections::HashMap;
/// Maps imported local names to canonical module paths.
#[derive(Clone, Debug, Default)]
pub struct ImportResolver {
    names: HashMap<String, String>,
    globs: Vec<String>,
}
impl ImportResolver {
    /// Construct an empty resolver.
    pub fn new() -> Self {
        Self::default()
    }
    /// Record a `use` declaration.
    pub fn add_use(&mut self, item: &syn::ItemUse) {
        fn flatten(
            t: &syn::UseTree,
            p: String,
            n: &mut HashMap<String, String>,
            g: &mut Vec<String>,
        ) {
            match t {
                syn::UseTree::Path(x) => flatten(
                    &x.tree,
                    if p.is_empty() {
                        x.ident.to_string()
                    } else {
                        format!("{p}::{}", x.ident)
                    },
                    n,
                    g,
                ),
                syn::UseTree::Name(x) => {
                    let full = if p.is_empty() {
                        x.ident.to_string()
                    } else {
                        format!("{p}::{}", x.ident)
                    };
                    n.insert(x.ident.to_string(), full);
                }
                syn::UseTree::Rename(x) => {
                    let full = if p.is_empty() {
                        x.ident.to_string()
                    } else {
                        format!("{p}::{}", x.ident)
                    };
                    n.insert(x.rename.to_string(), full);
                }
                syn::UseTree::Group(x) => {
                    for t in &x.items {
                        flatten(t, p.clone(), n, g)
                    }
                }
                syn::UseTree::Glob(_) => {
                    if !g.contains(&p) {
                        g.push(p);
                    }
                }
            }
        }
        flatten(&item.tree, String::new(), &mut self.names, &mut self.globs)
    }
    /// Resolve a path to a canonical candidate path.
    pub fn resolve(&self, path: &syn::Path) -> Vec<String> {
        let raw = path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        let mut out = vec![raw.clone()];
        if let Some(first) = path.segments.first() {
            if let Some(prefix) = self.names.get(&first.ident.to_string()) {
                out.push(raw.replacen(&first.ident.to_string(), prefix, 1));
            }
            for g in &self.globs {
                out.push(format!("{g}::{raw}"));
            }
        }
        out
    }
}
