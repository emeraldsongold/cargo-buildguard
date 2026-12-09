//! Source discovery for direct path scans and Cargo metadata scans.
use crate::{
    analyzer::{analyze_file_with_suppressions, manifest::analyze_manifest},
    model::{Finding, ScannedPackage, TargetKind},
};
use cargo_metadata::{Metadata, MetadataCommand, Package, TargetKind as CargoTargetKind};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};
use thiserror::Error;
use walkdir::WalkDir;

/// Inputs controlling source discovery.
#[derive(Clone, Debug, Default)]
pub struct DiscoveryOptions {
    /// Direct source path, when selected.
    pub path: Option<PathBuf>,
    /// Manifest path.
    pub manifest_path: Option<PathBuf>,
    /// Metadata offline mode.
    pub offline: bool,
    /// Metadata lock mode.
    pub locked: bool,
    /// Select workspace members only.
    pub workspace_only: bool,
    /// Select dependencies only.
    pub deps_only: bool,
    /// Include workspace packages unless selection flags override it.
    pub scan_workspace: bool,
    /// Include dependency packages unless selection flags override it.
    pub scan_dependencies: bool,
    /// Include build scripts.
    pub build_scripts: bool,
    /// Include procedural macros.
    pub proc_macros: bool,
    /// Apply inline source suppression directives.
    pub inline_ignores: bool,
}
/// Discovered sources and packages.
#[derive(Default)]
pub struct Discovery {
    /// Findings.
    pub findings: Vec<Finding>,
    /// Scanned packages.
    pub packages: Vec<ScannedPackage>,
    /// Files encountered.
    pub files: usize,
}
/// Discovery and metadata failure.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    /// Cargo metadata failed.
    #[error("cargo metadata failed: {0}")]
    Metadata(#[from] cargo_metadata::Error),
    /// Filesystem operation failed.
    #[error("I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// Requested scan path does not exist.
    #[error("scan path does not exist: {0}")]
    Missing(String),
}
/// Discover and analyze applicable files.
pub fn discover(o: &DiscoveryOptions) -> Result<Discovery, DiscoveryError> {
    if let Some(p) = &o.path {
        return path_scan(p, o);
    }
    let mut cmd = MetadataCommand::new();
    if let Some(p) = &o.manifest_path {
        cmd.manifest_path(p);
    }
    let mut extra = Vec::new();
    if o.offline {
        extra.push("--offline".into())
    }
    if o.locked {
        extra.push("--locked".into())
    }
    if !extra.is_empty() {
        cmd.other_options(extra);
    }
    let md = cmd.exec()?;
    cargo_scan(&md, o)
}
fn path_scan(p: &Path, o: &DiscoveryOptions) -> Result<Discovery, DiscoveryError> {
    if !p.exists() {
        return Err(DiscoveryError::Missing(p.display().to_string()));
    }
    let mut d = Discovery::default();
    let files: Vec<PathBuf> = if p.is_file() {
        vec![p.to_path_buf()]
    } else {
        WalkDir::new(p)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                !e.file_name().to_string_lossy().eq("target")
                    && !e.file_name().to_string_lossy().eq(".git")
            })
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_type().is_file()
                    && e.path()
                        .extension()
                        .is_some_and(|x| x == "rs" || x == "toml")
            })
            .map(|e| e.into_path())
            .collect()
    };
    for file in files {
        if file.extension().is_some_and(|x| x == "toml") {
            d.findings
                .extend(analyze_manifest(&file, "standalone", "0", false));
        } else {
            d.files += 1;
            let kind = TargetKind::StandaloneFile;
            d.findings.extend(analyze_file_with_suppressions(
                &file,
                "standalone",
                "0",
                kind,
                o.inline_ignores,
            ));
        }
    }
    Ok(d)
}
fn cargo_scan(md: &Metadata, o: &DiscoveryOptions) -> Result<Discovery, DiscoveryError> {
    let ws: HashSet<String> = md
        .workspace_members
        .iter()
        .map(ToString::to_string)
        .collect();
    let mut d = Discovery::default();
    for pkg in &md.packages {
        let member = ws.contains(&pkg.id.to_string());
        let include_workspace = if o.workspace_only {
            true
        } else if o.deps_only {
            false
        } else {
            o.scan_workspace
        };
        let include_dependencies = if o.deps_only {
            true
        } else if o.workspace_only {
            false
        } else {
            o.scan_dependencies
        };
        if (member && !include_workspace) || (!member && !include_dependencies) {
            continue;
        }
        scan_package(pkg, o, &mut d)?;
    }
    Ok(d)
}
fn scan_package(
    pkg: &Package,
    o: &DiscoveryOptions,
    d: &mut Discovery,
) -> Result<(), DiscoveryError> {
    let root: PathBuf = pkg
        .manifest_path
        .parent()
        .map(Into::into)
        .unwrap_or_default();
    d.packages.push(ScannedPackage {
        name: pkg.name.to_string(),
        version: pkg.version.to_string(),
        manifest_path: pkg.manifest_path.clone().into(),
    });
    let is_proc = pkg
        .targets
        .iter()
        .any(|t| t.kind.contains(&CargoTargetKind::ProcMacro));
    let mut files = HashSet::new();
    let mut source_cache = std::collections::HashMap::new();
    if o.build_scripts {
        if let Some(t) = pkg
            .targets
            .iter()
            .find(|t| t.kind.contains(&CargoTargetKind::CustomBuild))
        {
            let path: PathBuf = t.src_path.clone().into();
            let mut visited = HashSet::new();
            let canonical_root = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
            collect_modules(
                &path,
                &canonical_root,
                &mut visited,
                &mut files,
                &mut source_cache,
            );
            for f in visited {
                let k = if f == path {
                    TargetKind::BuildScript
                } else {
                    TargetKind::BuildScriptHelper
                };
                d.files += 1;
                d.findings.extend(analyze_cached_file(
                    &f,
                    &pkg.name,
                    &pkg.version.to_string(),
                    k,
                    o.inline_ignores,
                    &source_cache,
                ));
            }
        }
    }
    if o.proc_macros && is_proc {
        for t in pkg
            .targets
            .iter()
            .filter(|t| t.kind.contains(&CargoTargetKind::ProcMacro))
        {
            let src: PathBuf = t.src_path.clone().into();
            let dir = src.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
            for e in WalkDir::new(dir)
                .follow_links(false)
                .into_iter()
                .filter_map(Result::ok)
                .filter(|e| {
                    e.file_type().is_file() && e.path().extension().is_some_and(|x| x == "rs")
                })
            {
                let f = e.path().to_path_buf();
                if files.insert(f.clone()) {
                    d.files += 1;
                    d.findings.extend(analyze_cached_file(
                        &f,
                        &pkg.name,
                        &pkg.version.to_string(),
                        TargetKind::ProcMacro,
                        o.inline_ignores,
                        &source_cache,
                    ));
                }
            }
        }
    }
    let m: PathBuf = pkg.manifest_path.clone().into();
    d.findings.extend(analyze_manifest(
        &m,
        &pkg.name,
        &pkg.version.to_string(),
        is_proc,
    ));
    Ok(())
}
fn analyze_cached_file(
    path: &Path,
    crate_name: &str,
    version: &str,
    kind: TargetKind,
    inline_ignores: bool,
    source_cache: &std::collections::HashMap<PathBuf, (String, Result<syn::File, String>)>,
) -> Vec<Finding> {
    let cached = fs::canonicalize(path)
        .ok()
        .and_then(|path| source_cache.get(&path));
    if let Some((source, Ok(ast))) = cached {
        crate::analyzer::analyze_parsed_source(
            source,
            ast,
            path,
            crate_name,
            version,
            kind,
            inline_ignores,
        )
    } else if let Some((source, Err(message))) = cached {
        crate::analyzer::analyze_parse_error(
            source,
            path,
            crate_name,
            version,
            kind,
            inline_ignores,
            message,
        )
    } else {
        analyze_file_with_suppressions(path, crate_name, version, kind, inline_ignores)
    }
}
fn collect_modules(
    file: &Path,
    root: &Path,
    visited: &mut HashSet<PathBuf>,
    all: &mut HashSet<PathBuf>,
    source_cache: &mut std::collections::HashMap<PathBuf, (String, Result<syn::File, String>)>,
) {
    let Ok(c) = fs::canonicalize(file) else {
        return;
    };
    if !c.starts_with(root) || !visited.insert(c.clone()) {
        return;
    }
    all.insert(c.clone());
    if fs::metadata(&c).is_ok_and(|metadata| metadata.len() > crate::analyzer::MAX_SOURCE_BYTES) {
        return;
    }
    let Ok(src) = fs::read_to_string(&c) else {
        return;
    };
    let ast = syn::parse_file(&src).map_err(|error| error.to_string());
    source_cache.insert(c.clone(), (src, ast));
    fn mods(items: &[syn::Item], dir: &Path, out: &mut Vec<PathBuf>) {
        for i in items {
            if let syn::Item::Mod(m) = i {
                if m.content.is_none() {
                    let a = dir.join(format!("{}.rs", m.ident));
                    let b = dir.join(m.ident.to_string()).join("mod.rs");
                    if a.exists() {
                        out.push(a)
                    } else if b.exists() {
                        out.push(b)
                    }
                }
            }
        }
    }
    let mut children = Vec::new();
    if let Some((_, Ok(ast))) = source_cache.get(&c) {
        mods(&ast.items, c.parent().unwrap_or(root), &mut children);
    }
    for child in children {
        collect_modules(&child, root, visited, all, source_cache)
    }
}
