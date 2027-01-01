// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Manifest path-dependency discovery and active-source enumeration for workspace proc-macro risk
//! analysis.
//!
//! Responsible for: parsing crate `Cargo.toml` files with `toml_lite` (inline/dotted/quoted keys,
//! `[[array.of.tables]]` headers, workspace-inherited dependencies, target-qualified tables,
//! custom `[lib]` paths), resolving dependency directories even when excluded from the workspace,
//! failing closed on escaping paths, discovering non-workspace path dependencies (including
//! read-only out-of-repo proc-macro inspection), and enumerating the active module graph of a
//! package. NOT responsible for: proc-macro body scanning, reexport propagation, or invocation
//! detection. Upstream: workspace manifests. Downstream: `proc_macro_risk.rs`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, TokenTree};

use super::build_includes::collect_file_includes_scan;
use super::cfg_polarity::{GateState, combine_gate_states};
use super::include_aliases::{GateMode, attribute_gate_state};
use super::package_scan::{PackageInfo, TargetInfo};
use super::paths::{is_excluded_source, normalize_components};
use super::rust_source::tokenize;
use super::toml_lite::{self, TomlTable, TomlValue};

fn read_manifest(root: &Path, crate_rel: &str) -> Result<Option<TomlTable>, String> {
    let relative = if crate_rel.is_empty() {
        "Cargo.toml".to_string()
    } else {
        format!("{crate_rel}/Cargo.toml")
    };
    let text = match fs::read_to_string(root.join(&relative)) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{relative}: cannot read manifest: {error}")),
    };
    toml_lite::parse(&text)
        .map(Some)
        .map_err(|error| format!("{relative}: {error}"))
}

pub(super) fn manifest_package_name(root: &Path, crate_rel: &str) -> Option<String> {
    let table = read_manifest(root, crate_rel).ok()??;
    toml_lite::lookup(&table, &["package", "name"])
        .and_then(TomlValue::as_str)
        .map(str::to_string)
}

fn dependency_entries<'a>(table: &'a TomlTable) -> Vec<(String, &'a TomlValue, bool)> {
    let mut out = Vec::new();
    let mut collect = |container: &'a TomlTable| {
        for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
            if let Some(dependencies) = container.get_table(kind) {
                for (alias, value) in dependencies.entries() {
                    out.push((alias.clone(), value, kind == "dev-dependencies"));
                }
            }
        }
    };
    collect(table);
    if let Some(targets) = table.get_table("target") {
        for (_cfg, target) in targets.entries() {
            if let Some(target_table) = target.as_table() {
                collect(target_table);
            }
        }
    }
    out
}

fn resolve_relative(base_crate_rel: &str, path: &str, alias: &str) -> Result<String, String> {
    let joined = if base_crate_rel.is_empty() {
        path.to_string()
    } else {
        format!("{base_crate_rel}/{path}")
    };
    let Some(normalized) = normalize_components(Path::new(&joined)) else {
        return Err(format!("path dependency `{alias}` at `{path}` escapes the repository root"));
    };
    if normalized.is_empty() {
        return Err(format!("path dependency `{alias}` at `{path}` does not name a directory"));
    }
    Ok(normalized)
}

/// A path dependency location: either normalized inside the repository or a repo-root-relative
/// path that escapes it.
enum DependencyLocation {
    InRepo,
    External(String),
}

fn dependency_path_source(
    alias: &str,
    value: &TomlValue,
    workspace_dependencies: Option<&TomlTable>,
) -> Result<Option<(String, bool)>, String> {
    let Some(table) = value.as_table() else {
        return Ok(None);
    };
    if let Some(path_value) = table.get("path") {
        let Some(path) = path_value.as_str() else {
            return Err(format!("dependency `{alias}` path is not a string"));
        };
        return Ok(Some((path.to_string(), false)));
    }
    if table.get_bool("workspace") == Some(true) {
        let Some(workspace) = workspace_dependencies else {
            return Err(format!(
                "dependency `{alias}` inherits from workspace.dependencies but no workspace table exists"
            ));
        };
        let Some(entry) = workspace.get(alias) else {
            return Err(format!(
                "dependency `{alias}` inherits from workspace.dependencies but has no workspace entry"
            ));
        };
        let Some(entry_table) = entry.as_table() else {
            return Ok(None);
        };
        let Some(path_value) = entry_table.get("path") else {
            return Ok(None);
        };
        let Some(path) = path_value.as_str() else {
            return Err(format!("workspace dependency `{alias}` path is not a string"));
        };
        return Ok(Some((path.to_string(), true)));
    }
    Ok(None)
}

fn resolve_dependency_location(
    base_crate_rel: &str,
    alias: &str,
    value: &TomlValue,
    workspace_dependencies: Option<&TomlTable>,
) -> Result<Option<DependencyLocation>, String> {
    let Some((path, from_workspace_root)) = dependency_path_source(alias, value, workspace_dependencies)? else {
        return Ok(None);
    };
    let base = if from_workspace_root { "" } else { base_crate_rel };
    let joined = if Path::new(&path).is_absolute() || base.is_empty() {
        path.clone()
    } else {
        format!("{base}/{path}")
    };
    match normalize_components(Path::new(&joined)) {
        Some(normalized) if normalized.is_empty() => {
            Err(format!("path dependency `{alias}` at `{path}` does not name a directory"))
        }
        Some(_) => Ok(Some(DependencyLocation::InRepo)),
        None => {
            if Path::new(&path).is_absolute() {
                Err(format!("path dependency `{alias}` at `{path}` escapes the repository root"))
            } else {
                Ok(Some(DependencyLocation::External(joined)))
            }
        }
    }
}

fn resolve_dependency_path(
    base_crate_rel: &str,
    alias: &str,
    value: &TomlValue,
    workspace_dependencies: Option<&TomlTable>,
) -> Result<Option<String>, String> {
    let Some((path, from_workspace_root)) = dependency_path_source(alias, value, workspace_dependencies)? else {
        return Ok(None);
    };
    let base = if from_workspace_root { "" } else { base_crate_rel };
    resolve_relative(base, &path, alias).map(Some)
}

/// Resolves non-dev path dependencies of a manifest, failing closed on escaping paths and
/// workspace-inherited dependencies that cannot be resolved.
pub(super) fn manifest_path_dependencies_checked(root: &Path, crate_rel: &str) -> Result<Vec<(String, String, String)>, String> {
    manifest_path_dependencies_with_policy(root, crate_rel, true)
}

fn manifest_path_dependencies_with_policy(
    root: &Path,
    crate_rel: &str,
    fail_on_external: bool,
) -> Result<Vec<(String, String, String)>, String> {
    let Some(table) = read_manifest(root, crate_rel)? else {
        return Ok(Vec::new());
    };
    let root_table = read_manifest(root, "")?;
    let workspace_dependencies = root_table
        .as_ref()
        .and_then(|manifest| manifest.get_table("workspace"))
        .and_then(|workspace| workspace.get_table("dependencies"));
    let mut dependencies = Vec::new();
    let mut seen = HashSet::new();
    for (alias, value, dev) in dependency_entries(&table) {
        if dev {
            continue;
        }
        let dependency_rel = match resolve_dependency_path(crate_rel, &alias, value, workspace_dependencies) {
            Ok(Some(dependency_rel)) => dependency_rel,
            Ok(None) => continue,
            Err(error) if !fail_on_external && error.ends_with("escapes the repository root") => continue,
            Err(error) => return Err(error),
        };
        if !seen.insert((alias.clone(), dependency_rel.clone())) {
            continue;
        }
        let name = manifest_package_name(root, &dependency_rel).unwrap_or_else(|| alias.clone());
        dependencies.push((alias, dependency_rel, name));
    }
    Ok(dependencies)
}

pub(super) struct ExternalPathDependency {
    pub(super) package_name: String,
    pub(super) dir: PathBuf,
}

fn read_external_manifest(dir: &Path) -> Result<TomlTable, String> {
    let manifest = dir.join("Cargo.toml");
    let text = fs::read_to_string(&manifest)
        .map_err(|error| format!("out-of-repo path dependency `{}`: cannot read manifest: {error}", dir.display()))?;
    toml_lite::parse(&text).map_err(|error| format!("out-of-repo path dependency `{}`: {}", dir.display(), error))
}

/// Lists non-dev path dependencies of a manifest that resolve outside the repository, with their
/// canonical directories resolved read-only. Escaping paths are not errors here because callers
/// audit the external crate instead of trusting an uninspected build input.
pub(super) fn manifest_external_path_dependencies(root: &Path, crate_rel: &str) -> Result<Vec<ExternalPathDependency>, String> {
    let Some(table) = read_manifest(root, crate_rel)? else {
        return Ok(Vec::new());
    };
    let root_table = read_manifest(root, "")?;
    let workspace_dependencies = root_table
        .as_ref()
        .and_then(|manifest| manifest.get_table("workspace"))
        .and_then(|workspace| workspace.get_table("dependencies"));
    let mut dependencies = Vec::new();
    let mut seen = HashSet::new();
    for (alias, value, dev) in dependency_entries(&table) {
        if dev {
            continue;
        }
        let Some(DependencyLocation::External(joined)) =
            resolve_dependency_location(crate_rel, &alias, value, workspace_dependencies)?
        else {
            continue;
        };
        let dir = fs::canonicalize(root.join(&joined))
            .map_err(|error| format!("path dependency `{alias}` at `{joined}` cannot be audited read-only: {error}"))?;
        if !dir.is_dir() {
            return Err(format!("path dependency `{alias}` at `{joined}` is not a directory"));
        }
        if !seen.insert(dir.clone()) {
            continue;
        }
        let manifest = read_external_manifest(&dir)?;
        let package_name = toml_lite::lookup(&manifest, &["package", "name"])
            .and_then(TomlValue::as_str)
            .map(str::to_string)
            .or_else(|| {
                value
                    .as_table()
                    .and_then(|entry| entry.get_str("package"))
                    .map(str::to_string)
            })
            .unwrap_or_else(|| alias.clone());
        dependencies.push(ExternalPathDependency { package_name, dir });
    }
    Ok(dependencies)
}

/// Resolves non-dev path dependencies directly below an arbitrary package directory (used for
/// read-only auditing of out-of-repo crates). Missing or unreadable dependency directories fail
/// closed because their sources cannot be audited.
pub(super) fn manifest_dir_path_dependencies(dir: &Path) -> Result<Vec<ExternalPathDependency>, String> {
    let table = read_external_manifest(dir)?;
    let mut dependencies = Vec::new();
    let mut seen = HashSet::new();
    for (alias, value, dev) in dependency_entries(&table) {
        if dev {
            continue;
        }
        let Some((path, _from_workspace_root)) = dependency_path_source(&alias, value, None)? else {
            continue;
        };
        let joined = dir.join(&path);
        let dependency_dir = fs::canonicalize(&joined).map_err(|error| {
            format!(
                "out-of-repo path dependency `{}` dependency `{alias}` at `{path}` cannot be audited read-only: {error}",
                dir.display()
            )
        })?;
        if !dependency_dir.is_dir() {
            return Err(format!(
                "out-of-repo path dependency `{}` dependency `{alias}` at `{path}` is not a directory",
                dir.display()
            ));
        }
        if !seen.insert(dependency_dir.clone()) {
            continue;
        }
        let dependency_manifest = read_external_manifest(&dependency_dir)?;
        let package_name = toml_lite::lookup(&dependency_manifest, &["package", "name"])
            .and_then(TomlValue::as_str)
            .map(str::to_string)
            .or_else(|| {
                value
                    .as_table()
                    .and_then(|entry| entry.get_str("package"))
                    .map(str::to_string)
            })
            .unwrap_or_else(|| alias.clone());
        dependencies.push(ExternalPathDependency {
            package_name,
            dir: dependency_dir,
        });
    }
    Ok(dependencies)
}

fn dependency_package_key(alias: &str, value: &TomlValue, workspace_dependencies: Option<&TomlTable>) -> String {
    if let Some(table) = value.as_table() {
        if let Some(package) = table.get_str("package") {
            return package.to_string();
        }
        if table.get_bool("workspace") == Some(true)
            && let Some(entry) = workspace_dependencies
                .and_then(|workspace| workspace.get(alias))
                .and_then(TomlValue::as_table)
            && let Some(package) = entry.get_str("package")
        {
            return package.to_string();
        }
    }
    alias.to_string()
}

/// Returns `(alias, package)` keys normalized for Cargo metadata for every dev-only dependency.
/// Matching both components keeps a renamed dev-dependency alias from shadowing a normal
/// dependency whose package name happens to equal that alias (and vice versa).
pub(super) fn manifest_dev_only_dependency_pairs(root: &Path, crate_rel: &str) -> HashSet<(String, String)> {
    let Ok(Some(table)) = read_manifest(root, crate_rel) else {
        return HashSet::new();
    };
    let root_table = read_manifest(root, "").ok().flatten();
    let workspace_dependencies = root_table
        .as_ref()
        .and_then(|manifest| manifest.get_table("workspace"))
        .and_then(|workspace| workspace.get_table("dependencies"));
    let mut normal = HashSet::new();
    let mut dev = HashSet::new();
    for (alias, value, is_dev) in dependency_entries(&table) {
        let alias_key = alias.replace('-', "_");
        let package_key = dependency_package_key(&alias, value, workspace_dependencies).replace('-', "_");
        if is_dev {
            dev.insert((alias_key, package_key));
        } else {
            normal.insert(alias_key);
        }
    }
    dev.retain(|(alias, _)| !normal.contains(alias));
    dev
}

#[cfg(test)]
pub(super) fn manifest_path_dependencies(root: &Path, crate_rel: &str) -> Vec<(String, String, String)> {
    manifest_path_dependencies_checked(root, crate_rel).unwrap_or_default()
}

#[cfg(test)]
pub(super) fn manifest_dev_only_dependencies(root: &Path, crate_rel: &str) -> HashSet<String> {
    manifest_dev_only_dependency_pairs(root, crate_rel)
        .into_iter()
        .map(|(alias, _)| alias)
        .collect()
}

fn manifest_proc_macro(root: &Path, crate_rel: &str) -> Result<bool, String> {
    let Some(table) = read_manifest(root, crate_rel)? else {
        return Ok(false);
    };
    Ok(toml_lite::lookup(&table, &["lib", "proc-macro"])
        .and_then(TomlValue::as_bool)
        .unwrap_or(false))
}

fn manifest_lib_root_checked(root: &Path, crate_rel: &str) -> Result<Option<String>, String> {
    let Some(table) = read_manifest(root, crate_rel)? else {
        return Ok(None);
    };
    if let Some(lib_value) = table.get("lib") {
        let Some(lib_table) = lib_value.as_table() else {
            return Err(format!("{crate_rel}: [lib] must be a table"));
        };
        if lib_table.get("path").is_some() {
            let Some(path) = lib_table.get_str("path") else {
                return Err(format!("{crate_rel}: lib.path must be a string"));
            };
            let joined = if crate_rel.is_empty() {
                path.to_string()
            } else {
                format!("{crate_rel}/{path}")
            };
            let Some(normalized) = normalize_components(Path::new(&joined)) else {
                return Err(format!("{crate_rel}: lib path `{path}` escapes the repository"));
            };
            if !root.join(&normalized).is_file() {
                return Err(format!("{crate_rel}: declared lib path `{path}` does not exist"));
            }
            return Ok(Some(normalized));
        }
    }
    let default = if crate_rel.is_empty() {
        "src/lib.rs".to_string()
    } else {
        format!("{crate_rel}/src/lib.rs")
    };
    Ok(root.join(&default).is_file().then_some(default))
}

/// Builds a package record for an excluded path dependency; custom lib targets that cannot be
/// resolved fail closed.
pub(super) fn dependency_package_source(
    root: &Path,
    crate_rel: &str,
    name: &str,
) -> Result<Option<(PackageInfo, String)>, String> {
    let Some(lib_root) = manifest_lib_root_checked(root, crate_rel)? else {
        return Ok(None);
    };
    let proc_macro = manifest_proc_macro(root, crate_rel)?;
    let name = manifest_package_name(root, crate_rel).unwrap_or_else(|| name.to_string());
    let crate_type = if proc_macro { "proc-macro" } else { "lib" };
    let mut kinds = vec!["lib".to_string()];
    if proc_macro {
        kinds.push("proc-macro".to_string());
    }
    let package = PackageInfo {
        crate_rel: crate_rel.to_string(),
        name: name.clone(),
        version: "0.0.0".to_string(),
        edition: "2021".to_string(),
        features: Vec::new(),
        default_features: Vec::new(),
        targets: vec![TargetInfo {
            src_rel: lib_root.clone(),
            crate_type: crate_type.to_string(),
            test_target: false,
            example_target: false,
            name: name.replace('-', "_"),
            kinds,
            required_features: Vec::new(),
        }],
        dependency_roots: Vec::new(),
    };
    Ok(Some((package, lib_root)))
}

/// Discovers non-workspace path dependencies reachable from the given packages.
pub(super) fn discover_path_dependencies(root: &Path, packages: &[PackageInfo]) -> Result<Vec<PackageInfo>, String> {
    let mut discovered = Vec::new();
    let mut seen: HashSet<String> = packages.iter().map(|package| package.crate_rel.clone()).collect();
    let mut queue: Vec<String> = packages.iter().map(|package| package.crate_rel.clone()).collect();
    while let Some(crate_rel) = queue.pop() {
        for (_alias, dependency_rel, dependency_name) in manifest_path_dependencies_with_policy(root, &crate_rel, false)? {
            if !seen.insert(dependency_rel.clone()) {
                continue;
            }
            match dependency_package_source(root, &dependency_rel, &dependency_name)? {
                Some((package, _lib_root)) => {
                    queue.push(package.crate_rel.clone());
                    discovered.push(package);
                }
                None => queue.push(dependency_rel),
            }
        }
    }
    Ok(discovered)
}

pub(super) fn package_lib_root(package: &PackageInfo) -> Option<String> {
    package
        .targets
        .iter()
        .find(|target| !target.test_target && matches!(target.crate_type.as_str(), "lib" | "proc-macro"))
        .map(|target| target.src_rel.clone())
}

pub(super) fn inner_attributes_dead(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    let mut gate = GateState::Normal;
    while index + 2 < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#')
            && matches!(&tokens[index + 1], TokenTree::Punct(punct) if punct.as_char() == '!')
            && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
            && group.delimiter() == Delimiter::Bracket
        {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            gate = combine_gate_states(gate, attribute_gate_state(&inner, GateMode::ProbePolarity { test_build: false }));
            index += 3;
            continue;
        }
        break;
    }
    gate == GateState::Dead
}

fn enumerate_crate_sources(root: &Path, crate_rel: &str) -> Vec<String> {
    fn walk(root: &Path, dir_rel: &str, out: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(root.join(dir_rel)) else {
            return;
        };
        let mut items: Vec<_> = entries.filter_map(Result::ok).collect();
        items.sort_by_key(|entry| entry.file_name());
        for entry in items {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "target" || name.starts_with('.') {
                continue;
            }
            let relative = if dir_rel.is_empty() {
                name.clone()
            } else {
                format!("{dir_rel}/{name}")
            };
            if file_type.is_dir() {
                walk(root, &relative, out);
            } else if file_type.is_file() && name.ends_with(".rs") {
                out.push(relative);
            }
        }
    }
    let mut out = Vec::new();
    if !crate_rel.is_empty() {
        walk(root, crate_rel, &mut out);
    }
    out.sort();
    out
}

pub(super) fn active_package_sources(
    root: &Path,
    package: &PackageInfo,
    lib_root: &str,
    sources: &[String],
) -> Result<Vec<(String, String)>, String> {
    let prefix = format!("{}/", package.crate_rel);
    let mut available: HashSet<String> = sources
        .iter()
        .filter(|relative| relative.starts_with(&prefix) && !is_excluded_source(relative))
        .cloned()
        .collect();
    for relative in enumerate_crate_sources(root, &package.crate_rel) {
        if !is_excluded_source(&relative) {
            available.insert(relative);
        }
    }
    let mut pending = vec![lib_root.to_string()];
    let mut module_dirs: HashMap<String, String> = HashMap::new();
    module_dirs.insert(
        lib_root.to_string(),
        lib_root.rsplit_once('/').map_or("", |(parent, _)| parent).to_string(),
    );
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    let empty_names = HashMap::new();
    let empty_defs = HashMap::new();
    while let Some(relative) = pending.pop() {
        if !seen.insert(relative.clone()) {
            continue;
        }
        let Ok(source) = fs::read_to_string(root.join(&relative)) else {
            continue;
        };
        if let Ok(tokens) = tokenize(&source)
            && inner_attributes_dead(&tokens)
        {
            continue;
        }
        let module_dir = module_dirs
            .get(&relative)
            .cloned()
            .unwrap_or_else(|| relative.strip_suffix(".rs").unwrap_or(&relative).to_string());
        let mut edges = Vec::new();
        let includes = collect_file_includes_scan(
            &source,
            &relative,
            Some(&module_dir),
            false,
            GateMode::ProbePolarity { test_build: false },
            None,
            Some(&empty_names),
            Some(&empty_defs),
            HashMap::new(),
            HashMap::new(),
            Some(root),
            &mut edges,
        )?;
        for target in includes.code.iter().map(|(target, _)| target) {
            if available.contains(target.as_str()) {
                let target_dir = target.rsplit_once('/').map_or("", |(parent, _)| parent).to_string();
                module_dirs.entry(target.clone()).or_insert(target_dir);
                pending.push(target.clone());
            }
        }
        for edge in edges {
            for candidate in edge.candidates {
                if available.contains(candidate.as_str()) {
                    let child_dir = if edge.path_mounted {
                        candidate.rsplit_once('/').map_or("", |(parent, _)| parent).to_string()
                    } else if let Some(prefix) = candidate.strip_suffix("/mod.rs") {
                        prefix.to_string()
                    } else {
                        candidate.strip_suffix(".rs").unwrap_or(&candidate).to_string()
                    };
                    module_dirs.entry(candidate.clone()).or_insert(child_dir);
                    pending.push(candidate);
                }
            }
        }
        files.push((relative, source));
    }
    Ok(files)
}
