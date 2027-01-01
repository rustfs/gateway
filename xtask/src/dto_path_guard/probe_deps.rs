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

//! Dependency macro-export facts for the DTO path guard's probes.
//!
//! Responsible for: collecting each workspace library's cfg-filtered `#[macro_export]` names and
//! root `pub use` re-exports of `std`/`core` include macros under the dependency's default
//! features and conservative host target cfg, mapping dependency roots to those facts per consumer
//! package, and caching the catalog for probe rewriting. NOT responsible for: rewriting source,
//! evaluating probe cfg worlds, or running rustc. Upstream: package metadata, tracked source
//! paths, and `build.rs` facts. Downstream: `guard_probes.rs` and `probe.rs`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use proc_macro2::TokenTree;

use super::alias_paths::{std_glob_include_macros, trusted_std_include_path};
use super::build_facts;
use super::include_aliases::{GateMode, INCLUDE_MACROS};
use super::macro_exports::collect_macro_export_names_with_context;
use super::module_scope::{SourceIndex, normalize_package, reachable_module_files_indexed};
use super::package_scan::PackageInfo;
use super::probe_gates::{CfgWorld, item_attributes};
use super::token_util::{macro_rules_body_at, parse_use_entries_loose_self, preceding_attributes, use_clause_at};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct DependencyFacts {
    pub(super) shadow_macros: BTreeSet<String>,
    pub(super) builtin_reexports: BTreeMap<String, String>,
    pub(super) exported_names: BTreeSet<String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct DependencyCatalog {
    by_crate_root: HashMap<(String, String), DependencyFacts>,
    by_name: HashMap<String, DependencyFacts>,
}

impl DependencyCatalog {
    pub(super) fn build(root: &Path, packages: &[PackageInfo], source_paths: &[String]) -> Self {
        let mut facts_by_ident: HashMap<String, DependencyFacts> = HashMap::new();
        let mut by_name = HashMap::new();
        for package in packages {
            let Some(lib) = package
                .targets
                .iter()
                .find(|target| !target.test_target && target.crate_type == "lib")
            else {
                continue;
            };
            let facts = collect_package_dependency_facts(root, package, &lib.src_rel, source_paths);
            let mut idents = vec![normalize_package(&package.name), normalize_package(&lib.name)];
            idents.sort();
            idents.dedup();
            for ident in idents {
                facts_by_ident.entry(ident.clone()).or_insert_with(|| facts.clone());
                by_name.entry(ident).or_insert_with(|| facts.clone());
            }
        }
        let mut by_crate_root = HashMap::new();
        for package in packages {
            for (root, dependency) in &package.dependency_roots {
                let dependency_key = normalize_package(dependency);
                let facts = facts_by_ident.get(&dependency_key).cloned().unwrap_or_default();
                let root_key = normalize_package(root);
                by_crate_root.insert((package.crate_rel.clone(), root_key), facts.clone());
                by_crate_root
                    .entry((package.crate_rel.clone(), dependency_key))
                    .or_insert(facts);
            }
        }
        Self { by_crate_root, by_name }
    }

    pub(super) fn facts_for(&self, crate_rel: &str, key: &str) -> Option<&DependencyFacts> {
        let normalized = normalize_package(key);
        self.by_crate_root
            .get(&(crate_rel.to_string(), normalized.clone()))
            .or_else(|| self.by_name.get(&normalized))
    }

    pub(super) fn dependency_exports(&self, package: &PackageInfo) -> HashMap<String, Vec<String>> {
        let mut exports = HashMap::new();
        for (root, dependency) in &package.dependency_roots {
            let root_key = normalize_package(root);
            let dependency_key = normalize_package(dependency);
            let names: Vec<String> = self
                .facts_for(&package.crate_rel, &root_key)
                .or_else(|| self.facts_for(&package.crate_rel, &dependency_key))
                .map(|facts| facts.shadow_macros.iter().cloned().collect())
                .unwrap_or_default();
            exports.insert(root_key, names.clone());
            exports.insert(dependency_key, names);
        }
        exports
    }
}

fn catalogs() -> &'static Mutex<HashMap<PathBuf, Arc<DependencyCatalog>>> {
    static CATALOGS: OnceLock<Mutex<HashMap<PathBuf, Arc<DependencyCatalog>>>> = OnceLock::new();
    CATALOGS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn catalog_key(root: &Path) -> PathBuf {
    fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
}

pub(super) fn install(root: &Path, catalog: DependencyCatalog) {
    if let Ok(mut entries) = catalogs().lock() {
        entries.insert(catalog_key(root), Arc::new(catalog));
    }
}

pub(super) fn lookup(root: &Path) -> Option<Arc<DependencyCatalog>> {
    catalogs()
        .lock()
        .ok()
        .and_then(|entries| entries.get(&catalog_key(root)).cloned())
}

fn collect_package_dependency_facts(
    root: &Path,
    package: &PackageInfo,
    lib_src: &str,
    source_paths: &[String],
) -> DependencyFacts {
    let prefix = format!("{}/", package.crate_rel);
    let mut files = Vec::new();
    for relative in source_paths {
        if !relative.starts_with(&prefix) || !relative.ends_with(".rs") {
            continue;
        }
        if let Ok(source) = fs::read_to_string(root.join(relative)) {
            files.push((relative.clone(), source));
        }
    }
    if files.is_empty() {
        return DependencyFacts::default();
    }
    let features: HashSet<String> = package.default_features.iter().cloned().collect();
    let index = SourceIndex::from_pairs(&files);
    let reachable = reachable_module_files_indexed(&index, lib_src, false, Some(&features), None);
    let mode = GateMode::ProbePolarity { test_build: false };
    let mut all_names = HashSet::new();
    for relative in &reachable {
        if let Some(tokens) = index.tokens(relative) {
            collect_macro_export_names_with_context(&tokens, &mut all_names, mode, Some(&features), None);
        }
    }
    let mut builtin_reexports = BTreeMap::new();
    if let Some(tokens) = index.tokens(lib_src) {
        let fixed_cfgs = build_facts::package_cfgs(root, &package.crate_rel);
        let world = CfgWorld::for_dependency(&package.default_features, &fixed_cfgs);
        collect_root_builtin_reexports(&tokens, &world, &mut builtin_reexports);
    }
    let shadow_macros: BTreeSet<String> = all_names
        .iter()
        .filter(|name| INCLUDE_MACROS.contains(&name.as_str()))
        .cloned()
        .collect();
    let mut exported_names: BTreeSet<String> = all_names.into_iter().collect();
    for name in builtin_reexports.keys() {
        exported_names.insert(name.clone());
    }
    DependencyFacts {
        shadow_macros,
        builtin_reexports,
        exported_names,
    }
}

fn collect_root_builtin_reexports(tokens: &[TokenTree], world: &CfgWorld<'_>, out: &mut BTreeMap<String, String>) {
    collect_builtin_reexports_prefixed(tokens, world, "", out);
}

fn collect_builtin_reexports_prefixed(
    tokens: &[TokenTree],
    world: &CfgWorld<'_>,
    prefix: &str,
    out: &mut BTreeMap<String, String>,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if macro_rules_body_at(tokens, index).is_some() {
            index += 4;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident == "pub"
        {
            let next_is_use = matches!(tokens.get(index + 1), Some(TokenTree::Ident(next)) if next == "use");
            let module_name = if matches!(tokens.get(index + 1), Some(TokenTree::Ident(next)) if next == "mod") {
                match (tokens.get(index + 2), tokens.get(index + 3)) {
                    (Some(TokenTree::Ident(name)), Some(TokenTree::Group(group)))
                        if group.delimiter() == proc_macro2::Delimiter::Brace =>
                    {
                        Some((super::cfg_scan::ident_name(name), group))
                    }
                    _ => None,
                }
            } else {
                None
            };
            if next_is_use || module_name.is_some() {
                let attributes: Vec<Vec<TokenTree>> = preceding_attributes(tokens, index, false)
                    .into_iter()
                    .map(|group| group.stream().into_iter().collect())
                    .collect();
                let gate = item_attributes(&attributes, world);
                if next_is_use {
                    if let Some((clause, next_index)) = use_clause_at(tokens, index + 1) {
                        if gate.active {
                            let mut entries = Vec::new();
                            let mut globs = Vec::new();
                            let mut cursor = 0usize;
                            parse_use_entries_loose_self(&clause, &mut cursor, &[], &mut entries, &mut globs);
                            for (path, binding) in entries {
                                if let Some(kind) = trusted_std_include_path(&path) {
                                    let key = if prefix.is_empty() {
                                        binding
                                    } else {
                                        format!("{prefix}::{binding}")
                                    };
                                    out.insert(key, kind);
                                }
                            }
                            for glob in globs {
                                if let Some(names) = std_glob_include_macros(&glob) {
                                    for name in names {
                                        let key = if prefix.is_empty() {
                                            (*name).to_string()
                                        } else {
                                            format!("{prefix}::{name}")
                                        };
                                        out.insert(key.clone(), (*name).to_string());
                                    }
                                }
                            }
                        }
                        index = next_index;
                        continue;
                    }
                } else if let Some((module_name, group)) = module_name {
                    if gate.active {
                        let body: Vec<TokenTree> = group.stream().into_iter().collect();
                        let child_prefix = if prefix.is_empty() {
                            module_name
                        } else {
                            format!("{prefix}::{module_name}")
                        };
                        collect_builtin_reexports_prefixed(&body, world, &child_prefix, out);
                    }
                    index += 4;
                    continue;
                }
            }
        }
        index += 1;
    }
}
