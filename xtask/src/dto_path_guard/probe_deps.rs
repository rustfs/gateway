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
//! transitive `pub use` re-exports (builtin and arbitrary macros, inline and out-of-line modules,
//! globs, aliases, `self`/`crate`/`super`, `std`/`core`) under the consumer-selected dependency
//! feature set and conservative host target cfg, mapping dependency roots to those facts per
//! consumer package, and caching the catalog for probe rewriting. NOT responsible for: rewriting
//! source, evaluating probe cfg worlds, or running rustc. Upstream: package metadata, tracked
//! source paths, and `build.rs` facts. Downstream: `guard_probes.rs` and `probe.rs`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use super::build_facts;
use super::include_aliases::{GateMode, INCLUDE_MACROS};
use super::macro_exports::collect_macro_export_names_with_context;
use super::module_scope::{SourceIndex, normalize_package, reachable_module_files_indexed};
use super::package_scan::{PackageInfo, dependency_feature_set, package_extras};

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

type FeatureMemo = HashMap<(String, Vec<String>), DependencyFacts>;

fn package_lib_src(package: &PackageInfo) -> Option<&str> {
    package
        .targets
        .iter()
        .find(|target| !target.test_target && target.crate_type == "lib")
        .map(|target| target.src_rel.as_str())
}

fn facts_for_features(
    root: &Path,
    package: &PackageInfo,
    lib_src: &str,
    source_paths: &[String],
    features: &HashSet<String>,
    memo: &mut FeatureMemo,
) -> DependencyFacts {
    let mut key_features: Vec<String> = features.iter().cloned().collect();
    key_features.sort();
    let key = (package.crate_rel.clone(), key_features);
    if let Some(cached) = memo.get(&key) {
        return cached.clone();
    }
    let facts = collect_package_dependency_facts(root, package, lib_src, source_paths, features);
    memo.insert(key, facts.clone());
    facts
}

fn default_facts(root: &Path, package: &PackageInfo, source_paths: &[String], memo: &mut FeatureMemo) -> DependencyFacts {
    let Some(lib_src) = package_lib_src(package) else {
        return DependencyFacts::default();
    };
    let features: HashSet<String> = package.default_features.iter().cloned().collect();
    facts_for_features(root, package, lib_src, source_paths, &features, memo)
}

impl DependencyCatalog {
    pub(super) fn build(root: &Path, packages: &[PackageInfo], source_paths: &[String]) -> Self {
        let mut memo: FeatureMemo = HashMap::new();
        let mut by_name = HashMap::new();
        for package in packages {
            if package_lib_src(package).is_none() {
                continue;
            }
            let facts = default_facts(root, package, source_paths, &mut memo);
            let lib = package
                .targets
                .iter()
                .find(|target| !target.test_target && target.crate_type == "lib");
            let mut idents = vec![normalize_package(&package.name)];
            if let Some(lib) = lib {
                idents.push(normalize_package(&lib.name));
            }
            idents.sort();
            idents.dedup();
            for ident in idents {
                by_name.entry(ident).or_insert_with(|| facts.clone());
            }
        }
        let mut by_crate_root = HashMap::new();
        for package in packages {
            let extras = package_extras(root, &package.crate_rel);
            if extras.dependencies.is_empty() {
                for (root_key, dependency) in &package.dependency_roots {
                    let dependency_key = normalize_package(dependency);
                    let facts = packages
                        .iter()
                        .find(|candidate| candidate.name == *dependency)
                        .map(|candidate| default_facts(root, candidate, source_paths, &mut memo))
                        .unwrap_or_default();
                    let root_key = normalize_package(root_key);
                    by_crate_root.insert((package.crate_rel.clone(), root_key), facts.clone());
                    by_crate_root
                        .entry((package.crate_rel.clone(), dependency_key))
                        .or_insert(facts);
                }
                continue;
            }
            for spec in &extras.dependencies {
                let dependency_key = normalize_package(&spec.name);
                let root_key = normalize_package(&spec.root);
                let facts = packages
                    .iter()
                    .find(|candidate| candidate.name == spec.name && candidate.crate_rel != package.crate_rel)
                    .and_then(|candidate| {
                        let lib_src = package_lib_src(candidate)?;
                        let dep_extras = package_extras(root, &candidate.crate_rel);
                        let features: HashSet<String> =
                            dependency_feature_set(candidate, &dep_extras, spec).into_iter().collect();
                        Some(facts_for_features(root, candidate, lib_src, source_paths, &features, &mut memo))
                    })
                    .unwrap_or_default();
                by_crate_root.insert((package.crate_rel.clone(), root_key), facts.clone());
                by_crate_root
                    .entry((package.crate_rel.clone(), dependency_key))
                    .or_insert(facts);
            }
            for (root_key, dependency) in &package.dependency_roots {
                let root_key = normalize_package(root_key);
                if by_crate_root.contains_key(&(package.crate_rel.clone(), root_key.clone())) {
                    continue;
                }
                let facts = packages
                    .iter()
                    .find(|candidate| candidate.name == *dependency)
                    .map(|candidate| default_facts(root, candidate, source_paths, &mut memo))
                    .unwrap_or_default();
                by_crate_root.insert((package.crate_rel.clone(), root_key), facts);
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
    features: &HashSet<String>,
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
    let index = SourceIndex::from_pairs(&files);
    let reachable = reachable_module_files_indexed(&index, lib_src, false, Some(features), None);
    let mode = GateMode::ProbePolarity { test_build: false };
    let mut all_names = HashSet::new();
    for relative in &reachable {
        if let Some(tokens) = index.tokens(relative) {
            collect_macro_export_names_with_context(&tokens, &mut all_names, mode, Some(features), None);
        }
    }
    let fixed_cfgs = build_facts::package_cfgs(root, &package.crate_rel);
    let reexports = super::dep_reexports::collect_reexports(lib_src, &files, features, &fixed_cfgs, &all_names);
    let shadow_macros: BTreeSet<String> = all_names
        .iter()
        .filter(|name| INCLUDE_MACROS.contains(&name.as_str()))
        .cloned()
        .collect();
    let mut exported_names: BTreeSet<String> = all_names.into_iter().collect();
    for name in reexports.exported_names {
        exported_names.insert(name);
    }
    for name in reexports.builtin_reexports.keys() {
        exported_names.insert(name.clone());
    }
    DependencyFacts {
        shadow_macros,
        builtin_reexports: reexports.builtin_reexports,
        exported_names,
    }
}
