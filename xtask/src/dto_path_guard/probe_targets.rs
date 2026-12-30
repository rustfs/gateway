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

//! Probe-side include and path target collection for the DTO path guard.
//!
//! Responsible for: walking reachable source files from a probe's dependency list, collecting
//! code-include targets for cfg-widened probes, and gathering path-attribute targets. NOT
//! responsible for: running rustc probes, classifying targets, or static include allowlists.
//! Upstream: tracked source text and dependency paths. Downstream: `build_includes.rs` and
//! `dto_path_guard.rs`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use super::build_includes::collect_file_includes_with_env;
use super::include_aliases::GateMode as IncludeGateMode;
use super::include_aliases::collect_macro_export_names;
use super::module_scope::macro_export_scope;
use super::module_scope::module_alias_environments;
use super::path_targets::{collect_path_attribute_targets_with_bases, compute_include_bases};
use super::paths::normalize_dependency_path;
use super::rust_source::{is_rust_source, tokenize};

pub(super) fn collect_probe_include_targets(
    root: &Path,
    root_canon: &Path,
    mirror: &Path,
    source_rel: &str,
    dependencies: &[String],
    test_cfg: bool,
) -> Result<BTreeSet<String>, String> {
    let mut targets = BTreeSet::new();
    let mut pending = vec![source_rel.to_string()];
    for dependency in dependencies {
        if let Ok(relative) = normalize_dependency_path(dependency, mirror, root_canon)
            && root.join(&relative).is_file()
        {
            pending.push(relative);
        }
    }
    let initial = pending.clone();
    let mut source_files: HashMap<String, String> = HashMap::new();
    for relative in &pending {
        let Ok(source) = fs::read_to_string(root.join(relative)) else {
            continue;
        };
        if relative.ends_with(".rs") || is_rust_source(&source) {
            source_files.insert(relative.clone(), source);
        }
    }
    let env_files: Vec<(String, String)> = source_files
        .iter()
        .map(|(relative, source)| (relative.clone(), source.clone()))
        .collect();
    let alias_envs = module_alias_environments(&env_files);
    let mut macro_exports_by_scope: HashMap<Option<String>, HashSet<String>> = HashMap::new();
    for (relative, source) in &source_files {
        if let Ok(tokens) = tokenize(source) {
            collect_macro_export_names(
                &tokens,
                macro_exports_by_scope.entry(macro_export_scope(relative)).or_default(),
                IncludeGateMode::ProbePolarity { test_build: test_cfg },
            );
        }
    }
    let empty_exports = HashSet::new();
    let empty_aliases = HashMap::new();
    let mut reachable = HashSet::new();
    let mut scan = pending;
    while let Some(relative) = scan.pop() {
        if !reachable.insert(relative.clone()) {
            continue;
        }
        let Some(source) = source_files.get(&relative) else {
            continue;
        };
        let exports = macro_exports_by_scope
            .get(&macro_export_scope(&relative))
            .unwrap_or(&empty_exports);
        let aliases = alias_envs.get(&relative).unwrap_or(&empty_aliases);
        for target in collect_code_include_targets_inner(
            source,
            &relative,
            exports,
            aliases,
            IncludeGateMode::ProbePolarity { test_build: test_cfg },
        )? {
            if !reachable.contains(&target) {
                scan.push(target);
            }
        }
    }
    let mut scanned = HashSet::new();
    let mut pending = initial;
    while let Some(relative) = pending.pop() {
        if !scanned.insert(relative.clone()) {
            continue;
        }
        let Some(source) = source_files.get(&relative) else {
            continue;
        };
        let exports = macro_exports_by_scope
            .get(&macro_export_scope(&relative))
            .unwrap_or(&empty_exports);
        let aliases = alias_envs.get(&relative).unwrap_or(&empty_aliases);
        for target in collect_code_include_targets_inner(
            source,
            &relative,
            exports,
            aliases,
            IncludeGateMode::ProbePolarity { test_build: test_cfg },
        )? {
            if targets.insert(target.clone()) {
                pending.push(target);
            }
        }
    }
    Ok(targets)
}

#[cfg(test)]
pub(super) fn collect_code_include_targets(source: &str, source_rel: &str) -> Result<Vec<String>, String> {
    let mut macro_exports = HashSet::new();
    if let Ok(tokens) = tokenize(source) {
        collect_macro_export_names(&tokens, &mut macro_exports, IncludeGateMode::ProbeWidened);
    }
    collect_code_include_targets_inner(source, source_rel, &macro_exports, &HashMap::new(), IncludeGateMode::ProbeWidened)
}

pub(super) fn collect_code_include_targets_with_env(
    source: &str,
    source_rel: &str,
    macro_exports: &HashSet<String>,
    inherited_aliases: &HashMap<String, String>,
) -> Result<Vec<String>, String> {
    collect_code_include_targets_inner(source, source_rel, macro_exports, inherited_aliases, IncludeGateMode::ProbeWidened)
}

fn collect_code_include_targets_inner(
    source: &str,
    source_rel: &str,
    macro_exports: &HashSet<String>,
    inherited_aliases: &HashMap<String, String>,
    mode: IncludeGateMode<'_>,
) -> Result<Vec<String>, String> {
    let mut includes = collect_file_includes_with_env(source, source_rel, false, mode, macro_exports, inherited_aliases)?;
    let mut targets: Vec<String> = includes.code.drain(..).map(|(target, _)| target).collect();
    targets.sort();
    targets.dedup();
    Ok(targets)
}

pub(super) fn collect_probe_path_targets(
    root: &Path,
    root_canon: &Path,
    mirror: &Path,
    source_rel: &str,
    dependencies: &[String],
) -> Result<BTreeSet<String>, String> {
    let mut targets = BTreeSet::new();
    let mut pending = vec![source_rel.to_string()];
    for dependency in dependencies {
        if let Ok(relative) = normalize_dependency_path(dependency, mirror, root_canon) {
            pending.push(relative);
        }
    }
    let mut scanned = HashSet::new();
    let mut files = Vec::new();
    while let Some(relative) = pending.pop() {
        if !scanned.insert(relative.clone()) {
            continue;
        }
        if let Ok(source) = fs::read_to_string(root.join(&relative))
            && (relative.ends_with(".rs") || is_rust_source(&source))
        {
            files.push((relative, source));
        }
    }
    let bases = compute_include_bases(root, root_canon, &files)?;
    for (relative, source) in &files {
        let file_bases = bases.get(relative).cloned().unwrap_or_default();
        for target in collect_path_attribute_targets_with_bases(source, relative, &file_bases)? {
            targets.insert(target);
        }
    }
    Ok(targets)
}
