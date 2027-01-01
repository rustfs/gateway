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

//! Static include and path-attribute target collection for the DTO boundary audits.
//!
//! Responsible for: evaluating include!/include_str!/include_bytes! targets behind cfg gates,
//! splitting normal and test-build polarity passes, computing module-reachability per polarity,
//! and mapping include targets to owning crates. NOT responsible for: Cargo dep-info auditing,
//! token scanning, or rustc probes. Upstream: tracked source files. Downstream: `build_includes.rs`
//! and `build_depinfo.rs`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use super::build_includes::{FileIncludes, collect_file_includes_scan};
use super::cfg_polarity::TargetCfg;
use super::include_aliases::{
    GateMode as IncludeGateMode, collect_macro_export_names, collect_macro_use_export_names, merge_alias_maps,
};
use super::macro_expand::MacroDef;
use super::module_scope::{
    SourceIndex, aggregate_macro_exports, collect_top_level_macro_defs, export_aliases_for, is_crate_root_file,
    macro_export_scope, merge_generated_owner, record_owner, source_contains_word,
};
use super::path_targets::{
    canonical_or_lexical, collect_explicit_path_targets_with_context, collect_path_attribute_targets_with_context,
    compute_include_bases, default_module_base,
};
use super::paths::{crate_dir_for, is_excluded_source, is_under};
use super::rust_source::{is_rust_source, tokenize};

pub(super) fn compute_mounted_files(
    files: &[(String, String)],
    include_bases: &super::path_targets::IncludeBases,
    root_file: impl Fn(&str) -> bool,
) -> HashSet<String> {
    let index = SourceIndex::from_pairs(files);
    let relatives: Vec<String> = files.iter().map(|(relative, _)| relative.clone()).collect();
    compute_mounted_files_indexed(&index, &relatives, include_bases, root_file)
}

pub(super) fn compute_mounted_files_indexed(
    index: &SourceIndex<'_>,
    relatives: &[String],
    include_bases: &super::path_targets::IncludeBases,
    root_file: impl Fn(&str) -> bool,
) -> HashSet<String> {
    let file_set: HashSet<&str> = relatives.iter().map(String::as_str).collect();
    let mut reachable: HashSet<String> = HashSet::new();
    let mut mounted = HashSet::new();
    let mut stack: Vec<String> = relatives.iter().filter(|relative| root_file(relative)).cloned().collect();
    while let Some(relative) = stack.pop() {
        if !reachable.insert(relative.clone()) {
            continue;
        }
        let Some(source) = index.source(&relative) else {
            continue;
        };
        let file_bases = include_bases.bases.get(&relative).cloned().unwrap_or_default();
        let root_or_included = root_file(&relative)
            || include_bases.included.contains(&relative)
            || include_bases.ambiguous.contains(&relative)
            || mounted.contains(&relative);
        let default_base = default_module_base(&relative, root_or_included);
        if let Ok(targets) = collect_explicit_path_targets_with_context(source, &relative, &file_bases, &default_base) {
            for target in targets {
                if file_set.contains(target.as_str()) {
                    mounted.insert(target.clone());
                    stack.push(target);
                }
            }
        }
        if let Some(tokens) = index.tokens(&relative) {
            let mut declared = HashSet::new();
            collect_declared_modules(&tokens, &default_base, &file_set, &mut declared);
            stack.extend(declared);
        }
        if let Some(children) = include_bases.includes.get(&relative) {
            stack.extend(children.iter().cloned());
        }
    }
    mounted
}

fn collect_declared_modules(
    tokens: &[proc_macro2::TokenTree],
    module_dir: &str,
    file_set: &HashSet<&str>,
    declared: &mut HashSet<String>,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let proc_macro2::TokenTree::Ident(keyword) = &tokens[index]
            && super::cfg_scan::ident_name(keyword) == "mod"
            && let Some(proc_macro2::TokenTree::Ident(name)) = tokens.get(index + 1)
        {
            let name = super::cfg_scan::ident_name(name);
            match tokens.get(index + 2) {
                Some(proc_macro2::TokenTree::Punct(punct)) if punct.as_char() == ';' => {
                    for candidate in [format!("{module_dir}/{name}.rs"), format!("{module_dir}/{name}/mod.rs")] {
                        if let Some(normalized) = super::paths::normalize_components(Path::new(&candidate))
                            && file_set.contains(normalized.as_str())
                        {
                            declared.insert(normalized);
                        }
                    }
                    index += 3;
                    continue;
                }
                Some(proc_macro2::TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Brace => {
                    let child_dir = format!("{module_dir}/{name}");
                    let inner: Vec<proc_macro2::TokenTree> = group.stream().into_iter().collect();
                    collect_declared_modules(&inner, &child_dir, file_set, declared);
                    index += 3;
                    continue;
                }
                _ => {}
            }
        }
        if let proc_macro2::TokenTree::Group(group) = &tokens[index] {
            let inner: Vec<proc_macro2::TokenTree> = group.stream().into_iter().collect();
            collect_declared_modules(&inner, module_dir, file_set, declared);
        }
        index += 1;
    }
}

fn declared_module_files(files: &[(String, String)]) -> HashSet<String> {
    let file_set: HashSet<&str> = files.iter().map(|(relative, _)| relative.as_str()).collect();
    let mut declared = HashSet::new();
    for (relative, source) in files {
        if !source.contains("mod") {
            continue;
        }
        let Ok(tokens) = tokenize(source) else {
            continue;
        };
        let module_dir = super::module_scope::file_module_dir(relative);
        collect_declared_modules(&tokens, &module_dir, &file_set, &mut declared);
    }
    declared
}

#[derive(Default)]
pub(super) struct IncludeOwners {
    crates: HashMap<String, bool>,
}

impl IncludeOwners {
    pub(super) fn allows(&self, crate_rel: &str, test_unit: bool) -> bool {
        self.crates.get(crate_rel).is_some_and(|has_normal| *has_normal || test_unit)
            || self.crates.get("*").is_some_and(|has_normal| *has_normal || test_unit)
    }

    pub(super) fn merge(&mut self, crate_rel: &str, normal: bool) {
        let has_normal = self.crates.entry(crate_rel.to_string()).or_insert(false);
        *has_normal |= normal;
    }
}

#[derive(Default)]
pub(super) struct IncludeTargets {
    pub(super) data: HashMap<String, IncludeOwners>,
    pub(super) code: HashMap<String, IncludeOwners>,
    pub(super) blocked_code_targets: HashSet<String>,
}

pub(super) fn is_include_target(
    targets: &HashMap<String, IncludeOwners>,
    lexical: &str,
    actual_rel: &str,
    crate_rel: &str,
    test_unit: bool,
) -> bool {
    [lexical, actual_rel]
        .iter()
        .any(|target| targets.get(*target).is_some_and(|owners| owners.allows(crate_rel, test_unit)))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct TargetPolarity {
    pub(super) example_target: bool,
    pub(super) test_target: bool,
}

pub(super) type TargetMetadata = HashMap<String, TargetPolarity>;

static TARGET_METADATA_CACHE: OnceLock<Mutex<HashMap<PathBuf, TargetMetadata>>> = OnceLock::new();

fn target_metadata_for_root(root: &Path) -> TargetMetadata {
    let Ok(canonical) = fs::canonicalize(root) else {
        return TargetMetadata::new();
    };
    if !canonical.join("Cargo.toml").is_file() {
        return TargetMetadata::new();
    }
    let cache = TARGET_METADATA_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(metadata) = guard.get(&canonical)
    {
        return metadata.clone();
    }
    let mut metadata = TargetMetadata::new();
    if let Ok(packages) = super::package_scan::load_packages(&canonical) {
        for package in packages {
            for target in package.targets {
                metadata.entry(target.src_rel.clone()).or_insert(TargetPolarity {
                    example_target: target.example_target,
                    test_target: target.test_target,
                });
            }
        }
    }
    if let Ok(mut guard) = cache.lock() {
        guard.insert(canonical, metadata.clone());
    }
    metadata
}

#[cfg(test)]
pub(super) fn collect_include_targets<'a>(
    root: &Path,
    sources: impl Iterator<Item = &'a String>,
) -> Result<IncludeTargets, String> {
    collect_include_targets_for_target(root, sources, &TargetCfg::default())
}

pub(super) fn collect_include_targets_for_target<'a>(
    root: &Path,
    sources: impl Iterator<Item = &'a String>,
    target: &TargetCfg,
) -> Result<IncludeTargets, String> {
    let metadata = target_metadata_for_root(root);
    collect_include_targets_for_target_with_metadata(root, sources, target, &metadata)
}

pub(super) fn collect_include_targets_for_target_with_metadata<'a>(
    root: &Path,
    sources: impl Iterator<Item = &'a String>,
    target: &TargetCfg,
    metadata: &TargetMetadata,
) -> Result<IncludeTargets, String> {
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut files = Vec::new();
    for relative in sources {
        let Ok(source) = fs::read_to_string(root.join(relative)) else {
            continue;
        };
        if !relative.ends_with(".rs") && !is_rust_source(&source) {
            continue;
        }
        files.push((relative.clone(), source));
    }
    let include_bases = compute_include_bases(root, &root_canon, &files)?;
    let declared_modules = declared_module_files(&files);
    let metadata_known = !metadata.is_empty();
    let root_file = |relative: &str| {
        if metadata_known {
            metadata.contains_key(relative) && !declared_modules.contains(relative)
        } else {
            is_crate_root_file(relative) && !declared_modules.contains(relative)
        }
    };
    let mounted_files = compute_mounted_files(&files, &include_bases, |relative| root_file(relative));
    let mut blocked_code_targets = HashSet::new();
    for (relative, source) in &files {
        let file_bases = include_bases.bases.get(relative).cloned().unwrap_or_default();
        let root_or_included = root_file(relative)
            || include_bases.included.contains(relative)
            || include_bases.ambiguous.contains(relative)
            || mounted_files.contains(relative);
        let default_base = default_module_base(relative, root_or_included);
        for target in collect_path_attribute_targets_with_context(source, relative, &file_bases, &default_base)? {
            blocked_code_targets.insert(target);
        }
    }
    let mut macro_exports_by_file: [HashMap<String, HashSet<String>>; 2] = Default::default();
    let mut file_macro_names: [HashMap<String, Vec<String>>; 2] = Default::default();
    let mut file_macro_defs: [HashMap<String, HashMap<String, MacroDef>>; 2] = Default::default();
    for test_build in [false, true] {
        let pass = test_build as usize;
        for (relative, source) in &files {
            let scope = macro_export_scope(relative);
            let mode = IncludeGateMode::ActualPolarity {
                target,
                crate_rel: scope.as_deref(),
                test_build,
            };
            if source_contains_word(source, "macro_export")
                && let Ok(tokens) = tokenize(source)
            {
                let mut file_exports = HashSet::new();
                collect_macro_export_names(&tokens, &mut file_exports, mode);
                macro_exports_by_file[pass].insert(relative.clone(), file_exports);
            }
            if !source_contains_word(source, "macro_rules") {
                file_macro_names[pass].insert(relative.clone(), Vec::new());
                continue;
            }
            if let Ok(tokens) = tokenize(source) {
                let names = collect_macro_use_export_names(&tokens, mode);
                file_macro_names[pass].insert(relative.clone(), names);
                let mut defs = HashMap::new();
                collect_top_level_macro_defs(&tokens, mode, &mut defs);
                if !defs.is_empty() {
                    file_macro_defs[pass].insert(relative.clone(), defs);
                }
            } else {
                file_macro_names[pass].insert(relative.clone(), Vec::new());
            }
        }
    }
    let effective_macro_exports: [HashMap<String, HashSet<String>>; 2] = [
        aggregate_macro_exports(&files, &macro_exports_by_file[0]),
        aggregate_macro_exports(&files, &macro_exports_by_file[1]),
    ];
    let empty_envs = || {
        files
            .iter()
            .map(|(relative, _)| (relative.clone(), HashMap::new()))
            .collect::<HashMap<String, HashMap<String, String>>>()
    };
    let empty_defs = || {
        files
            .iter()
            .map(|(relative, _)| (relative.clone(), HashMap::new()))
            .collect::<HashMap<String, HashMap<String, MacroDef>>>()
    };
    let file_set: HashSet<&str> = files.iter().map(|(relative, _)| relative.as_str()).collect();
    let mut normal_roots = Vec::new();
    let mut test_roots = Vec::new();
    for (relative, _) in &files {
        if !relative.starts_with("crates/") {
            continue;
        }
        if let Some(polarity) = metadata.get(relative) {
            if polarity.example_target {
                normal_roots.push(relative.clone());
                test_roots.push(relative.clone());
            } else if polarity.test_target {
                test_roots.push(relative.clone());
            } else if root_file(relative) || relative.ends_with("/build.rs") || relative.contains("/src/bin/") {
                normal_roots.push(relative.clone());
                test_roots.push(relative.clone());
            }
            continue;
        }
        if metadata_known {
            continue;
        }
        if is_excluded_source(relative) {
            if relative.split('/').nth(2) == Some("examples") {
                normal_roots.push(relative.clone());
            }
            test_roots.push(relative.clone());
            continue;
        }
        if root_file(relative) || relative.ends_with("/build.rs") || relative.contains("/src/bin/") {
            normal_roots.push(relative.clone());
            test_roots.push(relative.clone());
        }
    }
    let mut normal_adjacency: HashMap<String, Vec<String>> = HashMap::new();
    let mut test_adjacency: HashMap<String, Vec<String>> = HashMap::new();
    let mut inherited_envs = [empty_envs(), empty_envs()];
    let mut inherited_defs = [empty_defs(), empty_defs()];
    let mut per_file: HashMap<String, FileIncludes> = HashMap::new();
    let mut per_file_passes: HashMap<(String, bool), FileIncludes> = HashMap::new();
    let mut dirty: HashSet<String> = files.iter().map(|(relative, _)| relative.clone()).collect();
    let mut normal_pass_scanned: HashSet<String> = HashSet::new();
    for _ in 0..=files.len().saturating_add(2) {
        if dirty.is_empty() {
            break;
        }
        let reachable_normal_now = reachable_files(&normal_roots, &normal_adjacency);
        let mut edges = Vec::new();
        for (relative, source) in &files {
            if !dirty.contains(relative) {
                continue;
            }
            let crate_rel = crate_dir_for(relative);
            let example_source = example_source_for(relative, metadata);
            let metadata_test_only = metadata
                .get(relative)
                .is_some_and(|polarity| polarity.test_target && !polarity.example_target);
            let test_only_pass = metadata_test_only
                || (is_excluded_source(relative) && !example_source && !reachable_normal_now.contains(relative));
            let passes: &[bool] = if test_only_pass { &[true] } else { &[false, true] };
            let mut combined = FileIncludes::default();
            for &test_build in passes {
                let pass = test_build as usize;
                let mode = IncludeGateMode::ActualPolarity {
                    target,
                    crate_rel: crate_rel.as_deref(),
                    test_build,
                };
                let mut initial_aliases = export_aliases_for(effective_macro_exports[pass].get(relative));
                if let Some(inherited) = inherited_envs[pass].get(relative) {
                    merge_alias_maps(&mut initial_aliases, inherited);
                }
                let mut file_edges = Vec::new();
                let initial_defs = inherited_defs[pass].get(relative).cloned().unwrap_or_default();
                let includes = collect_file_includes_scan(
                    source,
                    relative,
                    None,
                    test_build,
                    mode,
                    None,
                    Some(&file_macro_names[pass]),
                    Some(&file_macro_defs[pass]),
                    initial_aliases,
                    initial_defs,
                    Some(root),
                    &mut file_edges,
                )?;
                let adjacency = if test_build {
                    &mut test_adjacency
                } else {
                    &mut normal_adjacency
                };
                for (target, _) in &includes.code {
                    if file_set.contains(target.as_str()) {
                        adjacency.entry(relative.clone()).or_default().push(target.clone());
                    }
                }
                for edge in &file_edges {
                    for candidate in &edge.candidates {
                        if file_set.contains(candidate.as_str()) {
                            adjacency.entry(edge.parent.clone()).or_default().push(candidate.clone());
                        }
                    }
                }
                if !test_build {
                    normal_pass_scanned.insert(relative.clone());
                }
                combined.code.extend(includes.code.iter().cloned());
                combined.data.extend(includes.data.iter().cloned());
                merge_alias_maps(&mut combined.top_aliases, &includes.top_aliases);
                per_file_passes.insert((relative.clone(), test_build), includes);
                edges.extend(file_edges.into_iter().map(|edge| (test_build, edge)));
            }
            per_file.insert(relative.clone(), combined);
        }
        let mut next_dirty = HashSet::new();
        for (test_build, edge) in edges {
            let pass = test_build as usize;
            for candidate in &edge.candidates {
                let mut changed = false;
                if let Some(inherited) = inherited_envs[pass].get_mut(candidate) {
                    changed |= merge_alias_maps(inherited, &edge.aliases);
                }
                if let Some(inherited) = inherited_defs[pass].get_mut(candidate) {
                    for (name, def) in &edge.macro_defs {
                        if !inherited.contains_key(name) {
                            inherited.insert(name.clone(), def.clone());
                            changed = true;
                        }
                    }
                }
                if let Some(child) = per_file_passes.get(&(candidate.clone(), test_build)) {
                    let child_inherited = inherited_envs[pass].get(candidate);
                    let mut exports = HashMap::new();
                    for (name, value) in &child.top_aliases {
                        if name.starts_with("super::") || name.starts_with("self::") || name.starts_with("crate::") {
                            continue;
                        }
                        if child_inherited.is_some_and(|env| env.get(name) == Some(value)) {
                            continue;
                        }
                        let qualifier = if edge.include {
                            edge.module_name.as_str()
                        } else {
                            edge.module_path.as_str()
                        };
                        exports.insert(format!("{qualifier}::{name}"), value.clone());
                    }
                    if !exports.is_empty()
                        && let Some(inherited) = inherited_envs[pass].get_mut(&edge.parent)
                        && merge_alias_maps(inherited, &exports)
                    {
                        changed = true;
                        next_dirty.insert(edge.parent.clone());
                    }
                }
                if changed {
                    next_dirty.insert(candidate.clone());
                }
            }
        }
        let reachable_normal_now = reachable_files(&normal_roots, &normal_adjacency);
        for relative in reachable_normal_now {
            if !normal_pass_scanned.contains(&relative) {
                next_dirty.insert(relative);
            }
        }
        dirty = next_dirty;
    }
    let normal_reachable = reachable_files(&normal_roots, &normal_adjacency);
    let test_reachable = reachable_files(&test_roots, &test_adjacency);
    let mut targets = IncludeTargets {
        blocked_code_targets,
        ..Default::default()
    };
    let mut generated_owners: HashMap<String, HashMap<String, bool>> = HashMap::new();
    let mut queue: Vec<String> = Vec::new();
    for (relative, _) in &files {
        if relative.starts_with("generated/") {
            continue;
        }
        let owner = match crate_dir_for(relative) {
            Some(owner) => owner,
            None if is_under(relative, "fuzz/support") => "*".to_string(),
            None => continue,
        };
        let test_only_source = test_only_source_for(relative, metadata, &normal_reachable);
        let reachable_normal = normal_reachable.contains(relative);
        let reachable_test = test_reachable.contains(relative);
        let fallback = !test_only_source && !reachable_normal && !reachable_test;
        let passes: [(bool, bool); 2] = [
            (false, !test_only_source && (reachable_normal || fallback)),
            (true, test_only_source || reachable_test || fallback),
        ];
        for (test_build, include) in passes {
            if !include {
                continue;
            }
            let Some(includes) = per_file_passes.get(&(relative.clone(), test_build)) else {
                continue;
            };
            for (target, test_only) in &includes.code {
                let normal = !*test_only;
                record_owner(&mut targets.code, root, &root_canon, target, &owner, normal);
                let canonical = canonical_or_lexical(root, &root_canon, target);
                if per_file.contains_key(&canonical) && canonical.starts_with("generated/") {
                    merge_generated_owner(&mut generated_owners, &mut queue, &canonical, &owner, normal);
                }
            }
            for (target, test_only) in &includes.data {
                if target.ends_with(".rs") {
                    continue;
                }
                record_owner(&mut targets.data, root, &root_canon, target, &owner, !*test_only);
            }
        }
    }
    let mut cursor = 0usize;
    while cursor < queue.len() {
        let generated = queue[cursor].clone();
        cursor += 1;
        let Some(owners) = generated_owners.get(&generated).cloned() else {
            continue;
        };
        let Some(includes) = per_file.get(&generated) else {
            continue;
        };
        for (owner, owner_normal) in owners {
            for (target, edge_test_only) in &includes.code {
                let normal = owner_normal && !*edge_test_only;
                record_owner(&mut targets.code, root, &root_canon, target, &owner, normal);
                let canonical = canonical_or_lexical(root, &root_canon, target);
                if per_file.contains_key(&canonical) && canonical.starts_with("generated/") {
                    merge_generated_owner(&mut generated_owners, &mut queue, &canonical, &owner, normal);
                }
            }
            for (target, edge_test_only) in &includes.data {
                if target.ends_with(".rs") {
                    continue;
                }
                let normal = owner_normal && !*edge_test_only;
                record_owner(&mut targets.data, root, &root_canon, target, &owner, normal);
            }
        }
    }
    Ok(targets)
}

fn example_source_for(relative: &str, metadata: &TargetMetadata) -> bool {
    metadata.get(relative).map_or(
        relative.starts_with("crates/") && relative.split('/').nth(2) == Some("examples"),
        |polarity| polarity.example_target,
    )
}

fn test_only_source_for(relative: &str, metadata: &TargetMetadata, reachable_normal: &HashSet<String>) -> bool {
    if is_under(relative, "fuzz/support") {
        return true;
    }
    if let Some(polarity) = metadata.get(relative) {
        return polarity.test_target && !polarity.example_target;
    }
    if is_excluded_source(relative) && !example_source_for(relative, metadata) {
        return !reachable_normal.contains(relative);
    }
    false
}

fn reachable_files(roots: &[String], adjacency: &HashMap<String, Vec<String>>) -> HashSet<String> {
    let mut seen = HashSet::new();
    let mut stack: Vec<String> = roots.to_vec();
    while let Some(current) = stack.pop() {
        if !seen.insert(current.clone()) {
            continue;
        }
        if let Some(next) = adjacency.get(&current) {
            stack.extend(next.iter().cloned());
        }
    }
    seen
}
