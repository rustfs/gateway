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

//! Static boundary audit for excluded test targets, support sources, and extra sources.
//!
//! Responsible for: resolving crate and cross-crate include aliases (including out-of-line
//! modules, globs, self/crate reexports, `extern crate` aliases, and `include!` fragments),
//! expanding local and support `macro_rules!` bodies, auditing raw include and Rust-source data
//! targets, and rejecting dangerous workspace proc-macro invocations. NOT responsible for: rustc
//! dep-info probes, cfg overlay planning, or packaging invariants. Upstream: tracked source files
//! and package metadata. Downstream: `dto_path_guard.rs`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;

use super::Audit;
use super::build_includes::{FileIncludes, collect_file_includes_tokens};
use super::cfg_polarity::TargetCfg;
use super::cfg_risk::collect_cfg_expressions;
use super::feature_solver;
use super::include_aliases::{
    GateMode as IncludeGateMode, MACRO_ALIAS_PREFIX, ROOT_ALIAS_PREFIX, collect_macro_use_export_names, is_include_macro_alias,
    macro_use_extern_crate_names, shadow_crate_root_macro, shadow_local_macro,
};
use super::macro_expand::MacroDef;
use super::macro_exports::shadow_exports_for_reachable_indexed;
use super::module_scope::{
    SourceIndex, collect_extern_alias_exports, collect_top_level_macro_defs, is_support_source, module_alias_analysis_indexed,
    normalize_package, reachable_module_files_indexed, scope_exports_map,
};
use super::package_scan::PackageInfo;
use super::path_targets::{
    collect_path_attribute_targets_with_context, compute_include_bases_with_analysis, parent_dir as path_parent_dir,
};
use super::paths::{
    crate_dir_for, dependency_allowed, is_under, lexical_climbs_above_crate, normalize_components, path_to_slash,
    test_support_allowed,
};
use super::proc_macro_risk::{ProcMacroRisks, package_proc_macro_roots, proc_macro_synthesis_error_with_context};
use super::rust_source::is_rust_source;
use super::static_targets::compute_mounted_files_indexed;

pub(super) fn audit_excluded_sources(
    guard: &mut Audit,
    tracked_sources: &[String],
    excluded: &[String],
    support_sources: &[String],
    extra_sources: &[String],
    packages: &[PackageInfo],
    proc_macro_risks: &ProcMacroRisks,
) -> Result<(), String> {
    let mut queue_paths: Vec<String> = excluded
        .iter()
        .chain(support_sources.iter())
        .chain(extra_sources.iter())
        .cloned()
        .collect();
    queue_paths.sort();
    queue_paths.dedup();
    let mut file_contents: HashMap<String, String> = HashMap::new();
    for relative in &queue_paths {
        if let Ok(source) = fs::read_to_string(guard.root.join(relative)) {
            file_contents.insert(relative.clone(), source);
        }
    }
    let mut crate_file_contents: HashMap<String, String> = HashMap::new();
    for relative in tracked_sources {
        if !relative.ends_with(".rs") {
            continue;
        }
        if let Ok(source) = fs::read_to_string(guard.root.join(relative)) {
            crate_file_contents.insert(relative.clone(), source);
        }
    }
    let mut all_sources: HashMap<String, String> = crate_file_contents;
    for (relative, source) in &file_contents {
        if relative.ends_with(".rs") || is_rust_source(source) {
            all_sources.insert(relative.clone(), source.clone());
        }
    }
    let mut all_relatives: Vec<String> = all_sources.keys().cloned().collect();
    all_relatives.sort();
    let index = SourceIndex::from_map(&all_sources);
    let target_cfg = TargetCfg::from_rustc_target(None)?;
    let mut debug_enabled_cfg = target_cfg.clone();
    debug_enabled_cfg.set_debug_assertions(true);
    let mut debug_disabled_cfg = target_cfg.clone();
    debug_disabled_cfg.set_debug_assertions(false);
    let mut file_macro_names: HashMap<String, Vec<String>> = HashMap::new();
    let mut file_macro_defs: HashMap<String, HashMap<String, MacroDef>> = HashMap::new();
    for relative in &all_relatives {
        file_macro_names.insert(relative.clone(), Vec::new());
        let Some(source) = index.source(relative) else {
            continue;
        };
        if source.contains("macro_rules")
            && let Some(tokens) = index.tokens(relative)
        {
            file_macro_names.insert(relative.clone(), collect_macro_use_export_names(&tokens, IncludeGateMode::ProbeWidened));
            let mut defs = HashMap::new();
            collect_top_level_macro_defs(&tokens, IncludeGateMode::ProbeWidened, &mut defs);
            if !defs.is_empty() {
                file_macro_defs.insert(relative.clone(), defs);
            }
        }
    }
    let bases_analysis =
        module_alias_analysis_indexed(&index, &all_relatives, Some(&file_macro_names), Some(&file_macro_defs), None);
    let include_bases = compute_include_bases_with_analysis(
        &guard.root,
        &guard.root_canon,
        &index,
        &all_relatives,
        &file_macro_names,
        &file_macro_defs,
        &bases_analysis,
    )?;
    let mut debug_macro_scopes: HashMap<String, bool> = HashMap::new();
    for relative in &all_relatives {
        let Some(source) = index.source(relative) else {
            continue;
        };
        if !source.contains("debug_assertions") || !(source.contains("macro_rules") || source.contains("macro_export")) {
            continue;
        }
        if let Some(crate_rel) = crate_dir_for(relative) {
            debug_macro_scopes.insert(crate_rel, true);
        }
        if is_support_source(relative) {
            debug_macro_scopes.insert("fuzz/support".to_string(), true);
        }
    }
    struct RootInfo {
        src_rel: String,
        features: HashSet<String>,
        polarities: Vec<bool>,
    }
    let mut roots: Vec<RootInfo> = Vec::new();
    let mut target_root_files: HashSet<String> = HashSet::new();
    for package in packages {
        let (mentioned, cfg_expressions) =
            mentioned_features_for_package(&index, &all_relatives, &package.crate_rel, &package.features);
        let worlds = feature_worlds(package, &mentioned, &cfg_expressions)?;
        for target in &package.targets {
            target_root_files.insert(target.src_rel.clone());
            let required: BTreeSet<String> = target.required_features.iter().cloned().collect();
            let mut feature_sets: Vec<Vec<String>> = Vec::new();
            for world in &worlds {
                let mut set: BTreeSet<String> = required.clone();
                set.extend(world.iter().cloned());
                let features: Vec<String> = set.into_iter().collect();
                if !feature_sets.contains(&features) {
                    feature_sets.push(features);
                }
            }
            let polarities = target_polarities(target);
            if !feature_sets.is_empty()
                && !target_mentions_feature(&index, &target.src_rel, &feature_sets[0], &polarities, &target_cfg)
            {
                feature_sets.truncate(1);
            }
            for features in feature_sets {
                roots.push(RootInfo {
                    src_rel: target.src_rel.clone(),
                    features: features.into_iter().collect(),
                    polarities: polarities.clone(),
                });
            }
        }
    }
    let mounted_files =
        compute_mounted_files_indexed(&index, &all_relatives, &include_bases, |relative| target_root_files.contains(relative));
    let mut child_files: HashSet<String> = HashSet::new();
    let mut root_exports: Vec<(String, bool, HashSet<String>)> = Vec::new();
    for root in &roots {
        for &test_build in &root.polarities {
            let base_reachable =
                reachable_module_files_indexed(&index, &root.src_rel, test_build, Some(&root.features), Some(&target_cfg));
            let needs_debug = base_reachable
                .iter()
                .any(|file| index.source(file).is_some_and(|source| source.contains("debug_assertions")));
            let cfg_refs: Vec<&TargetCfg> = if needs_debug {
                vec![&debug_enabled_cfg, &debug_disabled_cfg]
            } else {
                vec![&target_cfg]
            };
            let mut exports: Option<HashSet<String>> = None;
            for (cfg_index, cfg) in cfg_refs.iter().enumerate() {
                let reachable = if cfg_index == 0 {
                    base_reachable.clone()
                } else {
                    reachable_module_files_indexed(&index, &root.src_rel, test_build, Some(&root.features), Some(*cfg))
                };
                let next = shadow_exports_for_reachable_indexed(&index, &reachable, test_build, Some(&root.features), Some(*cfg));
                exports = Some(match exports {
                    None => next,
                    Some(previous) => previous.intersection(&next).cloned().collect(),
                });
                for file in &reachable {
                    if file != &root.src_rel {
                        child_files.insert(file.clone());
                    }
                }
            }
            root_exports.push((root.src_rel.clone(), test_build, exports.unwrap_or_default()));
        }
    }
    let mut effective_normal: HashMap<String, HashSet<String>> = HashMap::new();
    let mut effective_test: HashMap<String, HashSet<String>> = HashMap::new();
    for (src_rel, test_build, exports) in root_exports {
        if child_files.contains(&src_rel) {
            continue;
        }
        let target_map = if test_build {
            &mut effective_test
        } else {
            &mut effective_normal
        };
        match target_map.entry(src_rel) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(exports);
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                slot.get_mut().retain(|name| exports.contains(name));
            }
        }
    }
    let mut package_exports: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut package_idents: HashMap<String, Vec<String>> = HashMap::new();
    let mut crate_exports_by_ident: HashMap<String, HashMap<String, String>> = HashMap::new();
    for package in packages {
        let Some(lib_target) = package
            .targets
            .iter()
            .find(|target| !target.test_target && target.crate_type == "lib")
        else {
            continue;
        };
        let Some(crate_rel) = crate_dir_for(&lib_target.src_rel) else {
            continue;
        };
        let prefix = format!("{crate_rel}/");
        let crate_relatives: Vec<String> = tracked_sources
            .iter()
            .filter(|relative| relative.starts_with(&prefix))
            .cloned()
            .collect();
        let analysis =
            module_alias_analysis_indexed(&index, &crate_relatives, Some(&file_macro_names), Some(&file_macro_defs), None);
        let mut exported = HashMap::new();
        if let Some(top_aliases) = analysis.top_aliases.get(&lib_target.src_rel) {
            for (name, value) in top_aliases {
                if name.starts_with("super::") || name.starts_with("self::") || name.starts_with("crate::") {
                    continue;
                }
                if is_include_macro_alias(value) || value.starts_with(ROOT_ALIAS_PREFIX) {
                    exported.insert(name.clone(), value.clone());
                }
            }
        }
        let mut macro_names: HashSet<String> = HashSet::new();
        if let Some(names) = effective_normal.get(&lib_target.src_rel) {
            macro_names.extend(names.iter().cloned());
        }
        if let Some(names) = effective_test.get(&lib_target.src_rel) {
            macro_names.extend(names.iter().cloned());
        }
        for name in macro_names {
            exported
                .entry(name.clone())
                .or_insert_with(|| format!("{MACRO_ALIAS_PREFIX}{name}"));
        }
        let package_key = normalize_package(&package.name);
        let mut idents = vec![package_key.clone(), normalize_package(&lib_target.name)];
        idents.sort();
        idents.dedup();
        package_idents.insert(package_key.clone(), idents.clone());
        for ident in idents {
            if !exported.is_empty() {
                crate_exports_by_ident
                    .entry(ident)
                    .or_default()
                    .extend(exported.iter().map(|(name, value)| (name.clone(), value.clone())));
            }
        }
        if !exported.is_empty() {
            package_exports.insert(package_key, exported);
        }
    }
    let scope_exports = scope_exports_map(packages, &package_exports, &package_idents);
    let mut all_scope_exports = HashMap::new();
    for exports in scope_exports.values() {
        for (name, value) in exports {
            all_scope_exports.entry(name.clone()).or_insert_with(|| value.clone());
        }
    }
    let mut crate_macro_exports_by_ident: HashMap<String, HashSet<String>> = HashMap::new();
    for package in packages {
        let Some(lib_target) = package
            .targets
            .iter()
            .find(|target| !target.test_target && target.crate_type == "lib")
        else {
            continue;
        };
        let mut names: HashSet<String> = HashSet::new();
        if let Some(entries) = effective_normal.get(&lib_target.src_rel) {
            names.extend(entries.iter().cloned());
        }
        if let Some(entries) = effective_test.get(&lib_target.src_rel) {
            names.extend(entries.iter().cloned());
        }
        if names.is_empty() {
            continue;
        }
        let mut idents = vec![normalize_package(&package.name), normalize_package(&lib_target.name)];
        idents.sort();
        idents.dedup();
        for ident in idents {
            crate_macro_exports_by_ident
                .entry(ident)
                .or_default()
                .extend(names.iter().cloned());
        }
    }
    let env_relatives: Vec<String> = all_relatives
        .iter()
        .filter(|relative| !relative.starts_with("crates/") || queue_paths.contains(*relative))
        .cloned()
        .collect();
    let alias_analysis =
        module_alias_analysis_indexed(&index, &env_relatives, Some(&file_macro_names), Some(&file_macro_defs), None);
    let alias_envs = alias_analysis.inherited;

    let mut target_polarities: HashMap<String, Vec<bool>> = HashMap::new();
    for package in packages {
        for target in &package.targets {
            let polarities = if target.example_target {
                vec![false, true]
            } else if target.test_target {
                vec![true]
            } else {
                vec![false]
            };
            let entry = target_polarities.entry(target.src_rel.clone()).or_default();
            for polarity in polarities {
                if !entry.contains(&polarity) {
                    entry.push(polarity);
                }
            }
        }
    }
    let polarities_for = |relative: &str| -> Vec<bool> {
        target_polarities
            .get(relative)
            .cloned()
            .unwrap_or_else(|| file_build_polarities(relative))
    };
    let mut queue: Vec<(String, String, bool)> = Vec::new();
    for relative in excluded {
        if let Some(scope) = crate_dir_for(relative) {
            for test_build in polarities_for(relative) {
                queue.push((relative.clone(), scope.clone(), test_build));
            }
        }
    }
    for relative in support_sources {
        for test_build in polarities_for(relative) {
            queue.push((relative.clone(), "fuzz/support".to_string(), test_build));
        }
    }
    for relative in extra_sources {
        if let Some(scope) = crate_dir_for(relative) {
            for test_build in polarities_for(relative) {
                queue.push((relative.clone(), scope.clone(), test_build));
            }
        } else if is_support_source(relative) {
            for test_build in polarities_for(relative) {
                queue.push((relative.clone(), "fuzz/support".to_string(), test_build));
            }
        }
    }
    let all_dependency_roots: Vec<(String, String)> = packages.iter().flat_map(package_proc_macro_roots).collect();
    let mut visited: HashSet<(String, String, bool)> = HashSet::new();
    while let Some((relative, scope, test_build)) = queue.pop() {
        if !visited.insert((relative.clone(), scope.clone(), test_build)) {
            continue;
        }
        let source = match file_contents.get(&relative) {
            Some(source) => source.clone(),
            None => match fs::read_to_string(guard.root.join(&relative)) {
                Ok(source) => {
                    file_contents.insert(relative.clone(), source.clone());
                    source
                }
                Err(_) => continue,
            },
        };
        if !relative.ends_with(".rs") && !is_rust_source(&source) {
            continue;
        }
        let mut inherited = alias_envs.get(&relative).cloned().unwrap_or_default();
        if let Some(exports) = scope_exports.get(&scope).or_else(|| {
            if scope == "fuzz/support" || !scope.starts_with("crates/") {
                Some(&all_scope_exports)
            } else {
                None
            }
        }) {
            for (name, value) in exports {
                inherited.entry(name.clone()).or_insert_with(|| value.clone());
            }
        }
        let package_scope = crate_dir_for(&relative);
        let tokens = index
            .tokenize_for_source(&relative, &source)
            .map_err(|error| format!("{relative}: cannot tokenize Rust source: {error}"))?;
        collect_extern_alias_exports(&tokens, &crate_exports_by_ident, &mut inherited);
        let package = package_scope
            .as_deref()
            .and_then(|scope| packages.iter().find(|package| package.crate_rel == scope));
        let dependency_roots = package
            .map(package_proc_macro_roots)
            .unwrap_or_else(|| all_dependency_roots.clone());
        if let Some(detail) = proc_macro_synthesis_error_with_context(
            &tokens,
            proc_macro_risks,
            &dependency_roots,
            Some(test_build),
            package.map(|package| package.name.as_str()),
        ) {
            guard.issue(format!("{relative}: {detail}"));
        }
        let effective_macro_exports = if test_build { &effective_test } else { &effective_normal };
        if let Some(exports) = effective_macro_exports.get(&relative) {
            for name in exports {
                shadow_crate_root_macro(&mut inherited, name);
            }
        }
        let mut references = Vec::new();
        let mut bases = BTreeSet::new();
        let module_dir_override = (target_root_files.contains(&relative)
            || mounted_files.contains(&relative)
            || include_bases.included.contains(&relative)
            || include_bases.ambiguous.contains(&relative))
        .then(|| parent_dir(&relative));
        let module_base = module_dir_override.clone().unwrap_or_else(|| module_role_dir(&relative));
        bases.insert(path_parent_dir(&relative).to_string());
        for target in collect_path_attribute_targets_with_context(&source, &relative, &bases, &module_base)? {
            references.push(target.clone());
            audit_excluded_target(guard, &relative, &scope, &target);
        }
        let debug_variants: Vec<bool> = if source.contains("debug_assertions")
            || crate_dir_for(&relative).is_some_and(|scope| debug_macro_scopes.contains_key(&scope))
        {
            vec![true, false]
        } else {
            vec![true]
        };
        let mut edges = Vec::new();
        let mut includes = FileIncludes::default();
        for debug_assertions in &debug_variants {
            let mut config_edges = Vec::new();
            let mut scan_inherited = inherited.clone();
            for crate_name in macro_use_extern_crate_names(
                &tokens,
                IncludeGateMode::ProbePolarityDebug {
                    test_build,
                    debug_assertions: *debug_assertions,
                },
            ) {
                if let Some(names) = crate_macro_exports_by_ident.get(&normalize_package(&crate_name)) {
                    for name in names {
                        shadow_local_macro(&mut scan_inherited, name);
                    }
                }
            }
            let config_includes = collect_file_includes_tokens(
                &tokens,
                &relative,
                module_dir_override.as_deref(),
                test_build,
                IncludeGateMode::ProbePolarityDebug {
                    test_build,
                    debug_assertions: *debug_assertions,
                },
                None,
                Some(&file_macro_names),
                Some(&file_macro_defs),
                scan_inherited,
                HashMap::new(),
                Some(&guard.root),
                &mut config_edges,
            )?;
            includes.code.extend(config_includes.code);
            includes.data.extend(config_includes.data);
            includes.unresolved.extend(config_includes.unresolved);
            edges.extend(config_edges);
        }
        for kind in &includes.unresolved {
            guard.issue(format!("{relative}: cannot evaluate {kind}! path expression to a repository path"));
        }
        for (target, _) in &includes.code {
            references.push(target.clone());
            audit_excluded_target(guard, &relative, &scope, target);
        }
        for (target, _) in &includes.data {
            audit_excluded_data_target(guard, &relative, &scope, target);
        }
        for edge in &edges {
            if edge.include {
                for candidate in &edge.candidates {
                    references.push(candidate.clone());
                }
            }
        }
        for target in references {
            let Some(normalized) = normalize_components(std::path::Path::new(&target)) else {
                continue;
            };
            if !guard.root.join(&normalized).is_file() {
                continue;
            }
            let target_scope = scope_for(&normalized, &scope);
            let actual_rel = fs::canonicalize(guard.root.join(&normalized))
                .ok()
                .and_then(|actual| actual.strip_prefix(&guard.root).ok().and_then(path_to_slash))
                .unwrap_or_else(|| normalized.clone());
            if dependency_allowed(&target_scope, &normalized, &actual_rel, true) || test_support_allowed(&normalized, &actual_rel)
            {
                queue.push((normalized, target_scope, test_build));
            }
        }
    }
    Ok(())
}

fn parent_dir(source_rel: &str) -> String {
    source_rel.rsplit_once('/').map_or("", |(parent, _)| parent).to_string()
}

fn collect_feature_mentions(tokens: &[proc_macro2::TokenTree], mentioned: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let proc_macro2::TokenTree::Ident(ident) = &tokens[index]
            && super::cfg_scan::ident_name(ident) == "feature"
            && matches!(tokens.get(index + 1), Some(proc_macro2::TokenTree::Punct(punct)) if punct.as_char() == '=')
            && let Some(proc_macro2::TokenTree::Literal(literal)) = tokens.get(index + 2)
            && let Ok(value) =
                syn::parse2::<syn::LitStr>(proc_macro2::TokenStream::from(proc_macro2::TokenTree::Literal(literal.clone())))
        {
            mentioned.insert(value.value());
        }
        if let proc_macro2::TokenTree::Group(group) = &tokens[index] {
            collect_feature_mentions(&group.stream().into_iter().collect::<Vec<_>>(), mentioned);
        }
        index += 1;
    }
}

fn mentioned_features_for_package(
    index: &SourceIndex<'_>,
    relatives: &[String],
    crate_rel: &str,
    package_features: &[String],
) -> (HashSet<String>, Vec<Option<super::cfg_scan::CfgExpr>>) {
    let prefix = format!("{crate_rel}/");
    let mut mentioned = HashSet::new();
    let mut expressions = Vec::new();
    for relative in relatives.iter().filter(|relative| relative.starts_with(&prefix)) {
        let Some(tokens) = index.tokens(relative) else {
            return (package_features.iter().cloned().collect(), Vec::new());
        };
        collect_feature_mentions(&tokens, &mut mentioned);
        collect_cfg_expressions(&tokens, &mut expressions);
    }
    mentioned.retain(|feature| package_features.contains(feature));
    (mentioned, expressions)
}

fn feature_worlds(
    package: &PackageInfo,
    mentioned: &HashSet<String>,
    cfg_expressions: &[Option<super::cfg_scan::CfgExpr>],
) -> Result<Vec<Vec<String>>, String> {
    let mut relevant: Vec<String> = package
        .features
        .iter()
        .filter(|feature| feature.as_str() != "default" && mentioned.contains(*feature))
        .cloned()
        .collect();
    relevant.sort();
    relevant.dedup();
    let expressions = feature_solver::feature_expressions(cfg_expressions);
    feature_solver::enabled_feature_worlds_checked(
        &package.features,
        &package.default_features,
        &[],
        &relevant,
        &expressions,
        feature_solver::MAX_FEATURE_WORLDS,
    )
}

fn target_polarities(target: &super::package_scan::TargetInfo) -> Vec<bool> {
    if target.example_target {
        vec![false, true]
    } else if target.test_target {
        vec![true]
    } else {
        vec![false]
    }
}

fn target_mentions_feature(
    index: &SourceIndex<'_>,
    src_rel: &str,
    features: &[String],
    polarities: &[bool],
    target_cfg: &TargetCfg,
) -> bool {
    let feature_set: HashSet<String> = features.iter().cloned().collect();
    for &test_build in polarities {
        let reachable = reachable_module_files_indexed(index, src_rel, test_build, Some(&feature_set), Some(target_cfg));
        if reachable
            .iter()
            .any(|file| index.source(file).is_some_and(|source| source.contains("feature")))
        {
            return true;
        }
    }
    false
}

fn module_role_dir(relative: &str) -> String {
    if let Some(prefix) = relative.strip_suffix("/mod.rs") {
        return prefix.to_string();
    }
    if let Some(stem) = relative.strip_suffix(".rs") {
        return stem.to_string();
    }
    parent_dir(relative)
}

fn scope_for(relative: &str, fallback: &str) -> String {
    if is_support_source(relative) {
        "fuzz/support".to_string()
    } else {
        crate_dir_for(relative).unwrap_or_else(|| fallback.to_string())
    }
}

fn file_build_polarity(relative: &str) -> bool {
    if super::paths::is_excluded_source(relative) {
        let parts: Vec<&str> = relative.split('/').collect();
        return parts.get(2).is_some_and(|folder| *folder != "examples");
    }
    is_support_source(relative)
}

fn is_example_source(relative: &str) -> bool {
    super::paths::is_excluded_source(relative) && relative.split('/').nth(2) == Some("examples")
}

fn file_build_polarities(relative: &str) -> Vec<bool> {
    if is_example_source(relative) {
        vec![false, true]
    } else {
        vec![file_build_polarity(relative)]
    }
}

fn audit_excluded_target(guard: &mut Audit, relative: &str, crate_rel: &str, target: &str) {
    let climbs_crate = crate_rel.starts_with("crates/") && lexical_climbs_above_crate(target, crate_rel);
    let lexical = match normalize_components(std::path::Path::new(target)) {
        Some(lexical) => lexical,
        None => {
            guard.issue(format!("{relative}: loads {target}, which resolves outside the repository root"));
            return;
        }
    };
    let actual_rel = match fs::canonicalize(guard.root.join(target)) {
        Ok(actual) => match actual.strip_prefix(&guard.root).ok().and_then(path_to_slash) {
            Some(actual_rel) => actual_rel,
            None => {
                guard.issue(format!(
                    "{relative}: loads {target}, which resolves outside the repository to {}",
                    actual.display()
                ));
                return;
            }
        },
        Err(_) => lexical.clone(),
    };
    if test_support_allowed(&lexical, &actual_rel) {
        return;
    }
    if climbs_crate
        && is_under(&lexical, crate_rel)
        && is_under(&actual_rel, crate_rel)
        && !is_under(&lexical, "generated")
        && !is_under(&actual_rel, "generated")
    {
        guard.issue(format!("{relative}: loads {target}, which climbs above crate directory {crate_rel}"));
        return;
    }
    if dependency_allowed(crate_rel, &lexical, &actual_rel, true) {
        return;
    }
    guard.issue(format!(
        "{relative}: loads {target}, which resolves to {actual_rel}, outside crate directory {crate_rel} and the allowed generated mounts"
    ));
}

fn audit_excluded_data_target(guard: &mut Audit, relative: &str, crate_rel: &str, target: &str) {
    let lexical = match normalize_components(std::path::Path::new(target)) {
        Some(lexical) => lexical,
        None => {
            guard.issue(format!("{relative}: loads {target}, which resolves outside the repository root"));
            return;
        }
    };
    let actual_rel = match fs::canonicalize(guard.root.join(target)) {
        Ok(actual) => match actual.strip_prefix(&guard.root).ok().and_then(path_to_slash) {
            Some(actual_rel) => actual_rel,
            None => {
                guard.issue(format!(
                    "{relative}: loads {target}, which resolves outside the repository to {}",
                    actual.display()
                ));
                return;
            }
        },
        Err(_) => lexical.clone(),
    };
    if dependency_allowed(crate_rel, &lexical, &actual_rel, true) || test_support_allowed(&lexical, &actual_rel) {
        return;
    }
    let rust_source = target.ends_with(".rs")
        || actual_rel.ends_with(".rs")
        || fs::read_to_string(guard.root.join(target)).is_ok_and(|content| is_rust_source(&content));
    if rust_source {
        guard.issue(format!(
            "{relative}: loads {target}, which resolves to {actual_rel}, outside crate directory {crate_rel} and the allowed generated mounts"
        ));
    }
}
