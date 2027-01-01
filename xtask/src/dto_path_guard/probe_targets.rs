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
//! code-include targets for cfg-widened probes, gathering path-attribute targets, and deciding
//! which unloaded generated sources require standalone probes. NOT responsible for: running rustc
//! probes, classifying targets, or static include allowlists.
//! Upstream: tracked source text and dependency paths. Downstream: `build_includes.rs` and
//! `dto_path_guard.rs`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use proc_macro2::TokenTree;

use super::build_includes::{FileIncludes, collect_file_includes_scan};
use super::cfg_risk::contains_metavariable_attribute;
use super::cfg_scan::{collect_occurrences, ident_name};
use super::include_aliases::GateMode as IncludeGateMode;
use super::include_aliases::{collect_macro_export_names, collect_macro_use_export_names, merge_alias_maps, shadow_local_macro};
use super::macro_expand::MacroDef;
use super::module_scope::{aggregate_macro_exports, collect_top_level_macro_defs, module_alias_environments};
use super::path_targets::{collect_path_attribute_targets_with_context, compute_include_bases, default_module_base};
use super::paths::normalize_dependency_path;
use super::rust_source::{is_rust_source, tokenize};
use super::static_targets::compute_mounted_files;

#[allow(clippy::too_many_arguments)] // Probe include scans thread shared file macro maps explicitly.
pub(super) fn collect_file_includes_with_env(
    source: &str,
    source_rel: &str,
    baseline_test_only: bool,
    mode: IncludeGateMode<'_>,
    macro_exports: &HashSet<String>,
    inherited_aliases: &HashMap<String, String>,
    file_macro_names: Option<&HashMap<String, Vec<String>>>,
    file_macro_defs: Option<&HashMap<String, HashMap<String, MacroDef>>>,
    root: Option<&std::path::Path>,
) -> Result<FileIncludes, String> {
    let mut initial_aliases = HashMap::new();
    for name in macro_exports {
        shadow_local_macro(&mut initial_aliases, name);
    }
    merge_alias_maps(&mut initial_aliases, inherited_aliases);
    let mut edges = Vec::new();
    collect_file_includes_scan(
        source,
        source_rel,
        None,
        baseline_test_only,
        mode,
        None,
        file_macro_names,
        file_macro_defs,
        initial_aliases,
        HashMap::new(),
        root,
        &mut edges,
    )
}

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
    let mode = IncludeGateMode::ProbePolarity { test_build: test_cfg };
    let mut raw_macro_exports: HashMap<String, HashSet<String>> = HashMap::new();
    let mut file_macro_names: HashMap<String, Vec<String>> = HashMap::new();
    let mut file_macro_defs: HashMap<String, HashMap<String, MacroDef>> = HashMap::new();
    for (relative, source) in &source_files {
        file_macro_names.insert(relative.clone(), Vec::new());
        if let Ok(tokens) = tokenize(source) {
            let mut file_exports = HashSet::new();
            collect_macro_export_names(&tokens, &mut file_exports, mode);
            raw_macro_exports.insert(relative.clone(), file_exports);
            if source.contains("macro_rules") {
                file_macro_names.insert(relative.clone(), collect_macro_use_export_names(&tokens, mode));
                let mut defs = HashMap::new();
                collect_top_level_macro_defs(&tokens, mode, &mut defs);
                if !defs.is_empty() {
                    file_macro_defs.insert(relative.clone(), defs);
                }
            }
        }
    }
    let effective_macro_exports = aggregate_macro_exports(&env_files, &raw_macro_exports);
    let empty_exports = HashSet::new();
    let empty_aliases = HashMap::new();
    let mut scanned = HashSet::new();
    while let Some(relative) = pending.pop() {
        if !scanned.insert(relative.clone()) {
            continue;
        }
        let Some(source) = source_files.get(&relative) else {
            continue;
        };
        let exports = effective_macro_exports.get(&relative).unwrap_or(&empty_exports);
        let aliases = alias_envs.get(&relative).unwrap_or(&empty_aliases);
        for target in collect_code_include_targets_inner(
            source,
            &relative,
            exports,
            aliases,
            Some(&file_macro_names),
            Some(&file_macro_defs),
            mode,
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
    collect_code_include_targets_inner(
        source,
        source_rel,
        &macro_exports,
        &HashMap::new(),
        None,
        None,
        IncludeGateMode::ProbeWidened,
    )
}

#[allow(clippy::too_many_arguments)] // Probe include scans thread shared file macro maps explicitly.
fn collect_code_include_targets_inner(
    source: &str,
    source_rel: &str,
    macro_exports: &HashSet<String>,
    inherited_aliases: &HashMap<String, String>,
    file_macro_names: Option<&HashMap<String, Vec<String>>>,
    file_macro_defs: Option<&HashMap<String, HashMap<String, MacroDef>>>,
    mode: IncludeGateMode<'_>,
) -> Result<Vec<String>, String> {
    let mut includes = collect_file_includes_with_env(
        source,
        source_rel,
        false,
        mode,
        macro_exports,
        inherited_aliases,
        file_macro_names,
        file_macro_defs,
        None,
    )?;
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
    let include_bases = compute_include_bases(root, root_canon, &files)?;
    let mounted_files = compute_mounted_files(&files, &include_bases, |relative| relative == source_rel);
    for (relative, source) in &files {
        let file_bases = include_bases.bases.get(relative).cloned().unwrap_or_default();
        let root_or_included = relative == source_rel
            || include_bases.included.contains(relative)
            || include_bases.ambiguous.contains(relative)
            || mounted_files.contains(relative);
        let default_base = default_module_base(relative, root_or_included);
        for target in collect_path_attribute_targets_with_context(source, relative, &file_bases, &default_base)? {
            targets.insert(target);
        }
    }
    Ok(targets)
}

fn tokens_contain_out_of_line_mod(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident == "mod"
            && matches!(tokens.get(index + 1), Some(TokenTree::Ident(_)))
            && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ';')
        {
            return true;
        }
        if let TokenTree::Group(group) = &tokens[index]
            && tokens_contain_out_of_line_mod(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

pub(super) fn source_requires_standalone_probe(source: &str) -> Result<bool, String> {
    if !source.contains("path")
        && !source.contains("include")
        && !source.contains('$')
        && !source.contains("mod")
        && !source.contains("cfg")
    {
        return Ok(false);
    }
    let tokens = super::rust_source::tokenize(source)?;
    let mut occurrences = Vec::new();
    let mut groups = Vec::new();
    collect_occurrences(&tokens, &mut occurrences, &mut groups, false, false);
    if occurrences.iter().any(|occurrence| occurrence.produces_path()) {
        return Ok(true);
    }
    Ok(contains_metavariable_attribute(&tokens)
        || tokens_contain_include_macro(&tokens, &HashMap::new())
        || tokens_contain_out_of_line_mod(&tokens))
}

fn tokens_contain_include_macro(tokens: &[TokenTree], inherited_aliases: &HashMap<String, String>) -> bool {
    let mut aliases = inherited_aliases.clone();
    super::include_aliases::collect_include_aliases(tokens, &mut aliases);
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident_name(ident);
            if matches!(name.as_str(), "include" | "include_str" | "include_bytes")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            {
                return true;
            }
            if aliases
                .get(&name)
                .is_some_and(|original| matches!(original.as_str(), "include" | "include_str" | "include_bytes"))
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            {
                return true;
            }
            if matches!(name.as_str(), "std" | "core")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && matches!(tokens.get(index + 3), Some(TokenTree::Ident(macro_name))
                    if matches!(ident_name(macro_name).as_str(), "include" | "include_str" | "include_bytes"))
                && matches!(tokens.get(index + 4), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            {
                return true;
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && tokens_contain_include_macro(&group.stream().into_iter().collect::<Vec<_>>(), &aliases)
        {
            return true;
        }
        index += 1;
    }
    false
}
