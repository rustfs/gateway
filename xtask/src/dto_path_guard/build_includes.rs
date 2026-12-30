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

//! Include and path-attribute target scanners for DTO boundary audits.
//!
//! Responsible for: evaluating include!/include_str!/include_bytes! targets behind cfg gates,
//! mapping include targets to owning crates (propagating generated-file ownership through the
//! include graph), and walking probe include/path targets for static and real-build audits.
//! NOT responsible for: Cargo dep-info auditing, path classification, or rustc probes. Upstream:
//! tracked source files and rustc dep-info dependency lists. Downstream: `build_depinfo.rs` and
//! `dto_path_guard.rs`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::rc::Rc;

use proc_macro2::TokenTree;

use super::alias_paths::resolve_local_macro_invocation;
use super::attribute_includes::collect_attribute_includes;
use super::cfg_polarity::{GateState, TargetCfg, combine_gate_states};
use super::cfg_scan::{attribute_start, ident_is, ident_name, is_preceded_by_double_colon};
use super::include_aliases::MACRO_ALIAS_PREFIX;
use super::include_aliases::{
    GateMode as IncludeGateMode, LOCAL_SHADOW, attribute_emits_ident, attribute_gate_state, child_module_aliases,
    collect_include_aliases_with_gate, collect_macro_export_names, collect_macro_use_export_names, defined_macro_name,
    inline_module_macro_names, is_evaluating_macro, macro_use_module_macro_names, merge_alias_maps, out_of_line_macro_use_module,
    resolve_include_macro_path, shadow_all_include_macros, shadow_local_macro,
};
use super::macro_expand::{MacroDef, parse_macro_rules_definition, parse_macro_rules_item};
use super::module_scope::{
    ModuleEdge, ScanEnv, base_export_aliases, collect_inline_module_macro_defs, collect_top_level_macro_defs, file_module_dir,
    is_crate_root_file, item_out_of_line_mod_name, join_module_dir, macro_export_scope, macro_use_names_for_module,
    merge_generated_owner, module_file_candidates, record_owner, source_contains_word,
};
use super::path_targets::{
    canonical_or_lexical, collect_path_attribute_targets_with_bases, compute_include_bases, evaluate_include_path, item_end,
    path_attribute_targets,
};
use super::paths::crate_dir_for;
use super::rust_source::{is_rust_source, tokenize};

#[derive(Default)]
pub(super) struct IncludeOwners {
    crates: HashMap<String, bool>,
}

impl IncludeOwners {
    pub(super) fn allows(&self, crate_rel: &str, test_unit: bool) -> bool {
        self.crates.get(crate_rel).is_some_and(|has_normal| *has_normal || test_unit)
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

#[derive(Default)]
pub(super) struct FileIncludes {
    pub(super) code: Vec<(String, bool)>,
    pub(super) data: Vec<(String, bool)>,
    pub(super) top_aliases: HashMap<String, String>,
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
    let bases = compute_include_bases(root, &root_canon, &files)?;
    let mut blocked_code_targets = HashSet::new();
    for (relative, source) in &files {
        let file_bases = bases.get(relative).cloned().unwrap_or_default();
        for target in collect_path_attribute_targets_with_bases(source, relative, &file_bases)? {
            blocked_code_targets.insert(target);
        }
    }
    let mut macro_exports_by_scope: HashMap<Option<String>, HashSet<String>> = HashMap::new();
    for (relative, source) in &files {
        if !source_contains_word(source, "macro_export") {
            continue;
        }
        if let Ok(tokens) = tokenize(source) {
            let scope = macro_export_scope(relative);
            let crate_rel = scope.as_deref();
            let mode = IncludeGateMode::Actual { target, crate_rel };
            let mut file_exports = HashSet::new();
            collect_macro_export_names(&tokens, &mut file_exports, mode);
            macro_exports_by_scope.entry(scope).or_default().extend(file_exports);
        }
    }
    let sources_map: HashMap<String, String> = files.iter().cloned().collect();
    let mut file_macro_names: HashMap<String, Vec<String>> = HashMap::new();
    let mut file_macro_defs: HashMap<String, HashMap<String, MacroDef>> = HashMap::new();
    for (relative, source) in &files {
        if !source_contains_word(source, "macro_rules") {
            file_macro_names.insert(relative.clone(), Vec::new());
            continue;
        }
        if let Ok(tokens) = tokenize(source) {
            let scope = macro_export_scope(relative);
            let mode = IncludeGateMode::Actual {
                target,
                crate_rel: scope.as_deref(),
            };
            let names = collect_macro_use_export_names(&tokens, mode);
            file_macro_names.insert(relative.clone(), names);
            let mut defs = HashMap::new();
            collect_top_level_macro_defs(&tokens, mode, &mut defs);
            if !defs.is_empty() {
                file_macro_defs.insert(relative.clone(), defs);
            }
        }
    }
    let mut inherited_envs: HashMap<String, HashMap<String, String>> =
        files.iter().map(|(relative, _)| (relative.clone(), HashMap::new())).collect();
    let mut inherited_defs: HashMap<String, HashMap<String, MacroDef>> =
        files.iter().map(|(relative, _)| (relative.clone(), HashMap::new())).collect();
    let mut per_file: HashMap<String, FileIncludes> = HashMap::new();
    let mut dirty: HashSet<String> = files.iter().map(|(relative, _)| relative.clone()).collect();
    for _ in 0..=files.len() {
        if dirty.is_empty() {
            break;
        }
        let mut edges = Vec::new();
        for (relative, source) in &files {
            if !dirty.contains(relative) {
                continue;
            }
            let test_only = source_is_test_only(relative);
            let crate_rel = crate_dir_for(relative);
            let mode = IncludeGateMode::Actual {
                target,
                crate_rel: crate_rel.as_deref(),
            };
            let mut initial_aliases = base_export_aliases(relative, &macro_exports_by_scope);
            if let Some(inherited) = inherited_envs.get(relative) {
                merge_alias_maps(&mut initial_aliases, inherited);
            }
            let mut file_edges = Vec::new();
            let initial_defs = inherited_defs.get(relative).cloned().unwrap_or_default();
            let includes = collect_file_includes_scan(
                source,
                relative,
                test_only,
                mode,
                Some(&sources_map),
                Some(&file_macro_names),
                Some(&file_macro_defs),
                initial_aliases,
                initial_defs,
                &mut file_edges,
            )?;
            per_file.insert(relative.clone(), includes);
            edges.extend(file_edges);
        }
        let mut next_dirty = HashSet::new();
        for edge in edges {
            for candidate in &edge.candidates {
                let mut changed = false;
                if let Some(inherited) = inherited_envs.get_mut(candidate) {
                    changed |= merge_alias_maps(inherited, &edge.aliases);
                }
                if let Some(inherited) = inherited_defs.get_mut(candidate) {
                    for (name, def) in &edge.macro_defs {
                        if !inherited.contains_key(name) {
                            inherited.insert(name.clone(), def.clone());
                            changed = true;
                        }
                    }
                }
                if let Some(child) = per_file.get(candidate) {
                    let child_inherited = inherited_envs.get(candidate);
                    let mut exports = HashMap::new();
                    for (name, value) in &child.top_aliases {
                        if name.starts_with("super::") || name.starts_with("self::") || name.starts_with("crate::") {
                            continue;
                        }
                        if child_inherited.is_some_and(|env| env.get(name) == Some(value)) {
                            continue;
                        }
                        exports.insert(format!("{}::{name}", edge.module_name), value.clone());
                    }
                    if !exports.is_empty()
                        && let Some(inherited) = inherited_envs.get_mut(&edge.parent)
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
        dirty = next_dirty;
    }
    let mut targets = IncludeTargets {
        blocked_code_targets,
        ..Default::default()
    };
    let mut generated_owners: HashMap<String, HashMap<String, bool>> = HashMap::new();
    let mut queue: Vec<String> = Vec::new();
    for (relative, includes) in &per_file {
        if relative.starts_with("generated/") {
            continue;
        }
        let Some(owner) = crate_dir_for(relative) else {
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

fn source_is_test_only(relative: &str) -> bool {
    relative
        .split('/')
        .any(|part| matches!(part, "tests" | "benches" | "examples"))
        || relative.ends_with("tests.rs")
}

pub(super) fn collect_file_includes_with_env(
    source: &str,
    source_rel: &str,
    baseline_test_only: bool,
    mode: IncludeGateMode<'_>,
    macro_exports: &HashSet<String>,
    inherited_aliases: &HashMap<String, String>,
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
        baseline_test_only,
        mode,
        None,
        None,
        None,
        initial_aliases,
        HashMap::new(),
        &mut edges,
    )
}

#[allow(clippy::too_many_arguments)] // Per-file scan threads module context explicitly.
pub(super) fn collect_file_includes_scan(
    source: &str,
    source_rel: &str,
    baseline_test_only: bool,
    mode: IncludeGateMode<'_>,
    sources: Option<&HashMap<String, String>>,
    file_macro_names: Option<&HashMap<String, Vec<String>>>,
    file_macro_defs: Option<&HashMap<String, HashMap<String, MacroDef>>>,
    initial_aliases: HashMap<String, String>,
    initial_macro_defs: HashMap<String, MacroDef>,
    edges: &mut Vec<ModuleEdge>,
) -> Result<FileIncludes, String> {
    let mut includes = FileIncludes::default();
    let tokens = tokenize(source).map_err(|error| format!("{source_rel}: cannot tokenize Rust source: {error}"))?;
    let context = if baseline_test_only {
        GateState::TestOnly
    } else {
        GateState::Normal
    };
    let module_dir = file_module_dir(source_rel);
    let env = ScanEnv {
        mode,
        _sources: sources,
        file_macro_names,
        file_macro_defs,
    };
    let mut top_aliases = HashMap::new();
    collect_include_tokens(
        &tokens,
        source_rel,
        &module_dir,
        context,
        &initial_aliases,
        None,
        &Rc::new(initial_macro_defs),
        0,
        &env,
        edges,
        &mut includes,
        Some(&mut top_aliases),
    );
    includes.top_aliases = top_aliases;
    Ok(includes)
}

#[allow(clippy::too_many_arguments)] // Recursive token scan threads lexical scope explicitly.
pub(super) fn collect_include_tokens(
    tokens: &[TokenTree],
    source_rel: &str,
    module_dir: &str,
    context: GateState,
    inherited_aliases: &HashMap<String, String>,
    inherited_module_aliases: Option<&HashMap<String, String>>,
    inherited_macro_defs: &Rc<HashMap<String, MacroDef>>,
    expansion_depth: usize,
    env: &ScanEnv<'_>,
    edges: &mut Vec<ModuleEdge>,
    targets: &mut FileIncludes,
    top_aliases: Option<&mut HashMap<String, String>>,
) {
    let is_module_scope = inherited_module_aliases.is_none();
    let mode = env.mode;
    let mut aliases = inherited_aliases.clone();
    let mut macro_defs = Rc::clone(inherited_macro_defs);
    {
        let mut inline_defs = HashMap::new();
        collect_inline_module_macro_defs(tokens, mode, "", &mut inline_defs);
        if !inline_defs.is_empty() {
            let defs = Rc::make_mut(&mut macro_defs);
            for (name, def) in inline_defs {
                defs.entry(name).or_insert(def);
            }
        }
    }
    collect_include_aliases_with_gate(tokens, &mut aliases, mode);
    let mut module_aliases = match inherited_module_aliases {
        Some(parent) => parent.clone(),
        None => aliases.clone(),
    };
    if is_module_scope && is_crate_root_file(source_rel) {
        for (name, value) in &aliases {
            if !name.starts_with("super::") && !name.starts_with("crate::") && !name.starts_with("self::") {
                module_aliases.insert(format!("crate::{name}"), value.clone());
            }
        }
    }
    let mut inner_gate = GateState::Normal;
    let mut context = context;
    let mut index = 0usize;
    while index < tokens.len() {
        if attribute_start(tokens, index).is_some() {
            let mut current = index;
            let mut attributes = Vec::new();
            while let Some((group_index, inner, _)) = attribute_start(tokens, current) {
                let Some(TokenTree::Group(group)) = tokens.get(group_index) else {
                    break;
                };
                attributes.push((group.stream().into_iter().collect::<Vec<_>>(), inner));
                current = group_index + 1;
            }
            let mut outer_gate = GateState::Normal;
            for (inner_tokens, inner) in &attributes {
                let state = attribute_gate_state(inner_tokens, mode);
                if *inner {
                    inner_gate = combine_gate_states(inner_gate, state);
                } else {
                    outer_gate = combine_gate_states(outer_gate, state);
                }
            }
            if matches!(inner_gate, GateState::Dead | GateState::Unknown) {
                return;
            }
            let inner_state = combine_gate_states(context, inner_gate);
            if matches!(inner_state, GateState::Dead | GateState::Unknown) {
                return;
            }
            context = inner_state;
            let effective = combine_gate_states(inner_state, outer_gate);
            if !matches!(effective, GateState::Dead | GateState::Unknown) {
                for (inner_tokens, _) in &attributes {
                    collect_attribute_includes(
                        inner_tokens,
                        effective,
                        GateState::Normal,
                        &aliases,
                        &module_aliases,
                        module_dir,
                        &macro_defs,
                        expansion_depth,
                        env,
                        edges,
                        source_rel,
                        targets,
                    );
                }
            }
            let end = item_end(tokens, current);
            if !matches!(effective, GateState::Dead | GateState::Unknown)
                && let Some(module_name) = item_out_of_line_mod_name(&tokens[current..end])
            {
                let candidates = path_attribute_targets(&attributes, module_dir);
                if !candidates.is_empty() {
                    edges.push(ModuleEdge {
                        parent: source_rel.to_string(),
                        module_name,
                        candidates,
                        aliases: child_module_aliases(&module_aliases, &aliases),
                        macro_defs: (*macro_defs).clone(),
                    });
                }
            }
            if !matches!(effective, GateState::Dead | GateState::Unknown) {
                collect_include_tokens(
                    &tokens[current..end],
                    source_rel,
                    module_dir,
                    effective,
                    &aliases,
                    Some(&module_aliases),
                    &macro_defs,
                    expansion_depth,
                    env,
                    edges,
                    targets,
                    None,
                );
            }
            let shadow_active = match effective {
                GateState::Dead => false,
                GateState::Normal | GateState::Unknown => true,
                GateState::TestOnly => source_is_test_only(source_rel),
                GateState::NormalOnly => !source_is_test_only(source_rel),
            };
            if shadow_active && let Some(name) = defined_macro_name(&tokens[current..end]) {
                shadow_local_macro(&mut aliases, &name);
                if is_module_scope {
                    shadow_local_macro(&mut module_aliases, &name);
                }
                if let Some((name, def)) = parse_macro_rules_item(&tokens[current..end]) {
                    Rc::make_mut(&mut macro_defs).insert(name, def);
                }
            }
            let has_macro_use = attributes
                .iter()
                .any(|(inner_tokens, inner)| !inner && attribute_emits_ident(inner_tokens, "macro_use", mode));
            if has_macro_use && shadow_active {
                if let Some(names) = inline_module_macro_names(&tokens[current..end], mode) {
                    for name in names {
                        shadow_local_macro(&mut aliases, &name);
                        if is_module_scope {
                            shadow_local_macro(&mut module_aliases, &name);
                        }
                    }
                } else if let Some(module_name) = item_out_of_line_mod_name(&tokens[current..end])
                    && let Some(names) = macro_use_names_for_module(module_dir, &module_name, env.file_macro_names)
                {
                    for name in names {
                        shadow_local_macro(&mut aliases, &name);
                        if is_module_scope {
                            shadow_local_macro(&mut module_aliases, &name);
                        }
                    }
                    if let Some(defs_by_file) = env.file_macro_defs {
                        for candidate in module_file_candidates(module_dir, &module_name) {
                            if let Some(defs) = defs_by_file.get(&candidate) {
                                for (name, def) in defs {
                                    if aliases.get(name).is_some_and(|value| value.as_str() == LOCAL_SHADOW) {
                                        Rc::make_mut(&mut macro_defs).insert(name.clone(), def.clone());
                                    }
                                }
                                break;
                            }
                        }
                    }
                } else {
                    aliases.clear();
                    shadow_all_include_macros(&mut aliases);
                    if is_module_scope {
                        module_aliases.clear();
                        shadow_all_include_macros(&mut module_aliases);
                    }
                }
            }
            index = end;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index] {
            if ident_is(ident, "mod")
                && let Some(TokenTree::Ident(module_ident)) = tokens.get(index + 1)
                && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ';')
            {
                let module_name = ident_name(module_ident);
                let snapshot = child_module_aliases(&module_aliases, &aliases);
                edges.push(ModuleEdge {
                    parent: source_rel.to_string(),
                    module_name: module_name.clone(),
                    candidates: module_file_candidates(module_dir, &module_name),
                    aliases: snapshot,
                    macro_defs: (*macro_defs).clone(),
                });
                if out_of_line_macro_use_module(tokens, index) {
                    if let Some(names) = macro_use_names_for_module(module_dir, &module_name, env.file_macro_names) {
                        for name in names {
                            shadow_local_macro(&mut aliases, &name);
                            if is_module_scope {
                                shadow_local_macro(&mut module_aliases, &name);
                            }
                        }
                        if let Some(defs_by_file) = env.file_macro_defs {
                            for candidate in module_file_candidates(module_dir, &module_name) {
                                if let Some(defs) = defs_by_file.get(&candidate) {
                                    for (name, def) in defs {
                                        if aliases.get(name).is_some_and(|value| value.as_str() == LOCAL_SHADOW) {
                                            Rc::make_mut(&mut macro_defs).insert(name.clone(), def.clone());
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                    } else {
                        aliases.clear();
                        shadow_all_include_macros(&mut aliases);
                        if is_module_scope {
                            module_aliases.clear();
                            shadow_all_include_macros(&mut module_aliases);
                        }
                    }
                }
                index += 3;
                continue;
            }
            if ident_is(ident, "macro_rules")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Ident(macro_name)) = tokens.get(index + 2)
            {
                let name = ident_name(macro_name);
                shadow_local_macro(&mut aliases, &name);
                if is_module_scope {
                    shadow_local_macro(&mut module_aliases, &name);
                }
                if let Some((defined_name, def)) = parse_macro_rules_definition(tokens, index) {
                    Rc::make_mut(&mut macro_defs).insert(defined_name, def);
                }
                if matches!(tokens.get(index + 3), Some(TokenTree::Group(_))) {
                    index += 4;
                    continue;
                }
            }
            if let Some((target, name_offset)) = resolve_local_macro_invocation(tokens, index, &aliases, &module_aliases)
                && matches!(tokens.get(index + name_offset + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + name_offset + 2)
            {
                let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                if expansion_depth < 16
                    && let Some(def) = macro_defs.get(&target)
                    && let Some(expanded) = def.expand(&arguments)
                {
                    collect_include_tokens(
                        &expanded,
                        source_rel,
                        module_dir,
                        context,
                        &aliases,
                        Some(&module_aliases),
                        &macro_defs,
                        expansion_depth + 1,
                        env,
                        edges,
                        targets,
                        None,
                    );
                }
                index += name_offset + 3;
                continue;
            }
            if let Some(resolved) = resolve_include_macro_path(tokens, index, &aliases, &module_aliases)
                && matches!(tokens.get(index + resolved.name_offset + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + resolved.name_offset + 2)
            {
                let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                if let Some(normalized) = evaluate_include_path(&arguments, source_rel) {
                    let test_only = context == GateState::TestOnly;
                    if resolved.resolved == "include" {
                        targets.code.push((normalized, test_only));
                    } else {
                        targets.data.push((normalized, test_only));
                    }
                }
                index += resolved.name_offset + 3;
                continue;
            }
            if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
            {
                let name = ident_name(ident);
                let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                let expansion_name = aliases
                    .get(&name)
                    .and_then(|value| value.strip_prefix(MACRO_ALIAS_PREFIX))
                    .map(str::to_string)
                    .unwrap_or_else(|| name.clone());
                if !is_preceded_by_double_colon(tokens, index)
                    && let Some(def) = macro_defs.get(&expansion_name)
                    && aliases
                        .get(&name)
                        .is_none_or(|value| value.as_str() == LOCAL_SHADOW || value.starts_with(MACRO_ALIAS_PREFIX))
                {
                    if expansion_depth < 16
                        && let Some(expanded) = def.expand(&arguments)
                    {
                        collect_include_tokens(
                            &expanded,
                            source_rel,
                            module_dir,
                            context,
                            &aliases,
                            Some(&module_aliases),
                            &macro_defs,
                            expansion_depth + 1,
                            env,
                            edges,
                            targets,
                            None,
                        );
                    }
                    index += 3;
                    continue;
                }
                if is_evaluating_macro(&name) && !aliases.contains_key(&name) && !is_preceded_by_double_colon(tokens, index) {
                    collect_include_tokens(
                        &arguments,
                        source_rel,
                        module_dir,
                        context,
                        &aliases,
                        Some(&module_aliases),
                        &macro_defs,
                        expansion_depth,
                        env,
                        edges,
                        targets,
                        None,
                    );
                }
                index += 3;
                continue;
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let module_body = index >= 2
                && matches!(&tokens[index - 2], TokenTree::Ident(ident) if ident_is(ident, "mod"))
                && matches!(&tokens[index - 1], TokenTree::Ident(_));
            let mut next_module_dir = module_dir.to_string();
            if module_body {
                if let Some(TokenTree::Ident(module_name)) = tokens.get(index - 1) {
                    next_module_dir = join_module_dir(module_dir, &ident_name(module_name));
                }
                for name in macro_use_module_macro_names(tokens, index, mode) {
                    shadow_local_macro(&mut aliases, &name);
                }
            }
            let child_aliases = if module_body {
                child_module_aliases(&module_aliases, &aliases)
            } else {
                aliases.clone()
            };
            let child_module_aliases_arg = if module_body { None } else { Some(&module_aliases) };
            collect_include_tokens(
                &group.stream().into_iter().collect::<Vec<_>>(),
                source_rel,
                &next_module_dir,
                context,
                &child_aliases,
                child_module_aliases_arg,
                &macro_defs,
                expansion_depth,
                env,
                edges,
                targets,
                None,
            );
        }
        index += 1;
    }
    if let Some(top_aliases) = top_aliases {
        *top_aliases = aliases;
    }
}
