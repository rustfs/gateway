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
use std::rc::Rc;

use proc_macro2::TokenTree;

use super::alias_paths::resolve_local_macro_invocation;
use super::attribute_includes::collect_attribute_includes;
use super::cfg_polarity::{GateState, combine_gate_states};
use super::cfg_scan::{attribute_start, ident_is, ident_name, is_preceded_by_double_colon};
use super::include_aliases::MACRO_ALIAS_PREFIX;
use super::include_aliases::{
    GateMode as IncludeGateMode, LOCAL_SHADOW, attribute_emits_ident, attribute_gate_state, child_module_aliases,
    collect_include_aliases_with_gate_at, defined_macro_name, inline_module_macro_names, is_evaluating_macro,
    macro_use_module_macro_names, out_of_line_macro_use_module, resolve_include_macro_path_at, shadow_all_include_macros,
    shadow_local_macro,
};
use super::include_syntax::{inline_module_path_dir, item_is_extern_crate, path_attribute_base, source_is_test_only};
use super::macro_expand::{MacroDef, parse_macro_rules_definition, parse_macro_rules_item};
use super::module_macros;
use super::module_scope::{
    ModuleEdge, ScanEnv, collect_inline_module_macro_defs, file_module_dir, is_crate_root_file, item_out_of_line_mod_name,
    join_module_dir, macro_use_names_for_module, module_file_candidates,
};
use super::path_targets::{EvalContext, evaluate_include_path_with, item_end, path_attribute_targets};
use super::rust_source::tokenize;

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

#[derive(Default, Clone)]
pub(super) struct FileIncludes {
    pub(super) code: Vec<(String, bool)>,
    pub(super) data: Vec<(String, bool)>,
    pub(super) unresolved: Vec<String>,
    pub(super) top_aliases: HashMap<String, String>,
}

#[cfg(test)]
pub(super) use super::static_targets::collect_include_targets;
pub(super) use super::static_targets::collect_include_targets_for_target;

#[allow(clippy::too_many_arguments)] // Per-file scan threads module context explicitly.
pub(super) fn collect_file_includes_scan(
    source: &str,
    source_rel: &str,
    module_dir_override: Option<&str>,
    baseline_test_only: bool,
    mode: IncludeGateMode<'_>,
    sources: Option<&HashMap<String, String>>,
    file_macro_names: Option<&HashMap<String, Vec<String>>>,
    file_macro_defs: Option<&HashMap<String, HashMap<String, MacroDef>>>,
    initial_aliases: HashMap<String, String>,
    initial_macro_defs: HashMap<String, MacroDef>,
    root: Option<&std::path::Path>,
    edges: &mut Vec<ModuleEdge>,
) -> Result<FileIncludes, String> {
    let mut includes = FileIncludes::default();
    let tokens = tokenize(source).map_err(|error| format!("{source_rel}: cannot tokenize Rust source: {error}"))?;
    let context = if baseline_test_only {
        GateState::TestOnly
    } else {
        GateState::Normal
    };
    let module_dir = module_dir_override.map_or_else(|| file_module_dir(source_rel), str::to_string);
    let module_path = String::new();
    let env = ScanEnv {
        mode,
        _sources: sources,
        file_macro_names,
        file_macro_defs,
        root,
    };
    let mut initial_macro_defs = initial_macro_defs;
    collect_inline_module_macro_defs(&tokens, mode, "", &mut initial_macro_defs);
    module_macros::load_out_of_line_defs(&tokens, &module_dir, &module_path, file_macro_defs, &mut initial_macro_defs);
    module_macros::collect_macro_reexports(&tokens, &mut initial_macro_defs);
    let mut top_aliases = HashMap::new();
    collect_include_tokens(
        &tokens,
        source_rel,
        &module_dir,
        &module_path,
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
    module_path: &str,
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
    let mut local_macro_aliases: Option<HashMap<String, String>> = None;
    let has_use = tokens
        .iter()
        .any(|token| matches!(token, TokenTree::Ident(ident) if ident_is(ident, "use")));
    {
        let mut inline_defs = HashMap::new();
        collect_inline_module_macro_defs(tokens, mode, module_path, &mut inline_defs);
        if !inline_defs.is_empty() {
            let defs = Rc::make_mut(&mut macro_defs);
            for (name, def) in inline_defs {
                defs.entry(name).or_insert(def);
            }
        }
    }
    collect_include_aliases_with_gate_at(tokens, &mut aliases, mode, module_path);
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
                        module_path,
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
                let path_base = path_attribute_base(source_rel, module_dir);
                let candidates = path_attribute_targets(&attributes, &path_base);
                if !candidates.is_empty() {
                    if let Some(defs_by_file) = env.file_macro_defs
                        && let Some(file_defs) = candidates.iter().find_map(|candidate| defs_by_file.get(candidate))
                    {
                        let defs = Rc::make_mut(&mut macro_defs);
                        for (name, def) in file_defs {
                            let key = module_macros::qualify_macro_key(module_path, &module_name, name);
                            defs.entry(key).or_insert_with(|| def.clone());
                        }
                    }
                    let child_module_path = if module_path.is_empty() {
                        module_name.clone()
                    } else {
                        format!("{module_path}::{module_name}")
                    };
                    edges.push(ModuleEdge {
                        parent: source_rel.to_string(),
                        module_name,
                        module_path: child_module_path,
                        path_mounted: true,
                        candidates,
                        aliases: child_module_aliases(&module_aliases, &aliases),
                        macro_defs: (*macro_defs).clone(),
                        include: false,
                    });
                }
            }
            if !matches!(effective, GateState::Dead | GateState::Unknown) {
                collect_include_tokens(
                    &tokens[current..end],
                    source_rel,
                    module_dir,
                    module_path,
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
            let shadow_active = match mode {
                IncludeGateMode::ActualPolarity { .. }
                | IncludeGateMode::ProbePolarity { .. }
                | IncludeGateMode::ProbePolarityDebug { .. } => !matches!(effective, GateState::Dead | GateState::Unknown),
                _ => match effective {
                    GateState::Dead => false,
                    GateState::Normal | GateState::Unknown => true,
                    GateState::TestOnly => source_is_test_only(source_rel),
                    GateState::NormalOnly => !source_is_test_only(source_rel),
                },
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
                    && let Some(names) = path_attribute_targets(&attributes, &path_attribute_base(source_rel, module_dir))
                        .into_iter()
                        .find_map(|candidate| env.file_macro_names.and_then(|names| names.get(&candidate).cloned()))
                        .or_else(|| macro_use_names_for_module(module_dir, &module_name, env.file_macro_names))
                {
                    for name in names {
                        shadow_local_macro(&mut aliases, &name);
                        if is_module_scope {
                            shadow_local_macro(&mut module_aliases, &name);
                        }
                    }
                    if let Some(defs_by_file) = env.file_macro_defs {
                        let mut candidates = path_attribute_targets(&attributes, &path_attribute_base(source_rel, module_dir));
                        candidates.extend(module_file_candidates(module_dir, &module_name));
                        for candidate in candidates {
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
                } else if !item_is_extern_crate(&tokens[current..end]) {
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
                if let Some(defs_by_file) = env.file_macro_defs
                    && let Some(file_defs) = module_file_candidates(module_dir, &module_name)
                        .into_iter()
                        .find_map(|candidate| defs_by_file.get(&candidate))
                {
                    let defs = Rc::make_mut(&mut macro_defs);
                    for (name, def) in file_defs {
                        let key = module_macros::qualify_macro_key(module_path, &module_name, name);
                        defs.entry(key).or_insert_with(|| def.clone());
                    }
                }
                let snapshot = child_module_aliases(&module_aliases, &aliases);
                let child_module_path = if module_path.is_empty() {
                    module_name.clone()
                } else {
                    format!("{module_path}::{module_name}")
                };
                edges.push(ModuleEdge {
                    parent: source_rel.to_string(),
                    module_name: module_name.clone(),
                    module_path: child_module_path,
                    path_mounted: false,
                    candidates: module_file_candidates(module_dir, &module_name),
                    aliases: snapshot,
                    macro_defs: (*macro_defs).clone(),
                    include: false,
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
                let mut expanded_ok = false;
                if expansion_depth < 16
                    && let Some(def) = macro_defs.get(&target)
                    && let Some(expanded) = def.expand(&arguments)
                {
                    expanded_ok = true;
                    collect_include_tokens(
                        &expanded,
                        source_rel,
                        module_dir,
                        module_path,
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
                if !expanded_ok {
                    collect_include_tokens(
                        &arguments,
                        source_rel,
                        module_dir,
                        module_path,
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
                index += name_offset + 3;
                continue;
            }
            if let Some(resolved) = resolve_include_macro_path_at(tokens, index, &aliases, &module_aliases, module_path)
                && matches!(tokens.get(index + resolved.name_offset + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + resolved.name_offset + 2)
            {
                let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                let crate_rel = super::paths::crate_dir_for(source_rel);
                let eval_context = EvalContext {
                    aliases: &aliases,
                    macro_defs: &macro_defs,
                    root: env.root,
                    module_path,
                    crate_rel: crate_rel.as_deref(),
                    code_include: resolved.resolved == "include",
                };
                if resolved.resolved == "include" {
                    collect_include_tokens(
                        &arguments,
                        source_rel,
                        module_dir,
                        module_path,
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
                match evaluate_include_path_with(&arguments, source_rel, &eval_context) {
                    Some(normalized) => {
                        let test_only = context == GateState::TestOnly;
                        if resolved.resolved == "include" {
                            let mut edge_aliases = aliases.clone();
                            for (name, value) in &module_aliases {
                                if name.starts_with("crate::") || name.starts_with("super::") || name.starts_with("self::") {
                                    edge_aliases.entry(name.clone()).or_insert_with(|| value.clone());
                                }
                            }
                            edges.push(ModuleEdge {
                                parent: source_rel.to_string(),
                                module_name: String::new(),
                                module_path: module_path.to_string(),
                                path_mounted: false,
                                candidates: vec![normalized.clone()],
                                aliases: edge_aliases,
                                macro_defs: (*macro_defs).clone(),
                                include: true,
                            });
                            targets.code.push((normalized, test_only));
                        } else {
                            targets.data.push((normalized, test_only));
                        }
                    }
                    None => {
                        targets.unresolved.push(resolved.resolved);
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
                if let Some(qualified) = module_macros::resolve_qualified_macro_key(tokens, index, module_path, &macro_defs)
                    && let Some(def) = macro_defs.get(&qualified)
                {
                    let mut expanded_ok = false;
                    if expansion_depth < 16
                        && let Some(expanded) = def.expand(&arguments)
                    {
                        expanded_ok = true;
                        collect_include_tokens(
                            &expanded,
                            source_rel,
                            module_dir,
                            module_path,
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
                    if !expanded_ok {
                        collect_include_tokens(
                            &arguments,
                            source_rel,
                            module_dir,
                            module_path,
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
                let alias_target = aliases
                    .get(&name)
                    .and_then(|value| value.strip_prefix(MACRO_ALIAS_PREFIX))
                    .map(str::to_string);
                let mut expansion_name = alias_target.unwrap_or_else(|| name.clone());
                let alias_allows = aliases
                    .get(&name)
                    .is_none_or(|value| value.as_str() == LOCAL_SHADOW || value.starts_with(MACRO_ALIAS_PREFIX));
                let mut has_def = alias_allows && macro_defs.contains_key(&expansion_name);
                if !has_def && !macro_defs.is_empty() && !is_preceded_by_double_colon(tokens, index) && has_use {
                    let aliases_map =
                        local_macro_aliases.get_or_insert_with(|| module_macros::collect_local_macro_path_aliases(tokens));
                    if let Some(original) = aliases_map.get(&name).cloned()
                        && aliases.get(&name).is_none_or(|value| {
                            value.is_empty() || value.as_str() == LOCAL_SHADOW || value.starts_with(MACRO_ALIAS_PREFIX)
                        })
                    {
                        let qualified = if module_path.is_empty() {
                            original.clone()
                        } else {
                            format!("{module_path}::{original}")
                        };
                        let resolved = macro_defs
                            .contains_key(original.as_str())
                            .then(|| original.clone())
                            .or_else(|| macro_defs.contains_key(&qualified).then_some(qualified))
                            .or_else(|| {
                                let mut matches = macro_defs
                                    .keys()
                                    .filter(|key| key.rsplit_once("::").is_some_and(|(_, leaf)| leaf == original));
                                let first = matches.next()?.clone();
                                matches.next().is_none().then_some(first)
                            });
                        if let Some(resolved) = resolved {
                            expansion_name = resolved;
                            has_def = true;
                        }
                    }
                }
                if !is_preceded_by_double_colon(tokens, index)
                    && has_def
                    && let Some(def) = macro_defs.get(&expansion_name)
                {
                    let mut expanded_ok = false;
                    if expansion_depth < 16
                        && let Some(expanded) = def.expand(&arguments)
                    {
                        expanded_ok = true;
                        collect_include_tokens(
                            &expanded,
                            source_rel,
                            module_dir,
                            module_path,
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
                    if !expanded_ok {
                        collect_include_tokens(
                            &arguments,
                            source_rel,
                            module_dir,
                            module_path,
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
                if is_evaluating_macro(&name) && !aliases.contains_key(&name) && !is_preceded_by_double_colon(tokens, index) {
                    collect_include_tokens(
                        &arguments,
                        source_rel,
                        module_dir,
                        module_path,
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
            let mut next_module_path = module_path.to_string();
            if module_body {
                if let Some(TokenTree::Ident(module_name)) = tokens.get(index - 1) {
                    let name = ident_name(module_name);
                    next_module_dir = if let Some(path) = inline_module_path_dir(tokens, index - 2, mode) {
                        let base = path_attribute_base(source_rel, module_dir);
                        let joined = if base.is_empty() { path } else { format!("{base}/{path}") };
                        super::paths::normalize_components(std::path::Path::new(&joined))
                            .unwrap_or_else(|| join_module_dir(module_dir, &name))
                    } else {
                        join_module_dir(module_dir, &name)
                    };
                    next_module_path = if module_path.is_empty() {
                        name
                    } else {
                        format!("{module_path}::{name}")
                    };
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
                &next_module_path,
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
