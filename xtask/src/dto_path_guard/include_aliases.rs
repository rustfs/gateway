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

//! Include-alias and macro_use shadow tracking for the DTO path guard.
//!
//! Responsible for: tracking `std`/`core` include macro aliases per lexical scope, clearing
//! aliases shadowed by explicit `use` bindings or globs, and listing macro_rules names exported
//! by `#[macro_use] mod` items. NOT responsible for: tokenizing sources, evaluating cfg gates, or
//! resolving include paths. Upstream: token streams in a single scope. Downstream: `cfg_scan.rs`,
//! `build_includes.rs`, `path_targets.rs`, and `macro_guard.rs`.

use std::collections::{HashMap, HashSet};

use proc_macro2::{Delimiter, TokenTree};

use super::alias_paths::{
    collect_inline_module_aliases, expand_root_alias_path, parse_use_tree, path_root_blocked, shadow_local_path,
    trusted_std_include_path,
};
use super::cfg_polarity::{
    GateState, TargetCfg, combine_gate_states, expression_active_at, gate_state_at_polarity, probe_gate_state,
};
use super::cfg_scan::{
    CfgExpr, attribute_start, cfg_always_false, ident_is, ident_name, is_double_colon, is_preceded_by_double_colon,
    is_preceded_by_ident_path, parse_cfg_expr, split_commas, tokens_contain_ident,
};

#[derive(Clone, Copy)]
pub(super) enum GateMode<'a> {
    ActualPolarity {
        target: &'a TargetCfg,
        crate_rel: Option<&'a str>,
        test_build: bool,
    },
    ProbePolarity {
        test_build: bool,
    },
    ProbeWidened,
}

impl GateMode<'_> {
    fn expression_state(self, expression: &CfgExpr) -> GateState {
        match self {
            Self::ActualPolarity {
                target,
                crate_rel,
                test_build,
            } => gate_state_at_polarity(expression, target, crate_rel, test_build),
            Self::ProbePolarity { test_build } => {
                if cfg_always_false(expression) {
                    GateState::Dead
                } else if expression_active_at(expression, test_build) {
                    GateState::Normal
                } else {
                    GateState::Dead
                }
            }
            Self::ProbeWidened => probe_gate_state(expression),
        }
    }
}

pub(super) fn cfg_gate(tokens: &[TokenTree], mode: GateMode<'_>) -> GateState {
    parse_cfg_expr(tokens).map_or(GateState::Unknown, |expression| mode.expression_state(&expression))
}

fn conditional_cfg_attr_state(predicate: GateState, payload: GateState) -> GateState {
    use GateState::{Dead, Normal, NormalOnly, TestOnly, Unknown};
    if payload == Normal || predicate == Dead {
        return Normal;
    }
    match (predicate, payload) {
        (Normal, state) => state,
        (NormalOnly, NormalOnly) => Normal,
        (NormalOnly, Dead | TestOnly) => TestOnly,
        (TestOnly, NormalOnly | Dead) => NormalOnly,
        (TestOnly, TestOnly) => Normal,
        _ => Unknown,
    }
}

pub(super) fn attribute_gate_state(tokens: &[TokenTree], mode: GateMode<'_>) -> GateState {
    match tokens.first() {
        Some(TokenTree::Punct(punct)) if punct.as_char() == '$' => GateState::Unknown,
        Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg") => {
            let Some(TokenTree::Group(group)) = tokens.get(1) else {
                return GateState::Unknown;
            };
            if group.delimiter() != Delimiter::Parenthesis {
                return GateState::Unknown;
            }
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            cfg_gate(&arguments, mode)
        }
        Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg_attr") => {
            let Some(TokenTree::Group(group)) = tokens.get(1) else {
                return GateState::Unknown;
            };
            if group.delimiter() != Delimiter::Parenthesis {
                return GateState::Unknown;
            }
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            let parts = split_commas(&arguments);
            let Some(predicate) = parts.first() else {
                return GateState::Unknown;
            };
            let predicate_state = cfg_gate(predicate, mode);
            let mut payload_state = GateState::Normal;
            for attribute in parts.iter().skip(1) {
                if attribute.is_empty() {
                    continue;
                }
                payload_state = combine_gate_states(payload_state, attribute_gate_state(attribute, mode));
            }
            conditional_cfg_attr_state(predicate_state, payload_state)
        }
        _ => GateState::Normal,
    }
}

fn attribute_effective_state(inner: &[TokenTree], mode: GateMode<'_>) -> GateState {
    let mut state = attribute_gate_state(inner, mode);
    if matches!(mode, GateMode::ProbeWidened)
        && matches!(inner.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg"))
        && let Some(TokenTree::Group(arguments)) = inner.get(1)
        && arguments.delimiter() == Delimiter::Parenthesis
    {
        let predicate: Vec<TokenTree> = arguments.stream().into_iter().collect();
        if parse_cfg_expr(&predicate).is_some_and(|expression| cfg_always_false(&expression)) {
            state = GateState::Dead;
        }
    }
    state
}

fn cfg_tokens_state(tokens: &[TokenTree], mode: GateMode<'_>) -> GateState {
    if parse_cfg_expr(tokens).is_some_and(|expression| cfg_always_false(&expression)) {
        return GateState::Dead;
    }
    cfg_gate(tokens, mode)
}

pub(super) fn attribute_emits_ident(tokens: &[TokenTree], expected: &str, mode: GateMode<'_>) -> bool {
    let Some(TokenTree::Ident(ident)) = tokens.first() else {
        return false;
    };
    if ident_is(ident, expected) {
        return true;
    }
    if !ident_is(ident, "cfg_attr") {
        return false;
    }
    let Some(TokenTree::Group(group)) = tokens.get(1) else {
        return false;
    };
    if group.delimiter() != Delimiter::Parenthesis {
        return false;
    }
    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
    let parts = split_commas(&arguments);
    let Some(predicate) = parts.first() else {
        return false;
    };
    if cfg_tokens_state(predicate, mode) == GateState::Dead {
        return false;
    }
    parts
        .iter()
        .skip(1)
        .any(|attribute| attribute_emits_ident(attribute, expected, mode))
}

pub(super) fn preceding_attribute_gate(tokens: &[TokenTree], item_index: usize, mode: GateMode<'_>) -> GateState {
    let mut cursor = item_index;
    if cursor >= 2
        && matches!(tokens.get(cursor - 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
        && matches!(tokens.get(cursor - 2), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub"))
    {
        cursor -= 2;
    } else if cursor >= 1 && matches!(tokens.get(cursor - 1), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub")) {
        cursor -= 1;
    }
    let mut state = GateState::Normal;
    while cursor >= 2
        && matches!(tokens.get(cursor - 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket)
        && matches!(tokens.get(cursor - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == '#')
    {
        let Some(TokenTree::Group(group)) = tokens.get(cursor - 1) else {
            break;
        };
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        let attribute_state = attribute_effective_state(&inner, mode);
        state = combine_gate_states(state, attribute_state);
        cursor -= 2;
    }
    state
}

pub(super) const INCLUDE_MACROS: [&str; 3] = ["include", "include_str", "include_bytes"];
const EVALUATING_MACROS: [&str; 19] = [
    "assert",
    "assert_eq",
    "assert_ne",
    "concat",
    "dbg",
    "eprint",
    "eprintln",
    "format",
    "format_args",
    "matches",
    "panic",
    "print",
    "println",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];
pub(super) const LOCAL_SHADOW: &str = "\u{0}local-macro-shadow";
pub(super) const LOCAL_PATH_SHADOW: &str = "\u{0}local-path-shadow";
pub(super) const ROOT_ALIAS_PREFIX: &str = "\u{0}root-alias:";
pub(super) const MACRO_ALIAS_PREFIX: &str = "\u{0}macro-alias:";

pub(super) fn is_include_macro_alias(value: &str) -> bool {
    INCLUDE_MACROS.contains(&value)
}

pub(super) fn shadow_local_macro(aliases: &mut HashMap<String, String>, name: &str) {
    aliases.insert(name.to_string(), LOCAL_SHADOW.to_string());
}

pub(super) fn shadow_all_include_macros(aliases: &mut HashMap<String, String>) {
    for name in INCLUDE_MACROS.into_iter().chain(EVALUATING_MACROS) {
        shadow_local_macro(aliases, name);
    }
}

pub(super) fn merge_alias_maps(target: &mut HashMap<String, String>, source: &HashMap<String, String>) -> bool {
    let mut changed = false;
    for (name, incoming) in source {
        match target.get(name) {
            None => {
                target.insert(name.clone(), incoming.clone());
                changed = true;
            }
            Some(existing) if existing == incoming => {}
            Some(existing) => {
                let merged = if existing == LOCAL_SHADOW || incoming == LOCAL_SHADOW {
                    LOCAL_SHADOW.to_string()
                } else if is_include_macro_alias(existing) && is_include_macro_alias(incoming) && existing == incoming {
                    existing.clone()
                } else {
                    String::new()
                };
                if &merged != existing {
                    target.insert(name.clone(), merged);
                    changed = true;
                }
            }
        }
    }
    changed
}

pub(super) fn is_evaluating_macro(name: &str) -> bool {
    EVALUATING_MACROS.contains(&name)
}

fn compact_aliases(aliases: &mut HashMap<String, String>) {
    aliases.retain(|key, value| {
        if is_include_macro_alias(value)
            || matches!(value.as_str(), "concat" | "env")
            || value.starts_with(ROOT_ALIAS_PREFIX)
            || value.starts_with(MACRO_ALIAS_PREFIX)
        {
            return true;
        }
        let last = key.rsplit("::").next().unwrap_or(key);
        let relevant = INCLUDE_MACROS.contains(&last)
            || EVALUATING_MACROS.contains(&last)
            || matches!(key.as_str(), "std" | "core")
            || key.starts_with("std::")
            || key.starts_with("core::");
        if !relevant {
            return false;
        }
        value.as_str() == LOCAL_SHADOW || value.as_str() == LOCAL_PATH_SHADOW || value.is_empty()
    });
}

pub(super) fn collect_include_aliases(tokens: &[TokenTree], aliases: &mut HashMap<String, String>) {
    collect_include_aliases_inner(tokens, aliases, false, GateMode::ProbeWidened);
}

pub(super) fn collect_include_aliases_with_gate(tokens: &[TokenTree], aliases: &mut HashMap<String, String>, mode: GateMode<'_>) {
    collect_include_aliases_inner(tokens, aliases, false, mode);
}

pub(super) fn collect_macro_export_names(tokens: &[TokenTree], names: &mut HashSet<String>, mode: GateMode<'_>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if attribute_start(tokens, index).is_some() {
            let mut current = index;
            let mut has_macro_export = false;
            let mut gate = GateState::Normal;
            while let Some((group_index, _, _)) = attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    if attribute_emits_ident(&inner, "macro_export", mode) {
                        has_macro_export = true;
                    }
                    gate = combine_gate_states(gate, attribute_effective_state(&inner, mode));
                }
                current = group_index + 1;
            }
            if has_macro_export
                && gate != GateState::Dead
                && matches!(tokens.get(current), Some(TokenTree::Ident(ident)) if ident_is(ident, "macro_rules"))
                && matches!(tokens.get(current + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Ident(name)) = tokens.get(current + 2)
                && matches!(tokens.get(current + 3), Some(TokenTree::Group(_)))
            {
                names.insert(ident_name(name));
            }
            index = current;
            continue;
        }
        if let Some(TokenTree::Group(group)) = tokens.get(index) {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_macro_export_names(&inner, names, mode);
        }
        index += 1;
    }
}

pub(super) fn defined_macro_name(item: &[TokenTree]) -> Option<String> {
    let mut index = 0usize;
    if matches!(item.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub")) {
        index += 1;
        if matches!(item.get(index), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
            index += 1;
        }
    }
    if matches!(item.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "macro_rules"))
        && matches!(item.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
        && let Some(TokenTree::Ident(name)) = item.get(index + 2)
        && matches!(item.get(index + 3), Some(TokenTree::Group(_)))
    {
        return Some(ident_name(name));
    }
    None
}

fn collect_include_aliases_inner(
    tokens: &[TokenTree],
    aliases: &mut HashMap<String, String>,
    force_conditional: bool,
    mode: GateMode<'_>,
) {
    for index in 0..tokens.len().saturating_sub(1) {
        let (Some(TokenTree::Ident(keyword)), Some(TokenTree::Ident(name))) = (tokens.get(index), tokens.get(index + 1)) else {
            continue;
        };
        if ident_is(keyword, "mod") && matches!(ident_name(name).as_str(), "std" | "core") {
            let gate = preceding_attribute_gate(tokens, index, mode);
            if gate != GateState::Dead {
                shadow_local_path(aliases, &ident_name(name));
            }
        }
    }
    let inherited_scan = aliases.clone();
    let mut clauses: Vec<(Vec<TokenTree>, bool)> = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "use")
            && !matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '<')
        {
            let mut cursor = index + 1;
            while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
                cursor += 1;
            }
            let gate = preceding_attribute_gate(tokens, index, mode);
            if gate != GateState::Dead {
                let conditional = force_conditional || !matches!(gate, GateState::Normal);
                clauses.push((tokens[index + 1..cursor].to_vec(), conditional));
            }
            index = cursor.saturating_add(1);
            continue;
        }
        index += 1;
    }
    let mut bound_std_core = HashSet::new();
    for (clause, _) in &clauses {
        let mut dummy = HashMap::new();
        let mut dummy_globs = Vec::new();
        let mut clause_index = 0usize;
        parse_use_tree(clause, &mut clause_index, &[], &mut dummy, &mut dummy_globs, true, &inherited_scan);
        for name in dummy.keys() {
            if matches!(name.as_str(), "std" | "core") {
                bound_std_core.insert(name.clone());
            }
        }
    }
    for name in bound_std_core {
        shadow_local_path(aliases, &name);
    }
    let mut modules = HashMap::new();
    collect_inline_module_aliases(tokens, aliases, mode, &mut modules);
    let mut inherited_aliases = aliases.clone();
    for (name, value) in &modules {
        inherited_aliases.entry(name.clone()).or_insert_with(|| value.clone());
    }
    let mut explicit: HashMap<String, Option<String>> = HashMap::new();
    let mut globs: Vec<Vec<String>> = Vec::new();
    for _ in 0..=clauses.len() {
        let mut next_explicit = HashMap::new();
        let mut next_globs = Vec::new();
        for (clause, conditional) in &clauses {
            let mut lookup = inherited_aliases.clone();
            for (name, value) in &explicit {
                lookup.insert(name.clone(), value.clone().unwrap_or_default());
            }
            super::alias_paths::propagate_module_renames(&mut lookup);
            let mut clause_index = 0usize;
            parse_use_tree(clause, &mut clause_index, &[], &mut next_explicit, &mut next_globs, *conditional, &lookup);
        }
        if next_explicit == explicit && next_globs == globs {
            break;
        }
        explicit = next_explicit;
        globs = next_globs;
    }
    let explicit_names: HashSet<String> = explicit.keys().cloned().collect();
    for (name, original) in explicit {
        if aliases.get(&name).is_some_and(|value| value.as_str() == LOCAL_SHADOW) {
            continue;
        }
        aliases.insert(name, original.unwrap_or_default());
    }
    for (name, value) in &modules {
        aliases.entry(name.clone()).or_insert_with(|| value.clone());
    }
    super::alias_paths::propagate_module_renames(aliases);
    let mut glob_bindings: HashMap<String, String> = HashMap::new();
    let mut unknown_glob = false;
    for glob in &globs {
        if glob.first().is_some_and(|segment| segment == "super") && glob.iter().all(|segment| segment == "super") {
            let prefix = "super::".repeat(glob.len());
            for (name, value) in &inherited_aliases {
                if let Some(imported) = name.strip_prefix(&prefix)
                    && !imported.contains("::")
                {
                    glob_bindings.insert(imported.to_string(), value.clone());
                }
            }
            continue;
        }
        if glob.is_empty() || (glob.len() == 1 && glob[0] == "self") {
            for (name, value) in &inherited_aliases {
                if !name.contains("::") {
                    glob_bindings.insert(name.clone(), value.clone());
                }
            }
            continue;
        }
        let mut module_path = glob.clone();
        if matches!(module_path.first().map(String::as_str), Some("crate" | "self")) && module_path.len() > 1 {
            module_path.remove(0);
        }
        let prefix = format!("{}::", module_path.join("::"));
        let mut matched = false;
        for (name, value) in aliases.iter().chain(modules.iter()) {
            if let Some(imported) = name.strip_prefix(&prefix)
                && !imported.contains("::")
            {
                glob_bindings.insert(imported.to_string(), value.clone());
                matched = true;
            }
        }
        if !matched {
            unknown_glob = true;
        }
    }
    if unknown_glob {
        aliases.retain(|name, value| {
            explicit_names.contains(name)
                || value.as_str() == LOCAL_SHADOW
                || name.starts_with("super::")
                || name.starts_with("crate::")
        });
    }
    for (name, value) in glob_bindings {
        if explicit_names.contains(&name) || aliases.get(&name).is_some_and(|existing| existing.as_str() == LOCAL_SHADOW) {
            continue;
        }
        aliases.entry(name).or_insert(value);
    }
    compact_aliases(aliases);
}

pub(super) fn child_module_aliases(
    module_parent: &HashMap<String, String>,
    current_aliases: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut child = HashMap::new();
    for (name, value) in module_parent {
        if name.starts_with("crate::") {
            child.insert(name.clone(), value.clone());
        } else {
            child.insert(format!("super::{name}"), value.clone());
        }
    }
    for (name, value) in current_aliases {
        if value.as_str() == LOCAL_SHADOW && !name.starts_with("super::") && !name.contains("::") {
            child.insert(name.clone(), value.clone());
        }
    }
    child
}

pub(super) struct IncludeMacroPath {
    pub(super) resolved: String,
    pub(super) name_offset: usize,
}

pub(super) fn resolve_include_macro_path(
    tokens: &[TokenTree],
    index: usize,
    aliases: &HashMap<String, String>,
    module_aliases: &HashMap<String, String>,
) -> Option<IncludeMacroPath> {
    let TokenTree::Ident(first) = tokens.get(index)? else {
        return None;
    };
    let mut segments = vec![ident_name(first)];
    let mut name_index = index;
    let mut cursor = index + 1;
    while is_double_colon(tokens, cursor) {
        let Some(TokenTree::Ident(segment)) = tokens.get(cursor + 2) else {
            break;
        };
        segments.push(ident_name(segment));
        name_index = cursor + 2;
        cursor += 3;
    }
    let name_offset = name_index - index;
    let last = segments.last()?.clone();
    if segments.len() == 1 {
        if is_preceded_by_double_colon(tokens, index) {
            return None;
        }
        if let Some(original) = aliases.get(&last) {
            return is_include_macro_alias(original).then(|| IncludeMacroPath {
                resolved: original.clone(),
                name_offset: 0,
            });
        }
        return is_include_macro_alias(&last).then_some(IncludeMacroPath {
            resolved: last,
            name_offset: 0,
        });
    }
    let joined = segments.join("::");
    let joined_lookup = |map: &HashMap<String, String>| -> Option<Option<String>> {
        map.get(&joined)
            .map(|value| is_include_macro_alias(value).then(|| value.clone()))
    };
    if segments[0] == "self" && segments.len() == 2 {
        let original = module_aliases.get(&last)?;
        return is_include_macro_alias(original).then(|| IncludeMacroPath {
            resolved: original.clone(),
            name_offset,
        });
    }
    if segments[0] == "super" {
        if segments[1..segments.len() - 1].iter().all(|segment| segment == "super") {
            let key = format!("{}{}", "super::".repeat(segments.len() - 1), last);
            if let Some(original) = module_aliases.get(&key) {
                return is_include_macro_alias(original).then(|| IncludeMacroPath {
                    resolved: original.clone(),
                    name_offset,
                });
            }
        }
        if let Some(found) = joined_lookup(module_aliases).or_else(|| joined_lookup(aliases)) {
            return found.map(|resolved| IncludeMacroPath { resolved, name_offset });
        }
    }
    if segments[0] == "crate" {
        let root_key = segments[1..].join("::");
        let crate_key = format!("crate::{root_key}");
        if let Some(found) = aliases
            .get(&crate_key)
            .or_else(|| module_aliases.get(&crate_key))
            .or_else(|| aliases.get(&root_key))
            .or_else(|| module_aliases.get(&root_key))
            && is_include_macro_alias(found)
        {
            return Some(IncludeMacroPath {
                resolved: found.clone(),
                name_offset,
            });
        }
    }
    if matches!(segments[0].as_str(), "super" | "crate" | "self") && segments.len() >= 3 {
        for prefix_len in (1..segments.len()).rev() {
            let prefix = segments[..prefix_len].join("::");
            if let Some(value) = aliases.get(&prefix).or_else(|| module_aliases.get(&prefix))
                && let Some(target) = value.strip_prefix(ROOT_ALIAS_PREFIX)
            {
                let mut expanded = vec![target.to_string()];
                expanded.extend(segments[prefix_len..].iter().cloned());
                if matches!(expanded.first().map(String::as_str), Some("std" | "core"))
                    && !is_preceded_by_ident_path(tokens, index)
                    && expanded.first().is_some_and(|root| !path_root_blocked(aliases, root))
                {
                    return trusted_std_include_path(&expanded).map(|resolved| IncludeMacroPath { resolved, name_offset });
                }
            }
        }
    }
    if let Some(found) = joined_lookup(aliases).or_else(|| joined_lookup(module_aliases)) {
        return found.map(|resolved| IncludeMacroPath { resolved, name_offset });
    }
    if let Some(expanded) = expand_root_alias_path(&segments, aliases)
        && matches!(expanded.first().map(String::as_str), Some("std" | "core"))
        && !is_preceded_by_ident_path(tokens, index)
        && expanded.first().is_some_and(|root| !path_root_blocked(aliases, root))
    {
        return trusted_std_include_path(&expanded).map(|resolved| IncludeMacroPath { resolved, name_offset });
    }
    if matches!(segments[0].as_str(), "std" | "core")
        && !is_preceded_by_ident_path(tokens, index)
        && !path_root_blocked(aliases, &segments[0])
    {
        let root = &segments[0];
        let root_trusted = match aliases.get(root) {
            None => true,
            Some(value) if value == LOCAL_SHADOW || is_include_macro_alias(value) => true,
            Some(value) => value.strip_prefix(ROOT_ALIAS_PREFIX) == Some(root.as_str()) && !path_root_blocked(aliases, root),
        };
        if root_trusted {
            return trusted_std_include_path(&segments).map(|resolved| IncludeMacroPath { resolved, name_offset });
        }
    }
    None
}

pub(super) fn macro_use_module_macro_names(tokens: &[TokenTree], group_index: usize, mode: GateMode<'_>) -> Vec<String> {
    if group_index < 2 {
        return Vec::new();
    }
    let Some(TokenTree::Group(group)) = tokens.get(group_index) else {
        return Vec::new();
    };
    if group.delimiter() != Delimiter::Brace {
        return Vec::new();
    }
    let mod_index = group_index - 2;
    if !matches!(tokens.get(mod_index), Some(TokenTree::Ident(ident)) if ident_is(ident, "mod")) {
        return Vec::new();
    }
    if !item_has_macro_use(tokens, mod_index) {
        return Vec::new();
    }
    let body: Vec<TokenTree> = group.stream().into_iter().collect();
    collect_macro_use_export_names(&body, mode)
}

pub(super) fn inline_module_macro_names(item: &[TokenTree], mode: GateMode<'_>) -> Option<Vec<String>> {
    let mut index = 0usize;
    if matches!(item.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub")) {
        index += 1;
        if matches!(item.get(index), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
            index += 1;
        }
    }
    if !matches!(item.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "mod")) {
        return None;
    }
    index += 1;
    if !matches!(item.get(index), Some(TokenTree::Ident(_))) {
        return None;
    }
    index += 1;
    let Some(TokenTree::Group(group)) = item.get(index) else {
        return None;
    };
    if group.delimiter() != Delimiter::Brace {
        return None;
    }
    let body: Vec<TokenTree> = group.stream().into_iter().collect();
    Some(collect_macro_use_export_names(&body, mode))
}

pub(super) fn out_of_line_macro_use_module(tokens: &[TokenTree], mod_index: usize) -> bool {
    matches!(tokens.get(mod_index), Some(TokenTree::Ident(ident)) if ident_is(ident, "mod"))
        && matches!(tokens.get(mod_index + 1), Some(TokenTree::Ident(_)))
        && matches!(tokens.get(mod_index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ';')
        && item_has_macro_use(tokens, mod_index)
}

pub(super) fn item_has_macro_use(tokens: &[TokenTree], mod_index: usize) -> bool {
    let mut attr_end = mod_index;
    if attr_end >= 2
        && matches!(tokens.get(attr_end - 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
        && matches!(tokens.get(attr_end - 2), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub"))
    {
        attr_end -= 2;
    } else if attr_end >= 1 && matches!(tokens.get(attr_end - 1), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub")) {
        attr_end -= 1;
    }
    let mut has_macro_use = false;
    loop {
        if attr_end >= 2
            && matches!(tokens.get(attr_end - 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket)
            && matches!(tokens.get(attr_end - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == '#')
        {
            if let Some(TokenTree::Group(group)) = tokens.get(attr_end - 1) {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if tokens_contain_ident(&inner, "macro_use") {
                    has_macro_use = true;
                }
            }
            attr_end -= 2;
            continue;
        }
        break;
    }
    has_macro_use
}

pub(super) fn collect_macro_use_export_names(tokens: &[TokenTree], mode: GateMode<'_>) -> Vec<String> {
    let mut names = HashSet::new();
    collect_macro_use_names_in(tokens, mode, &mut names);
    let mut names: Vec<String> = names.into_iter().collect();
    names.sort();
    names
}

fn collect_macro_use_names_in(tokens: &[TokenTree], mode: GateMode<'_>, names: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            if ident_is(ident, "macro_rules")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Ident(name)) = tokens.get(index + 2)
                && matches!(tokens.get(index + 3), Some(TokenTree::Group(_)))
            {
                if preceding_attribute_gate(tokens, index, mode) != GateState::Dead {
                    names.insert(ident_name(name));
                }
                index += 4;
                continue;
            }
            if ident_is(ident, "mod")
                && matches!(tokens.get(index + 1), Some(TokenTree::Ident(_)))
                && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                && group.delimiter() == Delimiter::Brace
            {
                if preceding_attribute_gate(tokens, index, mode) != GateState::Dead && item_has_macro_use(tokens, index) {
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    collect_macro_use_names_in(&body, mode, names);
                }
                index += 3;
                continue;
            }
        }
        index += 1;
    }
}
