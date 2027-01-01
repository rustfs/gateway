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

//! Use-tree parsing and module-qualified alias resolution for the DTO path guard.
//!
//! Responsible for: parsing use bindings and globs, resolving root/std aliases and module export
//! tables, and collecting inline module macro exports. NOT responsible for: include path
//! evaluation, scanning tokens, or cfg gate widening. Upstream: token streams in one lexical
//! scope. Downstream: `include_aliases.rs`.

use std::collections::HashMap;

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_polarity::GateState;
use super::cfg_scan::{
    ident_is, ident_name, is_double_colon, is_preceded_by_double_colon, is_preceded_by_ident_path, split_commas,
};
use super::include_aliases::{
    GateMode, INCLUDE_MACROS, LOCAL_PATH_SHADOW, LOCAL_SHADOW, MACRO_ALIAS_PREFIX, ROOT_ALIAS_PREFIX, child_module_aliases,
    collect_include_aliases_with_gate_at, collect_macro_use_export_names, is_include_macro_alias, preceding_attribute_gate,
    shadow_local_macro,
};

fn keeps_macro_binding(value: &str) -> bool {
    is_include_macro_alias(value) || value.starts_with(ROOT_ALIAS_PREFIX) || value.starts_with(MACRO_ALIAS_PREFIX)
}

pub(super) fn shadow_local_path(aliases: &mut HashMap<String, String>, name: &str) {
    aliases.insert(name.to_string(), LOCAL_PATH_SHADOW.to_string());
}

pub(super) fn collect_extern_crate_aliases(tokens: &[TokenTree], mode: GateMode<'_>, out: &mut HashMap<String, String>) {
    let mut index = 0usize;
    while index + 2 < tokens.len() {
        if let TokenTree::Ident(keyword) = &tokens[index]
            && ident_is(keyword, "extern")
            && matches!(tokens.get(index + 1), Some(TokenTree::Ident(krate)) if ident_is(krate, "crate"))
            && let Some(TokenTree::Ident(root)) = tokens.get(index + 2)
            && preceding_attribute_gate(tokens, index, mode) != GateState::Dead
        {
            let root_name = ident_name(root);
            let alias_name = if matches!(tokens.get(index + 3), Some(TokenTree::Ident(as_keyword)) if ident_is(as_keyword, "as"))
                && let Some(TokenTree::Ident(alias)) = tokens.get(index + 4)
            {
                Some(ident_name(alias))
            } else {
                None
            };
            if matches!(root_name.as_str(), "std" | "core") {
                if let Some(alias_name) = alias_name {
                    out.insert(alias_name, format!("{ROOT_ALIAS_PREFIX}{root_name}"));
                }
            } else if let Some(alias_name) = alias_name
                && matches!(alias_name.as_str(), "std" | "core")
            {
                out.insert(alias_name, LOCAL_PATH_SHADOW.to_string());
            }
        }
        if let Some(TokenTree::Group(group)) = tokens.get(index) {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_extern_crate_aliases(&body, mode, out);
        }
        index += 1;
    }
}

pub(super) fn crate_rooted_key(module_path: &str, segments: &[String]) -> Option<String> {
    let first = segments.first()?;
    let mut path: Vec<String> = if module_path.is_empty() {
        Vec::new()
    } else {
        module_path.split("::").map(str::to_string).collect()
    };
    let relative: &[String] = match first.as_str() {
        "crate" => {
            path.clear();
            &segments[1..]
        }
        "self" => &segments[1..],
        "super" => {
            let mut index = 0usize;
            while segments.get(index).map(String::as_str) == Some("super") {
                path.pop()?;
                index += 1;
            }
            &segments[index..]
        }
        _ => segments,
    };
    path.extend(relative.iter().cloned());
    if path.is_empty() {
        return None;
    }
    Some(format!("crate::{}", path.join("::")))
}

pub(super) fn path_root_blocked(aliases: &HashMap<String, String>, root: &str) -> bool {
    aliases.get(root).is_some_and(|value| {
        if value.starts_with(ROOT_ALIAS_PREFIX) || is_include_macro_alias(value) || value == LOCAL_SHADOW {
            return false;
        }
        value.is_empty() || value == LOCAL_PATH_SHADOW || value.starts_with(MACRO_ALIAS_PREFIX)
    })
}

pub(super) fn expand_root_alias_path(path: &[String], aliases: &HashMap<String, String>) -> Option<Vec<String>> {
    let mut expanded = path.to_vec();
    for _ in 0..4 {
        let first = expanded.first()?;
        let Some(value) = aliases.get(first) else {
            break;
        };
        let Some(target) = value.strip_prefix(ROOT_ALIAS_PREFIX) else {
            break;
        };
        if target.is_empty() || expanded.len() > 8 {
            return None;
        }
        expanded[0] = target.to_string();
    }
    Some(expanded)
}

pub(super) fn collect_inline_module_aliases(
    tokens: &[TokenTree],
    parent_aliases: &HashMap<String, String>,
    mode: GateMode<'_>,
    module_path: &str,
    out: &mut HashMap<String, String>,
) {
    let mut visible = parent_aliases.clone();
    let mut top_level_exports: HashMap<String, String> = HashMap::new();
    let max_rounds = tokens.len().saturating_add(2).min(32);
    for _ in 0..max_rounds {
        let before = visible.len().saturating_add(out.len());
        let mut index = 0usize;
        while index + 2 < tokens.len() {
            let (Some(TokenTree::Ident(keyword)), Some(TokenTree::Ident(name)), Some(TokenTree::Group(group))) =
                (tokens.get(index), tokens.get(index + 1), tokens.get(index + 2))
            else {
                index += 1;
                continue;
            };
            if !ident_is(keyword, "mod") || group.delimiter() != Delimiter::Brace {
                index += 1;
                continue;
            }
            if preceding_attribute_gate(tokens, index, mode) == GateState::Dead {
                index += 3;
                continue;
            }
            let module_name = ident_name(name);
            let child_module_path = if module_path.is_empty() {
                module_name.clone()
            } else {
                format!("{module_path}::{module_name}")
            };
            let mut child = child_module_aliases(&visible, &visible);
            for (name, value) in &top_level_exports {
                child.insert(format!("crate::{name}"), value.clone());
            }
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_include_aliases_with_gate_at(&body, &mut child, mode, &child_module_path);
            for macro_name in collect_macro_use_export_names(&body, mode) {
                shadow_local_macro(&mut child, &macro_name);
            }
            for (name, value) in &child {
                if name.starts_with("super::") || name.starts_with("self::") || name.starts_with("crate::") {
                    continue;
                }
                let exported_value = if let Some(target) = value.strip_prefix(MACRO_ALIAS_PREFIX) {
                    if target.contains("::") {
                        format!("{MACRO_ALIAS_PREFIX}{target}")
                    } else {
                        format!("{MACRO_ALIAS_PREFIX}{module_name}::{target}")
                    }
                } else {
                    value.clone()
                };
                let key = format!("{module_name}::{name}");
                out.insert(key.clone(), exported_value.clone());
                visible.insert(key.clone(), exported_value.clone());
                let canonical = format!("crate::{child_module_path}::{name}");
                out.insert(canonical.clone(), exported_value.clone());
                visible.insert(canonical, exported_value.clone());
                top_level_exports.insert(key, exported_value);
            }
            index += 3;
        }
        if visible.len().saturating_add(out.len()) == before {
            break;
        }
    }
}

pub(super) fn propagate_module_renames(aliases: &mut HashMap<String, String>) {
    for _ in 0..8 {
        let snapshot: Vec<(String, String)> = aliases.iter().map(|(name, value)| (name.clone(), value.clone())).collect();
        let mut changed = false;
        for (binding, value) in &snapshot {
            let Some(target) = value.strip_prefix(MACRO_ALIAS_PREFIX) else {
                continue;
            };
            if target.is_empty() {
                continue;
            }
            let prefix = format!("{target}::");
            let copies: Vec<(String, String)> = aliases
                .iter()
                .filter_map(|(name, value)| {
                    let suffix = name.strip_prefix(&prefix)?;
                    (!suffix.is_empty()).then(|| (format!("{binding}::{suffix}"), value.clone()))
                })
                .collect();
            for (name, value) in copies {
                if let std::collections::hash_map::Entry::Vacant(slot) = aliases.entry(name) {
                    slot.insert(value);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)] // Use-tree parsing threads prefix, outputs, and lexical module context explicitly.
pub(super) fn parse_use_tree(
    tokens: &[TokenTree],
    index: &mut usize,
    prefix: &[String],
    explicit: &mut HashMap<String, Option<String>>,
    globs: &mut Vec<Vec<String>>,
    conditional: bool,
    inherited_aliases: &HashMap<String, String>,
    module_path: &str,
) {
    while is_double_colon(tokens, *index) {
        *index += 2;
    }
    if let Some(TokenTree::Group(group)) = tokens.get(*index) {
        if group.delimiter() == Delimiter::Brace {
            for part in split_commas(&group.stream().into_iter().collect::<Vec<_>>()) {
                if part.is_empty() {
                    continue;
                }
                let mut part_index = 0usize;
                parse_use_tree(
                    &part,
                    &mut part_index,
                    prefix,
                    explicit,
                    globs,
                    conditional,
                    inherited_aliases,
                    module_path,
                );
            }
        }
        *index += 1;
        return;
    }
    if matches!(tokens.get(*index), Some(TokenTree::Punct(punct)) if punct.as_char() == '*') {
        globs.push(prefix.to_vec());
        *index += 1;
        return;
    }
    let Some(TokenTree::Ident(ident)) = tokens.get(*index) else {
        return;
    };
    let name = ident_name(ident);
    *index += 1;
    let mut path = prefix.to_vec();
    if name != "self" {
        path.push(name.clone());
    }
    if is_double_colon(tokens, *index) {
        *index += 2;
        parse_use_tree(tokens, index, &path, explicit, globs, conditional, inherited_aliases, module_path);
        return;
    }
    let binding = if matches!(tokens.get(*index), Some(TokenTree::Ident(ident)) if ident_is(ident, "as"))
        && let Some(TokenTree::Ident(alias)) = tokens.get(*index + 1)
    {
        *index += 2;
        ident_name(alias)
    } else if name == "self" {
        prefix.last().cloned().unwrap_or_else(|| "self".to_string())
    } else {
        name
    };
    let resolved = resolve_use_binding(&binding, &path, inherited_aliases, module_path);
    if conditional {
        if matches!(binding.as_str(), "std" | "core") {
            let value = match resolved {
                Some(resolved) if is_include_macro_alias(&resolved) => resolved,
                _ => format!("{ROOT_ALIAS_PREFIX}{binding}"),
            };
            explicit.insert(binding, Some(value));
        } else if INCLUDE_MACROS.contains(&binding.as_str()) {
            if let Some(resolved) = resolved
                && is_include_macro_alias(&resolved)
            {
                explicit.insert(binding, Some(resolved));
            }
        } else {
            // Keep conditional non-include aliases conservative: they may resolve to a
            // non-include macro in one polarity and must not poison the other world's resolution.
            explicit.insert(binding, None);
        }
        return;
    }
    if let Some(resolved) = resolved {
        explicit.insert(binding, Some(resolved));
        return;
    }
    let local_root = path
        .first()
        .is_some_and(|segment| matches!(segment.as_str(), "crate" | "self" | "super"));
    let std_root = path.first().is_some_and(|segment| matches!(segment.as_str(), "std" | "core"));
    if !std_root && (path.len() == 1 || local_root) {
        // Preserve unresolved crate-local or bare bindings as shadow markers, matching the
        // previous conservative behavior for `use crate::...::include_str;`.
        explicit.insert(binding, None);
    }
}

fn path_root_locally_bound(inherited_aliases: &HashMap<String, String>, root: &str) -> bool {
    inherited_aliases
        .get(root)
        .is_some_and(|value| value.as_str() == LOCAL_PATH_SHADOW || value.starts_with(MACRO_ALIAS_PREFIX) || value.is_empty())
}

fn resolve_use_binding(
    binding: &str,
    path: &[String],
    inherited_aliases: &HashMap<String, String>,
    module_path: &str,
) -> Option<String> {
    if let Some(canonical) = crate_rooted_key(module_path, path)
        && let Some(original) = inherited_aliases.get(&canonical)
        && keeps_macro_binding(original)
    {
        return Some(original.clone());
    }
    if path
        .first()
        .is_some_and(|segment| matches!(segment.as_str(), "crate" | "self"))
        && path.len() >= 2
    {
        let root_key = path[1..].join("::");
        let crate_key = format!("crate::{root_key}");
        let self_key = format!("self::{root_key}");
        if let Some(original) = inherited_aliases
            .get(&crate_key)
            .or_else(|| inherited_aliases.get(&self_key))
            .or_else(|| inherited_aliases.get(&root_key))
            && keeps_macro_binding(original)
        {
            return Some(original.clone());
        }
    }
    let path_root_blocked = path
        .first()
        .is_some_and(|root| matches!(root.as_str(), "std" | "core") && path_root_blocked(inherited_aliases, root));
    if !path_root_blocked
        && let Some(alias) =
            expand_root_alias_path(path, inherited_aliases).and_then(|expanded| trusted_std_macro_path(&expanded))
    {
        return Some(alias);
    }
    if matches!(binding, "std" | "core")
        && path.first().is_some_and(|root| root == binding)
        && !path_root_locally_bound(inherited_aliases, binding)
    {
        return Some(format!("{ROOT_ALIAS_PREFIX}{binding}"));
    }
    let normalized_path: Vec<String> = {
        let mut target = path.to_vec();
        if target.len() > 1 && matches!(target[0].as_str(), "crate" | "self") {
            target.remove(0);
        }
        target
    };
    if !normalized_path.is_empty() {
        let candidate = normalized_path.join("::");
        let prefix = format!("{candidate}::");
        if inherited_aliases.keys().any(|name| name.starts_with(&prefix)) {
            return Some(format!("{MACRO_ALIAS_PREFIX}{candidate}"));
        }
    }
    if path.len() == 1 && matches!(path[0].as_str(), "std" | "core") && !path_root_locally_bound(inherited_aliases, &path[0]) {
        return Some(format!("{ROOT_ALIAS_PREFIX}{}", path[0]));
    }
    if let Some(original) = resolve_use_tree_alias(path, inherited_aliases) {
        return Some(original);
    }
    if path.len() == 1 {
        return Some(format!("{MACRO_ALIAS_PREFIX}{}", path[0]));
    }
    if matches!(binding, "std" | "core") {
        let mut target = path.to_vec();
        if matches!(target.first().map(String::as_str), Some("crate" | "self")) && target.len() > 1 {
            target.remove(0);
        }
        if !target.is_empty() {
            return Some(format!("{MACRO_ALIAS_PREFIX}{}", target.join("::")));
        }
    }
    None
}

fn resolve_use_tree_alias(path: &[String], inherited_aliases: &HashMap<String, String>) -> Option<String> {
    if path.len() == 1 {
        let original = inherited_aliases.get(&path[0])?;
        return keeps_macro_binding(original).then(|| original.clone());
    }
    if path.len() >= 2 && path[..path.len() - 1].iter().all(|segment| segment == "super") {
        let key = format!("{}{}", "super::".repeat(path.len() - 1), path.last()?);
        let original = inherited_aliases.get(&key)?;
        return keeps_macro_binding(original).then(|| original.clone());
    }
    let joined = path.join("::");
    if let Some(original) = inherited_aliases.get(&joined)
        && keeps_macro_binding(original)
    {
        return Some(original.clone());
    }
    if path
        .first()
        .is_some_and(|segment| matches!(segment.as_str(), "crate" | "self"))
        && path.len() >= 2
    {
        let root_key = path[1..].join("::");
        let crate_key = format!("crate::{root_key}");
        let self_key = format!("self::{root_key}");
        if let Some(original) = inherited_aliases
            .get(&crate_key)
            .or_else(|| inherited_aliases.get(&self_key))
            .or_else(|| inherited_aliases.get(&root_key))
            && keeps_macro_binding(original)
        {
            return Some(original.clone());
        }
    }
    None
}

pub(super) fn trusted_std_include_path(path: &[String]) -> Option<String> {
    let root = path.first()?;
    if !matches!(root.as_str(), "std" | "core") {
        return None;
    }
    let name = path.last()?;
    if !matches!(name.as_str(), "include" | "include_str" | "include_bytes") {
        return None;
    }
    trusted_std_path_tail(path, name)
}

pub(super) fn trusted_std_macro_path(path: &[String]) -> Option<String> {
    let root = path.first()?;
    if !matches!(root.as_str(), "std" | "core") {
        return None;
    }
    let name = path.last()?;
    if !matches!(name.as_str(), "include" | "include_str" | "include_bytes" | "concat" | "env") {
        return None;
    }
    trusted_std_path_tail(path, name)
}

fn trusted_std_path_tail(path: &[String], name: &str) -> Option<String> {
    if path.len() == 2 {
        return Some(name.to_string());
    }
    if path.len() == 4
        && path[1] == "prelude"
        && matches!(path[2].as_str(), "v1" | "rust_2015" | "rust_2018" | "rust_2021" | "rust_2024")
    {
        return Some(name.to_string());
    }
    None
}

pub(super) fn resolve_local_macro_invocation(
    tokens: &[TokenTree],
    index: usize,
    aliases: &HashMap<String, String>,
    module_aliases: &HashMap<String, String>,
) -> Option<(String, usize)> {
    if matches!(
        tokens.get(index),
        Some(TokenTree::Punct(punct)) if punct.as_char() == ':' || punct.as_char() == '!'
    ) {
        return None;
    }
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
    if is_preceded_by_double_colon(tokens, index) {
        return None;
    }
    if segments.len() == 1 {
        let value = aliases.get(&segments[0])?;
        let target = value.strip_prefix(MACRO_ALIAS_PREFIX)?;
        return Some((target.to_string(), 0));
    }
    let target_prefix = aliases
        .get(&segments[0])
        .and_then(|value| value.strip_prefix(MACRO_ALIAS_PREFIX))
        .map(str::to_string);
    let module_key = if let Some(prefix) = target_prefix {
        format!("{prefix}::{}", segments[1..].join("::"))
    } else {
        segments.join("::")
    };
    let value = aliases.get(&module_key).or_else(|| module_aliases.get(&module_key))?;
    let target = value.strip_prefix(MACRO_ALIAS_PREFIX)?;
    Some((target.to_string(), name_offset))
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
    resolve_include_macro_path_at(tokens, index, aliases, module_aliases, "")
}

pub(super) fn resolve_include_macro_path_at(
    tokens: &[TokenTree],
    index: usize,
    aliases: &HashMap<String, String>,
    module_aliases: &HashMap<String, String>,
    module_path: &str,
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
    if let Some(canonical) = crate_rooted_key(module_path, &segments)
        && let Some(original) = aliases.get(&canonical).or_else(|| module_aliases.get(&canonical))
        && is_include_macro_alias(original)
    {
        return Some(IncludeMacroPath {
            resolved: original.clone(),
            name_offset,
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

pub(super) fn std_glob_include_macros(glob: &[String]) -> Option<&'static [&'static str]> {
    const MACROS: [&str; 5] = ["include", "include_str", "include_bytes", "concat", "env"];
    match glob {
        [root] if matches!(root.as_str(), "std" | "core") => Some(&MACROS),
        [root, prelude] if matches!(root.as_str(), "std" | "core") && prelude == "prelude" => Some(&MACROS),
        [root, prelude, edition]
            if matches!(root.as_str(), "std" | "core")
                && prelude == "prelude"
                && matches!(edition.as_str(), "v1" | "rust_2015" | "rust_2018" | "rust_2021" | "rust_2024") =>
        {
            Some(&MACROS)
        }
        _ => None,
    }
}

fn self_extern_crate_aliases(tokens: &[TokenTree], mode: GateMode<'_>) -> Vec<String> {
    let mut aliases = Vec::new();
    let mut index = 0usize;
    while index + 4 < tokens.len() {
        if matches!(&tokens[index], TokenTree::Ident(ident) if ident_is(ident, "extern"))
            && matches!(&tokens[index + 1], TokenTree::Ident(ident) if ident_is(ident, "crate"))
            && matches!(&tokens[index + 2], TokenTree::Ident(ident) if ident_is(ident, "self"))
            && matches!(&tokens[index + 3], TokenTree::Ident(ident) if ident_is(ident, "as"))
            && let Some(TokenTree::Ident(alias)) = tokens.get(index + 4)
        {
            let alias = ident_name(alias);
            if matches!(alias.as_str(), "std" | "core") && preceding_attribute_gate(tokens, index, mode) != GateState::Dead {
                aliases.push(alias);
            }
        }
        index += 1;
    }
    aliases
}

pub(super) fn propagate_self_extern_crate_aliases(
    tokens: &[TokenTree],
    mode: GateMode<'_>,
    aliases: &mut HashMap<String, String>,
) {
    let self_aliases = self_extern_crate_aliases(tokens, mode);
    if self_aliases.is_empty() {
        return;
    }
    let snapshot: Vec<(String, String)> = aliases
        .iter()
        .filter(|(name, value)| {
            !name.contains("::")
                && (is_include_macro_alias(value)
                    || matches!(value.as_str(), LOCAL_SHADOW)
                    || value.starts_with(ROOT_ALIAS_PREFIX)
                    || value.starts_with(MACRO_ALIAS_PREFIX))
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    for alias in self_aliases {
        for (name, value) in &snapshot {
            if name == &alias {
                continue;
            }
            aliases.entry(format!("{alias}::{name}")).or_insert_with(|| value.clone());
        }
    }
}
