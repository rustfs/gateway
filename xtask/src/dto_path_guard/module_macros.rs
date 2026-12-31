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

//! Module-qualified local macro resolution for the DTO include scanner.
//!
//! Responsible for: resolving `crate::`, `self::`, `super::`, relative, and nested-module macro
//! invocations, propagating `use` macro reexports across inline modules, and recording full-path
//! local macro aliases. NOT responsible for: include path evaluation, cfg gates, or alias trust in
//! template macros. Upstream: token streams and file macro definitions. Downstream:
//! `build_includes.rs`.

use std::collections::HashMap;

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_scan::{ident_is, ident_name, is_double_colon, split_commas};
use super::include_aliases::{GateMode, preceding_attribute_gate};
use super::macro_expand::MacroDef;

pub(super) fn current_module_path(source_rel: &str, module_dir: &str) -> String {
    let base = super::module_scope::file_module_dir(source_rel);
    if module_dir == base {
        return String::new();
    }
    let prefix = format!("{base}/");
    module_dir.strip_prefix(&prefix).unwrap_or("").to_string()
}

pub(super) fn qualify_macro_key(module_path: &str, module_name: &str, name: &str) -> String {
    if module_path.is_empty() {
        format!("{module_name}::{name}")
    } else {
        format!("{module_path}::{module_name}::{name}")
    }
}

fn split_path(path: &str) -> Vec<String> {
    if path.is_empty() {
        Vec::new()
    } else {
        path.split("::").map(str::to_string).collect()
    }
}

fn path_candidates(path: &[String], module_path: &str) -> Vec<String> {
    let Some(first) = path.first() else {
        return Vec::new();
    };
    match first.as_str() {
        "crate" if path.len() >= 2 => vec![path[1..].join("::")],
        "self" if path.len() >= 2 => {
            let mut segments = split_path(module_path);
            segments.extend_from_slice(&path[1..]);
            vec![segments.join("::")]
        }
        "super" => {
            let mut segments = split_path(module_path);
            let mut index = 0usize;
            while path.get(index).is_some_and(|segment| segment == "super") {
                segments.pop();
                index += 1;
            }
            segments.extend_from_slice(&path[index..]);
            vec![segments.join("::")]
        }
        _ => {
            let joined = path.join("::");
            if module_path.is_empty() {
                vec![joined]
            } else {
                vec![format!("{module_path}::{joined}"), joined]
            }
        }
    }
}

fn resolve_macro_path(path: &[String], module_path: &str, defs: &HashMap<String, MacroDef>) -> Option<String> {
    path_candidates(path, module_path)
        .into_iter()
        .find(|candidate| defs.contains_key(candidate))
}

fn parse_use_entries(
    tokens: &[TokenTree],
    index: &mut usize,
    prefix: &[String],
    entries: &mut Vec<(Vec<String>, String)>,
    globs: &mut Vec<Vec<String>>,
) {
    while is_double_colon(tokens, *index) {
        *index += 2;
    }
    if let Some(TokenTree::Group(group)) = tokens.get(*index) {
        if group.delimiter() == Delimiter::Brace {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            for part in split_commas(&inner) {
                if part.is_empty() {
                    continue;
                }
                let mut part_index = 0usize;
                parse_use_entries(&part, &mut part_index, prefix, entries, globs);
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
        parse_use_entries(tokens, index, &path, entries, globs);
        return;
    }
    let binding = if matches!(tokens.get(*index), Some(TokenTree::Ident(ident)) if ident_is(ident, "as"))
        && let Some(TokenTree::Ident(alias)) = tokens.get(*index + 1)
    {
        *index += 2;
        ident_name(alias)
    } else if name == "self" {
        prefix.last().cloned().unwrap_or_default()
    } else {
        name
    };
    entries.push((path, binding));
}

fn collect_use_clauses_in_scope(
    tokens: &[TokenTree],
    module_path: &str,
    defs: &mut HashMap<String, MacroDef>,
    contributed: &mut bool,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            if ident_is(ident, "use") && !matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '<')
            {
                let mut cursor = index + 1;
                while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
                    cursor += 1;
                }
                let clause: Vec<TokenTree> = tokens[index + 1..cursor].to_vec();
                let mut entries = Vec::new();
                let mut globs = Vec::new();
                let mut clause_index = 0usize;
                parse_use_entries(&clause, &mut clause_index, &[], &mut entries, &mut globs);
                for (path, binding) in entries {
                    let Some(target) = resolve_macro_path(&path, module_path, defs) else {
                        continue;
                    };
                    let alias_key = if module_path.is_empty() {
                        binding
                    } else {
                        format!("{module_path}::{binding}")
                    };
                    if alias_key != target
                        && !defs.contains_key(&alias_key)
                        && let Some(def) = defs.get(&target).cloned()
                    {
                        defs.insert(alias_key, def);
                        *contributed = true;
                    }
                }
                for glob in globs {
                    let Some(prefix) = glob.last().cloned() else {
                        continue;
                    };
                    let source_prefix = if prefix == "self" {
                        module_path.to_string()
                    } else if prefix == "crate" {
                        String::new()
                    } else {
                        prefix
                    };
                    let entries: Vec<(String, MacroDef)> = defs
                        .iter()
                        .filter(|(key, _)| {
                            let Some((parent, leaf)) = key.rsplit_once("::") else {
                                return false;
                            };
                            parent == source_prefix && !leaf.is_empty()
                        })
                        .map(|(key, def)| (key.rsplit_once("::").map_or("", |(_, leaf)| leaf).to_string(), def.clone()))
                        .collect();
                    for (leaf, def) in entries {
                        let alias_key = if module_path.is_empty() {
                            leaf
                        } else {
                            format!("{module_path}::{leaf}")
                        };
                        if let std::collections::hash_map::Entry::Vacant(slot) = defs.entry(alias_key) {
                            slot.insert(def);
                            *contributed = true;
                        }
                    }
                }
                index = cursor.saturating_add(1);
                continue;
            }
            if ident_is(ident, "mod")
                && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
                && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                && group.delimiter() == Delimiter::Brace
            {
                if preceding_attribute_gate(tokens, index, GateMode::ProbeWidened) != super::cfg_polarity::GateState::Dead {
                    let module_name = ident_name(name);
                    let child_path = if module_path.is_empty() {
                        module_name
                    } else {
                        format!("{module_path}::{module_name}")
                    };
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    collect_use_clauses_in_scope(&body, &child_path, defs, contributed);
                }
                index += 3;
                continue;
            }
        }
        index += 1;
    }
}

pub(super) fn collect_macro_reexports(tokens: &[TokenTree], defs: &mut HashMap<String, MacroDef>) {
    for _ in 0..32 {
        let mut contributed = false;
        collect_use_clauses_in_scope(tokens, "", defs, &mut contributed);
        if !contributed {
            break;
        }
    }
}

pub(super) fn collect_local_macro_path_aliases(tokens: &[TokenTree]) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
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
            let clause: Vec<TokenTree> = tokens[index + 1..cursor].to_vec();
            let mut entries = Vec::new();
            let mut globs = Vec::new();
            let mut clause_index = 0usize;
            parse_use_entries(&clause, &mut clause_index, &[], &mut entries, &mut globs);
            for (path, binding) in entries {
                if path.is_empty() {
                    continue;
                }
                let mut normalized = path.clone();
                if matches!(normalized.first().map(String::as_str), Some("crate" | "self")) && normalized.len() > 1 {
                    normalized.remove(0);
                }
                aliases.insert(binding, normalized.join("::"));
            }
            index = cursor.saturating_add(1);
            continue;
        }
        index += 1;
    }
    aliases
}

pub(super) fn resolve_qualified_macro_key(
    tokens: &[TokenTree],
    index: usize,
    module_path: &str,
    defs: &HashMap<String, MacroDef>,
) -> Option<String> {
    if !is_preceded_by_double_colon(tokens, index) {
        return None;
    }
    let TokenTree::Ident(current) = tokens.get(index)? else {
        return None;
    };
    let mut segments = vec![ident_name(current)];
    let mut cursor = index;
    while cursor >= 3
        && matches!(tokens.get(cursor - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && matches!(tokens.get(cursor - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && let Some(TokenTree::Ident(segment)) = tokens.get(cursor - 3)
    {
        segments.push(ident_name(segment));
        cursor -= 3;
    }
    segments.reverse();
    resolve_macro_path(&segments, module_path, defs)
}

fn is_preceded_by_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    index >= 2
        && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && matches!(tokens.get(index - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}

pub(super) fn load_out_of_line_defs(
    tokens: &[TokenTree],
    source_rel: &str,
    module_dir: &str,
    file_macro_defs: Option<&HashMap<String, HashMap<String, MacroDef>>>,
    defs: &mut HashMap<String, MacroDef>,
) {
    let Some(file_macro_defs) = file_macro_defs else {
        return;
    };
    let module_path = current_module_path(source_rel, module_dir);
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "mod")
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
            && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ';')
        {
            let module_name = ident_name(name);
            if let Some(file_defs) = super::module_scope::module_file_candidates(module_dir, &module_name)
                .into_iter()
                .find_map(|candidate| file_macro_defs.get(&candidate))
            {
                for (name, def) in file_defs {
                    let key = qualify_macro_key(&module_path, &module_name, name);
                    defs.entry(key).or_insert_with(|| def.clone());
                }
            }
            index += 3;
            continue;
        }
        index += 1;
    }
}
