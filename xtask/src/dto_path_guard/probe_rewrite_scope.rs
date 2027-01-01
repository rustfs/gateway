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

//! Scope and macro-path analysis for probe source rewriting.
//!
//! Responsible for: collecting per-module dependency aliases, imports, globs, `macro_use` roots,
//! include aliases and local macro names; parsing use clauses; matching macro paths; and detecting
//! dependency macro invocations inside `include!` arguments. NOT responsible for: emitting rewritten
//! tokens, rustc invocation, or dependency export collection. Upstream: probe source tokens and
//! dependency facts. Downstream: `probe_rewrite.rs`.

use std::collections::{HashMap, HashSet};

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_scan::{ident_name, is_preceded_by_double_colon};
use super::include_aliases::INCLUDE_MACROS;
use super::probe_rewrite::RewriteDeps;
use super::token_util::{
    is_double_colon_loose, macro_rules_body_at, parse_use_entries_loose_self, preceding_attributes, token_ident_name,
    token_is_punct, use_clause_at,
};

pub(super) fn normalize_ident(name: &str) -> String {
    let raw = name.strip_prefix("r#").unwrap_or(name);
    raw.replace('-', "_")
}

pub(super) fn extern_crate_at(tokens: &[TokenTree], index: usize) -> bool {
    super::token_util::token_ident_is(tokens.get(index), "extern")
        && super::token_util::token_ident_is(tokens.get(index + 1), "crate")
}

pub(super) fn extern_crate_is_builtin(tokens: &[TokenTree], index: usize) -> bool {
    matches!(
        token_ident_name(tokens.get(index + 2)).as_deref(),
        Some("self" | "std" | "core" | "alloc" | "proc_macro")
    )
}

#[derive(Default)]
pub(super) struct ScopeBindings {
    pub(super) aliases: HashMap<String, String>,
    pub(super) dep_imports: HashMap<String, String>,
    pub(super) dep_globs: Vec<String>,
    pub(super) macro_use_roots: Vec<String>,
    pub(super) include_names: HashSet<String>,
    pub(super) local_macros: HashSet<String>,
}

pub(super) struct UseItem {
    pub(super) vis_start: usize,
    pub(super) use_index: usize,
    pub(super) next_index: usize,
    pub(super) clause: Vec<TokenTree>,
}

pub(super) struct MacroPath {
    pub(super) start: usize,
    pub(super) segments: Vec<String>,
    pub(super) bang: usize,
    pub(super) group: usize,
}

pub(super) fn detect_use_item(tokens: &[TokenTree], index: usize) -> Option<UseItem> {
    let use_index = if token_ident_name(tokens.get(index)).as_deref() == Some("use") {
        index
    } else if token_ident_name(tokens.get(index)).as_deref() == Some("pub") {
        let mut cursor = index + 1;
        if matches!(tokens.get(cursor), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
            cursor += 1;
        }
        if token_ident_name(tokens.get(cursor)).as_deref() == Some("use") {
            cursor
        } else {
            return None;
        }
    } else {
        return None;
    };
    let (clause, next_index) = use_clause_at(tokens, use_index)?;
    Some(UseItem {
        vis_start: index,
        use_index,
        next_index,
        clause,
    })
}

type UseClauseParse = (Vec<(Vec<String>, String)>, Vec<Vec<String>>);

pub(super) fn parse_clause(clause: &[TokenTree]) -> UseClauseParse {
    let mut entries = Vec::new();
    let mut globs = Vec::new();
    let mut cursor = 0usize;
    parse_use_entries_loose_self(clause, &mut cursor, &[], &mut entries, &mut globs);
    (entries, globs)
}

pub(super) fn macro_path_at(tokens: &[TokenTree], index: usize) -> Option<MacroPath> {
    let (start, mut cursor) = if token_is_punct(tokens.get(index), ':')
        && token_is_punct(tokens.get(index + 1), ':')
        && !(index > 0
            && (is_preceded_by_double_colon(tokens, index)
                || matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                || matches!(tokens.get(index - 1), Some(TokenTree::Ident(_)))))
    {
        (index, index + 2)
    } else {
        if is_preceded_by_double_colon(tokens, index)
            || (index > 0 && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':'))
        {
            return None;
        }
        (index, index)
    };
    let mut segments = Vec::new();
    while let Some(TokenTree::Ident(ident)) = tokens.get(cursor) {
        segments.push(ident_name(ident));
        cursor += 1;
        if is_double_colon_loose(tokens, cursor) && matches!(tokens.get(cursor + 2), Some(TokenTree::Ident(_))) {
            cursor += 2;
            continue;
        }
        break;
    }
    if segments.is_empty() || !token_is_punct(tokens.get(cursor), '!') {
        return None;
    }
    let group = cursor + 1;
    if !matches!(tokens.get(group), Some(TokenTree::Group(_))) {
        return None;
    }
    Some(MacroPath {
        start,
        segments,
        bang: cursor,
        group,
    })
}

fn external_root_candidate(root: &str, local_mods: &HashSet<String>) -> bool {
    !local_mods.contains(root) && !matches!(root, "crate" | "self" | "super" | "std" | "core" | "alloc" | "proc_macro")
}

pub(super) fn resolve_dep_root(
    root: &str,
    scope: &ScopeBindings,
    deps: &RewriteDeps,
    local_mods: &HashSet<String>,
) -> Option<String> {
    if let Some(target) = scope.aliases.get(root) {
        return Some(target.clone());
    }
    if matches!(root, "crate" | "self" | "super") || local_mods.contains(root) {
        return None;
    }
    if matches!(root, "std" | "core" | "alloc" | "proc_macro") {
        return None;
    }
    let normalized = normalize_ident(root);
    if deps.has(&normalized) || external_root_candidate(root, local_mods) {
        return Some(normalized);
    }
    None
}

pub(super) fn collect_scope_bindings(
    tokens: &[TokenTree],
    parent_aliases: &HashMap<String, String>,
    parent_macro_use: &[String],
    deps: &RewriteDeps,
    local_mods: &HashSet<String>,
) -> ScopeBindings {
    let mut scope = ScopeBindings {
        aliases: parent_aliases.clone(),
        macro_use_roots: parent_macro_use.to_vec(),
        ..ScopeBindings::default()
    };
    let mut index = 0usize;
    while index < tokens.len() {
        if macro_rules_body_at(tokens, index).is_some() {
            if let Some(TokenTree::Ident(name)) = tokens.get(index + 2) {
                scope.local_macros.insert(ident_name(name));
            }
            index += 4;
            continue;
        }
        if extern_crate_at(tokens, index) && !extern_crate_is_builtin(tokens, index) {
            if let Some(root) = token_ident_name(tokens.get(index + 2)) {
                let normalized = normalize_ident(&root);
                let alias = if token_ident_name(tokens.get(index + 3)).as_deref() == Some("as") {
                    token_ident_name(tokens.get(index + 4))
                } else {
                    None
                };
                scope.aliases.entry(alias.unwrap_or(root)).or_insert(normalized);
            }
            let has_macro_use = preceding_attributes(tokens, index, false).into_iter().any(|group| {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                inner
                    .iter()
                    .any(|token| token_ident_name(Some(token)).as_deref() == Some("macro_use"))
            });
            if has_macro_use && let Some(root) = token_ident_name(tokens.get(index + 2)) {
                scope.macro_use_roots.push(normalize_ident(&root));
            }
            while index < tokens.len() && !token_is_punct(tokens.get(index), ';') {
                index += 1;
            }
            index += 1;
            continue;
        }
        if let Some(item) = detect_use_item(tokens, index) {
            let (entries, _) = parse_clause(&item.clause);
            for (path, binding) in entries {
                if path.len() == 1
                    && let Some(root) = path.first()
                    && !local_mods.contains(root)
                    && (deps.has(&normalize_ident(root)) || scope.aliases.contains_key(root))
                {
                    let target = scope.aliases.get(root).cloned().unwrap_or_else(|| normalize_ident(root));
                    if binding != *root {
                        scope.aliases.insert(binding, target);
                    }
                }
            }
            index = item.next_index;
            continue;
        }
        index += 1;
    }
    let mut index = 0usize;
    while index < tokens.len() {
        if macro_rules_body_at(tokens, index).is_some() {
            index += 4;
            continue;
        }
        let Some(item) = detect_use_item(tokens, index) else {
            index += 1;
            continue;
        };
        let (entries, globs) = parse_clause(&item.clause);
        for (path, binding) in entries {
            let Some(root) = path.first() else {
                continue;
            };
            if matches!(root.as_str(), "std" | "core" | "alloc") {
                if super::alias_paths::trusted_std_include_path(&path).is_some() {
                    scope.include_names.insert(binding);
                }
                continue;
            }
            if path.len() == 1 {
                if INCLUDE_MACROS.contains(&binding.as_str()) {
                    scope.dep_imports.insert(binding.clone(), normalize_ident(root));
                    scope.include_names.insert(binding);
                }
                continue;
            }
            let Some(dep_root) = resolve_dep_root(root, &scope, deps, local_mods) else {
                continue;
            };
            let facts = deps.facts(&dep_root);
            let path_name = path.last().cloned().unwrap_or_default();
            let export_key = if path.len() <= 2 {
                path_name.clone()
            } else {
                path[1..].join("::")
            };
            let relevant = INCLUDE_MACROS.contains(&binding.as_str())
                || INCLUDE_MACROS.contains(&path_name.as_str())
                || (path.len() == 2 && facts.shadow_macros.contains(&path_name))
                || facts.builtin_reexports.contains_key(&export_key)
                || facts.exported_names.contains(&export_key);
            if relevant {
                scope.dep_imports.insert(binding.clone(), dep_root);
                if INCLUDE_MACROS.contains(&binding.as_str())
                    || INCLUDE_MACROS.contains(&path_name.as_str())
                    || facts.builtin_reexports.contains_key(&export_key)
                    || (path.len() == 2 && facts.shadow_macros.contains(&path_name))
                {
                    scope.include_names.insert(binding);
                }
            }
        }
        for glob in globs {
            let Some(root) = glob.first() else {
                continue;
            };
            if matches!(root.as_str(), "std" | "core" | "alloc") {
                if let Some(names) = super::alias_paths::std_glob_include_macros(&glob) {
                    for name in names {
                        scope.include_names.insert((*name).to_string());
                    }
                }
                continue;
            }
            let Some(dep_root) = resolve_dep_root(root, &scope, deps, local_mods) else {
                continue;
            };
            let facts = deps.facts(&dep_root);
            for name in facts.builtin_reexports.keys() {
                if !name.contains("::") {
                    scope.include_names.insert(name.clone());
                }
            }
            for name in &facts.shadow_macros {
                scope.include_names.insert(name.clone());
            }
            scope.dep_globs.push(dep_root);
        }
        index = item.next_index;
    }
    scope
}

pub(super) fn find_dep_macro_call(
    tokens: &[TokenTree],
    scope: &ScopeBindings,
    deps: &RewriteDeps,
    local_mods: &HashSet<String>,
    depth: usize,
) -> Option<String> {
    if depth > 16 {
        return None;
    }
    let mut index = 0usize;
    while index < tokens.len() {
        if let Some(path) = macro_path_at(tokens, index) {
            if path.segments.len() >= 2 {
                let root = &path.segments[0];
                if let Some(dep_root) = resolve_dep_root(root, scope, deps, local_mods) {
                    let name = path.segments.last()?;
                    let export_key = if path.segments.len() <= 2 {
                        name.clone()
                    } else {
                        path.segments[1..].join("::")
                    };
                    let facts = deps.facts(&dep_root);
                    if facts.exported_names.contains(&export_key)
                        || facts.builtin_reexports.contains_key(&export_key)
                        || (path.segments.len() == 2 && facts.shadow_macros.contains(name))
                    {
                        return Some(path.segments.join("::"));
                    }
                }
            } else if let Some(name) = path.segments.first()
                && !scope.local_macros.contains(name)
            {
                if scope.dep_imports.contains_key(name) {
                    return Some(name.clone());
                }
                for glob_root in &scope.dep_globs {
                    let facts = deps.facts(glob_root);
                    if facts.exported_names.contains(name)
                        || facts.builtin_reexports.contains_key(name)
                        || facts.shadow_macros.contains(name)
                    {
                        return Some(name.clone());
                    }
                }
                for root in &scope.macro_use_roots {
                    let facts = deps.facts(root);
                    if facts.exported_names.contains(name) {
                        return Some(name.clone());
                    }
                }
            }
            if let Some(TokenTree::Group(group)) = tokens.get(path.group) {
                let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                if let Some(found) = find_dep_macro_call(&contents, scope, deps, local_mods, depth + 1) {
                    return Some(found);
                }
            }
            index = path.group + 1;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let contents: Vec<TokenTree> = group.stream().into_iter().collect();
            if let Some(found) = find_dep_macro_call(&contents, scope, deps, local_mods, depth + 1) {
                return Some(found);
            }
        }
        index += 1;
    }
    None
}
