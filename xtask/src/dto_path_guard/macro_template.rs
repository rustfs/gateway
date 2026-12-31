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

//! Template macro shadow tracking for the DTO path guard.
//!
//! Responsible for: deciding when `quote`, `syn`, and `stringify` template macro names are
//! shadowed by local, imported, or workspace-defined macros, and detecting token-split attribute
//! markers inside their invocations. NOT responsible for: macro_rules! expansion, metavariable
//! include checks, or cfg overlay rewriting. Upstream: source token streams and workspace package
//! names. Downstream: `macro_guard.rs` and `cfg.rs`.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_scan::{ident_is, ident_name, is_double_colon, split_commas};

const TEMPLATE_MACROS: [&str; 5] = ["quote", "quote_spanned", "parse_quote", "parse_quote_spanned", "stringify"];
const TEMPLATE_ROOTS: [&str; 4] = ["quote", "syn", "std", "core"];
const ROOT_SHADOW_PREFIX: &str = "root::";
const TRUSTED_MACRO_PREFIX: &str = "trusted_macro::";
const TRUSTED_ROOT_PREFIX: &str = "trusted_root::";
const UNTRUSTED_ALIAS_PREFIX: &str = "untrusted_alias::";
const UNTRUSTED_ROOT_PREFIX: &str = "untrusted_root::";
const TRUSTED_DISABLED: &str = "trusted_disabled";

fn root_shadow_key(root: &str) -> String {
    format!("{ROOT_SHADOW_PREFIX}{root}")
}

fn untrusted_root_key(name: &str) -> String {
    format!("{UNTRUSTED_ROOT_PREFIX}{name}")
}

pub(super) fn is_scoped_marker(key: &str) -> bool {
    key.starts_with(TRUSTED_MACRO_PREFIX)
        || key.starts_with(TRUSTED_ROOT_PREFIX)
        || key.starts_with(UNTRUSTED_ALIAS_PREFIX)
        || key.starts_with(UNTRUSTED_ROOT_PREFIX)
        || key == TRUSTED_DISABLED
}

fn trusted_marker(prefix: &str, untrusted_prefix: &str, alias: &str, shadowed: &HashSet<String>) -> Option<String> {
    if shadowed.contains(TRUSTED_DISABLED) || shadowed.contains(&format!("{untrusted_prefix}{alias}")) {
        return None;
    }
    let mut matched: Option<&str> = None;
    for key in shadowed {
        if let Some(rest) = key.strip_prefix(prefix)
            && let Some((marker_name, canonical)) = rest.split_once('=')
            && marker_name == alias
        {
            if matched.is_some_and(|existing| existing != canonical) {
                return None;
            }
            matched = Some(canonical);
        }
    }
    matched.map(str::to_string)
}

pub(super) fn dependency_template_markers(dependencies: &[(String, String)]) -> Vec<String> {
    let mut markers = Vec::new();
    for (root, package_name) in dependencies {
        let package_ident = package_name.replace('-', "_");
        if *root == package_ident {
            if matches!(package_ident.as_str(), "quote" | "syn") {
                markers.push(format!("{TRUSTED_ROOT_PREFIX}{root}={package_ident}"));
            }
            continue;
        }
        if matches!(package_ident.as_str(), "quote" | "syn") {
            markers.push(format!("{TRUSTED_ROOT_PREFIX}{root}={package_ident}"));
        } else if matches!(root.as_str(), "quote" | "syn" | "std" | "core") {
            markers.push(root_shadow_key(root));
        }
    }
    markers
}

pub(super) fn workspace_template_shadows(root: &Path, package_names: &[String], sources: &[String]) -> HashSet<String> {
    let mut shadows = HashSet::new();
    for name in package_names {
        match name.as_str() {
            "quote" => {
                shadows.insert("quote".to_string());
                shadows.insert("quote_spanned".to_string());
            }
            "syn" => {
                shadows.insert("parse_quote".to_string());
                shadows.insert("parse_quote_spanned".to_string());
            }
            _ => {}
        }
    }
    for relative in sources {
        let Ok(source) = fs::read_to_string(root.join(relative)) else {
            continue;
        };
        let candidate = (source.contains("macro_export") || source.contains("proc_macro"))
            && TEMPLATE_MACROS.iter().any(|name| source.contains(name));
        if !candidate {
            continue;
        }
        let Ok(tokens) = super::rust_source::tokenize(&source) else {
            for name in TEMPLATE_MACROS {
                shadows.insert(name.to_string());
            }
            continue;
        };
        let mut exports = HashSet::new();
        super::include_aliases::collect_macro_export_names(&tokens, &mut exports, super::include_aliases::GateMode::ProbeWidened);
        collect_proc_macro_export_names(&tokens, &mut exports);
        for name in exports {
            if TEMPLATE_MACROS.contains(&name.as_str()) {
                shadows.insert(name);
            }
        }
    }
    shadows
}

fn collect_proc_macro_export_names(tokens: &[TokenTree], names: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#')
            && let Some(TokenTree::Group(attribute)) = tokens.get(index + 1)
            && attribute.delimiter() == Delimiter::Bracket
        {
            let contents: Vec<TokenTree> = attribute.stream().into_iter().collect();
            let is_proc_macro = super::include_aliases::attribute_emits_ident(
                &contents,
                "proc_macro",
                super::include_aliases::GateMode::ProbeWidened,
            );
            if is_proc_macro {
                let mut cursor = index + 2;
                while cursor < tokens.len() {
                    match &tokens[cursor] {
                        TokenTree::Ident(ident) => {
                            let name = ident_name(ident);
                            if matches!(name.as_str(), "pub" | "unsafe" | "const" | "async" | "extern" | "default") {
                                cursor += 1;
                                if matches!(tokens.get(cursor), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
                                {
                                    cursor += 1;
                                }
                                continue;
                            }
                            if name == "fn"
                                && let Some(TokenTree::Ident(fn_name)) = tokens.get(cursor + 1)
                            {
                                names.insert(ident_name(fn_name));
                            }
                            break;
                        }
                        TokenTree::Punct(punct) if punct.as_char() == '#' => {
                            cursor += 1;
                            if let Some(TokenTree::Group(group)) = tokens.get(cursor)
                                && group.delimiter() == Delimiter::Bracket
                            {
                                cursor += 1;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_proc_macro_export_names(&group.stream().into_iter().collect::<Vec<_>>(), names);
        }
        index += 1;
    }
}

fn qualified_macro_root(tokens: &[TokenTree], index: usize) -> Option<String> {
    if index < 2
        || !matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        || !matches!(tokens.get(index - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
    {
        return None;
    }
    let mut start = index;
    while start >= 3
        && matches!(tokens.get(start - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && matches!(tokens.get(start - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && matches!(tokens.get(start - 3), Some(TokenTree::Ident(_)))
    {
        start -= 3;
    }
    match tokens.get(start) {
        Some(TokenTree::Ident(ident)) => Some(ident_name(ident)),
        _ => Some(String::new()),
    }
}

fn trusted_template_invocation(tokens: &[TokenTree], index: usize, name: &str, shadowed: &HashSet<String>) -> bool {
    let canonical = if TEMPLATE_MACROS.contains(&name) {
        if shadowed.contains(name) || shadowed.contains(&format!("{UNTRUSTED_ALIAS_PREFIX}{name}")) {
            return false;
        }
        name.to_string()
    } else if let Some(canonical) = trusted_marker(TRUSTED_MACRO_PREFIX, UNTRUSTED_ALIAS_PREFIX, name, shadowed) {
        canonical
    } else {
        return false;
    };
    if !TEMPLATE_MACROS.contains(&canonical.as_str()) {
        return false;
    }
    let Some(root) = qualified_macro_root(tokens, index) else {
        return true;
    };
    if shadowed.contains(&root_shadow_key(&root)) || shadowed.contains(&untrusted_root_key(&root)) {
        return false;
    }
    let resolved_root = if TEMPLATE_ROOTS.contains(&root.as_str()) {
        root
    } else if let Some(canonical_root) = trusted_marker(TRUSTED_ROOT_PREFIX, UNTRUSTED_ROOT_PREFIX, &root, shadowed) {
        canonical_root
    } else {
        return false;
    };
    if shadowed.contains(&root_shadow_key(&resolved_root)) || shadowed.contains(&untrusted_root_key(&resolved_root)) {
        return false;
    }
    match canonical.as_str() {
        "stringify" => matches!(resolved_root.as_str(), "std" | "core"),
        "quote" | "quote_spanned" => resolved_root == "quote",
        "parse_quote" | "parse_quote_spanned" => resolved_root == "syn",
        _ => false,
    }
}

pub(super) fn contains_token_split_attribute_marker(tokens: &[TokenTree], global_shadowed: &HashSet<String>) -> bool {
    let mut shadowed = global_shadowed.clone();
    collect_template_shadowing(tokens, &mut shadowed);
    contains_token_split_marker_in(tokens, &shadowed)
}

fn contains_token_split_marker_in(tokens: &[TokenTree], shadowed: &HashSet<String>) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident_name(ident);
            if name == "macro_rules"
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
                && let Some(TokenTree::Group(body)) = tokens.get(index + 3)
            {
                if tokens_have_bare_hash(&body.stream().into_iter().collect::<Vec<_>>(), shadowed) {
                    return true;
                }
                index += 4;
                continue;
            }
            if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(arguments)) = tokens.get(index + 2)
            {
                let exempt = trusted_template_invocation(tokens, index, &name, shadowed);
                if !exempt && tokens_have_bare_hash(&arguments.stream().into_iter().collect::<Vec<_>>(), shadowed) {
                    return true;
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && contains_token_split_marker_in(&group.stream().into_iter().collect::<Vec<_>>(), shadowed)
        {
            return true;
        }
        index += 1;
    }
    false
}

fn tokens_have_bare_hash(tokens: &[TokenTree], shadowed: &HashSet<String>) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident_name(ident);
            if trusted_template_invocation(tokens, index, &name, shadowed)
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(index + 2), Some(TokenTree::Group(_)))
            {
                index += 3;
                continue;
            }
        }
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#') {
            let next = if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!') {
                index + 2
            } else {
                index + 1
            };
            match tokens.get(next) {
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket => {}
                _ => return true,
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && tokens_have_bare_hash(&group.stream().into_iter().collect::<Vec<_>>(), shadowed)
        {
            return true;
        }
        index += 1;
    }
    false
}

pub(super) fn collect_template_shadowing(tokens: &[TokenTree], shadowed: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident_name(ident);
            if name == "use" && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '<') {
                index += 1;
                continue;
            }
            if name == "extern" && matches!(tokens.get(index + 1), Some(TokenTree::Ident(ident)) if ident_is(ident, "crate")) {
                let root = tokens.get(index + 2).and_then(|token| match token {
                    TokenTree::Ident(ident) => Some(ident_name(ident)),
                    _ => None,
                });
                let mut alias = None;
                if matches!(tokens.get(index + 3), Some(TokenTree::Ident(ident)) if ident_is(ident, "as"))
                    && let Some(TokenTree::Ident(alias_ident)) = tokens.get(index + 4)
                {
                    alias = Some(ident_name(alias_ident));
                }
                if let Some(root) = root {
                    let trusted = TEMPLATE_ROOTS.contains(&root.as_str());
                    if let Some(alias) = alias {
                        if trusted {
                            shadowed.insert(format!("{TRUSTED_ROOT_PREFIX}{alias}={root}"));
                        } else {
                            shadowed.insert(untrusted_root_key(&alias));
                            if TEMPLATE_MACROS.contains(&alias.as_str()) || TEMPLATE_ROOTS.contains(&alias.as_str()) {
                                shadowed.insert(root_shadow_key(&alias));
                                shadowed.insert(alias);
                            }
                        }
                    } else if !trusted {
                        shadowed.insert(untrusted_root_key(&root));
                    }
                }
                while index < tokens.len() && !matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == ';') {
                    index += 1;
                }
                index += 1;
                continue;
            }
            match name.as_str() {
                "macro_rules" => {
                    if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                        && let Some(TokenTree::Ident(target)) = tokens.get(index + 2)
                    {
                        let target = ident_name(target);
                        if TEMPLATE_MACROS.contains(&target.as_str()) {
                            shadowed.insert(target);
                        } else {
                            shadowed.insert(format!("{UNTRUSTED_ALIAS_PREFIX}{target}"));
                        }
                    }
                }
                "mod" | "as" => {
                    if let Some(TokenTree::Ident(target)) = tokens.get(index + 1) {
                        let target = ident_name(target);
                        if TEMPLATE_MACROS.contains(&target.as_str()) {
                            shadowed.insert(target.clone());
                        }
                        if TEMPLATE_ROOTS.contains(&target.as_str()) {
                            shadowed.insert(root_shadow_key(&target));
                        } else if name == "mod" {
                            shadowed.insert(untrusted_root_key(&target));
                        } else {
                            shadowed.insert(format!("{UNTRUSTED_ALIAS_PREFIX}{target}"));
                            shadowed.insert(untrusted_root_key(&target));
                        }
                    }
                }
                "use" => {
                    let next = collect_use_template_shadowing(tokens, index, shadowed);
                    index = next;
                    continue;
                }
                _ => {}
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_template_shadowing(&group.stream().into_iter().collect::<Vec<_>>(), shadowed);
        }
        index += 1;
    }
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
            for part in split_commas(&group.stream().into_iter().collect::<Vec<_>>()) {
                if part.is_empty() {
                    continue;
                }
                let mut part_index = 0usize;
                let part_prefix = prefix.to_vec();
                parse_use_entries(&part, &mut part_index, &part_prefix, entries, globs);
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
    let binding = if matches!(tokens.get(*index), Some(TokenTree::Ident(ident)) if ident_name(ident) == "as")
        && let Some(TokenTree::Ident(alias)) = tokens.get(*index + 1)
    {
        *index += 2;
        ident_name(alias)
    } else if name == "self" {
        prefix.last().cloned().unwrap_or_else(|| "self".to_string())
    } else {
        name
    };
    entries.push((path, binding));
}

fn collect_use_template_shadowing(tokens: &[TokenTree], start: usize, shadowed: &mut HashSet<String>) -> usize {
    let mut end = start + 1;
    let mut collected = Vec::new();
    while end < tokens.len() {
        if matches!(&tokens[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
            break;
        }
        collected.push(tokens[end].clone());
        end += 1;
    }
    let Some(root) = collected.iter().find_map(|token| match token {
        TokenTree::Ident(ident) => Some(ident_name(ident)),
        _ => None,
    }) else {
        return end;
    };
    let mut entries = Vec::new();
    let mut globs = Vec::new();
    let mut clause_index = 0usize;
    let prefix = Vec::new();
    parse_use_entries(&collected, &mut clause_index, &prefix, &mut entries, &mut globs);
    let has_glob = !globs.is_empty()
        || collected
            .iter()
            .any(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == '*'));
    if has_glob && !matches!(root.as_str(), "quote" | "syn" | "std" | "core" | "prelude") {
        for name in TEMPLATE_MACROS {
            shadowed.insert(name.to_string());
        }
        shadowed.insert(TRUSTED_DISABLED.to_string());
        return end;
    }
    for (path, binding) in &entries {
        let root_name = path.first().map(String::as_str).unwrap_or("");
        let last_name = path.last().map(String::as_str).unwrap_or("");
        let root_blocked = shadowed.contains(&root_shadow_key(root_name)) || shadowed.contains(&untrusted_root_key(root_name));
        let resolved_root = if TEMPLATE_ROOTS.contains(&root_name) {
            root_name.to_string()
        } else {
            trusted_marker(TRUSTED_ROOT_PREFIX, UNTRUSTED_ROOT_PREFIX, root_name, shadowed)
                .unwrap_or_else(|| root_name.to_string())
        };
        let trusted_macro = if path.len() >= 2 && !root_blocked {
            match (resolved_root.as_str(), last_name) {
                ("quote", "quote" | "quote_spanned") => Some(last_name),
                ("syn", "parse_quote" | "parse_quote_spanned") => Some(last_name),
                ("std" | "core", "stringify") => Some(last_name),
                _ => None,
            }
        } else {
            None
        };
        if let Some(canonical) = trusted_macro {
            shadowed.insert(format!("{TRUSTED_MACRO_PREFIX}{binding}={canonical}"));
        } else if path.len() == 1 && TEMPLATE_ROOTS.contains(&root_name) {
            shadowed.insert(format!("{TRUSTED_ROOT_PREFIX}{binding}={root_name}"));
        } else if path.len() == 1
            && !root_blocked
            && trusted_marker(TRUSTED_ROOT_PREFIX, UNTRUSTED_ROOT_PREFIX, root_name, shadowed).is_some()
        {
            let target = trusted_marker(TRUSTED_ROOT_PREFIX, UNTRUSTED_ROOT_PREFIX, root_name, shadowed)
                .unwrap_or_else(|| root_name.to_string());
            shadowed.insert(format!("{TRUSTED_ROOT_PREFIX}{binding}={target}"));
        } else {
            shadowed.insert(format!("{UNTRUSTED_ALIAS_PREFIX}{binding}"));
            shadowed.insert(format!("{UNTRUSTED_ROOT_PREFIX}{binding}"));
        }
    }
    end
}
