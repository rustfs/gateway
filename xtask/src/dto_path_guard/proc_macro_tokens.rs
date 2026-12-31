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

//! Token-construction API detection and per-module alias resolution for proc-macro synthesis.
//!
//! Responsible for: resolving token-type aliases and reexport chains per source module (with
//! `crate`/`self`/`super` prefixes and conflict fail-closed sentinels), spotting
//! `Ident::new`/`Ident::new_raw` names, `Punct::new('#')` plus `Group::new(Delimiter::Bracket, ...)`
//! construction, constructor function-item aliases, and quote interpolation shapes that synthesize
//! attributes, modules, or includes. NOT responsible for: folding string expressions, scanning
//! source files, or collecting exports. Upstream: token streams. Downstream:
//! `proc_macro_scan.rs`.

use std::collections::{HashMap, HashSet};

use proc_macro2::TokenTree;

use super::cfg_scan::ident_name;
use super::proc_macro_strings::{ScanContext, UNKNOWN_BUILDER, evaluate_string_expr, split_commas};
use super::proc_macro_taint::ScopeState;
use super::proc_macro_text::{SynthesisSummary, UNKNOWN_FORMAT};

const RISKY_IDENT_NAMES: [&str; 6] = ["path", "mod", "cfg_attr", "include", "include_str", "include_bytes"];

pub(super) fn is_risky_ident_name(name: &str) -> bool {
    RISKY_IDENT_NAMES.contains(&name)
}

fn is_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ':' && punct.spacing() == proc_macro2::Spacing::Joint)
        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}

fn skip_angle_generics(tokens: &[TokenTree], cursor: &mut usize) {
    if !matches!(tokens.get(*cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == '<') {
        return;
    }
    let mut depth = 0usize;
    while *cursor < tokens.len() {
        if let TokenTree::Punct(punct) = &tokens[*cursor] {
            if punct.as_char() == '<' {
                depth += 1;
            } else if punct.as_char() == '>' {
                depth = depth.saturating_sub(1);
                *cursor += 1;
                if depth == 0 {
                    return;
                }
                continue;
            }
        }
        *cursor += 1;
    }
}

fn call_at(tokens: &[TokenTree], index: usize) -> Option<(usize, Vec<String>, Vec<TokenTree>)> {
    let mut cursor = index;
    let mut segments = Vec::new();
    if is_double_colon(tokens, cursor) {
        cursor += 2;
    }
    loop {
        if let Some(TokenTree::Group(group)) = tokens.get(cursor) {
            if group.delimiter() != proc_macro2::Delimiter::Parenthesis || segments.is_empty() {
                return None;
            }
            return Some((cursor, segments, group.stream().into_iter().collect()));
        }
        let TokenTree::Ident(ident) = tokens.get(cursor)? else {
            return None;
        };
        segments.push(ident_name(ident));
        cursor += 1;
        if is_double_colon(tokens, cursor) {
            cursor += 2;
            skip_angle_generics(tokens, &mut cursor);
            continue;
        }
    }
}

fn module_path_segments(relative: &str) -> Vec<String> {
    let after = relative
        .find("/src/")
        .map(|position| &relative[position + 5..])
        .or_else(|| relative.strip_prefix("src/"))
        .unwrap_or(relative);
    let mut segments: Vec<String> = after
        .split('/')
        .map(|segment| segment.strip_suffix(".rs").unwrap_or(segment).to_string())
        .collect();
    match segments.last().map(String::as_str) {
        Some("lib") | Some("main") | Some("mod") => {
            segments.pop();
        }
        _ => {}
    }
    segments
}

/// Computes the candidate module-relative paths for a use path or call prefix.
fn normalized_use_candidates(parts: &[String], source_module: &str) -> Vec<Vec<String>> {
    let source: Vec<String> = source_module
        .split("::")
        .filter(|segment| !segment.is_empty())
        .map(str::to_string)
        .collect();
    let mut index = 0usize;
    let mut base: Option<Vec<String>> = None;
    while index < parts.len() {
        match parts[index].as_str() {
            "crate" => {
                base = Some(Vec::new());
                index += 1;
            }
            "self" => {
                base = Some(source.clone());
                index += 1;
            }
            "super" => {
                let mut candidate = base.clone().unwrap_or_else(|| source.clone());
                candidate.pop();
                base = Some(candidate);
                index += 1;
            }
            _ => break,
        }
    }
    let rest: Vec<String> = parts[index..].to_vec();
    let mut results = Vec::new();
    match base {
        Some(mut candidate) => {
            candidate.extend(rest);
            results.push(candidate);
        }
        None => {
            results.push(rest.clone());
            if !source.is_empty() {
                let mut candidate = source;
                candidate.extend(rest);
                results.push(candidate);
            }
        }
    }
    results.retain(|candidate| !candidate.is_empty());
    results.sort();
    results.dedup();
    results
}

fn resolve_owner_path(segments: &[String], summary: &SynthesisSummary) -> String {
    if segments.len() < 2 {
        return String::new();
    }
    let last = segments.last().map(String::as_str).unwrap_or("");
    if !matches!(last, "new" | "new_raw") {
        return String::new();
    }
    let owner = segments.get(segments.len() - 2).map(String::as_str).unwrap_or("");
    if let Some(mapped) = summary.token_aliases.get(owner) {
        return mapped.clone();
    }
    let module_part = &segments[..segments.len() - 2];
    if !module_part.is_empty() {
        for key in normalized_use_candidates(module_part, &summary.source_module) {
            let key = key.join("::");
            if let Some(map) = summary.token_modules.get(&key)
                && let Some(mapped) = map.get(owner)
            {
                return mapped.clone();
            }
        }
    }
    owner.to_string()
}

fn collect_type_aliases(tokens: &[TokenTree], entries: &mut Vec<(Vec<String>, String)>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_name(ident) == "type"
            && let Some(TokenTree::Ident(alias)) = tokens.get(index + 1)
        {
            let mut cursor = index + 2;
            while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == '=') {
                cursor += 1;
            }
            if cursor + 1 < tokens.len() {
                cursor += 1;
                let mut path = Vec::new();
                while cursor < tokens.len() {
                    match &tokens[cursor] {
                        TokenTree::Ident(segment) => path.push(ident_name(segment)),
                        TokenTree::Punct(punct) if punct.as_char() == ':' => {}
                        TokenTree::Punct(punct) if matches!(punct.as_char(), ';' | '<') => break,
                        _ => break,
                    }
                    cursor += 1;
                }
                if !path.is_empty() {
                    entries.push((path, ident_name(alias)));
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_type_aliases(&group.stream().into_iter().collect::<Vec<_>>(), entries);
        }
        index += 1;
    }
}

fn collect_use_entries_recursive(tokens: &[TokenTree], entries: &mut Vec<(Vec<String>, String)>, globs: &mut Vec<Vec<String>>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_name(ident) == "use"
            && !matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '<')
        {
            let mut cursor = index + 1;
            while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
                cursor += 1;
            }
            let clause: Vec<TokenTree> = tokens[index + 1..cursor].to_vec();
            let mut clause_index = 0usize;
            super::proc_macro_reexport::parse_use_entries(&clause, &mut clause_index, &[], entries, globs);
            index = cursor.saturating_add(1);
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_use_entries_recursive(&group.stream().into_iter().collect::<Vec<_>>(), entries, globs);
        }
        index += 1;
    }
}

#[derive(Default)]
struct RawModule {
    entries: Vec<(Vec<String>, String)>,
    globs: Vec<Vec<String>>,
    alias_paths: HashMap<String, Vec<String>>,
    conflicts: HashSet<String>,
}

pub(super) struct TokenSourceAliases {
    pub(super) per_file: Vec<HashMap<String, String>>,
    pub(super) modules: HashMap<String, HashMap<String, String>>,
    pub(super) module_of_file: Vec<String>,
}

fn resolve_token_path(
    module_key: &str,
    path: &[String],
    raw: &HashMap<String, RawModule>,
    resolved: &HashMap<String, HashMap<String, String>>,
) -> Option<String> {
    let alias_paths = raw.get(module_key).map(|module| &module.alias_paths);
    let mut segments = path.to_vec();
    for _ in 0..16 {
        let Some(first) = segments.first() else {
            break;
        };
        let Some(target) = alias_paths.and_then(|aliases| aliases.get(first)) else {
            break;
        };
        if target.len() == 1 && target.first() == Some(first) {
            break;
        }
        let mut expanded = target.clone();
        expanded.extend(segments.iter().skip(1).cloned());
        if expanded == segments {
            break;
        }
        segments = expanded;
    }
    for full in normalized_use_candidates(&segments, module_key) {
        if full.len() == 2
            && matches!(full[0].as_str(), "proc_macro" | "proc_macro2")
            && matches!(full[1].as_str(), "Ident" | "Punct" | "Group")
        {
            return Some(full[1].clone());
        }
        if full.len() >= 2 {
            let module_part = full[..full.len() - 1].join("::");
            let name = full.last()?;
            if let Some(map) = resolved.get(&module_part)
                && let Some(canonical) = map.get(name)
            {
                return Some(canonical.clone());
            }
        } else if let Some(name) = full.first() {
            for key in ["", module_key] {
                if let Some(map) = resolved.get(key)
                    && let Some(canonical) = map.get(name)
                {
                    return Some(canonical.clone());
                }
            }
        }
    }
    None
}

/// Resolves token aliases and reexport chains per source module and returns one alias map per file.
/// Conflicting bindings inside a module are marked with the `?` sentinel so callers fail closed.
pub(super) fn collect_token_source_aliases(parsed: &[(String, Vec<TokenTree>)]) -> TokenSourceAliases {
    let mut raw: HashMap<String, RawModule> = HashMap::new();
    let mut module_of_file = Vec::new();
    for (relative, tokens) in parsed {
        let module_key = module_path_segments(relative).join("::");
        let mut entries = Vec::new();
        let mut globs = Vec::new();
        collect_use_entries_recursive(tokens, &mut entries, &mut globs);
        collect_type_aliases(tokens, &mut entries);
        let module = raw.entry(module_key.clone()).or_default();
        for (path, binding) in entries {
            match module.alias_paths.get(&binding) {
                Some(existing) if existing != &path => {
                    module.conflicts.insert(binding.clone());
                }
                Some(_) => {}
                None => {
                    module.alias_paths.insert(binding.clone(), path.clone());
                }
            }
            module.entries.push((path, binding));
        }
        for glob in globs {
            module.globs.push(glob);
        }
        module_of_file.push(module_key);
    }
    let mut resolved: HashMap<String, HashMap<String, String>> = raw.keys().map(|key| (key.clone(), HashMap::new())).collect();
    let mut module_keys: Vec<String> = raw.keys().cloned().collect();
    module_keys.sort();
    for _ in 0..64 {
        let mut changed = false;
        for module_key in &module_keys {
            let Some(module) = raw.get(module_key) else {
                continue;
            };
            let mut exports = resolved.get(module_key).cloned().unwrap_or_default();
            for glob in &module.globs {
                for target in normalized_use_candidates(glob, module_key) {
                    let target_key = target.join("::");
                    if let Some(source) = resolved.get(&target_key) {
                        for (name, canonical) in source {
                            if module.conflicts.contains(name) || exports.get(name).is_some_and(|existing| existing != canonical)
                            {
                                continue;
                            }
                            if exports.insert(name.clone(), canonical.clone()).is_none() {
                                changed = true;
                            }
                        }
                    }
                }
            }
            for (path, binding) in &module.entries {
                if module.conflicts.contains(binding) {
                    continue;
                }
                let Some(canonical) = resolve_token_path(module_key, path, &raw, &resolved) else {
                    continue;
                };
                match exports.get(binding) {
                    Some(existing) if existing != &canonical => {}
                    Some(_) => {}
                    None => {
                        exports.insert(binding.clone(), canonical);
                        changed = true;
                    }
                }
            }
            resolved.insert(module_key.clone(), exports);
        }
        if !changed {
            break;
        }
    }
    for (module_key, module) in &raw {
        if let Some(exports) = resolved.get_mut(module_key) {
            for conflict in &module.conflicts {
                exports.insert(conflict.clone(), "?".to_string());
            }
        }
    }
    let per_file = module_of_file
        .iter()
        .map(|module_key| resolved.get(module_key).cloned().unwrap_or_default())
        .collect();
    TokenSourceAliases {
        per_file,
        modules: resolved,
        module_of_file,
    }
}

pub(super) fn rhs_constructor_item(tokens: &[TokenTree], summary: &SynthesisSummary, scope: &ScopeState) -> Option<String> {
    let mut cursor = 0usize;
    while is_double_colon(tokens, cursor) {
        cursor += 2;
    }
    let mut segments = Vec::new();
    loop {
        let TokenTree::Ident(ident) = tokens.get(cursor)? else {
            return None;
        };
        segments.push(ident_name(ident));
        cursor += 1;
        if is_double_colon(tokens, cursor) {
            cursor += 2;
            skip_angle_generics(tokens, &mut cursor);
            continue;
        }
        break;
    }
    if cursor != tokens.len() {
        return None;
    }
    if segments.len() == 1 {
        return scope.constructors.get(&segments[0]).cloned();
    }
    let last = segments.last()?;
    if !matches!(last.as_str(), "new" | "new_raw") {
        return None;
    }
    let owner = resolve_owner_path(&segments, summary);
    matches!(owner.as_str(), "Ident" | "Punct" | "Group").then_some(owner)
}

pub(super) fn note_token_api_call(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    scope: &ScopeState,
    summary: &mut SynthesisSummary,
) {
    let Some((_, segments, arguments)) = call_at(tokens, index) else {
        return;
    };
    let parameters = split_commas(&arguments);
    let first = parameters.first().map(Vec::as_slice).unwrap_or(&[]);
    if first.is_empty() {
        return;
    }
    let (owner, last) = if segments.len() == 1 {
        let Some(owner) = scope.constructors.get(&segments[0]) else {
            return;
        };
        (owner.clone(), "new".to_string())
    } else {
        let last = segments.last().cloned().unwrap_or_default();
        if !matches!(last.as_str(), "new" | "new_raw") {
            return;
        }
        (resolve_owner_path(&segments, summary), last)
    };
    match (owner.as_str(), last.as_str()) {
        ("Ident", "new" | "new_raw") => match evaluate_string_expr(first, context, &scope.values, 0) {
            Some(value)
                if is_risky_ident_name(&value)
                    || value.contains(UNKNOWN_BUILDER)
                    || value.contains(UNKNOWN_FORMAT)
                    || value.contains(super::proc_macro_strings::PARAM_TOKEN) =>
            {
                summary.record_dangerous_ident();
            }
            Some(_) => {}
            None => summary.record_dangerous_ident(),
        },
        ("Punct", "new") => match evaluate_string_expr(first, context, &scope.values, 0) {
            Some(value) if value == "#" => summary.record_punct_hash(),
            Some(value) if value == "!" => summary.record_punct_bang(),
            Some(_) => {}
            None => summary.record_punct_hash(),
        },
        ("Group", "new") => {
            let mut static_delimiter = None;
            for token in first {
                if let TokenTree::Ident(ident) = token {
                    let name = ident_name(ident);
                    if matches!(name.as_str(), "Bracket" | "Brace" | "Parenthesis" | "None") {
                        static_delimiter = Some(name);
                    }
                }
            }
            match static_delimiter.as_deref() {
                Some("Bracket") => summary.record_bracket_group(),
                Some(_) => {}
                None => summary.record_bracket_group(),
            }
        }
        ("?", _) => {
            match evaluate_string_expr(first, context, &scope.values, 0) {
                Some(value) => {
                    if is_risky_ident_name(&value)
                        || value.contains(UNKNOWN_BUILDER)
                        || value.contains(UNKNOWN_FORMAT)
                        || value.contains(super::proc_macro_strings::PARAM_TOKEN)
                    {
                        summary.record_dangerous_ident();
                    }
                    if value == "#" {
                        summary.record_punct_hash();
                    }
                    if value == "!" {
                        summary.record_punct_bang();
                    }
                }
                None => summary.record_dangerous_ident(),
            }
            for token in first {
                if let TokenTree::Ident(ident) = token
                    && ident_name(ident) == "Bracket"
                {
                    summary.record_bracket_group();
                }
            }
        }
        _ => {}
    }
}

pub(super) fn rhs_dangerous_ident_assignment(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    summary: &SynthesisSummary,
) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(tokens.get(index), Some(TokenTree::Ident(_)))
            && let Some((_, segments, arguments)) = call_at(tokens, index)
            && segments.len() >= 2
        {
            let last = segments.last().map(String::as_str).unwrap_or("");
            if matches!(last, "new" | "new_raw") {
                let owner = resolve_owner_path(&segments, summary);
                if owner == "Ident" {
                    let first = split_commas(&arguments).into_iter().next().unwrap_or_default();
                    match evaluate_string_expr(&first, context, locals, 0) {
                        Some(value)
                            if is_risky_ident_name(&value)
                                || value.contains(UNKNOWN_BUILDER)
                                || value.contains(UNKNOWN_FORMAT)
                                || value.contains(super::proc_macro_strings::PARAM_TOKEN) =>
                        {
                            return true;
                        }
                        Some(_) => {}
                        None => return true,
                    }
                } else if owner == "?" {
                    return true;
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && rhs_dangerous_ident_assignment(&group.stream().into_iter().collect::<Vec<_>>(), context, locals, summary)
        {
            return true;
        }
        index += 1;
    }
    false
}

pub(super) fn interpolated_attr_bracket_is_risky(contents: &[TokenTree], known_safe: bool) -> bool {
    if !matches!(contents.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '#') {
        return false;
    }
    if known_safe && contents.len() == 2 && matches!(contents.get(1), Some(TokenTree::Ident(_))) {
        return false;
    }
    true
}

pub(super) fn bracket_mentions_path_or_cfg_attr(contents: &[TokenTree]) -> bool {
    contents
        .iter()
        .any(|token| matches!(token, TokenTree::Ident(ident) if matches!(ident_name(ident).as_str(), "path" | "cfg_attr")))
}
