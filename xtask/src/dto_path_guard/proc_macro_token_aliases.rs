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

//! Token-type alias and reexport resolution across proc-macro source modules.
//!
//! Responsible for: mapping files to declared module paths (including inline modules and
//! `#[path]`-renamed modules), collecting `use`/type-alias entries per module, and resolving them
//! to canonical `Ident`/`Punct`/`Group` names with conflict sentinels. NOT responsible for:
//! token-construction API detection, string folding, or source traversal. Upstream: parsed source
//! tokens. Downstream: `proc_macro_tokens.rs`.

use proc_macro2::TokenTree;
use std::collections::{HashMap, HashSet};

use super::super::cfg_scan::ident_name;
use super::super::proc_macro_taint::ScopeState;
use super::super::proc_macro_text::SynthesisSummary;
use super::super::token_util::is_double_colon;
use super::module_path_segments;
use super::normalized_use_candidates;

#[derive(Default)]
struct RawModule {
    entries: Vec<(Vec<String>, String)>,
    globs: Vec<Vec<String>>,
    alias_paths: HashMap<String, Vec<String>>,
    conflicts: HashSet<String>,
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

fn qualify_module(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}::{name}")
    }
}

fn join_dir(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn module_dir_for_file(relative: &str) -> String {
    let parent = relative.rsplit_once('/').map_or("", |(parent, _)| parent);
    let file = relative.rsplit('/').next().unwrap_or(relative);
    if matches!(file, "lib.rs" | "main.rs" | "mod.rs") {
        parent.to_string()
    } else {
        let stem = file.strip_suffix(".rs").unwrap_or(file);
        join_dir(parent, stem)
    }
}

fn path_attr_value(inner: &[TokenTree]) -> Option<String> {
    if inner.len() >= 3
        && matches!(&inner[0], TokenTree::Ident(ident) if ident_name(ident) == "path")
        && matches!(&inner[1], TokenTree::Punct(punct) if punct.as_char() == '=')
        && let TokenTree::Literal(literal) = &inner[2]
    {
        return super::super::proc_macro_strings::literal_text(literal);
    }
    None
}

fn mod_path_attribute(tokens: &[TokenTree], mod_index: usize) -> Option<String> {
    let mut cursor = mod_index;
    while cursor >= 2 {
        let hash_ok = matches!(tokens.get(cursor - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == '#');
        let group_ok = matches!(
            tokens.get(cursor - 1),
            Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Bracket
        );
        if !(hash_ok && group_ok) {
            break;
        }
        if let Some(TokenTree::Group(group)) = tokens.get(cursor - 1) {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            if let Some(path) = path_attr_value(&inner) {
                return Some(path);
            }
        }
        cursor -= 2;
    }
    None
}

struct AliasWalker<'a> {
    parsed: HashMap<&'a str, &'a Vec<TokenTree>>,
    raw: HashMap<String, RawModule>,
    module_of_file: HashMap<String, String>,
    visited_files: HashSet<String>,
}

impl<'a> AliasWalker<'a> {
    fn add_entry(&mut self, module_key: &str, path: Vec<String>, binding: String) {
        let module = self.raw.entry(module_key.to_string()).or_default();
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

    fn add_glob(&mut self, module_key: &str, glob: Vec<String>) {
        self.raw.entry(module_key.to_string()).or_default().globs.push(glob);
    }

    fn resolve_child_file(&self, name: &str, path_attr: Option<&str>, dir: &str) -> Option<String> {
        let mut candidates = Vec::new();
        if let Some(path) = path_attr {
            let joined = if dir.is_empty() {
                path.to_string()
            } else {
                format!("{dir}/{path}")
            };
            if let Some(normalized) = super::super::paths::normalize_components(std::path::Path::new(&joined)) {
                candidates.push(normalized);
            }
        } else {
            for joined in [format!("{dir}/{name}.rs"), format!("{dir}/{name}/mod.rs")] {
                if let Some(normalized) = super::super::paths::normalize_components(std::path::Path::new(&joined)) {
                    candidates.push(normalized);
                }
            }
        }
        candidates
            .into_iter()
            .find(|candidate| self.parsed.contains_key(candidate.as_str()))
    }

    fn assign_file(&mut self, file: &str, module_key: String, dir: String) {
        if !self.visited_files.insert(file.to_string()) {
            return;
        }
        self.module_of_file.insert(file.to_string(), module_key.clone());
        if let Some(tokens) = self.parsed.get(file).copied() {
            self.collect_module_items(tokens, &module_key, &dir);
        }
    }

    fn collect_module_items(&mut self, tokens: &[TokenTree], module_key: &str, dir: &str) {
        self.raw.entry(module_key.to_string()).or_default();
        let mut index = 0usize;
        while index < tokens.len() {
            if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#') {
                if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && matches!(tokens.get(index + 2), Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Bracket)
                {
                    index += 3;
                    continue;
                }
                if matches!(tokens.get(index + 1), Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Bracket)
                {
                    index += 2;
                    continue;
                }
            }
            if let TokenTree::Ident(ident) = &tokens[index] {
                let name = ident_name(ident);
                if name == "use" && !matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '<') {
                    let mut cursor = index + 1;
                    while cursor < tokens.len()
                        && !matches!(tokens.get(cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == ';')
                    {
                        cursor += 1;
                    }
                    let clause: Vec<TokenTree> = tokens[index + 1..cursor.min(tokens.len())].to_vec();
                    let mut entries = Vec::new();
                    let mut globs = Vec::new();
                    let mut clause_index = 0usize;
                    super::super::proc_macro_reexport::parse_use_entries(
                        &clause,
                        &mut clause_index,
                        &[],
                        &mut entries,
                        &mut globs,
                    );
                    for (path, binding) in entries {
                        self.add_entry(module_key, path, binding);
                    }
                    for glob in globs {
                        self.add_glob(module_key, glob);
                    }
                    index = cursor.saturating_add(1);
                    continue;
                }
                if name == "type"
                    && let Some(TokenTree::Ident(alias)) = tokens.get(index + 1)
                {
                    let mut cursor = index + 2;
                    while cursor < tokens.len()
                        && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == '=' || punct.as_char() == ';')
                    {
                        cursor += 1;
                    }
                    if cursor + 1 < tokens.len() && matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == '=') {
                        cursor += 1;
                        let mut path = Vec::new();
                        while cursor < tokens.len() {
                            match &tokens[cursor] {
                                TokenTree::Ident(segment) => path.push(ident_name(segment)),
                                TokenTree::Punct(punct) if punct.as_char() == ':' => {}
                                _ => break,
                            }
                            cursor += 1;
                        }
                        if !path.is_empty() {
                            self.add_entry(module_key, path, ident_name(alias));
                        }
                    }
                    index += 2;
                    continue;
                }
                if name == "mod"
                    && let Some(TokenTree::Ident(mod_name)) = tokens.get(index + 1)
                {
                    let mod_name = ident_name(mod_name);
                    let child_key = qualify_module(module_key, &mod_name);
                    let child_dir = join_dir(dir, &mod_name);
                    match tokens.get(index + 2) {
                        Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Brace => {
                            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                            self.collect_module_items(&inner, &child_key, &child_dir);
                            index += 3;
                            continue;
                        }
                        Some(TokenTree::Punct(punct)) if punct.as_char() == ';' => {
                            let path_attr = mod_path_attribute(tokens, index);
                            if let Some(file) = self.resolve_child_file(&mod_name, path_attr.as_deref(), dir) {
                                self.assign_file(&file, child_key, child_dir);
                            }
                            index += 3;
                            continue;
                        }
                        _ => {}
                    }
                }
            }
            if let TokenTree::Group(group) = &tokens[index] {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                self.collect_module_items(&inner, module_key, dir);
            }
            index += 1;
        }
    }
}

const DELIMITER_VARIANTS: [&str; 4] = ["Bracket", "Brace", "Parenthesis", "None"];

fn delimiter_walk(
    tokens: &[TokenTree],
    summary: &SynthesisSummary,
    scope: &ScopeState,
    variants: &mut Vec<String>,
    unknown: &mut bool,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                delimiter_walk(&inner, summary, scope, variants, unknown);
            }
            TokenTree::Ident(ident) => {
                let name = ident_name(ident);
                if is_double_colon(tokens, index + 1) {
                    // Path prefix such as `Delimiter` or `proc_macro2`.
                } else if index >= 2
                    && matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == ':')
                    && matches!(&tokens[index - 2], TokenTree::Punct(punct) if punct.as_char() == ':')
                {
                    if DELIMITER_VARIANTS.contains(&name.as_str()) {
                        variants.push(name);
                    } else {
                        *unknown = true;
                    }
                } else if let Some(mapped) = summary
                    .macro_aliases
                    .delimiters
                    .get(&name)
                    .or_else(|| scope.delimiters.get(&name))
                {
                    if DELIMITER_VARIANTS.contains(&mapped.as_str()) {
                        variants.push(mapped.clone());
                    } else {
                        *unknown = true;
                    }
                } else {
                    // Unqualified names could be aliases of `Bracket`; fail closed.
                    *unknown = true;
                }
            }
            _ => {}
        }
        index += 1;
    }
}

pub(in crate::dto_path_guard) fn resolve_delimiter_expression(
    tokens: &[TokenTree],
    summary: &SynthesisSummary,
    scope: &ScopeState,
) -> Option<String> {
    let mut variants = Vec::new();
    let mut unknown = false;
    delimiter_walk(tokens, summary, scope, &mut variants, &mut unknown);
    if unknown || variants.is_empty() {
        return None;
    }
    variants.sort();
    variants.dedup();
    if variants.len() == 1 { variants.pop() } else { None }
}

/// Resolves a `use proc_macro::Delimiter::Bracket as Brace;` style variant import.
pub(in crate::dto_path_guard) fn delimiter_variant_from_use_path(path: &[String]) -> Option<&'static str> {
    if path.len() < 3 {
        return None;
    }
    let last = path.last()?;
    let variant = DELIMITER_VARIANTS.iter().find(|variant| *variant == last)?;
    if path.get(path.len() - 2).map(String::as_str) != Some("Delimiter") {
        return None;
    }
    if !path[..path.len() - 2]
        .iter()
        .any(|segment| matches!(segment.as_str(), "proc_macro" | "proc_macro2"))
    {
        return None;
    }
    Some(*variant)
}

/// True for `use proc_macro::Delimiter::*;` style glob imports.
pub(in crate::dto_path_guard) fn is_delimiter_glob(path: &[String]) -> bool {
    path.last().map(String::as_str) == Some("Delimiter")
        && path
            .iter()
            .any(|segment| matches!(segment.as_str(), "proc_macro" | "proc_macro2"))
}

pub(in crate::dto_path_guard) fn record_delimiter_const(
    tokens: &[TokenTree],
    index: usize,
    summary: &mut SynthesisSummary,
    scope: &ScopeState,
) {
    let mut cursor = index + 1;
    if matches!(tokens.get(cursor), Some(TokenTree::Ident(ident)) if ident_name(ident) == "mut") {
        cursor += 1;
    }
    let Some(TokenTree::Ident(name)) = tokens.get(cursor) else {
        return;
    };
    let binding = ident_name(name);
    cursor += 1;
    let mut equals = None;
    while cursor < tokens.len() {
        match &tokens[cursor] {
            TokenTree::Punct(punct) if punct.as_char() == '=' => {
                if matches!(tokens.get(cursor + 1), Some(TokenTree::Punct(next)) if matches!(next.as_char(), '=' | '>')) {
                    break;
                }
                equals = Some(cursor);
                break;
            }
            TokenTree::Punct(punct) if punct.as_char() == ';' => break,
            _ => {}
        }
        cursor += 1;
    }
    let Some(equals) = equals else {
        summary.macro_aliases.delimiters.remove(&binding);
        return;
    };
    let mut end = equals + 1;
    while end < tokens.len() && !matches!(&tokens[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
        end += 1;
    }
    let resolved = resolve_delimiter_expression(&tokens[equals + 1..end], summary, scope);
    match resolved {
        Some(variant) => {
            summary.macro_aliases.delimiters.insert(binding, variant);
        }
        None => {
            summary.macro_aliases.delimiters.remove(&binding);
        }
    }
}

type ResolvedAliases = (Vec<HashMap<String, String>>, HashMap<String, HashMap<String, String>>, Vec<String>);

pub(super) fn resolve_aliases(parsed: &[(String, Vec<TokenTree>)]) -> ResolvedAliases {
    let mut walker = AliasWalker {
        parsed: parsed.iter().map(|(relative, tokens)| (relative.as_str(), tokens)).collect(),
        raw: HashMap::new(),
        module_of_file: HashMap::new(),
        visited_files: HashSet::new(),
    };
    for (relative, _) in parsed {
        let file = relative.rsplit('/').next().unwrap_or(relative.as_str());
        if matches!(file, "lib.rs" | "main.rs") {
            let parent = relative.rsplit_once('/').map_or("", |(parent, _)| parent);
            if parent.is_empty() || parent == "src" || parent.ends_with("/src") {
                walker.assign_file(relative, String::new(), module_dir_for_file(relative));
            }
        }
    }
    for (relative, _) in parsed {
        if !walker.visited_files.contains(relative.as_str()) {
            let module_key = module_path_segments(relative).join("::");
            walker.assign_file(relative, module_key, module_dir_for_file(relative));
        }
    }
    let module_of_file: Vec<String> = parsed
        .iter()
        .map(|(relative, _)| {
            walker
                .module_of_file
                .get(relative)
                .cloned()
                .unwrap_or_else(|| module_path_segments(relative).join("::"))
        })
        .collect();
    let raw = walker.raw;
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
    (per_file, resolved, module_of_file)
}
