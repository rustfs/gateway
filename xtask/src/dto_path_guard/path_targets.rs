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

//! Path-attribute target and include-base resolution for the DTO boundary audits.
//!
//! Responsible for: resolving `#[path]`/`cfg_attr(..., path = ...)` targets against every base
//! directory an `include!` splice can place them in, marking inline-module bases as directory
//! prefixes, evaluating include paths, and propagating include bases through code includes.
//! NOT responsible for: cfg-gate admission, crate ownership, or rustc probes. Upstream: source
//! token streams and the repository root. Downstream: `build_includes.rs`, `build_depinfo.rs`, and
//! `dto_path_guard.rs`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::cfg_scan::{attribute_start, ident_is, ident_name, is_double_colon};
use super::include_aliases::{
    GateMode as IncludeGateMode, child_module_aliases, collect_include_aliases, collect_macro_use_export_names,
    macro_use_module_macro_names, out_of_line_macro_use_module, resolve_include_macro_path, shadow_all_include_macros,
    shadow_local_macro,
};
use super::module_scope::{file_module_dir, join_module_dir, macro_use_names_for_module, source_contains_word};
use super::paths::{normalize_components, path_to_slash};
use super::rust_source::tokenize;

#[cfg(test)]
pub(super) fn collect_path_attribute_targets(source: &str, source_rel: &str) -> Result<Vec<String>, String> {
    let mut bases = BTreeSet::new();
    bases.insert(parent_dir(source_rel).to_string());
    collect_path_attribute_targets_with_bases(source, source_rel, &bases)
}

pub(super) fn collect_path_attribute_targets_with_bases(
    source: &str,
    source_rel: &str,
    bases: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let tokens = tokenize(source).map_err(|error| format!("{source_rel}: cannot tokenize Rust source: {error}"))?;
    let mut targets = HashSet::new();
    if bases.is_empty() {
        walk_path_targets(&tokens, parent_dir(source_rel), &mut targets);
    } else {
        for base in bases {
            walk_path_targets(&tokens, base, &mut targets);
        }
    }
    let mut result: Vec<String> = targets.into_iter().collect();
    result.sort();
    Ok(result)
}

enum ModuleItem {
    Inline { brace_index: usize, name: String },
    OutOfLine { semicolon_index: usize, name: String },
}

fn module_item(tokens: &[TokenTree], start: usize) -> Option<ModuleItem> {
    let mut index = start;
    loop {
        match tokens.get(index)? {
            TokenTree::Ident(ident) => match ident_name(ident).as_str() {
                "pub" => {
                    index += 1;
                    if let Some(TokenTree::Group(group)) = tokens.get(index)
                        && group.delimiter() == Delimiter::Parenthesis
                    {
                        index += 1;
                    }
                }
                "unsafe" | "async" | "const" | "extern" | "default" => index += 1,
                "mod" => break,
                _ => return None,
            },
            _ => return None,
        }
    }
    index += 1;
    let TokenTree::Ident(name) = tokens.get(index)? else {
        return None;
    };
    let name = ident_name(name);
    index += 1;
    match tokens.get(index) {
        Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => Some(ModuleItem::Inline {
            brace_index: index,
            name,
        }),
        Some(TokenTree::Punct(punct)) if punct.as_char() == ';' => Some(ModuleItem::OutOfLine {
            semicolon_index: index,
            name,
        }),
        _ => None,
    }
}

fn walk_path_targets(tokens: &[TokenTree], base: &str, targets: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        let mut attribute_paths = Vec::new();
        let has_attributes = attribute_start(tokens, index).is_some();
        let mut item_start = index;
        if has_attributes {
            let mut current = index;
            while let Some((group_index, _, _)) = attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    collect_paths_in_attribute_tokens(&inner, base, &mut attribute_paths);
                }
                current = group_index + 1;
            }
            item_start = current;
        }
        if let Some(item) = module_item(tokens, item_start) {
            match item {
                ModuleItem::Inline { brace_index, name } => {
                    if let Some(TokenTree::Group(group)) = tokens.get(brace_index) {
                        let child_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
                        let (inner_paths, remaining) = leading_inner_path_targets(&child_tokens, base);
                        let effective_paths = if attribute_paths.is_empty() {
                            &inner_paths
                        } else {
                            &attribute_paths
                        };
                        for target in effective_paths {
                            targets.insert(format!("{}/", target.trim_end_matches('/')));
                        }
                        let child_base = if let Some(target) = attribute_paths.last() {
                            target.clone()
                        } else if let Some(target) = inner_paths.first() {
                            target.clone()
                        } else {
                            join_base(base, &name)
                        };
                        walk_path_targets(remaining, &child_base, targets);
                        if child_base != base {
                            walk_path_targets(remaining, base, targets);
                        }
                        index = brace_index + 1;
                        continue;
                    }
                }
                ModuleItem::OutOfLine { semicolon_index, name } => {
                    if attribute_paths.is_empty() {
                        for candidate in [
                            format!("{}.rs", join_base(base, &name)),
                            format!("{}/mod.rs", join_base(base, &name)),
                        ] {
                            if let Some(normalized) = normalize_components(Path::new(&candidate)) {
                                targets.insert(normalized);
                            }
                        }
                    } else {
                        for target in attribute_paths {
                            targets.insert(target);
                        }
                    }
                    index = semicolon_index + 1;
                    continue;
                }
            }
        } else {
            for target in attribute_paths {
                targets.insert(target);
            }
            if has_attributes {
                index = item_start;
                continue;
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            walk_path_targets(&group.stream().into_iter().collect::<Vec<_>>(), base, targets);
        }
        index += 1;
    }
}

fn leading_inner_path_targets<'a>(tokens: &'a [TokenTree], base: &str) -> (Vec<String>, &'a [TokenTree]) {
    let mut paths = Vec::new();
    let mut index = 0usize;
    while let Some((group_index, inner, _)) = attribute_start(tokens, index) {
        if !inner {
            break;
        }
        if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
            let inner_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_paths_in_attribute_tokens(&inner_tokens, base, &mut paths);
        }
        index = group_index + 1;
    }
    (paths, &tokens[index..])
}

pub(super) fn path_attribute_targets(attributes: &[(Vec<TokenTree>, bool)], base: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for (tokens, inner) in attributes {
        if !inner {
            collect_paths_in_attribute_tokens(tokens, base, &mut targets);
        }
    }
    targets
}

fn join_base(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else if name.is_empty() {
        base.to_string()
    } else {
        format!("{base}/{name}")
    }
}

fn collect_paths_in_attribute_tokens(tokens: &[TokenTree], base: &str, out: &mut Vec<String>) {
    if let Some(path) = path_literal_value(tokens) {
        let joined = if Path::new(&path).is_absolute() {
            path
        } else {
            join_base(base, &path)
        };
        match normalize_components(Path::new(&joined)) {
            Some(target) => out.push(target),
            None => out.push(joined),
        }
        return;
    }
    if let Some(TokenTree::Ident(ident)) = tokens.first()
        && ident_is(ident, "cfg_attr")
        && let Some(TokenTree::Group(group)) = tokens.get(1)
        && group.delimiter() == Delimiter::Parenthesis
    {
        let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
        for attribute in split_commas(&arguments).iter().skip(1) {
            collect_paths_in_attribute_tokens(attribute, base, out);
        }
    }
}

fn path_literal_value(tokens: &[TokenTree]) -> Option<String> {
    if !matches!(tokens.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "path")) {
        return None;
    }
    if !matches!(tokens.get(1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=') {
        return None;
    }
    let Some(TokenTree::Literal(literal)) = tokens.get(2) else {
        return None;
    };
    let value = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone()))).ok()?;
    Some(value.value())
}

pub(super) fn item_end(tokens: &[TokenTree], start: usize) -> usize {
    if matches!(tokens.get(start), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace) {
        return start + 1;
    }
    let mut brace_item = false;
    let mut index = start;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Ident(ident) => {
                let name = ident_name(ident);
                if matches!(
                    name.as_str(),
                    "pub" | "crate" | "self" | "super" | "default" | "unsafe" | "async" | "extern" | "const" | "static"
                ) {
                    if name == "extern" {
                        brace_item = true;
                    }
                    index += 1;
                    if name == "extern"
                        && let Some(TokenTree::Literal(_)) = tokens.get(index)
                    {
                        index += 1;
                        continue;
                    }
                    continue;
                }
                brace_item = matches!(
                    name.as_str(),
                    "mod" | "fn" | "impl" | "trait" | "struct" | "enum" | "union" | "macro_rules"
                );
                if name == "macro_rules" {
                    return if matches!(tokens.get(index + 3), Some(TokenTree::Group(_))) {
                        index + 4
                    } else {
                        tokens.len()
                    };
                }
                break;
            }
            TokenTree::Group(group) if group.delimiter() != Delimiter::Brace => {
                index += 1;
                continue;
            }
            TokenTree::Literal(_) => {
                index += 1;
                continue;
            }
            _ => break,
        }
    }
    let mut angle_depth = 0usize;
    let mut index = start;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Punct(punct) if punct.as_char() == ';' => return index + 1,
            TokenTree::Punct(punct) if punct.as_char() == '<' => angle_depth += 1,
            TokenTree::Punct(punct) if punct.as_char() == '>' => angle_depth = angle_depth.saturating_sub(1),
            TokenTree::Group(group) if brace_item && angle_depth == 0 && group.delimiter() == Delimiter::Brace => {
                return index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    tokens.len()
}

pub(super) fn evaluate_include_path(arguments: &[TokenTree], source_rel: &str) -> Option<String> {
    evaluate_include_path_in_base(arguments, parent_dir(source_rel), source_rel)
}

pub(super) fn evaluate_include_path_in_base(arguments: &[TokenTree], base: &str, source_rel: &str) -> Option<String> {
    let (value, anchored) = evaluate_string_tokens(arguments, source_rel)?;
    if value.starts_with('/') {
        return None;
    }
    if anchored {
        return normalize_components(Path::new(&value));
    }
    let joined = if base.is_empty() { value } else { format!("{base}/{value}") };
    normalize_components(Path::new(&joined))
}

fn parent_dir(source_rel: &str) -> &str {
    source_rel.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn macro_path_and_group(tokens: &[TokenTree]) -> Option<(&proc_macro2::Ident, &proc_macro2::Group)> {
    let mut end = tokens.len();
    let TokenTree::Group(group) = tokens.get(end.checked_sub(1)?)? else {
        return None;
    };
    end -= 1;
    if end > 0 && matches!(&tokens[end - 1], TokenTree::Punct(punct) if punct.as_char() == '!') {
        end -= 1;
    }
    let mut cursor = 0usize;
    if is_double_colon(tokens, cursor) {
        cursor += 2;
    }
    let mut segments: Vec<&proc_macro2::Ident> = Vec::new();
    loop {
        let TokenTree::Ident(ident) = tokens.get(cursor)? else {
            return None;
        };
        segments.push(ident);
        cursor += 1;
        if cursor == end {
            break;
        }
        if cursor + 1 >= end || !is_double_colon(tokens, cursor) {
            return None;
        }
        cursor += 2;
    }
    let last = *segments.last()?;
    let root = *segments.first()?;
    if segments.len() == 1 || (segments.len() == 2 && (ident_is(root, "std") || ident_is(root, "core"))) {
        Some((last, group))
    } else {
        None
    }
}

fn evaluate_string_tokens(tokens: &[TokenTree], source_rel: &str) -> Option<(String, bool)> {
    if tokens.len() == 1
        && let TokenTree::Literal(literal) = &tokens[0]
        && let Ok(path) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
    {
        return Some((path.value(), false));
    }
    let (ident, group) = macro_path_and_group(tokens)?;
    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
    if ident_is(ident, "env") {
        let parts = split_commas(&arguments);
        let first = parts.first()?;
        if first.len() == 1
            && let TokenTree::Literal(literal) = &first[0]
            && let Ok(name) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
            && name.value() == "CARGO_MANIFEST_DIR"
            && source_rel.starts_with("crates/")
        {
            let crate_rel = source_rel.split('/').take(2).collect::<Vec<_>>().join("/");
            return Some((crate_rel, true));
        }
        return None;
    }
    if ident_is(ident, "concat") {
        let mut value = String::new();
        let mut anchored = false;
        for part in split_commas(&arguments) {
            if part.is_empty() {
                continue;
            }
            let (part_value, part_anchored) = evaluate_string_tokens(&part, source_rel)?;
            value.push_str(&part_value);
            anchored |= part_anchored;
        }
        return Some((value, anchored));
    }
    None
}

pub(super) fn split_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for token in tokens {
        if matches!(token, TokenTree::Punct(punct) if punct.as_char() == ',') {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(token.clone());
        }
    }
    parts.push(current);
    parts
}

pub(super) fn compute_include_bases(
    root: &Path,
    root_canon: &Path,
    files: &[(String, String)],
) -> Result<HashMap<String, BTreeSet<String>>, String> {
    let file_set: HashSet<&str> = files.iter().map(|(relative, _)| relative.as_str()).collect();
    let mut bases: HashMap<String, BTreeSet<String>> = files
        .iter()
        .map(|(relative, _)| {
            let mut set = BTreeSet::new();
            set.insert(parent_dir(relative).to_string());
            (relative.clone(), set)
        })
        .collect();
    let file_macro_names = raw_file_macro_names(files);
    let raw_arguments: HashMap<String, Vec<Vec<TokenTree>>> = files
        .iter()
        .map(|(relative, source)| {
            collect_raw_code_include_arguments(source, relative, Some(&file_macro_names), None)
                .map(|arguments| (relative.clone(), arguments))
        })
        .collect::<Result<_, _>>()?;
    for _ in 0..files.len().max(1) * 2 {
        let mut changed = false;
        for (relative, _) in files {
            let current_bases: Vec<String> = bases.get(relative).cloned().unwrap_or_default().into_iter().collect();
            let Some(arguments_list) = raw_arguments.get(relative) else {
                continue;
            };
            for arguments in arguments_list {
                for base in &current_bases {
                    let Some(target) = evaluate_include_path_in_base(arguments, base, relative) else {
                        continue;
                    };
                    let canonical = canonical_or_lexical(root, root_canon, &target);
                    for key in [target, canonical] {
                        if file_set.contains(key.as_str()) && bases.entry(key).or_default().insert(base.clone()) {
                            changed = true;
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    Ok(bases)
}

pub(super) fn canonical_or_lexical(root: &Path, root_canon: &Path, target: &str) -> String {
    fs::canonicalize(root.join(target))
        .ok()
        .and_then(|actual| actual.strip_prefix(root_canon).ok().and_then(path_to_slash))
        .unwrap_or_else(|| target.to_string())
}

fn raw_file_macro_names(files: &[(String, String)]) -> HashMap<String, Vec<String>> {
    let mut names = HashMap::new();
    for (relative, source) in files {
        if !source_contains_word(source, "macro_rules") {
            names.insert(relative.clone(), Vec::new());
            continue;
        }
        if let Ok(tokens) = tokenize(source) {
            names.insert(relative.clone(), collect_macro_use_export_names(&tokens, IncludeGateMode::ProbeWidened));
        }
    }
    names
}

pub(super) fn raw_code_include_targets(
    source: &str,
    source_rel: &str,
    file_macro_names: Option<&HashMap<String, Vec<String>>>,
    inherited_aliases: Option<&HashMap<String, String>>,
) -> Result<Vec<String>, String> {
    let arguments = collect_raw_code_include_arguments(source, source_rel, file_macro_names, inherited_aliases)?;
    let base = parent_dir(source_rel);
    let mut targets = Vec::new();
    for argument in arguments {
        let Some((value, anchored)) = evaluate_string_tokens(&argument, source_rel) else {
            continue;
        };
        if value.starts_with('/') {
            targets.push(value);
            continue;
        }
        let joined = if anchored || base.is_empty() {
            value.clone()
        } else {
            format!("{base}/{value}")
        };
        match normalize_components(Path::new(&joined)) {
            Some(target) => targets.push(target),
            None => targets.push(value),
        }
    }
    Ok(targets)
}

fn collect_raw_code_include_arguments(
    source: &str,
    source_rel: &str,
    file_macro_names: Option<&HashMap<String, Vec<String>>>,
    inherited_aliases: Option<&HashMap<String, String>>,
) -> Result<Vec<Vec<TokenTree>>, String> {
    if !source.contains('!') {
        return Ok(Vec::new());
    }
    let tokens = tokenize(source).map_err(|error| format!("{source_rel}: cannot tokenize Rust source: {error}"))?;
    let mut aliases = inherited_aliases.cloned().unwrap_or_default();
    let mut arguments = Vec::new();
    let module_dir = file_module_dir(source_rel);
    collect_raw_include_arguments(&tokens, &mut aliases, &mut arguments, None, &module_dir, file_macro_names);
    Ok(arguments)
}

fn collect_raw_include_arguments(
    tokens: &[TokenTree],
    aliases: &mut HashMap<String, String>,
    arguments: &mut Vec<Vec<TokenTree>>,
    inherited_module_aliases: Option<&HashMap<String, String>>,
    module_dir: &str,
    file_macro_names: Option<&HashMap<String, Vec<String>>>,
) {
    let is_module_scope = inherited_module_aliases.is_none();
    collect_include_aliases(tokens, aliases);
    let mut module_aliases = match inherited_module_aliases {
        Some(parent) => parent.clone(),
        None => aliases.clone(),
    };
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            if ident_is(ident, "mod") && out_of_line_macro_use_module(tokens, index) {
                let module_name = tokens.get(index + 1).and_then(|token| match token {
                    TokenTree::Ident(name) => Some(ident_name(name)),
                    _ => None,
                });
                if let Some(names) = module_name.and_then(|name| macro_use_names_for_module(module_dir, &name, file_macro_names))
                {
                    for name in names {
                        shadow_local_macro(aliases, &name);
                        if is_module_scope {
                            shadow_local_macro(&mut module_aliases, &name);
                        }
                    }
                } else {
                    aliases.clear();
                    shadow_all_include_macros(aliases);
                    if is_module_scope {
                        module_aliases.clear();
                        shadow_all_include_macros(&mut module_aliases);
                    }
                }
            }
            if ident_is(ident, "macro_rules")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Ident(name)) = tokens.get(index + 2)
            {
                let name = ident_name(name);
                shadow_local_macro(aliases, &name);
                if is_module_scope {
                    shadow_local_macro(&mut module_aliases, &name);
                }
                if matches!(tokens.get(index + 3), Some(TokenTree::Group(_))) {
                    index += 4;
                    continue;
                }
            }
            if let Some(resolved) = resolve_include_macro_path(tokens, index, aliases, &module_aliases)
                && resolved.resolved == "include"
                && matches!(tokens.get(index + resolved.name_offset + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + resolved.name_offset + 2)
            {
                arguments.push(group.stream().into_iter().collect());
                index += resolved.name_offset + 3;
                continue;
            }
            if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(index + 2), Some(TokenTree::Group(_)))
            {
                index += 3;
                continue;
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            let module_body = index >= 2
                && matches!(&tokens[index - 2], TokenTree::Ident(ident) if ident_is(ident, "mod"))
                && matches!(&tokens[index - 1], TokenTree::Ident(_));
            let mut next_module_dir = module_dir.to_string();
            if module_body {
                if let Some(TokenTree::Ident(module_name)) = tokens.get(index - 1) {
                    next_module_dir = join_module_dir(module_dir, &ident_name(module_name));
                }
                for name in macro_use_module_macro_names(tokens, index, super::include_aliases::GateMode::ProbeWidened) {
                    shadow_local_macro(aliases, &name);
                    if is_module_scope {
                        shadow_local_macro(&mut module_aliases, &name);
                    }
                }
            }
            let mut child_aliases = if module_body {
                child_module_aliases(&module_aliases, aliases)
            } else {
                aliases.clone()
            };
            let child_module_aliases = if module_body { None } else { Some(&module_aliases) };
            collect_raw_include_arguments(
                &inner,
                &mut child_aliases,
                arguments,
                child_module_aliases,
                &next_module_dir,
                file_macro_names,
            );
        }
        index += 1;
    }
}
