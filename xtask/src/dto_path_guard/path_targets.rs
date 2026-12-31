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

use super::cfg_scan::{attribute_start, ident_is, ident_name};
use super::include_aliases::{
    GateMode as IncludeGateMode, child_module_aliases, collect_include_aliases, collect_macro_use_export_names,
    macro_use_module_macro_names, out_of_line_macro_use_module, resolve_include_macro_path, shadow_all_include_macros,
    shadow_local_macro,
};
use super::include_eval::evaluate_include_path_in_base_with;
use super::macro_expand::MacroDef;
use super::module_scope::{
    collect_inline_module_macro_defs, collect_top_level_macro_defs, file_module_dir, join_module_dir, macro_use_names_for_module,
    source_contains_word,
};
use super::paths::{crate_dir_for, is_under, lexical_climbs_above_crate, normalize_components, path_to_slash};
use super::rust_source::tokenize;

#[cfg(test)]
pub(super) fn collect_path_attribute_targets(source: &str, source_rel: &str) -> Result<Vec<String>, String> {
    let mut bases = BTreeSet::new();
    bases.insert(parent_dir(source_rel).to_string());
    collect_path_attribute_targets_with_bases(source, source_rel, &bases)
}

#[cfg(test)]
pub(super) fn collect_path_attribute_targets_with_bases(
    source: &str,
    source_rel: &str,
    bases: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let default_base = default_module_base(source_rel, false);
    collect_path_targets(source, source_rel, bases, &default_base, true)
}

pub(super) fn collect_path_attribute_targets_with_context(
    source: &str,
    source_rel: &str,
    bases: &BTreeSet<String>,
    default_base: &str,
) -> Result<Vec<String>, String> {
    collect_path_targets(source, source_rel, bases, default_base, true)
}

pub(super) fn collect_explicit_path_targets_with_context(
    source: &str,
    source_rel: &str,
    bases: &BTreeSet<String>,
    default_base: &str,
) -> Result<Vec<String>, String> {
    collect_path_targets(source, source_rel, bases, default_base, false)
}

pub(super) fn default_module_base(source_rel: &str, root_or_included: bool) -> String {
    if root_or_included {
        return parent_dir(source_rel).to_string();
    }
    let Some((parent, file)) = source_rel.rsplit_once('/') else {
        return String::new();
    };
    let stem = file.strip_suffix(".rs").unwrap_or(file);
    if matches!(stem, "lib" | "main" | "mod") || file == "build.rs" || parent.ends_with("/src/bin") {
        parent.to_string()
    } else {
        format!("{parent}/{stem}")
    }
}

fn collect_path_targets(
    source: &str,
    source_rel: &str,
    bases: &BTreeSet<String>,
    default_base: &str,
    include_default_modules: bool,
) -> Result<Vec<String>, String> {
    let tokens = tokenize(source).map_err(|error| format!("{source_rel}: cannot tokenize Rust source: {error}"))?;
    let mut targets = HashSet::new();
    let crate_rel = crate_dir_for(source_rel);
    if bases.is_empty() {
        walk_path_targets(
            &tokens,
            parent_dir(source_rel),
            default_base,
            crate_rel.as_deref(),
            include_default_modules,
            &mut targets,
        );
    } else {
        for base in bases {
            walk_path_targets(&tokens, base, default_base, crate_rel.as_deref(), include_default_modules, &mut targets);
        }
    }
    let mut result: Vec<String> = targets.into_iter().collect();
    result.sort();
    if let Some(target) = result.iter().find(|target| {
        (target.starts_with('/') && target.as_str() != "/") || target.split('/').any(|component| component == "..")
    }) {
        return Err(format!("{source_rel}: path attribute target `{target}` escapes the repository root"));
    }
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

fn walk_path_targets(
    tokens: &[TokenTree],
    attribute_base: &str,
    default_base: &str,
    crate_rel: Option<&str>,
    include_default_modules: bool,
    targets: &mut HashSet<String>,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        let mut attribute_paths = Vec::new();
        let mut conditional_attribute_paths = Vec::new();
        let has_attributes = attribute_start(tokens, index).is_some();
        let mut item_start = index;
        if has_attributes {
            let mut current = index;
            while let Some((group_index, _, _)) = attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    let conditional = matches!(inner.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg_attr"));
                    if conditional {
                        collect_paths_in_attribute_tokens(&inner, attribute_base, crate_rel, &mut conditional_attribute_paths);
                    } else {
                        collect_paths_in_attribute_tokens(&inner, attribute_base, crate_rel, &mut attribute_paths);
                    }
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
                        let (inner_paths, remaining) = leading_inner_path_targets(&child_tokens, attribute_base, crate_rel);
                        let effective_paths: Vec<String> = if !attribute_paths.is_empty() {
                            attribute_paths.clone()
                        } else {
                            let mut paths = conditional_attribute_paths.clone();
                            for path in &inner_paths {
                                if !paths.contains(path) {
                                    paths.push(path.clone());
                                }
                            }
                            paths
                        };
                        for target in &effective_paths {
                            targets.insert(format!("{}/", target.trim_end_matches('/')));
                        }
                        let child_bases: Vec<String> = if effective_paths.is_empty() {
                            vec![join_base(default_base, &name)]
                        } else {
                            effective_paths
                        };
                        for child_base in child_bases {
                            walk_path_targets(remaining, &child_base, &child_base, crate_rel, include_default_modules, targets);
                        }
                        index = brace_index + 1;
                        continue;
                    }
                }
                ModuleItem::OutOfLine { semicolon_index, name } => {
                    let mut explicit_paths = attribute_paths.clone();
                    explicit_paths.extend(conditional_attribute_paths.iter().cloned());
                    if explicit_paths.is_empty() {
                        if include_default_modules {
                            for candidate in [
                                format!("{}.rs", join_base(default_base, &name)),
                                format!("{}/mod.rs", join_base(default_base, &name)),
                            ] {
                                if let Some(normalized) = normalize_components(Path::new(&candidate)) {
                                    targets.insert(normalized);
                                }
                            }
                        }
                    } else {
                        for target in explicit_paths {
                            targets.insert(target);
                        }
                    }
                    index = semicolon_index + 1;
                    continue;
                }
            }
        } else {
            for target in attribute_paths.into_iter().chain(conditional_attribute_paths) {
                targets.insert(target);
            }
            if has_attributes {
                index = item_start;
                continue;
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            walk_path_targets(
                &group.stream().into_iter().collect::<Vec<_>>(),
                attribute_base,
                default_base,
                crate_rel,
                include_default_modules,
                targets,
            );
        }
        index += 1;
    }
}

fn leading_inner_path_targets<'a>(
    tokens: &'a [TokenTree],
    base: &str,
    crate_rel: Option<&str>,
) -> (Vec<String>, &'a [TokenTree]) {
    let mut paths = Vec::new();
    let mut index = 0usize;
    while let Some((group_index, inner, _)) = attribute_start(tokens, index) {
        if !inner {
            break;
        }
        if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
            let inner_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_paths_in_attribute_tokens(&inner_tokens, base, crate_rel, &mut paths);
        }
        index = group_index + 1;
    }
    (paths, &tokens[index..])
}

pub(super) fn path_attribute_targets(attributes: &[(Vec<TokenTree>, bool)], base: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for (tokens, inner) in attributes {
        if !inner {
            collect_paths_in_attribute_tokens(tokens, base, None, &mut targets);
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

fn collect_paths_in_attribute_tokens(tokens: &[TokenTree], base: &str, crate_rel: Option<&str>, out: &mut Vec<String>) {
    if let Some(path) = path_literal_value(tokens) {
        let absolute = Path::new(&path).is_absolute();
        let joined = if absolute { path } else { join_base(base, &path) };
        match normalize_components(Path::new(&joined)) {
            Some(target) => {
                if crate_rel
                    .is_some_and(|crate_rel| lexical_climbs_above_crate(&joined, crate_rel) && is_under(&target, crate_rel))
                    && !is_under(&target, "fuzz/support")
                    && !is_under(&target, "generated")
                    && !absolute
                {
                    out.push(joined);
                } else {
                    out.push(target);
                }
            }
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
            collect_paths_in_attribute_tokens(attribute, base, crate_rel, out);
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

#[cfg(test)]
pub(super) use super::include_eval::evaluate_include_path;
pub(super) use super::include_eval::{EvalContext, evaluate_include_path_with};

pub(super) fn parent_dir(source_rel: &str) -> &str {
    source_rel.rsplit_once('/').map_or("", |(parent, _)| parent)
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

pub(super) struct IncludeBases {
    pub(super) bases: HashMap<String, BTreeSet<String>>,
    pub(super) included: HashSet<String>,
}

pub(super) fn compute_include_bases(root: &Path, root_canon: &Path, files: &[(String, String)]) -> Result<IncludeBases, String> {
    let file_set: HashSet<&str> = files.iter().map(|(relative, _)| relative.as_str()).collect();
    let bases: HashMap<String, BTreeSet<String>> = files
        .iter()
        .map(|(relative, _)| {
            let mut set = BTreeSet::new();
            set.insert(parent_dir(relative).to_string());
            (relative.clone(), set)
        })
        .collect();
    let mut included: HashSet<String> = HashSet::new();
    let file_macro_names = raw_file_macro_names(files);
    let raw_arguments: HashMap<String, Vec<Vec<TokenTree>>> = files
        .iter()
        .map(|(relative, source)| {
            collect_raw_code_include_arguments(source, relative, Some(&file_macro_names), None)
                .map(|arguments| (relative.clone(), arguments))
        })
        .collect::<Result<_, _>>()?;
    let mut file_macro_defs: HashMap<String, HashMap<String, MacroDef>> = HashMap::new();
    for (relative, source) in files {
        if !source_contains_word(source, "macro_rules") {
            continue;
        }
        if let Ok(tokens) = tokenize(source) {
            let mut defs = HashMap::new();
            collect_top_level_macro_defs(&tokens, IncludeGateMode::ProbeWidened, &mut defs);
            collect_inline_module_macro_defs(&tokens, IncludeGateMode::ProbeWidened, "", &mut defs);
            if !defs.is_empty() {
                file_macro_defs.insert(relative.clone(), defs);
            }
        }
    }
    let empty_defs = HashMap::new();
    let empty_aliases = HashMap::new();
    for (relative, _) in files {
        let Some(arguments_list) = raw_arguments.get(relative) else {
            continue;
        };
        let current_bases: Vec<String> = bases.get(relative).cloned().unwrap_or_default().into_iter().collect();
        let defs = file_macro_defs.get(relative).unwrap_or(&empty_defs);
        let context = EvalContext {
            aliases: &empty_aliases,
            macro_defs: defs,
            root: Some(root),
            module_path: "",
            crate_rel: None,
            code_include: false,
        };
        for arguments in arguments_list {
            for base in &current_bases {
                let Some(target) = evaluate_include_path_in_base_with(arguments, base, relative, &context) else {
                    continue;
                };
                let canonical = canonical_or_lexical(root, root_canon, &target);
                for key in [target, canonical] {
                    if file_set.contains(key.as_str()) {
                        included.insert(key);
                    }
                }
            }
        }
    }
    Ok(IncludeBases { bases, included })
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
