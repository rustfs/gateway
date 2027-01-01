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

use super::cfg_polarity::{expression_always_true, expression_never_true};
use super::cfg_scan::{attribute_start, ident_is, ident_name, parse_cfg_expr};
use super::include_aliases::{GateMode as IncludeGateMode, collect_macro_use_export_names};
use super::macro_expand::MacroDef;
use super::module_scope::{AliasEnvironments, SourceIndex, collect_top_level_macro_defs, module_alias_analysis_indexed};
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
        let mut dead_attributes = false;
        if has_attributes {
            let mut current = index;
            while let Some((group_index, _, _)) = attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    if attribute_always_false(&inner) {
                        dead_attributes = true;
                    }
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
        if dead_attributes {
            let end = item_end(tokens, item_start);
            index = end.max(item_start.saturating_add(1));
            continue;
        }
        if let Some(item) = module_item(tokens, item_start) {
            match item {
                ModuleItem::Inline { brace_index, name } => {
                    if let Some(TokenTree::Group(group)) = tokens.get(brace_index) {
                        let child_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
                        let (inner_paths, remaining, inner_dead) =
                            leading_inner_path_targets(&child_tokens, attribute_base, crate_rel);
                        if inner_dead {
                            index = brace_index + 1;
                            continue;
                        }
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
) -> (Vec<String>, &'a [TokenTree], bool) {
    let mut paths = Vec::new();
    let mut index = 0usize;
    let mut dead = false;
    while let Some((group_index, inner, _)) = attribute_start(tokens, index) {
        if !inner {
            break;
        }
        if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
            let inner_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
            if attribute_always_false(&inner_tokens) {
                dead = true;
            }
            collect_paths_in_attribute_tokens(&inner_tokens, base, crate_rel, &mut paths);
        }
        index = group_index + 1;
    }
    (paths, &tokens[index..], dead)
}

fn attribute_always_false(tokens: &[TokenTree]) -> bool {
    if matches!(tokens.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg")) {
        let Some(TokenTree::Group(group)) = tokens.get(1) else {
            return false;
        };
        if group.delimiter() != Delimiter::Parenthesis {
            return false;
        }
        let predicate: Vec<TokenTree> = group.stream().into_iter().collect();
        return parse_cfg_expr(&predicate).is_some_and(|expression| expression_never_true(&expression));
    }
    if !matches!(tokens.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg_attr")) {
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
    let Some(expression) = parse_cfg_expr(predicate) else {
        return false;
    };
    if !expression_always_true(&expression) {
        return false;
    }
    parts
        .iter()
        .skip(1)
        .any(|payload| !payload.is_empty() && attribute_always_false(payload))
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
        let parts = split_commas(&arguments);
        if parts
            .first()
            .is_some_and(|predicate| parse_cfg_expr(predicate).is_some_and(|expression| expression_never_true(&expression)))
        {
            return;
        }
        for attribute in parts.iter().skip(1) {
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
    let mut angle_depth = 0usize;
    let mut index = start;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Punct(punct) if punct.as_char() == ';' => return index + 1,
            TokenTree::Punct(punct) if punct.as_char() == '<' => angle_depth += 1,
            TokenTree::Punct(punct) if punct.as_char() == '>' => angle_depth = angle_depth.saturating_sub(1),
            TokenTree::Group(group) if angle_depth == 0 && group.delimiter() == Delimiter::Brace => {
                let mut end = index + 1;
                while matches!(tokens.get(end), Some(TokenTree::Ident(ident)) if ident_is(ident, "else")) {
                    let mut cursor = end + 1;
                    if matches!(tokens.get(cursor), Some(TokenTree::Ident(ident)) if ident_is(ident, "if")) {
                        cursor += 1;
                    }
                    let mut condition_angle = 0usize;
                    let mut found = None;
                    while cursor < tokens.len() {
                        match &tokens[cursor] {
                            TokenTree::Punct(punct) if punct.as_char() == '<' => condition_angle += 1,
                            TokenTree::Punct(punct) if punct.as_char() == '>' => {
                                condition_angle = condition_angle.saturating_sub(1)
                            }
                            TokenTree::Group(group) if condition_angle == 0 && group.delimiter() == Delimiter::Brace => {
                                found = Some(cursor + 1);
                                break;
                            }
                            TokenTree::Punct(punct) if punct.as_char() == ';' && condition_angle == 0 => break,
                            _ => {}
                        }
                        cursor += 1;
                    }
                    match found {
                        Some(next) => end = next,
                        None => break,
                    }
                }
                return end;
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
    pub(super) ambiguous: HashSet<String>,
    pub(super) includes: HashMap<String, HashSet<String>>,
}

pub(super) type FileMacroNames = HashMap<String, Vec<String>>;
pub(super) type FileMacroDefs = HashMap<String, HashMap<String, MacroDef>>;

pub(super) fn collect_file_macro_environment(files: &[(String, String)]) -> (FileMacroNames, FileMacroDefs) {
    let mut file_macro_names = HashMap::new();
    let mut file_macro_defs = HashMap::new();
    for (relative, source) in files {
        file_macro_names.insert(relative.clone(), Vec::new());
        if source.contains("macro_rules")
            && let Ok(tokens) = tokenize(source)
        {
            file_macro_names.insert(relative.clone(), collect_macro_use_export_names(&tokens, IncludeGateMode::ProbeWidened));
            let mut defs = HashMap::new();
            collect_top_level_macro_defs(&tokens, IncludeGateMode::ProbeWidened, &mut defs);
            if !defs.is_empty() {
                file_macro_defs.insert(relative.clone(), defs);
            }
        }
    }
    (file_macro_names, file_macro_defs)
}

pub(super) fn compute_include_bases(root: &Path, root_canon: &Path, files: &[(String, String)]) -> Result<IncludeBases, String> {
    let (file_macro_names, file_macro_defs) = collect_file_macro_environment(files);
    compute_include_bases_with_macros(root, root_canon, files, &file_macro_names, &file_macro_defs)
}

pub(super) fn compute_include_bases_with_macros(
    root: &Path,
    root_canon: &Path,
    files: &[(String, String)],
    file_macro_names: &FileMacroNames,
    file_macro_defs: &FileMacroDefs,
) -> Result<IncludeBases, String> {
    let index = SourceIndex::from_pairs(files);
    let relatives: Vec<String> = files.iter().map(|(relative, _)| relative.clone()).collect();
    let alias_analysis = module_alias_analysis_indexed(&index, &relatives, Some(file_macro_names), Some(file_macro_defs), None);
    compute_include_bases_with_analysis(root, root_canon, &index, &relatives, file_macro_names, file_macro_defs, &alias_analysis)
}

#[allow(clippy::too_many_arguments)] // Include-base analysis shares the prebuilt source and alias indexes.
pub(super) fn compute_include_bases_with_analysis(
    root: &Path,
    root_canon: &Path,
    index: &SourceIndex<'_>,
    relatives: &[String],
    file_macro_names: &FileMacroNames,
    file_macro_defs: &FileMacroDefs,
    alias_analysis: &AliasEnvironments,
) -> Result<IncludeBases, String> {
    let bases: HashMap<String, BTreeSet<String>> = relatives
        .iter()
        .map(|relative| {
            let mut set = BTreeSet::new();
            set.insert(parent_dir(relative).to_string());
            (relative.clone(), set)
        })
        .collect();
    let mut included: HashSet<String> = HashSet::new();
    let mut ambiguous: HashSet<String> = HashSet::new();
    let mut includes: HashMap<String, HashSet<String>> = HashMap::new();
    let resolve_file_key = |target: &str| -> Option<String> {
        if index.contains(target) {
            return Some(target.to_string());
        }
        let canonical = canonical_or_lexical(root, root_canon, target);
        index.contains(&canonical).then_some(canonical)
    };
    for relative in relatives {
        let initial_aliases = alias_analysis.inherited.get(relative).cloned().unwrap_or_default();
        let tokens = index
            .tokenize_checked(relative)
            .map_err(|error| format!("{relative}: cannot tokenize Rust source: {error}"))?;
        for test_build in [false, true] {
            let mut edges = Vec::new();
            let includes_result = super::build_includes::collect_file_includes_tokens(
                &tokens,
                relative,
                None,
                false,
                IncludeGateMode::ProbePolarity { test_build },
                None,
                Some(file_macro_names),
                Some(file_macro_defs),
                initial_aliases.clone(),
                HashMap::new(),
                Some(root),
                &mut edges,
            )?;
            if !includes_result.unresolved.is_empty() {
                ambiguous.insert(relative.clone());
            }
            let mut mark = |candidate: &str| {
                if let Some(key) = resolve_file_key(candidate) {
                    included.insert(key.clone());
                    includes.entry(relative.clone()).or_default().insert(key);
                }
            };
            for (target, _) in &includes_result.code {
                mark(target);
            }
            for (target, _) in &includes_result.data {
                if target.ends_with(".rs") {
                    mark(target);
                }
            }
            for edge in &edges {
                if edge.include {
                    for candidate in &edge.candidates {
                        mark(candidate);
                    }
                }
            }
        }
    }
    Ok(IncludeBases {
        bases,
        included,
        ambiguous,
        includes,
    })
}

pub(super) fn canonical_or_lexical(root: &Path, root_canon: &Path, target: &str) -> String {
    fs::canonicalize(root.join(target))
        .ok()
        .and_then(|actual| actual.strip_prefix(root_canon).ok().and_then(path_to_slash))
        .unwrap_or_else(|| target.to_string())
}
