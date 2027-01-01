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

//! `macro_export` shadow collection and compilation-unit reachability aggregation.
//!
//! Responsible for: collecting `#[macro_export]` macro names while honoring enclosing cfg gates,
//! `cfg_attr` paths, module boundaries, and target features/atoms; and aggregating those exports
//! across module reachability per compilation-unit root. NOT responsible for: include scanning,
//! alias resolution, or proc-macro synthesis. Upstream: token streams, tracked source paths, and
//! target cfg facts. Downstream: `excluded_audit.rs`, `static_targets.rs`, `probe_targets.rs`, and
//! `module_scope.rs`.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::cfg_polarity::{GateState, TargetCfg, expression_definite_truth_with_context};
use super::cfg_scan::{attribute_start, ident_is, ident_name, parse_cfg_expr, split_commas};
use super::include_aliases::{GateMode, attribute_effective_state, attribute_emits_ident};
use super::module_scope::{SourceIndex, file_module_dir, is_crate_root_file, join_module_dir, module_file_candidates};
use super::path_targets::item_end;
use super::paths::normalize_components;

struct ModuleItem {
    name: String,
    body_group: Option<usize>,
    next_index: usize,
}

fn module_after(tokens: &[TokenTree], current: usize) -> Option<ModuleItem> {
    let mut index = current;
    if matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub")) {
        index += 1;
        if matches!(tokens.get(index), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
            index += 1;
        }
    }
    if !matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "mod")) {
        return None;
    }
    let Some(TokenTree::Ident(name)) = tokens.get(index + 1) else {
        return None;
    };
    match tokens.get(index + 2) {
        Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => Some(ModuleItem {
            name: ident_name(name),
            body_group: Some(index + 2),
            next_index: index + 3,
        }),
        Some(TokenTree::Punct(punct)) if punct.as_char() == ';' => Some(ModuleItem {
            name: ident_name(name),
            body_group: None,
            next_index: index + 3,
        }),
        _ => None,
    }
}

fn cfg_attribute_expression(attribute: &[TokenTree]) -> Option<super::cfg_scan::CfgExpr> {
    if !matches!(attribute.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg")) {
        return None;
    }
    let Some(TokenTree::Group(group)) = attribute.get(1) else {
        return None;
    };
    if group.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
    parse_cfg_expr(&arguments)
}

fn cfg_attr_parts(attribute: &[TokenTree]) -> Option<Vec<Vec<TokenTree>>> {
    if !matches!(attribute.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg_attr")) {
        return None;
    }
    let Some(TokenTree::Group(group)) = attribute.get(1) else {
        return None;
    };
    if group.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
    Some(split_commas(&arguments))
}

fn is_cfg_like(attribute: &[TokenTree]) -> bool {
    matches!(attribute.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg") || ident_is(ident, "cfg_attr"))
}

fn attribute_keeps_item(
    attribute: &[TokenTree],
    mode: GateMode<'_>,
    strict_test_build: Option<bool>,
    features: Option<&HashSet<String>>,
    target: Option<&TargetCfg>,
) -> bool {
    let Some(test_build) = strict_test_build else {
        return !matches!(attribute_effective_state(attribute, mode), GateState::Dead);
    };
    if let Some(expression) = cfg_attribute_expression(attribute) {
        return expression_definite_truth_with_context(&expression, test_build, features, target) == Some(true);
    }
    let Some(parts) = cfg_attr_parts(attribute) else {
        return true;
    };
    let Some(predicate) = parts.first() else {
        return true;
    };
    let Some(expression) = parse_cfg_expr(predicate) else {
        return parts.iter().skip(1).all(|part| !is_cfg_like(part));
    };
    match expression_definite_truth_with_context(&expression, test_build, features, target) {
        Some(false) => true,
        Some(true) => parts
            .iter()
            .skip(1)
            .all(|part| attribute_keeps_item(part, mode, strict_test_build, features, target)),
        None => parts.iter().skip(1).all(|part| !is_cfg_like(part)),
    }
}

fn strict_attribute_exports_macro(
    attribute: &[TokenTree],
    test_build: bool,
    features: Option<&HashSet<String>>,
    target: Option<&TargetCfg>,
) -> bool {
    if matches!(attribute.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "macro_export")) {
        return true;
    }
    let Some(parts) = cfg_attr_parts(attribute) else {
        return false;
    };
    let Some(predicate) = parts.first() else {
        return false;
    };
    let Some(expression) = parse_cfg_expr(predicate) else {
        return false;
    };
    expression_definite_truth_with_context(&expression, test_build, features, target) == Some(true)
        && parts
            .iter()
            .skip(1)
            .any(|part| strict_attribute_exports_macro(part, test_build, features, target))
}

fn attribute_exports_macro(
    attribute: &[TokenTree],
    mode: GateMode<'_>,
    strict_test_build: Option<bool>,
    features: Option<&HashSet<String>>,
    target: Option<&TargetCfg>,
) -> bool {
    match strict_test_build {
        Some(test_build) => strict_attribute_exports_macro(attribute, test_build, features, target),
        None => attribute_emits_ident(attribute, "macro_export", mode),
    }
}

pub(super) fn collect_macro_export_names(tokens: &[TokenTree], names: &mut HashSet<String>, mode: GateMode<'_>) {
    collect_macro_export_names_with_context(tokens, names, mode, None, None);
}

#[cfg(test)]
pub(super) fn collect_macro_export_names_with_features(
    tokens: &[TokenTree],
    names: &mut HashSet<String>,
    mode: GateMode<'_>,
    features: Option<&HashSet<String>>,
) {
    collect_macro_export_names_with_context(tokens, names, mode, features, None);
}

pub(super) fn collect_macro_export_names_with_context(
    tokens: &[TokenTree],
    names: &mut HashSet<String>,
    mode: GateMode<'_>,
    features: Option<&HashSet<String>>,
    target: Option<&TargetCfg>,
) {
    let strict_test_build = match mode {
        GateMode::ProbePolarity { test_build } | GateMode::ProbePolarityDebug { test_build, .. } => Some(test_build),
        _ => None,
    };
    let mut index = 0usize;
    while let Some((group_index, inner, _)) = attribute_start(tokens, index) {
        if !inner {
            break;
        }
        let Some(TokenTree::Group(group)) = tokens.get(group_index) else {
            break;
        };
        let attribute: Vec<TokenTree> = group.stream().into_iter().collect();
        if !attribute_keeps_item(&attribute, mode, strict_test_build, features, target) {
            return;
        }
        index = group_index + 1;
    }
    while index < tokens.len() {
        if attribute_start(tokens, index).is_some() {
            let mut current = index;
            let mut attributes = Vec::new();
            let mut inner_keeps = true;
            while let Some((group_index, inner, _)) = attribute_start(tokens, current) {
                let Some(TokenTree::Group(group)) = tokens.get(group_index) else {
                    break;
                };
                let attribute: Vec<TokenTree> = group.stream().into_iter().collect();
                if inner {
                    inner_keeps &= attribute_keeps_item(&attribute, mode, strict_test_build, features, target);
                } else {
                    attributes.push(attribute);
                }
                current = group_index + 1;
            }
            if !inner_keeps
                || !attributes
                    .iter()
                    .all(|attribute| attribute_keeps_item(attribute, mode, strict_test_build, features, target))
            {
                index = item_end(tokens, current).max(current);
                continue;
            }
            let has_export = attributes
                .iter()
                .any(|attribute| attribute_exports_macro(attribute, mode, strict_test_build, features, target));
            if has_export
                && matches!(tokens.get(current), Some(TokenTree::Ident(ident)) if ident_is(ident, "macro_rules"))
                && matches!(tokens.get(current + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Ident(name)) = tokens.get(current + 2)
                && matches!(tokens.get(current + 3), Some(TokenTree::Group(_)))
            {
                names.insert(ident_name(name));
                index = current + 4;
                continue;
            }
            if let Some(module) = module_after(tokens, current) {
                if let Some(group_index) = module.body_group
                    && let Some(TokenTree::Group(group)) = tokens.get(group_index)
                {
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    collect_macro_export_names_with_context(&body, names, mode, features, target);
                }
                index = module.next_index;
                continue;
            }
            if matches!(tokens.get(current), Some(TokenTree::Ident(ident)) if ident_is(ident, "macro_rules"))
                && matches!(tokens.get(current + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(current + 2), Some(TokenTree::Ident(_)))
                && matches!(tokens.get(current + 3), Some(TokenTree::Group(_)))
            {
                index = current + 4;
                continue;
            }
            index = current;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "macro_rules")
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
            && matches!(tokens.get(index + 3), Some(TokenTree::Group(_)))
        {
            index += 4;
            continue;
        }
        if let Some(TokenTree::Group(group)) = tokens.get(index) {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_macro_export_names_with_context(&body, names, mode, features, target);
        }
        index += 1;
    }
}

fn parent_dir(relative: &str) -> &str {
    relative.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn path_values_from_tokens(attribute: &[TokenTree]) -> Vec<String> {
    let mut values = Vec::new();
    if matches!(attribute.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "path"))
        && matches!(attribute.get(1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
        && let Some(token) = attribute.get(2)
        && let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(token.clone()))
    {
        values.push(value.value());
    }
    values
}

fn leading_inner_path_values(
    tokens: &[TokenTree],
    test_build: bool,
    features: Option<&HashSet<String>>,
    target: Option<&TargetCfg>,
) -> Vec<String> {
    let mut attributes = Vec::new();
    let mut index = 0usize;
    while let Some((group_index, inner, _)) = attribute_start(tokens, index) {
        if !inner {
            break;
        }
        let Some(TokenTree::Group(group)) = tokens.get(group_index) else {
            break;
        };
        attributes.push(group.stream().into_iter().collect());
        index = group_index + 1;
    }
    path_attribute_values(&attributes, test_build, features, target)
}

fn path_attribute_values(
    attributes: &[Vec<TokenTree>],
    test_build: bool,
    features: Option<&HashSet<String>>,
    target: Option<&TargetCfg>,
) -> Vec<String> {
    let mut values = Vec::new();
    for attribute in attributes {
        values.extend(path_values_from_tokens(attribute));
        let mut pending = cfg_attr_parts(attribute).map(|parts| vec![parts]).unwrap_or_default();
        while let Some(parts) = pending.pop() {
            let Some(predicate) = parts.first() else {
                continue;
            };
            let active = parse_cfg_expr(predicate).is_some_and(|expression| {
                expression_definite_truth_with_context(&expression, test_build, features, target) == Some(true)
            });
            if !active {
                continue;
            }
            for payload in parts.iter().skip(1) {
                values.extend(path_values_from_tokens(payload));
                if let Some(nested) = cfg_attr_parts(payload) {
                    pending.push(nested);
                }
            }
        }
    }
    values
}

#[allow(clippy::too_many_arguments)] // Strict module traversal threads cfg context explicitly.
fn collect_module_candidates(
    tokens: &[TokenTree],
    source_rel: &str,
    module_dir: &str,
    test_build: bool,
    features: Option<&HashSet<String>>,
    target: Option<&TargetCfg>,
    out: &mut Vec<(String, bool)>,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    let mode = GateMode::ProbePolarity { test_build };
    let strict = Some(test_build);
    let mut index = 0usize;
    while let Some((group_index, inner, _)) = attribute_start(tokens, index) {
        if !inner {
            break;
        }
        let Some(TokenTree::Group(group)) = tokens.get(group_index) else {
            break;
        };
        let attribute: Vec<TokenTree> = group.stream().into_iter().collect();
        if !attribute_keeps_item(&attribute, mode, strict, features, target) {
            return;
        }
        index = group_index + 1;
    }
    while index < tokens.len() {
        if attribute_start(tokens, index).is_some() {
            let mut current = index;
            let mut attributes = Vec::new();
            let mut inner_keeps = true;
            while let Some((group_index, inner, _)) = attribute_start(tokens, current) {
                let Some(TokenTree::Group(group)) = tokens.get(group_index) else {
                    break;
                };
                let attribute: Vec<TokenTree> = group.stream().into_iter().collect();
                if inner {
                    inner_keeps &= attribute_keeps_item(&attribute, mode, strict, features, target);
                } else {
                    attributes.push(attribute);
                }
                current = group_index + 1;
            }
            if !inner_keeps
                || !attributes
                    .iter()
                    .all(|attribute| attribute_keeps_item(attribute, mode, strict, features, target))
            {
                index = item_end(tokens, current).max(current);
                continue;
            }
            if let Some(module) = module_after(tokens, current) {
                let paths = path_attribute_values(&attributes, test_build, features, target);
                match module.body_group {
                    Some(group_index) => {
                        if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                            let body: Vec<TokenTree> = group.stream().into_iter().collect();
                            let inner_paths = leading_inner_path_values(&body, test_build, features, target);
                            let effective_path = paths.first().or(inner_paths.first());
                            let child_dir = if let Some(path) = effective_path {
                                let base = if module_dir == file_module_dir(source_rel) {
                                    parent_dir(source_rel)
                                } else {
                                    module_dir
                                };
                                let joined = if base.is_empty() {
                                    path.clone()
                                } else {
                                    format!("{base}/{path}")
                                };
                                normalize_components(Path::new(&joined))
                                    .unwrap_or_else(|| join_module_dir(module_dir, &module.name))
                            } else {
                                join_module_dir(module_dir, &module.name)
                            };
                            collect_module_candidates(
                                &body,
                                source_rel,
                                &child_dir,
                                test_build,
                                features,
                                target,
                                out,
                                depth + 1,
                            );
                        }
                    }
                    None => {
                        if paths.is_empty() {
                            out.extend(
                                module_file_candidates(module_dir, &module.name)
                                    .into_iter()
                                    .map(|candidate| (candidate, false)),
                            );
                        } else {
                            let base = if module_dir == file_module_dir(source_rel) {
                                parent_dir(source_rel)
                            } else {
                                module_dir
                            };
                            for path in paths {
                                let joined = if base.is_empty() { path } else { format!("{base}/{path}") };
                                if let Some(normalized) = normalize_components(Path::new(&joined)) {
                                    out.push((normalized, true));
                                }
                            }
                        }
                    }
                }
                index = module.next_index;
                continue;
            }
            if matches!(tokens.get(current), Some(TokenTree::Ident(ident)) if ident_is(ident, "macro_rules"))
                && matches!(tokens.get(current + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(current + 2), Some(TokenTree::Ident(_)))
                && matches!(tokens.get(current + 3), Some(TokenTree::Group(_)))
            {
                index = current + 4;
                continue;
            }
            index = current;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "macro_rules")
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
            && matches!(tokens.get(index + 3), Some(TokenTree::Group(_)))
        {
            index += 4;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "mod")
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
        {
            match tokens.get(index + 2) {
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => {
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    let inner_paths = leading_inner_path_values(&body, test_build, features, target);
                    let child_dir = if let Some(path) = inner_paths.first() {
                        let base = if module_dir == file_module_dir(source_rel) {
                            parent_dir(source_rel)
                        } else {
                            module_dir
                        };
                        let joined = if base.is_empty() {
                            path.clone()
                        } else {
                            format!("{base}/{path}")
                        };
                        normalize_components(Path::new(&joined)).unwrap_or_else(|| join_module_dir(module_dir, &ident_name(name)))
                    } else {
                        join_module_dir(module_dir, &ident_name(name))
                    };
                    collect_module_candidates(&body, source_rel, &child_dir, test_build, features, target, out, depth + 1);
                    index += 3;
                    continue;
                }
                Some(TokenTree::Punct(punct)) if punct.as_char() == ';' => {
                    out.extend(
                        module_file_candidates(module_dir, &ident_name(name))
                            .into_iter()
                            .map(|candidate| (candidate, false)),
                    );
                    index += 3;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(TokenTree::Group(group)) = tokens.get(index) {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_module_candidates(&body, source_rel, module_dir, test_build, features, target, out, depth + 1);
        }
        index += 1;
    }
}

fn module_role_dir(relative: &str) -> String {
    if let Some(prefix) = relative.strip_suffix("/mod.rs") {
        return prefix.to_string();
    }
    if let Some(stem) = relative.strip_suffix(".rs") {
        return stem.to_string();
    }
    relative.rsplit_once('/').map_or("", |(parent, _)| parent).to_string()
}

pub(super) fn reachable_module_files(
    files: &[(String, String)],
    root: &str,
    test_build: bool,
    features: Option<&HashSet<String>>,
    target: Option<&TargetCfg>,
) -> HashSet<String> {
    let index = SourceIndex::from_pairs(files);
    reachable_module_files_indexed(&index, root, test_build, features, target)
}

pub(super) fn reachable_module_files_indexed(
    index: &SourceIndex<'_>,
    root: &str,
    test_build: bool,
    features: Option<&HashSet<String>>,
    target: Option<&TargetCfg>,
) -> HashSet<String> {
    let mut reachable = HashSet::new();
    let mut visited_contexts: HashSet<(String, String)> = HashSet::new();
    let mut stack = vec![(root.to_string(), parent_dir(root).to_string())];
    while let Some((current, module_dir)) = stack.pop() {
        if !visited_contexts.insert((current.clone(), module_dir.clone())) {
            continue;
        }
        reachable.insert(current.clone());
        if index.source(&current).is_some_and(|source| source.contains("mod"))
            && let Some(tokens) = index.tokens(&current)
        {
            let mut candidates = Vec::new();
            collect_module_candidates(&tokens, &current, &module_dir, test_build, features, target, &mut candidates, 0);
            for (candidate, path_mounted) in candidates {
                if index.contains(&candidate) {
                    let role = if path_mounted {
                        parent_dir(&candidate).to_string()
                    } else {
                        module_role_dir(&candidate)
                    };
                    stack.push((candidate, role));
                }
            }
        }
    }
    reachable
}

fn root_test_build(root: &str, example_test_build: bool) -> bool {
    let folder = root.strip_prefix("crates/").and_then(|rest| rest.split('/').nth(1));
    match folder {
        Some("examples") => example_test_build,
        Some("tests" | "benches") => true,
        _ => false,
    }
}

pub(super) fn aggregate_macro_exports(
    files: &[(String, String)],
    raw_exports: &HashMap<String, HashSet<String>>,
) -> HashMap<String, HashSet<String>> {
    aggregate_macro_exports_for_polarity(files, raw_exports, None, None, false)
}

#[cfg(test)]
pub(super) fn aggregate_macro_exports_with_features(
    files: &[(String, String)],
    raw_exports: &HashMap<String, HashSet<String>>,
    features_by_file: Option<&HashMap<String, Option<HashSet<String>>>>,
) -> HashMap<String, HashSet<String>> {
    aggregate_macro_exports_for_polarity(files, raw_exports, features_by_file, None, false)
}

#[cfg(test)]
pub(super) fn root_shadow_exports(
    files: &[(String, String)],
    root: &str,
    test_build: bool,
    features: Option<&HashSet<String>>,
    target_cfg: Option<&TargetCfg>,
) -> HashSet<String> {
    let index = SourceIndex::from_pairs(files);
    let reachable = reachable_module_files_indexed(&index, root, test_build, features, target_cfg);
    shadow_exports_for_reachable_indexed(&index, &reachable, test_build, features, target_cfg)
}

pub(super) fn shadow_exports_for_reachable_indexed(
    index: &SourceIndex<'_>,
    reachable: &HashSet<String>,
    test_build: bool,
    features: Option<&HashSet<String>>,
    target_cfg: Option<&TargetCfg>,
) -> HashSet<String> {
    let mut exports = HashSet::new();
    for file in reachable {
        let Some(source) = index.source(file) else {
            continue;
        };
        if !source.contains("macro_export") {
            continue;
        }
        if let Some(tokens) = index.tokens(file) {
            collect_macro_export_names_with_context(
                &tokens,
                &mut exports,
                GateMode::ProbePolarity { test_build },
                features,
                target_cfg,
            );
        }
    }
    exports
}

pub(super) fn aggregate_macro_exports_for_polarity(
    files: &[(String, String)],
    raw_exports: &HashMap<String, HashSet<String>>,
    features_by_file: Option<&HashMap<String, Option<HashSet<String>>>>,
    target_cfg: Option<&TargetCfg>,
    example_test_build: bool,
) -> HashMap<String, HashSet<String>> {
    let mut reachable_by_root: Vec<(String, HashSet<String>)> = Vec::new();
    let mut child_files: HashSet<String> = HashSet::new();
    for (root, _) in files {
        if !is_crate_root_file(root) {
            continue;
        }
        let root_features = features_by_file
            .and_then(|map| map.get(root))
            .and_then(|features| features.as_ref());
        let test_build = root_test_build(root, example_test_build);
        let reachable = reachable_module_files(files, root, test_build, root_features, target_cfg);
        for file in &reachable {
            if file != root {
                child_files.insert(file.clone());
            }
        }
        reachable_by_root.push((root.clone(), reachable));
    }
    let mut per_file: HashMap<String, HashSet<String>> = HashMap::new();
    for (root, reachable) in reachable_by_root {
        if child_files.contains(&root) {
            continue;
        }
        let mut union = HashSet::new();
        for file in &reachable {
            if let Some(exports) = raw_exports.get(file) {
                union.extend(exports.iter().cloned());
            }
        }
        if !union.is_empty() {
            per_file.insert(root, union);
        }
    }
    per_file
}
