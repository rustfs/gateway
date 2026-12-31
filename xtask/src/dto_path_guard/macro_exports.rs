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

//! `macro_export` shadow collection and test-module reachability aggregation.
//!
//! Responsible for: collecting `#[macro_export]` macro names while honoring enclosing cfg gates and
//! module boundaries, and aggregating those exports across test-module reachability per excluded
//! target group. NOT responsible for: include scanning, alias resolution, or proc-macro synthesis.
//! Upstream: token streams and tracked source paths. Downstream: `excluded_audit.rs`,
//! `static_targets.rs`, `probe_targets.rs`, and `module_scope.rs`.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::cfg_polarity::{GateState, expression_definite_truth_with_features};
use super::cfg_scan::{attribute_start, ident_is, ident_name, parse_cfg_expr, split_commas};
use super::include_aliases::{GateMode, attribute_effective_state, attribute_emits_ident};
use super::module_scope::{file_module_dir, join_module_dir, module_file_candidates};
use super::path_targets::item_end;
use super::paths::{crate_dir_for, normalize_components};
use super::rust_source::tokenize;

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
) -> bool {
    let Some(test_build) = strict_test_build else {
        return !matches!(attribute_effective_state(attribute, mode), GateState::Dead);
    };
    if let Some(expression) = cfg_attribute_expression(attribute) {
        return expression_definite_truth_with_features(&expression, test_build, features) == Some(true);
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
    match expression_definite_truth_with_features(&expression, test_build, features) {
        Some(false) => true,
        Some(true) => parts
            .iter()
            .skip(1)
            .all(|part| attribute_keeps_item(part, mode, strict_test_build, features)),
        None => parts.iter().skip(1).all(|part| !is_cfg_like(part)),
    }
}

fn strict_attribute_exports_macro(attribute: &[TokenTree], test_build: bool, features: Option<&HashSet<String>>) -> bool {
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
    expression_definite_truth_with_features(&expression, test_build, features) == Some(true)
        && parts
            .iter()
            .skip(1)
            .any(|part| strict_attribute_exports_macro(part, test_build, features))
}

fn attribute_exports_macro(
    attribute: &[TokenTree],
    mode: GateMode<'_>,
    strict_test_build: Option<bool>,
    features: Option<&HashSet<String>>,
) -> bool {
    match strict_test_build {
        Some(test_build) => strict_attribute_exports_macro(attribute, test_build, features),
        None => attribute_emits_ident(attribute, "macro_export", mode),
    }
}

pub(super) fn collect_macro_export_names(tokens: &[TokenTree], names: &mut HashSet<String>, mode: GateMode<'_>) {
    collect_macro_export_names_with_features(tokens, names, mode, None);
}

pub(super) fn collect_macro_export_names_with_features(
    tokens: &[TokenTree],
    names: &mut HashSet<String>,
    mode: GateMode<'_>,
    features: Option<&HashSet<String>>,
) {
    let strict_test_build = match mode {
        GateMode::ProbePolarity { test_build } => Some(test_build),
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
        if !attribute_keeps_item(&attribute, mode, strict_test_build, features) {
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
                    inner_keeps &= attribute_keeps_item(&attribute, mode, strict_test_build, features);
                } else {
                    attributes.push(attribute);
                }
                current = group_index + 1;
            }
            if !inner_keeps
                || !attributes
                    .iter()
                    .all(|attribute| attribute_keeps_item(attribute, mode, strict_test_build, features))
            {
                index = item_end(tokens, current).max(current);
                continue;
            }
            if attributes
                .iter()
                .any(|attribute| attribute_exports_macro(attribute, mode, strict_test_build, features))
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
                    collect_macro_export_names_with_features(&body, names, mode, features);
                }
                index = module.next_index;
                continue;
            }
            index = current;
            continue;
        }
        if let Some(TokenTree::Group(group)) = tokens.get(index) {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_macro_export_names_with_features(&body, names, mode, features);
        }
        index += 1;
    }
}

fn excluded_group(relative: &str) -> Option<(String, String)> {
    let crate_rel = crate_dir_for(relative)?;
    let rest = relative.strip_prefix(&crate_rel)?.strip_prefix('/')?;
    for folder in ["tests", "benches", "examples"] {
        if rest.starts_with(&format!("{folder}/")) {
            return Some((crate_rel, folder.to_string()));
        }
    }
    None
}

fn excluded_root_file(relative: &str) -> bool {
    let Some(crate_rel) = crate_dir_for(relative) else {
        return false;
    };
    let Some(rest) = relative.strip_prefix(&crate_rel).and_then(|rest| rest.strip_prefix('/')) else {
        return false;
    };
    for folder in ["tests", "benches", "examples"] {
        if let Some(after) = rest.strip_prefix(&format!("{folder}/")) {
            let parts: Vec<&str> = after.split('/').collect();
            return (parts.len() == 1 && parts[0].ends_with(".rs")) || (parts.len() == 2 && parts[1] == "main.rs");
        }
    }
    false
}

fn path_attribute_values(attributes: &[Vec<TokenTree>]) -> Vec<String> {
    let mut values = Vec::new();
    for attribute in attributes {
        if !matches!(attribute.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "path")) {
            continue;
        }
        if !matches!(attribute.get(1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=') {
            continue;
        }
        let Some(token) = attribute.get(2) else {
            continue;
        };
        if let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(token.clone())) {
            values.push(value.value());
        }
    }
    values
}

fn parent_dir(relative: &str) -> &str {
    relative.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn aggregate_module_role_dir(relative: &str) -> String {
    if let Some(prefix) = relative.strip_suffix("/mod.rs") {
        return prefix.to_string();
    }
    if let Some(stem) = relative.strip_suffix(".rs") {
        return stem.to_string();
    }
    relative.rsplit_once('/').map_or("", |(parent, _)| parent).to_string()
}

fn collect_module_candidates(
    tokens: &[TokenTree],
    source_rel: &str,
    module_dir: &str,
    test_build: bool,
    features: Option<&HashSet<String>>,
    out: &mut Vec<String>,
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
        if !attribute_keeps_item(&attribute, mode, strict, features) {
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
                    inner_keeps &= attribute_keeps_item(&attribute, mode, strict, features);
                } else {
                    attributes.push(attribute);
                }
                current = group_index + 1;
            }
            if !inner_keeps
                || !attributes
                    .iter()
                    .all(|attribute| attribute_keeps_item(attribute, mode, strict, features))
            {
                index = item_end(tokens, current).max(current);
                continue;
            }
            if let Some(module) = module_after(tokens, current) {
                match module.body_group {
                    Some(group_index) => {
                        if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                            let child_dir = join_module_dir(module_dir, &module.name);
                            let body: Vec<TokenTree> = group.stream().into_iter().collect();
                            collect_module_candidates(&body, source_rel, &child_dir, test_build, features, out, depth + 1);
                        }
                    }
                    None => {
                        let paths = path_attribute_values(&attributes);
                        if paths.is_empty() {
                            out.extend(module_file_candidates(module_dir, &module.name));
                        } else {
                            let base = if module_dir == file_module_dir(source_rel) {
                                parent_dir(source_rel)
                            } else {
                                module_dir
                            };
                            for path in paths {
                                let joined = if base.is_empty() { path } else { format!("{base}/{path}") };
                                if let Some(normalized) = normalize_components(Path::new(&joined)) {
                                    out.push(normalized);
                                }
                            }
                        }
                    }
                }
                index = module.next_index;
                continue;
            }
            index = current;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "mod")
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
        {
            match tokens.get(index + 2) {
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => {
                    let child_dir = join_module_dir(module_dir, &ident_name(name));
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    collect_module_candidates(&body, source_rel, &child_dir, test_build, features, out, depth + 1);
                    index += 3;
                    continue;
                }
                Some(TokenTree::Punct(punct)) if punct.as_char() == ';' => {
                    out.extend(module_file_candidates(module_dir, &ident_name(name)));
                    index += 3;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(TokenTree::Group(group)) = tokens.get(index) {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_module_candidates(&body, source_rel, module_dir, test_build, features, out, depth + 1);
        }
        index += 1;
    }
}

pub(super) fn aggregate_macro_exports(
    files: &[(String, String)],
    raw_exports: &HashMap<String, HashSet<String>>,
) -> HashMap<String, HashSet<String>> {
    aggregate_macro_exports_with_features(files, raw_exports, None)
}

pub(super) fn aggregate_macro_exports_with_features(
    files: &[(String, String)],
    raw_exports: &HashMap<String, HashSet<String>>,
    features_by_file: Option<&HashMap<String, Option<HashSet<String>>>>,
) -> HashMap<String, HashSet<String>> {
    let mut scope_exports: HashMap<String, HashSet<String>> = HashMap::new();
    for (relative, _) in files {
        if let Some(scope) = super::module_scope::macro_export_scope(relative)
            && let Some(exports) = raw_exports.get(relative)
        {
            scope_exports.entry(scope).or_default().extend(exports.iter().cloned());
        }
    }
    let mut per_file: HashMap<String, HashSet<String>> = HashMap::new();
    for (relative, _) in files {
        let mut exports = super::module_scope::macro_export_scope(relative)
            .and_then(|scope| scope_exports.get(&scope).cloned())
            .unwrap_or_default();
        if !exports.is_empty() {
            per_file.insert(relative.clone(), std::mem::take(&mut exports));
        }
    }
    let mut groups: HashMap<(String, String), Vec<String>> = HashMap::new();
    for (relative, _) in files {
        if let Some(key) = excluded_group(relative) {
            groups.entry(key).or_default().push(relative.clone());
        }
    }
    for ((_, folder), group_files) in groups {
        if !group_files
            .iter()
            .any(|file| raw_exports.get(file).is_some_and(|exports| !exports.is_empty()))
        {
            continue;
        }
        let test_build = folder != "examples";
        let file_set: HashSet<&str> = group_files.iter().map(String::as_str).collect();
        let source_map: HashMap<&str, &str> = files
            .iter()
            .filter(|(relative, _)| file_set.contains(relative.as_str()))
            .map(|(relative, source)| (relative.as_str(), source.as_str()))
            .collect();
        for root in group_files.iter().filter(|file| excluded_root_file(file)) {
            let root_features = features_by_file
                .and_then(|map| map.get(root))
                .and_then(|features| features.as_ref());
            let mut reachable = HashSet::new();
            let mut visited_contexts: HashSet<(String, String)> = HashSet::new();
            let mut stack = vec![(root.clone(), file_module_dir(root))];
            let mut adjacency: HashMap<(String, String), Vec<(String, String)>> = HashMap::new();
            while let Some((current, module_dir)) = stack.pop() {
                if !visited_contexts.insert((current.clone(), module_dir.clone())) {
                    continue;
                }
                reachable.insert(current.clone());
                let key = (current.clone(), module_dir.clone());
                if let std::collections::hash_map::Entry::Vacant(slot) = adjacency.entry(key.clone()) {
                    let mut candidates = Vec::new();
                    if let Some(source) = source_map.get(current.as_str())
                        && source.contains("mod")
                        && let Ok(tokens) = tokenize(source)
                    {
                        collect_module_candidates(&tokens, &current, &module_dir, test_build, root_features, &mut candidates, 0);
                    }
                    let edges: Vec<(String, String)> = candidates
                        .into_iter()
                        .filter(|candidate| file_set.contains(candidate.as_str()))
                        .map(|candidate| {
                            let role = aggregate_module_role_dir(&candidate);
                            (candidate, role)
                        })
                        .collect();
                    slot.insert(edges);
                }
                if let Some(next) = adjacency.get(&key) {
                    stack.extend(next.iter().cloned());
                }
            }
            let mut union = HashSet::new();
            for file in &reachable {
                if let Some(exports) = raw_exports.get(file) {
                    union.extend(exports.iter().cloned());
                }
            }
            for file in reachable {
                per_file.entry(file).or_default().extend(union.iter().cloned());
            }
        }
    }
    per_file
}
