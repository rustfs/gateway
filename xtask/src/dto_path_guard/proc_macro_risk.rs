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

//! Workspace proc-macro path-synthesis detection for the DTO path guard.
//!
//! Responsible for: finding exported workspace proc-macro functions whose bodies can synthesize
//! path attributes or include macros, and rejecting invocations of those macros across source,
//! dependency renames, `extern crate` aliases, and `use` bindings. NOT responsible for: external
//! proc macros, rustc probes, or cfg overlays. Upstream: workspace package metadata and token
//! streams. Downstream: `cfg.rs`, `dto_path_guard.rs`, and `excluded_audit.rs`.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use proc_macro2::{Delimiter, Spacing, TokenTree};

use super::cfg_polarity::{GateState, combine_gate_states};
use super::include_aliases::{GateMode, attribute_emits_ident, attribute_gate_state};
use super::package_scan::PackageInfo;
use super::path_targets::item_end;
use super::rust_source::tokenize;

pub(super) const RISKY_STRING_MARKERS: [&str; 5] = ["#[path", "#[cfg_attr", "include!", "include_str!", "include_bytes!"];

#[derive(Clone, Debug, Default)]
pub(super) struct ProcMacroRisks {
    dangerous: HashMap<String, HashSet<String>>,
}

impl ProcMacroRisks {
    fn dangerous_names(&self, package: &str) -> Option<&HashSet<String>> {
        self.dangerous.get(package)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.dangerous.is_empty()
    }
}

pub(super) fn source_proc_macro_polarity(relative: &str) -> Option<bool> {
    if super::paths::is_excluded_source(relative) {
        return Some(relative.split('/').nth(2) != Some("examples"));
    }
    if super::paths::is_under(relative, "fuzz/support") {
        return Some(true);
    }
    None
}

fn normalize_ident(name: &str) -> String {
    name.replace('-', "_")
}

use super::proc_macro_scan::{active_package_sources, collect_export_names, package_lib_root, risky_synthesis_in_sources};

pub(super) fn package_proc_macro_roots(package: &PackageInfo) -> Vec<(String, String)> {
    let own = normalize_ident(&package.name);
    let mut roots = package.dependency_roots.clone();
    roots.push((own.clone(), own.clone()));
    for target in &package.targets {
        if !target.test_target && target.crate_type == "lib" {
            roots.push((normalize_ident(&target.name), own.clone()));
        }
    }
    roots
}

#[derive(Clone)]
enum ReexportBinding {
    Name(String),
    Glob,
}

struct ReexportEntry {
    module_prefix: String,
    path: Vec<String>,
    binding: ReexportBinding,
}

fn qualify_module_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}::{name}")
    }
}

fn collect_reexport_entries_slice(tokens: &[TokenTree], module_prefix: &str, entries: &mut Vec<ReexportEntry>) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if super::cfg_scan::attribute_start(tokens, index).is_some() {
            let mut current = index;
            let mut gate = GateState::Normal;
            let mut inner_gate = GateState::Normal;
            while let Some((group_index, inner, _)) = super::cfg_scan::attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let inner_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
                    let state = attribute_gate_state(&inner_tokens, GateMode::ProbePolarity { test_build: false });
                    if inner {
                        inner_gate = combine_gate_states(inner_gate, state);
                    } else {
                        gate = combine_gate_states(gate, state);
                    }
                }
                current = group_index + 1;
            }
            if inner_gate == GateState::Dead {
                return true;
            }
            if gate == GateState::Dead {
                index = item_end(tokens, current).max(current);
                continue;
            }
            index = current;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = super::cfg_scan::ident_name(ident);
            if name == "mod"
                && let Some(TokenTree::Ident(module_name)) = tokens.get(index + 1)
                && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                && group.delimiter() == Delimiter::Brace
            {
                let child_prefix = qualify_module_path(module_prefix, &super::cfg_scan::ident_name(module_name));
                let body: Vec<TokenTree> = group.stream().into_iter().collect();
                if collect_reexport_entries_slice(&body, &child_prefix, entries) {
                    return true;
                }
                index += 3;
                continue;
            }
            if name == "use" && !matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '<') {
                let mut cursor = index + 1;
                while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
                    cursor += 1;
                }
                let clause: Vec<TokenTree> = tokens[index + 1..cursor].to_vec();
                let mut parsed_entries = Vec::new();
                let mut globs = Vec::new();
                let mut clause_index = 0usize;
                parse_use_entries(&clause, &mut clause_index, &[], &mut parsed_entries, &mut globs);
                for (path, binding) in parsed_entries {
                    entries.push(ReexportEntry {
                        module_prefix: module_prefix.to_string(),
                        path,
                        binding: ReexportBinding::Name(binding),
                    });
                }
                for path in globs {
                    entries.push(ReexportEntry {
                        module_prefix: module_prefix.to_string(),
                        path,
                        binding: ReexportBinding::Glob,
                    });
                }
                index = cursor.saturating_add(1);
                continue;
            }
        }
        index += 1;
    }
    false
}

fn collect_reexport_entries(tokens: &[TokenTree]) -> Vec<ReexportEntry> {
    let mut entries = Vec::new();
    let _ = collect_reexport_entries_slice(tokens, "", &mut entries);
    entries
}

fn propagate_reexports(
    root: &Path,
    packages: &[PackageInfo],
    sources: &[String],
    risks: &mut ProcMacroRisks,
) -> Result<(), String> {
    if risks.dangerous.is_empty() {
        return Ok(());
    }
    let mut active_by_package: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for package in packages {
        let Some(lib_root) = package_lib_root(package) else {
            continue;
        };
        let active = active_package_sources(root, package, &lib_root, sources)?;
        active_by_package.insert(package.crate_rel.clone(), active);
    }
    let max_rounds = packages.len().saturating_add(2).max(2);
    for _ in 0..max_rounds {
        let mut changed = false;
        for package in packages {
            let package_key = normalize_ident(&package.name);
            let dependency_roots: HashMap<String, String> = package
                .dependency_roots
                .iter()
                .map(|(root, dependency)| (root.clone(), normalize_ident(dependency)))
                .collect();
            let mut exported: HashSet<String> = risks.dangerous.get(&package_key).cloned().unwrap_or_default();
            let before = exported.len();
            if let Some(files) = active_by_package.get(&package.crate_rel) {
                for (relative, source) in files {
                    let tokens =
                        tokenize(source).map_err(|error| format!("{relative}: cannot tokenize workspace source: {error}"))?;
                    for entry in collect_reexport_entries(&tokens) {
                        let Some(root_name) = entry.path.first() else {
                            continue;
                        };
                        if matches!(root_name.as_str(), "crate" | "self" | "super") {
                            continue;
                        }
                        let Some(dependency) = dependency_roots.get(root_name) else {
                            continue;
                        };
                        let Some(dangerous) = risks.dangerous.get(dependency) else {
                            continue;
                        };
                        match &entry.binding {
                            ReexportBinding::Name(binding) => {
                                if entry.path.len() == 1 {
                                    for dangerous_name in dangerous {
                                        exported.insert(qualify_module_path(
                                            &entry.module_prefix,
                                            &format!("{binding}::{dangerous_name}"),
                                        ));
                                    }
                                } else {
                                    let relative_target = entry.path[1..].join("::");
                                    if dangerous.contains(&relative_target) {
                                        exported.insert(qualify_module_path(&entry.module_prefix, binding));
                                    }
                                }
                            }
                            ReexportBinding::Glob => {
                                if entry.path.len() == 1 {
                                    for dangerous_name in dangerous {
                                        if !dangerous_name.contains("::") {
                                            exported.insert(qualify_module_path(&entry.module_prefix, dangerous_name));
                                        }
                                    }
                                } else {
                                    let target_prefix = format!("{}::", entry.path[1..].join("::"));
                                    for dangerous_name in dangerous {
                                        if let Some(suffix) = dangerous_name.strip_prefix(&target_prefix) {
                                            exported.insert(qualify_module_path(&entry.module_prefix, suffix));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if exported.len() != before {
                risks.dangerous.insert(package_key, exported);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    Ok(())
}

pub(super) fn collect_proc_macro_risks(
    root: &Path,
    packages: &[PackageInfo],
    sources: &[String],
) -> Result<ProcMacroRisks, String> {
    let mut risks = ProcMacroRisks::default();
    for package in packages {
        if !package
            .targets
            .iter()
            .any(|target| !target.test_target && target.crate_type == "proc-macro")
        {
            continue;
        }
        let Some(lib_root) = package_lib_root(package) else {
            continue;
        };
        let active = active_package_sources(root, package, &lib_root, sources)?;
        let mut exports = HashSet::new();
        for (_, source) in &active {
            let tokens = tokenize(source)?;
            collect_export_names(&tokens, &mut exports);
        }
        if !exports.is_empty() && risky_synthesis_in_sources(root, &active)? {
            risks.dangerous.insert(normalize_ident(&package.name), exports);
        }
    }
    propagate_reexports(root, packages, sources, &mut risks)?;
    Ok(risks)
}

#[derive(Default)]
struct InvocationState {
    root_packages: HashMap<String, String>,
    bindings: HashMap<String, String>,
}

#[cfg(test)]
pub(super) fn proc_macro_synthesis_error(
    tokens: &[TokenTree],
    risks: &ProcMacroRisks,
    dependency_roots: &[(String, String)],
) -> Option<String> {
    proc_macro_synthesis_error_with_polarity(tokens, risks, dependency_roots, None)
}

pub(super) fn proc_macro_synthesis_error_with_polarity(
    tokens: &[TokenTree],
    risks: &ProcMacroRisks,
    dependency_roots: &[(String, String)],
    test_build: Option<bool>,
) -> Option<String> {
    if risks.dangerous.is_empty() {
        return None;
    }
    let mut state = InvocationState::default();
    for (root, package_name) in dependency_roots {
        let package = normalize_ident(package_name);
        if risks.dangerous_names(&package).is_some() {
            state.root_packages.insert(root.clone(), package);
        }
    }
    collect_extern_crate_aliases(tokens, risks, &mut state);
    collect_use_bindings(tokens, risks, &mut state);
    find_risky_invocation(tokens, risks, &state, test_build)
}

fn preceded_by_macro_use(tokens: &[TokenTree], index: usize) -> bool {
    let mut cursor = index;
    loop {
        if cursor >= 1 && matches!(&tokens[cursor - 1], TokenTree::Ident(ident) if super::cfg_scan::ident_name(ident) == "pub") {
            cursor -= 1;
            continue;
        }
        if cursor >= 2
            && matches!(&tokens[cursor - 1], TokenTree::Group(group) if group.delimiter() == Delimiter::Parenthesis)
            && matches!(&tokens[cursor - 2], TokenTree::Ident(ident) if super::cfg_scan::ident_name(ident) == "pub")
        {
            cursor -= 2;
            continue;
        }
        if cursor >= 2
            && matches!(&tokens[cursor - 1], TokenTree::Group(group) if group.delimiter() == Delimiter::Bracket)
            && matches!(&tokens[cursor - 2], TokenTree::Punct(punct) if punct.as_char() == '#')
        {
            if let Some(TokenTree::Group(group)) = tokens.get(cursor - 1) {
                let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                if attribute_emits_ident(&contents, "macro_use", GateMode::ProbeWidened) {
                    return true;
                }
            }
            cursor -= 2;
            continue;
        }
        break;
    }
    false
}

fn collect_extern_crate_aliases(tokens: &[TokenTree], risks: &ProcMacroRisks, state: &mut InvocationState) {
    let mut index = 0usize;
    while index + 2 < tokens.len() {
        if matches!(&tokens[index], TokenTree::Ident(ident) if super::cfg_scan::ident_name(ident) == "extern")
            && matches!(&tokens[index + 1], TokenTree::Ident(ident) if super::cfg_scan::ident_name(ident) == "crate")
            && let TokenTree::Ident(root) = &tokens[index + 2]
        {
            let raw_root = super::cfg_scan::ident_name(root);
            let mapped = state.root_packages.get(&raw_root).cloned().or_else(|| {
                risks
                    .dangerous_names(&normalize_ident(&raw_root))
                    .map(|_| normalize_ident(&raw_root))
            });
            if let Some(package) = mapped
                && let Some(dangerous) = risks.dangerous_names(&package)
            {
                let alias = if matches!(tokens.get(index + 3), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "as")
                    && let Some(TokenTree::Ident(alias)) = tokens.get(index + 4)
                {
                    super::cfg_scan::ident_name(alias)
                } else {
                    raw_root
                };
                state.root_packages.insert(alias, package.clone());
                if preceded_by_macro_use(tokens, index) {
                    for name in dangerous {
                        state.bindings.insert(name.clone(), package.clone());
                    }
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_extern_crate_aliases(&group.stream().into_iter().collect::<Vec<_>>(), risks, state);
        }
        index += 1;
    }
}

fn collect_use_bindings(tokens: &[TokenTree], risks: &ProcMacroRisks, state: &mut InvocationState) {
    let mut clauses = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Ident(ident) if super::cfg_scan::ident_name(ident) == "use")
            && !matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '<')
        {
            let mut cursor = index + 1;
            while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
                cursor += 1;
            }
            clauses.push(tokens[index + 1..cursor].to_vec());
            index = cursor.saturating_add(1);
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_use_bindings(&group.stream().into_iter().collect::<Vec<_>>(), risks, state);
        }
        index += 1;
    }
    for _ in 0..8 {
        let mut changed = false;
        for clause in &clauses {
            let mut entries = Vec::new();
            let mut globs = Vec::new();
            let mut clause_index = 0usize;
            parse_use_entries(clause, &mut clause_index, &[], &mut entries, &mut globs);
            changed |= apply_use_entries(&entries, &globs, risks, state);
        }
        if !changed {
            break;
        }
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
    let name = super::cfg_scan::ident_name(ident);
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
    let binding = if matches!(tokens.get(*index), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "as")
        && let Some(TokenTree::Ident(alias)) = tokens.get(*index + 1)
    {
        *index += 2;
        super::cfg_scan::ident_name(alias)
    } else if name == "self" {
        prefix.last().cloned().unwrap_or_default()
    } else {
        name
    };
    entries.push((path, binding));
}

fn normalize_use_path(path: &[String]) -> Vec<String> {
    let mut normalized = path.to_vec();
    while matches!(normalized.first().map(String::as_str), Some("crate" | "self")) {
        normalized.remove(0);
    }
    normalized
}

fn apply_use_entries(
    entries: &[(Vec<String>, String)],
    globs: &[Vec<String>],
    risks: &ProcMacroRisks,
    state: &mut InvocationState,
) -> bool {
    let mut changed = false;
    for (path, binding) in entries {
        let normalized = normalize_use_path(path);
        let Some(first) = normalized.first() else {
            continue;
        };
        if normalized.len() == 1 {
            if let Some(package) = state.root_packages.get(first).cloned() {
                if state.root_packages.insert(binding.clone(), package).is_none() {
                    changed = true;
                }
            } else if let Some(package) = state.bindings.get(first).cloned()
                && state.bindings.insert(binding.clone(), package).is_none()
            {
                changed = true;
            }
            continue;
        }
        let Some(package) = state.root_packages.get(first).cloned() else {
            continue;
        };
        if let Some(dangerous) = risks.dangerous_names(&package) {
            let relative = normalized[1..].join("::");
            if dangerous.contains(&relative) && state.bindings.insert(binding.clone(), package).is_none() {
                changed = true;
            }
        }
    }
    for glob in globs {
        let normalized = normalize_use_path(glob);
        let Some(first) = normalized.first() else {
            continue;
        };
        let Some(package) = state.root_packages.get(first).cloned() else {
            continue;
        };
        let Some(dangerous) = risks.dangerous_names(&package) else {
            continue;
        };
        if normalized.len() == 1 {
            for name in dangerous {
                if !name.contains("::") && state.bindings.insert(name.clone(), package.clone()).is_none() {
                    changed = true;
                }
            }
        } else {
            let target_prefix = format!("{}::", normalized[1..].join("::"));
            for name in dangerous {
                if let Some(suffix) = name.strip_prefix(&target_prefix)
                    && !suffix.contains("::")
                    && state.bindings.insert(suffix.to_string(), package.clone()).is_none()
                {
                    changed = true;
                }
            }
        }
    }
    changed
}

fn risky_proc_macro_reference(segments: &[String], risks: &ProcMacroRisks, state: &InvocationState) -> Option<String> {
    if segments.is_empty() {
        return None;
    }
    if segments.len() == 1 {
        return state.bindings.contains_key(&segments[0]).then(|| segments[0].clone());
    }
    let root = &segments[0];
    let package = state.root_packages.get(root)?;
    let relative = segments[1..].join("::");
    risks
        .dangerous_names(package)
        .is_some_and(|dangerous| dangerous.contains(&relative))
        .then(|| segments.join("::"))
}

fn attribute_path_segments(tokens: &[TokenTree]) -> Vec<String> {
    let mut segments = Vec::new();
    let mut cursor = 0usize;
    while is_double_colon(tokens, cursor) {
        cursor += 2;
    }
    while let Some(TokenTree::Ident(ident)) = tokens.get(cursor) {
        segments.push(super::cfg_scan::ident_name(ident));
        cursor += 1;
        if !is_double_colon(tokens, cursor) {
            break;
        }
        cursor += 2;
    }
    while matches!(segments.first().map(String::as_str), Some("crate" | "self")) {
        segments.remove(0);
    }
    segments
}

fn proc_macro_invocation_error(name: &str) -> String {
    format!(
        "invokes workspace proc macro `{name}` whose expansion can synthesize path attributes or include macros; such proc macros are not supported in audited sources"
    )
}

fn find_risky_attribute(contents: &[TokenTree], risks: &ProcMacroRisks, state: &InvocationState) -> Option<String> {
    let segments = attribute_path_segments(contents);
    let first = segments.first()?;
    if first == "derive" {
        let group = contents.iter().find_map(|token| match token {
            TokenTree::Group(group) if group.delimiter() == Delimiter::Parenthesis => Some(group),
            _ => None,
        })?;
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        for part in split_commas(&inner) {
            let path = attribute_path_segments(&part);
            if let Some(name) = risky_proc_macro_reference(&path, risks, state) {
                return Some(proc_macro_invocation_error(&name));
            }
        }
        return None;
    }
    if first == "cfg_attr" {
        let group = contents.iter().find_map(|token| match token {
            TokenTree::Group(group) if group.delimiter() == Delimiter::Parenthesis => Some(group),
            _ => None,
        })?;
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        for part in split_commas(&inner).into_iter().skip(1) {
            if let Some(error) = find_risky_attribute(&part, risks, state) {
                return Some(error);
            }
        }
        return None;
    }
    risky_proc_macro_reference(&segments, risks, state).map(|name| proc_macro_invocation_error(&name))
}

fn has_preceding_path_ident(tokens: &[TokenTree], index: usize) -> bool {
    if !is_preceded_by_double_colon(tokens, index) {
        return false;
    }
    let mut cursor = index;
    while cursor >= 3 && is_double_colon(tokens, cursor - 2) && matches!(tokens.get(cursor - 3), Some(TokenTree::Ident(_))) {
        cursor -= 3;
    }
    cursor != index
}

fn find_risky_invocation(
    tokens: &[TokenTree],
    risks: &ProcMacroRisks,
    state: &InvocationState,
    test_build: Option<bool>,
) -> Option<String> {
    let mut index = 0usize;
    while index < tokens.len() {
        if let Some(test_build) = test_build
            && super::cfg_scan::attribute_start(tokens, index).is_some()
        {
            let mut current = index;
            let mut gate = GateState::Normal;
            while let Some((group_index, _, _)) = super::cfg_scan::attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    gate = combine_gate_states(gate, attribute_gate_state(&inner, GateMode::ProbePolarity { test_build }));
                }
                current = group_index + 1;
            }
            if gate == GateState::Dead {
                index = item_end(tokens, current).max(current);
                continue;
            }
        }
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#')
            && let Some(TokenTree::Group(attribute)) = tokens.get(index + 1)
            && attribute.delimiter() == Delimiter::Bracket
        {
            let contents: Vec<TokenTree> = attribute.stream().into_iter().collect();
            if let Some(error) = find_risky_attribute(&contents, risks, state) {
                return Some(error);
            }
        }
        if let TokenTree::Ident(first) = &tokens[index]
            && !has_preceding_path_ident(tokens, index)
        {
            let mut segments = vec![super::cfg_scan::ident_name(first)];
            let mut cursor = index;
            while is_double_colon(tokens, cursor + 1) {
                let Some(TokenTree::Ident(next)) = tokens.get(cursor + 3) else {
                    break;
                };
                segments.push(super::cfg_scan::ident_name(next));
                cursor += 3;
            }
            while matches!(segments.first().map(String::as_str), Some("crate" | "self")) {
                segments.remove(0);
            }
            if matches!(tokens.get(cursor + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(cursor + 2), Some(TokenTree::Group(_)))
                && let Some(name) = risky_proc_macro_reference(&segments, risks, state)
            {
                return Some(proc_macro_invocation_error(&name));
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && let Some(error) = find_risky_invocation(&group.stream().into_iter().collect::<Vec<_>>(), risks, state, test_build)
        {
            return Some(error);
        }
        index += 1;
    }
    None
}

fn split_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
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

fn is_preceded_by_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    index >= 2
        && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && matches!(tokens.get(index - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}

fn is_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ':' && punct.spacing() == Spacing::Joint)
        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}
