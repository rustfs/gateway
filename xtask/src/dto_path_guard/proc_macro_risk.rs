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
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, TokenTree};

use super::include_aliases::{GateMode, attribute_emits_ident};
use super::package_scan::PackageInfo;
use super::rust_source::tokenize;

pub(super) const RISKY_STRING_MARKERS: [&str; 5] = ["#[path", "#[cfg_attr", "include!", "include_str!", "include_bytes!"];

#[derive(Clone, Debug, Default)]
pub(super) struct ProcMacroRisks {
    pub(super) dangerous: HashMap<String, HashSet<String>>,
}

impl ProcMacroRisks {
    pub(super) fn dangerous_names(&self, package: &str) -> Option<&HashSet<String>> {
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

use super::proc_macro_deps::{
    active_package_sources, dependency_package_source, discover_path_dependencies, manifest_dev_only_dependency_pairs,
    manifest_external_path_dependencies, manifest_path_dependencies_checked, package_lib_root,
};
use super::proc_macro_invocation::collect_export_names;
use super::proc_macro_scan::risky_synthesis_in_sources;

#[path = "proc_macro_audit.rs"]
mod audit;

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

use super::proc_macro_invocation::find_risky_invocation;
use super::proc_macro_reexport::{parse_use_entries, propagate_reexports};

pub(super) fn collect_proc_macro_risks(
    root: &Path,
    packages: &[PackageInfo],
    sources: &[String],
) -> Result<ProcMacroRisks, String> {
    let mut risks = ProcMacroRisks::default();
    let discovered = discover_path_dependencies(root, packages)?;
    let mut all_packages: Vec<PackageInfo> = packages.to_vec();
    all_packages.extend(discovered);
    let mut external_dependencies = Vec::new();
    let mut seen_external: HashSet<PathBuf> = HashSet::new();
    for package in &all_packages {
        for dependency in manifest_external_path_dependencies(root, &package.crate_rel)? {
            if seen_external.insert(dependency.dir.clone()) {
                external_dependencies.push(dependency);
            }
        }
    }
    for dependency in external_dependencies {
        let mut visited = HashSet::new();
        let audit = audit::scan_external_crate(&dependency.dir, &mut visited, 0)?;
        if audit.is_proc_macro && audit.risky {
            let package_name = if audit.package_name.is_empty() {
                dependency.package_name
            } else {
                audit.package_name
            };
            risks.dangerous.insert(normalize_ident(&package_name), audit.exports);
        }
    }
    for package in &all_packages {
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
        if super::proc_macro_allowlist::trusted_workspace_proc_macro(root, package, &active).is_some() {
            continue;
        }
        let mut exports = HashSet::new();
        for (_, source) in &active {
            let tokens = tokenize(source)?;
            collect_export_names(&tokens, &mut exports);
        }
        if !exports.is_empty() {
            let mut scan_files = active.clone();
            let mut visited: HashSet<String> = HashSet::new();
            let dev_only = manifest_dev_only_dependency_pairs(root, &package.crate_rel);
            let mut queue: Vec<String> = package
                .dependency_roots
                .iter()
                .filter(|(root_alias, dependency)| {
                    !dev_only.contains(&(normalize_ident(root_alias), normalize_ident(dependency)))
                })
                .map(|(_, dependency)| dependency.clone())
                .collect();
            let mut extra_dependencies: HashMap<String, (String, String)> = HashMap::new();
            for (alias, dependency_rel, dependency_name) in manifest_path_dependencies_checked(root, &package.crate_rel)? {
                extra_dependencies.insert(normalize_ident(&alias), (dependency_rel.clone(), dependency_name.clone()));
                extra_dependencies.insert(normalize_ident(&dependency_name), (dependency_rel, dependency_name));
            }
            while let Some(name) = queue.pop() {
                let normalized = normalize_ident(&name);
                if !visited.insert(normalized.clone()) {
                    continue;
                }
                if let Some(dependency) = all_packages
                    .iter()
                    .find(|candidate| normalize_ident(&candidate.name) == normalized)
                {
                    if let Some(dependency_root) = package_lib_root(dependency) {
                        for file in active_package_sources(root, dependency, &dependency_root, sources)? {
                            if !scan_files.iter().any(|(relative, _)| relative == &file.0) {
                                scan_files.push(file);
                            }
                        }
                    }
                    for (alias, dependency_rel, dependency_name) in
                        manifest_path_dependencies_checked(root, &dependency.crate_rel)?
                    {
                        extra_dependencies.insert(normalize_ident(&alias), (dependency_rel.clone(), dependency_name.clone()));
                        extra_dependencies.insert(normalize_ident(&dependency_name), (dependency_rel, dependency_name));
                    }
                    let dependency_dev_only = manifest_dev_only_dependency_pairs(root, &dependency.crate_rel);
                    queue.extend(
                        dependency
                            .dependency_roots
                            .iter()
                            .filter(|(root_alias, name)| {
                                !dependency_dev_only.contains(&(normalize_ident(root_alias), normalize_ident(name)))
                            })
                            .map(|(_, name)| name.clone()),
                    );
                    continue;
                }
                if let Some((dependency_rel, dependency_name)) = extra_dependencies.get(&normalized).cloned() {
                    if let Some((dependency, dependency_root)) =
                        dependency_package_source(root, &dependency_rel, &dependency_name)?
                    {
                        for file in active_package_sources(root, &dependency, &dependency_root, sources)? {
                            if !scan_files.iter().any(|(relative, _)| relative == &file.0) {
                                scan_files.push(file);
                            }
                        }
                    }
                    for (alias, nested_rel, nested_name) in manifest_path_dependencies_checked(root, &dependency_rel)? {
                        let alias_norm = normalize_ident(&alias);
                        let nested_norm = normalize_ident(&nested_name);
                        extra_dependencies.insert(alias_norm.clone(), (nested_rel.clone(), nested_name.clone()));
                        extra_dependencies.insert(nested_norm.clone(), (nested_rel, nested_name));
                        queue.push(alias_norm);
                        queue.push(nested_norm);
                    }
                }
            }
            if risky_synthesis_in_sources(root, &scan_files)? {
                risks.dangerous.insert(normalize_ident(&package.name), exports);
            }
        }
    }
    propagate_reexports(root, &all_packages, sources, &mut risks)?;
    Ok(risks)
}

#[derive(Default)]
pub(super) struct InvocationState {
    pub(super) root_packages: HashMap<String, String>,
    pub(super) bindings: HashMap<String, String>,
    pub(super) module_bindings: HashMap<String, (String, String)>,
    pub(super) own_package: Option<String>,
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
    proc_macro_synthesis_error_with_context(tokens, risks, dependency_roots, test_build, None)
}

pub(super) fn proc_macro_synthesis_error_with_context(
    tokens: &[TokenTree],
    risks: &ProcMacroRisks,
    dependency_roots: &[(String, String)],
    test_build: Option<bool>,
    own_package: Option<&str>,
) -> Option<String> {
    if risks.dangerous.is_empty() {
        return None;
    }
    let mut state = InvocationState {
        own_package: own_package.map(normalize_ident),
        ..InvocationState::default()
    };
    for (root, package_name) in dependency_roots {
        let package = normalize_ident(package_name);
        if risks.dangerous_names(&package).is_some() {
            state.root_packages.insert(root.clone(), package);
        }
    }
    collect_extern_crate_aliases(tokens, risks, &mut state);
    collect_use_bindings(tokens, risks, &mut state);
    find_risky_invocation(tokens, risks, &state, test_build, "")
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

fn bind_key(prefix: &str, binding: &str) -> String {
    if prefix.is_empty() {
        binding.to_string()
    } else {
        format!("{prefix}::{binding}")
    }
}

fn collect_use_bindings(tokens: &[TokenTree], risks: &ProcMacroRisks, state: &mut InvocationState) {
    collect_use_bindings_in(tokens, "", risks, state);
}

fn collect_use_bindings_in(tokens: &[TokenTree], prefix: &str, risks: &ProcMacroRisks, state: &mut InvocationState) {
    let mut clauses = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && super::cfg_scan::ident_name(ident) == "mod"
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
            && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
            && group.delimiter() == Delimiter::Brace
        {
            let child_prefix = if prefix.is_empty() {
                super::cfg_scan::ident_name(name)
            } else {
                format!("{prefix}::{}", super::cfg_scan::ident_name(name))
            };
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_use_bindings_in(&body, &child_prefix, risks, state);
            index += 3;
            continue;
        }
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
            collect_use_bindings_in(&group.stream().into_iter().collect::<Vec<_>>(), prefix, risks, state);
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
            changed |= apply_use_entries(&entries, &globs, prefix, risks, state);
        }
        if !changed {
            break;
        }
    }
}

fn normalize_use_path(path: &[String]) -> Vec<String> {
    let mut normalized = path.to_vec();
    while matches!(normalized.first().map(String::as_str), Some("crate" | "self" | "super")) {
        normalized.remove(0);
    }
    normalized
}

fn dangerous_root_owner(relative: &str, risks: &ProcMacroRisks, state: &InvocationState) -> Option<String> {
    if relative.is_empty() {
        return None;
    }
    if let Some(own) = &state.own_package {
        return risks
            .dangerous_names(own)
            .is_some_and(|dangerous| dangerous.contains(relative))
            .then(|| own.clone());
    }
    for package in state.root_packages.values() {
        if risks
            .dangerous_names(package)
            .is_some_and(|dangerous| dangerous.contains(relative))
        {
            return Some(package.clone());
        }
    }
    None
}

fn apply_use_entries(
    entries: &[(Vec<String>, String)],
    globs: &[Vec<String>],
    prefix: &str,
    risks: &ProcMacroRisks,
    state: &mut InvocationState,
) -> bool {
    let mut changed = false;
    let own_info: Option<(String, HashSet<String>)> = state
        .own_package
        .as_ref()
        .and_then(|own| risks.dangerous_names(own).map(|dangerous| (own.clone(), dangerous.clone())));
    for (path, binding) in entries {
        let rooted = matches!(path.first().map(String::as_str), Some("crate" | "self" | "super"));
        let normalized = normalize_use_path(path);
        let Some(first) = normalized.first() else {
            continue;
        };
        let joined = normalized.join("::");
        if rooted
            && let Some(package) = dangerous_root_owner(&joined, risks, state)
            && state.bindings.insert(bind_key(prefix, binding), package).is_none()
        {
            changed = true;
            continue;
        }
        if let Some((own, dangerous)) = &own_info {
            if dangerous.contains(&joined) {
                if state.bindings.insert(bind_key(prefix, binding), own.clone()).is_none() {
                    changed = true;
                }
                continue;
            }
            let nested_prefix = format!("{joined}::");
            if dangerous.iter().any(|name| name.starts_with(&nested_prefix)) {
                if state
                    .module_bindings
                    .insert(binding.clone(), (own.clone(), joined.clone()))
                    .is_none()
                {
                    changed = true;
                }
                continue;
            }
            if normalized.len() == 1 {
                let first_prefix = format!("{}::", normalized[0]);
                if dangerous.iter().any(|name| name.starts_with(&first_prefix))
                    && state
                        .module_bindings
                        .insert(binding.clone(), (own.clone(), normalized[0].clone()))
                        .is_none()
                {
                    changed = true;
                }
            }
        }
        if normalized.len() == 1 {
            if let Some(package) = state.root_packages.get(first).cloned() {
                if state.root_packages.insert(binding.clone(), package).is_none() {
                    changed = true;
                }
            } else if let Some(package) = state.bindings.get(first).cloned()
                && state.bindings.insert(bind_key(prefix, binding), package).is_none()
            {
                changed = true;
            }
            continue;
        }
        if let Some((package, module_prefix)) = state.module_bindings.get(first).cloned() {
            let canonical = if normalized.len() == 1 {
                module_prefix.clone()
            } else {
                format!("{module_prefix}::{}", normalized[1..].join("::"))
            };
            if let Some(dangerous) = risks.dangerous_names(&package) {
                if dangerous.contains(&canonical) {
                    if state.bindings.insert(bind_key(prefix, binding), package.clone()).is_none() {
                        changed = true;
                    }
                } else {
                    let module_prefix = format!("{canonical}::");
                    if dangerous.iter().any(|name| name.starts_with(&module_prefix))
                        && state.module_bindings.insert(binding.clone(), (package, canonical)).is_none()
                    {
                        changed = true;
                    }
                }
            }
            continue;
        }
        let Some(package) = state.root_packages.get(first).cloned() else {
            continue;
        };
        if let Some(dangerous) = risks.dangerous_names(&package) {
            let relative = normalized[1..].join("::");
            if dangerous.contains(&relative) {
                if state.bindings.insert(bind_key(prefix, binding), package).is_none() {
                    changed = true;
                }
            } else {
                let module_prefix = format!("{relative}::");
                if dangerous.iter().any(|name| name.starts_with(&module_prefix))
                    && state.module_bindings.insert(binding.clone(), (package, relative)).is_none()
                {
                    changed = true;
                }
            }
        }
    }
    for glob in globs {
        let normalized = normalize_use_path(glob);
        let Some(first) = normalized.first() else {
            continue;
        };
        if let Some((own, dangerous)) = &own_info {
            let target_prefix = if normalized.len() == 1 {
                format!("{}::", normalized[0])
            } else {
                format!("{}::", normalized[1..].join("::"))
            };
            let mut any = false;
            for name in dangerous {
                if let Some(suffix) = name.strip_prefix(&target_prefix) {
                    any = true;
                    if let Some((module, _)) = suffix.split_once("::") {
                        let full = if normalized.len() == 1 {
                            format!("{}::{}", normalized[0], module)
                        } else {
                            format!("{}::{}", normalized[1..].join("::"), module)
                        };
                        if state
                            .module_bindings
                            .insert(module.to_string(), (own.clone(), full))
                            .is_none()
                        {
                            changed = true;
                        }
                    } else if state.bindings.insert(bind_key(prefix, suffix), own.clone()).is_none() {
                        changed = true;
                    }
                }
            }
            if any {
                continue;
            }
        }
        if let Some((package, module_prefix)) = state.module_bindings.get(first).cloned() {
            let Some(dangerous) = risks.dangerous_names(&package) else {
                continue;
            };
            if normalized.len() == 1 {
                let target_prefix = format!("{module_prefix}::");
                for name in dangerous {
                    if let Some(suffix) = name.strip_prefix(&target_prefix) {
                        if let Some((module, _)) = suffix.split_once("::") {
                            let full_prefix = format!("{module_prefix}::{module}");
                            if state
                                .module_bindings
                                .insert(module.to_string(), (package.clone(), full_prefix))
                                .is_none()
                            {
                                changed = true;
                            }
                        } else if state.bindings.insert(bind_key(prefix, suffix), package.clone()).is_none() {
                            changed = true;
                        }
                    }
                }
            } else {
                let target_prefix = format!("{module_prefix}::{}", normalized[1..].join("::"));
                for name in dangerous {
                    if name == &target_prefix {
                        let binding = target_prefix.rsplit("::").next().unwrap_or(&target_prefix);
                        if state.bindings.insert(bind_key(prefix, binding), package.clone()).is_none() {
                            changed = true;
                        }
                    }
                }
            }
            continue;
        }
        let Some(package) = state.root_packages.get(first).cloned() else {
            continue;
        };
        let Some(dangerous) = risks.dangerous_names(&package) else {
            continue;
        };
        if normalized.len() == 1 {
            for name in dangerous {
                if let Some((module, _)) = name.split_once("::") {
                    if state
                        .module_bindings
                        .insert(module.to_string(), (package.clone(), module.to_string()))
                        .is_none()
                    {
                        changed = true;
                    }
                } else if state.bindings.insert(bind_key(prefix, name), package.clone()).is_none() {
                    changed = true;
                }
            }
        } else {
            let target_prefix = format!("{}::", normalized[1..].join("::"));
            for name in dangerous {
                if let Some(suffix) = name.strip_prefix(&target_prefix) {
                    if let Some((module, _)) = suffix.split_once("::") {
                        let full_prefix = format!("{}{module}", normalized[1..].join("::") + "::");
                        if state
                            .module_bindings
                            .insert(module.to_string(), (package.clone(), full_prefix))
                            .is_none()
                        {
                            changed = true;
                        }
                    } else if state.bindings.insert(bind_key(prefix, suffix), package.clone()).is_none() {
                        changed = true;
                    }
                }
            }
        }
    }
    changed
}

pub(super) fn risky_proc_macro_reference(
    segments: &[String],
    risks: &ProcMacroRisks,
    state: &InvocationState,
    root_relative: bool,
    module_prefix: &str,
) -> Option<String> {
    if segments.is_empty() {
        return None;
    }
    let joined = segments.join("::");
    if state.bindings.contains_key(&bind_key(module_prefix, &joined)) || state.bindings.contains_key(&joined) {
        return Some(joined);
    }
    if let Some(own) = &state.own_package
        && risks
            .dangerous_names(own)
            .is_some_and(|dangerous| dangerous.contains(&joined))
    {
        return Some(joined);
    }
    if let Some((package, prefix)) = state.module_bindings.get(&segments[0]) {
        let canonical = if segments.len() == 1 {
            prefix.clone()
        } else {
            format!("{prefix}::{}", segments[1..].join("::"))
        };
        if risks
            .dangerous_names(package)
            .is_some_and(|dangerous| dangerous.contains(&canonical))
        {
            return Some(joined);
        }
    }
    if segments.len() == 1 {
        if root_relative && dangerous_root_owner(&segments[0], risks, state).is_some() {
            return Some(segments[0].clone());
        }
        return None;
    }
    let root = &segments[0];
    if let Some(package) = state.root_packages.get(root) {
        let relative = segments[1..].join("::");
        return risks
            .dangerous_names(package)
            .is_some_and(|dangerous| dangerous.contains(&relative))
            .then(|| segments.join("::"));
    }
    if root_relative {
        let relative = segments.join("::");
        if dangerous_root_owner(&relative, risks, state).is_some() {
            return Some(relative);
        }
    }
    None
}
