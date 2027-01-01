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

//! Workspace proc-macro reexport propagation through modules and dependency aliases.
//!
//! Responsible for: parsing `use` reexport paths (including grouped and glob forms), resolving
//! intra-crate module paths, dependency aliases, `extern crate ... as` bindings, and propagating
//! dangerous proc-macro export names across package reexports to a fixed point. NOT responsible for:
//! proc-macro body scanning, invocation reporting, or CFG overlays. Upstream: active workspace
//! proc-macro sources and package metadata. Downstream: `proc_macro_risk.rs`.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_polarity::GateState;
use super::include_aliases::leading_probe_attribute_gate;
use super::package_scan::PackageInfo;
use super::path_targets::item_end;
use super::proc_macro_deps::{active_package_sources, package_lib_root};
use super::proc_macro_risk::ProcMacroRisks;
use super::rust_source::tokenize;
pub(super) use super::token_util::parse_use_entries;
use super::token_util::{normalize_ident, parent_dir, preceding_attributes, split_commas, use_clause_at};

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
            let (current, gate, inner_gate) = leading_probe_attribute_gate(tokens, index);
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
            if let Some((clause, next)) = use_clause_at(tokens, index) {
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
                index = next;
                continue;
            }
        }
        index += 1;
    }
    false
}

fn collect_reexport_entries(tokens: &[TokenTree], module_prefix: &str) -> Vec<ReexportEntry> {
    let mut entries = Vec::new();
    let _ = collect_reexport_entries_slice(tokens, module_prefix, &mut entries);
    entries
}

fn active_module_dir(relative: &str, lib_root: &str) -> String {
    if relative == lib_root {
        return parent_dir(relative).to_string();
    }
    if let Some(prefix) = relative.strip_suffix("/mod.rs") {
        return prefix.to_string();
    }
    relative.strip_suffix(".rs").unwrap_or(relative).to_string()
}

fn path_values_from_attribute(attribute: &[TokenTree]) -> Vec<(String, bool)> {
    let mut values = Vec::new();
    if matches!(attribute.first(), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "path")
        && matches!(attribute.get(1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
        && let Some(token) = attribute.get(2)
        && let Ok(value) = syn::parse2::<syn::LitStr>(proc_macro2::TokenStream::from(token.clone()))
    {
        values.push((value.value(), false));
    }
    if matches!(attribute.first(), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "cfg_attr")
        && let Some(TokenTree::Group(group)) = attribute.get(1)
        && group.delimiter() == Delimiter::Parenthesis
    {
        let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
        for part in split_commas(&arguments).into_iter().skip(1) {
            for (value, _) in path_values_from_attribute(&part) {
                values.push((value, true));
            }
        }
    }
    values
}

fn preceding_path_values(tokens: &[TokenTree], mod_index: usize) -> Vec<(String, bool)> {
    let mut values = Vec::new();
    for group in preceding_attributes(tokens, mod_index, true) {
        let attribute: Vec<TokenTree> = group.stream().into_iter().collect();
        values.extend(path_values_from_attribute(&attribute));
    }
    values
}

struct OutOfLineModule {
    name: String,
    prefix: String,
    dir_suffix: String,
    paths: Vec<(String, bool)>,
}

fn collect_out_of_line_modules(tokens: &[TokenTree], prefix: &str, dir_suffix: &str, out: &mut Vec<OutOfLineModule>) {
    let mut index = 0usize;
    while index + 2 < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && super::cfg_scan::ident_name(ident) == "mod"
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
        {
            match tokens.get(index + 2) {
                Some(TokenTree::Punct(punct)) if punct.as_char() == ';' => {
                    out.push(OutOfLineModule {
                        name: super::cfg_scan::ident_name(name),
                        prefix: prefix.to_string(),
                        dir_suffix: dir_suffix.to_string(),
                        paths: preceding_path_values(tokens, index),
                    });
                    index += 3;
                    continue;
                }
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => {
                    let module_name = super::cfg_scan::ident_name(name);
                    let child = qualify_module_path(prefix, &module_name);
                    let path_values = preceding_path_values(tokens, index);
                    let component = path_values
                        .iter()
                        .find(|(_, conditional)| !*conditional)
                        .map(|(value, _)| value.clone())
                        .or_else(|| path_values.first().map(|(value, _)| value.clone()))
                        .unwrap_or(module_name);
                    let child_dir = if dir_suffix.is_empty() {
                        component
                    } else {
                        format!("{dir_suffix}/{component}")
                    };
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    collect_out_of_line_modules(&body, &child, &child_dir, out);
                    index += 3;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(TokenTree::Group(group)) = tokens.get(index) {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_out_of_line_modules(&body, prefix, dir_suffix, out);
        }
        index += 1;
    }
}

fn collect_package_aliases(
    tokens: &[TokenTree],
    dependency_roots: &HashMap<String, String>,
    aliases: &mut HashMap<String, Vec<String>>,
    glob_dependencies: &mut HashSet<String>,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = super::cfg_scan::ident_name(ident);
            if name == "extern"
                && matches!(tokens.get(index + 1), Some(TokenTree::Ident(krate)) if super::cfg_scan::ident_name(krate) == "crate")
                && let Some(TokenTree::Ident(root)) = tokens.get(index + 2)
            {
                let root_name = super::cfg_scan::ident_name(root);
                if dependency_roots.contains_key(&root_name) {
                    let alias = if matches!(tokens.get(index + 3), Some(TokenTree::Ident(as_kw)) if super::cfg_scan::ident_name(as_kw) == "as")
                        && let Some(TokenTree::Ident(alias)) = tokens.get(index + 4)
                    {
                        super::cfg_scan::ident_name(alias)
                    } else {
                        root_name.clone()
                    };
                    aliases.entry(alias).or_insert_with(|| vec![root_name]);
                }
            }
            if name == "use" && !matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '<') {
                let mut cursor = index + 1;
                while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
                    cursor += 1;
                }
                let clause: Vec<TokenTree> = tokens[index + 1..cursor].to_vec();
                let mut entries = Vec::new();
                let mut globs = Vec::new();
                let mut clause_index = 0usize;
                parse_use_entries(&clause, &mut clause_index, &[], &mut entries, &mut globs);
                for (path, binding) in entries {
                    if !path.is_empty() {
                        aliases.entry(binding).or_insert(path);
                    }
                }
                for glob in globs {
                    if let Some(root) = glob.first()
                        && glob.len() == 1
                        && dependency_roots.contains_key(root)
                    {
                        glob_dependencies.insert(root.clone());
                    }
                }
                index = cursor.saturating_add(1);
                continue;
            }
        }
        if let Some(TokenTree::Group(group)) = tokens.get(index) {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_package_aliases(&body, dependency_roots, aliases, glob_dependencies);
        }
        index += 1;
    }
}

fn expand_alias_path(mut path: Vec<String>, module_prefix: &str, aliases: &HashMap<String, Vec<String>>) -> Vec<String> {
    for _ in 0..6 {
        let Some(first) = path.first() else {
            break;
        };
        let Some(target) = aliases.get(first) else {
            break;
        };
        if target.len() == 1 && target.first() == Some(first) {
            break;
        }
        let mut expanded = target.clone();
        expanded.extend(path.iter().skip(1).cloned());
        if expanded == path {
            break;
        }
        path = expanded;
    }
    if !matches!(path.first().map(String::as_str), Some("crate" | "self" | "super")) {
        return path;
    }
    let mut prefix_segments: Vec<String> = if module_prefix.is_empty() {
        Vec::new()
    } else {
        module_prefix.split("::").map(str::to_string).collect()
    };
    let mut index = 0usize;
    if path.get(index).map(String::as_str) == Some("crate") {
        prefix_segments.clear();
        index += 1;
    }
    while path.get(index).map(String::as_str) == Some("super") {
        prefix_segments.pop();
        index += 1;
    }
    if path.get(index).map(String::as_str) == Some("self") {
        index += 1;
    }
    prefix_segments.extend(path[index..].iter().cloned());
    prefix_segments
}

fn add_export(exported: &mut HashSet<String>, module_prefix: &str, name: &str) {
    exported.insert(qualify_module_path(module_prefix, name));
}

fn resolve_entry(
    entry: &ReexportEntry,
    own: &HashSet<String>,
    dependency_packages: &HashMap<String, HashSet<String>>,
    dependency_roots: &HashMap<String, String>,
    aliases: &HashMap<String, Vec<String>>,
    glob_dependencies: &HashSet<String>,
    exported: &mut HashSet<String>,
) {
    let path = expand_alias_path(entry.path.clone(), &entry.module_prefix, aliases);
    let Some(root) = path.first() else {
        return;
    };
    let dependency_dangerous = dependency_roots
        .get(root)
        .and_then(|package| dependency_packages.get(package));
    if let Some(dangerous) = dependency_dangerous {
        let rest = path[1..].join("::");
        match &entry.binding {
            ReexportBinding::Name(binding) => {
                if path.len() == 1 {
                    for name in dangerous {
                        add_export(exported, &entry.module_prefix, &format!("{binding}::{name}"));
                    }
                } else if dangerous.contains(&rest) {
                    add_export(exported, &entry.module_prefix, binding);
                }
            }
            ReexportBinding::Glob => {
                if path.len() == 1 {
                    for name in dangerous {
                        if !name.contains("::") {
                            add_export(exported, &entry.module_prefix, name);
                        }
                    }
                } else {
                    let prefix = format!("{rest}::");
                    for name in dangerous {
                        if let Some(suffix) = name.strip_prefix(&prefix) {
                            add_export(exported, &entry.module_prefix, suffix);
                        }
                    }
                }
            }
        }
        return;
    }
    let joined = path.join("::");
    let local_joined = qualify_module_path(&entry.module_prefix, &joined);
    match &entry.binding {
        ReexportBinding::Name(binding) => {
            if path.len() == 1 {
                let local_root = qualify_module_path(&entry.module_prefix, root);
                if own.contains(root) || own.contains(&local_root) {
                    add_export(exported, &entry.module_prefix, binding);
                }
                let mut prefix = format!("{local_root}::");
                if local_root == *root {
                    prefix = format!("{root}::");
                }
                let mut suffixed: Vec<String> = own
                    .iter()
                    .filter_map(|name| name.strip_prefix(&prefix).map(|suffix| format!("{binding}::{suffix}")))
                    .collect();
                if local_root != *root {
                    let root_prefix = format!("{root}::");
                    suffixed.extend(
                        own.iter()
                            .filter_map(|name| name.strip_prefix(&root_prefix).map(|suffix| format!("{binding}::{suffix}"))),
                    );
                }
                for name in suffixed {
                    add_export(exported, &entry.module_prefix, &name);
                }
                for dependency_root in glob_dependencies {
                    if let Some(dangerous) = dependency_roots
                        .get(dependency_root)
                        .and_then(|package| dependency_packages.get(package))
                        && dangerous.contains(root)
                    {
                        add_export(exported, &entry.module_prefix, binding);
                    }
                }
            } else if own.contains(&local_joined) || own.contains(&joined) {
                add_export(exported, &entry.module_prefix, binding);
            } else {
                for dependency_root in glob_dependencies {
                    if let Some(dangerous) = dependency_roots
                        .get(dependency_root)
                        .and_then(|package| dependency_packages.get(package))
                        && (dangerous.contains(&joined) || dangerous.contains(&local_joined))
                    {
                        add_export(exported, &entry.module_prefix, binding);
                    }
                }
            }
        }
        ReexportBinding::Glob => {
            let prefixes = [format!("{local_joined}::"), format!("{joined}::")];
            let mut matched = Vec::new();
            for name in own {
                for prefix in &prefixes {
                    if let Some(suffix) = name.strip_prefix(prefix) {
                        matched.push(suffix.to_string());
                    }
                }
            }
            for dependency_root in glob_dependencies {
                if let Some(dangerous) = dependency_roots
                    .get(dependency_root)
                    .and_then(|package| dependency_packages.get(package))
                {
                    for name in dangerous {
                        for prefix in &prefixes {
                            if let Some(suffix) = name.strip_prefix(prefix) {
                                matched.push(suffix.to_string());
                            }
                        }
                    }
                }
            }
            for name in matched {
                add_export(exported, &entry.module_prefix, &name);
            }
        }
    }
}

pub(super) fn propagate_reexports(
    root: &Path,
    packages: &[PackageInfo],
    sources: &[String],
    risks: &mut ProcMacroRisks,
) -> Result<(), String> {
    if risks.dangerous.is_empty() {
        return Ok(());
    }
    struct PackageReexports {
        entries: Vec<ReexportEntry>,
        aliases: HashMap<String, Vec<String>>,
        glob_dependencies: HashSet<String>,
        dependency_roots: HashMap<String, String>,
    }
    let mut prepared: HashMap<String, PackageReexports> = HashMap::new();
    for package in packages {
        let Some(lib_root) = package_lib_root(package) else {
            continue;
        };
        let active = active_package_sources(root, package, &lib_root, sources)?;
        let active_map: HashMap<String, String> = active.iter().cloned().collect();
        let mut parsed: Vec<(String, Vec<TokenTree>)> = Vec::new();
        for (relative, source) in &active {
            let tokens = tokenize(source).map_err(|error| format!("{relative}: cannot tokenize workspace source: {error}"))?;
            parsed.push((relative.clone(), tokens));
        }
        let mut prefixes: HashMap<String, String> = HashMap::new();
        prefixes.insert(lib_root.clone(), String::new());
        let mut module_dirs: HashMap<String, String> = HashMap::new();
        module_dirs.insert(lib_root.clone(), parent_dir(&lib_root).to_string());
        let mut queue = vec![lib_root.clone()];
        let mut parsed_map: HashMap<&str, &Vec<TokenTree>> = HashMap::new();
        for (relative, tokens) in &parsed {
            parsed_map.insert(relative.as_str(), tokens);
        }
        while let Some(relative) = queue.pop() {
            let Some(tokens) = parsed_map.get(relative.as_str()) else {
                continue;
            };
            let current_prefix = prefixes.get(&relative).cloned().unwrap_or_default();
            let module_dir = module_dirs
                .get(&relative)
                .cloned()
                .unwrap_or_else(|| active_module_dir(&relative, &lib_root));
            let mut declarations = Vec::new();
            collect_out_of_line_modules(tokens, "", "", &mut declarations);
            for declaration in declarations {
                let full_prefix =
                    qualify_module_path(&current_prefix, &qualify_module_path(&declaration.prefix, &declaration.name));
                let inline_dir = if declaration.dir_suffix.is_empty() {
                    module_dir.clone()
                } else {
                    super::paths::normalize_components(Path::new(&format!("{module_dir}/{}", declaration.dir_suffix)))
                        .unwrap_or_else(|| module_dir.clone())
                };
                let has_unconditional_path = declaration.paths.iter().any(|(_, conditional)| !*conditional);
                let conditional_paths = !declaration.paths.is_empty() && !has_unconditional_path;
                let explicit_paths: Vec<String> = declaration
                    .paths
                    .into_iter()
                    .filter(|(_, conditional)| !has_unconditional_path || !*conditional)
                    .map(|(path, _)| path)
                    .collect();
                let mut candidates: Vec<(String, bool)> = Vec::new();
                let base_order = if declaration.dir_suffix.is_empty() {
                    [parent_dir(&relative), module_dir.as_str(), inline_dir.as_str()]
                } else {
                    [inline_dir.as_str(), module_dir.as_str(), parent_dir(&relative)]
                };
                for path in explicit_paths {
                    for base in base_order {
                        let joined = if base.is_empty() {
                            path.clone()
                        } else {
                            format!("{base}/{path}")
                        };
                        if let Some(normalized) = super::paths::normalize_components(Path::new(&joined)) {
                            candidates.push((normalized, true));
                        }
                    }
                }
                if !has_unconditional_path {
                    candidates.extend(
                        super::module_scope::module_file_candidates(&inline_dir, &declaration.name)
                            .into_iter()
                            .map(|candidate| (candidate, false)),
                    );
                }
                let mut selected: Vec<(String, bool)> = Vec::new();
                for (candidate, path_mounted) in candidates {
                    if !active_map.contains_key(&candidate)
                        || prefixes.contains_key(&candidate)
                        || selected.iter().any(|(chosen, _)| chosen == &candidate)
                    {
                        continue;
                    }
                    selected.push((candidate, path_mounted));
                    if !conditional_paths {
                        break;
                    }
                }
                for (candidate, path_mounted) in selected {
                    let child_dir = if path_mounted {
                        parent_dir(&candidate).to_string()
                    } else {
                        active_module_dir(&candidate, &lib_root)
                    };
                    module_dirs.insert(candidate.clone(), child_dir);
                    prefixes.insert(candidate.clone(), full_prefix.clone());
                    queue.push(candidate);
                }
            }
        }
        let dependency_roots: HashMap<String, String> = package
            .dependency_roots
            .iter()
            .map(|(root, dependency)| (root.clone(), normalize_ident(dependency)))
            .collect();
        let mut aliases = HashMap::new();
        let mut glob_dependencies = HashSet::new();
        let mut entries = Vec::new();
        for (relative, tokens) in &parsed {
            collect_package_aliases(tokens, &dependency_roots, &mut aliases, &mut glob_dependencies);
            let module_prefix = prefixes.get(relative).cloned().unwrap_or_default();
            entries.extend(collect_reexport_entries(tokens, &module_prefix));
        }
        prepared.insert(
            package.crate_rel.clone(),
            PackageReexports {
                entries,
                aliases,
                glob_dependencies,
                dependency_roots,
            },
        );
    }
    let max_rounds = packages.len().saturating_add(4).max(4);
    for _ in 0..max_rounds {
        let mut changed = false;
        let snapshot: HashMap<String, HashSet<String>> = risks.dangerous.clone();
        for package in packages {
            let package_key = normalize_ident(&package.name);
            let Some(prepared) = prepared.get(&package.crate_rel) else {
                continue;
            };
            let mut exported: HashSet<String> = risks.dangerous.get(&package_key).cloned().unwrap_or_default();
            let before = exported.len();
            let own_snapshot = exported.clone();
            for entry in &prepared.entries {
                resolve_entry(
                    entry,
                    &own_snapshot,
                    &snapshot,
                    &prepared.dependency_roots,
                    &prepared.aliases,
                    &prepared.glob_dependencies,
                    &mut exported,
                );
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
