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

//! File/module scope plumbing for the DTO include scanner.
//!
//! Responsible for: mapping Rust source files and module declarations to candidate on-disk
//! module files, locating out-of-line `#[macro_use]` macro names, seeding macro_export shadows,
//! caching per-file tokenization and module alias environments, and carrying the per-file scan
//! environment. NOT responsible for: scanning includes, resolving aliases, or evaluating cfg gates.
//! Upstream: tracked source paths and token streams. Downstream: `build_includes.rs`,
//! `excluded_audit.rs`, and `macro_exports.rs`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;

use proc_macro2::{Delimiter, TokenTree};

use super::build_includes::{IncludeOwners, collect_file_includes_tokens};
use super::cfg_polarity::GateState;
use super::cfg_scan::{ident_is, ident_name};
use super::include_aliases::{
    GateMode as IncludeGateMode, ROOT_ALIAS_PREFIX, collect_macro_use_export_names, is_include_macro_alias, merge_alias_maps,
    preceding_attribute_gate, shadow_local_macro,
};
use super::macro_expand::{MacroDef, parse_macro_rules_definition};
use super::package_scan::PackageInfo;
use super::path_targets::canonical_or_lexical;
use super::paths::{ALLOWED_MOUNTS, crate_dir_for, is_under};
use super::rust_source::tokenize;

fn excluded_unit_key(path: &str) -> String {
    if let Some(name) = path.strip_suffix(".rs").filter(|name| !name.contains('/')) {
        return name.to_string();
    }
    if let Some(name) = path.strip_suffix("/main.rs").filter(|name| !name.contains('/')) {
        return name.to_string();
    }
    path.split('/').next().unwrap_or(path).to_string()
}

pub(super) fn macro_export_scope(relative: &str) -> Option<String> {
    if let Some(crate_rel) = crate_dir_for(relative) {
        let rest = relative.strip_prefix(&crate_rel)?.strip_prefix('/')?;
        for folder in ["tests", "benches", "examples"] {
            if let Some(after) = rest.strip_prefix(folder).and_then(|rest| rest.strip_prefix('/')) {
                return Some(format!("{crate_rel}::{folder}::{}", excluded_unit_key(after)));
            }
        }
        if let Some(after) = rest.strip_prefix("src/bin/") {
            return Some(format!("{crate_rel}::bin::{}", excluded_unit_key(after)));
        }
        if rest == "src/main.rs" {
            return Some(format!("{crate_rel}::bin::main"));
        }
        if rest == "build.rs" {
            return Some(format!("{crate_rel}::build"));
        }
        return Some(format!("{crate_rel}::lib"));
    }
    for (mount, target) in ALLOWED_MOUNTS {
        if is_under(relative, target) {
            return mount.rsplit_once('/').map(|(crate_rel, _)| format!("{crate_rel}::lib"));
        }
    }
    None
}

#[derive(Clone)]
pub(super) struct ModuleEdge {
    pub(super) parent: String,
    pub(super) module_name: String,
    pub(super) module_path: String,
    pub(super) path_mounted: bool,
    pub(super) candidates: Vec<String>,
    pub(super) aliases: HashMap<String, String>,
    pub(super) macro_defs: HashMap<String, MacroDef>,
    pub(super) include: bool,
}

pub(super) fn file_module_dir(source_rel: &str) -> String {
    let Some((parent, file)) = source_rel.rsplit_once('/') else {
        return String::new();
    };
    let stem = file.strip_suffix(".rs").unwrap_or(file);
    if matches!(stem, "lib" | "main" | "mod")
        || file == "build.rs"
        || parent.ends_with("/tests")
        || parent.ends_with("/benches")
        || parent.ends_with("/examples")
        || parent.ends_with("/src/bin")
    {
        parent.to_string()
    } else {
        format!("{parent}/{stem}")
    }
}

pub(super) fn module_file_candidates(module_dir: &str, name: &str) -> Vec<String> {
    if module_dir.is_empty() {
        vec![format!("{name}.rs"), format!("{name}/mod.rs")]
    } else {
        vec![format!("{module_dir}/{name}.rs"), format!("{module_dir}/{name}/mod.rs")]
    }
}

pub(super) fn macro_use_names_for_module(
    module_dir: &str,
    name: &str,
    file_macro_names: Option<&HashMap<String, Vec<String>>>,
) -> Option<Vec<String>> {
    let file_macro_names = file_macro_names?;
    module_file_candidates(module_dir, name)
        .into_iter()
        .find_map(|candidate| file_macro_names.get(&candidate).cloned())
}

pub(super) fn export_aliases_for(exports: Option<&HashSet<String>>) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    if let Some(exports) = exports {
        for name in exports {
            shadow_local_macro(&mut aliases, name);
        }
    }
    aliases
}

#[cfg(test)]
pub(super) use super::macro_exports::aggregate_macro_exports_for_polarity;
#[cfg(test)]
pub(super) use super::macro_exports::aggregate_macro_exports_with_features;
pub(super) use super::macro_exports::{aggregate_macro_exports, reachable_module_files_indexed};
#[cfg(test)]
pub(super) use super::macro_exports::{reachable_module_files, root_shadow_exports};

type SourceTokenCache = RefCell<HashMap<String, Result<Rc<Vec<TokenTree>>, String>>>;

/// Shared source lookup with lazy, per-file token caching for module/include analyses.
pub(super) struct SourceIndex<'a> {
    sources: HashMap<&'a str, &'a str>,
    tokens: SourceTokenCache,
}

impl<'a> SourceIndex<'a> {
    pub(super) fn from_pairs(files: &'a [(String, String)]) -> Self {
        let mut sources = HashMap::with_capacity(files.len());
        for (relative, source) in files {
            sources.insert(relative.as_str(), source.as_str());
        }
        Self {
            sources,
            tokens: RefCell::new(HashMap::new()),
        }
    }

    pub(super) fn from_map(sources: &'a HashMap<String, String>) -> Self {
        let mut index = HashMap::with_capacity(sources.len());
        for (relative, source) in sources {
            index.insert(relative.as_str(), source.as_str());
        }
        Self {
            sources: index,
            tokens: RefCell::new(HashMap::new()),
        }
    }

    pub(super) fn contains(&self, relative: &str) -> bool {
        self.sources.contains_key(relative)
    }

    pub(super) fn source(&self, relative: &str) -> Option<&'a str> {
        self.sources.get(relative).copied()
    }

    pub(super) fn tokens(&self, relative: &str) -> Option<Rc<Vec<TokenTree>>> {
        self.tokenize_checked(relative).ok()
    }

    pub(super) fn tokenize_checked(&self, relative: &str) -> Result<Rc<Vec<TokenTree>>, String> {
        if let Some(cached) = self.tokens.borrow().get(relative) {
            return cached.clone();
        }
        let source = match self.source(relative) {
            Some(source) => source,
            None => return Err("source is not indexed".to_string()),
        };
        let parsed = tokenize(source).map(Rc::new);
        self.tokens.borrow_mut().insert(relative.to_string(), parsed.clone());
        parsed
    }

    pub(super) fn tokenize_for_source(&self, relative: &str, source: &str) -> Result<Rc<Vec<TokenTree>>, String> {
        if let Some(cached) = self.tokens.borrow().get(relative) {
            return cached.clone();
        }
        let parsed = tokenize(source).map(Rc::new);
        self.tokens.borrow_mut().insert(relative.to_string(), parsed.clone());
        parsed
    }
}

pub(super) struct ScanEnv<'a> {
    pub(super) mode: IncludeGateMode<'a>,
    pub(super) _sources: Option<&'a HashMap<String, String>>,
    pub(super) file_macro_names: Option<&'a HashMap<String, Vec<String>>>,
    pub(super) file_macro_defs: Option<&'a HashMap<String, HashMap<String, MacroDef>>>,
    pub(super) root: Option<&'a Path>,
}

pub(super) fn join_module_dir(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{base}/{name}")
    }
}

pub(super) fn item_out_of_line_mod_name(item: &[TokenTree]) -> Option<String> {
    let mut index = 0usize;
    if matches!(item.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub")) {
        index += 1;
        if matches!(item.get(index), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
            index += 1;
        }
    }
    if !matches!(item.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "mod")) {
        return None;
    }
    index += 1;
    let TokenTree::Ident(name) = item.get(index)? else {
        return None;
    };
    index += 1;
    matches!(item.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ';').then(|| ident_name(name))
}

pub(super) fn collect_top_level_macro_defs(
    tokens: &[TokenTree],
    mode: IncludeGateMode<'_>,
    defs: &mut HashMap<String, MacroDef>,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let Some((name, def)) = parse_macro_rules_definition(tokens, index)
            && preceding_attribute_gate(tokens, index, mode) != GateState::Dead
        {
            defs.insert(name, def);
            index += 4;
            continue;
        }
        index += 1;
    }
}

pub(super) fn is_crate_root_file(relative: &str) -> bool {
    let Some((parent, file)) = relative.rsplit_once('/') else {
        return matches!(relative, "lib.rs" | "main.rs" | "build.rs");
    };
    matches!(file, "lib.rs" | "main.rs" | "build.rs")
        || parent.ends_with("/tests")
        || parent.ends_with("/benches")
        || parent.ends_with("/examples")
        || parent.ends_with("/src/bin")
}

pub(super) fn source_contains_word(source: &str, word: &str) -> bool {
    let bytes = source.as_bytes();
    let word = word.as_bytes();
    if bytes.len() < word.len() {
        return false;
    }
    for index in 0..=bytes.len() - word.len() {
        if &bytes[index..index + word.len()] != word {
            continue;
        }
        let before_ok = index == 0 || !(bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_');
        let after = index + word.len();
        let after_ok = after == bytes.len() || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

#[derive(Default)]
pub(super) struct AliasEnvironments {
    pub(super) inherited: HashMap<String, HashMap<String, String>>,
    pub(super) top_aliases: HashMap<String, HashMap<String, String>>,
}

pub(super) fn module_alias_environments(files: &[(String, String)]) -> HashMap<String, HashMap<String, String>> {
    module_alias_analysis(files, None, None, None).inherited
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

pub(super) fn module_alias_analysis(
    files: &[(String, String)],
    provided_names: Option<&HashMap<String, Vec<String>>>,
    provided_defs: Option<&HashMap<String, HashMap<String, MacroDef>>>,
    initial_envs: Option<&HashMap<String, HashMap<String, String>>>,
) -> AliasEnvironments {
    let index = SourceIndex::from_pairs(files);
    let relatives: Vec<String> = files.iter().map(|(relative, _)| relative.clone()).collect();
    module_alias_analysis_indexed(&index, &relatives, provided_names, provided_defs, initial_envs)
}

pub(super) fn module_alias_analysis_indexed(
    index: &SourceIndex<'_>,
    relatives: &[String],
    provided_names: Option<&HashMap<String, Vec<String>>>,
    provided_defs: Option<&HashMap<String, HashMap<String, MacroDef>>>,
    initial_envs: Option<&HashMap<String, HashMap<String, String>>>,
) -> AliasEnvironments {
    let computed_names;
    let file_macro_names = match provided_names {
        Some(names) => names,
        None => {
            let mut names = HashMap::new();
            for relative in relatives {
                let Some(source) = index.source(relative) else {
                    continue;
                };
                if !source_contains_word(source, "macro_rules") {
                    names.insert(relative.clone(), Vec::new());
                    continue;
                }
                if let Some(tokens) = index.tokens(relative) {
                    names.insert(relative.clone(), collect_macro_use_export_names(&tokens, IncludeGateMode::ProbeWidened));
                }
            }
            computed_names = names;
            &computed_names
        }
    };
    let computed_defs;
    let file_macro_defs = match provided_defs {
        Some(defs) => defs,
        None => {
            let mut defs = HashMap::new();
            for relative in relatives {
                let Some(source) = index.source(relative) else {
                    continue;
                };
                if !source_contains_word(source, "macro_rules") {
                    continue;
                }
                if let Some(tokens) = index.tokens(relative) {
                    let mut file_defs = HashMap::new();
                    collect_top_level_macro_defs(&tokens, IncludeGateMode::ProbeWidened, &mut file_defs);
                    if !file_defs.is_empty() {
                        defs.insert(relative.clone(), file_defs);
                    }
                }
            }
            computed_defs = defs;
            &computed_defs
        }
    };
    let mut envs: HashMap<String, HashMap<String, String>> =
        relatives.iter().map(|relative| (relative.clone(), HashMap::new())).collect();
    if let Some(initial) = initial_envs {
        for (relative, env) in initial {
            if let Some(target) = envs.get_mut(relative) {
                merge_alias_maps(target, env);
            }
        }
    }
    let mut top_aliases: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut contexts: HashMap<String, HashSet<String>> = relatives
        .iter()
        .map(|relative| (relative.clone(), HashSet::from([file_module_dir(relative)])))
        .collect();
    let mut dirty: HashSet<String> = relatives.iter().cloned().collect();
    let mut all_edges: Vec<ModuleEdge> = Vec::new();
    let max_iterations = relatives.len().saturating_mul(8).clamp(8, 512);
    for _ in 0..max_iterations {
        if dirty.is_empty() {
            break;
        }
        let dirty_snapshot = dirty.clone();
        let mut fresh_edges: Vec<ModuleEdge> = Vec::new();
        for relative in relatives {
            if !dirty_snapshot.contains(relative) {
                continue;
            }
            let Some(tokens) = index.tokens(relative) else {
                continue;
            };
            let initial_aliases = envs.get(relative).cloned().unwrap_or_default();
            let mut file_edges = Vec::new();
            let mut module_dirs: Vec<String> = contexts.get(relative).cloned().unwrap_or_default().into_iter().collect();
            module_dirs.sort();
            for module_dir in module_dirs {
                let mut edges_for_dir = Vec::new();
                if let Ok(includes) = collect_file_includes_tokens(
                    &tokens,
                    relative,
                    Some(&module_dir),
                    false,
                    IncludeGateMode::ProbeWidened,
                    None,
                    Some(file_macro_names),
                    Some(file_macro_defs),
                    initial_aliases.clone(),
                    HashMap::new(),
                    None,
                    &mut edges_for_dir,
                ) {
                    let target = top_aliases.entry(relative.clone()).or_default();
                    merge_alias_maps(target, &includes.top_aliases);
                }
                file_edges.extend(edges_for_dir);
            }
            fresh_edges.extend(file_edges);
        }
        all_edges.retain(|edge| !dirty_snapshot.contains(&edge.parent));
        all_edges.extend(fresh_edges);
        let mut next_dirty = HashSet::new();
        for edge in &all_edges {
            if edge.include {
                for candidate in &edge.candidates {
                    if let Some(inherited) = envs.get_mut(candidate)
                        && merge_alias_maps(inherited, &edge.aliases)
                    {
                        next_dirty.insert(candidate.clone());
                    }
                    if let Some(child_top) = top_aliases.get(candidate).cloned() {
                        let mut exports = HashMap::new();
                        for (name, value) in child_top {
                            if name.starts_with("super::") || name.starts_with("self::") || name.starts_with("crate::") {
                                continue;
                            }
                            if is_include_macro_alias(&value) || value.starts_with(ROOT_ALIAS_PREFIX) {
                                exports.insert(name, value);
                            }
                        }
                        if !exports.is_empty()
                            && let Some(inherited) = envs.get_mut(&edge.parent)
                            && merge_alias_maps(inherited, &exports)
                        {
                            next_dirty.insert(edge.parent.clone());
                        }
                    }
                }
                continue;
            }
            for candidate in &edge.candidates {
                if let Some(dirs) = contexts.get_mut(candidate) {
                    let role_dir = if edge.path_mounted {
                        candidate.rsplit_once('/').map_or("", |(parent, _)| parent).to_string()
                    } else {
                        module_role_dir(candidate)
                    };
                    if dirs.insert(role_dir) {
                        next_dirty.insert(candidate.clone());
                    }
                }
                if !envs.contains_key(candidate) {
                    continue;
                }
                if let Some(inherited) = envs.get_mut(candidate)
                    && merge_alias_maps(inherited, &edge.aliases)
                {
                    next_dirty.insert(candidate.clone());
                }
                if let Some(child_top) = top_aliases.get(candidate).cloned() {
                    let mut exports = HashMap::new();
                    for (name, value) in child_top {
                        if name.starts_with("super::") || name.starts_with("self::") || name.starts_with("crate::") {
                            continue;
                        }
                        if is_include_macro_alias(&value) || value.starts_with(ROOT_ALIAS_PREFIX) {
                            exports.insert(format!("{}::{name}", edge.module_path), value.clone());
                            if !edge.module_path.is_empty() {
                                exports.insert(format!("crate::{}::{name}", edge.module_path), value);
                            }
                        }
                    }
                    if !exports.is_empty()
                        && let Some(inherited) = envs.get_mut(&edge.parent)
                        && merge_alias_maps(inherited, &exports)
                    {
                        next_dirty.insert(edge.parent.clone());
                    }
                }
            }
        }
        dirty = next_dirty;
    }
    AliasEnvironments {
        inherited: envs,
        top_aliases,
    }
}

pub(super) fn collect_inline_module_macro_defs(
    tokens: &[TokenTree],
    mode: IncludeGateMode<'_>,
    prefix: &str,
    defs: &mut HashMap<String, MacroDef>,
) {
    let mut index = 0usize;
    while index + 2 < tokens.len() {
        let (Some(TokenTree::Ident(keyword)), Some(TokenTree::Ident(name)), Some(TokenTree::Group(group))) =
            (tokens.get(index), tokens.get(index + 1), tokens.get(index + 2))
        else {
            index += 1;
            continue;
        };
        if !ident_is(keyword, "mod") || group.delimiter() != Delimiter::Brace {
            index += 1;
            continue;
        }
        if preceding_attribute_gate(tokens, index, mode) == GateState::Dead {
            index += 3;
            continue;
        }
        let module_name = ident_name(name);
        let qualified = if prefix.is_empty() {
            module_name.clone()
        } else {
            format!("{prefix}::{module_name}")
        };
        let body: Vec<TokenTree> = group.stream().into_iter().collect();
        let mut body_index = 0usize;
        while body_index < body.len() {
            if let Some((name, def)) = parse_macro_rules_definition(&body, body_index) {
                defs.insert(format!("{qualified}::{name}"), def);
                body_index += 4;
                continue;
            }
            body_index += 1;
        }
        collect_inline_module_macro_defs(&body, mode, &qualified, defs);
        index += 3;
    }
}

pub(super) fn merge_generated_owner(
    generated_owners: &mut HashMap<String, HashMap<String, bool>>,
    queue: &mut Vec<String>,
    generated: &str,
    owner: &str,
    normal: bool,
) {
    let owners = generated_owners.entry(generated.to_string()).or_default();
    let changed = match owners.get_mut(owner) {
        Some(existing) => {
            let was_normal = *existing;
            *existing |= normal;
            !was_normal && *existing
        }
        None => {
            owners.insert(owner.to_string(), normal);
            true
        }
    };
    if changed && !queue.iter().any(|queued| queued == generated) {
        queue.push(generated.to_string());
    }
}

pub(super) fn record_owner(
    map: &mut HashMap<String, IncludeOwners>,
    root: &Path,
    root_canon: &Path,
    target: &str,
    owner: &str,
    normal: bool,
) {
    let canonical = canonical_or_lexical(root, root_canon, target);
    for key in [target, canonical.as_str()] {
        map.entry(key.to_string()).or_default().merge(owner, normal);
    }
}

pub(super) fn normalize_package(name: &str) -> String {
    name.replace('-', "_")
}

pub(super) fn is_support_source(relative: &str) -> bool {
    is_under(relative, "fuzz/support")
}

pub(super) fn scope_exports_map(
    packages: &[PackageInfo],
    package_exports: &HashMap<String, HashMap<String, String>>,
    package_idents: &HashMap<String, Vec<String>>,
) -> HashMap<String, HashMap<String, String>> {
    let mut scopes = HashMap::new();
    for package in packages {
        let mut exports = HashMap::new();
        let own = normalize_package(&package.name);
        if let Some(names) = package_idents.get(&own) {
            for ident in names {
                if let Some(entries) = package_exports.get(&own) {
                    for (name, value) in entries {
                        exports.insert(format!("{ident}::{name}"), value.clone());
                    }
                }
            }
        }
        for (root, dependency) in &package.dependency_roots {
            let dependency = normalize_package(dependency);
            if let Some(entries) = package_exports.get(&dependency) {
                for (name, value) in entries {
                    exports.entry(format!("{root}::{name}")).or_insert_with(|| value.clone());
                }
            }
        }
        scopes.insert(package.crate_rel.clone(), exports);
    }
    scopes
}

pub(super) fn collect_extern_alias_exports(
    tokens: &[proc_macro2::TokenTree],
    crate_exports_by_ident: &HashMap<String, HashMap<String, String>>,
    inherited: &mut HashMap<String, String>,
) {
    let mut index = 0usize;
    while index + 2 < tokens.len() {
        if matches!(&tokens[index], proc_macro2::TokenTree::Ident(ident) if ident == "extern")
            && matches!(&tokens[index + 1], proc_macro2::TokenTree::Ident(ident) if ident == "crate")
            && let proc_macro2::TokenTree::Ident(root) = &tokens[index + 2]
        {
            let root = super::cfg_scan::ident_name(root);
            let alias = if matches!(tokens.get(index + 3), Some(proc_macro2::TokenTree::Ident(ident)) if ident == "as")
                && let Some(proc_macro2::TokenTree::Ident(alias)) = tokens.get(index + 4)
            {
                super::cfg_scan::ident_name(alias)
            } else {
                root.clone()
            };
            if let Some(exports) = crate_exports_by_ident.get(&normalize_package(&root)) {
                for (name, value) in exports {
                    inherited.insert(format!("{alias}::{name}"), value.clone());
                }
            }
        }
        if let proc_macro2::TokenTree::Group(group) = &tokens[index] {
            collect_extern_alias_exports(&group.stream().into_iter().collect::<Vec<_>>(), crate_exports_by_ident, inherited);
        }
        index += 1;
    }
}
