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
//! and carrying the per-file scan environment. NOT responsible for: scanning includes, resolving
//! aliases, or evaluating cfg gates. Upstream: tracked source paths and token streams. Downstream:
//! `build_includes.rs`.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use proc_macro2::{Delimiter, TokenTree};

use super::build_includes::{IncludeOwners, collect_file_includes_scan};
use super::cfg_polarity::GateState;
use super::cfg_scan::{ident_is, ident_name};
use super::include_aliases::{
    GateMode as IncludeGateMode, ROOT_ALIAS_PREFIX, collect_macro_use_export_names, is_include_macro_alias, merge_alias_maps,
    preceding_attribute_gate, shadow_local_macro,
};
use super::macro_expand::{MacroDef, parse_macro_rules_definition};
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

fn collect_module_candidates(tokens: &[TokenTree], module_dir: &str, out: &mut Vec<String>, depth: usize) {
    if depth > 32 {
        return;
    }
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "mod")
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
        {
            let module_name = ident_name(name);
            match tokens.get(index + 2) {
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => {
                    let child_dir = join_module_dir(module_dir, &module_name);
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    collect_module_candidates(&body, &child_dir, out, depth + 1);
                    index += 3;
                    continue;
                }
                Some(TokenTree::Punct(punct)) if punct.as_char() == ';' => {
                    out.extend(module_file_candidates(module_dir, &module_name));
                    index += 3;
                    continue;
                }
                _ => {}
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_module_candidates(&body, module_dir, out, depth + 1);
        }
        index += 1;
    }
}

pub(super) fn aggregate_macro_exports(
    files: &[(String, String)],
    raw_exports: &HashMap<String, HashSet<String>>,
) -> HashMap<String, HashSet<String>> {
    let mut scope_exports: HashMap<String, HashSet<String>> = HashMap::new();
    for (relative, _) in files {
        if let Some(scope) = macro_export_scope(relative)
            && let Some(exports) = raw_exports.get(relative)
        {
            scope_exports.entry(scope).or_default().extend(exports.iter().cloned());
        }
    }
    let mut per_file: HashMap<String, HashSet<String>> = HashMap::new();
    for (relative, _) in files {
        let mut exports = macro_export_scope(relative)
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
    for (_, group_files) in groups {
        if !group_files
            .iter()
            .any(|file| raw_exports.get(file).is_some_and(|exports| !exports.is_empty()))
        {
            continue;
        }
        let file_set: HashSet<&str> = group_files.iter().map(String::as_str).collect();
        let mut adjacency: HashMap<String, Vec<String>> = HashMap::new();
        for (relative, source) in files {
            if !file_set.contains(relative.as_str()) || !source.contains("mod") {
                continue;
            }
            let Ok(tokens) = tokenize(source) else {
                continue;
            };
            let mut candidates = Vec::new();
            collect_module_candidates(&tokens, &file_module_dir(relative), &mut candidates, 0);
            for candidate in candidates {
                if file_set.contains(candidate.as_str()) {
                    adjacency.entry(relative.clone()).or_default().push(candidate);
                }
            }
        }
        for root in group_files.iter().filter(|file| excluded_root_file(file)) {
            let mut reachable = HashSet::new();
            let mut stack = vec![root.clone()];
            while let Some(current) = stack.pop() {
                if !reachable.insert(current.clone()) {
                    continue;
                }
                if let Some(next) = adjacency.get(&current) {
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

pub(super) fn module_alias_analysis(
    files: &[(String, String)],
    provided_names: Option<&HashMap<String, Vec<String>>>,
    provided_defs: Option<&HashMap<String, HashMap<String, MacroDef>>>,
    initial_envs: Option<&HashMap<String, HashMap<String, String>>>,
) -> AliasEnvironments {
    let sources_map: HashMap<String, String> = files.iter().cloned().collect();
    let computed_names;
    let file_macro_names = match provided_names {
        Some(names) => names,
        None => {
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
            computed_names = names;
            &computed_names
        }
    };
    let computed_defs;
    let file_macro_defs = match provided_defs {
        Some(defs) => defs,
        None => {
            let mut defs = HashMap::new();
            for (relative, source) in files {
                if !source_contains_word(source, "macro_rules") {
                    continue;
                }
                if let Ok(tokens) = tokenize(source) {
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
        files.iter().map(|(relative, _)| (relative.clone(), HashMap::new())).collect();
    if let Some(initial) = initial_envs {
        for (relative, env) in initial {
            if let Some(target) = envs.get_mut(relative) {
                merge_alias_maps(target, env);
            }
        }
    }
    let mut top_aliases: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut dirty: HashSet<String> = files.iter().map(|(relative, _)| relative.clone()).collect();
    let mut all_edges: Vec<ModuleEdge> = Vec::new();
    let max_iterations = files.len().saturating_mul(4).max(4);
    for _ in 0..max_iterations {
        if dirty.is_empty() {
            break;
        }
        let dirty_snapshot = dirty.clone();
        let mut fresh_edges: Vec<ModuleEdge> = Vec::new();
        for (relative, source) in files {
            if !dirty_snapshot.contains(relative) {
                continue;
            }
            let initial_aliases = envs.get(relative).cloned().unwrap_or_default();
            let mut file_edges = Vec::new();
            if let Ok(includes) = collect_file_includes_scan(
                source,
                relative,
                false,
                IncludeGateMode::ProbeWidened,
                Some(&sources_map),
                Some(file_macro_names),
                Some(file_macro_defs),
                initial_aliases,
                HashMap::new(),
                None,
                &mut file_edges,
            ) {
                top_aliases.insert(relative.clone(), includes.top_aliases);
            }
            fresh_edges.extend(file_edges);
        }
        all_edges.retain(|edge| !dirty_snapshot.contains(&edge.parent));
        all_edges.extend(fresh_edges);
        let edges = all_edges.clone();
        let mut next_dirty = HashSet::new();
        for edge in edges {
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
                            exports.insert(format!("{}::{name}", edge.module_name), value);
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
