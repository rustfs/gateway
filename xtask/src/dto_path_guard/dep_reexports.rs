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

//! Transitive `pub use` re-export resolution for dependency macro facts.
//!
//! Responsible for: walking a dependency crate's inline and out-of-line module tree under a
//! feature/target-cfg world, resolving `pub use` entries and globs (including `std`/`core` macro
//! re-exports, `self`/`crate`/`super`, aliases, and nested modules) to fixed point, and emitting
//! qualified and leaf macro/builtin export keys. NOT responsible for: collecting `#[macro_export]`
//! definitions, consumer rewriting, or probe cfg worlds. Upstream: dependency source files.
//! Downstream: `probe_deps.rs`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_scan::{attribute_start, ident_name};
use super::module_scope::{file_module_dir, join_module_dir, module_file_candidates};
use super::path_targets::item_end;
use super::probe_gates::{CfgWorld, item_attributes};
use super::token_util::{macro_rules_body_at, parse_use_entries_loose_self, use_clause_at};

const STD_MACROS: [&str; 16] = [
    "include",
    "include_str",
    "include_bytes",
    "concat",
    "env",
    "option_env",
    "stringify",
    "format_args",
    "cfg",
    "compile_error",
    "line",
    "column",
    "file",
    "module_path",
    "panic",
    "assert",
];

#[derive(Default)]
pub(super) struct ReexportFacts {
    pub(super) builtin_reexports: BTreeMap<String, String>,
    pub(super) exported_names: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    StdMacro(String),
    MacroExport(String),
    Path(Vec<String>),
}

#[derive(Default)]
struct ModuleData {
    bindings: HashMap<String, Target>,
    globs: Vec<Vec<String>>,
}

#[derive(Default)]
struct ModuleTree {
    modules: HashMap<Vec<String>, ModuleData>,
}

fn std_macro_kind(path: &[String]) -> Option<String> {
    let root = path.first()?;
    if !matches!(root.as_str(), "std" | "core") {
        return None;
    }
    let name = path.last()?;
    if !STD_MACROS.contains(&name.as_str()) {
        return None;
    }
    if path.len() == 2 {
        return Some(name.clone());
    }
    if path.len() == 4 && path[1] == "prelude" && path[2].starts_with("rust_") {
        return Some(name.clone());
    }
    if path.len() == 4 && path[1] == "prelude" && path[2] == "v1" {
        return Some(name.clone());
    }
    None
}

fn std_glob_macros(path: &[String]) -> Option<Vec<String>> {
    let root = path.first()?;
    if !matches!(root.as_str(), "std" | "core") {
        return None;
    }
    match path {
        [_, prelude] if prelude == "prelude" => Some(STD_MACROS.iter().map(|name| (*name).to_string()).collect()),
        [_, prelude, edition] if prelude == "prelude" && (edition == "v1" || edition.starts_with("rust_")) => {
            Some(STD_MACROS.iter().map(|name| (*name).to_string()).collect())
        }
        _ => None,
    }
}

fn attributes_before(tokens: &[TokenTree], index: usize) -> Vec<Vec<TokenTree>> {
    let mut attributes = Vec::new();
    let mut cursor = index;
    while let Some((group_index, inner, _)) = attribute_start(tokens, cursor) {
        if inner {
            break;
        }
        if let Some(TokenTree::Group(group)) = tokens.get(group_index)
            && group.delimiter() == Delimiter::Bracket
        {
            attributes.push(group.stream().into_iter().collect());
        }
        cursor = group_index + 1;
    }
    attributes
}

fn leading_index(tokens: &[TokenTree]) -> usize {
    let mut cursor = 0usize;
    while let Some((group_index, inner, _)) = attribute_start(tokens, cursor) {
        if !inner {
            break;
        }
        cursor = group_index + 1;
    }
    cursor
}

type ParsedUse = (Vec<(Vec<String>, String)>, Vec<Vec<String>>, usize);

fn parse_use_entries(tokens: &[TokenTree], index: usize) -> Option<ParsedUse> {
    let (clause, next_index) = use_clause_at(tokens, index)?;
    let mut entries = Vec::new();
    let mut globs = Vec::new();
    let mut cursor = 0usize;
    parse_use_entries_loose_self(&clause, &mut cursor, &[], &mut entries, &mut globs);
    Some((entries, globs, next_index))
}

#[allow(clippy::too_many_arguments)] // Module traversal threads source, cfg world, and tree explicitly.
fn collect_module_tree(
    files: &HashMap<String, String>,
    tokens: &[TokenTree],
    module_path: &[String],
    source_rel: &str,
    module_dir: &str,
    world: &CfgWorld<'_>,
    tree: &mut ModuleTree,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    tree.modules.entry(module_path.to_vec()).or_default();
    let mut index = leading_index(tokens);
    while index < tokens.len() {
        let attributes = attributes_before(tokens, index);
        let gate = item_attributes(&attributes, world);
        let mut item_start = index + attributes_span(tokens, index);
        if matches!(tokens.get(item_start), Some(TokenTree::Ident(ident)) if ident_name(ident) == "pub") {
            item_start += 1;
            if matches!(tokens.get(item_start), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
                item_start += 1;
            }
        }
        if matches!(tokens.get(item_start), Some(TokenTree::Ident(ident)) if ident_name(ident) == "use") {
            if gate.active
                && let Some((entries, globs, next_index)) = parse_use_entries(tokens, item_start)
            {
                {
                    let module = tree.modules.entry(module_path.to_vec()).or_default();
                    for (path, binding) in entries {
                        if let Some(kind) = std_macro_kind(&path) {
                            module.bindings.insert(binding, Target::StdMacro(kind));
                        } else if !path.is_empty() {
                            module.bindings.insert(binding, Target::Path(path));
                        }
                    }
                    for glob in globs {
                        if let Some(names) = std_glob_macros(&glob) {
                            for name in names {
                                module.bindings.entry(name.clone()).or_insert(Target::StdMacro(name));
                            }
                        } else {
                            module.globs.push(glob);
                        }
                    }
                }
                index = next_index;
                continue;
            }
            index = item_start + 1;
            continue;
        }
        if matches!(tokens.get(item_start), Some(TokenTree::Ident(ident)) if ident_name(ident) == "mod")
            && let Some(TokenTree::Ident(name)) = tokens.get(item_start + 1)
        {
            let name = ident_name(name);
            let mut child_path = module_path.to_vec();
            child_path.push(name.clone());
            let path_attr = module_path_attribute(&attributes);
            if let Some(TokenTree::Group(group)) = tokens.get(item_start + 2)
                && group.delimiter() == Delimiter::Brace
            {
                let body: Vec<TokenTree> = group.stream().into_iter().collect();
                let child_dir = match &path_attr {
                    Some(path) => {
                        let base = if module_dir == file_module_dir(source_rel) {
                            super::token_util::parent_dir(source_rel)
                        } else {
                            module_dir
                        };
                        join_module_dir(base, path)
                    }
                    None => join_module_dir(module_dir, &name),
                };
                if gate.active {
                    collect_module_tree(files, &body, &child_path, source_rel, &child_dir, world, tree, depth + 1);
                }
                index = item_start + 3;
                continue;
            }
            if matches!(tokens.get(item_start + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ';') {
                if gate.active {
                    let candidates = match &path_attr {
                        Some(path) => vec![join_module_dir(module_dir, path)],
                        None => module_file_candidates(module_dir, &name),
                    };
                    if let Some(file_rel) = candidates.iter().find(|candidate| files.contains_key(*candidate))
                        && let Some(source) = files.get(file_rel)
                        && let Ok(file_tokens) = super::rust_source::tokenize(source)
                    {
                        let child_dir = join_module_dir(module_dir, &name);
                        collect_module_tree(files, &file_tokens, &child_path, file_rel, &child_dir, world, tree, depth + 1);
                    }
                }
                index = item_start + 3;
                continue;
            }
        }
        if macro_rules_body_at(tokens, item_start).is_some() {
            index = item_start + 4;
            continue;
        }
        let end = item_end(tokens, item_start.max(index)).max(item_start + 1);
        index = end.min(tokens.len());
    }
}

fn attributes_span(tokens: &[TokenTree], index: usize) -> usize {
    let mut cursor = index;
    while let Some((group_index, inner, _)) = attribute_start(tokens, cursor) {
        if inner {
            break;
        }
        cursor = group_index + 1;
    }
    cursor - index
}

fn module_path_attribute(attributes: &[Vec<TokenTree>]) -> Option<String> {
    for attribute in attributes {
        if matches!(attribute.first(), Some(TokenTree::Ident(ident)) if ident_name(ident) == "path")
            && matches!(attribute.get(1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
            && let Some(token) = attribute.get(2)
            && let Ok(value) = syn::parse2::<syn::LitStr>(proc_macro2::TokenStream::from(token.clone()))
        {
            return Some(value.value());
        }
    }
    None
}

fn resolve_module_path(current: &[String], path: &[String]) -> Option<(Vec<String>, String)> {
    let last = path.last()?.clone();
    let prefix = &path[..path.len().saturating_sub(1)];
    let mut module = if prefix.is_empty() {
        current.to_vec()
    } else {
        match prefix[0].as_str() {
            "crate" => prefix[1..].to_vec(),
            "self" => {
                let mut value = current.to_vec();
                value.extend(prefix[1..].iter().cloned());
                value
            }
            "super" => {
                let mut value = current.to_vec();
                let mut rest = prefix;
                while let Some(first) = rest.first()
                    && first == "super"
                {
                    value.pop()?;
                    rest = &rest[1..];
                }
                value.extend(rest.iter().cloned());
                value
            }
            _ => {
                let mut value = current.to_vec();
                value.extend(prefix.iter().cloned());
                value
            }
        }
    };
    if module.is_empty() && prefix.is_empty() {
        module = Vec::new();
    }
    Some((module, last))
}

fn resolve_glob_module(current: &[String], glob: &[String]) -> Option<Vec<String>> {
    let first = glob.first()?;
    match first.as_str() {
        "crate" => Some(glob[1..].to_vec()),
        "self" => {
            let mut value = current.to_vec();
            value.extend(glob[1..].iter().cloned());
            Some(value)
        }
        "super" => {
            let mut value = current.to_vec();
            let mut rest = glob;
            while let Some(head) = rest.first()
                && head == "super"
            {
                value.pop()?;
                rest = &rest[1..];
            }
            value.extend(rest.iter().cloned());
            Some(value)
        }
        _ => {
            let mut value = current.to_vec();
            value.extend(glob.iter().cloned());
            Some(value)
        }
    }
}

fn resolve_tree(tree: &mut ModuleTree, macro_exports: &HashSet<String>) {
    let module_paths: Vec<Vec<String>> = tree.modules.keys().cloned().collect();
    for _ in 0..64 {
        let mut changed = false;
        let snapshot: HashMap<Vec<String>, HashMap<String, Target>> = tree
            .modules
            .iter()
            .map(|(path, data)| (path.clone(), data.bindings.clone()))
            .collect();
        let globs_snapshot: HashMap<Vec<String>, Vec<Vec<String>>> = tree
            .modules
            .iter()
            .map(|(path, data)| (path.clone(), data.globs.clone()))
            .collect();
        for module_path in &module_paths {
            let mut resolved: HashMap<String, Target> = HashMap::new();
            let current = snapshot.get(module_path).cloned().unwrap_or_default();
            for (name, target) in &current {
                let value = resolve_target(&snapshot, module_path, name, target, macro_exports, 0);
                resolved.insert(name.clone(), value);
            }
            for glob in globs_snapshot.get(module_path).cloned().unwrap_or_default() {
                if let Some(target_module) = resolve_glob_module(module_path, &glob) {
                    if let Some(bindings) = snapshot.get(&target_module) {
                        for (name, target) in bindings {
                            let value = resolve_target(&snapshot, &target_module, name, target, macro_exports, 0);
                            resolved.entry(name.clone()).or_insert(value);
                        }
                    }
                } else if glob.len() == 1 && macro_exports.contains(&glob[0]) {
                    resolved
                        .entry(glob[0].clone())
                        .or_insert(Target::MacroExport(glob[0].clone()));
                }
            }
            if let Some(data) = tree.modules.get_mut(module_path) {
                for (name, target) in resolved {
                    if data.bindings.get(&name) != Some(&target) {
                        data.bindings.insert(name, target);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
}

fn resolve_target(
    snapshot: &HashMap<Vec<String>, HashMap<String, Target>>,
    module_path: &[String],
    binding: &str,
    target: &Target,
    macro_exports: &HashSet<String>,
    depth: usize,
) -> Target {
    if depth > 16 {
        return target.clone();
    }
    match target {
        Target::StdMacro(_) | Target::MacroExport(_) => target.clone(),
        Target::Path(path) => {
            if path.len() == 1 {
                let name = &path[0];
                if macro_exports.contains(name) {
                    return Target::MacroExport(name.clone());
                }
                if let Some(data) = snapshot.get(module_path)
                    && let Some(existing) = data.get(name)
                    && existing != target
                {
                    return resolve_target(snapshot, module_path, name, existing, macro_exports, depth + 1);
                }
                return target.clone();
            }
            let Some((target_module, name)) = resolve_module_path(module_path, path) else {
                return target.clone();
            };
            if target_module.is_empty() && macro_exports.contains(&name) {
                return Target::MacroExport(name);
            }
            if let Some(bindings) = snapshot.get(&target_module)
                && let Some(found) = bindings.get(&name)
            {
                if found != target {
                    return resolve_target(snapshot, &target_module, &name, found, macro_exports, depth + 1);
                }
                return found.clone();
            }
            // Try the crate-root fallback for a bare relative path.
            if !path
                .first()
                .is_some_and(|first| matches!(first.as_str(), "crate" | "self" | "super"))
                && let Some(bindings) = snapshot.get(&Vec::new())
                && let Some(found) = bindings.get(binding)
                && found != target
            {
                return resolve_target(snapshot, &Vec::new(), binding, found, macro_exports, depth + 1);
            }
            if macro_exports.contains(&name) && target_module.is_empty() {
                Target::MacroExport(name)
            } else {
                target.clone()
            }
        }
    }
}

pub(super) fn collect_reexports(
    lib_src: &str,
    files: &[(String, String)],
    features: &HashSet<String>,
    fixed_cfgs: &[String],
    macro_exports: &HashSet<String>,
) -> ReexportFacts {
    let mut file_map: HashMap<String, String> = HashMap::new();
    for (relative, source) in files {
        file_map.insert(relative.clone(), source.clone());
    }
    let Some(lib_tokens) = file_map
        .get(lib_src)
        .and_then(|source| super::rust_source::tokenize(source).ok())
    else {
        return ReexportFacts::default();
    };
    let features_vec: Vec<String> = {
        let mut values: Vec<String> = features.iter().cloned().collect();
        values.sort();
        values
    };
    let world = CfgWorld::for_dependency(&features_vec, fixed_cfgs);
    let mut tree = ModuleTree::default();
    let module_dir = file_module_dir(lib_src);
    collect_module_tree(&file_map, &lib_tokens, &[], lib_src, &module_dir, &world, &mut tree, 0);
    resolve_tree(&mut tree, macro_exports);
    let mut facts = ReexportFacts::default();
    for (module_path, data) in &tree.modules {
        for (name, target) in &data.bindings {
            let key = if module_path.is_empty() {
                name.clone()
            } else {
                format!("{}::{name}", module_path.join("::"))
            };
            match target {
                Target::StdMacro(kind) => {
                    facts.builtin_reexports.insert(key.clone(), kind.clone());
                    facts.exported_names.insert(key);
                }
                Target::MacroExport(original) => {
                    facts.exported_names.insert(key);
                    facts.exported_names.insert(original.clone());
                }
                Target::Path(_) => {}
            }
        }
    }
    facts
}
