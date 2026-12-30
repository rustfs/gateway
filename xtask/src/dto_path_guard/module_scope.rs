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

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_scan::{ident_is, ident_name};
use super::include_aliases::{GateMode as IncludeGateMode, shadow_local_macro};
use super::macro_expand::MacroDef;
use super::paths::{ALLOWED_MOUNTS, crate_dir_for, is_under};

pub(super) fn macro_export_scope(relative: &str) -> Option<String> {
    if let Some(crate_rel) = crate_dir_for(relative) {
        return Some(crate_rel);
    }
    for (mount, target) in ALLOWED_MOUNTS {
        if is_under(relative, target) {
            return mount.rsplit_once('/').map(|(crate_rel, _)| crate_rel.to_string());
        }
    }
    None
}

pub(super) struct ModuleEdge {
    pub(super) candidates: Vec<String>,
    pub(super) aliases: HashMap<String, String>,
    pub(super) macro_defs: HashMap<String, MacroDef>,
}

pub(super) fn file_module_dir(source_rel: &str) -> String {
    let Some((parent, file)) = source_rel.rsplit_once('/') else {
        return String::new();
    };
    let stem = file.strip_suffix(".rs").unwrap_or(file);
    if matches!(stem, "lib" | "main" | "mod") {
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

pub(super) fn base_export_aliases(
    relative: &str,
    exports_by_scope: &HashMap<Option<String>, HashSet<String>>,
) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    if let Some(exports) = exports_by_scope.get(&macro_export_scope(relative)) {
        for name in exports {
            shadow_local_macro(&mut aliases, name);
        }
    }
    aliases
}

pub(super) struct ScanEnv<'a> {
    pub(super) mode: IncludeGateMode<'a>,
    pub(super) _sources: Option<&'a HashMap<String, String>>,
    pub(super) file_macro_names: Option<&'a HashMap<String, Vec<String>>>,
    pub(super) file_macro_defs: Option<&'a HashMap<String, HashMap<String, MacroDef>>>,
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
