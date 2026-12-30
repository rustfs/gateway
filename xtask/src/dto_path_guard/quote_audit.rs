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

//! Import auditing for quote-family macros and `include!` aliases.
//!
//! Responsible for: deciding whether a file's imports could redirect a quote-like macro to a local
//! definition, including cfg-gated, nested, or aliased imports, and recording `include!` aliases
//! and public quote-like re-exports. NOT responsible for: macro token-tree scanning, path
//! resolution, or reporting issues. Upstream: parsed files and repository-local `macro_rules!`
//! names. Downstream: `FileWalker` and `check_file`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use super::{ident_text, is_quote_macro};

#[derive(Default)]
pub(super) struct QuoteImportAudit {
    local_macros: HashSet<String>,
    trusted_quotes: HashSet<String>,
    untrusted_quotes: HashSet<String>,
    ambiguous_quotes: HashSet<String>,
    trusted_glob: bool,
    untrusted_glob: bool,
    shadowed_roots: HashSet<String>,
    scope_depth: usize,
    pub(super) public_reexport_line: Option<usize>,
    pub(super) include_alias_line: Option<usize>,
}

impl QuoteImportAudit {
    pub(super) fn new(local_macros: &HashSet<String>, shadowed_roots: &HashSet<String>) -> Self {
        Self {
            local_macros: local_macros.clone(),
            shadowed_roots: shadowed_roots.clone(),
            ..Self::default()
        }
    }

    pub(super) fn audit_file(&mut self, file: &syn::File) {
        collect_shadowed_roots(file, &mut self.shadowed_roots);
        self.visit_file(file);
    }

    fn root_trusted(&self, root: Option<&str>) -> bool {
        matches!(
            root,
            Some(root) if matches!(root, "quote" | "syn") && !self.shadowed_roots.contains(root)
        )
    }

    pub(super) fn quote_allowed(&self, name: &str) -> bool {
        if self.untrusted_quotes.contains(name) {
            return false;
        }
        if self.trusted_quotes.contains(name) {
            return true;
        }
        !self.untrusted_glob && !self.ambiguous_quotes.contains(name)
    }

    fn record_quote_binding(&mut self, bound: &str, trusted_root: bool, definite_macro: bool, public: bool, line: usize) {
        if !is_quote_macro(bound) {
            return;
        }
        if trusted_root {
            self.trusted_quotes.insert(bound.to_string());
            return;
        }
        if definite_macro {
            self.untrusted_quotes.insert(bound.to_string());
        } else {
            self.ambiguous_quotes.insert(bound.to_string());
        }
        if public && self.public_reexport_line.is_none() {
            self.public_reexport_line = Some(line);
        }
    }

    fn record_alias(&mut self, bound: &str, trusted_root: bool, definite_macro: bool) {
        if definite_macro && !trusted_root && !is_quote_macro(bound) {
            self.local_macros.insert(bound.to_string());
        }
    }

    fn audit_use_tree(
        &mut self,
        tree: &syn::UseTree,
        root: Option<&str>,
        public: bool,
        line: usize,
        untrusted_scope: bool,
        include_prefix: bool,
    ) {
        match tree {
            syn::UseTree::Path(path) => {
                let ident = ident_text(&path.ident);
                let root = root.or(Some(ident.as_str()));
                let include_prefix = include_prefix || ident == "include";
                self.audit_use_tree(&path.tree, root, public, line, untrusted_scope, include_prefix);
            }
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.audit_use_tree(item, root, public, line, untrusted_scope, include_prefix);
                }
            }
            syn::UseTree::Name(name) => {
                let ident = ident_text(&name.ident);
                let trusted = !untrusted_scope && self.root_trusted(root);
                let definite = untrusted_scope || self.local_macros.contains(&ident) || matches!(root, Some("std" | "core"));
                self.record_quote_binding(&ident, trusted, definite, public, line);
                self.record_alias(&ident, trusted, definite);
            }
            syn::UseTree::Rename(rename) => {
                let original = ident_text(&rename.ident);
                let bound = ident_text(&rename.rename);
                let trusted = !untrusted_scope && self.root_trusted(root);
                let definite = untrusted_scope || self.local_macros.contains(&original) || matches!(root, Some("std" | "core"));
                self.record_quote_binding(&bound, trusted, definite, public, line);
                self.record_alias(&bound, trusted, definite);
                if (original == "include" || include_prefix) && bound != "include" {
                    self.include_alias_line.get_or_insert(line);
                }
            }
            syn::UseTree::Glob(_) => {
                if !untrusted_scope && self.root_trusted(root) {
                    self.trusted_glob = true;
                } else {
                    self.untrusted_glob = true;
                }
            }
        }
    }
}

fn collect_shadowed_roots(file: &syn::File, roots: &mut HashSet<String>) {
    struct Collect<'a>(&'a mut HashSet<String>);

    impl<'ast> Visit<'ast> for Collect<'_> {
        fn visit_item(&mut self, item: &'ast syn::Item) {
            match item {
                syn::Item::Mod(module) => {
                    let name = ident_text(&module.ident);
                    if matches!(name.as_str(), "quote" | "syn") {
                        self.0.insert(name);
                    }
                }
                syn::Item::ExternCrate(item_extern) => {
                    let original = ident_text(&item_extern.ident);
                    let bound = item_extern
                        .rename
                        .as_ref()
                        .map(|(_, ident)| ident_text(ident))
                        .unwrap_or_else(|| original.clone());
                    if matches!(bound.as_str(), "quote" | "syn") && (original == "self" || original != bound) {
                        self.0.insert(bound);
                    }
                }
                syn::Item::Use(item_use) => collect_use_shadowed_roots(&item_use.tree, None, self.0),
                _ => {}
            }
            visit::visit_item(self, item);
        }
    }

    Collect(roots).visit_file(file);
}

fn collect_use_shadowed_roots(tree: &syn::UseTree, root: Option<&str>, roots: &mut HashSet<String>) {
    match tree {
        syn::UseTree::Path(path) => {
            let ident = ident_text(&path.ident);
            let root = root.or(Some(ident.as_str()));
            collect_use_shadowed_roots(&path.tree, root, roots);
        }
        syn::UseTree::Group(group) => {
            for item in &group.items {
                collect_use_shadowed_roots(item, root, roots);
            }
        }
        syn::UseTree::Name(name) => {
            let ident = ident_text(&name.ident);
            if !matches!(ident.as_str(), "quote" | "syn") {
                return;
            }
            if let Some(root_name) = root
                && root_name != ident
                && !(root_name == "super" && ident == "quote")
            {
                roots.insert(ident);
            }
        }
        syn::UseTree::Rename(rename) => {
            let original = ident_text(&rename.ident);
            let bound = ident_text(&rename.rename);
            if !matches!(bound.as_str(), "quote" | "syn") {
                return;
            }
            let source_differs = root.map_or(original != bound, |root_name| root_name != bound);
            if original != bound || source_differs {
                roots.insert(bound);
            }
        }
        syn::UseTree::Glob(_) => {}
    }
}

fn attrs_gate(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|segment| matches!(ident_text(&segment.ident).as_str(), "cfg" | "cfg_attr"))
    })
}

impl<'ast> Visit<'ast> for QuoteImportAudit {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        match item {
            syn::Item::Use(item_use) => {
                let untrusted_scope = self.scope_depth > 0 || attrs_gate(&item_use.attrs);
                let public = !matches!(item_use.vis, syn::Visibility::Inherited);
                let line = item_use.span().start().line;
                self.audit_use_tree(&item_use.tree, None, public, line, untrusted_scope, false);
            }
            syn::Item::ExternCrate(item_extern) => {
                let untrusted_scope = self.scope_depth > 0 || attrs_gate(&item_extern.attrs);
                let public = !matches!(item_extern.vis, syn::Visibility::Inherited);
                let line = item_extern.span().start().line;
                let original = ident_text(&item_extern.ident);
                let bound = item_extern
                    .rename
                    .as_ref()
                    .map(|(_, ident)| ident_text(ident))
                    .unwrap_or_else(|| original.clone());
                let trusted = !untrusted_scope && matches!(original.as_str(), "quote" | "syn");
                let definite = untrusted_scope || !trusted;
                self.record_quote_binding(&bound, trusted, definite, public, line);
                self.record_alias(&bound, trusted, definite);
            }
            _ => {
                self.scope_depth += 1;
                visit::visit_item(self, item);
                self.scope_depth -= 1;
            }
        }
    }
}

pub(super) fn collect_file_macro_names(file: &syn::File, names: &mut HashSet<String>) {
    struct Collect<'a>(&'a mut HashSet<String>);

    impl<'ast> Visit<'ast> for Collect<'_> {
        fn visit_item(&mut self, item: &'ast syn::Item) {
            if let syn::Item::Macro(item) = item
                && let Some(ident) = &item.ident
            {
                self.0.insert(ident_text(ident));
            }
            visit::visit_item(self, item);
        }
    }

    Collect(names).visit_file(file);
}

pub(super) fn collect_repository_shadowed_roots(
    root: &Path,
    sources: &[String],
) -> Result<HashMap<String, HashSet<String>>, String> {
    let mut roots: HashMap<String, HashSet<String>> = HashMap::new();
    for relative in sources {
        let path = root.join(relative);
        if fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            continue;
        }
        let Ok(source) = fs::read_to_string(&path) else {
            continue;
        };
        if !source.contains("syn") && !source.contains("quote") {
            continue;
        }
        let Ok(file) = syn::parse_file(&source) else {
            continue;
        };
        let key = relative.split('/').take(2).collect::<Vec<_>>().join("/");
        collect_shadowed_roots(&file, roots.entry(key).or_default());
    }
    Ok(roots)
}

pub(super) fn collect_local_macro_names(root: &Path, sources: &[String]) -> Result<HashSet<String>, String> {
    let mut names = HashSet::new();
    for relative in sources {
        let path = root.join(relative);
        if fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            continue;
        }
        let Ok(source) = fs::read_to_string(&path) else {
            continue;
        };
        if !source.contains("macro_rules") {
            continue;
        }
        let Ok(file) = syn::parse_file(&source) else {
            continue;
        };
        collect_file_macro_names(&file, &mut names);
    }
    Ok(names)
}
