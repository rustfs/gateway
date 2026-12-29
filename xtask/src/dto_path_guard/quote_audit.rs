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
//! definition, and recording `include!` aliases and public quote-like re-exports. NOT responsible
//! for: macro token-tree scanning, path resolution, or reporting issues. Upstream: parsed files
//! and repository-local `macro_rules!` names. Downstream: `FileWalker` and `check_file`.

use std::collections::HashSet;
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
    pub(super) public_reexport_line: Option<usize>,
    pub(super) include_alias_line: Option<usize>,
}

impl QuoteImportAudit {
    pub(super) fn new(local_macros: &HashSet<String>) -> Self {
        Self {
            local_macros: local_macros.clone(),
            ..Self::default()
        }
    }

    pub(super) fn audit_file(&mut self, file: &syn::File) {
        self.visit_file(file);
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
}

impl<'ast> Visit<'ast> for QuoteImportAudit {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        let public = !matches!(item.vis, syn::Visibility::Inherited);
        let line = item.span().start().line;
        audit_use_tree(&item.tree, None, public, line, self);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        let public = !matches!(item.vis, syn::Visibility::Inherited);
        let line = item.span().start().line;
        let original = ident_text(&item.ident);
        let bound = item
            .rename
            .as_ref()
            .map(|(_, ident)| ident_text(ident))
            .unwrap_or_else(|| original.clone());
        let trusted = matches!(original.as_str(), "quote" | "syn");
        self.record_quote_binding(&bound, trusted, !trusted, public, line);
    }
}

fn audit_use_tree(tree: &syn::UseTree, root: Option<&str>, public: bool, line: usize, audit: &mut QuoteImportAudit) {
    match tree {
        syn::UseTree::Path(path) => {
            let ident = ident_text(&path.ident);
            let root = root.or(Some(ident.as_str()));
            audit_use_tree(&path.tree, root, public, line, audit);
        }
        syn::UseTree::Group(group) => {
            for item in &group.items {
                audit_use_tree(item, root, public, line, audit);
            }
        }
        syn::UseTree::Name(name) => {
            let ident = ident_text(&name.ident);
            audit.record_quote_binding(
                &ident,
                matches!(root, Some("quote" | "syn")),
                audit.local_macros.contains(&ident) || matches!(root, Some("std" | "core")),
                public,
                line,
            );
        }
        syn::UseTree::Rename(rename) => {
            let original = ident_text(&rename.ident);
            let bound = ident_text(&rename.rename);
            let trusted = matches!(root, Some("quote" | "syn"));
            let definite = audit.local_macros.contains(&original) || matches!(root, Some("std" | "core"));
            audit.record_quote_binding(&bound, trusted, definite, public, line);
            if original == "include" && bound != "include" {
                audit.include_alias_line.get_or_insert(line);
            }
        }
        syn::UseTree::Glob(_) => {
            if matches!(root, Some("quote" | "syn")) {
                audit.trusted_glob = true;
            } else {
                audit.untrusted_glob = true;
            }
        }
    }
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

        Collect(&mut names).visit_file(&file);
    }
    Ok(names)
}
