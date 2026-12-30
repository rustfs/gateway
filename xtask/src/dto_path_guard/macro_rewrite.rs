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

//! Qualified include-macro rewriting for probe overlays.
//!
//! Responsible for: locating resolved include-macro invocations whose spelling is an alias or
//! module-qualified path and emitting byte-span edits that rewrite them to bare macro names.
//! NOT responsible for: evaluating include paths, cfg gate widening, or applying edits. Upstream:
//! tokenized source files. Downstream: `cfg.rs`.

use std::collections::HashMap;

use proc_macro2::TokenTree;

use super::cfg_scan::{ident_is, ident_name, is_double_colon, is_preceded_by_ident_path};
use super::include_aliases::{
    GateMode, child_module_aliases, collect_include_aliases_with_gate, macro_use_module_macro_names,
    out_of_line_macro_use_module, resolve_include_macro_path, shadow_local_macro,
};

pub(super) fn collect_qualified_macro_edits_with_env(
    tokens: &[TokenTree],
    inherited: &HashMap<String, String>,
) -> Vec<(usize, usize, String)> {
    let mut edits = Vec::new();
    collect_qualified_macro_edits_into(tokens, inherited, &mut edits, None);
    edits
}

fn collect_qualified_macro_edits_into(
    tokens: &[TokenTree],
    inherited_aliases: &HashMap<String, String>,
    edits: &mut Vec<(usize, usize, String)>,
    inherited_module_aliases: Option<&HashMap<String, String>>,
) {
    let is_module_scope = inherited_module_aliases.is_none();
    let mut aliases = inherited_aliases.clone();
    collect_include_aliases_with_gate(tokens, &mut aliases, GateMode::ProbeWidened);
    let mut module_aliases = match inherited_module_aliases {
        Some(parent) => parent.clone(),
        None => aliases.clone(),
    };
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "macro_rules")
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 2)
        {
            let name = ident_name(name);
            shadow_local_macro(&mut aliases, &name);
            if is_module_scope {
                shadow_local_macro(&mut module_aliases, &name);
            }
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "mod")
            && out_of_line_macro_use_module(tokens, index)
        {
            aliases.clear();
            if is_module_scope {
                module_aliases.clear();
            }
        }
        if let Some(resolved) = resolve_include_macro_path(tokens, index, &aliases, &module_aliases)
            && let Some(TokenTree::Ident(start)) = tokens.get(index)
            && matches!(tokens.get(index + resolved.name_offset + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && matches!(tokens.get(index + resolved.name_offset + 2), Some(TokenTree::Group(_)))
        {
            let name_index = index + resolved.name_offset;
            let needs_edit = resolved.name_offset > 0 || ident_name(start) != resolved.resolved;
            if needs_edit {
                let edit_start_index =
                    if index >= 2 && is_double_colon(tokens, index - 2) && !is_preceded_by_ident_path(tokens, index) {
                        index - 2
                    } else {
                        index
                    };
                let start = tokens[edit_start_index].span().byte_range().start;
                let end = tokens[name_index].span().byte_range().end;
                edits.push((start, end, resolved.resolved));
            }
            index = name_index + 2;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let module_body = index >= 2
                && matches!(&tokens[index - 2], TokenTree::Ident(ident) if ident_is(ident, "mod"))
                && matches!(&tokens[index - 1], TokenTree::Ident(_));
            if module_body {
                for name in macro_use_module_macro_names(tokens, index, GateMode::ProbeWidened) {
                    shadow_local_macro(&mut aliases, &name);
                    if is_module_scope {
                        shadow_local_macro(&mut module_aliases, &name);
                    }
                }
            }
            let child_aliases = if module_body {
                child_module_aliases(&module_aliases, &aliases)
            } else {
                aliases.clone()
            };
            let child_module_aliases_arg = if module_body { None } else { Some(&module_aliases) };
            collect_qualified_macro_edits_into(
                &group.stream().into_iter().collect::<Vec<_>>(),
                &child_aliases,
                edits,
                child_module_aliases_arg,
            );
        }
        index += 1;
    }
}
