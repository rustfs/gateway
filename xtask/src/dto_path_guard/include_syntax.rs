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

//! Syntax helpers for include/module scanning in `build_includes.rs`.
//!
//! Responsible for: test-directory classification, path-attribute base selection, `extern crate`
//! item detection, and inline-module `#[path]` directory extraction. NOT responsible for: token
//! traversal, macro expansion, or include resolution. Upstream: token streams and module context.
//! Downstream: `build_includes.rs`.

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_polarity::GateState;
use super::cfg_scan::{ident_is, ident_name};
use super::include_aliases::{GateMode as IncludeGateMode, cfg_tokens_state};
use super::module_scope::file_module_dir;

pub(super) fn source_is_test_only(relative: &str) -> bool {
    relative
        .split('/')
        .any(|part| matches!(part, "tests" | "benches" | "examples"))
}

pub(super) fn path_attribute_base(source_rel: &str, module_dir: &str) -> String {
    if module_dir == file_module_dir(source_rel) {
        source_rel
            .rsplit_once('/')
            .map_or(String::new(), |(parent, _)| parent.to_string())
    } else {
        module_dir.to_string()
    }
}

pub(super) fn item_is_extern_crate(item: &[TokenTree]) -> bool {
    let mut index = 0usize;
    if matches!(item.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub")) {
        index += 1;
        if matches!(item.get(index), Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Parenthesis) {
            index += 1;
        }
    }
    matches!(item.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "extern"))
        && matches!(item.get(index + 1), Some(TokenTree::Ident(ident)) if ident_is(ident, "crate"))
}

pub(super) fn collect_inline_path_values(attribute: &[TokenTree], mode: IncludeGateMode<'_>, values: &mut Vec<String>) {
    if matches!(attribute.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "path"))
        && matches!(attribute.get(1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
        && let Some(token) = attribute.get(2)
        && let Ok(value) = syn::parse2::<syn::LitStr>(proc_macro2::TokenStream::from(token.clone()))
    {
        values.push(value.value());
    }
    if matches!(attribute.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg_attr"))
        && let Some(TokenTree::Group(group)) = attribute.get(1)
        && group.delimiter() == proc_macro2::Delimiter::Parenthesis
    {
        let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
        let parts = super::cfg_scan::split_commas(&arguments);
        if parts
            .first()
            .is_some_and(|predicate| cfg_tokens_state(predicate, mode) != GateState::Dead)
        {
            for part in parts.iter().skip(1) {
                collect_inline_path_values(part, mode, values);
            }
        }
    }
}

pub(super) fn inline_module_path_dir(tokens: &[TokenTree], mod_index: usize, mode: IncludeGateMode<'_>) -> Option<String> {
    let mut cursor = mod_index;
    if cursor >= 2
        && matches!(tokens.get(cursor - 1), Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Parenthesis)
        && matches!(tokens.get(cursor - 2), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub"))
    {
        cursor -= 2;
    } else if cursor >= 1 && matches!(tokens.get(cursor - 1), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub")) {
        cursor -= 1;
    }
    let mut values = Vec::new();
    while cursor >= 2
        && matches!(tokens.get(cursor - 1), Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Bracket)
        && matches!(tokens.get(cursor - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == '#')
    {
        if let Some(TokenTree::Group(group)) = tokens.get(cursor - 1) {
            let attribute: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_inline_path_values(&attribute, mode, &mut values);
        }
        cursor -= 2;
    }
    if let Some(TokenTree::Group(body)) = tokens.get(mod_index + 2)
        && body.delimiter() == proc_macro2::Delimiter::Brace
    {
        let inner: Vec<TokenTree> = body.stream().into_iter().collect();
        let mut inner_index = 0usize;
        while inner_index + 2 < inner.len()
            && matches!(inner.get(inner_index), Some(TokenTree::Punct(punct)) if punct.as_char() == '#')
            && matches!(inner.get(inner_index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Group(attribute)) = inner.get(inner_index + 2)
            && attribute.delimiter() == proc_macro2::Delimiter::Bracket
        {
            let attribute: Vec<TokenTree> = attribute.stream().into_iter().collect();
            collect_inline_path_values(&attribute, mode, &mut values);
            inner_index += 3;
        }
    }
    values.last().cloned()
}

pub(super) fn has_cfg_attributes_before(tokens: &[TokenTree], item_index: usize) -> bool {
    let mut cursor = item_index;
    if cursor >= 2
        && matches!(tokens.get(cursor - 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
        && matches!(tokens.get(cursor - 2), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub"))
    {
        cursor -= 2;
    } else if cursor >= 1 && matches!(tokens.get(cursor - 1), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub")) {
        cursor -= 1;
    }
    while cursor >= 2
        && matches!(tokens.get(cursor - 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket)
        && matches!(tokens.get(cursor - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == '#')
    {
        if let Some(TokenTree::Group(group)) = tokens.get(cursor - 1) {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            if let Some(TokenTree::Ident(ident)) = inner.first()
                && matches!(ident_name(ident).as_str(), "cfg" | "cfg_attr")
            {
                return true;
            }
        }
        cursor -= 2;
    }
    false
}

pub(super) fn clause_binds_std_core(clause: &[TokenTree]) -> bool {
    clause.windows(2).any(|pair| {
        matches!(&pair[0], TokenTree::Ident(ident) if ident_is(ident, "as"))
            && matches!(&pair[1], TokenTree::Ident(name) if matches!(ident_name(name).as_str(), "std" | "core"))
    })
}
