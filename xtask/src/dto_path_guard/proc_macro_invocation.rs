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

//! Proc-macro invocation scanning over token streams.
//!
//! Responsible for: finding risky workspace proc-macro invocations and attributes in source token
//! streams, carrying module-scoped `use` prefixes, and handling derive/cfg_attr recursion. NOT
//! responsible for: proc-macro body risk analysis, reexport propagation, or source traversal.
//! Upstream: token streams and `ProcMacroRisks`. Downstream: `proc_macro_risk.rs`.

use std::collections::HashSet;

use proc_macro2::{Delimiter, Spacing, TokenTree};

use super::cfg_polarity::{GateState, combine_gate_states};
use super::include_aliases::{GateMode, attribute_emits_ident, attribute_gate_state};
use super::path_targets::item_end;
use super::proc_macro_risk::{InvocationState, ProcMacroRisks, risky_proc_macro_reference};

const PROC_MACRO_ATTRIBUTES: [&str; 3] = ["proc_macro", "proc_macro_attribute", "proc_macro_derive"];

pub(super) fn collect_export_names(tokens: &[TokenTree], names: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#')
            && let Some(TokenTree::Group(attribute)) = tokens.get(index + 1)
            && attribute.delimiter() == Delimiter::Bracket
        {
            let contents: Vec<TokenTree> = attribute.stream().into_iter().collect();
            let is_proc_macro = PROC_MACRO_ATTRIBUTES
                .iter()
                .any(|expected| attribute_emits_ident(&contents, expected, GateMode::ProbeWidened));
            if is_proc_macro {
                if attribute_emits_ident(&contents, "proc_macro_derive", GateMode::ProbeWidened)
                    && let Some(derive_name) = derive_export_name(&contents)
                {
                    names.insert(derive_name);
                }
                let mut cursor = index + 2;
                while cursor < tokens.len() {
                    match &tokens[cursor] {
                        TokenTree::Ident(ident) => {
                            let name = super::cfg_scan::ident_name(ident);
                            if matches!(name.as_str(), "pub" | "unsafe" | "const" | "async" | "extern" | "default") {
                                cursor += 1;
                                if matches!(tokens.get(cursor), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
                                {
                                    cursor += 1;
                                }
                                continue;
                            }
                            if name == "fn"
                                && let Some(TokenTree::Ident(fn_name)) = tokens.get(cursor + 1)
                            {
                                names.insert(super::cfg_scan::ident_name(fn_name));
                            }
                            break;
                        }
                        TokenTree::Punct(punct) if punct.as_char() == '#' => {
                            cursor += 1;
                            if let Some(TokenTree::Group(group)) = tokens.get(cursor)
                                && group.delimiter() == Delimiter::Bracket
                            {
                                cursor += 1;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_export_names(&group.stream().into_iter().collect::<Vec<_>>(), names);
        }
        index += 1;
    }
}

fn derive_export_name(tokens: &[TokenTree]) -> Option<String> {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && super::cfg_scan::ident_name(ident) == "proc_macro_derive"
            && let Some(TokenTree::Group(group)) = tokens.get(index + 1)
            && group.delimiter() == Delimiter::Parenthesis
        {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            if let Some(TokenTree::Ident(name)) = inner.first() {
                return Some(super::cfg_scan::ident_name(name));
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && let Some(name) = derive_export_name(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return Some(name);
        }
        index += 1;
    }
    None
}

fn attribute_path_segments(tokens: &[TokenTree]) -> (Vec<String>, bool) {
    let mut segments = Vec::new();
    let mut cursor = 0usize;
    while is_double_colon(tokens, cursor) {
        cursor += 2;
    }
    while let Some(TokenTree::Ident(ident)) = tokens.get(cursor) {
        segments.push(super::cfg_scan::ident_name(ident));
        cursor += 1;
        if !is_double_colon(tokens, cursor) {
            break;
        }
        cursor += 2;
    }
    let rooted = matches!(segments.first().map(String::as_str), Some("crate" | "self" | "super"));
    while matches!(segments.first().map(String::as_str), Some("crate" | "self" | "super")) {
        segments.remove(0);
    }
    (segments, rooted)
}

fn proc_macro_invocation_error(name: &str) -> String {
    format!(
        "invokes workspace proc macro `{name}` whose expansion can synthesize path attributes or include macros; such proc macros are not supported in audited sources"
    )
}

fn find_risky_attribute(
    contents: &[TokenTree],
    risks: &ProcMacroRisks,
    state: &InvocationState,
    test_build: Option<bool>,
    module_prefix: &str,
) -> Option<String> {
    let (segments, rooted) = attribute_path_segments(contents);
    let first = segments.first()?;
    if first == "derive" {
        let group = contents.iter().find_map(|token| match token {
            TokenTree::Group(group) if group.delimiter() == Delimiter::Parenthesis => Some(group),
            _ => None,
        })?;
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        for part in split_commas(&inner) {
            let (path, part_rooted) = attribute_path_segments(&part);
            if let Some(name) = risky_proc_macro_reference(&path, risks, state, part_rooted, module_prefix) {
                return Some(proc_macro_invocation_error(&name));
            }
        }
        return None;
    }
    if first == "cfg_attr" {
        let group = contents.iter().find_map(|token| match token {
            TokenTree::Group(group) if group.delimiter() == Delimiter::Parenthesis => Some(group),
            _ => None,
        })?;
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        let parts = split_commas(&inner);
        let mode = test_build.map_or(GateMode::ProbeWidened, |test_build| GateMode::ProbePolarity { test_build });
        if parts
            .first()
            .is_some_and(|predicate| super::include_aliases::cfg_tokens_state(predicate, mode) == GateState::Dead)
        {
            return None;
        }
        for part in parts.into_iter().skip(1) {
            if let Some(error) = find_risky_attribute(&part, risks, state, test_build, module_prefix) {
                return Some(error);
            }
        }
        return None;
    }
    risky_proc_macro_reference(&segments, risks, state, rooted, module_prefix).map(|name| proc_macro_invocation_error(&name))
}

fn has_preceding_path_ident(tokens: &[TokenTree], index: usize) -> bool {
    if !is_preceded_by_double_colon(tokens, index) {
        return false;
    }
    let mut cursor = index;
    while cursor >= 3 && is_double_colon(tokens, cursor - 2) && matches!(tokens.get(cursor - 3), Some(TokenTree::Ident(_))) {
        cursor -= 3;
    }
    cursor != index
}

pub(super) fn find_risky_invocation(
    tokens: &[TokenTree],
    risks: &ProcMacroRisks,
    state: &InvocationState,
    test_build: Option<bool>,
    module_prefix: &str,
) -> Option<String> {
    let mode = test_build.map_or(GateMode::ProbeWidened, |test_build| GateMode::ProbePolarity { test_build });
    let mut index = 0usize;
    let mut inner_gate = GateState::Normal;
    while let Some((group_index, inner, _)) = super::cfg_scan::attribute_start(tokens, index) {
        if !inner {
            break;
        }
        if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
            let contents: Vec<TokenTree> = group.stream().into_iter().collect();
            let attr_state = attribute_gate_state(&contents, mode);
            inner_gate = combine_gate_states(inner_gate, attr_state);
            if attr_state != GateState::Dead
                && let Some(error) = find_risky_attribute(&contents, risks, state, test_build, module_prefix)
            {
                return Some(error);
            }
        }
        index = group_index + 1;
    }
    if inner_gate == GateState::Dead {
        return None;
    }
    while index < tokens.len() {
        if super::cfg_scan::attribute_start(tokens, index).is_some() {
            let mut current = index;
            let mut gate = GateState::Normal;
            let mut inner_ok = true;
            while let Some((group_index, inner, _)) = super::cfg_scan::attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                    let attribute_state = attribute_gate_state(&contents, mode);
                    if inner {
                        inner_ok &= attribute_state != GateState::Dead;
                    } else {
                        gate = combine_gate_states(gate, attribute_state);
                    }
                }
                current = group_index + 1;
            }
            if !inner_ok || gate == GateState::Dead {
                index = item_end(tokens, current).max(current);
                continue;
            }
        }
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#')
            && let Some(TokenTree::Group(attribute)) = tokens.get(index + 1)
            && attribute.delimiter() == Delimiter::Bracket
        {
            let contents: Vec<TokenTree> = attribute.stream().into_iter().collect();
            if let Some(error) = find_risky_attribute(&contents, risks, state, test_build, module_prefix) {
                return Some(error);
            }
        }
        if let TokenTree::Ident(first) = &tokens[index]
            && !has_preceding_path_ident(tokens, index)
        {
            let mut segments = vec![super::cfg_scan::ident_name(first)];
            let mut cursor = index;
            while is_double_colon(tokens, cursor + 1) {
                let Some(TokenTree::Ident(next)) = tokens.get(cursor + 3) else {
                    break;
                };
                segments.push(super::cfg_scan::ident_name(next));
                cursor += 3;
            }
            let root_relative = matches!(segments.first().map(String::as_str), Some("crate" | "self" | "super"));
            while matches!(segments.first().map(String::as_str), Some("crate" | "self" | "super")) {
                segments.remove(0);
            }
            if matches!(tokens.get(cursor + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(cursor + 2), Some(TokenTree::Group(_)))
                && let Some(name) = risky_proc_macro_reference(&segments, risks, state, root_relative, module_prefix)
            {
                return Some(proc_macro_invocation_error(&name));
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let child_prefix = if group.delimiter() == Delimiter::Brace
                && index >= 2
                && matches!(&tokens[index - 2], TokenTree::Ident(ident) if super::cfg_scan::ident_name(ident) == "mod")
                && let TokenTree::Ident(name) = &tokens[index - 1]
            {
                let name = super::cfg_scan::ident_name(name);
                if module_prefix.is_empty() {
                    name
                } else {
                    format!("{module_prefix}::{name}")
                }
            } else {
                module_prefix.to_string()
            };
            if let Some(error) =
                find_risky_invocation(&group.stream().into_iter().collect::<Vec<_>>(), risks, state, test_build, &child_prefix)
            {
                return Some(error);
            }
        }
        index += 1;
    }
    None
}

fn split_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for token in tokens {
        if matches!(token, TokenTree::Punct(punct) if punct.as_char() == ',') {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(token.clone());
        }
    }
    parts.push(current);
    parts
}

fn is_preceded_by_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    index >= 2
        && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && matches!(tokens.get(index - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}

fn is_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ':' && punct.spacing() == Spacing::Joint)
        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}
