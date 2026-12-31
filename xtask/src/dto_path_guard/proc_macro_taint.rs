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

//! Taint and let-range helpers for proc-macro source scanning.
//!
//! Responsible for: extracting per-function parameter taint sets, propagating reference aliases and
//! unknown builder calls, pattern bindings, and identifier mentions. NOT responsible for: token
//! stream risk classification, quote analysis, or source traversal. Upstream: proc-macro token
//! trees. Downstream: `proc_macro_scan.rs`.

use std::collections::{HashMap, HashSet};

use proc_macro2::{Delimiter, TokenTree};

fn split_top_level(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    let mut angle_depth = 0usize;
    for token in tokens {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == '<' => {
                angle_depth += 1;
                current.push(token.clone());
            }
            TokenTree::Punct(punct) if punct.as_char() == '>' => {
                angle_depth = angle_depth.saturating_sub(1);
                current.push(token.clone());
            }
            TokenTree::Punct(punct) if punct.as_char() == ',' && angle_depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(token.clone()),
        }
    }
    parts.push(current);
    parts
}

fn is_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && (matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
            || (index > 0 && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')))
}

fn split_pattern_and_type(part: &[TokenTree]) -> &[TokenTree] {
    let mut angle_depth = 0usize;
    for (index, token) in part.iter().enumerate() {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == '<' => angle_depth += 1,
            TokenTree::Punct(punct) if punct.as_char() == '>' => angle_depth = angle_depth.saturating_sub(1),
            TokenTree::Punct(punct) if punct.as_char() == ':' && angle_depth == 0 && !is_double_colon(part, index) => {
                return &part[..index];
            }
            _ => {}
        }
    }
    part
}

pub(super) fn parameter_pattern_names(part: &[TokenTree]) -> HashSet<String> {
    let mut names = Vec::new();
    collect_pattern_bindings(split_pattern_and_type(part), &mut names);
    names.into_iter().collect()
}

fn function_parameter_names(parameters: &proc_macro2::Group) -> HashSet<String> {
    let inner: Vec<TokenTree> = parameters.stream().into_iter().collect();
    let mut names = HashSet::new();
    for part in split_top_level(&inner) {
        if part.is_empty() {
            continue;
        }
        names.extend(parameter_pattern_names(&part));
    }
    names
}

pub(super) fn closure_parameter_names(tokens: &[TokenTree]) -> Option<HashSet<String>> {
    let mut names = HashSet::new();
    for part in split_top_level(tokens) {
        if part.is_empty() {
            continue;
        }
        for token in &part {
            if let TokenTree::Punct(punct) = token
                && !matches!(punct.as_char(), '&' | '*' | ':' | '\'' | '<' | '>' | '+' | '?')
            {
                return None;
            }
        }
        names.extend(parameter_pattern_names(&part));
    }
    Some(names)
}

pub(super) fn function_signature_parameters(tokens: &[TokenTree], start: usize) -> Option<HashSet<String>> {
    if !matches!(tokens.get(start), Some(TokenTree::Ident(_))) {
        return None;
    }
    let mut cursor = start + 1;
    let mut angle_depth = 0usize;
    while cursor < tokens.len() {
        match &tokens[cursor] {
            TokenTree::Punct(punct) if punct.as_char() == '<' => angle_depth += 1,
            TokenTree::Punct(punct) if punct.as_char() == '>' => angle_depth = angle_depth.saturating_sub(1),
            TokenTree::Punct(punct) if punct.as_char() == ';' || punct.as_char() == '{' => return None,
            TokenTree::Group(group) if group.delimiter() == Delimiter::Parenthesis && angle_depth == 0 => {
                return Some(function_parameter_names(group));
            }
            TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => return None,
            _ => {}
        }
        cursor += 1;
    }
    None
}

pub(super) fn let_rhs_range(tokens: &[TokenTree], index: usize) -> Option<(usize, usize)> {
    let mut cursor = index + 1;
    let mut equals = None;
    while cursor < tokens.len() {
        match &tokens[cursor] {
            TokenTree::Punct(punct) if punct.as_char() == '=' && equals.is_none() => {
                if matches!(tokens.get(cursor + 1), Some(TokenTree::Punct(next)) if next.as_char() == '=') {
                    return None;
                }
                equals = Some(cursor + 1);
            }
            TokenTree::Punct(punct) if punct.as_char() == ';' => {
                return equals.map(|start| (start, cursor));
            }
            _ => {}
        }
        cursor += 1;
    }
    None
}

pub(super) fn rhs_reference_aliases(tokens: &[TokenTree], scoped: &HashMap<String, String>, out: &mut Vec<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '&') {
            let mut cursor = index + 1;
            if matches!(tokens.get(cursor), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "mut") {
                cursor += 1;
            }
            if let Some(TokenTree::Ident(ident)) = tokens.get(cursor) {
                let name = super::cfg_scan::ident_name(ident);
                if scoped.contains_key(&name) {
                    out.push(name);
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            rhs_reference_aliases(&inner, scoped, out);
        }
        index += 1;
    }
}

pub(super) fn rhs_has_unknown_call(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(_)) = tokens.get(index + 2)
            {
                index += 3;
                continue;
            }
            if let Some(TokenTree::Group(group)) = tokens.get(index + 1)
                && group.delimiter() == Delimiter::Parenthesis
                && !matches!(tokens.get(index.wrapping_sub(1)), Some(TokenTree::Punct(punct)) if punct.as_char() == '.')
                && !matches!(
                    super::cfg_scan::ident_name(ident).as_str(),
                    "String"
                        | "vec"
                        | "format"
                        | "concat"
                        | "quote"
                        | "include_str"
                        | "include_bytes"
                        | "new"
                        | "new_raw"
                        | "call_site"
                        | "span"
                        | "from"
                        | "default"
                        | "with_capacity"
                )
            {
                return true;
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && rhs_has_unknown_call(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

pub(super) fn collect_pattern_bindings(tokens: &[TokenTree], names: &mut Vec<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Ident(ident) => {
                let name = super::cfg_scan::ident_name(ident);
                if matches!(name.as_str(), "mut" | "ref" | "_" | "self") {
                    index += 1;
                    continue;
                }
                if index > 0
                    && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                    && matches!(tokens.get(index - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                {
                    index += 1;
                    continue;
                }
                if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                    && !is_double_colon(tokens, index + 1)
                {
                    index += 2;
                    continue;
                }
                if let Some(TokenTree::Group(group)) = tokens.get(index + 1) {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    collect_pattern_bindings(&inner, names);
                    index += 2;
                    continue;
                }
                names.push(name);
                index += 1;
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                collect_pattern_bindings(&inner, names);
                index += 1;
            }
            _ => index += 1,
        }
    }
}

pub(super) fn rhs_alias_target(tokens: &[TokenTree], scoped: &HashMap<String, String>) -> Option<String> {
    let mut cursor = 0usize;
    if matches!(tokens.get(cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == '&') {
        cursor += 1;
    }
    if matches!(tokens.get(cursor), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "mut") {
        cursor += 1;
    }
    if cursor + 1 == tokens.len()
        && let TokenTree::Ident(ident) = &tokens[cursor]
    {
        let name = super::cfg_scan::ident_name(ident);
        if scoped.contains_key(&name) {
            return Some(name);
        }
    }
    None
}

pub(super) fn tokens_mention_any(tokens: &[TokenTree], names: &HashSet<String>) -> bool {
    let mut previous: Option<&TokenTree> = None;
    let mut before_previous: Option<&TokenTree> = None;
    for token in tokens {
        match token {
            TokenTree::Ident(ident) if names.contains(&super::cfg_scan::ident_name(ident)) => {
                let after_dot = matches!(previous, Some(TokenTree::Punct(punct)) if punct.as_char() == '.');
                let after_path = matches!(previous, Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                    && matches!(before_previous, Some(TokenTree::Punct(punct)) if punct.as_char() == ':');
                if !after_dot && !after_path {
                    return true;
                }
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if tokens_mention_any(&inner, names) {
                    return true;
                }
            }
            _ => {}
        }
        before_previous = previous;
        previous = Some(token);
    }
    false
}

pub(super) fn rhs_mentions_unknown(tokens: &[TokenTree], scoped: &HashMap<String, String>) -> bool {
    let mut previous: Option<&TokenTree> = None;
    let mut before_previous: Option<&TokenTree> = None;
    for token in tokens {
        match token {
            TokenTree::Ident(ident) => {
                let after_dot = matches!(previous, Some(TokenTree::Punct(punct)) if punct.as_char() == '.');
                let after_path = matches!(previous, Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                    && matches!(before_previous, Some(TokenTree::Punct(punct)) if punct.as_char() == ':');
                if !after_dot
                    && !after_path
                    && scoped.get(&super::cfg_scan::ident_name(ident)).is_some_and(|value| {
                        value.contains(super::proc_macro_strings::UNKNOWN_BUILDER)
                            || value.contains(super::proc_macro_text::UNKNOWN_FORMAT)
                    })
                {
                    return true;
                }
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if rhs_mentions_unknown(&inner, scoped) {
                    return true;
                }
            }
            _ => {}
        }
        before_previous = previous;
        previous = Some(token);
    }
    false
}
