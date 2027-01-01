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

//! Composite literal/destructuring value extraction for proc-macro source scanning.
//!
//! Responsible for: folding tuple, array, and struct literals into per-field values, resolving
//! composite variable/clone expressions, and mapping destructuring patterns onto those fields.
//! NOT responsible for: token scanning, taint-set propagation, scope snapshots, or source
//! traversal. Upstream: token expressions and `ScopeState`. Downstream: `proc_macro_taint.rs` and
//! `proc_macro_flow.rs`.

use std::collections::{HashMap, HashSet};

use proc_macro2::{Delimiter, TokenTree};

use super::super::proc_macro_strings::{
    PARAM_TOKEN, ScanContext, UNKNOWN_BUILDER, evaluate_string_expr, parse_method_call, split_commas,
};
use super::super::proc_macro_text::{UNKNOWN_FORMAT, value_is_risky_text};
use super::{
    CompositeValue, ValueSlot, collect_pattern_bindings, let_rhs_range, rhs_has_unknown_call, rhs_mentions_unknown,
    split_pattern_and_type, tokens_mention_any,
};

fn simple_path_prefix(tokens: &[TokenTree]) -> bool {
    let Some(TokenTree::Ident(first)) = tokens.first() else {
        return false;
    };
    if matches!(
        super::super::cfg_scan::ident_name(first).as_str(),
        "if" | "match" | "while" | "for" | "loop" | "unsafe" | "async" | "move" | "return" | "else"
    ) {
        return false;
    }
    let mut index = 1usize;
    while index < tokens.len() {
        if !matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ':') {
            return false;
        }
        if !matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':') {
            return false;
        }
        if !matches!(tokens.get(index + 2), Some(TokenTree::Ident(_))) {
            return false;
        }
        index += 3;
    }
    true
}

fn struct_literal_group(tokens: &[TokenTree]) -> Option<&proc_macro2::Group> {
    let Some(TokenTree::Group(group)) = tokens.last() else {
        return None;
    };
    if group.delimiter() != Delimiter::Brace || tokens.len() < 2 {
        return None;
    }
    simple_path_prefix(&tokens[..tokens.len() - 1]).then_some(group)
}

fn single_colon_index(tokens: &[TokenTree]) -> Option<usize> {
    for (index, token) in tokens.iter().enumerate() {
        if matches!(token, TokenTree::Punct(punct) if punct.as_char() == ':') {
            let previous_colon =
                index > 0 && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':');
            let next_colon = matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':');
            if !previous_colon && !next_colon {
                return Some(index);
            }
        }
    }
    None
}

fn field_name(tokens: &[TokenTree]) -> Option<String> {
    tokens.iter().rev().find_map(|token| match token {
        TokenTree::Ident(ident) => Some(super::super::cfg_scan::ident_name(ident)),
        _ => None,
    })
}

fn is_plain_scalar_literal(tokens: &[TokenTree]) -> bool {
    match tokens {
        [TokenTree::Literal(literal)] => {
            let text = literal.to_string();
            text.chars().next().is_some_and(|ch| ch.is_ascii_digit()) || text.starts_with('\'') || text.starts_with('b')
        }
        [TokenTree::Ident(ident)] => matches!(super::super::cfg_scan::ident_name(ident).as_str(), "true" | "false"),
        _ => false,
    }
}

pub(in crate::dto_path_guard) fn slot_for_expression(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    tainted: &HashSet<String>,
) -> ValueSlot {
    if is_plain_scalar_literal(tokens) {
        return ValueSlot {
            value: Some(String::new()),
            risky: false,
            composite: None,
        };
    }
    let risky_base = tokens_mention_any(tokens, tainted) || rhs_has_unknown_call(tokens) || rhs_mentions_unknown(tokens, locals);
    match evaluate_string_expr(tokens, context, locals, 0) {
        Some(value) => {
            let marker = value.contains(UNKNOWN_BUILDER)
                || value.contains(PARAM_TOKEN)
                || value.contains(UNKNOWN_FORMAT)
                || value_is_risky_text(&value);
            ValueSlot {
                value: Some(value),
                risky: risky_base || marker,
                composite: None,
            }
        }
        None => ValueSlot {
            value: None,
            risky: risky_base,
            composite: None,
        },
    }
}

fn slot_for_composite_field(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    tainted: &HashSet<String>,
) -> ValueSlot {
    let mut slot = slot_for_expression(tokens, context, locals, tainted);
    slot.composite = literal_composite(tokens, context, locals, tainted).map(Box::new);
    slot
}

fn composite_parts(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    tainted: &HashSet<String>,
) -> Option<Vec<ValueSlot>> {
    let split = split_commas(tokens);
    let mut parts: Vec<&[TokenTree]> = split.iter().map(Vec::as_slice).collect();
    if parts.last().is_some_and(|part| part.is_empty()) {
        parts.pop();
    }
    if parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    Some(
        parts
            .iter()
            .map(|part| slot_for_composite_field(part, context, locals, tainted))
            .collect(),
    )
}

/// Parses a tuple, array, or struct literal into its per-field folded values.
pub(in crate::dto_path_guard) fn literal_composite(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    tainted: &HashSet<String>,
) -> Option<CompositeValue> {
    if let [TokenTree::Group(group)] = tokens {
        match group.delimiter() {
            Delimiter::Bracket => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                return composite_parts(&inner, context, locals, tainted).map(CompositeValue::Array);
            }
            Delimiter::Parenthesis => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if split_commas(&inner).len() <= 1 {
                    return None;
                }
                return composite_parts(&inner, context, locals, tainted).map(CompositeValue::Tuple);
            }
            _ => {}
        }
    }
    let group = struct_literal_group(tokens)?;
    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
    let mut fields = Vec::new();
    for part in split_commas(&inner) {
        if part.is_empty() {
            continue;
        }
        let (name, value_tokens) = match single_colon_index(&part) {
            Some(colon) => {
                let name = field_name(&part[..colon])?;
                (name, part[colon + 1..].to_vec())
            }
            None => {
                let name = field_name(&part)?;
                if part.len() > 1 {
                    return None;
                }
                (name, part.clone())
            }
        };
        if value_tokens.is_empty() {
            return None;
        }
        fields.push((name, slot_for_composite_field(&value_tokens, context, locals, tainted)));
    }
    (!fields.is_empty()).then_some(CompositeValue::Struct(fields))
}

/// Resolves a composite value from a literal, a bound composite variable, or a clone-like copy of
/// one.
pub(in crate::dto_path_guard) fn composite_from_expression(
    tokens: &[TokenTree],
    composites: &HashMap<String, CompositeValue>,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    tainted: &HashSet<String>,
) -> Option<CompositeValue> {
    if let Some(composite) = literal_composite(tokens, context, locals, tainted) {
        return Some(composite);
    }
    if let [TokenTree::Ident(ident)] = tokens {
        return composites.get(&super::super::cfg_scan::ident_name(ident)).cloned();
    }
    if let Some((receiver, method, arguments)) = parse_method_call(tokens)
        && arguments.is_empty()
        && matches!(method.as_str(), "clone" | "to_owned" | "to_vec" | "as_slice")
        && let [TokenTree::Ident(ident)] = receiver
    {
        return composites.get(&super::super::cfg_scan::ident_name(ident)).cloned();
    }
    None
}

fn bind_pattern_slots_into(
    pattern: &[TokenTree],
    composite: Option<&CompositeValue>,
    fallback: &ValueSlot,
    out: &mut Vec<(String, ValueSlot)>,
) {
    let mut pattern_tokens = pattern;
    while matches!(
        pattern_tokens.first(),
        Some(TokenTree::Punct(punct)) if matches!(punct.as_char(), '&' | '*')
    ) {
        pattern_tokens = &pattern_tokens[1..];
    }
    if let [TokenTree::Group(group)] = pattern_tokens {
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        let parts: Vec<Vec<TokenTree>> = {
            let mut parts = split_commas(&inner);
            if parts.last().is_some_and(|part| part.is_empty()) {
                parts.pop();
            }
            parts
        };
        match group.delimiter() {
            Delimiter::Parenthesis => {
                if let Some(CompositeValue::Tuple(fields)) = composite {
                    let mut any = false;
                    for (index, part) in parts.iter().enumerate() {
                        if part.is_empty() {
                            continue;
                        }
                        any = true;
                        let slot = fields.get(index).unwrap_or(fallback);
                        bind_pattern_slots_into(part, slot.composite.as_deref(), slot, out);
                    }
                    if any {
                        return;
                    }
                }
            }
            Delimiter::Bracket => {
                if let Some(CompositeValue::Array(fields)) = composite {
                    let mut any = false;
                    for (index, part) in parts.iter().enumerate() {
                        if part.is_empty() {
                            continue;
                        }
                        any = true;
                        let slot = fields.get(index).unwrap_or(fallback);
                        bind_pattern_slots_into(part, slot.composite.as_deref(), slot, out);
                    }
                    if any {
                        return;
                    }
                }
            }
            _ => {}
        }
    }
    if let Some((group, _prefix)) = struct_pattern_shape(pattern_tokens) {
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        let mut any = false;
        for part in split_commas(&inner) {
            if part.is_empty() {
                continue;
            }
            match single_colon_index(&part) {
                Some(colon) => {
                    let Some(name) = field_name(&part[..colon]) else {
                        continue;
                    };
                    any = true;
                    let slot = match composite {
                        Some(CompositeValue::Struct(fields)) => fields
                            .iter()
                            .find(|(field, _)| *field == name)
                            .map(|(_, slot)| slot)
                            .unwrap_or(fallback),
                        _ => fallback,
                    };
                    bind_pattern_slots_into(&part[colon + 1..], slot.composite.as_deref(), slot, out);
                }
                None => {
                    if part
                        .iter()
                        .all(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == '.'))
                    {
                        continue;
                    }
                    let Some(name) = field_name(&part) else {
                        continue;
                    };
                    any = true;
                    let slot = match composite {
                        Some(CompositeValue::Struct(fields)) => fields
                            .iter()
                            .find(|(field, _)| *field == name)
                            .map(|(_, slot)| slot)
                            .unwrap_or(fallback),
                        _ => fallback,
                    };
                    let mut names = Vec::new();
                    collect_pattern_bindings(&part, &mut names);
                    if names.is_empty() {
                        names.push(name);
                    }
                    for binding in names {
                        out.push((binding, slot.clone()));
                    }
                }
            }
        }
        if any {
            return;
        }
    }
    let mut names = Vec::new();
    collect_pattern_bindings(pattern_tokens, &mut names);
    for name in names {
        out.push((name, fallback.clone()));
    }
}

fn struct_pattern_shape(pattern: &[TokenTree]) -> Option<(&proc_macro2::Group, Vec<TokenTree>)> {
    let Some(TokenTree::Group(group)) = pattern.last() else {
        return None;
    };
    if group.delimiter() != Delimiter::Brace || pattern.len() < 2 {
        return None;
    }
    let prefix = pattern[..pattern.len() - 1].to_vec();
    simple_path_prefix(&prefix).then_some((group, prefix))
}

pub(in crate::dto_path_guard) fn bind_pattern_slots(
    pattern: &[TokenTree],
    composite: Option<&CompositeValue>,
    fallback: &ValueSlot,
) -> Vec<(String, ValueSlot)> {
    let mut out = Vec::new();
    bind_pattern_slots_into(pattern, composite, fallback, &mut out);
    out
}

pub(in crate::dto_path_guard) fn let_pattern_tokens(tokens: &[TokenTree], index: usize) -> Option<&[TokenTree]> {
    let (rhs_start, _) = let_rhs_range(tokens, index)?;
    let equals = rhs_start.checked_sub(1)?;
    if equals <= index + 1 {
        return None;
    }
    Some(split_pattern_and_type(&tokens[index + 1..equals]))
}

/// Returns the root identifier of an expression chain (used to detect iteration over a tracked
/// safe collection).
pub(in crate::dto_path_guard) fn expression_root_ident(tokens: &[TokenTree]) -> Option<String> {
    match tokens.first()? {
        TokenTree::Ident(ident) => Some(super::super::cfg_scan::ident_name(ident)),
        TokenTree::Punct(punct) if punct.as_char() == '&' => expression_root_ident(&tokens[1..]),
        _ => None,
    }
}
