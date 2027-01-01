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

//! Write-macro, assignment, postfix-chain, and string-builder updates for proc-macro scanning.
//!
//! Responsible for: parsing postfix receiver chains (fields, tuple fields, indexes, method calls),
//! applying `write!`/`writeln!` format updates, plain/append assignments, `let` initializers, and
//! string-builder method updates to tracked bindings. NOT responsible for: string expression
//! evaluation, token scanning, or sink classification. Upstream: token streams and local builder
//! maps. Downstream: `proc_macro_scan.rs`.

use std::collections::HashMap;

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_scan::ident_name;
use super::proc_macro_format::evaluate_format_parts;
use super::proc_macro_strings::{
    BuilderUpdate, ScanContext, UNKNOWN_BUILDER, bracket_index_text, evaluate_string_expr, receiver_ident, split_commas,
};
use super::proc_macro_taint::ScopeState;

pub(super) struct PostfixChain {
    pub(super) end: usize,
    pub(super) key: String,
    pub(super) base: String,
    pub(super) has_suffix: bool,
    pub(super) method: Option<(String, Vec<TokenTree>)>,
}

fn is_tuple_index(literal: &proc_macro2::Literal) -> bool {
    let text = literal.to_string();
    !text.is_empty() && text.chars().all(|ch| ch.is_ascii_digit())
}

pub(super) fn postfix_chain(tokens: &[TokenTree], start: usize) -> Option<PostfixChain> {
    let TokenTree::Ident(root) = tokens.get(start)? else {
        return None;
    };
    let base = ident_name(root);
    let mut key = base.clone();
    let mut has_suffix = false;
    let mut cursor = start + 1;
    let mut method = None;
    loop {
        match tokens.get(cursor) {
            Some(TokenTree::Punct(punct)) if punct.as_char() == '.' => match tokens.get(cursor + 1) {
                Some(TokenTree::Ident(field)) => {
                    let name = ident_name(field);
                    if matches!(tokens.get(cursor + 2), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
                        && let Some(TokenTree::Group(group)) = tokens.get(cursor + 2)
                    {
                        method = Some((name, group.stream().into_iter().collect()));
                        cursor += 3;
                        break;
                    }
                    key.push('.');
                    key.push_str(&name);
                    has_suffix = true;
                    cursor += 2;
                }
                Some(TokenTree::Literal(literal)) if is_tuple_index(literal) => {
                    key.push('.');
                    key.push_str(&literal.to_string());
                    has_suffix = true;
                    cursor += 2;
                }
                _ => break,
            },
            Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                key.push('[');
                key.push_str(&bracket_index_text(&inner));
                key.push(']');
                has_suffix = true;
                cursor += 1;
            }
            _ => break,
        }
    }
    Some(PostfixChain {
        end: cursor,
        key,
        base,
        has_suffix,
        method,
    })
}

/// True when the identifier at `index` begins an expression chain rather than being a field,
/// path segment, or binding name.
pub(super) fn chain_root(tokens: &[TokenTree], index: usize) -> bool {
    if !matches!(tokens.get(index), Some(TokenTree::Ident(_))) {
        return false;
    }
    if index > 0 && matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == '.') {
        return false;
    }
    if index >= 2
        && matches!(&tokens[index - 2], TokenTree::Punct(punct) if punct.as_char() == ':')
        && matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == ':')
    {
        return false;
    }
    if index > 0
        && matches!(&tokens[index - 1], TokenTree::Ident(previous)
            if matches!(ident_name(previous).as_str(), "let" | "mut" | "ref"))
    {
        return false;
    }
    true
}

pub(super) fn chain_assignment_op(tokens: &[TokenTree], end: usize) -> Option<(bool, usize)> {
    match tokens.get(end) {
        Some(TokenTree::Punct(punct)) if punct.as_char() == '=' => {
            if matches!(tokens.get(end + 1), Some(TokenTree::Punct(next)) if matches!(next.as_char(), '=' | '>')) {
                return None;
            }
            Some((false, end + 1))
        }
        Some(TokenTree::Punct(punct)) if punct.as_char() == '+' => {
            if matches!(tokens.get(end + 1), Some(TokenTree::Punct(next)) if next.as_char() == '=') {
                Some((true, end + 2))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(super) fn apply_method_at(
    receiver_name: &str,
    method: &str,
    arguments: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<BuilderUpdate> {
    if !is_string_mutator(method) {
        return None;
    }
    let Some(current) = locals.get(receiver_name) else {
        return Some(BuilderUpdate::Failed(receiver_name.to_string()));
    };
    let parts = split_commas(arguments);
    match apply_string_method(current, method, &parts, context, locals) {
        Some(value) => Some(BuilderUpdate::Updated(receiver_name.to_string(), value)),
        None => Some(BuilderUpdate::Failed(receiver_name.to_string())),
    }
}

pub(super) fn apply_builder_update(update: Option<BuilderUpdate>, scope: &mut ScopeState) {
    match update {
        Some(BuilderUpdate::Updated(binding, value)) => {
            let value = if value.contains(UNKNOWN_BUILDER) {
                UNKNOWN_BUILDER.to_string()
            } else {
                value
            };
            scope.values.insert(binding, value);
        }
        Some(BuilderUpdate::Failed(binding)) => {
            scope.values.insert(binding, UNKNOWN_BUILDER.to_string());
        }
        None => {}
    }
}

pub(super) fn write_macro_update(
    name: &str,
    arguments: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<BuilderUpdate> {
    if !matches!(name, "write" | "writeln") {
        return None;
    }
    let parts = split_commas(arguments);
    let receiver = receiver_ident(parts.first()?)?;
    let Some(current) = locals.get(&receiver) else {
        return Some(BuilderUpdate::Failed(receiver));
    };
    let appended = evaluate_format_parts(&parts[1..], context, locals, 0);
    match appended {
        Some(value) => {
            let newline = if name == "writeln" { "\n" } else { "" };
            Some(BuilderUpdate::Updated(receiver, format!("{current}{value}{newline}")))
        }
        None => Some(BuilderUpdate::Failed(receiver)),
    }
}

pub(super) fn apply_assignment(
    receiver_name: &str,
    append: bool,
    rhs: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<BuilderUpdate> {
    if rhs.is_empty() {
        return None;
    }
    let value = evaluate_string_expr(rhs, context, locals, 0);
    let current = locals.get(receiver_name).cloned();
    let updated = match (append, current, value) {
        (true, Some(current), Some(value)) => format!("{current}{value}"),
        (true, _, _) => return Some(BuilderUpdate::Failed(receiver_name.to_string())),
        (false, _, Some(value)) => value,
        (false, _, None) => return Some(BuilderUpdate::Failed(receiver_name.to_string())),
    };
    Some(BuilderUpdate::Updated(receiver_name.to_string(), updated))
}

pub(super) fn parse_let_binding(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<(String, String)> {
    if !matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if ident_name(ident) == "let") {
        return None;
    }
    let mut cursor = index + 1;
    if matches!(tokens.get(cursor), Some(TokenTree::Ident(ident)) if matches!(ident_name(ident).as_str(), "mut" | "ref")) {
        cursor += 1;
    }
    let TokenTree::Ident(name) = tokens.get(cursor)? else {
        return None;
    };
    cursor += 1;
    match tokens.get(cursor) {
        Some(TokenTree::Punct(punct)) if punct.as_char() == '=' => {
            if matches!(tokens.get(cursor + 1), Some(TokenTree::Punct(next)) if matches!(next.as_char(), '=' | '>')) {
                return None;
            }
            cursor += 1;
        }
        Some(TokenTree::Punct(punct)) if punct.as_char() == ':' => {
            if matches!(tokens.get(cursor + 1), Some(TokenTree::Punct(next)) if next.as_char() == ':') {
                return None;
            }
            cursor += 1;
            let mut angle_depth = 0usize;
            let mut found = false;
            while cursor < tokens.len() {
                match &tokens[cursor] {
                    TokenTree::Punct(punct) if punct.as_char() == '<' => angle_depth += 1,
                    TokenTree::Punct(punct) if punct.as_char() == '>' => angle_depth = angle_depth.saturating_sub(1),
                    TokenTree::Punct(punct) if punct.as_char() == '=' && angle_depth == 0 => {
                        if matches!(tokens.get(cursor + 1), Some(TokenTree::Punct(next)) if matches!(next.as_char(), '=' | '>')) {
                            return None;
                        }
                        cursor += 1;
                        found = true;
                        break;
                    }
                    TokenTree::Punct(punct) if punct.as_char() == ';' => return None,
                    _ => {}
                }
                cursor += 1;
            }
            if !found {
                return None;
            }
        }
        _ => return None,
    }
    let start = cursor;
    let mut end = start;
    while end < tokens.len() && !matches!(&tokens[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
        end += 1;
    }
    if end >= tokens.len() {
        return None;
    }
    let value = evaluate_string_expr(&tokens[start..end], context, locals, 0)?;
    Some((ident_name(name), value))
}

pub(super) fn is_string_mutator(method: &str) -> bool {
    matches!(
        method,
        "push_str"
            | "push"
            | "insert_str"
            | "insert"
            | "replace_range"
            | "extend"
            | "extend_from_slice"
            | "write_fmt"
            | "write_str"
            | "write_char"
            | "write"
            | "writeln"
            | "clone_from"
    )
}

fn parse_range_parts(tokens: &[TokenTree]) -> Option<(Vec<TokenTree>, Vec<TokenTree>)> {
    let mut dots = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        if matches!(token, TokenTree::Punct(punct) if punct.as_char() == '.') {
            dots.push(index);
        }
    }
    if dots.len() != 2 || dots[1] != dots[0] + 1 {
        return None;
    }
    Some((tokens[..dots[0]].to_vec(), tokens[dots[1] + 1..].to_vec()))
}

fn byte_index_for_char(value: &str, char_index: usize) -> Option<usize> {
    if char_index == value.chars().count() {
        return Some(value.len());
    }
    value.char_indices().nth(char_index).map(|(index, _)| index)
}

fn evaluate_usize(tokens: &[TokenTree], context: &ScanContext<'_>, locals: &HashMap<String, String>) -> Option<usize> {
    let value = evaluate_string_expr(tokens, context, locals, 0)?;
    value.trim().parse::<usize>().ok()
}

fn apply_string_method(
    current: &str,
    method: &str,
    parts: &[Vec<TokenTree>],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<String> {
    match method {
        "push_str" | "push" | "extend_from_slice" | "write_str" | "write_char" | "write" => {
            let appended = evaluate_string_expr(parts.first()?, context, locals, 0)?;
            Some(format!("{current}{appended}"))
        }
        "writeln" => {
            let appended = evaluate_string_expr(parts.first()?, context, locals, 0)?;
            Some(format!("{current}{appended}\n"))
        }
        "clone_from" => evaluate_string_expr(parts.first()?, context, locals, 0),
        "extend" => {
            let values = super::proc_macro_strings::evaluate_element_list(parts.first()?, context, locals, 0)?;
            Some(format!("{current}{}", values.concat()))
        }
        "insert_str" | "insert" => {
            let index = evaluate_usize(parts.first()?, context, locals)?;
            let value = evaluate_string_expr(parts.get(1)?, context, locals, 0)?;
            let byte = byte_index_for_char(current, index)?;
            let mut updated = current.to_string();
            updated.insert_str(byte, &value);
            Some(updated)
        }
        "replace_range" => {
            let (start_tokens, end_tokens) = parse_range_parts(parts.first()?)?;
            let char_count = current.chars().count();
            let start = if start_tokens.is_empty() {
                0
            } else {
                evaluate_usize(&start_tokens, context, locals)?
            };
            let end = if end_tokens.is_empty() {
                char_count
            } else {
                evaluate_usize(&end_tokens, context, locals)?
            };
            let replacement = evaluate_string_expr(parts.get(1)?, context, locals, 0)?;
            if start > end || end > char_count {
                return None;
            }
            let start_byte = byte_index_for_char(current, start)?;
            let end_byte = byte_index_for_char(current, end)?;
            let mut updated = current.to_string();
            updated.replace_range(start_byte..end_byte, &replacement);
            Some(updated)
        }
        "write_fmt" => {
            let appended = evaluate_string_expr(parts.first()?, context, locals, 0)?;
            Some(format!("{current}{appended}"))
        }
        _ => None,
    }
}

pub(super) fn parenthesized_string_method_update(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<BuilderUpdate> {
    let TokenTree::Group(parenthesized) = tokens.get(index)? else {
        return None;
    };
    if parenthesized.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let inner: Vec<TokenTree> = parenthesized.stream().into_iter().collect();
    let [TokenTree::Ident(receiver)] = inner.as_slice() else {
        return None;
    };
    let TokenTree::Punct(dot) = tokens.get(index + 1)? else {
        return None;
    };
    if dot.as_char() != '.' {
        return None;
    }
    let TokenTree::Ident(method) = tokens.get(index + 2)? else {
        return None;
    };
    let TokenTree::Group(group) = tokens.get(index + 3)? else {
        return None;
    };
    apply_method_at(
        &ident_name(receiver),
        &ident_name(method),
        &group.stream().into_iter().collect::<Vec<_>>(),
        context,
        locals,
    )
}

pub(super) fn ufcs_string_update(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<BuilderUpdate> {
    let (_, segments, arguments) = super::proc_macro_strings::parse_path_call_at(tokens, index)?;
    let method = segments.last()?;
    if !is_string_mutator(method) {
        return None;
    }
    let parts = split_commas(&arguments);
    let receiver = receiver_ident(parts.first()?)?;
    let Some(current) = locals.get(&receiver) else {
        return Some(BuilderUpdate::Failed(receiver));
    };
    let rest = &parts[1..];
    match apply_string_method(current, method, rest, context, locals) {
        Some(value) => Some(BuilderUpdate::Updated(receiver.clone(), value)),
        None => Some(BuilderUpdate::Failed(receiver)),
    }
}
