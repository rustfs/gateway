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

//! Format-string and conditional-expression folding for proc-macro string evaluation.
//!
//! Responsible for: `format!`/`format_args!` placeholder simulation, named/captured arguments, and
//! equal-branch `if` expression folding. NOT responsible for: builders, string literals, token
//! scanning, or risk classification. Upstream: token slices and `ScanContext`. Downstream:
//! `proc_macro_strings.rs`.

use std::collections::HashMap;

use proc_macro2::{Delimiter, TokenTree};

use super::proc_macro_strings::{PARAM_TOKEN, ScanContext, UNKNOWN_BUILDER, evaluate_string_expr};
use super::proc_macro_text::UNKNOWN_FORMAT;

pub(super) fn evaluate_format_parts(
    parts: &[Vec<TokenTree>],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    depth: usize,
) -> Option<String> {
    let fmt = evaluate_string_expr(parts.first()?, context, locals, depth + 1)?;
    let mut values = Vec::new();
    let mut named = HashMap::new();
    for part in parts.iter().skip(1) {
        if part.len() >= 3
            && let TokenTree::Ident(ident) = &part[0]
            && matches!(&part[1], TokenTree::Punct(punct) if punct.as_char() == '=')
        {
            let key = super::cfg_scan::ident_name(ident);
            let value = evaluate_string_expr(&part[2..], context, locals, depth + 1);
            named.insert(key, value);
        } else {
            values.push(evaluate_string_expr(part, context, locals, depth + 1));
        }
    }
    Some(simulate_format(&fmt, &values, &named, context, locals))
}

pub(super) fn evaluate_if_expr(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    depth: usize,
) -> Option<String> {
    let mut index = 1usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Group(group) if group.delimiter() == Delimiter::Brace) {
            break;
        }
        index += 1;
    }
    let Some(TokenTree::Group(then_group)) = tokens.get(index) else {
        return None;
    };
    if !matches!(tokens.get(index + 1), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "else") {
        return None;
    }
    let Some(TokenTree::Group(else_group)) = tokens.get(index + 2) else {
        return None;
    };
    let then_tokens: Vec<TokenTree> = then_group.stream().into_iter().collect();
    let else_tokens: Vec<TokenTree> = else_group.stream().into_iter().collect();
    let then_value = evaluate_string_expr(&strip_trailing_semicolon(&then_tokens), context, locals, depth + 1)?;
    let else_value = evaluate_string_expr(&strip_trailing_semicolon(&else_tokens), context, locals, depth + 1)?;
    (then_value == else_value).then_some(then_value)
}

fn strip_trailing_semicolon(tokens: &[TokenTree]) -> Vec<TokenTree> {
    let mut out = tokens.to_vec();
    if matches!(out.last(), Some(TokenTree::Punct(punct)) if punct.as_char() == ';') {
        out.pop();
    }
    out
}

pub(super) fn simulate_format(
    fmt: &str,
    args: &[Option<String>],
    named: &HashMap<String, Option<String>>,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> String {
    let mut output = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut index = 0usize;
    let mut next_arg = 0usize;
    while index < chars.len() {
        match chars[index] {
            '{' => {
                if chars.get(index + 1) == Some(&'{') {
                    output.push('{');
                    index += 2;
                    continue;
                }
                let Some(relative_end) = chars[index + 1..].iter().position(|ch| *ch == '}') else {
                    output.push('{');
                    index += 1;
                    continue;
                };
                let end = index + 1 + relative_end;
                let placeholder: String = chars[index + 1..end].iter().collect();
                let position = placeholder.split(':').next().unwrap_or("");
                let value = if position.is_empty() {
                    let current = next_arg;
                    next_arg += 1;
                    args.get(current).cloned().flatten()
                } else if position.chars().all(|ch| ch.is_ascii_digit()) {
                    position
                        .parse::<usize>()
                        .ok()
                        .and_then(|position| args.get(position).cloned().flatten())
                } else {
                    named
                        .get(position)
                        .cloned()
                        .flatten()
                        .or_else(|| context.resolve(position, locals))
                };
                if let Some(value) = value {
                    if value.contains(UNKNOWN_BUILDER) || value.contains(PARAM_TOKEN) || value.contains(UNKNOWN_FORMAT) {
                        output.push_str(UNKNOWN_FORMAT);
                    } else {
                        output.push_str(&value);
                    }
                } else {
                    output.push_str(UNKNOWN_FORMAT);
                }
                index = end + 1;
            }
            '}' => {
                output.push('}');
                index += if chars.get(index + 1) == Some(&'}') { 2 } else { 1 };
            }
            ch => {
                output.push(ch);
                index += 1;
            }
        }
    }
    output
}
