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

//! Sink classification and literal-risk helpers for proc-macro string analysis.
//!
//! Responsible for: deciding parse/diagnostic macro contexts and evaluating receiver/expression
//! text against risky markers, including builder-taint sentinels, parse-sink receiver analysis, and
//! function-body tail classification. NOT responsible for: string folding, token scanning, or
//! proc-macro file traversal. Upstream: token expressions and local value maps. Downstream:
//! `proc_macro_strings.rs` and `proc_macro_scan.rs`.

use std::collections::HashMap;

use proc_macro2::{Delimiter, TokenTree};

use super::proc_macro_strings::{PARAM_TOKEN, ScanContext, evaluate_string_expr};
use super::proc_macro_text::{SynthesisSummary, UNKNOWN_FORMAT, value_is_risky_text};

pub(super) fn is_parse_sink_name(name: &str) -> bool {
    matches!(name, "parse_str" | "parse2" | "from_str")
}

pub(super) fn is_diagnostic_macro(name: &str) -> bool {
    matches!(
        name,
        "panic"
            | "compile_error"
            | "unreachable"
            | "todo"
            | "unimplemented"
            | "eprintln"
            | "println"
            | "eprint"
            | "print"
            | "dbg"
            | "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "error"
            | "warn"
            | "info"
            | "trace"
    )
}

fn contains_risky_literal(tokens: &[TokenTree], context: &ScanContext<'_>, locals: &HashMap<String, String>) -> bool {
    for token in tokens {
        match token {
            TokenTree::Literal(literal) => {
                if super::proc_macro_strings::literal_text(literal).is_some_and(|value| value_is_risky_text(&value)) {
                    return true;
                }
            }
            TokenTree::Ident(ident) => {
                let name = super::cfg_scan::ident_name(ident);
                if context
                    .resolve(&name, locals)
                    .is_some_and(|value| value.contains(UNKNOWN_FORMAT) || value_is_risky_text(&value))
                {
                    return true;
                }
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if contains_risky_literal(&inner, context, locals) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

pub(super) fn expression_risky_text(tokens: &[TokenTree], context: &ScanContext<'_>, locals: &HashMap<String, String>) -> bool {
    if let Some(value) = evaluate_string_expr(tokens, context, locals, 0) {
        return value_is_risky_text(&value);
    }
    contains_risky_literal(tokens, context, locals)
}

/// Classifies a `return` expression. Returning a raw input-parameter stream unchanged is the
/// common benign passthrough shape; any transformed or synthesized value keeps the normal
/// risky-text classification.
pub(super) fn return_expression_is_risky(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    scoped: &HashMap<String, String>,
) -> bool {
    if evaluate_string_expr(tokens, context, scoped, 0).is_some_and(|value| value == PARAM_TOKEN) {
        return false;
    }
    expression_risky_text(tokens, context, scoped)
}

/// Evaluates a parse-sink argument or receiver. Anything not provably a safe folded string is
/// treated as risky, including unresolved calls, method chains, and tainted parameters.
pub(super) fn sink_expression_is_risky(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> bool {
    if tokens.is_empty() {
        return false;
    }
    match evaluate_string_expr(tokens, context, locals, 0) {
        Some(value) => value_is_risky_text(&value),
        None => true,
    }
}

fn receiver_start(tokens: &[TokenTree], dot_index: usize) -> usize {
    let mut start = dot_index;
    while start > 0 {
        match &tokens[start - 1] {
            TokenTree::Punct(punct) if matches!(punct.as_char(), ';' | ',' | '=' | '{' | '}' | '|') => break,
            TokenTree::Ident(ident)
                if matches!(
                    super::cfg_scan::ident_name(ident).as_str(),
                    "let" | "return" | "if" | "else" | "match" | "in" | "for" | "while" | "fn" | "pub" | "const" | "static"
                ) =>
            {
                break;
            }
            TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => break,
            _ => start -= 1,
        }
    }
    start
}

pub(super) fn note_parse_sink(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    scoped: &HashMap<String, String>,
    summary: &mut SynthesisSummary,
) {
    if index == 0 || !matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == '.') {
        return;
    }
    let dot_index = index - 1;
    let start = receiver_start(tokens, dot_index);
    let receiver = &tokens[start..dot_index];
    if start < dot_index && sink_expression_is_risky(receiver, context, scoped) {
        summary.risky = true;
    }
}

/// Classifies the tail expression of a brace body. Parameter tokens are not themselves risky
/// (returning the input stream unchanged is the common benign macro shape).
pub(super) fn tail_risky(tokens: &[TokenTree], context: &ScanContext<'_>, scoped: &HashMap<String, String>) -> bool {
    if let Some(TokenTree::Ident(ident)) = tokens.last() {
        let name = super::cfg_scan::ident_name(ident);
        if let Some(value) = scoped.get(&name)
            && value != PARAM_TOKEN
            && value_is_risky_text(value)
        {
            return true;
        }
    }
    let tail_start = tokens
        .iter()
        .rposition(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == ';'))
        .map_or(0, |position| position + 1);
    if tail_start >= tokens.len() {
        return false;
    }
    let tail = &tokens[tail_start..];
    match evaluate_string_expr(tail, context, scoped, 0) {
        Some(value) => value != PARAM_TOKEN && value_is_risky_text(&value),
        None => {
            let starts_if_match = matches!(tail.first(), Some(TokenTree::Ident(ident))
                if matches!(super::cfg_scan::ident_name(ident).as_str(), "if" | "match"));
            if starts_if_match {
                return expression_risky_text(tail, context, scoped);
            }
            let mut leading = Vec::new();
            if let Some(TokenTree::Ident(_)) = tail.first() {
                leading.push(tail[0].clone());
                let mut cursor = 1usize;
                while cursor + 1 < tail.len()
                    && matches!(&tail[cursor], TokenTree::Punct(punct) if punct.as_char() == '.')
                    && matches!(&tail[cursor + 1], TokenTree::Ident(_))
                {
                    if matches!(tail.get(cursor + 2), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
                    {
                        break;
                    }
                    leading.push(tail[cursor].clone());
                    leading.push(tail[cursor + 1].clone());
                    cursor += 2;
                }
            }
            evaluate_string_expr(&leading, context, scoped, 0)
                .is_some_and(|value| value != PARAM_TOKEN && value_is_risky_text(&value))
        }
    }
}
