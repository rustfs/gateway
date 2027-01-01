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

use super::proc_macro_strings::{PARAM_TOKEN, ScanContext, evaluate_string_expr, parse_path_call_at, split_commas};
use super::proc_macro_text::{MacroAliases, SynthesisSummary, UNKNOWN_FORMAT, value_is_risky_text};
use super::proc_macro_tokens::is_risky_ident_name;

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

fn is_trusted_quote_macro(name: &str, aliases: &MacroAliases) -> bool {
    name == "quote" || name == "quote_spanned" || aliases.is_quote_like(name)
}

fn contains_risky_literal(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    aliases: &MacroAliases,
) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Literal(literal) => {
                if super::proc_macro_strings::literal_text(literal).is_some_and(|value| value_is_risky_text(&value)) {
                    return true;
                }
            }
            TokenTree::Ident(ident) => {
                let name = super::cfg_scan::ident_name(ident);
                if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && matches!(tokens.get(index + 2), Some(TokenTree::Group(_)))
                {
                    if is_trusted_quote_macro(&name, aliases) {
                        index += 3;
                        continue;
                    }
                    if is_diagnostic_macro(&name) && name != "dbg" {
                        index += 3;
                        continue;
                    }
                }
                if context
                    .resolve(&name, locals)
                    .is_some_and(|value| value.contains(UNKNOWN_FORMAT) || value_is_risky_text(&value))
                {
                    return true;
                }
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if contains_risky_literal(&inner, context, locals, aliases) {
                    return true;
                }
            }
            _ => {}
        }
        index += 1;
    }
    false
}

pub(super) fn expression_risky_text(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    aliases: &MacroAliases,
) -> bool {
    if let Some(value) = evaluate_string_expr(tokens, context, locals, 0) {
        return value_is_risky_text(&value);
    }
    contains_risky_literal(tokens, context, locals, aliases)
}

/// Classifies a `return` expression. Returning a raw input-parameter stream unchanged is the
/// common benign passthrough shape; any transformed or synthesized value keeps the normal
/// risky-text classification.
pub(super) fn return_expression_is_risky(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    scoped: &HashMap<String, String>,
    aliases: &MacroAliases,
) -> bool {
    if evaluate_string_expr(tokens, context, scoped, 0).is_some_and(|value| value == PARAM_TOKEN) {
        return false;
    }
    expression_risky_text(tokens, context, scoped, aliases)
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
    if index > 0 && matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == '.') {
        let dot_index = index - 1;
        let start = receiver_start(tokens, dot_index);
        let receiver = &tokens[start..dot_index];
        if start < dot_index && sink_expression_is_risky(receiver, context, scoped) {
            summary.risky = true;
        }
        return;
    }
    // UFCS forms such as `str::parse::<TokenStream>(...)`, `<str>::parse(...)`, and
    // `String::parse(...)`: the callee is reached through a `::` path separator.
    if index >= 2
        && matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == ':')
        && matches!(&tokens[index - 2], TokenTree::Punct(punct) if punct.as_char() == ':')
        && let Some((_, _, arguments)) = parse_path_call_at(tokens, index)
    {
        for part in split_commas(&arguments) {
            if !part.is_empty() && sink_expression_is_risky(&part, context, scoped) {
                summary.risky = true;
            }
        }
    }
}

fn tail_rest_risky(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    scoped: &HashMap<String, String>,
    parsed: &HashMap<String, bool>,
    aliases: &MacroAliases,
) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Literal(literal) => {
                if super::proc_macro_strings::literal_text(literal).is_some_and(|value| value_is_risky_text(&value)) {
                    return true;
                }
            }
            TokenTree::Ident(ident) => {
                let name = super::cfg_scan::ident_name(ident);
                if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && matches!(tokens.get(index + 2), Some(TokenTree::Group(_)))
                {
                    if is_trusted_quote_macro(&name, aliases) {
                        index += 3;
                        continue;
                    }
                    if is_diagnostic_macro(&name) && name != "dbg" {
                        index += 3;
                        continue;
                    }
                }
                let receiver = matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '.')
                    || matches!(tokens.get(index + 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket);
                if let Some(&benign) = parsed.get(&name) {
                    if !benign {
                        return true;
                    }
                } else if !receiver
                    && context
                        .resolve(&name, scoped)
                        .is_some_and(|value| value.contains(UNKNOWN_FORMAT) || value_is_risky_text(&value))
                {
                    return true;
                }
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if tail_rest_risky(&inner, context, scoped, parsed, aliases) {
                    return true;
                }
            }
            _ => {}
        }
        index += 1;
    }
    false
}

fn tail_expression_risky(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    scoped: &HashMap<String, String>,
    parsed: &HashMap<String, bool>,
    aliases: &MacroAliases,
    depth: usize,
) -> bool {
    if depth > 32 {
        return true;
    }
    let tail_start = tokens
        .iter()
        .rposition(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == ';'))
        .map_or(0, |position| position + 1);
    let tail = &tokens[tail_start..];
    if tail.is_empty() {
        return false;
    }
    let mut cursor = 0usize;
    while cursor < tail.len() {
        let is_loop = matches!(&tail[cursor], TokenTree::Ident(ident)
            if matches!(super::cfg_scan::ident_name(ident).as_str(), "for" | "while" | "loop"));
        if !is_loop {
            break;
        }
        let mut brace = cursor + 1;
        while brace < tail.len() && !matches!(&tail[brace], TokenTree::Group(group) if group.delimiter() == Delimiter::Brace) {
            brace += 1;
        }
        if brace >= tail.len() {
            break;
        }
        if let TokenTree::Group(group) = &tail[brace] {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            if tail_expression_risky(&inner, context, scoped, parsed, aliases, depth + 1) {
                return true;
            }
        }
        cursor = brace + 1;
        while matches!(tail.get(cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == ';') {
            cursor += 1;
        }
    }
    let rest = &tail[cursor..];
    if rest.is_empty() {
        return false;
    }
    if let Some(value) = evaluate_string_expr(rest, context, scoped, 0) {
        return value != PARAM_TOKEN && value_is_risky_text(&value);
    }
    let starts_if_match = matches!(rest.first(), Some(TokenTree::Ident(ident))
        if matches!(super::cfg_scan::ident_name(ident).as_str(), "if" | "match"));
    if starts_if_match {
        return expression_risky_text(rest, context, scoped, aliases);
    }
    tail_rest_risky(rest, context, scoped, parsed, aliases)
}

/// Classifies the tail expression of a brace body. Parameter tokens are not themselves risky
/// (returning the input stream unchanged is the common benign macro shape).
pub(super) fn tail_risky(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    scoped: &HashMap<String, String>,
    parsed: &HashMap<String, bool>,
    aliases: &MacroAliases,
) -> bool {
    let tail_start = tokens
        .iter()
        .rposition(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == ';'))
        .map_or(0, |position| position + 1);
    if tail_start < tokens.len()
        && let [TokenTree::Ident(ident)] = &tokens[tail_start..]
    {
        let name = super::cfg_scan::ident_name(ident);
        if let Some(&benign) = parsed.get(&name) {
            return !benign;
        }
    }
    if let Some(TokenTree::Ident(ident)) = tokens.last() {
        let name = super::cfg_scan::ident_name(ident);
        if let Some(value) = scoped.get(&name)
            && value != PARAM_TOKEN
            && value_is_risky_text(value)
        {
            return true;
        }
    }
    if tail_start >= tokens.len() {
        return false;
    }
    tail_expression_risky(&tokens[tail_start..], context, scoped, parsed, aliases, 0)
}

/// A parsed token-stream fragment is provably benign only when its folded text has no risky
/// markers and its token form contains no attribute punctuation or risky identifier that another
/// fragment could combine into a path attribute or include macro.
pub(super) fn parsed_piece_provably_benign(value: &str) -> bool {
    if value_is_risky_text(value) {
        return false;
    }
    let Ok(tokens) = super::rust_source::tokenize(value) else {
        return false;
    };
    tokens_are_provably_benign(&tokens)
}

fn tokens_are_provably_benign(tokens: &[TokenTree]) -> bool {
    for token in tokens {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == '#' => return false,
            TokenTree::Ident(ident) if is_risky_ident_name(&super::cfg_scan::ident_name(ident)) => return false,
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if !tokens_are_provably_benign(&inner) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

struct PieceScan<'a, 'ctx> {
    context: &'a ScanContext<'ctx>,
    scoped: &'a HashMap<String, String>,
    parsed: Option<&'a HashMap<String, bool>>,
    found: bool,
    all_benign: bool,
}

impl PieceScan<'_, '_> {
    fn record(&mut self, benign: bool) {
        self.found = true;
        if !benign {
            self.all_benign = false;
        }
    }

    fn scan_parse_receiver(&mut self, tokens: &[TokenTree], parse_index: usize) {
        let dot_index = parse_index - 1;
        let start = receiver_start(tokens, dot_index);
        let benign = if start < dot_index {
            evaluate_string_expr(&tokens[start..dot_index], self.context, self.scoped, 0)
                .is_some_and(|value| parsed_piece_provably_benign(&value))
        } else {
            false
        };
        self.record(benign);
    }

    fn scan_tokens(&mut self, tokens: &[TokenTree]) {
        let mut index = 0usize;
        while index < tokens.len() {
            match &tokens[index] {
                TokenTree::Ident(ident) => {
                    let name = super::cfg_scan::ident_name(ident);
                    let after_dot = index > 0 && matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == '.');
                    let after_path = index >= 2
                        && matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == ':')
                        && matches!(&tokens[index - 2], TokenTree::Punct(punct) if punct.as_char() == ':');
                    if after_dot && name == "parse" {
                        self.scan_parse_receiver(tokens, index);
                    } else if is_parse_sink_name(&name)
                        && let Some((_, _, arguments)) = parse_path_call_at(tokens, index)
                    {
                        for part in split_commas(&arguments) {
                            if part.is_empty() {
                                continue;
                            }
                            let benign = evaluate_string_expr(&part, self.context, self.scoped, 0)
                                .is_some_and(|value| parsed_piece_provably_benign(&value));
                            self.record(benign);
                        }
                    }
                    if name == "parse_quote"
                        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                        && matches!(tokens.get(index + 2), Some(TokenTree::Group(_)))
                    {
                        self.record(false);
                    }
                    if !after_dot
                        && !after_path
                        && let Some(parsed) = self.parsed
                        && let Some(benign) = parsed.get(&name)
                    {
                        self.record(*benign);
                    }
                    if !after_dot && !after_path && self.scoped.get(&name).is_some_and(|value| value.contains(PARAM_TOKEN)) {
                        self.record(false);
                    }
                }
                TokenTree::Group(group) => {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    self.scan_tokens(&inner);
                }
                _ => {}
            }
            index += 1;
        }
    }
}

fn assembled_pieces_status(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    scoped: &HashMap<String, String>,
    parsed: Option<&HashMap<String, bool>>,
) -> Option<bool> {
    let mut scan = PieceScan {
        context,
        scoped,
        parsed,
        found: false,
        all_benign: true,
    };
    scan.scan_tokens(tokens);
    scan.found.then_some(scan.all_benign)
}

fn merge_assembly_status(current: &mut Option<bool>, value: Option<bool>) {
    if let Some(benign) = value {
        *current = Some(current.unwrap_or(true) && benign);
    }
}

/// Iterator/collection assemblers that concatenate parsed token-stream fragments are risky
/// unless every assembled piece is provably benign.
pub(super) fn note_token_stream_assembly(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    scoped: &HashMap<String, String>,
    parsed: &HashMap<String, bool>,
    summary: &mut SynthesisSummary,
) {
    let Some(TokenTree::Ident(ident)) = tokens.get(index) else {
        return;
    };
    let name = super::cfg_scan::ident_name(ident);
    if !matches!(
        name.as_str(),
        "chain"
            | "flat_map"
            | "extend"
            | "extend_from_slice"
            | "extend_from_within"
            | "collect"
            | "from_iter"
            | "push"
            | "push_back"
            | "push_front"
            | "insert"
            | "append"
            | "splice"
            | "clone_from"
    ) {
        return;
    }
    let mut cursor = index + 1;
    if super::token_util::is_double_colon(tokens, cursor) {
        cursor += 2;
        super::token_util::skip_angle_generics(tokens, &mut cursor);
        while super::token_util::is_double_colon(tokens, cursor) {
            cursor += 2;
        }
    }
    let Some(TokenTree::Group(group)) = tokens.get(cursor) else {
        return;
    };
    if group.delimiter() != Delimiter::Parenthesis {
        return;
    }
    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
    let mut status = None;
    merge_assembly_status(&mut status, assembled_pieces_status(&arguments, context, scoped, Some(parsed)));
    if index > 0 && matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == '.') {
        let dot_index = index - 1;
        let start = receiver_start(tokens, dot_index);
        if start < dot_index {
            merge_assembly_status(
                &mut status,
                assembled_pieces_status(&tokens[start..dot_index], context, scoped, Some(parsed)),
            );
        }
    }
    if status == Some(false) {
        summary.risky = true;
    }
}

/// Array or `vec!` literals holding parsed token-stream fragments are assembled token streams;
/// flag them when any fragment is not provably benign.
pub(super) fn note_parsed_fragment_collection(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    scoped: &HashMap<String, String>,
    parsed: &HashMap<String, bool>,
    summary: &mut SynthesisSummary,
) {
    if assembled_pieces_status(tokens, context, scoped, Some(parsed)) == Some(false) {
        summary.risky = true;
    }
}

/// Classifies a `let` initializer that binds a parsed token-stream value (or a direct copy of
/// one): `Some(true)` when every parsed piece is provably benign, `Some(false)` otherwise.
pub(super) fn parsed_stream_binding_status(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    scoped: &HashMap<String, String>,
    parsed: &HashMap<String, bool>,
) -> Option<bool> {
    if let Some(benign) = assembled_pieces_status(tokens, context, scoped, None) {
        return Some(benign);
    }
    assembled_pieces_status(tokens, context, scoped, Some(parsed))
}
