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

//! Safety heuristics for proc-macro quote interpolation, closures, and blocks.
//!
//! Responsible for: deciding whether a quote RHS/collection element is provably safe, parsing
//! closure parameter positions, recognizing mutator methods, and classifying brace groups as
//! blocks, control-flow bodies, or struct literals. NOT responsible for: token scanning, taint
//! propagation, or source traversal. Upstream: proc-macro token trees. Downstream:
//! `proc_macro_scan.rs`.

use std::collections::HashMap;

use proc_macro2::{Delimiter, TokenTree};

use super::proc_macro_strings::{ScanContext, evaluate_string_expr, parse_call, split_commas};
use super::proc_macro_text::value_is_risky_text;

pub(super) fn is_empty_collection(tokens: &[TokenTree]) -> bool {
    if let [TokenTree::Ident(ident), TokenTree::Punct(bang), TokenTree::Group(group)] = tokens
        && super::cfg_scan::ident_name(ident) == "vec"
        && bang.as_char() == '!'
        && group.delimiter() == Delimiter::Bracket
        && group.stream().is_empty()
    {
        return true;
    }
    if let [TokenTree::Group(group)] = tokens
        && group.delimiter() == Delimiter::Bracket
        && group.stream().is_empty()
    {
        return true;
    }
    let Some(TokenTree::Group(last)) = tokens.last() else {
        return false;
    };
    if last.delimiter() != Delimiter::Parenthesis || !last.stream().is_empty() {
        return false;
    }
    let Some(TokenTree::Ident(method)) = tokens.get(tokens.len().wrapping_sub(2)) else {
        return false;
    };
    if !matches!(super::cfg_scan::ident_name(method).as_str(), "new" | "default") {
        return false;
    }
    tokens.iter().take(tokens.len().saturating_sub(2)).any(
        |token| matches!(token, TokenTree::Ident(ident) if matches!(super::cfg_scan::ident_name(ident).as_str(), "Vec" | "vec")),
    )
}

pub(super) fn quote_group_content_safe(tokens: &[TokenTree]) -> bool {
    for token in tokens {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == '#' => return false,
            TokenTree::Ident(ident)
                if matches!(
                    super::cfg_scan::ident_name(ident).as_str(),
                    "path" | "cfg_attr" | "include" | "include_str" | "include_bytes" | "mod" | "use"
                ) =>
            {
                return false;
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if !quote_group_content_safe(&inner) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn safe_quote_expr(tokens: &[TokenTree]) -> bool {
    let Some((segments, arguments)) = parse_call(tokens) else {
        return false;
    };
    segments.last().is_some_and(|name| name == "quote") && quote_group_content_safe(&arguments)
}

fn collection_elements(tokens: &[TokenTree]) -> Option<Vec<Vec<TokenTree>>> {
    if let [TokenTree::Group(group)] = tokens
        && group.delimiter() == Delimiter::Bracket
    {
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        return Some(split_commas(&inner).into_iter().filter(|part| !part.is_empty()).collect());
    }
    if let Some((segments, arguments)) = parse_call(tokens)
        && segments.last().is_some_and(|name| name == "vec")
    {
        return Some(split_commas(&arguments).into_iter().filter(|part| !part.is_empty()).collect());
    }
    None
}

/// A quote/empty-collection RHS is safe only when it is a single safe `quote!` literal or a
/// collection whose every element is one.
pub(super) fn safe_quote_repetition_rhs(tokens: &[TokenTree]) -> bool {
    if is_empty_collection(tokens) {
        return true;
    }
    if let Some(elements) = collection_elements(tokens) {
        return !elements.is_empty() && elements.iter().all(|element| safe_quote_expr(element));
    }
    safe_quote_expr(tokens)
}

pub(super) fn rhs_is_quote_macro(tokens: &[TokenTree]) -> bool {
    parse_call(tokens).is_some_and(|(segments, _)| segments.last().is_some_and(|name| name == "quote"))
}

pub(super) fn rhs_is_simple_literal(tokens: &[TokenTree]) -> bool {
    match tokens {
        [TokenTree::Literal(_)] => true,
        [TokenTree::Ident(ident)] => matches!(super::cfg_scan::ident_name(ident).as_str(), "true" | "false"),
        _ => false,
    }
}

pub(super) fn rhs_is_closure_or_match(tokens: &[TokenTree]) -> bool {
    match tokens.first() {
        Some(TokenTree::Punct(punct)) => punct.as_char() == '|',
        Some(TokenTree::Ident(ident)) => matches!(super::cfg_scan::ident_name(ident).as_str(), "match" | "if" | "move" | "async"),
        _ => false,
    }
}

/// True when a mutator argument is either a safe quote/empty collection or a folded safe literal.
pub(super) fn argument_provably_safe(tokens: &[TokenTree], context: &ScanContext<'_>, locals: &HashMap<String, String>) -> bool {
    if safe_quote_repetition_rhs(tokens) {
        return true;
    }
    evaluate_string_expr(tokens, context, locals, 0)
        .is_some_and(|value| !value.contains(super::proc_macro_strings::PARAM_TOKEN) && !value_is_risky_text(&value))
}

pub(super) fn closure_pipe_start(tokens: &[TokenTree], index: usize) -> bool {
    if !matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == '|') {
        return false;
    }
    match index.checked_sub(1).and_then(|previous| tokens.get(previous)) {
        None => true,
        Some(TokenTree::Punct(punct)) => {
            if punct.as_char() == '|' {
                return punct.spacing() != proc_macro2::Spacing::Joint;
            }
            if matches!(
                punct.as_char(),
                '=' | ',' | ';' | '(' | '{' | ':' | '!' | '&' | '+' | '-' | '*' | '/' | '%' | '?' | '^'
            ) {
                return true;
            }
            punct.as_char() == '>'
                && index >= 2
                && matches!(tokens.get(index - 2), Some(TokenTree::Punct(prev)) if prev.as_char() == '=')
        }
        Some(TokenTree::Ident(ident)) => {
            matches!(super::cfg_scan::ident_name(ident).as_str(), "move" | "async" | "return" | "in" | "else")
        }
        Some(TokenTree::Group(group)) => matches!(group.delimiter(), Delimiter::Parenthesis | Delimiter::Brace),
        _ => false,
    }
}

pub(super) fn mutator_method(name: &str) -> bool {
    matches!(
        name,
        "push"
            | "push_str"
            | "extend"
            | "extend_from_slice"
            | "insert"
            | "insert_str"
            | "append"
            | "replace_range"
            | "write_fmt"
            | "write"
            | "writeln"
            | "retain"
            | "truncate"
            | "drain"
            | "clear"
            | "pop"
            | "remove"
            | "swap_remove"
            | "resize"
    )
}

pub(super) fn push_like_method(name: &str) -> bool {
    matches!(name, "push" | "extend" | "extend_from_slice" | "insert" | "append")
}

/// Returns true when the brace group at `index` is the body of `match`/`if`/`while`/`for`/`loop`
/// or a match arm block; such bodies must not apply function-tail risk folding.
pub(super) fn is_control_flow_block(tokens: &[TokenTree], index: usize) -> bool {
    if index >= 2
        && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '>')
        && matches!(tokens.get(index - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
    {
        return true;
    }
    let mut cursor = index;
    while cursor > 0 {
        cursor -= 1;
        match &tokens[cursor] {
            TokenTree::Punct(punct) if punct.as_char() == ';' => break,
            TokenTree::Ident(ident)
                if matches!(super::cfg_scan::ident_name(ident).as_str(), "match" | "if" | "while" | "for" | "loop") =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

pub(super) fn brace_is_block(tokens: &[TokenTree], index: usize, body_taint: bool) -> bool {
    if body_taint || index == 0 {
        return true;
    }
    match &tokens[index - 1] {
        TokenTree::Punct(punct) if matches!(punct.as_char(), '=' | ';' | ',' | '{' | '|' | '>') => true,
        TokenTree::Ident(ident) => {
            let name = super::cfg_scan::ident_name(ident);
            if matches!(
                name.as_str(),
                "else" | "unsafe" | "async" | "loop" | "try" | "move" | "do" | "in" | "match" | "where"
            ) {
                return true;
            }
            !name.chars().next().is_some_and(|ch| ch.is_uppercase())
        }
        _ => true,
    }
}
