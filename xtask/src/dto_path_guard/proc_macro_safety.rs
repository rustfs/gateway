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
//! Responsible for: deciding whether a quote RHS/collection element is provably safe (including
//! `if`/`match` branches and iterator/collection builders), parsing closure parameter positions,
//! recognizing mutating, mutable-borrowing, and read-only methods, and classifying brace groups
//! as blocks, control-flow bodies, or struct literals. NOT responsible for: token scanning, taint
//! propagation, or source traversal. Upstream: proc-macro token trees. Downstream:
//! `proc_macro_scan.rs`.

use std::collections::{HashMap, HashSet};

use proc_macro2::{Delimiter, TokenTree};

use super::proc_macro_strings::{
    ScanContext, evaluate_string_expr, parse_call, parse_path_call, split_commas, split_commas_nonempty,
};
use super::proc_macro_text::{MacroAliases, QuoteMacroKind, value_is_risky_text};
use super::token_util::strip_trailing_semicolon;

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

/// `quote_spanned!` takes a leading span expression separated from the quoted template by `=>`.
fn quote_spanned_template(arguments: &[TokenTree]) -> Option<&[TokenTree]> {
    for index in 0..arguments.len().saturating_sub(1) {
        if matches!(&arguments[index], TokenTree::Punct(punct) if punct.as_char() == '=')
            && matches!(&arguments[index + 1], TokenTree::Punct(punct) if punct.as_char() == '>')
        {
            return Some(&arguments[index + 2..]);
        }
    }
    None
}

fn quote_template(kind: QuoteMacroKind, arguments: &[TokenTree]) -> Option<&[TokenTree]> {
    match kind {
        QuoteMacroKind::Quote => Some(arguments),
        QuoteMacroKind::Spanned => quote_spanned_template(arguments),
    }
}

fn quote_macro_is_trusted(segments: &[String], quote_aliases: &MacroAliases) -> Option<QuoteMacroKind> {
    quote_aliases.quote_kind(segments)
}

fn safe_quote_expr(tokens: &[TokenTree], quote_aliases: &MacroAliases) -> bool {
    let Some((segments, arguments)) = parse_call(tokens) else {
        return false;
    };
    let Some(kind) = quote_macro_is_trusted(&segments, quote_aliases) else {
        return false;
    };
    let Some(template) = quote_template(kind, &arguments) else {
        return false;
    };
    quote_group_content_safe(template)
}

fn safe_quote_conditional(tokens: &[TokenTree], safe_names: &HashSet<String>, quote_aliases: &MacroAliases) -> bool {
    let Some(TokenTree::Ident(keyword)) = tokens.first() else {
        return false;
    };
    match super::cfg_scan::ident_name(keyword).as_str() {
        "if" => {
            let Some(then_index) = tokens
                .iter()
                .enumerate()
                .skip(1)
                .find(|(_, token)| matches!(token, TokenTree::Group(group) if group.delimiter() == Delimiter::Brace))
                .map(|(index, _)| index)
            else {
                return false;
            };
            let Some(TokenTree::Group(then_group)) = tokens.get(then_index) else {
                return false;
            };
            let then_inner: Vec<TokenTree> = then_group.stream().into_iter().collect();
            if !safe_quote_repetition_rhs(strip_trailing_semicolon(&then_inner), safe_names, quote_aliases) {
                return false;
            }
            if !matches!(
                tokens.get(then_index + 1),
                Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "else"
            ) {
                return false;
            }
            match tokens.get(then_index + 2) {
                Some(TokenTree::Group(else_group)) if else_group.delimiter() == Delimiter::Brace => {
                    let else_inner: Vec<TokenTree> = else_group.stream().into_iter().collect();
                    safe_quote_repetition_rhs(strip_trailing_semicolon(&else_inner), safe_names, quote_aliases)
                }
                Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "if" => {
                    safe_quote_conditional(&tokens[then_index + 2..], safe_names, quote_aliases)
                }
                _ => false,
            }
        }
        "match" => {
            let Some(TokenTree::Group(body)) = tokens
                .iter()
                .find(|token| matches!(token, TokenTree::Group(group) if group.delimiter() == Delimiter::Brace))
            else {
                return false;
            };
            let inner: Vec<TokenTree> = body.stream().into_iter().collect();
            let mut any = false;
            for arm in split_commas(&inner) {
                if arm.is_empty() {
                    continue;
                }
                any = true;
                let Some(arrow_index) = (0..arm.len().saturating_sub(1)).find(|index| {
                    matches!(&arm[*index], TokenTree::Punct(punct) if punct.as_char() == '=')
                        && matches!(arm.get(*index + 1), Some(TokenTree::Punct(next)) if next.as_char() == '>')
                }) else {
                    return false;
                };
                let expression = &arm[arrow_index + 2..];
                if !safe_quote_repetition_rhs(strip_trailing_semicolon(expression), safe_names, quote_aliases) {
                    return false;
                }
            }
            any
        }
        _ => false,
    }
}

fn method_call_parts(tokens: &[TokenTree]) -> Option<(&[TokenTree], String, Vec<TokenTree>)> {
    let TokenTree::Group(group) = tokens.last()? else {
        return None;
    };
    if group.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let mut method_index = tokens.len().checked_sub(2)?;
    if matches!(tokens.get(method_index), Some(TokenTree::Punct(punct)) if punct.as_char() == '>') {
        let mut depth = 0usize;
        loop {
            let token = tokens.get(method_index)?;
            if let TokenTree::Punct(punct) = token {
                match punct.as_char() {
                    '>' => depth += 1,
                    '<' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if method_index == 0 {
                return None;
            }
            method_index -= 1;
        }
        while method_index > 0 && matches!(tokens.get(method_index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        {
            method_index -= 1;
        }
        method_index = method_index.checked_sub(1)?;
    }
    let TokenTree::Ident(method) = tokens.get(method_index)? else {
        return None;
    };
    let dot_index = method_index.checked_sub(1)?;
    if !matches!(tokens.get(dot_index), Some(TokenTree::Punct(punct)) if punct.as_char() == '.') {
        return None;
    }
    Some((
        &tokens[..dot_index],
        super::cfg_scan::ident_name(method),
        group.stream().into_iter().collect(),
    ))
}

fn safe_quote_element(tokens: &[TokenTree], safe_names: &HashSet<String>, quote_aliases: &MacroAliases) -> bool {
    safe_quote_expr(tokens, quote_aliases) || safe_quote_sequence(tokens, safe_names, quote_aliases)
}

fn safe_quote_sequence(tokens: &[TokenTree], safe_names: &HashSet<String>, quote_aliases: &MacroAliases) -> bool {
    if tokens.is_empty() {
        return false;
    }
    if is_empty_collection(tokens) {
        return true;
    }
    if matches!(tokens.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '&') {
        let mut rest = &tokens[1..];
        if matches!(rest.first(), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "mut") {
            rest = &rest[1..];
        }
        return safe_quote_sequence(rest, safe_names, quote_aliases);
    }
    if let [TokenTree::Ident(ident)] = tokens {
        return safe_names.contains(&super::cfg_scan::ident_name(ident));
    }
    if let [TokenTree::Group(group)] = tokens
        && group.delimiter() == Delimiter::Bracket
    {
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        let mut any = false;
        for part in split_commas_nonempty(&inner) {
            any = true;
            if !safe_quote_element(&part, safe_names, quote_aliases) {
                return false;
            }
        }
        return any;
    }
    if let Some((segments, arguments)) = parse_call(tokens)
        && segments.last().is_some_and(|name| name == "vec")
    {
        let mut any = false;
        for part in split_commas_nonempty(&arguments) {
            any = true;
            if !safe_quote_element(&part, safe_names, quote_aliases) {
                return false;
            }
        }
        return any;
    }
    if let Some((segments, arguments)) = parse_path_call(tokens) {
        let last = segments.last().map(String::as_str).unwrap_or("");
        let parent = if segments.len() >= 2 {
            segments[segments.len() - 2].as_str()
        } else {
            ""
        };
        match last {
            "from_iter" | "from"
                if matches!(parent, "Vec" | "VecDeque" | "HashSet" | "BTreeSet" | "BinaryHeap" | "LinkedList") =>
            {
                return safe_quote_sequence(&arguments, safe_names, quote_aliases);
            }
            "once" | "repeat" if parent == "iter" => {
                return safe_quote_element(&arguments, safe_names, quote_aliases);
            }
            "empty" if parent == "iter" => return true,
            _ => {}
        }
    }
    if let Some((receiver, method, arguments)) = method_call_parts(tokens) {
        match method.as_str() {
            "collect" | "into_iter" | "iter" | "cloned" | "copied" | "rev" if arguments.is_empty() => {
                return safe_quote_sequence(receiver, safe_names, quote_aliases);
            }
            "chain" => {
                return safe_quote_sequence(receiver, safe_names, quote_aliases)
                    && safe_quote_sequence(&arguments, safe_names, quote_aliases);
            }
            _ => {}
        }
    }
    if matches!(
        tokens.first(),
        Some(TokenTree::Ident(ident)) if matches!(super::cfg_scan::ident_name(ident).as_str(), "if" | "match")
    ) {
        return safe_quote_conditional(tokens, safe_names, quote_aliases);
    }
    false
}

/// A quote/empty-collection/conditional/iterator-chain RHS is safe only when every value it can
/// hold is a safe `quote!` literal or a safe collection of them.
pub(super) fn safe_quote_repetition_rhs(
    tokens: &[TokenTree],
    safe_names: &HashSet<String>,
    quote_aliases: &MacroAliases,
) -> bool {
    if safe_quote_sequence(tokens, safe_names, quote_aliases) {
        return true;
    }
    safe_quote_expr(tokens, quote_aliases)
}

fn quote_binding_tokens_safe(tokens: &[TokenTree], safe_names: &HashSet<String>) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Punct(punct) if punct.as_char() == '#' => {
                let Some(next) = tokens.get(index + 1) else {
                    return false;
                };
                match next {
                    TokenTree::Ident(name) => {
                        if !safe_names.contains(&super::cfg_scan::ident_name(name)) {
                            return false;
                        }
                        index += 2;
                        continue;
                    }
                    TokenTree::Group(group) => {
                        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                        if !quote_binding_tokens_safe(&inner, safe_names) {
                            return false;
                        }
                        index += 2;
                        continue;
                    }
                    TokenTree::Punct(punct) if punct.as_char() == '$' => return false,
                    _ => return false,
                }
            }
            TokenTree::Ident(ident) => {
                if matches!(
                    super::cfg_scan::ident_name(ident).as_str(),
                    "path" | "cfg_attr" | "include" | "include_str" | "include_bytes" | "mod" | "use"
                ) {
                    return false;
                }
                index += 1;
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if !quote_binding_tokens_safe(&inner, safe_names) {
                    return false;
                }
                index += 1;
            }
            _ => index += 1,
        }
    }
    true
}

/// True when a `quote!` macro RHS expands only literal tokens and interpolations of variables
/// already proven to be safe quote collections.
pub(super) fn quote_macro_binding_safe(tokens: &[TokenTree], safe_names: &HashSet<String>, quote_aliases: &MacroAliases) -> bool {
    let Some((segments, arguments)) = parse_call(tokens) else {
        return false;
    };
    let Some(kind) = quote_macro_is_trusted(&segments, quote_aliases) else {
        return false;
    };
    let Some(template) = quote_template(kind, &arguments) else {
        return false;
    };
    quote_binding_tokens_safe(template, safe_names)
}

/// True when a mutator argument is either a safe quote/empty collection or a folded safe literal.
pub(super) fn argument_provably_safe(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    safe_names: &HashSet<String>,
    quote_aliases: &MacroAliases,
) -> bool {
    if safe_quote_repetition_rhs(tokens, safe_names, quote_aliases) {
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
            | "write_str"
            | "write_char"
            | "writeln"
            | "retain"
            | "truncate"
            | "drain"
            | "clear"
            | "pop"
            | "remove"
            | "swap_remove"
            | "resize"
            | "splice"
            | "clone_from"
            | "set_len"
            | "sort"
            | "sort_by"
            | "sort_by_key"
            | "sort_unstable"
            | "sort_unstable_by"
            | "sort_unstable_by_key"
            | "reverse"
            | "dedup"
            | "fill"
            | "fill_with"
            | "rotate_left"
            | "rotate_right"
            | "swap"
            | "copy_from_slice"
            | "copy_within"
    )
}

/// Methods whose argument positions are ranges/indexes/predicates rather than inserted content;
/// the first argument is ignored when checking whether the inserted content is provably safe.
pub(super) fn positional_first_argument(name: &str) -> bool {
    matches!(name, "insert" | "insert_str" | "replace_range" | "splice" | "resize")
}

/// Methods that only remove or reorder existing elements and therefore cannot introduce unsafe
/// content into a provably safe collection.
pub(super) fn removal_or_reorder_only(name: &str) -> bool {
    matches!(
        name,
        "retain"
            | "truncate"
            | "drain"
            | "clear"
            | "pop"
            | "remove"
            | "swap_remove"
            | "sort"
            | "sort_by"
            | "sort_by_key"
            | "sort_unstable"
            | "sort_unstable_by"
            | "sort_unstable_by_key"
            | "reverse"
            | "dedup"
            | "rotate_left"
            | "rotate_right"
            | "swap"
    )
}

/// Methods returning a mutable borrow of their receiver; calling one must invalidate the
/// receiver's tracked safety even when its result is never inspected.
pub(super) fn mutable_borrow_method(name: &str) -> bool {
    matches!(
        name,
        "iter_mut"
            | "as_mut_str"
            | "as_mut_slice"
            | "as_mut_vec"
            | "as_mut"
            | "get_mut"
            | "get_unchecked_mut"
            | "borrow_mut"
            | "deref_mut"
            | "chunks_mut"
            | "chunks_exact_mut"
            | "windows_mut"
            | "split_at_mut"
            | "split_mut"
            | "rsplit_mut"
            | "splitn_mut"
            | "rsplitn_mut"
            | "make_mut"
            | "as_mut_ptr"
            | "as_mut_os_str"
            | "as_mut_os_string"
            | "as_mut_c_str"
            | "first_mut"
            | "last_mut"
            | "front_mut"
            | "back_mut"
            | "values_mut"
            | "keys_mut"
            | "entry"
    )
}

/// Pure read-only methods on strings, slices, iterators, and collections. Any other method on a
/// tracked binding is treated as potentially mutating (fail closed).
pub(super) fn read_only_method(name: &str) -> bool {
    matches!(
        name,
        "parse"
            | "into"
            | "try_into"
            | "try_from"
            | "to_string"
            | "to_owned"
            | "to_vec"
            | "as_str"
            | "as_ref"
            | "as_slice"
            | "as_bytes"
            | "as_os_str"
            | "as_path"
            | "borrow"
            | "clone"
            | "cloned"
            | "copied"
            | "iter"
            | "into_iter"
            | "chars"
            | "char_indices"
            | "bytes"
            | "lines"
            | "split_whitespace"
            | "collect"
            | "next"
            | "next_back"
            | "nth"
            | "last"
            | "first"
            | "get"
            | "unwrap"
            | "unwrap_or"
            | "unwrap_or_default"
            | "unwrap_or_else"
            | "expect"
            | "ok"
            | "err"
            | "is_some"
            | "is_none"
            | "is_ok"
            | "is_err"
            | "is_empty"
            | "len"
            | "count"
            | "capacity"
            | "contains"
            | "starts_with"
            | "ends_with"
            | "find"
            | "rfind"
            | "position"
            | "rposition"
            | "map"
            | "and_then"
            | "or_else"
            | "filter"
            | "filter_map"
            | "flat_map"
            | "flatten"
            | "fold"
            | "reduce"
            | "scan"
            | "take"
            | "skip"
            | "take_while"
            | "skip_while"
            | "peekable"
            | "fuse"
            | "zip"
            | "enumerate"
            | "any"
            | "all"
            | "split"
            | "split_once"
            | "rsplit"
            | "rsplit_once"
            | "splitn"
            | "rsplitn"
            | "split_terminator"
            | "trim"
            | "trim_start"
            | "trim_end"
            | "trim_matches"
            | "trim_start_matches"
            | "trim_end_matches"
            | "to_lowercase"
            | "to_uppercase"
            | "to_ascii_lowercase"
            | "to_ascii_uppercase"
            | "replace"
            | "replacen"
            | "repeat"
            | "join"
            | "concat"
            | "to_digit"
            | "is_ascii"
            | "is_alphabetic"
            | "is_alphanumeric"
            | "is_numeric"
            | "is_whitespace"
            | "is_ascii_digit"
            | "is_ascii_alphabetic"
            | "is_ascii_alphanumeric"
            | "is_ascii_whitespace"
            | "display"
            | "escape_default"
            | "keys"
            | "values"
    )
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
