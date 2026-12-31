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
//! Responsible for: deciding whether a quote-repetition attribute value is provably safe, parsing
//! closure parameter positions, recognizing mutator methods, and classifying brace groups as blocks
//! versus struct literals. NOT responsible for: token scanning, taint propagation, or source
//! traversal. Upstream: proc-macro token trees. Downstream: `proc_macro_scan.rs`.

use proc_macro2::{Delimiter, TokenTree};

pub(super) fn is_empty_collection(tokens: &[TokenTree]) -> bool {
    if let [TokenTree::Ident(ident), TokenTree::Punct(bang), TokenTree::Group(group)] = tokens
        && super::cfg_scan::ident_name(ident) == "vec"
        && bang.as_char() == '!'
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

pub(super) fn scan_quote_macros(tokens: &[TokenTree], has_quote: &mut bool, safe: &mut bool) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && super::cfg_scan::ident_name(ident) == "quote"
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
        {
            *has_quote = true;
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            if !quote_group_content_safe(&inner) {
                *safe = false;
            }
            index += 3;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            scan_quote_macros(&inner, has_quote, safe);
        }
        index += 1;
    }
}

pub(super) fn safe_quote_repetition_rhs(tokens: &[TokenTree]) -> bool {
    if is_empty_collection(tokens) {
        return true;
    }
    let mut has_quote = false;
    let mut safe = true;
    scan_quote_macros(tokens, &mut has_quote, &mut safe);
    has_quote && safe
}

pub(super) fn closure_pipe_start(tokens: &[TokenTree], index: usize) -> bool {
    if !matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == '|') {
        return false;
    }
    match index.checked_sub(1).and_then(|previous| tokens.get(previous)) {
        None => true,
        Some(TokenTree::Punct(punct)) => matches!(punct.as_char(), '=' | ',' | ';' | '(' | '{'),
        Some(TokenTree::Ident(ident)) => {
            matches!(super::cfg_scan::ident_name(ident).as_str(), "move" | "async" | "return" | "in")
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
    )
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
