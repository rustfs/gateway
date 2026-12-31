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

//! Write-macro and assignment builder updates for proc-macro scanning.
//!
//! Responsible for: applying `write!`/`writeln!` format updates and plain/append assignments to
//! tracked string-builder bindings. NOT responsible for: string expression evaluation, token
//! scanning, or sink classification. Upstream: token streams and local builder maps. Downstream:
//! `proc_macro_scan.rs`.

use std::collections::HashMap;

use proc_macro2::TokenTree;

use super::proc_macro_format::evaluate_format_parts;
use super::proc_macro_strings::{
    BuilderUpdate, ScanContext, evaluate_string_expr, receiver_chain_name, receiver_ident, split_commas,
};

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

pub(super) fn assignment_update(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<BuilderUpdate> {
    if !matches!(tokens.get(index), Some(TokenTree::Ident(_))) {
        return None;
    }
    if index > 0
        && matches!(&tokens[index - 1], TokenTree::Ident(ident) if matches!(super::cfg_scan::ident_name(ident).as_str(), "let" | "mut"))
    {
        return None;
    }
    let receiver_name = receiver_chain_name(tokens, index);
    let TokenTree::Punct(first) = tokens.get(index + 1)? else {
        return None;
    };
    let cursor = if first.as_char() == '+' {
        if !matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == '=') {
            return None;
        }
        index + 3
    } else if first.as_char() == '=' {
        if matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == '=') {
            return None;
        }
        index + 2
    } else {
        return None;
    };
    let append = first.as_char() == '+';
    let start = cursor;
    let mut end = start;
    while end < tokens.len() && !matches!(&tokens[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
        end += 1;
    }
    if end == start {
        return None;
    }
    let value = evaluate_string_expr(&tokens[start..end], context, locals, 0);
    let current = locals.get(&receiver_name).cloned();
    let updated = match (append, current, value) {
        (true, Some(current), Some(value)) => format!("{current}{value}"),
        (true, _, _) => return Some(BuilderUpdate::Failed(receiver_name)),
        (false, _, Some(value)) => value,
        (false, _, None) => return Some(BuilderUpdate::Failed(receiver_name)),
    };
    Some(BuilderUpdate::Updated(receiver_name, updated))
}
