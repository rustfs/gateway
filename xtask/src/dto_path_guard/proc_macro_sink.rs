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
//! text against risky markers, including builder-taint sentinels. NOT responsible for: string
//! folding, token scanning, or proc-macro file traversal. Upstream: token expressions and local
//! value maps. Downstream: `proc_macro_strings.rs` and `proc_macro_scan.rs`.

use std::collections::HashMap;

use proc_macro2::TokenTree;

use super::proc_macro_strings::{ScanContext, UNKNOWN_BUILDER, evaluate_string_expr, literal_text};
use super::proc_macro_text::{UNKNOWN_FORMAT, is_risky_text, strip_rust_literals_and_comments};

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
                if literal_text(literal).is_some_and(|value| is_risky_text(&value)) {
                    return true;
                }
            }
            TokenTree::Ident(ident) => {
                let name = super::cfg_scan::ident_name(ident);
                if context.resolve(&name, locals).is_some_and(|value| is_risky_text(&value)) {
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
        let unquoted_format = strip_rust_literals_and_comments(&value).contains(UNKNOWN_FORMAT);
        return value.contains(UNKNOWN_BUILDER) || unquoted_format || is_risky_text(&value);
    }
    contains_risky_literal(tokens, context, locals)
}
