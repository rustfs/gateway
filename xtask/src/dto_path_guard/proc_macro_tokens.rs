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

//! Token-construction API detection for proc-macro synthesis.
//!
//! Responsible for: spotting `Ident::new`/`Ident::new_raw` names, `Punct::new('#')` plus
//! `Group::new(Delimiter::Bracket, ...)` construction, and quote interpolation shapes that synthesize
//! attributes, modules, or includes. NOT responsible for: folding string expressions, scanning source
//! files, or collecting exports. Upstream: token streams. Downstream: `proc_macro_scan.rs`.

use std::collections::HashMap;

use proc_macro2::TokenTree;

use super::cfg_scan::ident_name;
use super::proc_macro_strings::{ScanContext, evaluate_string_expr, split_commas};
use super::proc_macro_text::SynthesisSummary;

fn is_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ':' && punct.spacing() == proc_macro2::Spacing::Joint)
        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}

fn call_at(tokens: &[TokenTree], index: usize) -> Option<(usize, Vec<String>, Vec<TokenTree>)> {
    let mut cursor = index;
    let mut segments = Vec::new();
    loop {
        let TokenTree::Ident(ident) = tokens.get(cursor)? else {
            return None;
        };
        segments.push(ident_name(ident));
        cursor += 1;
        if let Some(TokenTree::Group(group)) = tokens.get(cursor) {
            if group.delimiter() != proc_macro2::Delimiter::Parenthesis {
                return None;
            }
            return Some((cursor, segments, group.stream().into_iter().collect()));
        }
        if !is_double_colon(tokens, cursor) {
            return None;
        }
        cursor += 2;
    }
}

pub(super) fn note_token_api_call(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    summary: &mut SynthesisSummary,
) {
    let Some((_, segments, arguments)) = call_at(tokens, index) else {
        return;
    };
    if segments.len() < 2 {
        return;
    }
    let last = segments.last().map(String::as_str).unwrap_or("");
    let raw_owner = segments.get(segments.len() - 2).map(String::as_str).unwrap_or("");
    let owner = summary.resolve_token_owner(raw_owner);
    let parts = split_commas(&arguments);
    let first = parts.first().map(Vec::as_slice).unwrap_or(&[]);
    if first.is_empty() {
        return;
    }
    match (owner, last) {
        ("Ident", "new" | "new_raw") => {
            if let Some(value) = evaluate_string_expr(first, context, locals, 0)
                && matches!(value.as_str(), "path" | "mod" | "cfg_attr" | "include" | "include_str" | "include_bytes")
            {
                summary.risky = true;
            }
        }
        ("Punct", "new") => match evaluate_string_expr(first, context, locals, 0) {
            Some(value) if value == "#" => summary.record_punct_hash(),
            Some(_) => {}
            None => summary.record_punct_hash(),
        },
        ("Group", "new") => {
            let mut static_delimiter = None;
            for token in first {
                if let TokenTree::Ident(ident) = token {
                    let name = ident_name(ident);
                    if matches!(name.as_str(), "Bracket" | "Brace" | "Parenthesis" | "None") {
                        static_delimiter = Some(name);
                    }
                }
            }
            match static_delimiter.as_deref() {
                Some("Bracket") => summary.record_bracket_group(),
                Some(_) => {}
                None => summary.record_bracket_group(),
            }
        }
        _ => {}
    }
}

pub(super) fn collect_token_aliases(tokens: &[TokenTree]) -> HashMap<String, String> {
    let mut entries: Vec<(Vec<String>, String)> = Vec::new();
    let mut globs: Vec<Vec<String>> = Vec::new();
    collect_use_entries_recursive(tokens, &mut entries, &mut globs);
    let mut crate_aliases: HashMap<String, String> = HashMap::new();
    for (path, binding) in &entries {
        if path.len() == 1 && matches!(path[0].as_str(), "proc_macro" | "proc_macro2") {
            crate_aliases.insert(binding.clone(), path[0].clone());
        }
    }
    let mut aliases = HashMap::new();
    for (path, binding) in entries {
        if path.len() == 2 && matches!(path[1].as_str(), "Ident" | "Punct" | "Group") {
            let root = path[0].as_str();
            if matches!(root, "proc_macro" | "proc_macro2")
                || crate_aliases
                    .get(root)
                    .is_some_and(|canonical| matches!(canonical.as_str(), "proc_macro" | "proc_macro2"))
            {
                aliases.insert(binding, path[1].clone());
            }
        }
    }
    aliases
}

fn collect_use_entries_recursive(tokens: &[TokenTree], entries: &mut Vec<(Vec<String>, String)>, globs: &mut Vec<Vec<String>>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_name(ident) == "use"
            && !matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '<')
        {
            let mut cursor = index + 1;
            while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
                cursor += 1;
            }
            let clause: Vec<TokenTree> = tokens[index + 1..cursor].to_vec();
            let mut clause_index = 0usize;
            super::proc_macro_reexport::parse_use_entries(&clause, &mut clause_index, &[], entries, globs);
            index = cursor.saturating_add(1);
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_use_entries_recursive(&group.stream().into_iter().collect::<Vec<_>>(), entries, globs);
        }
        index += 1;
    }
}

pub(super) fn interpolated_attr_bracket_is_risky(contents: &[TokenTree], in_repetition: bool) -> bool {
    if !matches!(contents.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '#') {
        return false;
    }
    if in_repetition && contents.len() == 2 && matches!(contents.get(1), Some(TokenTree::Ident(_))) {
        return false;
    }
    true
}

pub(super) fn bracket_mentions_path_or_cfg_attr(contents: &[TokenTree]) -> bool {
    contents
        .iter()
        .any(|token| matches!(token, TokenTree::Ident(ident) if matches!(ident_name(ident).as_str(), "path" | "cfg_attr")))
}
