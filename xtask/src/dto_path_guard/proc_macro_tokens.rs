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

fn skip_angle_generics(tokens: &[TokenTree], cursor: &mut usize) {
    if !matches!(tokens.get(*cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == '<') {
        return;
    }
    let mut depth = 0usize;
    while *cursor < tokens.len() {
        if let TokenTree::Punct(punct) = &tokens[*cursor] {
            if punct.as_char() == '<' {
                depth += 1;
            } else if punct.as_char() == '>' {
                depth = depth.saturating_sub(1);
                *cursor += 1;
                if depth == 0 {
                    return;
                }
                continue;
            }
        }
        *cursor += 1;
    }
}

fn call_at(tokens: &[TokenTree], index: usize) -> Option<(usize, Vec<String>, Vec<TokenTree>)> {
    let mut cursor = index;
    let mut segments = Vec::new();
    if is_double_colon(tokens, cursor) {
        cursor += 2;
    }
    loop {
        if let Some(TokenTree::Group(group)) = tokens.get(cursor) {
            if group.delimiter() != proc_macro2::Delimiter::Parenthesis || segments.is_empty() {
                return None;
            }
            return Some((cursor, segments, group.stream().into_iter().collect()));
        }
        let TokenTree::Ident(ident) = tokens.get(cursor)? else {
            return None;
        };
        segments.push(ident_name(ident));
        cursor += 1;
        if is_double_colon(tokens, cursor) {
            cursor += 2;
            skip_angle_generics(tokens, &mut cursor);
            continue;
        }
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
        ("Ident", "new" | "new_raw") => match evaluate_string_expr(first, context, locals, 0) {
            Some(value)
                if matches!(value.as_str(), "path" | "mod" | "cfg_attr" | "include" | "include_str" | "include_bytes")
                    || value.contains(super::proc_macro_strings::UNKNOWN_BUILDER)
                    || value.contains(super::proc_macro_text::UNKNOWN_FORMAT) =>
            {
                summary.record_dangerous_ident();
            }
            Some(_) => {}
            None => summary.record_dangerous_ident(),
        },
        ("Punct", "new") => match evaluate_string_expr(first, context, locals, 0) {
            Some(value) if value == "#" => summary.record_punct_hash(),
            Some(value) if value == "!" => summary.record_punct_bang(),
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

pub(super) fn rhs_dangerous_ident_assignment(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    summary: &SynthesisSummary,
) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(tokens.get(index), Some(TokenTree::Ident(_)))
            && let Some((_, segments, arguments)) = call_at(tokens, index)
            && segments.len() >= 2
        {
            let last = segments.last().map(String::as_str).unwrap_or("");
            let raw_owner = segments.get(segments.len() - 2).map(String::as_str).unwrap_or("");
            if summary.resolve_token_owner(raw_owner) == "Ident" && matches!(last, "new" | "new_raw") {
                let first = split_commas(&arguments).into_iter().next().unwrap_or_default();
                match evaluate_string_expr(&first, context, locals, 0) {
                    Some(value)
                        if !matches!(value.as_str(), "path" | "mod" | "cfg_attr")
                            && (value.contains(super::proc_macro_strings::UNKNOWN_BUILDER)
                                || value.contains(super::proc_macro_text::UNKNOWN_FORMAT)) =>
                    {
                        return true;
                    }
                    Some(_) => {}
                    None => return true,
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && rhs_dangerous_ident_assignment(&group.stream().into_iter().collect::<Vec<_>>(), context, locals, summary)
        {
            return true;
        }
        index += 1;
    }
    false
}

fn collect_type_aliases(tokens: &[TokenTree], entries: &mut Vec<(Vec<String>, String)>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_name(ident) == "type"
            && let Some(TokenTree::Ident(alias)) = tokens.get(index + 1)
        {
            let mut cursor = index + 2;
            while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == '=') {
                cursor += 1;
            }
            if cursor + 1 < tokens.len() {
                cursor += 1;
                let mut path = Vec::new();
                while cursor < tokens.len() {
                    match &tokens[cursor] {
                        TokenTree::Ident(segment) => path.push(ident_name(segment)),
                        TokenTree::Punct(punct) if punct.as_char() == ':' => {}
                        TokenTree::Punct(punct) if punct.as_char() == ';' => break,
                        TokenTree::Punct(punct) if punct.as_char() == '<' => break,
                        _ => break,
                    }
                    cursor += 1;
                }
                if !path.is_empty() {
                    entries.push((path, ident_name(alias)));
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_type_aliases(&group.stream().into_iter().collect::<Vec<_>>(), entries);
        }
        index += 1;
    }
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

pub(super) fn module_token_exports(tokens: &[TokenTree]) -> HashMap<String, String> {
    let mut entries = Vec::new();
    let mut globs = Vec::new();
    collect_use_entries_recursive(tokens, &mut entries, &mut globs);
    let mut exports = HashMap::new();
    for (path, binding) in entries {
        if path.len() == 2
            && matches!(path[0].as_str(), "proc_macro" | "proc_macro2")
            && matches!(path[1].as_str(), "Ident" | "Punct" | "Group")
        {
            exports.insert(binding, path[1].clone());
        }
    }
    exports
}

fn resolve_token_alias_path(
    mut path: Vec<String>,
    aliases: &HashMap<String, Vec<String>>,
    module_exports: &HashMap<String, HashMap<String, String>>,
) -> Option<String> {
    for _ in 0..32 {
        if path.len() == 2
            && matches!(path[0].as_str(), "proc_macro" | "proc_macro2")
            && matches!(path[1].as_str(), "Ident" | "Punct" | "Group")
        {
            return Some(path[1].clone());
        }
        if path.len() == 2
            && let Some(exported) = module_exports.get(&path[0]).and_then(|entries| entries.get(&path[1]))
        {
            path = vec!["proc_macro".to_string(), exported.clone()];
            continue;
        }
        let first = path.first()?;
        let target = aliases.get(first)?;
        if target.len() == 1 && target.first() == Some(first) {
            return None;
        }
        let mut expanded = target.clone();
        expanded.extend(path.iter().skip(1).cloned());
        if expanded == path {
            return None;
        }
        path = expanded;
    }
    None
}

pub(super) fn collect_token_aliases(
    tokens: &[TokenTree],
    module_exports: &HashMap<String, HashMap<String, String>>,
) -> HashMap<String, String> {
    let mut entries: Vec<(Vec<String>, String)> = Vec::new();
    let mut globs: Vec<Vec<String>> = Vec::new();
    collect_use_entries_recursive(tokens, &mut entries, &mut globs);
    collect_type_aliases(tokens, &mut entries);
    let mut raw_aliases: HashMap<String, Vec<String>> = HashMap::new();
    for (path, binding) in &entries {
        raw_aliases.entry(binding.clone()).or_insert_with(|| path.clone());
    }
    let mut aliases = HashMap::new();
    for binding in raw_aliases.keys() {
        if let Some(target) = raw_aliases.get(binding)
            && let Some(canonical) = resolve_token_alias_path(target.clone(), &raw_aliases, module_exports)
        {
            aliases.insert(binding.clone(), canonical);
        }
    }
    aliases
}

pub(super) fn interpolated_attr_bracket_is_risky(contents: &[TokenTree], in_repetition: bool, known_safe: bool) -> bool {
    if !matches!(contents.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '#') {
        return false;
    }
    if in_repetition && known_safe && contents.len() == 2 && matches!(contents.get(1), Some(TokenTree::Ident(_))) {
        return false;
    }
    true
}

pub(super) fn bracket_mentions_path_or_cfg_attr(contents: &[TokenTree]) -> bool {
    contents
        .iter()
        .any(|token| matches!(token, TokenTree::Ident(ident) if matches!(ident_name(ident).as_str(), "path" | "cfg_attr")))
}
