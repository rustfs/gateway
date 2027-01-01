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

//! Shared token, path, and parsing helpers for the DTO path guard.
//!
//! Responsible for: comma splitting, double-colon punctuation checks, tuple-index detection,
//! angle-generic skipping, identifier normalization, directory helpers, `use`-entry parsing,
//! cfg-argument parsing, and trailing-semicolon stripping. NOT responsible for: source traversal,
//! cfg evaluation, or module-specific classification. Upstream: token streams and relative source
//! paths. Downstream: `cfg_scan.rs`, `module_macros.rs`, `macro_template.rs`, `macro_exports.rs`,
//! `module_scope.rs`, `excluded_audit.rs`, `path_targets.rs`, `include_eval.rs`,
//! `proc_macro_*.rs`, `depinfo_facts.rs`, and `profile_cfgs.rs`.

use proc_macro2::{Delimiter, Spacing, TokenTree};

pub(super) fn split_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for token in tokens {
        if matches!(token, TokenTree::Punct(punct) if punct.as_char() == ',') {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(token.clone());
        }
    }
    parts.push(current);
    parts
}

pub(super) fn split_commas_nonempty(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    split_commas(tokens).into_iter().filter(|part| !part.is_empty()).collect()
}

pub(super) fn is_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ':' && punct.spacing() == Spacing::Joint)
        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}

pub(super) fn is_double_colon_loose(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}

pub(super) fn is_preceded_by_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    index >= 2
        && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && matches!(tokens.get(index - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}

pub(super) fn is_tuple_index(literal: &proc_macro2::Literal) -> bool {
    let text = literal.to_string();
    !text.is_empty() && text.chars().all(|ch| ch.is_ascii_digit())
}

pub(super) fn skip_angle_generics(tokens: &[TokenTree], cursor: &mut usize) {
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

pub(super) fn token_ident_name(token: Option<&TokenTree>) -> Option<String> {
    match token {
        Some(TokenTree::Ident(ident)) => Some(super::cfg_scan::ident_name(ident)),
        _ => None,
    }
}

pub(super) fn token_is_punct(token: Option<&TokenTree>, ch: char) -> bool {
    matches!(token, Some(TokenTree::Punct(punct)) if punct.as_char() == ch)
}

pub(super) fn token_ident_is(token: Option<&TokenTree>, expected: &str) -> bool {
    token_ident_name(token).as_deref() == Some(expected)
}

pub(super) fn macro_rules_name_at(tokens: &[TokenTree], index: usize) -> Option<&proc_macro2::Ident> {
    if !matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_is(ident, "macro_rules"))
        || !token_is_punct(tokens.get(index + 1), '!')
    {
        return None;
    }
    match tokens.get(index + 2) {
        Some(TokenTree::Ident(name)) => Some(name),
        _ => None,
    }
}

pub(super) fn macro_rules_body_at(tokens: &[TokenTree], index: usize) -> Option<(&proc_macro2::Ident, &proc_macro2::Group)> {
    let name = macro_rules_name_at(tokens, index)?;
    match tokens.get(index + 3) {
        Some(TokenTree::Group(body)) => Some((name, body)),
        _ => None,
    }
}

pub(super) fn use_clause_at(tokens: &[TokenTree], index: usize) -> Option<(Vec<TokenTree>, usize)> {
    let TokenTree::Ident(ident) = tokens.get(index)? else {
        return None;
    };
    if !super::cfg_scan::ident_is(ident, "use")
        || matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '<')
    {
        return None;
    }
    let mut cursor = index + 1;
    while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
        cursor += 1;
    }
    Some((tokens[index + 1..cursor].to_vec(), cursor.saturating_add(1)))
}

pub(super) fn skip_visibility(tokens: &[TokenTree], mut index: usize) -> usize {
    if matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_is(ident, "pub")) {
        index += 1;
        if matches!(tokens.get(index), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
            index += 1;
        }
    }
    index
}

pub(super) fn preceding_attributes(
    tokens: &[TokenTree],
    item_index: usize,
    skip_visibility_flag: bool,
) -> Vec<&proc_macro2::Group> {
    let mut cursor = item_index;
    if skip_visibility_flag
        && cursor >= 2
        && matches!(tokens.get(cursor - 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
        && matches!(tokens.get(cursor - 2), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_is(ident, "pub"))
    {
        cursor -= 2;
    } else if skip_visibility_flag
        && cursor >= 1
        && matches!(tokens.get(cursor - 1), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_is(ident, "pub"))
    {
        cursor -= 1;
    }
    let mut attributes = Vec::new();
    while cursor >= 2
        && matches!(tokens.get(cursor - 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket)
        && matches!(tokens.get(cursor - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == '#')
    {
        if let Some(TokenTree::Group(group)) = tokens.get(cursor - 1) {
            attributes.push(group);
        }
        cursor -= 2;
    }
    attributes
}

pub(super) fn parent_dir(source_rel: &str) -> &str {
    source_rel.rsplit_once('/').map_or("", |(parent, _)| parent)
}

pub(super) fn module_role_dir(relative: &str) -> String {
    if let Some(prefix) = relative.strip_suffix("/mod.rs") {
        return prefix.to_string();
    }
    if let Some(stem) = relative.strip_suffix(".rs") {
        return stem.to_string();
    }
    parent_dir(relative).to_string()
}

pub(super) fn normalize_ident(name: &str) -> String {
    name.replace('-', "_")
}

pub(super) fn strip_trailing_semicolon(tokens: &[TokenTree]) -> &[TokenTree] {
    match tokens.last() {
        Some(TokenTree::Punct(punct)) if punct.as_char() == ';' => &tokens[..tokens.len() - 1],
        _ => tokens,
    }
}

pub(super) fn parse_cfg_argument<F: Extend<String>, V: Extend<String>>(argument: &str, flags: &mut F, values: &mut V) {
    if let Some((name, value)) = argument.split_once('=') {
        values.extend(Some(format!("{}={}", name.trim(), value.trim().trim_matches('"'))));
    } else if !argument.is_empty() {
        flags.extend(Some(argument.trim().to_string()));
    }
}

fn double_colon_with(loose: bool, tokens: &[TokenTree], index: usize) -> bool {
    if loose {
        is_double_colon_loose(tokens, index)
    } else {
        is_double_colon(tokens, index)
    }
}

fn parse_use_entries_impl(
    tokens: &[TokenTree],
    index: &mut usize,
    prefix: &[String],
    entries: &mut Vec<(Vec<String>, String)>,
    globs: &mut Vec<Vec<String>>,
    loose_colon: bool,
    self_fallback: &str,
) {
    while double_colon_with(loose_colon, tokens, *index) {
        *index += 2;
    }
    if let Some(TokenTree::Group(group)) = tokens.get(*index) {
        if group.delimiter() == proc_macro2::Delimiter::Brace {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            for part in split_commas_nonempty(&inner) {
                let mut part_index = 0usize;
                parse_use_entries_impl(&part, &mut part_index, prefix, entries, globs, loose_colon, self_fallback);
            }
        }
        *index += 1;
        return;
    }
    if matches!(tokens.get(*index), Some(TokenTree::Punct(punct)) if punct.as_char() == '*') {
        globs.push(prefix.to_vec());
        *index += 1;
        return;
    }
    let Some(TokenTree::Ident(ident)) = tokens.get(*index) else {
        return;
    };
    let name = super::cfg_scan::ident_name(ident);
    *index += 1;
    let mut path = prefix.to_vec();
    if name != "self" {
        path.push(name.clone());
    }
    if double_colon_with(loose_colon, tokens, *index) {
        *index += 2;
        parse_use_entries_impl(tokens, index, &path, entries, globs, loose_colon, self_fallback);
        return;
    }
    let binding = if matches!(tokens.get(*index), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "as")
        && let Some(TokenTree::Ident(alias)) = tokens.get(*index + 1)
    {
        *index += 2;
        super::cfg_scan::ident_name(alias)
    } else if name == "self" {
        prefix.last().cloned().unwrap_or_else(|| self_fallback.to_string())
    } else {
        name
    };
    entries.push((path, binding));
}

pub(super) fn parse_use_entries(
    tokens: &[TokenTree],
    index: &mut usize,
    prefix: &[String],
    entries: &mut Vec<(Vec<String>, String)>,
    globs: &mut Vec<Vec<String>>,
) {
    parse_use_entries_impl(tokens, index, prefix, entries, globs, false, "");
}

pub(super) fn parse_use_entries_loose(
    tokens: &[TokenTree],
    index: &mut usize,
    prefix: &[String],
    entries: &mut Vec<(Vec<String>, String)>,
    globs: &mut Vec<Vec<String>>,
) {
    parse_use_entries_impl(tokens, index, prefix, entries, globs, true, "");
}

pub(super) fn parse_use_entries_loose_self(
    tokens: &[TokenTree],
    index: &mut usize,
    prefix: &[String],
    entries: &mut Vec<(Vec<String>, String)>,
    globs: &mut Vec<Vec<String>>,
) {
    parse_use_entries_impl(tokens, index, prefix, entries, globs, true, "self");
}
