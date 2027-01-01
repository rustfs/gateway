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

//! Token-construction API detection and per-module alias resolution for proc-macro synthesis.
//!
//! Responsible for: resolving token-type aliases and reexport chains per source module (with
//! `crate`/`self`/`super` prefixes and conflict fail-closed sentinels), spotting
//! `Ident::new`/`Ident::new_raw` names, `Punct::new('#')` plus `Group::new(Delimiter::Bracket, ...)`
//! construction, constructor function-item aliases, and quote interpolation shapes that synthesize
//! attributes, modules, or includes. NOT responsible for: folding string expressions, scanning
//! source files, or collecting exports. Upstream: token streams. Downstream:
//! `proc_macro_scan.rs`.

use std::collections::HashMap;

use proc_macro2::TokenTree;

use super::cfg_scan::ident_name;
use super::proc_macro_format::evaluate_format_parts;
use super::token_util::{is_double_colon, is_tuple_index, skip_angle_generics};

#[path = "proc_macro_token_aliases.rs"]
mod aliases;
use super::proc_macro_strings::{PARAM_TOKEN, ScanContext, UNKNOWN_BUILDER, evaluate_string_expr, parse_path_call, split_commas};
use super::proc_macro_taint::ScopeState;
use super::proc_macro_text::{SynthesisSummary, UNKNOWN_FORMAT};
pub(super) use aliases::{
    delimiter_variant_from_use_path, is_delimiter_glob, record_delimiter_const, resolve_delimiter_expression,
};

const RISKY_IDENT_NAMES: [&str; 6] = ["path", "mod", "cfg_attr", "include", "include_str", "include_bytes"];

pub(super) fn is_risky_ident_name(name: &str) -> bool {
    RISKY_IDENT_NAMES.contains(&name)
}

fn known_constructor_owner(name: &str) -> bool {
    matches!(
        name,
        "Ident"
            | "Punct"
            | "Group"
            | "String"
            | "Vec"
            | "VecDeque"
            | "HashMap"
            | "HashSet"
            | "BTreeMap"
            | "BTreeSet"
            | "BinaryHeap"
            | "LinkedList"
            | "Box"
            | "Rc"
            | "Arc"
            | "Cell"
            | "RefCell"
            | "Mutex"
            | "RwLock"
            | "Path"
            | "PathBuf"
            | "OsStr"
            | "OsString"
            | "CStr"
            | "CString"
            | "Cow"
            | "TokenStream"
            | "Formatter"
    )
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

fn module_path_segments(relative: &str) -> Vec<String> {
    let after = relative
        .find("/src/")
        .map(|position| &relative[position + 5..])
        .or_else(|| relative.strip_prefix("src/"))
        .unwrap_or(relative);
    let mut segments: Vec<String> = after
        .split('/')
        .map(|segment| segment.strip_suffix(".rs").unwrap_or(segment).to_string())
        .collect();
    match segments.last().map(String::as_str) {
        Some("lib") | Some("main") | Some("mod") => {
            segments.pop();
        }
        _ => {}
    }
    segments
}

/// Computes the candidate module-relative paths for a use path or call prefix.
fn normalized_use_candidates(parts: &[String], source_module: &str) -> Vec<Vec<String>> {
    let source: Vec<String> = source_module
        .split("::")
        .filter(|segment| !segment.is_empty())
        .map(str::to_string)
        .collect();
    let mut index = 0usize;
    let mut base: Option<Vec<String>> = None;
    while index < parts.len() {
        match parts[index].as_str() {
            "crate" => {
                base = Some(Vec::new());
                index += 1;
            }
            "self" => {
                base = Some(source.clone());
                index += 1;
            }
            "super" => {
                let mut candidate = base.clone().unwrap_or_else(|| source.clone());
                candidate.pop();
                base = Some(candidate);
                index += 1;
            }
            _ => break,
        }
    }
    let rest: Vec<String> = parts[index..].to_vec();
    let mut results = Vec::new();
    match base {
        Some(mut candidate) => {
            candidate.extend(rest);
            results.push(candidate);
        }
        None => {
            results.push(rest.clone());
            if !source.is_empty() {
                let mut candidate = source;
                candidate.extend(rest);
                results.push(candidate);
            }
        }
    }
    results.retain(|candidate| !candidate.is_empty());
    results.sort();
    results.dedup();
    results
}

fn resolve_owner_path(segments: &[String], summary: &SynthesisSummary) -> String {
    if segments.len() < 2 {
        return String::new();
    }
    let last = segments.last().map(String::as_str).unwrap_or("");
    if !matches!(last, "new" | "new_raw") {
        return String::new();
    }
    let owner = segments.get(segments.len() - 2).map(String::as_str).unwrap_or("");
    if let Some(map) = summary.token_modules.get(&summary.source_module)
        && let Some(mapped) = map.get(owner)
    {
        return mapped.clone();
    }
    let module_part = &segments[..segments.len() - 2];
    if !module_part.is_empty() {
        for key in normalized_use_candidates(module_part, &summary.source_module) {
            let key = key.join("::");
            if let Some(map) = summary.token_modules.get(&key)
                && let Some(mapped) = map.get(owner)
            {
                return mapped.clone();
            }
        }
    }
    if let Some(mapped) = summary.token_aliases.get(owner) {
        return mapped.clone();
    }
    owner.to_string()
}

pub(super) struct TokenSourceAliases {
    pub(super) per_file: Vec<HashMap<String, String>>,
    pub(super) modules: HashMap<String, HashMap<String, String>>,
    pub(super) module_of_file: Vec<String>,
}

/// Resolves token aliases and reexport chains per source module and returns one alias map per file.
/// Conflicting bindings inside a module are marked with the `?` sentinel so callers fail closed.
pub(super) fn collect_token_source_aliases(parsed: &[(String, Vec<TokenTree>)]) -> TokenSourceAliases {
    let (per_file, modules, module_of_file) = aliases::resolve_aliases(parsed);
    TokenSourceAliases {
        per_file,
        modules,
        module_of_file,
    }
}

fn strip_constructor_trailing_semicolons(mut tokens: &[TokenTree]) -> &[TokenTree] {
    while matches!(tokens.last(), Some(TokenTree::Punct(punct)) if matches!(punct.as_char(), ';' | '?')) {
        tokens = &tokens[..tokens.len() - 1];
    }
    tokens
}

fn trim_trailing_commas(mut tokens: &[TokenTree]) -> &[TokenTree] {
    while matches!(tokens.last(), Some(TokenTree::Punct(punct)) if punct.as_char() == ',') {
        tokens = &tokens[..tokens.len() - 1];
    }
    tokens
}

fn has_top_level_comma(tokens: &[TokenTree]) -> bool {
    tokens
        .iter()
        .any(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == ','))
}

fn strip_leading_ref_or_deref(tokens: &[TokenTree]) -> Option<&[TokenTree]> {
    let TokenTree::Punct(punct) = tokens.first()? else {
        return None;
    };
    if !matches!(punct.as_char(), '&' | '*') {
        return None;
    }
    let mut rest = &tokens[1..];
    if punct.as_char() == '&' && matches!(rest.first(), Some(TokenTree::Ident(ident)) if ident_name(ident) == "mut") {
        rest = &rest[1..];
    }
    Some(rest)
}

fn strip_trailing_wrapper_method(tokens: &[TokenTree]) -> Option<&[TokenTree]> {
    let len = tokens.len();
    if len < 4 {
        return None;
    }
    let TokenTree::Group(group) = tokens.last()? else {
        return None;
    };
    if group.delimiter() != proc_macro2::Delimiter::Parenthesis {
        return None;
    }
    let TokenTree::Ident(method) = tokens.get(len - 2)? else {
        return None;
    };
    let TokenTree::Punct(dot) = tokens.get(len - 3)? else {
        return None;
    };
    if dot.as_char() != '.' {
        return None;
    }
    if !matches!(
        ident_name(method).as_str(),
        "unwrap"
            | "expect"
            | "unwrap_or"
            | "unwrap_or_else"
            | "unwrap_or_default"
            | "as_ref"
            | "as_mut"
            | "clone"
            | "into"
            | "ok"
            | "to_owned"
    ) {
        return None;
    }
    Some(&tokens[..len - 3])
}

fn strip_trailing_accessor(tokens: &[TokenTree]) -> Option<&[TokenTree]> {
    let len = tokens.len();
    if len < 2 {
        return None;
    }
    if let (Some(TokenTree::Punct(punct)), Some(TokenTree::Literal(literal))) = (tokens.get(len - 2), tokens.get(len - 1))
        && punct.as_char() == '.'
        && is_tuple_index(literal)
    {
        return Some(&tokens[..len - 2]);
    }
    if let Some(TokenTree::Group(group)) = tokens.last()
        && group.delimiter() == proc_macro2::Delimiter::Bracket
    {
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        if inner.len() == 1 && matches!(&inner[0], TokenTree::Literal(literal) if is_tuple_index(literal)) {
            return Some(&tokens[..len - 1]);
        }
    }
    None
}

fn container_wrapper_argument(tokens: &[TokenTree]) -> Option<Vec<TokenTree>> {
    let (segments, arguments) = parse_path_call(tokens)?;
    let last = segments.last()?.as_str();
    let parent = if segments.len() >= 2 {
        segments[segments.len() - 2].as_str()
    } else {
        ""
    };
    let is_container = matches!(last, "Some" | "Ok")
        || (last == "new" && matches!(parent, "Box" | "Rc" | "Arc" | "RefCell" | "Cell" | "Mutex" | "RwLock" | "UnsafeCell"));
    if !is_container {
        return None;
    }
    let mut parts = split_commas(&arguments).into_iter().filter(|part| !part.is_empty());
    let argument = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    Some(argument)
}

fn array_element_tokens(inner: &[TokenTree]) -> Option<&[TokenTree]> {
    let inner = trim_trailing_commas(inner);
    if let Some(semi) = inner
        .iter()
        .position(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == ';'))
    {
        if semi == 0 || semi + 1 >= inner.len() {
            return None;
        }
        let lhs = trim_trailing_commas(&inner[..semi]);
        return (!has_top_level_comma(lhs)).then_some(lhs);
    }
    (!has_top_level_comma(inner)).then_some(inner)
}

pub(super) fn rhs_constructor_item(tokens: &[TokenTree], summary: &SynthesisSummary, scope: &ScopeState) -> Option<String> {
    rhs_constructor_item_inner(tokens, summary, scope, 0)
}

fn rhs_constructor_item_inner(
    mut tokens: &[TokenTree],
    summary: &SynthesisSummary,
    scope: &ScopeState,
    depth: usize,
) -> Option<String> {
    if depth > 16 {
        return None;
    }
    loop {
        tokens = strip_constructor_trailing_semicolons(tokens);
        if tokens.is_empty() {
            return None;
        }
        if let Some(as_index) = tokens
            .iter()
            .position(|token| matches!(token, TokenTree::Ident(ident) if ident_name(ident) == "as"))
            && as_index > 0
            && as_index + 1 < tokens.len()
        {
            tokens = &tokens[..as_index];
            continue;
        }
        if let Some(rest) = strip_leading_ref_or_deref(tokens) {
            tokens = rest;
            continue;
        }
        if let Some(rest) = strip_trailing_wrapper_method(tokens) {
            tokens = rest;
            continue;
        }
        if let Some(rest) = strip_trailing_accessor(tokens) {
            tokens = rest;
            continue;
        }
        if tokens.len() == 2
            && matches!(&tokens[0], TokenTree::Ident(ident) if matches!(ident_name(ident).as_str(), "unsafe" | "async" | "move" | "const"))
            && let TokenTree::Group(group) = &tokens[1]
            && group.delimiter() == proc_macro2::Delimiter::Brace
        {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            return rhs_constructor_item_inner(&inner, summary, scope, depth + 1);
        }
        break;
    }
    if let [TokenTree::Group(group)] = tokens {
        match group.delimiter() {
            proc_macro2::Delimiter::Brace | proc_macro2::Delimiter::Parenthesis => {
                let raw: Vec<TokenTree> = group.stream().into_iter().collect();
                let inner = trim_trailing_commas(&raw);
                if has_top_level_comma(inner) {
                    return None;
                }
                return rhs_constructor_item_inner(inner, summary, scope, depth + 1);
            }
            proc_macro2::Delimiter::Bracket => {
                let raw: Vec<TokenTree> = group.stream().into_iter().collect();
                let element = array_element_tokens(&raw)?;
                return rhs_constructor_item_inner(element, summary, scope, depth + 1);
            }
            _ => {}
        }
    }
    if let Some(argument) = container_wrapper_argument(tokens) {
        return rhs_constructor_item_inner(&argument, summary, scope, depth + 1);
    }
    let mut cursor = 0usize;
    while is_double_colon(tokens, cursor) {
        cursor += 2;
    }
    let mut segments = Vec::new();
    loop {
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
        break;
    }
    if cursor != tokens.len() {
        return None;
    }
    if segments.len() == 1 {
        return scope.constructors.get(&segments[0]).cloned();
    }
    let last = segments.last()?;
    if !matches!(last.as_str(), "new" | "new_raw") {
        return None;
    }
    let owner = resolve_owner_path(&segments, summary);
    matches!(owner.as_str(), "Ident" | "Punct" | "Group").then_some(owner)
}

fn path_segments_ending_at(tokens: &[TokenTree], index: usize) -> Vec<String> {
    let Some(TokenTree::Ident(ident)) = tokens.get(index) else {
        return Vec::new();
    };
    let mut segments = vec![ident_name(ident)];
    let mut cursor = index;
    while cursor >= 3
        && matches!(&tokens[cursor - 1], TokenTree::Punct(punct) if punct.as_char() == ':')
        && matches!(&tokens[cursor - 2], TokenTree::Punct(punct) if punct.as_char() == ':')
    {
        match &tokens[cursor - 3] {
            TokenTree::Ident(previous) => {
                segments.insert(0, ident_name(previous));
                cursor -= 3;
            }
            _ => break,
        }
    }
    segments
}

fn note_format_ident_invocation(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    scope: &ScopeState,
    summary: &mut SynthesisSummary,
) -> bool {
    if !matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!') {
        return false;
    }
    let Some(TokenTree::Group(group)) = tokens.get(index + 2) else {
        return false;
    };
    let segments = path_segments_ending_at(tokens, index);
    if !summary.macro_aliases.is_format_ident_path(&segments) {
        return false;
    }
    let body: Vec<TokenTree> = group.stream().into_iter().collect();
    let parts = split_commas(&body);
    let value = evaluate_format_parts(&parts, context, &scope.values, 0);
    match value {
        Some(value)
            if is_risky_ident_name(&value)
                || value.contains(UNKNOWN_BUILDER)
                || value.contains(UNKNOWN_FORMAT)
                || value.contains(PARAM_TOKEN) =>
        {
            summary.record_dangerous_ident();
        }
        Some(_) => {}
        None => summary.record_dangerous_ident(),
    }
    true
}

fn accessor_call_at(tokens: &[TokenTree], index: usize) -> Option<Vec<TokenTree>> {
    let TokenTree::Ident(_) = tokens.get(index)? else {
        return None;
    };
    let mut cursor = index + 1;
    let mut saw_accessor = false;
    loop {
        match tokens.get(cursor) {
            Some(TokenTree::Punct(punct)) if punct.as_char() == '.' => match tokens.get(cursor + 1) {
                Some(TokenTree::Literal(literal)) if is_tuple_index(literal) => {
                    cursor += 2;
                    saw_accessor = true;
                }
                _ => return None,
            },
            Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Bracket => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if inner.len() == 1 && matches!(&inner[0], TokenTree::Literal(literal) if is_tuple_index(literal)) {
                    cursor += 1;
                    saw_accessor = true;
                } else {
                    return None;
                }
            }
            Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Parenthesis && saw_accessor => {
                return Some(group.stream().into_iter().collect());
            }
            _ => return None,
        }
    }
}

fn apply_token_api_call(
    owner: &str,
    last: &str,
    first: &[TokenTree],
    context: &ScanContext<'_>,
    scope: &ScopeState,
    summary: &mut SynthesisSummary,
) {
    match (owner, last) {
        ("Ident", "new" | "new_raw") => match evaluate_string_expr(first, context, &scope.values, 0) {
            Some(value)
                if is_risky_ident_name(&value)
                    || value.contains(UNKNOWN_BUILDER)
                    || value.contains(UNKNOWN_FORMAT)
                    || value.contains(PARAM_TOKEN) =>
            {
                summary.record_dangerous_ident();
            }
            Some(_) => {}
            None => summary.record_dangerous_ident(),
        },
        ("Punct", "new") => match evaluate_string_expr(first, context, &scope.values, 0) {
            Some(value) if value == "#" => summary.record_punct_hash(),
            Some(value) if value == "!" => summary.record_punct_bang(),
            Some(value) if value.chars().count() == 1 => {}
            Some(_) => {
                summary.record_punct_hash();
                summary.record_punct_bang();
            }
            None => {
                summary.record_punct_hash();
                summary.record_punct_bang();
            }
        },
        ("Group", "new") => {
            let resolved = resolve_delimiter_expression(first, summary, scope);
            match resolved.as_deref() {
                Some("Bracket") => summary.record_bracket_group(),
                Some(_) => {}
                None => summary.record_bracket_group(),
            }
        }
        ("?", _) => {
            match evaluate_string_expr(first, context, &scope.values, 0) {
                Some(value) => {
                    if is_risky_ident_name(&value)
                        || value.contains(UNKNOWN_BUILDER)
                        || value.contains(UNKNOWN_FORMAT)
                        || value.contains(PARAM_TOKEN)
                    {
                        summary.record_dangerous_ident();
                    }
                    if value == "#" {
                        summary.record_punct_hash();
                    } else if value == "!" {
                        summary.record_punct_bang();
                    } else if value.chars().count() != 1 {
                        summary.record_punct_hash();
                        summary.record_punct_bang();
                    }
                }
                None => summary.record_dangerous_ident(),
            }
            let resolved = resolve_delimiter_expression(first, summary, scope);
            match resolved.as_deref() {
                Some("Brace" | "Parenthesis" | "None") => {}
                _ => summary.record_bracket_group(),
            }
        }
        (owner, "new" | "new_raw") if !known_constructor_owner(owner) => summary.risky = true,
        _ => {}
    }
}

pub(super) fn note_token_api_call(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    scope: &ScopeState,
    summary: &mut SynthesisSummary,
) {
    if note_format_ident_invocation(tokens, index, context, scope, summary) {
        return;
    }
    if let Some((_, segments, arguments)) = call_at(tokens, index) {
        let parameters = split_commas(&arguments);
        let first = parameters.first().map(Vec::as_slice).unwrap_or(&[]);
        if first.is_empty() {
            return;
        }
        let (owner, last) = if segments.len() == 1 {
            let Some(owner) = scope.constructors.get(&segments[0]) else {
                return;
            };
            (owner.clone(), "new".to_string())
        } else {
            let last = segments.last().cloned().unwrap_or_default();
            if !matches!(last.as_str(), "new" | "new_raw") {
                return;
            }
            (resolve_owner_path(&segments, summary), last)
        };
        apply_token_api_call(&owner, &last, first, context, scope, summary);
        return;
    }
    if let Some(arguments) = accessor_call_at(tokens, index) {
        let Some(TokenTree::Ident(ident)) = tokens.get(index) else {
            return;
        };
        let Some(owner) = scope.constructors.get(&ident_name(ident)) else {
            return;
        };
        let parameters = split_commas(&arguments);
        let first = parameters.first().map(Vec::as_slice).unwrap_or(&[]);
        if first.is_empty() {
            return;
        }
        apply_token_api_call(owner, "new", first, context, scope, summary);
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
            if matches!(last, "new" | "new_raw") {
                let owner = resolve_owner_path(&segments, summary);
                if owner == "Ident" {
                    let first = split_commas(&arguments).into_iter().next().unwrap_or_default();
                    match evaluate_string_expr(&first, context, locals, 0) {
                        Some(value)
                            if is_risky_ident_name(&value)
                                || value.contains(UNKNOWN_BUILDER)
                                || value.contains(UNKNOWN_FORMAT)
                                || value.contains(super::proc_macro_strings::PARAM_TOKEN) =>
                        {
                            return true;
                        }
                        Some(_) => {}
                        None => return true,
                    }
                } else if owner == "?" || !known_constructor_owner(&owner) {
                    return true;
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

pub(super) fn interpolated_attr_bracket_is_risky(contents: &[TokenTree], known_safe: bool) -> bool {
    if !matches!(contents.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '#') {
        return false;
    }
    if known_safe && contents.len() == 2 && matches!(contents.get(1), Some(TokenTree::Ident(_))) {
        return false;
    }
    true
}

pub(super) fn bracket_mentions_path_or_cfg_attr(contents: &[TokenTree]) -> bool {
    contents
        .iter()
        .any(|token| matches!(token, TokenTree::Ident(ident) if matches!(ident_name(ident).as_str(), "path" | "cfg_attr")))
}
