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

//! String-expression evaluation for proc-macro scanning.
//!
//! Responsible for: folding string literals, `format!`/`concat!`/`include_str!`/`include_bytes!`,
//! array/Vec joins, binary `+`, initializers, and local `let`/String-builder/assignment updates.
//! NOT responsible for: risky-text classification, token-construction APIs, walking proc-macro
//! source files, collecting exports, or reporting invocation errors. Upstream: token streams and
//! workspace source files. Downstream: `proc_macro_scan.rs` and `proc_macro_tokens.rs`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};

use super::proc_macro_format::{evaluate_format_parts, evaluate_if_expr};

pub(super) fn literal_text(literal: &proc_macro2::Literal) -> Option<String> {
    if let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone()))) {
        return Some(value.value());
    }
    if let Ok(value) = syn::parse2::<syn::LitChar>(TokenStream::from(TokenTree::Literal(literal.clone()))) {
        return Some(value.value().to_string());
    }
    syn::parse2::<syn::LitByteStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes.value()).into_owned())
}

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

pub(super) struct ScanContext<'a> {
    pub(super) root: Option<&'a Path>,
    pub(super) source_rel: &'a str,
    pub(super) consts: &'a HashMap<String, String>,
}

impl ScanContext<'_> {
    pub(super) fn resolve(&self, name: &str, locals: &HashMap<String, String>) -> Option<String> {
        locals.get(name).cloned().or_else(|| self.consts.get(name).cloned())
    }
}

pub(super) const UNKNOWN_BUILDER: &str = "\u{0}unknown-builder";
pub(super) const PARAM_TOKEN: &str = "\u{0}param-token\u{0}";

pub(super) enum BuilderUpdate {
    Updated(String, String),
    Failed(String),
}

fn is_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ':' && punct.spacing() == Spacing::Joint)
        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}

pub(super) fn parse_call(tokens: &[TokenTree]) -> Option<(Vec<String>, Vec<TokenTree>)> {
    let TokenTree::Group(group) = tokens.last()? else {
        return None;
    };
    let mut end = tokens.len().checked_sub(1)?;
    if end == 0 || !matches!(&tokens[end - 1], TokenTree::Punct(punct) if punct.as_char() == '!') {
        return None;
    }
    end -= 1;
    let mut segments = Vec::new();
    let mut cursor = 0usize;
    if is_double_colon(tokens, cursor) {
        cursor += 2;
    }
    loop {
        let TokenTree::Ident(ident) = tokens.get(cursor)? else {
            return None;
        };
        segments.push(super::cfg_scan::ident_name(ident));
        cursor += 1;
        if cursor == end {
            break;
        }
        if !is_double_colon(tokens, cursor) {
            return None;
        }
        cursor += 2;
    }
    Some((segments, group.stream().into_iter().collect()))
}

pub(super) fn parse_path_call(tokens: &[TokenTree]) -> Option<(Vec<String>, Vec<TokenTree>)> {
    let TokenTree::Group(group) = tokens.last()? else {
        return None;
    };
    let end = tokens.len().checked_sub(1)?;
    let mut segments = Vec::new();
    let mut cursor = 0usize;
    if is_double_colon(tokens, cursor) {
        cursor += 2;
    }
    loop {
        let TokenTree::Ident(ident) = tokens.get(cursor)? else {
            return None;
        };
        segments.push(super::cfg_scan::ident_name(ident));
        cursor += 1;
        if cursor == end {
            break;
        }
        if !is_double_colon(tokens, cursor) {
            return None;
        }
        cursor += 2;
    }
    Some((segments, group.stream().into_iter().collect()))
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

pub(super) fn parse_path_call_at(tokens: &[TokenTree], index: usize) -> Option<(usize, Vec<String>, Vec<TokenTree>)> {
    let mut cursor = index;
    let mut segments = Vec::new();
    if is_double_colon(tokens, cursor) {
        cursor += 2;
    }
    loop {
        if let Some(TokenTree::Group(group)) = tokens.get(cursor) {
            if group.delimiter() != Delimiter::Parenthesis || segments.is_empty() {
                return None;
            }
            return Some((cursor, segments, group.stream().into_iter().collect()));
        }
        let TokenTree::Ident(ident) = tokens.get(cursor)? else {
            return None;
        };
        segments.push(super::cfg_scan::ident_name(ident));
        cursor += 1;
        if is_double_colon(tokens, cursor) {
            cursor += 2;
            skip_angle_generics(tokens, &mut cursor);
        }
    }
}

pub(super) fn receiver_ident(tokens: &[TokenTree]) -> Option<String> {
    let mut stripped = tokens;
    loop {
        match stripped.first() {
            Some(TokenTree::Punct(punct)) if matches!(punct.as_char(), '&' | '*') => stripped = &stripped[1..],
            Some(TokenTree::Ident(ident)) if matches!(super::cfg_scan::ident_name(ident).as_str(), "mut" | "ref") => {
                stripped = &stripped[1..];
            }
            _ => break,
        }
    }
    if let Some(key) = chain_key(stripped) {
        if stripped.len() > 1 {
            return Some(key);
        }
        if let [TokenTree::Ident(ident)] = stripped {
            return Some(super::cfg_scan::ident_name(ident));
        }
        return Some(key);
    }
    None
}

pub(super) fn parse_method_call(tokens: &[TokenTree]) -> Option<(&[TokenTree], String, Vec<TokenTree>)> {
    let len = tokens.len();
    if len < 3 {
        return None;
    }
    let TokenTree::Group(group) = &tokens[len - 1] else {
        return None;
    };
    let TokenTree::Ident(method) = &tokens[len - 2] else {
        return None;
    };
    let TokenTree::Punct(dot) = &tokens[len - 3] else {
        return None;
    };
    if dot.as_char() != '.' {
        return None;
    }
    Some((
        &tokens[..len - 3],
        super::cfg_scan::ident_name(method),
        group.stream().into_iter().collect(),
    ))
}

pub(super) fn evaluate_element_list(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    depth: usize,
) -> Option<Vec<String>> {
    if tokens.len() == 1
        && let TokenTree::Group(group) = &tokens[0]
        && group.delimiter() == Delimiter::Bracket
    {
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        let mut values = Vec::new();
        for part in split_commas(&inner) {
            if part.is_empty() {
                continue;
            }
            values.push(evaluate_string_expr(&part, context, locals, depth + 1)?);
        }
        return Some(values);
    }
    if let Some((segments, arguments)) = parse_call(tokens)
        && segments.last().is_some_and(|name| name == "vec")
    {
        let mut values = Vec::new();
        for part in split_commas(&arguments) {
            if part.is_empty() {
                continue;
            }
            values.push(evaluate_string_expr(&part, context, locals, depth + 1)?);
        }
        return Some(values);
    }
    None
}

pub(super) fn evaluate_method_call(
    receiver: &[TokenTree],
    method: &str,
    arguments: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    depth: usize,
) -> Option<String> {
    if matches!(method, "concat" | "join") {
        let parts = evaluate_element_list(receiver, context, locals, depth)?;
        if method == "concat" {
            return Some(parts.concat());
        }
        let separator = split_commas(arguments)
            .first()
            .and_then(|part| evaluate_string_expr(part, context, locals, depth + 1))
            .unwrap_or_default();
        return Some(parts.join(&separator));
    }
    let value = evaluate_string_expr(receiver, context, locals, depth + 1)?;
    match method {
        "to_string" | "to_owned" | "as_str" | "trim" | "trim_matches" | "trim_start" | "trim_end" | "clone" | "into" => {
            if value.contains(PARAM_TOKEN) {
                Some(UNKNOWN_BUILDER.to_string())
            } else {
                Some(value)
            }
        }
        "replace" => {
            let parts = split_commas(arguments);
            if parts.len() == 2 {
                let from = evaluate_string_expr(&parts[0], context, locals, depth + 1)?;
                let to = evaluate_string_expr(&parts[1], context, locals, depth + 1)?;
                let replaced = value.replace(&from, &to);
                if replaced.contains(PARAM_TOKEN) {
                    Some(UNKNOWN_BUILDER.to_string())
                } else {
                    Some(replaced)
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_numeric_operand(tokens: &[TokenTree]) -> bool {
    let [TokenTree::Literal(literal)] = tokens else {
        return false;
    };
    let text = literal.to_string();
    let first = text.chars().next().unwrap_or(' ');
    first.is_ascii_digit() && syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone()))).is_err()
}

pub(super) fn bracket_index_text(tokens: &[TokenTree]) -> String {
    let mut out = String::new();
    for token in tokens {
        match token {
            TokenTree::Ident(ident) => out.push_str(&super::cfg_scan::ident_name(ident)),
            TokenTree::Literal(literal) => out.push_str(&literal.to_string()),
            TokenTree::Punct(punct) => out.push(punct.as_char()),
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                out.push_str(&bracket_index_text(&inner));
            }
        }
    }
    out
}

fn is_tuple_index(literal: &proc_macro2::Literal) -> bool {
    let text = literal.to_string();
    !text.is_empty() && text.chars().all(|ch| ch.is_ascii_digit())
}

pub(super) fn chain_key(tokens: &[TokenTree]) -> Option<String> {
    let TokenTree::Ident(first) = tokens.first()? else {
        return None;
    };
    let mut key = super::cfg_scan::ident_name(first);
    let mut cursor = 1usize;
    while cursor < tokens.len() {
        match &tokens[cursor] {
            TokenTree::Punct(punct) if punct.as_char() == '.' => {
                cursor += 1;
                match tokens.get(cursor)? {
                    TokenTree::Ident(field) => {
                        key.push('.');
                        key.push_str(&super::cfg_scan::ident_name(field));
                        cursor += 1;
                    }
                    TokenTree::Literal(literal) if is_tuple_index(literal) => {
                        key.push('.');
                        key.push_str(&literal.to_string());
                        cursor += 1;
                    }
                    _ => return None,
                }
            }
            TokenTree::Group(group) if group.delimiter() == Delimiter::Bracket => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                key.push('[');
                key.push_str(&bracket_index_text(&inner));
                key.push(']');
                cursor += 1;
            }
            _ => return None,
        }
    }
    Some(key)
}

pub(super) fn evaluate_string_expr(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    depth: usize,
) -> Option<String> {
    if depth > 16 {
        return None;
    }
    if tokens.len() > 1
        && let Some(key) = chain_key(tokens)
    {
        return locals.get(&key).cloned();
    }
    if matches!(tokens.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '&') {
        return evaluate_string_expr(&tokens[1..], context, locals, depth + 1);
    }
    if matches!(tokens.first(), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "if") {
        return evaluate_if_expr(tokens, context, locals, depth);
    }
    if let Some((receiver, method, arguments)) = parse_method_call(tokens) {
        return evaluate_method_call(receiver, &method, &arguments, context, locals, depth);
    }
    if let Some((segments, arguments)) = parse_path_call(tokens)
        && segments.len() >= 2
    {
        let last = segments.last().map(String::as_str).unwrap_or("");
        let owner = segments.get(segments.len() - 2).map(String::as_str).unwrap_or("");
        if owner == "String" && matches!(last, "new" | "default" | "with_capacity") {
            return Some(String::new());
        }
        if owner == "String" && last == "from" {
            let parts = split_commas(&arguments);
            return evaluate_string_expr(parts.first()?, context, locals, depth + 1);
        }
        if owner == "Ident" && matches!(last, "new" | "new_raw") {
            return evaluate_string_expr(split_commas(&arguments).first()?, context, locals, depth + 1);
        }
        if owner == "Literal" && matches!(last, "string" | "byte_string") {
            return evaluate_string_expr(split_commas(&arguments).first()?, context, locals, depth + 1);
        }
    }
    if let Some(plus) = tokens
        .iter()
        .position(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == '+'))
    {
        if is_numeric_operand(&tokens[..plus]) || is_numeric_operand(&tokens[plus + 1..]) {
            return None;
        }
        let sanitize = |value: String| {
            if value.contains(PARAM_TOKEN) {
                UNKNOWN_BUILDER.to_string()
            } else {
                value
            }
        };
        let left = evaluate_string_expr(&tokens[..plus], context, locals, depth + 1).map(sanitize);
        let right = evaluate_string_expr(&tokens[plus + 1..], context, locals, depth + 1).map(sanitize);
        return match (left, right) {
            (Some(left), Some(right)) => Some(format!("{left}{right}")),
            (Some(left), None) => Some(format!("{left}{UNKNOWN_BUILDER}")),
            (None, Some(right)) => Some(format!("{UNKNOWN_BUILDER}{right}")),
            (None, None) => None,
        };
    }
    if tokens.len() > 1
        && tokens.chunks(2).all(|pair| {
            matches!(pair, [TokenTree::Ident(_)] if pair.len() == 1)
                || matches!(pair, [TokenTree::Ident(_), TokenTree::Punct(punct)] if punct.as_char() == ':')
        })
        && let Some(TokenTree::Ident(last)) = tokens.iter().rev().find(|token| matches!(token, TokenTree::Ident(_)))
    {
        return context.resolve(&super::cfg_scan::ident_name(last), locals);
    }
    if tokens.len() == 1 {
        match &tokens[0] {
            TokenTree::Literal(literal) => return literal_text(literal),
            TokenTree::Ident(ident) => {
                return context.resolve(&super::cfg_scan::ident_name(ident), locals);
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if group.delimiter() == Delimiter::Bracket {
                    return None;
                }
                if group.delimiter() == Delimiter::Parenthesis && split_commas(&inner).len() > 1 {
                    return None;
                }
                return evaluate_string_expr(&inner, context, locals, depth + 1);
            }
            _ => return None,
        }
    }
    let (segments, arguments) = parse_call(tokens)?;
    let name = segments.last()?;
    match name.as_str() {
        "concat" => {
            let mut value = String::new();
            for part in split_commas(&arguments) {
                if part.is_empty() {
                    continue;
                }
                value.push_str(&evaluate_string_expr(&part, context, locals, depth + 1)?);
            }
            Some(value)
        }
        "format" | "format_args" => evaluate_format_parts(&split_commas(&arguments), context, locals, depth),
        "include_str" => {
            let path = evaluate_string_expr(&split_commas(&arguments).first()?.clone(), context, locals, depth + 1)?;
            let root = context.root?;
            let parent = context.source_rel.rsplit_once('/').map_or("", |(parent, _)| parent);
            let joined = if parent.is_empty() { path } else { format!("{parent}/{path}") };
            let normalized = super::paths::normalize_components(Path::new(&joined))?;
            let root_canon = fs::canonicalize(root).ok()?;
            let file = fs::canonicalize(root.join(normalized)).ok()?;
            if !file.starts_with(&root_canon) {
                return None;
            }
            fs::read_to_string(file).ok()
        }
        "include_bytes" => {
            let path = evaluate_string_expr(&split_commas(&arguments).first()?.clone(), context, locals, depth + 1)?;
            let root = context.root?;
            let parent = context.source_rel.rsplit_once('/').map_or("", |(parent, _)| parent);
            let joined = if parent.is_empty() { path } else { format!("{parent}/{path}") };
            let normalized = super::paths::normalize_components(Path::new(&joined))?;
            let root_canon = fs::canonicalize(root).ok()?;
            let file = fs::canonicalize(root.join(normalized)).ok()?;
            if !file.starts_with(&root_canon) {
                return None;
            }
            fs::read(file).ok().map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        }
        _ => None,
    }
}

pub(super) fn collect_const_strings(
    tokens: &[TokenTree],
    consts: &mut HashMap<String, String>,
    conflicts: &mut std::collections::HashSet<String>,
    root: Option<&Path>,
    source_rel: &str,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && matches!(super::cfg_scan::ident_name(ident).as_str(), "const" | "static")
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
        {
            let mut cursor = index + 2;
            while cursor < tokens.len()
                && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == '=')
                && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';')
            {
                if let TokenTree::Group(group) = &tokens[cursor] {
                    collect_const_strings(&group.stream().into_iter().collect::<Vec<_>>(), consts, conflicts, root, source_rel);
                }
                cursor += 1;
            }
            if matches!(&tokens.get(cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == '=') {
                let start = cursor + 1;
                let mut end = start;
                while end < tokens.len() && !matches!(&tokens[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
                    end += 1;
                }
                let empty_locals = HashMap::new();
                let value = {
                    let context = ScanContext {
                        root,
                        source_rel,
                        consts,
                    };
                    evaluate_string_expr(&tokens[start..end], &context, &empty_locals, 0)
                };
                if let Some(value) = value {
                    let name = super::cfg_scan::ident_name(name);
                    match consts.get(&name) {
                        Some(existing) if existing != &value => {
                            conflicts.insert(name);
                        }
                        Some(_) => {}
                        None => {
                            consts.insert(name, value);
                        }
                    }
                }
                index = end.saturating_add(1);
                continue;
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_const_strings(&group.stream().into_iter().collect::<Vec<_>>(), consts, conflicts, root, source_rel);
        }
        index += 1;
    }
}
