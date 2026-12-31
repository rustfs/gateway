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

pub(super) fn parse_path_call_at(tokens: &[TokenTree], index: usize) -> Option<(usize, Vec<String>, Vec<TokenTree>)> {
    let mut cursor = index;
    let mut segments = Vec::new();
    loop {
        let TokenTree::Ident(ident) = tokens.get(cursor)? else {
            return None;
        };
        segments.push(super::cfg_scan::ident_name(ident));
        cursor += 1;
        if let Some(TokenTree::Group(group)) = tokens.get(cursor) {
            if group.delimiter() != Delimiter::Parenthesis {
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

fn receiver_ident(tokens: &[TokenTree]) -> Option<String> {
    let mut found = None;
    for token in tokens {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == '&' => continue,
            TokenTree::Ident(ident) if matches!(super::cfg_scan::ident_name(ident).as_str(), "mut" | "ref") => continue,
            TokenTree::Ident(ident) => {
                if found.is_some() {
                    return None;
                }
                found = Some(super::cfg_scan::ident_name(ident));
            }
            _ => return None,
        }
    }
    found
}

fn evaluate_usize(tokens: &[TokenTree], context: &ScanContext<'_>, locals: &HashMap<String, String>) -> Option<usize> {
    let value = evaluate_string_expr(tokens, context, locals, 0)?;
    value.trim().parse::<usize>().ok()
}

fn byte_index_for_char(value: &str, char_index: usize) -> Option<usize> {
    if char_index == value.chars().count() {
        return Some(value.len());
    }
    value.char_indices().nth(char_index).map(|(index, _)| index)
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

fn evaluate_element_list(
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
        "to_string" | "to_owned" | "as_str" | "clone" | "trim" | "trim_matches" | "trim_start" | "trim_end" | "into" => {
            Some(value)
        }
        "replace" => {
            let parts = split_commas(arguments);
            if parts.len() == 2 {
                let from = evaluate_string_expr(&parts[0], context, locals, depth + 1)?;
                let to = evaluate_string_expr(&parts[1], context, locals, depth + 1)?;
                Some(value.replace(&from, &to))
            } else {
                None
            }
        }
        _ => None,
    }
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
    }
    if let Some(plus) = tokens
        .iter()
        .position(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == '+'))
    {
        let left = evaluate_string_expr(&tokens[..plus], context, locals, depth + 1)?;
        let right = evaluate_string_expr(&tokens[plus + 1..], context, locals, depth + 1)?;
        return Some(format!("{left}{right}"));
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
                    collect_const_strings(&group.stream().into_iter().collect::<Vec<_>>(), consts, root, source_rel);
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
                    consts.insert(super::cfg_scan::ident_name(name), value);
                }
                index = end.saturating_add(1);
                continue;
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_const_strings(&group.stream().into_iter().collect::<Vec<_>>(), consts, root, source_rel);
        }
        index += 1;
    }
}

pub(super) fn parse_let_binding(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<(String, String)> {
    if !matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "let") {
        return None;
    }
    let mut cursor = index + 1;
    if matches!(tokens.get(cursor), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "mut") {
        cursor += 1;
    }
    let TokenTree::Ident(name) = tokens.get(cursor)? else {
        return None;
    };
    cursor += 1;
    while cursor < tokens.len() {
        match &tokens[cursor] {
            TokenTree::Punct(punct) if punct.as_char() == '=' => break,
            TokenTree::Punct(punct) if punct.as_char() == ';' => return None,
            _ => cursor += 1,
        }
    }
    if cursor >= tokens.len() {
        return None;
    }
    let start = cursor + 1;
    let mut end = start;
    while end < tokens.len() && !matches!(&tokens[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
        end += 1;
    }
    if end >= tokens.len() {
        return None;
    }
    let value = evaluate_string_expr(&tokens[start..end], context, locals, 0)?;
    Some((super::cfg_scan::ident_name(name), value))
}

fn is_string_mutator(method: &str) -> bool {
    matches!(
        method,
        "push_str" | "push" | "insert_str" | "insert" | "replace_range" | "extend" | "extend_from_slice" | "write_fmt"
    )
}

fn parse_range_parts(tokens: &[TokenTree]) -> Option<(Vec<TokenTree>, Vec<TokenTree>)> {
    let mut dots = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        if matches!(token, TokenTree::Punct(punct) if punct.as_char() == '.') {
            dots.push(index);
        }
    }
    if dots.len() != 2 || dots[1] != dots[0] + 1 {
        return None;
    }
    Some((tokens[..dots[0]].to_vec(), tokens[dots[1] + 1..].to_vec()))
}

fn apply_string_method(
    current: &str,
    method: &str,
    parts: &[Vec<TokenTree>],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<String> {
    match method {
        "push_str" | "push" | "extend_from_slice" => {
            let appended = evaluate_string_expr(parts.first()?, context, locals, 0)?;
            Some(format!("{current}{appended}"))
        }
        "extend" => {
            let values = evaluate_element_list(parts.first()?, context, locals, 0)?;
            Some(format!("{current}{}", values.concat()))
        }
        "insert_str" | "insert" => {
            let index = evaluate_usize(parts.first()?, context, locals)?;
            let value = evaluate_string_expr(parts.get(1)?, context, locals, 0)?;
            let byte = byte_index_for_char(current, index)?;
            let mut updated = current.to_string();
            updated.insert_str(byte, &value);
            Some(updated)
        }
        "replace_range" => {
            let (start_tokens, end_tokens) = parse_range_parts(parts.first()?)?;
            let char_count = current.chars().count();
            let start = if start_tokens.is_empty() {
                0
            } else {
                evaluate_usize(&start_tokens, context, locals)?
            };
            let end = if end_tokens.is_empty() {
                char_count
            } else {
                evaluate_usize(&end_tokens, context, locals)?
            };
            let replacement = evaluate_string_expr(parts.get(1)?, context, locals, 0)?;
            if start > end || end > char_count {
                return None;
            }
            let start_byte = byte_index_for_char(current, start)?;
            let end_byte = byte_index_for_char(current, end)?;
            let mut updated = current.to_string();
            updated.replace_range(start_byte..end_byte, &replacement);
            Some(updated)
        }
        "write_fmt" => {
            let appended = evaluate_string_expr(parts.first()?, context, locals, 0)?;
            Some(format!("{current}{appended}"))
        }
        _ => None,
    }
}

fn apply_method_at(
    receiver_name: &str,
    method: &str,
    group: &proc_macro2::Group,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<BuilderUpdate> {
    let current = locals.get(receiver_name)?;
    if !is_string_mutator(method) {
        return None;
    }
    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
    let parts = split_commas(&arguments);
    match apply_string_method(current, method, &parts, context, locals) {
        Some(value) => Some(BuilderUpdate::Updated(receiver_name.to_string(), value)),
        None => Some(BuilderUpdate::Failed(receiver_name.to_string())),
    }
}

pub(super) fn string_method_update(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<BuilderUpdate> {
    let TokenTree::Ident(receiver) = tokens.get(index)? else {
        return None;
    };
    let receiver_name = super::cfg_scan::ident_name(receiver);
    let TokenTree::Punct(dot) = tokens.get(index + 1)? else {
        return None;
    };
    if dot.as_char() != '.' {
        return None;
    }
    let TokenTree::Ident(method) = tokens.get(index + 2)? else {
        return None;
    };
    let TokenTree::Group(group) = tokens.get(index + 3)? else {
        return None;
    };
    apply_method_at(&receiver_name, &super::cfg_scan::ident_name(method), group, context, locals)
}

pub(super) fn parenthesized_string_method_update(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<BuilderUpdate> {
    let TokenTree::Group(parenthesized) = tokens.get(index)? else {
        return None;
    };
    if parenthesized.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let inner: Vec<TokenTree> = parenthesized.stream().into_iter().collect();
    let [TokenTree::Ident(receiver)] = inner.as_slice() else {
        return None;
    };
    let TokenTree::Punct(dot) = tokens.get(index + 1)? else {
        return None;
    };
    if dot.as_char() != '.' {
        return None;
    }
    let TokenTree::Ident(method) = tokens.get(index + 2)? else {
        return None;
    };
    let TokenTree::Group(group) = tokens.get(index + 3)? else {
        return None;
    };
    apply_method_at(
        &super::cfg_scan::ident_name(receiver),
        &super::cfg_scan::ident_name(method),
        group,
        context,
        locals,
    )
}

pub(super) fn ufcs_string_update(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<BuilderUpdate> {
    let (_, segments, arguments) = parse_path_call_at(tokens, index)?;
    let method = segments.last()?;
    if !is_string_mutator(method) {
        return None;
    }
    let parts = split_commas(&arguments);
    let receiver = receiver_ident(parts.first()?)?;
    let current = locals.get(&receiver)?;
    let rest = &parts[1..];
    match apply_string_method(current, method, rest, context, locals) {
        Some(value) => Some(BuilderUpdate::Updated(receiver.clone(), value)),
        None => Some(BuilderUpdate::Failed(receiver)),
    }
}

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
    let current = locals.get(&receiver)?;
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
    let TokenTree::Ident(receiver) = tokens.get(index)? else {
        return None;
    };
    if index > 0
        && matches!(&tokens[index - 1], TokenTree::Ident(ident) if matches!(super::cfg_scan::ident_name(ident).as_str(), "let" | "mut"))
    {
        return None;
    }
    let receiver_name = super::cfg_scan::ident_name(receiver);
    let current = locals.get(&receiver_name)?;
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
    let updated = match (append, value) {
        (true, Some(value)) => format!("{current}{value}"),
        (true, None) => return Some(BuilderUpdate::Failed(receiver_name.clone())),
        (false, Some(value)) => value,
        (false, None) => return Some(BuilderUpdate::Failed(receiver_name.clone())),
    };
    Some(BuilderUpdate::Updated(receiver_name, updated))
}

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
                if literal_text(literal).is_some_and(|value| super::proc_macro_text::is_risky_text(&value)) {
                    return true;
                }
            }
            TokenTree::Ident(ident) => {
                let name = super::cfg_scan::ident_name(ident);
                if context
                    .resolve(&name, locals)
                    .is_some_and(|value| value == UNKNOWN_BUILDER || super::proc_macro_text::is_risky_text(&value))
                {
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
        return value == UNKNOWN_BUILDER || super::proc_macro_text::is_risky_text(&value);
    }
    contains_risky_literal(tokens, context, locals)
}
