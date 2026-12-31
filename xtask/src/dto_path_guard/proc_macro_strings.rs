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
    fn resolve(&self, name: &str, locals: &HashMap<String, String>) -> Option<String> {
        locals.get(name).cloned().or_else(|| self.consts.get(name).cloned())
    }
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

pub(super) fn simulate_format(
    fmt: &str,
    args: &[Option<String>],
    named: &HashMap<String, Option<String>>,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> String {
    let mut output = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut index = 0usize;
    let mut next_arg = 0usize;
    while index < chars.len() {
        match chars[index] {
            '{' => {
                if chars.get(index + 1) == Some(&'{') {
                    output.push('{');
                    index += 2;
                    continue;
                }
                let Some(relative_end) = chars[index + 1..].iter().position(|ch| *ch == '}') else {
                    output.push('{');
                    index += 1;
                    continue;
                };
                let end = index + 1 + relative_end;
                let placeholder: String = chars[index + 1..end].iter().collect();
                let position = placeholder.split(':').next().unwrap_or("");
                let value = if position.is_empty() {
                    let current = next_arg;
                    next_arg += 1;
                    args.get(current).cloned().flatten()
                } else if position.chars().all(|ch| ch.is_ascii_digit()) {
                    position
                        .parse::<usize>()
                        .ok()
                        .and_then(|position| args.get(position).cloned().flatten())
                } else {
                    named
                        .get(position)
                        .cloned()
                        .flatten()
                        .or_else(|| context.resolve(position, locals))
                };
                if let Some(value) = value {
                    output.push_str(&value);
                } else {
                    output.push('{');
                    output.push_str(&placeholder);
                    output.push('}');
                }
                index = end + 1;
            }
            '}' => {
                output.push('}');
                index += if chars.get(index + 1) == Some(&'}') { 2 } else { 1 };
            }
            ch => {
                output.push(ch);
                index += 1;
            }
        }
    }
    output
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
        "format" => {
            let parts = split_commas(&arguments);
            let fmt = evaluate_string_expr(parts.first()?, context, locals, depth + 1)?;
            let mut values = Vec::new();
            let mut named = HashMap::new();
            for part in parts.iter().skip(1) {
                if part.len() >= 3
                    && let TokenTree::Ident(ident) = &part[0]
                    && matches!(&part[1], TokenTree::Punct(punct) if punct.as_char() == '=')
                {
                    let key = super::cfg_scan::ident_name(ident);
                    let value = evaluate_string_expr(&part[2..], context, locals, depth + 1);
                    named.insert(key, value);
                } else {
                    values.push(evaluate_string_expr(part, context, locals, depth + 1));
                }
            }
            Some(simulate_format(&fmt, &values, &named, context, locals))
        }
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

fn push_update(
    receiver_name: &str,
    method_name: &str,
    group: &proc_macro2::Group,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<(String, String)> {
    let current = locals.get(receiver_name)?;
    if !matches!(method_name, "push_str" | "push") {
        return None;
    }
    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
    let appended = evaluate_string_expr(&arguments, context, locals, 0).unwrap_or_else(|| "{}".to_string());
    Some((receiver_name.to_string(), format!("{current}{appended}")))
}

pub(super) fn string_method_update(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<(String, String)> {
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
    push_update(&receiver_name, &super::cfg_scan::ident_name(method), group, context, locals)
}

pub(super) fn parenthesized_string_method_update(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<(String, String)> {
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
    push_update(
        &super::cfg_scan::ident_name(receiver),
        &super::cfg_scan::ident_name(method),
        group,
        context,
        locals,
    )
}

pub(super) fn assignment_update(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
) -> Option<(String, String)> {
    let TokenTree::Ident(receiver) = tokens.get(index)? else {
        return None;
    };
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
        (true, None) => format!("{current}{{}}"),
        (false, Some(value)) => value,
        (false, None) => return None,
    };
    Some((receiver_name, updated))
}
