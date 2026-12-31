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

//! String-expression evaluation and risky-text classification for proc-macro scanning.
//!
//! Responsible for: folding string literals, `format!`/`concat!`/`include_str!`/`include_bytes!`,
//! local `let`/String-builder/assignment updates, and classifying synthesized text for path/include
//! markers while ignoring Rust string/comment contents. NOT responsible for: walking proc-macro source
//! files, collecting exports, or reporting invocation errors. Upstream: token streams and workspace
//! source files. Downstream: `proc_macro_scan.rs`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use proc_macro2::{Spacing, TokenStream, TokenTree};

use super::proc_macro_risk::RISKY_STRING_MARKERS;

pub(super) fn skip_trivia(chars: &[char], mut cursor: usize) -> usize {
    loop {
        while cursor < chars.len() && chars[cursor].is_whitespace() {
            cursor += 1;
        }
        if cursor + 1 < chars.len() && chars[cursor] == '/' && chars[cursor + 1] == '/' {
            cursor += 2;
            while cursor < chars.len() && chars[cursor] != '\n' {
                cursor += 1;
            }
            continue;
        }
        if cursor + 1 < chars.len() && chars[cursor] == '/' && chars[cursor + 1] == '*' {
            cursor += 2;
            let mut depth = 1usize;
            while cursor + 1 < chars.len() && depth > 0 {
                if chars[cursor] == '/' && chars[cursor + 1] == '*' {
                    depth += 1;
                    cursor += 2;
                } else if chars[cursor] == '*' && chars[cursor + 1] == '/' {
                    depth -= 1;
                    cursor += 2;
                } else {
                    cursor += 1;
                }
            }
            continue;
        }
        break;
    }
    cursor
}

pub(super) fn has_hash_attr_marker(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index] != '#' {
            index += 1;
            continue;
        }
        let mut cursor = skip_trivia(&chars, index + 1);
        if cursor < chars.len() && chars[cursor] == '!' {
            cursor = skip_trivia(&chars, cursor + 1);
        }
        if cursor < chars.len() && chars[cursor] == '[' {
            return true;
        }
        index += 1;
    }
    false
}

pub(super) fn attr_brackets_contain_placeholder(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index] != '#' {
            index += 1;
            continue;
        }
        let mut cursor = skip_trivia(&chars, index + 1);
        if cursor < chars.len() && chars[cursor] == '!' {
            cursor = skip_trivia(&chars, cursor + 1);
        }
        if cursor >= chars.len() || chars[cursor] != '[' {
            index += 1;
            continue;
        }
        let mut depth = 1usize;
        cursor += 1;
        let mut in_string = false;
        while cursor < chars.len() && depth > 0 {
            let ch = chars[cursor];
            if in_string {
                if ch == '\\' {
                    cursor += 2;
                    continue;
                }
                if ch == '"' {
                    in_string = false;
                }
                cursor += 1;
                continue;
            }
            match ch {
                '"' => in_string = true,
                '[' => depth += 1,
                ']' => depth -= 1,
                '{' | '}' => return true,
                _ => {}
            }
            cursor += 1;
        }
        index = cursor;
    }
    false
}

pub(super) fn raw_string_start(chars: &[char], index: usize) -> Option<(usize, usize)> {
    let mut cursor = index;
    if chars.get(cursor) == Some(&'b') {
        cursor += 1;
    }
    if chars.get(cursor) != Some(&'r') {
        return None;
    }
    cursor += 1;
    let mut hashes = 0usize;
    while chars.get(cursor) == Some(&'#') {
        hashes += 1;
        cursor += 1;
    }
    (chars.get(cursor) == Some(&'"')).then_some((cursor, hashes))
}

pub(super) fn char_literal_end(chars: &[char], index: usize) -> Option<usize> {
    let mut cursor = index + 1;
    if cursor >= chars.len() {
        return None;
    }
    if chars[cursor] == '\\' {
        cursor += 2;
        while cursor < chars.len() && chars[cursor] != '\'' {
            cursor += 1;
        }
        return (cursor < chars.len()).then_some(cursor + 1);
    }
    cursor += 1;
    (chars.get(cursor) == Some(&'\'')).then_some(cursor + 1)
}

pub(super) fn strip_rust_literals_and_comments(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut output = String::new();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '/' && chars.get(index + 1) == Some(&'/') {
            index += 2;
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            output.push(' ');
            continue;
        }
        if ch == '/' && chars.get(index + 1) == Some(&'*') {
            index += 2;
            let mut depth = 1usize;
            while index + 1 < chars.len() && depth > 0 {
                if chars[index] == '/' && chars[index + 1] == '*' {
                    depth += 1;
                    index += 2;
                } else if chars[index] == '*' && chars[index + 1] == '/' {
                    depth -= 1;
                    index += 2;
                } else {
                    index += 1;
                }
            }
            output.push(' ');
            continue;
        }
        if let Some((quote, hashes)) = raw_string_start(&chars, index) {
            index = quote + 1;
            while index < chars.len() {
                if chars[index] == '"' {
                    let mut end = index + 1;
                    let mut matched = 0usize;
                    while matched < hashes && chars.get(end) == Some(&'#') {
                        matched += 1;
                        end += 1;
                    }
                    if matched == hashes {
                        index = end;
                        break;
                    }
                }
                index += 1;
            }
            output.push(' ');
            continue;
        }
        if ch == '"' {
            index += 1;
            while index < chars.len() {
                if chars[index] == '\\' {
                    index += 2;
                    continue;
                }
                if chars[index] == '"' {
                    index += 1;
                    break;
                }
                index += 1;
            }
            output.push(' ');
            continue;
        }
        if ch == '\''
            && let Some(end) = char_literal_end(&chars, index)
        {
            index = end;
            output.push(' ');
            continue;
        }
        output.push(ch);
        index += 1;
    }
    output
}

#[derive(Default)]
pub(super) struct SynthesisSummary {
    pub(super) risky: bool,
}

pub(super) fn is_risky_text(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let code = strip_rust_literals_and_comments(&lower);
    if RISKY_STRING_MARKERS.iter().any(|marker| code.contains(marker)) {
        return true;
    }
    let words: Vec<&str> = code
        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        .filter(|word| !word.is_empty())
        .collect();
    let has_hash_attr = has_hash_attr_marker(&code);
    let has_attr_word = words.contains(&"path") || words.contains(&"mod") || words.contains(&"cfg_attr");
    if has_hash_attr && (has_attr_word || attr_brackets_contain_placeholder(&code)) {
        return true;
    }
    if has_attr_word && code.contains('{') && code.contains('}') && code.contains('#') && code.contains('[') {
        return true;
    }
    let has_include_word = words
        .iter()
        .any(|word| matches!(*word, "include" | "include_str" | "include_bytes"));
    has_include_word && code.contains('!')
}

impl SynthesisSummary {
    pub(super) fn record_text(&mut self, value: &str) {
        if is_risky_text(value) {
            self.risky = true;
        }
    }
}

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

pub(super) fn evaluate_method_call(
    receiver: &[TokenTree],
    method: &str,
    arguments: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    depth: usize,
) -> Option<String> {
    let value = evaluate_string_expr(receiver, context, locals, depth + 1)?;
    match method {
        "to_string" | "to_owned" | "as_str" | "clone" | "trim" | "trim_matches" | "trim_start" | "trim_end" => Some(value),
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
        if owner == "String" && last == "new" {
            return Some(String::new());
        }
        if owner == "String" && last == "from" {
            let parts = split_commas(&arguments);
            return evaluate_string_expr(parts.first()?, context, locals, depth + 1);
        }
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
    let current = locals.get(&receiver_name)?;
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
    let method_name = super::cfg_scan::ident_name(method);
    if !matches!(method_name.as_str(), "push_str" | "push") {
        return None;
    }
    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
    let appended = evaluate_string_expr(&arguments, context, locals, 0).unwrap_or_else(|| "{}".to_string());
    Some((receiver_name, format!("{current}{appended}")))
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
