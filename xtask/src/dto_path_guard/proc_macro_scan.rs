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

//! Active-source scanning and synthesis-risk classification for workspace proc macros.
//!
//! Responsible for: walking the non-test module graph of workspace proc-macro crates, collecting
//! string/token synthesis markers while skipping `cfg(test)` items and file-level inner cfg gates,
//! folding literal `format!`/`concat!`/`include_str!` expressions, collecting exported proc-macro
//! names, and returning active source files. NOT responsible for: proc-macro invocation resolution, reexport propagation, or report
//! formatting. Upstream: workspace source files and package metadata. Downstream:
//! `proc_macro_risk.rs`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};

use super::build_includes::collect_file_includes_scan;
use super::cfg_polarity::{GateState, combine_gate_states};
use super::include_aliases::{GateMode, attribute_emits_ident, attribute_gate_state};
use super::package_scan::PackageInfo;
use super::path_targets::item_end;
use super::paths::is_excluded_source;
use super::proc_macro_risk::RISKY_STRING_MARKERS;
use super::rust_source::tokenize;

const PROC_MACRO_ATTRIBUTES: [&str; 3] = ["proc_macro", "proc_macro_attribute", "proc_macro_derive"];

pub(super) fn collect_export_names(tokens: &[TokenTree], names: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#')
            && let Some(TokenTree::Group(attribute)) = tokens.get(index + 1)
            && attribute.delimiter() == Delimiter::Bracket
        {
            let contents: Vec<TokenTree> = attribute.stream().into_iter().collect();
            let is_proc_macro = PROC_MACRO_ATTRIBUTES
                .iter()
                .any(|expected| attribute_emits_ident(&contents, expected, GateMode::ProbeWidened));
            if is_proc_macro {
                if attribute_emits_ident(&contents, "proc_macro_derive", GateMode::ProbeWidened)
                    && let Some(derive_name) = derive_export_name(&contents)
                {
                    names.insert(derive_name);
                }
                let mut cursor = index + 2;
                while cursor < tokens.len() {
                    match &tokens[cursor] {
                        TokenTree::Ident(ident) => {
                            let name = super::cfg_scan::ident_name(ident);
                            if matches!(name.as_str(), "pub" | "unsafe" | "const" | "async" | "extern" | "default") {
                                cursor += 1;
                                if matches!(tokens.get(cursor), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
                                {
                                    cursor += 1;
                                }
                                continue;
                            }
                            if name == "fn"
                                && let Some(TokenTree::Ident(fn_name)) = tokens.get(cursor + 1)
                            {
                                names.insert(super::cfg_scan::ident_name(fn_name));
                            }
                            break;
                        }
                        TokenTree::Punct(punct) if punct.as_char() == '#' => {
                            cursor += 1;
                            if let Some(TokenTree::Group(group)) = tokens.get(cursor)
                                && group.delimiter() == Delimiter::Bracket
                            {
                                cursor += 1;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_export_names(&group.stream().into_iter().collect::<Vec<_>>(), names);
        }
        index += 1;
    }
}

fn derive_export_name(tokens: &[TokenTree]) -> Option<String> {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && super::cfg_scan::ident_name(ident) == "proc_macro_derive"
            && let Some(TokenTree::Group(group)) = tokens.get(index + 1)
            && group.delimiter() == Delimiter::Parenthesis
        {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            if let Some(TokenTree::Ident(name)) = inner.first() {
                return Some(super::cfg_scan::ident_name(name));
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && let Some(name) = derive_export_name(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return Some(name);
        }
        index += 1;
    }
    None
}

pub(super) fn package_lib_root(package: &PackageInfo) -> Option<String> {
    package
        .targets
        .iter()
        .find(|target| !target.test_target && matches!(target.crate_type.as_str(), "lib" | "proc-macro"))
        .map(|target| target.src_rel.clone())
}

fn inner_attributes_dead(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    let mut gate = GateState::Normal;
    while index + 2 < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#')
            && matches!(&tokens[index + 1], TokenTree::Punct(punct) if punct.as_char() == '!')
            && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
            && group.delimiter() == Delimiter::Bracket
        {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            gate = combine_gate_states(gate, attribute_gate_state(&inner, GateMode::ProbePolarity { test_build: false }));
            index += 3;
            continue;
        }
        break;
    }
    gate == GateState::Dead
}

pub(super) fn active_package_sources(
    root: &Path,
    package: &PackageInfo,
    lib_root: &str,
    sources: &[String],
) -> Result<Vec<(String, String)>, String> {
    let prefix = format!("{}/", package.crate_rel);
    let available: HashSet<&str> = sources
        .iter()
        .filter(|relative| relative.starts_with(&prefix) && !is_excluded_source(relative))
        .map(String::as_str)
        .collect();
    let mut pending = vec![lib_root.to_string()];
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    let empty_names = HashMap::new();
    let empty_defs = HashMap::new();
    while let Some(relative) = pending.pop() {
        if !seen.insert(relative.clone()) {
            continue;
        }
        let Ok(source) = fs::read_to_string(root.join(&relative)) else {
            continue;
        };
        if let Ok(tokens) = tokenize(&source)
            && inner_attributes_dead(&tokens)
        {
            continue;
        }
        let mut edges = Vec::new();
        let includes = collect_file_includes_scan(
            &source,
            &relative,
            None,
            false,
            GateMode::ProbePolarity { test_build: false },
            None,
            Some(&empty_names),
            Some(&empty_defs),
            HashMap::new(),
            HashMap::new(),
            Some(root),
            &mut edges,
        )?;
        for target in includes.code.iter().map(|(target, _)| target) {
            if available.contains(target.as_str()) {
                pending.push(target.clone());
            }
        }
        for edge in edges {
            for candidate in edge.candidates {
                if available.contains(candidate.as_str()) {
                    pending.push(candidate);
                }
            }
        }
        files.push((relative, source));
    }
    Ok(files)
}

#[derive(Default)]
struct SynthesisSummary {
    risky: bool,
}

fn skip_trivia(chars: &[char], mut cursor: usize) -> usize {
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

fn has_hash_attr_marker(value: &str) -> bool {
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

fn attr_brackets_contain_placeholder(value: &str) -> bool {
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

fn is_risky_text(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if RISKY_STRING_MARKERS.iter().any(|marker| lower.contains(marker)) {
        return true;
    }
    let words: Vec<&str> = lower
        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        .filter(|word| !word.is_empty())
        .collect();
    let has_hash_attr = has_hash_attr_marker(&lower);
    let has_attr_word = words.contains(&"path") || words.contains(&"mod") || words.contains(&"cfg_attr");
    if has_hash_attr && (has_attr_word || attr_brackets_contain_placeholder(&lower)) {
        return true;
    }
    if has_attr_word && value.contains('{') && value.contains('}') && value.contains('#') && value.contains('[') {
        return true;
    }
    let has_include_word = words
        .iter()
        .any(|word| matches!(*word, "include" | "include_str" | "include_bytes"));
    has_include_word && value.contains('!')
}

impl SynthesisSummary {
    fn record_text(&mut self, value: &str) {
        if is_risky_text(value) {
            self.risky = true;
        }
    }
}

fn literal_text(literal: &proc_macro2::Literal) -> Option<String> {
    if let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone()))) {
        return Some(value.value());
    }
    syn::parse2::<syn::LitByteStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes.value()).into_owned())
}

fn split_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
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

struct ScanContext<'a> {
    root: Option<&'a Path>,
    source_rel: &'a str,
    consts: &'a HashMap<String, String>,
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

fn parse_call(tokens: &[TokenTree]) -> Option<(Vec<String>, Vec<TokenTree>)> {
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

fn simulate_format(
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

fn evaluate_string_expr(
    tokens: &[TokenTree],
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    depth: usize,
) -> Option<String> {
    if depth > 16 {
        return None;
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

fn collect_const_strings(tokens: &[TokenTree], consts: &mut HashMap<String, String>, root: Option<&Path>, source_rel: &str) {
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

fn parse_let_binding(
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

fn scan_risky_slice(
    tokens: &[TokenTree],
    inside_macro: bool,
    depth: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    summary: &mut SynthesisSummary,
) {
    if depth > 64 {
        summary.risky = true;
        return;
    }
    let mut scoped = locals.clone();
    let mut index = 0usize;
    while index < tokens.len() {
        if !inside_macro && super::cfg_scan::attribute_start(tokens, index).is_some() {
            let mut current = index;
            let mut gate = GateState::Normal;
            let mut inner_gate = GateState::Normal;
            while let Some((group_index, inner, _)) = super::cfg_scan::attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let inner_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
                    let state = attribute_gate_state(&inner_tokens, GateMode::ProbePolarity { test_build: false });
                    if inner {
                        inner_gate = combine_gate_states(inner_gate, state);
                    } else {
                        gate = combine_gate_states(gate, state);
                    }
                }
                current = group_index + 1;
            }
            if inner_gate == GateState::Dead {
                return;
            }
            if gate == GateState::Dead {
                index = item_end(tokens, current).max(current);
                continue;
            }
            index = current;
            continue;
        }
        match &tokens[index] {
            TokenTree::Literal(literal) => {
                if let Some(value) = literal_text(literal) {
                    summary.record_text(&value);
                }
            }
            TokenTree::Punct(punct) if inside_macro && punct.as_char() == '#' => {
                if let Some(TokenTree::Group(group)) = tokens.get(index + 1)
                    && group.delimiter() == Delimiter::Bracket
                {
                    let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                    if contents.first().is_some_and(|token| {
                        matches!(token, TokenTree::Ident(ident)
                            if matches!(super::cfg_scan::ident_name(ident).as_str(), "path" | "cfg_attr"))
                    }) {
                        summary.risky = true;
                    }
                }
            }
            TokenTree::Ident(ident) => {
                let name = super::cfg_scan::ident_name(ident);
                if !inside_macro
                    && name == "let"
                    && let Some((binding, value)) = parse_let_binding(tokens, index, context, &scoped)
                {
                    scoped.insert(binding, value);
                }
                if name == "macro_rules"
                    && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
                    && let Some(TokenTree::Group(body)) = tokens.get(index + 3)
                {
                    let inner: Vec<TokenTree> = body.stream().into_iter().collect();
                    scan_risky_slice(&inner, true, depth + 1, context, &scoped, summary);
                    index += 4;
                    continue;
                }
                if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                {
                    if inside_macro && matches!(name.as_str(), "include" | "include_str" | "include_bytes") {
                        summary.risky = true;
                    }
                    if matches!(name.as_str(), "format" | "concat" | "include_str" | "include_bytes") {
                        let call_tokens = tokens[index..index + 3].to_vec();
                        if let Some(value) = evaluate_string_expr(&call_tokens, context, &scoped, 0) {
                            summary.record_text(&value);
                        }
                    }
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    scan_risky_slice(&inner, true, depth + 1, context, &scoped, summary);
                    index += 3;
                    continue;
                }
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                scan_risky_slice(&inner, inside_macro, depth + 1, context, &scoped, summary);
            }
            _ => {}
        }
        index += 1;
    }
}

pub(super) fn risky_synthesis_in_sources(root: &Path, files: &[(String, String)]) -> Result<bool, String> {
    for (relative, source) in files {
        let tokens = tokenize(source).map_err(|error| format!("{relative}: cannot tokenize proc-macro source: {error}"))?;
        if inner_attributes_dead(&tokens) {
            continue;
        }
        let mut consts = HashMap::new();
        collect_const_strings(&tokens, &mut consts, Some(root), relative);
        let context = ScanContext {
            root: Some(root),
            source_rel: relative,
            consts: &consts,
        };
        let empty_locals = HashMap::new();
        let mut summary = SynthesisSummary::default();
        scan_risky_slice(&tokens, false, 0, &context, &empty_locals, &mut summary);
        if summary.risky {
            return Ok(true);
        }
    }
    Ok(false)
}
