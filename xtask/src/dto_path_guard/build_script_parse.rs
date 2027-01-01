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

//! Token collection and constant folding for build-script evaluation.
//!
//! Responsible for: shared value/stream types, `mod`/`include!` closure item collection, function
//! and const extraction, string/byte/`concat!`/`format!` expression folding, and format-placeholder
//! expansion. NOT responsible for: executing statements or interpreting stdout lines. Upstream:
//! build-script tokens. Downstream: `build_script_eval.rs`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};

#[derive(Clone, Debug, Default)]
pub(super) struct BuildEval {
    pub(super) cfgs: BTreeSet<String>,
    pub(super) envs: BTreeMap<String, String>,
    pub(super) dynamic_cfgs: bool,
    pub(super) dynamic_env_keys: BTreeSet<String>,
    pub(super) dynamic_env_any_key: bool,
}

impl BuildEval {
    pub(super) fn mark_unknown_output(&mut self) {
        self.dynamic_cfgs = true;
        self.dynamic_env_any_key = true;
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Value {
    Str(String),
    Bytes(Vec<u8>),
    Bool(bool),
    Stdout,
}

#[derive(Clone, Debug)]
pub(super) enum Piece {
    Static(String),
    Dynamic,
}

#[derive(Default)]
pub(super) struct Stream {
    pub(super) pieces: Vec<Piece>,
}

impl Stream {
    pub(super) fn push(&mut self, piece: Piece) {
        if !matches!(&piece, Piece::Static(text) if text.is_empty()) {
            self.pieces.push(piece);
        }
    }
    pub(super) fn text(&mut self, text: &str) {
        self.push(Piece::Static(text.to_string()));
    }
}

#[derive(Clone)]
pub(super) struct Function {
    pub(super) params: Vec<String>,
    pub(super) body: Vec<TokenTree>,
    pub(super) module: String,
}

#[derive(Default)]
pub(super) struct Program {
    pub(super) functions: HashMap<String, Function>,
    pub(super) consts: HashMap<String, Vec<TokenTree>>,
    pub(super) dynamic_macro_risk: bool,
}

pub(super) fn read_tokens(path: &Path) -> Option<Vec<TokenTree>> {
    super::rust_source::tokenize(&fs::read_to_string(path).ok()?).ok()
}

pub(super) fn module_file(dir: &Path, name: &str) -> Option<(PathBuf, PathBuf)> {
    let direct = dir.join(format!("{name}.rs"));
    if direct.is_file() {
        return Some((direct, dir.join(name)));
    }
    let nested = dir.join(name).join("mod.rs");
    nested.is_file().then(|| (nested, dir.join(name)))
}

pub(super) fn join_prefix(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}::{name}")
    }
}

pub(super) fn ident_is(token: Option<&TokenTree>, expected: &str) -> bool {
    matches!(token, Some(TokenTree::Ident(ident)) if ident == expected)
}

pub(super) fn punct_is(token: Option<&TokenTree>, expected: char) -> bool {
    matches!(token, Some(TokenTree::Punct(punct)) if punct.as_char() == expected)
}

pub(super) fn double_colon(tokens: &[TokenTree], index: usize) -> bool {
    punct_is(tokens.get(index), ':') && punct_is(tokens.get(index + 1), ':')
}

pub(super) fn string_literal(token: &TokenTree) -> Option<Value> {
    let TokenTree::Literal(literal) = token else {
        return None;
    };
    let text = literal.to_string();
    if text.starts_with('"') || text.starts_with("r\"") || text.starts_with("r#") {
        return syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
            .ok()
            .map(|value| Value::Str(value.value()));
    }
    if text.starts_with("b\"") || text.starts_with("br\"") || text.starts_with("br#") {
        return syn::parse2::<syn::LitByteStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
            .ok()
            .map(|value| Value::Bytes(value.value()));
    }
    None
}

pub(super) fn split_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for token in tokens {
        if punct_is(Some(token), ',') {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(token.clone());
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    parts
}

pub(super) fn path_segments_at(tokens: &[TokenTree], index: usize) -> (Vec<String>, usize) {
    let mut segments = Vec::new();
    let mut cursor = if double_colon(tokens, index) { index + 2 } else { index };
    while let Some(TokenTree::Ident(ident)) = tokens.get(cursor) {
        segments.push(ident.to_string());
        cursor += 1;
        if double_colon(tokens, cursor) && matches!(tokens.get(cursor + 2), Some(TokenTree::Ident(_))) {
            cursor += 2;
        } else {
            break;
        }
    }
    (segments, cursor)
}

pub(super) fn function_params(group: &Group) -> Vec<String> {
    let tokens: Vec<TokenTree> = group.stream().into_iter().collect();
    split_commas(&tokens)
        .into_iter()
        .map(|part| {
            part.iter()
                .find_map(|token| match token {
                    TokenTree::Ident(ident) => {
                        let name = ident.to_string();
                        (!matches!(name.as_str(), "mut" | "ref" | "self" | "_")).then_some(name)
                    }
                    _ => None,
                })
                .unwrap_or_default()
        })
        .collect()
}

pub(super) fn body_group_index(tokens: &[TokenTree], start: usize) -> Option<usize> {
    let mut index = start;
    while index < tokens.len() {
        if let TokenTree::Group(group) = &tokens[index] {
            if group.delimiter() == Delimiter::Brace {
                return Some(index);
            }
            if group.delimiter() == Delimiter::Bracket {
                return None;
            }
        }
        if punct_is(tokens.get(index), ';') {
            return None;
        }
        index += 1;
    }
    None
}

pub(super) fn collect_items(
    tokens: &[TokenTree],
    prefix: &str,
    dir: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    program: &mut Program,
) {
    if depth > 12 {
        program.dynamic_macro_risk = true;
        return;
    }
    let mut index = 0usize;
    while index < tokens.len() {
        if punct_is(tokens.get(index), '#') {
            let mut cursor = index + 1;
            if punct_is(tokens.get(cursor), '!') {
                cursor += 1;
            }
            if matches!(tokens.get(cursor), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket) {
                index = cursor + 1;
                continue;
            }
        }
        if ident_is(tokens.get(index), "pub") {
            index += 1;
            if matches!(tokens.get(index), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
                index += 1;
            }
            continue;
        }
        if ident_is(tokens.get(index), "mod")
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
        {
            let name = name.to_string();
            if let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                && group.delimiter() == Delimiter::Brace
            {
                let body: Vec<TokenTree> = group.stream().into_iter().collect();
                collect_items(&body, &join_prefix(prefix, &name), &dir.join(&name), depth + 1, visited, program);
                index += 3;
                continue;
            }
            if punct_is(tokens.get(index + 2), ';') {
                if let Some((file, child_dir)) = module_file(dir, &name)
                    && let Ok(canonical) = fs::canonicalize(&file)
                    && visited.insert(canonical)
                    && let Some(file_tokens) = read_tokens(&file)
                {
                    collect_items(&file_tokens, &join_prefix(prefix, &name), &child_dir, depth + 1, visited, program);
                }
                index += 3;
                continue;
            }
        }
        if ident_is(tokens.get(index), "include")
            && punct_is(tokens.get(index + 1), '!')
            && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
            && group.delimiter() == Delimiter::Parenthesis
        {
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            if let Some(Value::Str(relative)) = arguments.first().and_then(string_literal)
                && let Some(file_tokens) = read_tokens(&dir.join(&relative))
            {
                let included_dir = dir.join(relative).parent().unwrap_or(dir).to_path_buf();
                collect_items(&file_tokens, prefix, &included_dir, depth + 1, visited, program);
            } else {
                program.dynamic_macro_risk = true;
            }
            index += 3;
            if punct_is(tokens.get(index), ';') {
                index += 1;
            }
            continue;
        }
        if ident_is(tokens.get(index), "fn")
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
            && let Some(TokenTree::Group(params)) = tokens.get(index + 2)
            && let Some(body_index) = body_group_index(tokens, index + 3)
            && let Some(TokenTree::Group(body)) = tokens.get(body_index)
        {
            let function = Function {
                params: function_params(params),
                body: body.stream().into_iter().collect(),
                module: prefix.to_string(),
            };
            let simple = name.to_string();
            program
                .functions
                .entry(join_prefix(prefix, &simple))
                .or_insert_with(|| function.clone());
            program.functions.entry(simple).or_insert(function);
            index = body_index + 1;
            continue;
        }
        if (ident_is(tokens.get(index), "const") || ident_is(tokens.get(index), "static"))
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
        {
            let mut cursor = index + 2;
            let mut equals = None;
            while cursor < tokens.len() && !punct_is(tokens.get(cursor), ';') {
                if punct_is(tokens.get(cursor), '=')
                    && !punct_is(tokens.get(cursor + 1), '=')
                    && !(cursor > index + 2 && punct_is(tokens.get(cursor - 1), '='))
                {
                    equals = equal_or_first(equals, cursor);
                }
                cursor += 1;
            }
            if let Some(equals) = equals
                && equals + 1 < cursor
            {
                let expression: Vec<TokenTree> = tokens[equals + 1..cursor].to_vec();
                let name = name.to_string();
                program
                    .consts
                    .entry(join_prefix(prefix, &name))
                    .or_insert_with(|| expression.clone());
                program.consts.entry(name).or_insert(expression);
            }
            index = cursor + 1;
            continue;
        }
        if ident_is(tokens.get(index), "macro_rules")
            && punct_is(tokens.get(index + 1), '!')
            && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
            && let Some(TokenTree::Group(group)) = tokens.get(index + 3)
        {
            if tokens_contain_directive_literal(&group.stream().into_iter().collect::<Vec<_>>()) {
                program.dynamic_macro_risk = true;
            }
            index += 4;
            continue;
        }
        index += 1;
    }
}

pub(super) fn equal_or_first(existing: Option<usize>, candidate: usize) -> Option<usize> {
    existing.or(Some(candidate))
}

pub(super) fn tokens_contain_directive_literal(tokens: &[TokenTree]) -> bool {
    for token in tokens {
        match token {
            TokenTree::Literal(_) => {
                let text = match string_literal(token) {
                    Some(Value::Str(text)) => text,
                    Some(Value::Bytes(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
                    _ => continue,
                };
                if text.contains("cargo:rustc-cfg")
                    || text.contains("cargo:rustc-env")
                    || text.contains("cargo::rustc-cfg")
                    || text.contains("cargo::rustc-env")
                {
                    return true;
                }
            }
            TokenTree::Group(group) if tokens_contain_directive_literal(&group.stream().into_iter().collect::<Vec<_>>()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

pub(super) fn format_pieces_captured(
    format_text: &str,
    positional: &[Option<Value>],
    named: &HashMap<String, Option<Value>>,
    env: &HashMap<String, Value>,
) -> Vec<Piece> {
    let chars: Vec<char> = format_text.chars().collect();
    let mut pieces = Vec::new();
    let mut literal = String::new();
    let mut index = 0usize;
    let mut next_positional = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '{' {
            if chars.get(index + 1) == Some(&'{') {
                literal.push('{');
                index += 2;
                continue;
            }
            let mut end = index + 1;
            while end < chars.len() && chars[end] != '}' {
                end += 1;
            }
            if !literal.is_empty() {
                pieces.push(Piece::Static(std::mem::take(&mut literal)));
            }
            if end >= chars.len() {
                pieces.push(Piece::Dynamic);
                return pieces;
            }
            let content: String = chars[index + 1..end].iter().collect();
            let (name_part, spec) = match content.split_once(':') {
                Some((name, spec)) => (name, Some(spec)),
                None => (content.as_str(), None),
            };
            if spec.is_some_and(|spec| !spec.is_empty()) {
                pieces.push(Piece::Dynamic);
            } else if name_part.is_empty() {
                let value = positional.get(next_positional).cloned().flatten();
                next_positional += 1;
                push_value_piece(&mut pieces, value);
            } else if let Ok(position) = name_part.parse::<usize>() {
                let value = positional.get(position).cloned().flatten();
                next_positional = next_positional.max(position + 1);
                push_value_piece(&mut pieces, value);
            } else {
                let value = named
                    .get(name_part)
                    .cloned()
                    .flatten()
                    .or_else(|| env.get(name_part).cloned());
                push_value_piece(&mut pieces, value);
            }
            index = end + 1;
            continue;
        }
        if ch == '}' && chars.get(index + 1) == Some(&'}') {
            literal.push('}');
            index += 2;
            continue;
        }
        literal.push(ch);
        index += 1;
    }
    if !literal.is_empty() {
        pieces.push(Piece::Static(literal));
    }
    pieces
}

pub(super) fn push_value_piece(pieces: &mut Vec<Piece>, value: Option<Value>) {
    match value {
        Some(Value::Str(text)) => pieces.push(Piece::Static(text)),
        Some(Value::Bool(flag)) => pieces.push(Piece::Static(flag.to_string())),
        Some(Value::Bytes(bytes)) => match String::from_utf8(bytes) {
            Ok(text) => pieces.push(Piece::Static(text)),
            Err(_) => pieces.push(Piece::Dynamic),
        },
        _ => pieces.push(Piece::Dynamic),
    }
}

pub(super) fn comparison_operator(tokens: &[TokenTree]) -> Option<(usize, bool)> {
    for (index, token) in tokens.iter().enumerate() {
        if punct_is(Some(token), '=')
            && punct_is(tokens.get(index + 1), '=')
            && !(index > 0 && punct_is(tokens.get(index - 1), '!'))
        {
            return Some((index, false));
        }
        if punct_is(Some(token), '!') && punct_is(tokens.get(index + 1), '=') {
            return Some((index, true));
        }
    }
    None
}

pub(super) fn find_next_brace(tokens: &[TokenTree], start: usize) -> Option<usize> {
    (start..tokens.len())
        .find(|&index| matches!(&tokens[index], TokenTree::Group(group) if group.delimiter() == Delimiter::Brace))
}

pub(super) fn skip_else_chain(tokens: &[TokenTree], start: usize) -> usize {
    if !ident_is(tokens.get(start), "else") {
        return start;
    }
    if ident_is(tokens.get(start + 1), "if") {
        if let Some(cursor) = find_next_brace(tokens, start + 2) {
            return skip_else_chain(tokens, cursor + 1);
        }
        return tokens.len();
    }
    if matches!(tokens.get(start + 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace) {
        return start + 2;
    }
    start + 1
}

pub(super) fn process_stream(state: &mut BuildEval, stream: Stream, conditional: bool) {
    let mut lines: Vec<Vec<Piece>> = vec![Vec::new()];
    for piece in stream.pieces {
        match piece {
            Piece::Dynamic => {
                if let Some(last) = lines.last_mut() {
                    last.push(Piece::Dynamic);
                }
            }
            Piece::Static(text) => {
                let mut start = 0usize;
                for (offset, ch) in text.char_indices() {
                    if ch == '\n' {
                        if offset > start
                            && let Some(last) = lines.last_mut()
                        {
                            push_static_piece(last, &text[start..offset]);
                        }
                        lines.push(Vec::new());
                        start = offset + 1;
                    }
                }
                if start < text.len()
                    && let Some(last) = lines.last_mut()
                {
                    push_static_piece(last, &text[start..]);
                }
            }
        }
    }
    for line in lines {
        if !line.is_empty() {
            process_line(state, &line, conditional);
        }
    }
}

fn push_static_piece(line: &mut Vec<Piece>, text: &str) {
    if let Some(Piece::Static(existing)) = line.last_mut() {
        existing.push_str(text);
    } else {
        line.push(Piece::Static(text.to_string()));
    }
}

pub(super) fn process_line(state: &mut BuildEval, line: &[Piece], conditional: bool) {
    if !line.iter().any(|piece| matches!(piece, Piece::Dynamic)) {
        let text: String = line
            .iter()
            .filter_map(|piece| match piece {
                Piece::Static(text) => Some(text.as_str()),
                Piece::Dynamic => None,
            })
            .collect();
        apply_static_line(state, &text, conditional);
        return;
    }
    let mut prefix = String::new();
    for piece in line {
        match piece {
            Piece::Static(text) => prefix.push_str(text),
            Piece::Dynamic => break,
        }
    }
    let trimmed = prefix.trim_start();
    let directive = if let Some(rest) = trimmed.strip_prefix("cargo::") {
        rest.to_string()
    } else if let Some(rest) = trimmed.strip_prefix("cargo:") {
        rest.to_string()
    } else if "cargo:".starts_with(trimmed) || trimmed.is_empty() {
        state.dynamic_cfgs = true;
        state.dynamic_env_any_key = true;
        return;
    } else {
        return;
    };
    let cfg_match = "rustc-cfg".starts_with(&directive) || directive.starts_with("rustc-cfg");
    let env_match = "rustc-env".starts_with(&directive) || directive.starts_with("rustc-env");
    if cfg_match {
        state.dynamic_cfgs = true;
    }
    if env_match {
        if let Some(rest) = directive.strip_prefix("rustc-env=") {
            if let Some((key, _)) = rest.split_once('=') {
                if valid_env_key(key) {
                    state.dynamic_env_keys.insert(key.to_string());
                } else {
                    state.dynamic_env_any_key = true;
                }
            } else if rest.is_empty() {
                state.dynamic_env_any_key = true;
            } else if valid_env_key(rest) {
                state.dynamic_env_keys.insert(rest.to_string());
                state.dynamic_env_any_key = true;
            } else {
                state.dynamic_env_any_key = true;
            }
        } else {
            state.dynamic_env_any_key = true;
        }
    }
}

pub(super) fn apply_static_line(state: &mut BuildEval, text: &str, conditional: bool) {
    let trimmed = text.trim();
    let rest = if let Some(rest) = trimmed.strip_prefix("cargo::") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("cargo:") {
        rest
    } else {
        return;
    };
    if let Some(rest) = rest.strip_prefix("rustc-cfg=") {
        let argument = rest.trim();
        if !valid_cfg_argument(argument) {
            return;
        }
        if conditional {
            state.dynamic_cfgs = true;
        } else {
            state.cfgs.insert(argument.to_string());
        }
    } else if let Some(rest) = rest.strip_prefix("rustc-env=") {
        let Some((key, value)) = rest.split_once('=') else {
            return;
        };
        let key = key.trim();
        if !valid_env_key(key) {
            return;
        }
        if conditional {
            state.dynamic_env_keys.insert(key.to_string());
        } else {
            state.envs.insert(key.to_string(), value.trim_end_matches('\r').to_string());
        }
    }
}

pub(super) fn valid_cfg_argument(argument: &str) -> bool {
    if argument.is_empty() || argument.contains('\u{0}') {
        return false;
    }
    if let Some((key, value)) = argument.split_once('=') {
        valid_ident(key) && value.len() >= 2 && value.starts_with('"') && value.ends_with('"')
    } else {
        valid_ident(argument)
    }
}

pub(super) fn valid_env_key(key: &str) -> bool {
    !key.is_empty() && key.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

pub(super) fn valid_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic()) && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

pub(super) fn evaluate_build_script(path: &Path) -> BuildEval {
    let mut eval = BuildEval::default();
    let Ok(source) = fs::read_to_string(path) else {
        eval.mark_unknown_output();
        return eval;
    };
    let Ok(tokens) = super::rust_source::tokenize(&source) else {
        eval.mark_unknown_output();
        return eval;
    };
    let base_dir = path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
    let mut program = Program::default();
    let mut visited = HashSet::new();
    if let Ok(canonical) = fs::canonicalize(path) {
        visited.insert(canonical);
    }
    collect_items(&tokens, "", &base_dir, 0, &mut visited, &mut program);
    if program.dynamic_macro_risk {
        eval.mark_unknown_output();
    }
    let Some(main) = program.functions.get("main").cloned() else {
        return eval;
    };
    let mut interp = super::build_script_eval::Interp {
        program: &program,
        state: &mut eval,
        const_cache: HashMap::new(),
        const_stack: Vec::new(),
        steps: 0,
        base_dir,
    };
    let mut stream = Stream::default();
    let mut env = HashMap::new();
    let mut stopped = false;
    interp.exec_tokens(&main.body, &mut env, &main.module, &mut stream, false, 0, &mut stopped);
    process_stream(&mut eval, stream, false);
    eval
}
