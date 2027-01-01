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

//! Bounded interpreter for build-script stdout directives.
//!
//! Responsible for: executing `main` and reachable functions, tracking `let`/`const` bindings,
//! `if`/`match`/`for`/`while` control flow (conditional branches mark emitted cfg/env dynamic),
//! stdout macro/method emission, and directive-line classification into build facts. NOT
//! responsible for token/value folding helpers (see `build_script_parse.rs`) or rustflags. Upstream:
//! parsed build-script program. Downstream: `build_facts.rs`.

use std::collections::HashMap;
use std::path::PathBuf;

use proc_macro2::{Delimiter, Group, TokenTree};

use super::build_script_parse::{
    BuildEval, Piece, Program, Stream, Value, comparison_operator, find_next_brace, format_pieces_captured, ident_is,
    path_segments_at, process_stream, punct_is, read_tokens, skip_else_chain, split_commas, string_literal,
};

const MAX_DEPTH: usize = 16;
const MAX_STEPS: usize = 200_000;

pub(super) struct Interp<'a> {
    pub(super) program: &'a Program,
    pub(super) state: &'a mut BuildEval,
    pub(super) const_cache: HashMap<String, Option<Value>>,
    pub(super) const_stack: Vec<String>,
    pub(super) steps: usize,
    pub(super) base_dir: PathBuf,
}

impl<'a> Interp<'a> {
    fn tick(&mut self) -> bool {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            self.state.mark_unknown_output();
            return false;
        }
        true
    }

    fn eval_const(&mut self, key: &str) -> Option<Value> {
        if let Some(cached) = self.const_cache.get(key) {
            return cached.clone();
        }
        if self.const_stack.iter().any(|entry| entry == key) || self.const_stack.len() > 16 {
            return None;
        }
        let expression = self.program.consts.get(key)?.clone();
        self.const_stack.push(key.to_string());
        let empty = HashMap::new();
        let value = self.eval_expr(&expression, &empty);
        self.const_stack.pop();
        self.const_cache.insert(key.to_string(), value.clone());
        value
    }

    fn eval_expr(&mut self, tokens: &[TokenTree], env: &HashMap<String, Value>) -> Option<Value> {
        let mut tokens = tokens;
        while let Some(first) = tokens.first() {
            match first {
                TokenTree::Punct(punct) if matches!(punct.as_char(), '&' | '*') => tokens = &tokens[1..],
                TokenTree::Ident(ident) if ident == "mut" && tokens.len() > 1 => tokens = &tokens[1..],
                _ => break,
            }
        }
        if tokens.is_empty() {
            return None;
        }
        if tokens.len() >= 3
            && let TokenTree::Group(group) = &tokens[tokens.len() - 1]
            && group.delimiter() == Delimiter::Parenthesis
            && punct_is(tokens.get(tokens.len() - 3), '.')
            && let TokenTree::Ident(method) = &tokens[tokens.len() - 2]
        {
            let prefix = &tokens[..tokens.len() - 3];
            let name = method.to_string();
            if matches!(name.as_str(), "to_string" | "to_owned" | "as_str") {
                return match self.eval_expr(prefix, env) {
                    Some(Value::Str(text)) => Some(Value::Str(text)),
                    _ => None,
                };
            }
            if name == "as_bytes" {
                return match self.eval_expr(prefix, env) {
                    Some(Value::Str(text)) => Some(Value::Bytes(text.into_bytes())),
                    _ => None,
                };
            }
            if name == "unwrap" {
                return self.eval_expr(prefix, env);
            }
            if name == "join" && prefix.len() == 1 {
                if let TokenTree::Group(array) = &prefix[0]
                    && array.delimiter() == Delimiter::Bracket
                {
                    let Some(Value::Str(separator)) = self.eval_expr(&group.stream().into_iter().collect::<Vec<_>>(), env) else {
                        return None;
                    };
                    let mut parts = Vec::new();
                    for element in split_commas(&array.stream().into_iter().collect::<Vec<_>>()) {
                        match self.eval_expr(&element, env) {
                            Some(Value::Str(text)) => parts.push(text),
                            _ => return None,
                        }
                    }
                    return Some(Value::Str(parts.join(&separator)));
                }
                return None;
            }
        }
        if tokens.len() == 1 {
            if let Some(value) = string_literal(&tokens[0]) {
                return Some(value);
            }
            if let TokenTree::Ident(ident) = &tokens[0] {
                let name = ident.to_string();
                if name == "true" {
                    return Some(Value::Bool(true));
                }
                if name == "false" {
                    return Some(Value::Bool(false));
                }
                if let Some(value) = env.get(&name) {
                    return Some(value.clone());
                }
                if matches!(name.as_str(), "OUT_DIR" | "CARGO_MANIFEST_DIR") {
                    return None;
                }
                return self.eval_const(&name);
            }
            return None;
        }
        if let Some(TokenTree::Ident(macro_name)) = tokens.first()
            && punct_is(tokens.get(1), '!')
            && let Some(TokenTree::Group(group)) = tokens.get(2)
            && tokens.len() == 3
        {
            match macro_name.to_string().as_str() {
                "concat" => {
                    let mut joined = String::new();
                    for part in split_commas(&group.stream().into_iter().collect::<Vec<_>>()) {
                        match self.eval_expr(&part, env) {
                            Some(Value::Str(text)) => joined.push_str(&text),
                            _ => return None,
                        }
                    }
                    return Some(Value::Str(joined));
                }
                "format" => {
                    let pieces = self.macro_format_pieces(group, env);
                    let mut text = String::new();
                    for piece in pieces {
                        match piece {
                            Piece::Static(part) => text.push_str(&part),
                            Piece::Dynamic => return None,
                        }
                    }
                    return Some(Value::Str(text));
                }
                _ => return None,
            }
        }
        let (segments, cursor) = path_segments_at(tokens, 0);
        if !segments.is_empty()
            && let Some(TokenTree::Group(group)) = tokens.get(cursor)
            && group.delimiter() == Delimiter::Parenthesis
            && cursor + 1 == tokens.len()
        {
            let last = segments.last().map(String::as_str).unwrap_or("");
            let joined = segments.join("::");
            if last == "stdout" && group.stream().is_empty() {
                return Some(Value::Stdout);
            }
            if joined == "String::from" || joined == "std::string::String::from" || joined == "ToOwned::to_owned" {
                let arguments = split_commas(&group.stream().into_iter().collect::<Vec<_>>());
                if let Some(Value::Str(text)) = arguments.first().and_then(|arg| self.eval_expr(arg, env)) {
                    return Some(Value::Str(text));
                }
            }
            return None;
        }
        if cursor == tokens.len() && !segments.is_empty() {
            let joined = segments.join("::");
            if let Some(value) = self.eval_const(&joined) {
                return Some(value);
            }
            let last = segments.last().map(String::as_str).unwrap_or("");
            if let Some(value) = self.eval_const(last).or_else(|| env.get(last).cloned()) {
                return Some(value);
            }
        }
        None
    }

    fn macro_format_pieces(&mut self, group: &Group, env: &HashMap<String, Value>) -> Vec<Piece> {
        let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
        let parts = split_commas(&arguments);
        let Some(first) = parts.first() else {
            return Vec::new();
        };
        let format_text = match self.eval_expr(first, env) {
            Some(Value::Str(text)) => text,
            Some(Value::Bytes(bytes)) => match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) => return vec![Piece::Dynamic],
            },
            _ => return vec![Piece::Dynamic],
        };
        let mut positional = Vec::new();
        let mut named: HashMap<String, Option<Value>> = HashMap::new();
        for part in parts.iter().skip(1) {
            if part.len() >= 2
                && let TokenTree::Ident(name) = &part[0]
                && punct_is(part.get(1), '=')
            {
                named.insert(name.to_string(), self.eval_expr(&part[2..], env));
            } else {
                positional.push(self.eval_expr(part, env));
            }
        }
        format_pieces_captured(&format_text, &positional, &named, env)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn exec_tokens(
        &mut self,
        tokens: &[TokenTree],
        env: &mut HashMap<String, Value>,
        module: &str,
        stream: &mut Stream,
        conditional: bool,
        depth: usize,
        stopped: &mut bool,
    ) {
        if depth > MAX_DEPTH {
            self.state.mark_unknown_output();
            return;
        }
        let mut index = 0usize;
        while index < tokens.len() {
            if *stopped || !self.tick() {
                return;
            }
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
            if ident_is(tokens.get(index), "let") {
                index = self.exec_let(tokens, index, env);
                continue;
            }
            if ident_is(tokens.get(index), "const") || ident_is(tokens.get(index), "static") {
                index = self.exec_const_stmt(tokens, index, env);
                continue;
            }
            if ident_is(tokens.get(index), "use") {
                while index < tokens.len() && !punct_is(tokens.get(index), ';') {
                    index += 1;
                }
                index += 1;
                continue;
            }
            if ident_is(tokens.get(index), "if") {
                index = self.exec_if(tokens, index, env, module, stream, conditional, depth);
                continue;
            }
            if ident_is(tokens.get(index), "match") || ident_is(tokens.get(index), "while") || ident_is(tokens.get(index), "loop")
            {
                if let Some(group_index) = find_next_brace(tokens, index + 1)
                    && let Some(TokenTree::Group(group)) = tokens.get(group_index)
                {
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    let mut branch = Stream::default();
                    let mut branch_env = env.clone();
                    let mut branch_stopped = false;
                    self.exec_tokens(&body, &mut branch_env, module, &mut branch, true, depth + 1, &mut branch_stopped);
                    if conditional {
                        stream.pieces.extend(branch.pieces);
                    } else {
                        process_stream(self.state, branch, true);
                    }
                    index = group_index + 1;
                    continue;
                }
                index += 1;
                continue;
            }
            if ident_is(tokens.get(index), "for")
                && let Some(TokenTree::Ident(variable)) = tokens.get(index + 1)
                && ident_is(tokens.get(index + 2), "in")
            {
                let variable = variable.to_string();
                let mut cursor = index + 3;
                let mut next_index = tokens.len();
                while cursor < tokens.len() {
                    if let TokenTree::Group(group) = &tokens[cursor]
                        && group.delimiter() == Delimiter::Brace
                    {
                        let body: Vec<TokenTree> = group.stream().into_iter().collect();
                        let iterator_tokens: Vec<TokenTree> = tokens[index + 3..cursor].to_vec();
                        let array = match iterator_tokens.as_slice() {
                            [TokenTree::Group(array)] if array.delimiter() == Delimiter::Bracket => Some(array.clone()),
                            _ => None,
                        };
                        let mut handled = false;
                        if let Some(array) = array {
                            let elements = split_commas(&array.stream().into_iter().collect::<Vec<_>>());
                            let mut values = Vec::new();
                            let mut all_static = elements.len() <= 64;
                            for element in elements {
                                match self.eval_expr(&element, env) {
                                    Some(value @ (Value::Str(_) | Value::Bool(_))) => values.push(value),
                                    _ => {
                                        all_static = false;
                                        break;
                                    }
                                }
                            }
                            if all_static {
                                for value in values {
                                    let mut child_env = env.clone();
                                    child_env.insert(variable.clone(), value);
                                    let mut child_stopped = false;
                                    self.exec_tokens(
                                        &body,
                                        &mut child_env,
                                        module,
                                        stream,
                                        conditional,
                                        depth + 1,
                                        &mut child_stopped,
                                    );
                                }
                                handled = true;
                            }
                        }
                        if !handled {
                            let mut branch = Stream::default();
                            let mut branch_env = env.clone();
                            let mut branch_stopped = false;
                            self.exec_tokens(&body, &mut branch_env, module, &mut branch, true, depth + 1, &mut branch_stopped);
                            if conditional {
                                stream.pieces.extend(branch.pieces);
                            } else {
                                process_stream(self.state, branch, true);
                            }
                        }
                        next_index = cursor + 1;
                        break;
                    }
                    cursor += 1;
                }
                index = next_index;
                continue;
            }
            if ident_is(tokens.get(index), "return")
                || ident_is(tokens.get(index), "break")
                || ident_is(tokens.get(index), "continue")
            {
                *stopped = true;
                return;
            }
            if let TokenTree::Ident(ident) = &tokens[index] {
                let name = ident.to_string();
                if punct_is(tokens.get(index + 1), '!')
                    && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                {
                    self.exec_macro(&name, group, env, stream, conditional, depth);
                    index += 3;
                    continue;
                }
                if (name == "write_all" || name == "write")
                    && punct_is(tokens.get(index.wrapping_sub(1)), '.')
                    && let Some(TokenTree::Group(group)) = tokens.get(index + 1)
                    && group.delimiter() == Delimiter::Parenthesis
                {
                    if self.receiver_is_stdout(tokens, index, env) {
                        let arguments = split_commas(&group.stream().into_iter().collect::<Vec<_>>());
                        if let Some(argument) = arguments.first() {
                            match self.eval_expr(argument, env) {
                                Some(Value::Bytes(bytes)) => match String::from_utf8(bytes) {
                                    Ok(text) => stream.text(&text),
                                    Err(_) => stream.push(Piece::Dynamic),
                                },
                                Some(Value::Str(text)) => stream.text(&text),
                                _ => stream.push(Piece::Dynamic),
                            }
                        }
                    }
                    index += 2;
                    continue;
                }
                if name == "include"
                    && punct_is(tokens.get(index + 1), '!')
                    && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                    && group.delimiter() == Delimiter::Parenthesis
                {
                    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                    if let Some(Value::Str(relative)) = self.eval_expr(&arguments, env)
                        && let Some(file_tokens) = read_tokens(&self.base_dir.join(&relative))
                    {
                        let mut child_stopped = false;
                        let mut child_env = env.clone();
                        self.exec_tokens(
                            &file_tokens,
                            &mut child_env,
                            module,
                            stream,
                            conditional,
                            depth + 1,
                            &mut child_stopped,
                        );
                    }
                    index += 3;
                    continue;
                }
                let (segments, cursor) = path_segments_at(tokens, index);
                if !segments.is_empty() && cursor > index {
                    if punct_is(tokens.get(cursor), '!')
                        && let Some(TokenTree::Group(group)) = tokens.get(cursor + 1)
                    {
                        let last = segments.last().cloned().unwrap_or_default();
                        self.exec_macro(&last, group, env, stream, conditional, depth);
                        index = cursor + 2;
                        continue;
                    }
                    if let Some(TokenTree::Group(group)) = tokens.get(cursor)
                        && group.delimiter() == Delimiter::Parenthesis
                    {
                        let joined = segments.join("::");
                        let simple = segments.last().cloned().unwrap_or_default();
                        let function = self
                            .program
                            .functions
                            .get(&joined)
                            .cloned()
                            .or_else(|| self.program.functions.get(&format!("{module}::{simple}")).cloned())
                            .or_else(|| {
                                (simple != "main")
                                    .then(|| self.program.functions.get(&simple).cloned())
                                    .flatten()
                            });
                        if let Some(function) = function {
                            let arguments = split_commas(&group.stream().into_iter().collect::<Vec<_>>());
                            let values: Vec<Option<Value>> = arguments.iter().map(|arg| self.eval_expr(arg, env)).collect();
                            let mut child_env = env.clone();
                            for (param, value) in function.params.iter().zip(values) {
                                if param.is_empty() {
                                    continue;
                                }
                                if let Some(value) = value {
                                    child_env.insert(param.clone(), value);
                                } else {
                                    child_env.remove(param);
                                }
                            }
                            let mut child_stopped = false;
                            self.exec_tokens(
                                &function.body,
                                &mut child_env,
                                &function.module,
                                stream,
                                conditional,
                                depth + 1,
                                &mut child_stopped,
                            );
                        } else {
                            let mut branch = Stream::default();
                            let mut branch_env = env.clone();
                            let mut branch_stopped = false;
                            let args: Vec<TokenTree> = group.stream().into_iter().collect();
                            self.exec_tokens(&args, &mut branch_env, module, &mut branch, true, depth + 1, &mut branch_stopped);
                            if conditional {
                                stream.pieces.extend(branch.pieces);
                            } else {
                                process_stream(self.state, branch, true);
                            }
                        }
                        index = cursor + 1;
                        continue;
                    }
                }
            }
            if let TokenTree::Group(group) = &tokens[index]
                && group.delimiter() == Delimiter::Brace
            {
                let body: Vec<TokenTree> = group.stream().into_iter().collect();
                let mut child_env = env.clone();
                let mut child_stopped = false;
                self.exec_tokens(&body, &mut child_env, module, stream, conditional, depth + 1, &mut child_stopped);
            }
            index += 1;
        }
    }

    fn receiver_is_stdout(&self, tokens: &[TokenTree], method_index: usize, env: &HashMap<String, Value>) -> bool {
        if method_index < 2 || !punct_is(tokens.get(method_index - 1), '.') {
            return false;
        }
        let receiver = method_index - 2;
        match &tokens[receiver] {
            TokenTree::Ident(ident) => matches!(env.get(&ident.to_string()), Some(Value::Stdout)),
            TokenTree::Group(group) => {
                group.delimiter() == Delimiter::Parenthesis
                    && group.stream().is_empty()
                    && receiver > 0
                    && matches!(&tokens[receiver - 1], TokenTree::Ident(ident) if ident == "stdout")
            }
            _ => false,
        }
    }

    fn exec_let(&mut self, tokens: &[TokenTree], start: usize, env: &mut HashMap<String, Value>) -> usize {
        let mut cursor = start + 1;
        while cursor < tokens.len() && !punct_is(tokens.get(cursor), ';') {
            cursor += 1;
        }
        let statement = &tokens[start + 1..cursor.min(tokens.len())];
        let equals = statement.iter().enumerate().find_map(|(offset, token)| {
            (punct_is(Some(token), '=')
                && !punct_is(statement.get(offset + 1), '=')
                && !(offset > 0 && punct_is(statement.get(offset - 1), '=')))
            .then_some(offset)
        });
        if let Some(equals) = equals {
            let lhs = &statement[..equals];
            let rhs = &statement[equals + 1..];
            let binding = lhs.iter().find_map(|token| match token {
                TokenTree::Ident(ident) => {
                    let name = ident.to_string();
                    (!matches!(name.as_str(), "mut" | "ref" | "_")).then_some(name)
                }
                _ => None,
            });
            if let Some(binding) = binding {
                match self.eval_expr(rhs, env) {
                    Some(value) => {
                        env.insert(binding, value);
                    }
                    None => {
                        env.remove(&binding);
                    }
                }
            }
        }
        cursor + 1
    }

    fn exec_const_stmt(&mut self, tokens: &[TokenTree], start: usize, env: &mut HashMap<String, Value>) -> usize {
        let mut cursor = start + 1;
        while cursor < tokens.len() && !punct_is(tokens.get(cursor), ';') {
            cursor += 1;
        }
        let statement = &tokens[start + 1..cursor.min(tokens.len())];
        if let Some(TokenTree::Ident(name)) = statement.first() {
            for (offset, token) in statement.iter().enumerate() {
                if punct_is(Some(token), '=') {
                    if let Some(value) = self.eval_expr(&statement[offset + 1..], env) {
                        env.insert(name.to_string(), value);
                    }
                    break;
                }
            }
        }
        cursor + 1
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_if(
        &mut self,
        tokens: &[TokenTree],
        start: usize,
        env: &mut HashMap<String, Value>,
        module: &str,
        stream: &mut Stream,
        conditional: bool,
        depth: usize,
    ) -> usize {
        let mut cursor = start + 1;
        let mut condition_tokens = Vec::new();
        while cursor < tokens.len() {
            if let TokenTree::Group(group) = &tokens[cursor]
                && group.delimiter() == Delimiter::Brace
            {
                break;
            }
            condition_tokens.push(tokens[cursor].clone());
            cursor += 1;
        }
        let Some(TokenTree::Group(block)) = tokens.get(cursor) else {
            return cursor;
        };
        let is_let = ident_is(condition_tokens.first(), "let");
        let condition = if is_let {
            None
        } else {
            self.eval_condition(&condition_tokens, env)
        };
        let then_body: Vec<TokenTree> = block.stream().into_iter().collect();
        let after_block = cursor + 1;
        match condition {
            Some(true) => {
                let mut child_env = env.clone();
                let mut child_stopped = false;
                self.exec_tokens(&then_body, &mut child_env, module, stream, conditional, depth + 1, &mut child_stopped);
                skip_else_chain(tokens, after_block)
            }
            Some(false) => self.exec_else_chain(tokens, after_block, env, module, stream, conditional, depth),
            None => {
                let mut branch = Stream::default();
                let mut child_env = env.clone();
                let mut child_stopped = false;
                self.exec_tokens(&then_body, &mut child_env, module, &mut branch, true, depth + 1, &mut child_stopped);
                let next = self.exec_else_chain(tokens, after_block, env, module, &mut branch, true, depth);
                if conditional {
                    stream.pieces.extend(branch.pieces);
                } else {
                    process_stream(self.state, branch, true);
                }
                next
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_else_chain(
        &mut self,
        tokens: &[TokenTree],
        start: usize,
        env: &mut HashMap<String, Value>,
        module: &str,
        stream: &mut Stream,
        conditional: bool,
        depth: usize,
    ) -> usize {
        if !ident_is(tokens.get(start), "else") {
            return start;
        }
        if ident_is(tokens.get(start + 1), "if") {
            return self.exec_if(tokens, start + 1, env, module, stream, conditional, depth);
        }
        if let Some(TokenTree::Group(block)) = tokens.get(start + 1)
            && block.delimiter() == Delimiter::Brace
        {
            let body: Vec<TokenTree> = block.stream().into_iter().collect();
            let mut child_env = env.clone();
            let mut child_stopped = false;
            self.exec_tokens(&body, &mut child_env, module, stream, conditional, depth + 1, &mut child_stopped);
            return start + 2;
        }
        start + 1
    }

    fn eval_condition(&mut self, tokens: &[TokenTree], env: &HashMap<String, Value>) -> Option<bool> {
        if let [TokenTree::Group(group)] = tokens
            && group.delimiter() == Delimiter::Parenthesis
        {
            return self.eval_condition(&group.stream().into_iter().collect::<Vec<_>>(), env);
        }
        if let Some(value) = self.eval_expr(tokens, env) {
            return match value {
                Value::Bool(flag) => Some(flag),
                Value::Str(text) => Some(!text.is_empty()),
                _ => None,
            };
        }
        if let Some((offset, negate)) = comparison_operator(tokens) {
            let left = self.eval_expr(&tokens[..offset], env);
            let right = self.eval_expr(&tokens[offset + 1..], env);
            if let (Some(left), Some(right)) = (left, right) {
                let equal = match (&left, &right) {
                    (Value::Str(a), Value::Str(b)) => a == b,
                    (Value::Bool(a), Value::Bool(b)) => a == b,
                    _ => return None,
                };
                return Some(if negate { !equal } else { equal });
            }
        }
        None
    }

    fn exec_macro(
        &mut self,
        name: &str,
        group: &Group,
        env: &HashMap<String, Value>,
        stream: &mut Stream,
        conditional: bool,
        depth: usize,
    ) {
        match name {
            "print" | "println" => {
                let pieces = self.macro_format_pieces(group, env);
                for piece in pieces {
                    stream.push(piece);
                }
                if name == "println" {
                    stream.text("\n");
                }
            }
            "write" | "writeln" => {
                let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                let parts = split_commas(&arguments);
                let Some(target) = parts.first() else {
                    return;
                };
                if !matches!(self.eval_expr(target, env), Some(Value::Stdout)) {
                    return;
                }
                let Some(Value::Str(format_text)) = parts.get(1).and_then(|part| self.eval_expr(part, env)) else {
                    stream.push(Piece::Dynamic);
                    if name == "writeln" {
                        stream.text("\n");
                    }
                    return;
                };
                let mut positional = Vec::new();
                let mut named: HashMap<String, Option<Value>> = HashMap::new();
                for part in parts.iter().skip(2) {
                    if part.len() >= 2
                        && let TokenTree::Ident(ident) = &part[0]
                        && punct_is(part.get(1), '=')
                    {
                        named.insert(ident.to_string(), self.eval_expr(&part[2..], env));
                    } else {
                        positional.push(self.eval_expr(part, env));
                    }
                }
                for piece in format_pieces_captured(&format_text, &positional, &named, env) {
                    stream.push(piece);
                }
                if name == "writeln" {
                    stream.text("\n");
                }
            }
            "format" | "concat" | "include" | "eprint" | "eprintln" | "dbg" | "panic" | "assert" | "assert_eq" => {}
            _ => {
                let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                let mut branch = Stream::default();
                let mut child_env = env.clone();
                let mut stopped = false;
                self.exec_tokens(&arguments, &mut child_env, "", &mut branch, true, depth + 1, &mut stopped);
                if conditional {
                    stream.pieces.extend(branch.pieces);
                } else {
                    process_stream(self.state, branch, true);
                }
            }
        }
    }
}
