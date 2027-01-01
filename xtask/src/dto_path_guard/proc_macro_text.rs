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

//! Literal/comment stripping, synthesized-text risk classification, and shared synthesis summary state.
//!
//! Responsible for: ignoring Rust string/comment contents during risk matching, detecting attribute
//! markers and unresolved placeholders, and accumulating per-unit synthesis risk. NOT responsible for:
//! folding string expressions, token-API detection, or source traversal. Upstream: literal text and
//! token groups. Downstream: `proc_macro_strings.rs`, `proc_macro_tokens.rs`, `proc_macro_scan.rs`.

use std::collections::{HashMap, HashSet};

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

pub(super) const UNKNOWN_FORMAT: &str = "\u{0}unknown-format\u{0}";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum QuoteMacroKind {
    Quote,
    Spanned,
}

/// Lexically scoped macro/import aliases tracked while scanning one module or block.
#[derive(Clone, Default)]
pub(super) struct MacroAliases {
    pub(super) quote: HashSet<String>,
    pub(super) quote_spanned: HashSet<String>,
    pub(super) format_ident: HashSet<String>,
    pub(super) parse_sink: HashSet<String>,
    pub(super) delimiters: HashMap<String, String>,
    pub(super) shadowed: HashSet<String>,
}

impl MacroAliases {
    pub(super) fn clear_binding(&mut self, binding: &str) {
        self.quote.remove(binding);
        self.quote_spanned.remove(binding);
        self.format_ident.remove(binding);
        self.parse_sink.remove(binding);
        self.delimiters.remove(binding);
    }

    pub(super) fn is_quote_like(&self, name: &str) -> bool {
        self.quote.contains(name) || self.quote_spanned.contains(name)
    }

    pub(super) fn is_parse_sink(&self, name: &str) -> bool {
        self.parse_sink.contains(name)
    }

    pub(super) fn quote_kind(&self, segments: &[String]) -> Option<QuoteMacroKind> {
        let last = segments.last()?;
        if last == "quote" {
            return Some(QuoteMacroKind::Quote);
        }
        if last == "quote_spanned" {
            return Some(QuoteMacroKind::Spanned);
        }
        let alias = match segments {
            [single] => Some(single.as_str()),
            [prefix, single] if prefix == "self" => Some(single.as_str()),
            _ => None,
        }?;
        if self.quote_spanned.contains(alias) {
            return Some(QuoteMacroKind::Spanned);
        }
        if self.quote.contains(alias) {
            return Some(QuoteMacroKind::Quote);
        }
        None
    }

    pub(super) fn is_format_ident_path(&self, segments: &[String]) -> bool {
        match segments {
            [single] => single == "format_ident" || self.format_ident.contains(single),
            [prefix, single] if prefix == "self" => self.format_ident.contains(single),
            [_, last, ..] => last == "format_ident",
            [] => false,
        }
    }
}

#[derive(Default)]
pub(super) struct SynthesisSummary {
    pub(super) risky: bool,
    pub(super) punct_hash: bool,
    pub(super) punct_bang: bool,
    pub(super) bracket_group: bool,
    pub(super) ident_danger: bool,
    pub(super) token_aliases: HashMap<String, String>,
    pub(super) token_modules: HashMap<String, HashMap<String, String>>,
    pub(super) source_module: String,
    pub(super) tainted: HashSet<String>,
    pub(super) safe_attr_vars: HashSet<String>,
    pub(super) dangerous_idents: HashSet<String>,
    pub(super) macro_aliases: MacroAliases,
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

/// Classifies a folded string value as risky for parse/token sinks.
///
/// Every unresolved marker (`UNKNOWN_BUILDER`, `PARAM_TOKEN`, `UNKNOWN_FORMAT`) is always risky
/// at a parse/token sink, regardless of surrounding string-literal or comment text: a substituted
/// value can close a literal or comment and reach token syntax. Diagnostic macros are the only
/// context allowed to carry unresolved placeholders, and that is decided by the caller's explicit
/// diagnostic-macro context, never by inspecting the folded text.
pub(super) fn value_is_risky_text(value: &str) -> bool {
    if value.contains(super::proc_macro_strings::UNKNOWN_BUILDER)
        || value.contains(super::proc_macro_strings::PARAM_TOKEN)
        || value.contains(UNKNOWN_FORMAT)
    {
        return true;
    }
    is_risky_text(value)
}

impl SynthesisSummary {
    pub(super) fn record_punct_hash(&mut self) {
        self.punct_hash = true;
        self.check_token_api();
    }

    pub(super) fn record_punct_bang(&mut self) {
        self.punct_bang = true;
        self.check_token_api();
    }

    pub(super) fn record_bracket_group(&mut self) {
        self.bracket_group = true;
        self.check_token_api();
    }

    pub(super) fn record_dangerous_ident(&mut self) {
        self.ident_danger = true;
        self.check_token_api();
    }

    pub(super) fn token_api_risky(&self) -> bool {
        (self.punct_hash && self.bracket_group) || (self.ident_danger && (self.punct_hash || self.punct_bang))
    }

    fn check_token_api(&mut self) {
        if self.token_api_risky() {
            self.risky = true;
        }
    }
}
