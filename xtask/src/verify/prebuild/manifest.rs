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

//! Cargo manifest custom-harness inspection for prebuild test warmup.
//!
//! Responsible for: parsing `Cargo.toml` target declarations (`[lib]`, `[[bin]]`, `[[test]]`,
//! `[[bench]]`, `[[example]]`) to identify `harness = false` targets without adding dependencies
//! to the light xtask surface.
//! NOT responsible for: Cargo command selection, process supervision, or general manifest
//! validation outside target harness classification.
//! Upstream: `prebuild::fresh_test_executables`. Downstream: `std::fs`.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

const MAX_NESTING_DEPTH: usize = 64;

/// A Cargo target kind that can be compiled with `profile.test == true` and a `harness` setting.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum TargetKind {
    Lib,
    Bin,
    Test,
    Bench,
    Example,
}

impl TargetKind {
    /// Classifies the `target.kind` array emitted by Cargo JSON messages.
    ///
    /// Returns `None` for empty, mixed, build-script, or unrecognized target kinds so callers
    /// fail closed and skip warming binaries whose harness semantics are unknown.
    pub(super) fn from_cargo_kinds(kinds: &[String]) -> Option<Self> {
        match kinds {
            [] => None,
            [single] => match single.as_str() {
                "bin" => Some(Self::Bin),
                "test" => Some(Self::Test),
                "bench" => Some(Self::Bench),
                "example" => Some(Self::Example),
                kind if is_library_kind(kind) => Some(Self::Lib),
                _ => None,
            },
            many if many.iter().all(|kind| is_library_kind(kind)) => Some(Self::Lib),
            _ => None,
        }
    }
}

fn is_library_kind(kind: &str) -> bool {
    matches!(kind, "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro")
}

/// Custom-harness (`harness = false`) targets declared in one package's `Cargo.toml`.
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct ManifestCustomHarnesses {
    lib: bool,
    named: HashSet<(TargetKind, String)>,
}

impl ManifestCustomHarnesses {
    /// Whether the target of `kind` and `target_name` in this package disables libtest (`harness = false`).
    ///
    /// A package has at most one `[lib]` target, so `TargetKind::Lib` is matched independently of
    /// Cargo's `-` to `_` library crate-name normalization or custom `[lib] name = "..."` overrides.
    pub(super) fn is_custom_harness(&self, kind: TargetKind, target_name: &str) -> bool {
        match kind {
            TargetKind::Lib => self.lib,
            TargetKind::Bin | TargetKind::Test | TargetKind::Bench | TargetKind::Example => self
                .named
                .iter()
                .any(|(entry_kind, name)| *entry_kind == kind && name == target_name),
        }
    }
}

/// Reads and parses a `Cargo.toml` file to identify all `harness = false` targets it declares.
pub(super) fn load_custom_harnesses(manifest_path: &Path) -> Result<ManifestCustomHarnesses, String> {
    let source = fs::read_to_string(manifest_path)
        .map_err(|error| format!("could not read manifest {}: {error}", manifest_path.display()))?;
    parse_custom_harnesses(&source).map_err(|error| format!("could not parse manifest {}: {error}", manifest_path.display()))
}

/// Parses `Cargo.toml` text and returns every target declared with `harness = false`.
pub(super) fn parse_custom_harnesses(input: &str) -> Result<ManifestCustomHarnesses, String> {
    let root = parse_toml(input)?;
    extract_custom_harnesses(&root)
}

#[derive(Debug)]
enum Value {
    Str(String),
    Bool(bool),
    Other,
    Array(Vec<Value>),
    Table(Vec<(String, Value)>),
}

fn extract_custom_harnesses(root: &Value) -> Result<ManifestCustomHarnesses, String> {
    let Value::Table(entries) = root else {
        return Err("manifest root is not a table".to_owned());
    };
    let mut harnesses = ManifestCustomHarnesses::default();
    if let Some((_, lib)) = entries.iter().find(|(key, _)| key == "lib") {
        let Value::Table(lib_entries) = lib else {
            return Err("`[lib]` must be a table".to_owned());
        };
        if target_uses_custom_harness(lib_entries, "lib")? {
            harnesses.lib = true;
        }
    }
    for (section, kind) in [
        ("bin", TargetKind::Bin),
        ("test", TargetKind::Test),
        ("bench", TargetKind::Bench),
        ("example", TargetKind::Example),
    ] {
        let Some((_, targets)) = entries.iter().find(|(key, _)| key == section) else {
            continue;
        };
        let Value::Array(items) = targets else {
            return Err(format!("`[[{section}]]` must be an array of tables"));
        };
        for item in items {
            let Value::Table(target_entries) = item else {
                return Err(format!("`[[{section}]]` entry must be a table"));
            };
            if target_uses_custom_harness(target_entries, section)? {
                let name = target_entries
                    .iter()
                    .find(|(key, _)| key == "name")
                    .and_then(|(_, value)| match value {
                        Value::Str(name) => Some(name.clone()),
                        _ => None,
                    })
                    .ok_or_else(|| format!("`[[{section}]]` with `harness = false` is missing string `name`"))?;
                harnesses.named.insert((kind, name));
            }
        }
    }
    Ok(harnesses)
}

fn target_uses_custom_harness(entries: &[(String, Value)], section: &str) -> Result<bool, String> {
    match entries.iter().find(|(key, _)| key == "harness") {
        None => Ok(false),
        Some((_, Value::Bool(harness))) => Ok(!harness),
        Some(_) => Err(format!("`{section}.harness` must be a boolean")),
    }
}

fn parse_toml(input: &str) -> Result<Value, String> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut root = Value::Table(Vec::new());
    let mut current: Vec<String> = Vec::new();
    let mut scanner = Scanner { input, pos: 0, line: 1 };

    loop {
        scanner.skip_trivia();
        if scanner.eof() {
            break;
        }
        if scanner.peek_byte() == Some(b'[') {
            let line = scanner.line;
            let (segments, array) = scanner.header()?;
            scanner.expect_eol()?;
            if array {
                push_array_table(&mut root, &segments).map_err(|message| format!("line {line}: {message}"))?;
            } else {
                ensure_table(&mut root, &segments).map_err(|message| format!("line {line}: {message}"))?;
            }
            current = segments;
            continue;
        }
        let line = scanner.line;
        let key_path = scanner.dotted_key()?;
        scanner.skip_inline_ws();
        scanner.expect_byte(b'=')?;
        scanner.skip_inline_ws();
        let value = scanner.value(0)?;
        scanner.expect_eol()?;
        let table = resolve_table_mut(&mut root, &current).map_err(|message| format!("line {line}: {message}"))?;
        insert_dotted_key(table, &key_path, value).map_err(|message| format!("line {line}: {message}"))?;
    }
    Ok(root)
}

fn resolve_table_mut<'a>(root: &'a mut Value, path: &[String]) -> Result<&'a mut Value, String> {
    let mut node = root;
    for segment in path {
        let Value::Table(entries) = node else {
            return Err(format!("`{segment}` is not inside a table"));
        };
        let index = entries
            .iter()
            .position(|(key, _)| key == segment)
            .ok_or_else(|| format!("unknown table `{segment}`"))?;
        node = &mut entries[index].1;
        if let Value::Array(items) = node {
            node = items
                .last_mut()
                .ok_or_else(|| format!("`{segment}` is an empty array of tables"))?;
        }
    }
    Ok(node)
}

fn ensure_parent_tables<'a>(root: &'a mut Value, parents: &[String]) -> Result<&'a mut Value, String> {
    let mut node = root;
    for segment in parents {
        let Value::Table(entries) = node else {
            return Err(format!("`{segment}` is not inside a table"));
        };
        let index = match entries.iter().position(|(key, _)| key == segment) {
            Some(index) => index,
            None => {
                entries.push((segment.clone(), Value::Table(Vec::new())));
                entries.len() - 1
            }
        };
        node = &mut entries[index].1;
        if let Value::Array(items) = node {
            node = items
                .last_mut()
                .ok_or_else(|| format!("`{segment}` is an empty array of tables"))?;
        }
    }
    Ok(node)
}

fn ensure_table(root: &mut Value, path: &[String]) -> Result<(), String> {
    let (last, parents) = path.split_last().ok_or_else(|| "empty table header".to_owned())?;
    let parent = ensure_parent_tables(root, parents)?;
    let Value::Table(entries) = parent else {
        return Err(format!("`{last}` is not inside a table"));
    };
    match entries.iter().find(|(key, _)| key == last) {
        Some((_, Value::Table(_))) => Ok(()),
        Some(_) => Err(format!("`{last}` is already defined as a non-table")),
        None => {
            entries.push((last.clone(), Value::Table(Vec::new())));
            Ok(())
        }
    }
}

fn push_array_table(root: &mut Value, path: &[String]) -> Result<(), String> {
    let (last, parents) = path.split_last().ok_or_else(|| "empty table header".to_owned())?;
    let parent = ensure_parent_tables(root, parents)?;
    let Value::Table(entries) = parent else {
        return Err(format!("`{last}` is not inside a table"));
    };
    match entries.iter_mut().find(|(key, _)| key == last) {
        Some((_, Value::Array(items))) => {
            items.push(Value::Table(Vec::new()));
            Ok(())
        }
        Some(_) => Err(format!("`{last}` is already defined as a non-array")),
        None => {
            entries.push((last.clone(), Value::Array(vec![Value::Table(Vec::new())])));
            Ok(())
        }
    }
}

fn insert_dotted_key(table: &mut Value, path: &[String], value: Value) -> Result<(), String> {
    let (last, parents) = path.split_last().ok_or_else(|| "empty key".to_owned())?;
    let mut node = table;
    for segment in parents {
        let Value::Table(entries) = node else {
            return Err(format!("`{segment}` is not a table"));
        };
        let index = match entries.iter().position(|(key, _)| key == segment) {
            Some(index) => index,
            None => {
                entries.push((segment.clone(), Value::Table(Vec::new())));
                entries.len() - 1
            }
        };
        node = &mut entries[index].1;
    }
    let Value::Table(entries) = node else {
        return Err(format!("`{last}` is not inside a table"));
    };
    if entries.iter().any(|(key, _)| key == last) {
        return Err(format!("duplicate key `{last}`"));
    }
    entries.push((last.clone(), value));
    Ok(())
}

struct Scanner<'a> {
    input: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> Scanner<'a> {
    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn eof(&self) -> bool {
        self.pos >= self.input.len()
    }

    fn peek_byte(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }

    fn bump_byte(&mut self) -> Option<u8> {
        let byte = self.peek_byte()?;
        self.pos += 1;
        if byte == b'\n' {
            self.line += 1;
        }
        Some(byte)
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.rest().chars().next()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
        }
        Some(ch)
    }

    fn err(&self, message: impl Into<String>) -> String {
        format!("line {}: {}", self.line, message.into())
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek_byte(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_comment(&mut self) {
        while let Some(byte) = self.peek_byte() {
            if byte == b'\n' {
                break;
            }
            self.pos += 1;
        }
    }

    fn skip_trivia(&mut self) {
        loop {
            match self.peek_byte() {
                Some(b' ' | b'\t' | b'\r' | b'\n') => {
                    self.bump_byte();
                }
                Some(b'#') => self.skip_comment(),
                _ => return,
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        if self.peek_byte() == Some(expected) {
            self.bump_byte();
            Ok(())
        } else {
            Err(self.err(format!("expected `{}`", expected as char)))
        }
    }

    fn expect_eol(&mut self) -> Result<(), String> {
        self.skip_inline_ws();
        match self.peek_byte() {
            None => Ok(()),
            Some(b'\n') => {
                self.bump_byte();
                Ok(())
            }
            Some(b'\r') => {
                self.bump_byte();
                if self.peek_byte() == Some(b'\n') {
                    self.bump_byte();
                    Ok(())
                } else {
                    Err(self.err("bare carriage return"))
                }
            }
            Some(b'#') => {
                self.skip_comment();
                Ok(())
            }
            Some(other) => Err(self.err(format!("unexpected trailing character `{}`", other as char))),
        }
    }

    fn header(&mut self) -> Result<(Vec<String>, bool), String> {
        self.expect_byte(b'[')?;
        let array = self.peek_byte() == Some(b'[');
        if array {
            self.bump_byte();
        }
        self.skip_inline_ws();
        let segments = self.dotted_key()?;
        self.skip_inline_ws();
        self.expect_byte(b']')?;
        if array {
            self.expect_byte(b']')?;
        }
        Ok((segments, array))
    }

    fn dotted_key(&mut self) -> Result<Vec<String>, String> {
        let mut segments = vec![self.key_segment()?];
        loop {
            self.skip_inline_ws();
            if self.peek_byte() != Some(b'.') {
                return Ok(segments);
            }
            self.bump_byte();
            self.skip_inline_ws();
            segments.push(self.key_segment()?);
        }
    }

    fn key_segment(&mut self) -> Result<String, String> {
        match self.peek_byte() {
            Some(b'"') => {
                if self.rest().starts_with("\"\"\"") {
                    return Err(self.err("multi-line strings are not valid keys"));
                }
                self.basic_string()
            }
            Some(b'\'') => {
                if self.rest().starts_with("'''") {
                    return Err(self.err("multi-line strings are not valid keys"));
                }
                self.literal_string()
            }
            _ => {
                let start = self.pos;
                while matches!(self.peek_byte(), Some(byte) if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-') {
                    self.pos += 1;
                }
                if start == self.pos {
                    return Err(self.err("expected a key"));
                }
                Ok(self.input[start..self.pos].to_owned())
            }
        }
    }

    fn basic_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        loop {
            match self.bump_char() {
                None | Some('\n' | '\r') => return Err(self.err("unterminated basic string")),
                Some('"') => return Ok(out),
                Some('\\') => out.push(self.parse_escape()?),
                Some(ch) => out.push(ch),
            }
        }
    }

    fn multiline_basic_string(&mut self) -> Result<String, String> {
        self.pos += 3;
        self.trim_immediate_newline();
        let mut out = String::new();
        loop {
            match self.bump_char() {
                None => return Err(self.err("unterminated multi-line basic string")),
                Some('"') => {
                    let mut quotes = 1usize;
                    while self.peek_byte() == Some(b'"') {
                        self.bump_byte();
                        quotes += 1;
                    }
                    match quotes {
                        1..=2 => {
                            for _ in 0..quotes {
                                out.push('"');
                            }
                        }
                        3..=5 => {
                            for _ in 0..(quotes - 3) {
                                out.push('"');
                            }
                            return Ok(out);
                        }
                        _ => return Err(self.err("too many consecutive quotes in multi-line basic string")),
                    }
                }
                Some('\\') => {
                    let saved_pos = self.pos;
                    let saved_line = self.line;
                    self.skip_inline_ws();
                    if self.peek_byte() == Some(b'\n') || self.rest().starts_with("\r\n") {
                        while matches!(self.peek_byte(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                            self.bump_byte();
                        }
                    } else {
                        self.pos = saved_pos;
                        self.line = saved_line;
                        out.push(self.parse_escape()?);
                    }
                }
                Some(ch) => out.push(ch),
            }
        }
    }

    fn literal_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'\'')?;
        let mut out = String::new();
        loop {
            match self.bump_char() {
                None | Some('\n' | '\r') => return Err(self.err("unterminated literal string")),
                Some('\'') => return Ok(out),
                Some(ch) => out.push(ch),
            }
        }
    }

    fn multiline_literal_string(&mut self) -> Result<String, String> {
        self.pos += 3;
        self.trim_immediate_newline();
        let mut out = String::new();
        loop {
            match self.bump_char() {
                None => return Err(self.err("unterminated multi-line literal string")),
                Some('\'') => {
                    let mut quotes = 1usize;
                    while self.peek_byte() == Some(b'\'') {
                        self.bump_byte();
                        quotes += 1;
                    }
                    match quotes {
                        1..=2 => {
                            for _ in 0..quotes {
                                out.push('\'');
                            }
                        }
                        3..=5 => {
                            for _ in 0..(quotes - 3) {
                                out.push('\'');
                            }
                            return Ok(out);
                        }
                        _ => return Err(self.err("too many consecutive quotes in multi-line literal string")),
                    }
                }
                Some(ch) => out.push(ch),
            }
        }
    }

    fn trim_immediate_newline(&mut self) {
        if self.peek_byte() == Some(b'\n') {
            self.bump_byte();
        } else if self.rest().starts_with("\r\n") {
            self.bump_byte();
            self.bump_byte();
        }
    }

    fn parse_escape(&mut self) -> Result<char, String> {
        let escaped = self.bump_byte().ok_or_else(|| self.err("unterminated escape sequence"))?;
        match escaped {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'b' => Ok('\u{0008}'),
            b'e' => Ok('\u{001B}'),
            b'f' => Ok('\u{000C}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'x' => self.parse_unicode_escape(2),
            b'u' => self.parse_unicode_escape(4),
            b'U' => self.parse_unicode_escape(8),
            other => Err(self.err(format!("unsupported escape `\\{}`", other as char))),
        }
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Result<char, String> {
        let rest = self.rest();
        if rest.len() < digits || !rest.is_char_boundary(digits) {
            return Err(self.err("truncated unicode escape"));
        }
        let hex = &rest[..digits];
        if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(self.err(format!("invalid unicode escape `{hex}`")));
        }
        self.pos += digits;
        let code = u32::from_str_radix(hex, 16).map_err(|_| self.err(format!("invalid unicode escape `{hex}`")))?;
        char::from_u32(code).ok_or_else(|| self.err(format!("invalid unicode scalar `{hex}`")))
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_NESTING_DEPTH {
            return Err(self.err("TOML nesting depth exceeded"));
        }
        match self.peek_byte() {
            Some(b'"') => {
                if self.rest().starts_with("\"\"\"") {
                    Ok(Value::Str(self.multiline_basic_string()?))
                } else {
                    Ok(Value::Str(self.basic_string()?))
                }
            }
            Some(b'\'') => {
                if self.rest().starts_with("'''") {
                    Ok(Value::Str(self.multiline_literal_string()?))
                } else {
                    Ok(Value::Str(self.literal_string()?))
                }
            }
            Some(b'[') => self.array(depth + 1),
            Some(b'{') => self.inline_table(depth + 1),
            _ => self.bare_value(),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, String> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        loop {
            self.skip_trivia();
            if self.peek_byte() == Some(b']') {
                self.bump_byte();
                return Ok(Value::Array(items));
            }
            items.push(self.value(depth)?);
            self.skip_trivia();
            match self.peek_byte() {
                Some(b',') => {
                    self.bump_byte();
                }
                Some(b']') => {
                    self.bump_byte();
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.err("expected `,` or `]` in array")),
            }
        }
    }

    fn inline_table(&mut self, depth: usize) -> Result<Value, String> {
        self.expect_byte(b'{')?;
        let mut table = Value::Table(Vec::new());
        loop {
            self.skip_trivia();
            if self.peek_byte() == Some(b'}') {
                self.bump_byte();
                return Ok(table);
            }
            let line = self.line;
            let key_path = self.dotted_key()?;
            self.skip_inline_ws();
            self.expect_byte(b'=')?;
            self.skip_inline_ws();
            let value = self.value(depth)?;
            insert_dotted_key(&mut table, &key_path, value).map_err(|message| format!("line {line}: {message}"))?;
            self.skip_trivia();
            match self.peek_byte() {
                Some(b',') => {
                    self.bump_byte();
                }
                Some(b'}') => {
                    self.bump_byte();
                    return Ok(table);
                }
                _ => return Err(self.err("expected `,` or `}` in inline table")),
            }
        }
    }

    fn bare_value(&mut self) -> Result<Value, String> {
        let start = self.pos;
        while let Some(byte) = self.peek_byte() {
            if matches!(byte, b',' | b'}' | b']' | b'#' | b'\r' | b'\n') {
                break;
            }
            self.pos += 1;
        }
        let token = self.input[start..self.pos].trim_end_matches([' ', '\t']);
        match token {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            "" => Err(self.err("expected a value")),
            _ if is_other_toml_scalar(token) => Ok(Value::Other),
            _ => Err(self.err(format!("unexpected TOML value `{token}`"))),
        }
    }
}

fn is_other_toml_scalar(token: &str) -> bool {
    if matches!(token, "inf" | "+inf" | "-inf" | "nan" | "+nan" | "-nan") {
        return true;
    }
    let bytes = token.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_digit() || matches!(first, b'+' | b'-')) {
        return false;
    }
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b' ' {
            if !bytes.get(index + 1).is_some_and(u8::is_ascii_digit) {
                return false;
            }
        } else if !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'+' | b'-' | b':')) {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
mod tests;
