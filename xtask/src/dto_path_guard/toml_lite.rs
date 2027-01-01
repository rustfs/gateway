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

//! Minimal TOML reader for Cargo manifests, profiles, and toolchain files.
//!
//! Responsible for: parsing tables, array-of-tables headers, dotted/quoted keys, inline tables,
//! arrays, basic/literal and multiline strings, booleans, and UTF-8 BOMs into an ordered lookup
//! tree. NOT responsible for
//! Cargo semantics, duplicate-key rejection, or serialization. Upstream: manifest text. Downstream:
//! proc-macro dependency scanning, profile resolution, and toolchain pinning.

#[derive(Clone, Debug, PartialEq)]
pub(super) enum TomlValue {
    String(String),
    Bool(bool),
    Array(Vec<TomlValue>),
    Table(TomlTable),
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Default)]
pub(super) struct TomlTable {
    entries: Vec<(String, TomlValue)>,
}

impl TomlTable {
    pub(super) fn get(&self, key: &str) -> Option<&TomlValue> {
        self.entries.iter().find(|(name, _)| name == key).map(|(_, value)| value)
    }

    pub(super) fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(TomlValue::as_str)
    }

    pub(super) fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(TomlValue::as_bool)
    }

    pub(super) fn get_table(&self, key: &str) -> Option<&TomlTable> {
        self.get(key).and_then(TomlValue::as_table)
    }

    pub(super) fn entries(&self) -> &[(String, TomlValue)] {
        &self.entries
    }

    fn entry_mut(&mut self, key: &str) -> &mut TomlValue {
        if let Some(position) = self.entries.iter().position(|(name, _)| name == key) {
            return &mut self.entries[position].1;
        }
        self.entries.push((key.to_string(), TomlValue::Table(TomlTable::default())));
        let last = self.entries.len() - 1;
        &mut self.entries[last].1
    }

    fn insert_path(&mut self, path: &[String], value: TomlValue) -> Result<(), String> {
        let Some((first, rest)) = path.split_first() else {
            return Err("empty TOML key".to_string());
        };
        if rest.is_empty() {
            let merged = match (self.get(first), &value) {
                (Some(TomlValue::Table(existing)), TomlValue::Table(incoming)) => {
                    let mut table = existing.clone();
                    for (name, item) in &incoming.entries {
                        table.insert_path(std::slice::from_ref(name), item.clone())?;
                    }
                    Some(TomlValue::Table(table))
                }
                _ => None,
            };
            if let Some(merged) = merged {
                *self.entry_mut(first) = merged;
                return Ok(());
            }
            *self.entry_mut(first) = value;
            return Ok(());
        }
        match self.entry_mut(first) {
            TomlValue::Table(table) => table.insert_path(rest, value),
            _ => Err(format!("TOML key `{first}` is not a table")),
        }
    }

    /// Navigates a table path for a table header or key assignment. Missing segments create
    /// tables; an array segment resolves to its last element, which is how TOML `[[table]]`
    /// entries receive subsequent keys and nested sub-tables.
    fn table_at_path_mut(&mut self, path: &[String]) -> Result<&mut TomlTable, String> {
        let Some((first, rest)) = path.split_first() else {
            return Ok(self);
        };
        let entry = self.entry_mut(first);
        let table = match entry {
            TomlValue::Table(table) => table,
            TomlValue::Array(items) => match items.last_mut() {
                Some(TomlValue::Table(table)) => table,
                _ => return Err(format!("TOML key `{first}` is not a table")),
            },
            _ => return Err(format!("TOML key `{first}` is not a table")),
        };
        table.table_at_path_mut(rest)
    }

    fn array_table_element_mut(&mut self, path: &[String]) -> Result<&mut TomlTable, String> {
        let Some((last, parent)) = path.split_last() else {
            return Err("empty table header".to_string());
        };
        let table = self.table_at_path_mut(parent)?;
        let position = match table.entries.iter().position(|(name, _)| name == last) {
            Some(position) => position,
            None => {
                table
                    .entries
                    .push((last.clone(), TomlValue::Array(vec![TomlValue::Table(TomlTable::default())])));
                let position = table.entries.len() - 1;
                return match &mut table.entries[position].1 {
                    TomlValue::Array(items) => match items.last_mut() {
                        Some(TomlValue::Table(element)) => Ok(element),
                        _ => Err(format!("TOML key `{last}` is not an array of tables")),
                    },
                    _ => Err(format!("TOML key `{last}` is not an array of tables")),
                };
            }
        };
        match &mut table.entries[position].1 {
            TomlValue::Array(items) => {
                items.push(TomlValue::Table(TomlTable::default()));
                match items.last_mut() {
                    Some(TomlValue::Table(element)) => Ok(element),
                    _ => Err(format!("TOML key `{last}` is not an array of tables")),
                }
            }
            TomlValue::Table(_) => Err(format!("TOML key `{last}` was already defined as a table")),
            _ => Err(format!("TOML key `{last}` is not an array of tables")),
        }
    }

    fn table_header_mut(&mut self, path: &[String]) -> Result<&mut TomlTable, String> {
        let Some((last, parent)) = path.split_last() else {
            return Err("empty table header".to_string());
        };
        let table = self.table_at_path_mut(parent)?;
        match table.entries.iter().position(|(name, _)| name == last) {
            Some(position) => match &mut table.entries[position].1 {
                TomlValue::Table(header) => Ok(header),
                TomlValue::Array(_) => Err(format!("TOML key `{last}` is an array of tables, not a table")),
                _ => Err(format!("TOML key `{last}` is not a table")),
            },
            None => {
                table.entries.push((last.clone(), TomlValue::Table(TomlTable::default())));
                let position = table.entries.len() - 1;
                match &mut table.entries[position].1 {
                    TomlValue::Table(header) => Ok(header),
                    _ => Err(format!("TOML key `{last}` is not a table")),
                }
            }
        }
    }
}

impl TomlValue {
    pub(super) fn as_str(&self) -> Option<&str> {
        match self {
            TomlValue::String(value) => Some(value),
            _ => None,
        }
    }

    pub(super) fn as_bool(&self) -> Option<bool> {
        match self {
            TomlValue::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub(super) fn as_table(&self) -> Option<&TomlTable> {
        match self {
            TomlValue::Table(table) => Some(table),
            _ => None,
        }
    }
}

pub(super) fn lookup<'a>(table: &'a TomlTable, path: &[&str]) -> Option<&'a TomlValue> {
    let (first, rest) = path.split_first()?;
    let value = table.get(first)?;
    if rest.is_empty() {
        return Some(value);
    }
    value.as_table().and_then(|child| lookup(child, rest))
}

pub(super) fn parse(text: &str) -> Result<TomlTable, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut parser = Parser {
        chars: text.chars().collect(),
        index: 0,
    };
    parser.document()
}

struct Parser {
    chars: Vec<char>,
    index: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.index).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.index + offset).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.index += 1;
        Some(ch)
    }

    fn error(&self, message: &str) -> String {
        let line = self.chars[..self.index.min(self.chars.len())]
            .iter()
            .filter(|ch| **ch == '\n')
            .count()
            + 1;
        format!("invalid TOML at line {line}: {message}")
    }

    fn skip_spaces(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.index += 1;
        }
    }

    fn skip_comment(&mut self) {
        if self.peek() == Some('#') {
            while let Some(ch) = self.peek() {
                if ch == '\n' {
                    break;
                }
                self.index += 1;
            }
        }
    }

    fn skip_trivia(&mut self) -> Result<(), String> {
        loop {
            while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                self.index += 1;
            }
            if self.peek() == Some('#') {
                self.skip_comment();
                continue;
            }
            return Ok(());
        }
    }

    fn finish_line(&mut self) -> Result<(), String> {
        self.skip_spaces();
        self.skip_comment();
        match self.peek() {
            None => Ok(()),
            Some('\n') => {
                self.index += 1;
                Ok(())
            }
            Some('\r') if self.peek_at(1) == Some('\n') => {
                self.index += 2;
                Ok(())
            }
            Some(_) => Err(self.error("unexpected trailing characters")),
        }
    }

    fn document(&mut self) -> Result<TomlTable, String> {
        let mut root = TomlTable::default();
        let mut current: Vec<String> = Vec::new();
        loop {
            self.skip_trivia()?;
            let Some(ch) = self.peek() else {
                break;
            };
            if ch == '[' {
                self.index += 1;
                let array_table = self.peek() == Some('[');
                if array_table {
                    self.index += 1;
                }
                let path = self.key_path()?;
                self.skip_spaces();
                if self.bump() != Some(']') {
                    return Err(self.error("expected `]` after table header"));
                }
                if array_table && self.bump() != Some(']') {
                    return Err(self.error("expected `]]` after array table header"));
                }
                self.finish_line()?;
                if path.is_empty() {
                    return Err(self.error("empty table header"));
                }
                if array_table {
                    root.array_table_element_mut(&path)?;
                } else {
                    root.table_header_mut(&path)?;
                }
                current = path;
                continue;
            }
            let key = self.key_path()?;
            if key.is_empty() {
                return Err(self.error("empty key"));
            }
            self.skip_spaces();
            if self.bump() != Some('=') {
                return Err(self.error("expected `=` after key"));
            }
            self.skip_spaces();
            let value = self.value()?;
            self.finish_line()?;
            let table = root.table_at_path_mut(&current)?;
            table.insert_path(&key, value)?;
        }
        Ok(root)
    }

    fn key_path(&mut self) -> Result<Vec<String>, String> {
        let mut segments = Vec::new();
        loop {
            self.skip_spaces();
            let segment = match self.peek() {
                Some('"') => self.basic_string()?,
                Some('\'') => self.literal_string()?,
                Some(ch) if is_bare_key_char(ch) => {
                    let mut name = String::new();
                    while let Some(ch) = self.peek() {
                        if !is_bare_key_char(ch) {
                            break;
                        }
                        name.push(ch);
                        self.index += 1;
                    }
                    name
                }
                _ => return Err(self.error("expected key")),
            };
            segments.push(segment);
            self.skip_spaces();
            if self.peek() == Some('.') {
                self.index += 1;
                continue;
            }
            return Ok(segments);
        }
    }

    fn value(&mut self) -> Result<TomlValue, String> {
        match self.peek() {
            Some('"') => {
                if self.peek_at(1) == Some('"') && self.peek_at(2) == Some('"') {
                    Ok(TomlValue::String(self.multiline_basic_string()?))
                } else {
                    Ok(TomlValue::String(self.basic_string()?))
                }
            }
            Some('\'') => {
                if self.peek_at(1) == Some('\'') && self.peek_at(2) == Some('\'') {
                    Ok(TomlValue::String(self.multiline_literal_string()?))
                } else {
                    Ok(TomlValue::String(self.literal_string()?))
                }
            }
            Some('{') => self.inline_table(),
            Some('[') => self.array(),
            Some(_) => {
                let mut scalar = String::new();
                while let Some(ch) = self.peek() {
                    if matches!(ch, ',' | ']' | '}' | '\n' | '\r' | '#') {
                        break;
                    }
                    if matches!(ch, ' ' | '\t') {
                        let mut look = self.index;
                        while matches!(self.chars.get(look), Some(' ' | '\t')) {
                            look += 1;
                        }
                        let date_time_space = scalar.chars().next().is_some_and(|ch| ch.is_ascii_digit())
                            && !scalar.contains(' ')
                            && self.chars.get(look).is_some_and(|ch| ch.is_ascii_digit());
                        if date_time_space {
                            self.index = look;
                            scalar.push(' ');
                            continue;
                        }
                        break;
                    }
                    scalar.push(ch);
                    self.index += 1;
                }
                match scalar.as_str() {
                    "true" => Ok(TomlValue::Bool(true)),
                    "false" => Ok(TomlValue::Bool(false)),
                    "" => Err(self.error("missing value")),
                    _ => Ok(TomlValue::Other(scalar)),
                }
            }
            None => Err(self.error("missing value")),
        }
    }

    fn inline_table(&mut self) -> Result<TomlValue, String> {
        self.index += 1;
        let mut table = TomlTable::default();
        loop {
            while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                self.index += 1;
            }
            if self.peek() == Some('}') {
                self.index += 1;
                return Ok(TomlValue::Table(table));
            }
            let key = self.key_path()?;
            if key.is_empty() {
                return Err(self.error("empty inline table key"));
            }
            while matches!(self.peek(), Some(' ' | '\t')) {
                self.index += 1;
            }
            if self.bump() != Some('=') {
                return Err(self.error("expected `=` in inline table"));
            }
            while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                self.index += 1;
            }
            let value = self.value()?;
            table.insert_path(&key, value)?;
            while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                self.index += 1;
            }
            match self.peek() {
                Some(',') => {
                    self.index += 1;
                }
                Some('}') => {
                    self.index += 1;
                    return Ok(TomlValue::Table(table));
                }
                _ => return Err(self.error("expected `,` or `}` in inline table")),
            }
        }
    }

    fn array(&mut self) -> Result<TomlValue, String> {
        self.index += 1;
        let mut items = Vec::new();
        loop {
            self.skip_trivia()?;
            if self.peek() == Some(']') {
                self.index += 1;
                return Ok(TomlValue::Array(items));
            }
            items.push(self.value()?);
            self.skip_trivia()?;
            match self.peek() {
                Some(',') => {
                    self.index += 1;
                }
                Some(']') => {
                    self.index += 1;
                    return Ok(TomlValue::Array(items));
                }
                _ => return Err(self.error("expected `,` or `]` in array")),
            }
        }
    }

    fn basic_string(&mut self) -> Result<String, String> {
        self.index += 1;
        let mut out = String::new();
        loop {
            let Some(ch) = self.bump() else {
                return Err(self.error("unterminated string"));
            };
            match ch {
                '"' => return Ok(out),
                '\n' | '\r' => return Err(self.error("newline in basic string")),
                '\\' => self.push_escape(&mut out)?,
                _ => out.push(ch),
            }
        }
    }

    fn multiline_basic_string(&mut self) -> Result<String, String> {
        self.index += 3;
        if self.peek() == Some('\n') {
            self.index += 1;
        } else if self.peek() == Some('\r') && self.peek_at(1) == Some('\n') {
            self.index += 2;
        }
        let mut out = String::new();
        loop {
            let Some(ch) = self.bump() else {
                return Err(self.error("unterminated multiline string"));
            };
            if ch == '"' && self.peek() == Some('"') && self.peek_at(1) == Some('"') {
                self.index += 2;
                while self.peek() == Some('"') {
                    out.push('"');
                    self.index += 1;
                }
                return Ok(out);
            }
            if ch == '\\' {
                let mut look = self.index;
                while matches!(self.chars.get(look), Some(' ' | '\t')) {
                    look += 1;
                }
                let line_ending = matches!(self.chars.get(look), Some('\n'))
                    || (matches!(self.chars.get(look), Some('\r')) && matches!(self.chars.get(look + 1), Some('\n')));
                if line_ending {
                    self.index = look;
                    while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
                        self.index += 1;
                    }
                } else {
                    self.push_escape(&mut out)?;
                }
                continue;
            }
            out.push(ch);
        }
    }

    fn literal_string(&mut self) -> Result<String, String> {
        self.index += 1;
        let mut out = String::new();
        loop {
            let Some(ch) = self.bump() else {
                return Err(self.error("unterminated literal string"));
            };
            match ch {
                '\'' => return Ok(out),
                '\n' | '\r' => return Err(self.error("newline in literal string")),
                _ => out.push(ch),
            }
        }
    }

    fn multiline_literal_string(&mut self) -> Result<String, String> {
        self.index += 3;
        if self.peek() == Some('\n') {
            self.index += 1;
        } else if self.peek() == Some('\r') && self.peek_at(1) == Some('\n') {
            self.index += 2;
        }
        let mut out = String::new();
        loop {
            let Some(ch) = self.bump() else {
                return Err(self.error("unterminated multiline literal string"));
            };
            if ch == '\'' && self.peek() == Some('\'') && self.peek_at(1) == Some('\'') {
                self.index += 2;
                while self.peek() == Some('\'') {
                    out.push('\'');
                    self.index += 1;
                }
                return Ok(out);
            }
            out.push(ch);
        }
    }

    fn push_escape(&mut self, out: &mut String) -> Result<(), String> {
        let Some(ch) = self.bump() else {
            return Err(self.error("unterminated escape"));
        };
        match ch {
            'b' => out.push('\u{8}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{c}'),
            'r' => out.push('\r'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'u' => out.push(self.unicode_escape(4)?),
            'U' => out.push(self.unicode_escape(8)?),
            _ => return Err(self.error("unknown escape sequence")),
        }
        Ok(())
    }

    fn unicode_escape(&mut self, digits: usize) -> Result<char, String> {
        let mut code = 0u32;
        for _ in 0..digits {
            let Some(ch) = self.bump() else {
                return Err(self.error("truncated unicode escape"));
            };
            let Some(value) = ch.to_digit(16) else {
                return Err(self.error("invalid unicode escape"));
            };
            code = code.wrapping_mul(16).wrapping_add(value);
        }
        char::from_u32(code).ok_or_else(|| self.error("invalid unicode scalar"))
    }
}

fn is_bare_key_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'
}

#[cfg(test)]
mod tests {
    use super::{TomlValue, lookup, parse};

    #[test]
    fn parses_multiline_strings_bom_and_dotted_keys() {
        let text = "\u{feff}description = \"\"\"\n[toolchain]\nchannel = \"1.101.0\"\n\"\"\"\nprofile.dev.package.foo.debug-assertions = false\n[toolchain]\nchannel = \"1.97.1\"\n[profile.dev]\npackage.bar.debug-assertions = true\n";
        let table = parse(text).expect("parse TOML");
        assert_eq!(lookup(&table, &["toolchain", "channel"]).and_then(TomlValue::as_str), Some("1.97.1"));
        assert_eq!(
            lookup(&table, &["profile", "dev", "package", "foo", "debug-assertions"]).and_then(TomlValue::as_bool),
            Some(false)
        );
        assert_eq!(
            lookup(&table, &["profile", "dev", "package", "bar", "debug-assertions"]).and_then(TomlValue::as_bool),
            Some(true)
        );
    }

    #[test]
    fn parses_quoted_tables_inline_tables_and_escaped_strings() {
        let text = "[\"toolchain\"]\n\"channel\" = '1.97.1'\n[dependencies]\nfoo = { path = \"../foo\", features = [\"a\", \"b\"] }\n[target.\"cfg(target_feature = \\\"sse4.1\\\")\".dependencies]\nbar.path = 'crates/bar'\n";
        let table = parse(text).expect("parse TOML");
        assert_eq!(lookup(&table, &["toolchain", "channel"]).and_then(TomlValue::as_str), Some("1.97.1"));
        assert_eq!(
            lookup(&table, &["dependencies", "foo", "path"]).and_then(TomlValue::as_str),
            Some("../foo")
        );
        assert_eq!(
            lookup(&table, &["target", "cfg(target_feature = \"sse4.1\")", "dependencies", "bar", "path"])
                .and_then(TomlValue::as_str),
            Some("crates/bar")
        );
    }
}
