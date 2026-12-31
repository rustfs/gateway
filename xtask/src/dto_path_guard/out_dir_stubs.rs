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

//! OUT_DIR stub files for typed rustc probes in the DTO path guard.
//!
//! Responsible for: creating empty build-script OUT_DIR files for path-like string literals in a
//! probe source that mentions `OUT_DIR`, keeping every stub inside the probe mirror. NOT
//! responsible for: rustc invocation, build-script Cargo facts, or dependency classification.
//! Upstream: an effective probe source passed to `probe.rs`. Downstream: `probe.rs`.

use std::fs;
use std::path::Path;

pub(super) const OUT_DIR_STUB_DIR: &str = "__dto_guard_out_dir__";
const OUT_DIR_STUB_LIMIT: usize = 256;

pub(super) fn create_out_dir_stubs(stub_dir: &Path, source: &str) -> Result<(), String> {
    if !source.contains("OUT_DIR") {
        return Ok(());
    }
    for relative in out_dir_stub_paths(source).into_iter().take(OUT_DIR_STUB_LIMIT) {
        let path = stub_dir.join(&relative);
        let Some(parent) = path.parent() else {
            continue;
        };
        fs::create_dir_all(parent).map_err(|error| format!("cannot create probe OUT_DIR stub directory: {error}"))?;
        if fs::symlink_metadata(&path).is_ok() {
            continue;
        }
        fs::write(&path, "").map_err(|error| format!("cannot write probe OUT_DIR stub {relative}: {error}"))?;
    }
    Ok(())
}

pub(super) fn out_dir_stub_paths(source: &str) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for literal in string_literals(source) {
        let Some(relative) = stub_relative_path(&literal) else {
            continue;
        };
        if !paths.contains(&relative) {
            paths.push(relative);
        }
        if paths.len() >= OUT_DIR_STUB_LIMIT {
            break;
        }
    }
    paths
}

fn stub_relative_path(literal: &str) -> Option<String> {
    if literal.is_empty() || literal.len() > 1024 {
        return None;
    }
    if !literal.contains('/') && !literal.contains('.') {
        return None;
    }
    let trimmed = literal.trim_start_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let mut components = Vec::new();
    for component in trimmed.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return None;
        }
        if component
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, ':' | '\\' | '"' | '\0'))
        {
            return None;
        }
        components.push(component);
    }
    if components.is_empty() {
        return None;
    }
    Some(components.join("/"))
}

fn is_ident_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn raw_string_start(bytes: &[u8], index: usize) -> Option<(usize, usize)> {
    if bytes.get(index) != Some(&b'r') {
        return None;
    }
    if index > 0 && is_ident_char(bytes[index - 1]) {
        return None;
    }
    let mut cursor = index + 1;
    let mut hashes = 0usize;
    while bytes.get(cursor) == Some(&b'#') {
        hashes += 1;
        cursor += 1;
    }
    (bytes.get(cursor) == Some(&b'"')).then_some((hashes, cursor + 1))
}

fn hashes_follow(bytes: &[u8], start: usize, count: usize) -> bool {
    (0..count).all(|offset| bytes.get(start + offset) == Some(&b'#'))
}

fn skip_char_or_lifetime(source: &str, bytes: &[u8], index: usize) -> usize {
    if bytes.get(index + 1) == Some(&b'\\') {
        let mut cursor = index + 3;
        while cursor < bytes.len() && bytes[cursor] != b'\'' {
            cursor += 1;
        }
        return cursor.saturating_add(1).min(bytes.len());
    }
    let Some(ch) = source.get(index + 1..).and_then(|rest| rest.chars().next()) else {
        return index + 1;
    };
    let after = index + 1 + ch.len_utf8();
    if bytes.get(after) == Some(&b'\'') {
        after + 1
    } else {
        index + 1
    }
}

fn normal_string(source: &str, index: usize) -> (Option<String>, usize) {
    let bytes = source.as_bytes();
    let mut cursor = index + 1;
    let mut value = String::new();
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'"' => return (Some(value), cursor + 1),
            b'\n' => return (None, cursor + 1),
            b'\\' => {
                cursor += 1;
                let Some(&escaped) = bytes.get(cursor) else {
                    return (None, bytes.len());
                };
                match escaped {
                    b'n' => value.push('\n'),
                    b'r' => value.push('\r'),
                    b't' => value.push('\t'),
                    b'\\' => value.push('\\'),
                    b'"' => value.push('"'),
                    b'\'' => value.push('\''),
                    b'0' => value.push('\0'),
                    b'x' => cursor = cursor.saturating_add(2),
                    b'u' => {
                        if bytes.get(cursor + 1) == Some(&b'{') {
                            let mut end = cursor + 2;
                            while end < bytes.len() && bytes[end] != b'}' {
                                end += 1;
                            }
                            cursor = end;
                        } else {
                            cursor = cursor.saturating_add(4);
                        }
                    }
                    other => value.push(other as char),
                }
                cursor += 1;
            }
            _ => {
                let Some(ch) = source.get(cursor..).and_then(|rest| rest.chars().next()) else {
                    break;
                };
                value.push(ch);
                cursor += ch.len_utf8();
            }
        }
    }
    (None, bytes.len())
}

fn string_literals(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let mut literals = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                index += 2;
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index += 2;
                let mut depth = 1usize;
                while index < bytes.len() && depth > 0 {
                    if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
                        depth += 1;
                        index += 2;
                    } else if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
                        depth -= 1;
                        index += 2;
                    } else {
                        index += 1;
                    }
                }
            }
            b'r' if raw_string_start(bytes, index).is_some() => {
                let Some((hashes, content_start)) = raw_string_start(bytes, index) else {
                    index += 1;
                    continue;
                };
                let mut end = content_start;
                let mut closed = false;
                while end < bytes.len() {
                    if bytes[end] == b'"' && hashes_follow(bytes, end + 1, hashes) {
                        if let Some(text) = source.get(content_start..end) {
                            literals.push(text.to_string());
                        }
                        index = end + 1 + hashes;
                        closed = true;
                        break;
                    }
                    end += 1;
                }
                if !closed {
                    index = bytes.len();
                }
            }
            b'"' => {
                let (text, next) = normal_string(source, index);
                if let Some(text) = text {
                    literals.push(text);
                }
                index = next.max(index + 1);
            }
            b'\'' => {
                index = skip_char_or_lifetime(source, bytes, index).max(index + 1);
            }
            _ => index += 1,
        }
    }
    literals
}
