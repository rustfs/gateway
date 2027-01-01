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
//! Responsible for: creating empty build-script OUT_DIR stubs inside a probe mirror with strict
//! symlink and containment checks, failing closed when the stub name already exists in the crate
//! directory, and answering rustc "couldn't read" diagnostics with safe stub relative paths. NOT
//! responsible for: rustc invocation, build-script Cargo facts, or dependency classification.
//! Upstream: `probe.rs` and rustc diagnostics. Downstream: `probe.rs`.

use std::fs::{self, OpenOptions};
use std::path::{Component, Path, PathBuf};

pub(super) const OUT_DIR_STUB_DIR: &str = "__dto_guard_out_dir__";
const OUT_DIR_STUB_LIMIT: usize = 256;

pub(super) struct OutDirStubRoot {
    root: PathBuf,
    canonical: PathBuf,
    created: usize,
}

fn validated_components(relative: &str) -> Result<Vec<&str>, String> {
    if relative.is_empty() || relative.starts_with('/') || relative.contains('\\') {
        return Err(format!("unexpected probe OUT_DIR stub path {relative}"));
    }
    let mut components = Vec::new();
    for component in relative.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(format!("unexpected probe OUT_DIR stub path {relative}"));
        }
        components.push(component);
    }
    Ok(components)
}

impl OutDirStubRoot {
    pub(super) fn prepare(mirror: &Path, crate_rel: &str) -> Result<Self, String> {
        let mirror_canon = fs::canonicalize(mirror).map_err(|error| format!("cannot resolve probe mirror: {error}"))?;
        let components = validated_components(crate_rel)?;
        let mut current = mirror.to_path_buf();
        let mut current_canon = mirror_canon.clone();
        for component in components {
            current.push(component);
            let metadata = fs::symlink_metadata(&current)
                .map_err(|error| format!("cannot inspect probe mirror directory {}: {error}", current.display()))?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(format!(
                    "probe mirror component {} is not a real directory; refusing OUT_DIR stubs",
                    current.display()
                ));
            }
            current_canon =
                fs::canonicalize(&current).map_err(|error| format!("cannot resolve probe mirror directory: {error}"))?;
            if !current_canon.starts_with(&mirror_canon) {
                return Err("probe mirror directory escaped the probe scratch mirror".to_string());
            }
        }
        let root = current.join(OUT_DIR_STUB_DIR);
        match fs::symlink_metadata(&root) {
            Ok(_) => {
                return Err(format!(
                    "probe OUT_DIR stub path {} already exists in the crate directory; refusing to reuse it",
                    root.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot inspect probe OUT_DIR stub path: {error}")),
        }
        fs::create_dir(&root).map_err(|error| format!("cannot create probe OUT_DIR stub directory: {error}"))?;
        let canonical =
            fs::canonicalize(&root).map_err(|error| format!("cannot resolve probe OUT_DIR stub directory: {error}"))?;
        let expected = current_canon.join(OUT_DIR_STUB_DIR);
        if canonical != expected || !canonical.starts_with(&mirror_canon) {
            let _ = fs::remove_dir(&root);
            return Err("probe OUT_DIR stub directory escaped the probe mirror".to_string());
        }
        Ok(Self {
            root,
            canonical,
            created: 0,
        })
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    pub(super) fn relative_from_diagnostic(&self, raw: &str) -> Option<String> {
        let relative = Path::new(raw).strip_prefix(&self.root).ok()?;
        let mut parts = Vec::new();
        for component in relative.components() {
            match component {
                Component::Normal(part) => parts.push(part.to_str()?.to_string()),
                Component::CurDir => {}
                _ => return None,
            }
        }
        if parts.is_empty() {
            return None;
        }
        let joined = parts.join("/");
        stub_components(&joined).map(|components| components.join("/"))
    }

    /// Creates a single empty stub file inside the canonical stub directory. Returns `true` only
    /// when a new file was created; pre-existing regular files are accepted without rewriting.
    pub(super) fn ensure_stub(&mut self, relative: &str) -> Result<bool, String> {
        let components = stub_components(relative).ok_or_else(|| format!("unsafe probe OUT_DIR stub path {relative}"))?;
        let Some((last, intermediate)) = components.split_last() else {
            return Err(format!("unsafe probe OUT_DIR stub path {relative}"));
        };
        if self.created >= OUT_DIR_STUB_LIMIT {
            return Err("probe OUT_DIR stub limit reached".to_string());
        }
        let mut current = self.root.clone();
        let mut current_canon = self.canonical.clone();
        for component in intermediate {
            current.push(component);
            let path = current.clone();
            match fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        return Err(format!(
                            "probe OUT_DIR stub component {} is not a real directory; refusing to follow it",
                            path.display()
                        ));
                    }
                    let canonical = fs::canonicalize(&path)
                        .map_err(|error| format!("cannot resolve probe OUT_DIR stub component: {error}"))?;
                    if !canonical.starts_with(&self.canonical) {
                        return Err("probe OUT_DIR stub component escaped the stub directory".to_string());
                    }
                    current_canon = canonical;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&path).map_err(|error| format!("cannot create probe OUT_DIR stub directory: {error}"))?;
                    let canonical = fs::canonicalize(&path)
                        .map_err(|error| format!("cannot resolve probe OUT_DIR stub directory: {error}"))?;
                    if !canonical.starts_with(&self.canonical) {
                        let _ = fs::remove_dir(&path);
                        return Err("probe OUT_DIR stub directory escaped the stub directory".to_string());
                    }
                    current_canon = canonical;
                }
                Err(error) => return Err(format!("cannot inspect probe OUT_DIR stub component: {error}")),
            }
        }
        current.push(last);
        let path = current;
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(format!(
                        "probe OUT_DIR stub {} is not a regular file; refusing to follow it",
                        path.display()
                    ));
                }
                let canonical =
                    fs::canonicalize(&path).map_err(|error| format!("cannot resolve probe OUT_DIR stub file: {error}"))?;
                if !canonical.starts_with(&self.canonical) {
                    return Err("probe OUT_DIR stub file escaped the stub directory".to_string());
                }
                return Ok(false);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot inspect probe OUT_DIR stub file: {error}")),
        }
        let Some(parent) = path.parent() else {
            return Err(format!("probe OUT_DIR stub {} has no parent directory", path.display()));
        };
        let parent_canon =
            fs::canonicalize(parent).map_err(|error| format!("cannot resolve probe OUT_DIR stub parent: {error}"))?;
        if parent_canon != current_canon || !parent_canon.starts_with(&self.canonical) {
            return Err("probe OUT_DIR stub parent escaped the stub directory".to_string());
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| format!("cannot write probe OUT_DIR stub {relative}: {error}"))?;
        drop(file);
        let canonical = fs::canonicalize(&path).map_err(|error| format!("cannot resolve probe OUT_DIR stub file: {error}"))?;
        if !canonical.starts_with(&self.canonical) {
            let _ = fs::remove_file(&path);
            return Err("probe OUT_DIR stub file escaped the stub directory".to_string());
        }
        self.created += 1;
        Ok(true)
    }
}

fn stub_components(relative: &str) -> Option<Vec<&str>> {
    if relative.is_empty() || relative.starts_with('/') || relative.contains('\\') {
        return None;
    }
    let mut components = Vec::new();
    for component in relative.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return None;
        }
        if component
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, ':' | '\\' | '"' | '`' | '\0'))
        {
            return None;
        }
        components.push(component);
    }
    (!components.is_empty()).then_some(components)
}

#[cfg(test)]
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
    let components = stub_components(trimmed)?;
    Some(components.join("/"))
}

#[cfg(test)]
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

#[cfg(test)]
fn is_ident_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

#[cfg(test)]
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

#[cfg(test)]
fn hashes_follow(bytes: &[u8], start: usize, count: usize) -> bool {
    (0..count).all(|offset| bytes.get(start + offset) == Some(&b'#'))
}

#[cfg(test)]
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

#[cfg(test)]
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

#[cfg(test)]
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
