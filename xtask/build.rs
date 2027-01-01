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

//! Build-time guard against repository Cargo configuration hijacking the xtask build.
//!
//! Responsible for: inspecting repository `.cargo/config.toml` and `.cargo/config` before the
//! xtask binary is linked and refusing the build when `[build]` selects a compiler/wrapper,
//! redirects `target-dir`, or selects a non-host `target`. This runs before any compromised xtask
//! binary can execute, unlike the in-binary configuration check. NOT responsible for: validating
//! rustflags (those remain legitimate and are modeled by the guard) or scanning user-level Cargo
//! configuration outside the repository. Upstream: repository Cargo config files. Downstream:
//! Cargo's build-script compilation of xtask.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const BUILD_KEYS: &[&str] = &[
    "rustc",
    "rustc-wrapper",
    "rustc-workspace-wrapper",
    "rustc_wrapper",
    "rustc_workspace_wrapper",
    "target-dir",
    "target_dir",
    "target",
];

fn is_build_key(key: &str) -> bool {
    BUILD_KEYS.contains(&key)
}

fn unquote(segment: &str) -> String {
    let trimmed = segment.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.to_string()
}

fn segments(path: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in path.chars() {
        if let Some(active) = quote {
            current.push(ch);
            if active == '"' && escaped {
                escaped = false;
            } else if active == '"' && ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                current.push(ch);
            }
            '.' => {
                parts.push(unquote(&current));
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        parts.push(unquote(&current));
    }
    parts
}

/// Removes comments and replaces multiline string contents with spaces while preserving line
/// structure for key/value scanning.
fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    let mut quote: Option<char> = None;
    let mut triple: Option<char> = None;
    let mut escaped = false;
    while let Some(ch) = chars.next() {
        if let Some(delimiter) = triple {
            if ch == delimiter {
                let mut peek = chars.clone();
                if peek.next() == Some(delimiter) && peek.next() == Some(delimiter) {
                    chars.next();
                    chars.next();
                    triple = None;
                }
            }
            continue;
        }
        if let Some(active) = quote {
            current.push(ch);
            if active == '"' && escaped {
                escaped = false;
            } else if active == '"' && ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '\n' => lines.push(std::mem::take(&mut current)),
            '#' => {
                for next in chars.by_ref() {
                    if next == '\n' {
                        lines.push(std::mem::take(&mut current));
                        break;
                    }
                }
            }
            '"' | '\'' => {
                let mut peek = chars.clone();
                if peek.next() == Some(ch) && peek.next() == Some(ch) {
                    chars.next();
                    chars.next();
                    triple = Some(ch);
                    current.push(' ');
                } else {
                    quote = Some(ch);
                    current.push(ch);
                }
            }
            _ => current.push(ch),
        }
    }
    lines.push(current);
    lines
}

fn split_assignment(line: &str) -> Option<(&str, &str)> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if let Some(active) = quote {
            if active == '"' && escaped {
                escaped = false;
            } else if active == '"' && ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '=' => return Some((&line[..index], &line[index + 1..])),
            _ => {}
        }
    }
    None
}

fn brace_balance(text: &str) -> i32 {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut balance = 0i32;
    for ch in text.chars() {
        if let Some(active) = quote {
            if active == '"' && escaped {
                escaped = false;
            } else if active == '"' && ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '{' => balance += 1,
            '}' => balance -= 1,
            _ => {}
        }
    }
    balance
}

fn inline_table_keys(value: &str) -> Vec<String> {
    let trimmed = value.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut depth = 0i32;
    for ch in inner.chars() {
        if let Some(active) = quote {
            current.push(ch);
            if active == '"' && escaped {
                escaped = false;
            } else if active == '"' && ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                current.push(ch);
            }
            '{' | '[' => {
                depth += 1;
                current.push(ch);
            }
            '}' | ']' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => parts.push(std::mem::take(&mut current)),
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }
    for part in parts {
        if let Some((key, _)) = split_assignment(&part) {
            let path = segments(key);
            if let Some(first) = path.first() {
                keys.push(first.clone());
            }
        }
    }
    keys
}

fn build_key_issue(path: &[String]) -> Option<String> {
    if path.first().map(String::as_str) != Some("build") {
        return None;
    }
    let key = path.get(1)?;
    is_build_key(key).then(|| format!("[build] {key} overrides the Cargo build environment"))
}

fn check_config(path: &Path) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let lines = logical_lines(&text);
    let mut table: Vec<String> = Vec::new();
    let mut index = 0usize;
    while index < lines.len() {
        let trimmed = lines[index].trim().to_string();
        if trimmed.is_empty() {
            index += 1;
            continue;
        }
        if trimmed.starts_with('[') {
            let inner = trimmed
                .strip_prefix("[[")
                .and_then(|rest| rest.strip_suffix("]]"))
                .or_else(|| trimmed.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')));
            if let Some(inner) = inner {
                table = segments(inner);
                let build_key = table
                    .first()
                    .filter(|first| first.as_str() == "build")
                    .and_then(|_| table.get(1))
                    .filter(|key| is_build_key(key));
                if let Some(key) = build_key {
                    return Err(format!("{}: [build] {key} overrides the Cargo build environment", path.display()));
                }
            }
            index += 1;
            continue;
        }
        let Some((key, value)) = split_assignment(&trimmed) else {
            index += 1;
            continue;
        };
        let mut value = value.trim().to_string();
        while brace_balance(&value) > 0 && index + 1 < lines.len() {
            index += 1;
            value.push(' ');
            value.push_str(lines[index].trim());
        }
        let mut full = table.clone();
        full.extend(segments(key));
        if let Some(issue) = build_key_issue(&full) {
            return Err(format!("{}: {issue}", path.display()));
        }
        if full.len() == 1 && full.first().map(String::as_str) == Some("build") && value.trim_start().starts_with('{') {
            for inner_key in inline_table_keys(&value) {
                if is_build_key(&inner_key) {
                    return Err(format!("{}: [build] {inner_key} overrides the Cargo build environment", path.display()));
                }
            }
        }
        index += 1;
    }
    Ok(())
}

fn main() {
    println!("cargo:rerun-if-changed=../.cargo/config.toml");
    println!("cargo:rerun-if-changed=../.cargo/config");
    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let root = manifest_dir.parent().map(Path::to_path_buf).unwrap_or(manifest_dir);
    let mut issues = Vec::new();
    for name in ["config.toml", "config"] {
        let path = root.join(".cargo").join(name);
        let checked = path.is_file().then(|| check_config(&path));
        if let Some(Err(issue)) = checked {
            issues.push(issue);
        }
    }
    if !issues.is_empty() {
        for issue in &issues {
            eprintln!("xtask build refused: {issue}");
        }
        std::process::exit(1);
    }
}
