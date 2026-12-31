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

//! Manifest path-dependency discovery for workspace proc-macro risk analysis.
//!
//! Responsible for: reading crate `Cargo.toml` path dependencies, resolving their package
//! directories even when excluded from the workspace, and constructing minimal package records for
//! active-source scanning. NOT responsible for: proc-macro body scanning, reexport propagation, or
//! invocation detection. Upstream: workspace manifests. Downstream: `proc_macro_risk.rs`.

use std::fs;
use std::path::Path;

use super::package_scan::PackageInfo;

fn toml_quoted(value: &str) -> Option<String> {
    let value = value.trim();
    let quote = value.chars().next()?;
    if !matches!(quote, '"' | '\'') {
        return None;
    }
    let rest = &value[1..];
    if quote == '\'' {
        return rest.find('\'').map(|end| rest[..end].to_string());
    }
    let mut out = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn inline_path_value(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut index = 0usize;
    while index + 4 <= bytes.len() {
        if &bytes[index..index + 4] == b"path" {
            let before_ok = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
            let after = index + 4;
            if before_ok && after < bytes.len() && !bytes[after].is_ascii_alphanumeric() {
                let mut cursor = after;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < bytes.len() && bytes[cursor] == b'=' {
                    let quoted = toml_quoted(&value[cursor + 1..])?;
                    return Some(quoted);
                }
            }
        }
        index += 1;
    }
    None
}

fn section_segments(header: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut bracket_depth = 0usize;
    for ch in header.chars() {
        match quote {
            Some(active) => {
                current.push(ch);
                if ch == active {
                    quote = None;
                }
            }
            None => match ch {
                '"' | '\'' => {
                    quote = Some(ch);
                    current.push(ch);
                }
                '(' => {
                    bracket_depth += 1;
                    current.push(ch);
                }
                ')' => {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    current.push(ch);
                }
                '.' if bracket_depth == 0 => {
                    segments.push(std::mem::take(&mut current));
                }
                _ => current.push(ch),
            },
        }
    }
    segments.push(current);
    segments
        .into_iter()
        .map(|segment| {
            let trimmed = segment.trim();
            trimmed
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .or_else(|| trimmed.strip_prefix('\'').and_then(|rest| rest.strip_suffix('\'')))
                .unwrap_or(trimmed)
                .to_string()
        })
        .filter(|segment| !segment.is_empty())
        .collect()
}

fn dependency_header(section: &str) -> Option<(String, Option<String>)> {
    let mut segments = section_segments(section);
    if segments.first().map(String::as_str) == Some("target") {
        if segments.len() < 3 {
            return None;
        }
        segments.drain(0..2);
    }
    let kind = segments.first()?.clone();
    if !matches!(kind.as_str(), "dependencies" | "build-dependencies" | "dev-dependencies") {
        return None;
    }
    match segments.len() {
        1 => Some((kind, None)),
        2 => Some((kind, Some(segments.remove(1)))),
        _ => None,
    }
}

pub(super) fn manifest_package_name(root: &Path, crate_rel: &str) -> Option<String> {
    let text = fs::read_to_string(root.join(crate_rel).join("Cargo.toml")).ok()?;
    let mut in_package = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line[1..line.len() - 1].trim() == "package";
            continue;
        }
        if in_package
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "name"
            && let Some(name) = toml_quoted(value)
        {
            return Some(name);
        }
    }
    None
}

fn manifest_lib_root(root: &Path, crate_rel: &str) -> Option<String> {
    let text = fs::read_to_string(root.join(crate_rel).join("Cargo.toml")).ok()?;
    let mut in_lib = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_lib = line[1..line.len() - 1].trim() == "lib";
            continue;
        }
        if in_lib
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "path"
            && let Some(path) = toml_quoted(value)
        {
            let joined = format!("{crate_rel}/{path}");
            return super::paths::normalize_components(Path::new(&joined));
        }
    }
    Some(format!("{crate_rel}/src/lib.rs"))
}

fn normalize_ident(name: &str) -> String {
    name.replace('-', "_")
}

pub(super) fn manifest_path_dependencies(root: &Path, crate_rel: &str) -> Vec<(String, String, String)> {
    let Ok(text) = fs::read_to_string(root.join(crate_rel).join("Cargo.toml")) else {
        return Vec::new();
    };
    let parent = crate_rel;
    let mut section = String::new();
    let mut dependencies = Vec::new();
    let mut add = |alias: &str, path: &str| {
        let joined = if parent.is_empty() {
            path.to_string()
        } else {
            format!("{parent}/{path}")
        };
        let Some(dependency_rel) = super::paths::normalize_components(Path::new(&joined)) else {
            return;
        };
        let name = manifest_package_name(root, &dependency_rel).unwrap_or_else(|| alias.to_string());
        dependencies.push((alias.to_string(), dependency_rel, name));
    };
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches('"');
        let value = value.trim();
        let Some((kind, section_alias)) = dependency_header(&section) else {
            continue;
        };
        if matches!(kind.as_str(), "dev-dependencies") {
            continue;
        }
        if let Some(alias) = section_alias {
            if key == "path"
                && let Some(path) = toml_quoted(value)
            {
                add(&alias, &path);
            }
        } else if let Some(path) = inline_path_value(value) {
            add(key, &path);
        }
    }
    dependencies
}

pub(super) fn manifest_dev_only_dependencies(root: &Path, crate_rel: &str) -> std::collections::HashSet<String> {
    let Ok(text) = fs::read_to_string(root.join(crate_rel).join("Cargo.toml")) else {
        return std::collections::HashSet::new();
    };
    let mut section = String::new();
    let mut normal = std::collections::HashSet::new();
    let mut dev = std::collections::HashSet::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((key, _)) = line.split_once('=') else {
            continue;
        };
        let key = normalize_ident(key.trim().trim_matches('"'));
        let Some((kind, alias)) = dependency_header(&section) else {
            continue;
        };
        let name = alias.map_or(key, |alias| normalize_ident(&alias));
        if kind == "dev-dependencies" {
            dev.insert(name);
        } else {
            normal.insert(name);
        }
    }
    dev.retain(|name| !normal.contains(name));
    dev
}

pub(super) fn dependency_package_source(root: &Path, crate_rel: &str, name: &str) -> Option<(PackageInfo, String)> {
    let lib_root = manifest_lib_root(root, crate_rel)?;
    if !root.join(&lib_root).is_file() {
        return None;
    }
    let name = manifest_package_name(root, crate_rel).unwrap_or_else(|| name.to_string());
    let package = PackageInfo {
        crate_rel: crate_rel.to_string(),
        name: name.to_string(),
        version: "0.0.0".to_string(),
        edition: "2021".to_string(),
        features: Vec::new(),
        default_features: Vec::new(),
        targets: vec![super::package_scan::TargetInfo {
            src_rel: lib_root.clone(),
            crate_type: "lib".to_string(),
            test_target: false,
            example_target: false,
            name: normalize_ident(&name),
            kinds: Vec::new(),
            required_features: Vec::new(),
        }],
        dependency_roots: Vec::new(),
    };
    Some((package, lib_root))
}
