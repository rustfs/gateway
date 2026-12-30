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

//! Cargo profile and build-script cfg facts for the DTO build dep-info audit.
//!
//! Responsible for: deriving effective `debug_assertions` from Cargo profile inheritance and
//! reading `cargo:rustc-cfg` lines from Cargo build-script outputs. NOT responsible for:
//! fingerprint features, rustflags, token scanning, or dep-info parsing. Upstream: root
//! `Cargo.toml`, Cargo build directories, and package metadata. Downstream: `build_depinfo.rs`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use super::package_scan::PackageInfo;

fn parse_cfg_argument(argument: &str, flags: &mut HashSet<String>, values: &mut HashSet<String>) {
    if let Some((name, value)) = argument.split_once('=') {
        values.insert(format!("{}={}", name.trim(), value.trim().trim_matches('"')));
    } else if !argument.is_empty() {
        flags.insert(argument.trim().to_string());
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..index],
                _ => {}
            }
        }
    }
    line
}

fn toml_string_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')) {
        let mut value = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch != '\\' {
                value.push(ch);
                continue;
            }
            match chars.next() {
                Some('"') => value.push('"'),
                Some('\\') => value.push('\\'),
                Some('n') => value.push('\n'),
                Some('t') => value.push('\t'),
                Some(other) => value.push(other),
                None => break,
            }
        }
        return value;
    }
    if let Some(inner) = trimmed.strip_prefix('\'').and_then(|rest| rest.strip_suffix('\'')) {
        return inner.to_string();
    }
    trimmed.to_string()
}

pub(super) fn profile_debug_assertions(root: &Path, deps_dir: &Path) -> bool {
    let dir_profile = deps_dir
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .unwrap_or("debug");
    let requested = if dir_profile == "debug" { "dev" } else { dir_profile };
    let Ok(text) = fs::read_to_string(root.join("Cargo.toml")) else {
        return !matches!(dir_profile, "release");
    };
    let mut profiles: HashMap<String, (Option<String>, Option<bool>)> = HashMap::new();
    let mut table = String::new();
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.starts_with('[') && line.ends_with(']') {
            table = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let Some(name) = table.strip_prefix("profile.") else {
            continue;
        };
        let entry = profiles.entry(toml_string_value(name)).or_default();
        match key.trim() {
            "inherits" => entry.0 = Some(toml_string_value(value)),
            "debug-assertions" => {
                entry.1 = match toml_string_value(value).as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => entry.1,
                };
            }
            _ => {}
        }
    }
    let mut current = requested.to_string();
    let mut seen = HashSet::new();
    let mut explicit = None;
    let mut root_profile = requested.to_string();
    while seen.insert(current.clone()) {
        let Some((inherits, debug_assertions)) = profiles.get(&current) else {
            break;
        };
        if explicit.is_none() {
            explicit = *debug_assertions;
        }
        let Some(parent) = inherits else {
            break;
        };
        current = parent.clone();
        root_profile = current.clone();
    }
    if let Some(explicit) = explicit {
        return explicit;
    }
    !matches!(root_profile.as_str(), "release" | "bench")
}

pub(super) fn build_script_cfgs(
    deps_dir: &Path,
    packages: &[PackageInfo],
) -> HashMap<String, (HashSet<String>, HashSet<String>)> {
    let package_crates: HashMap<&str, &str> = packages
        .iter()
        .map(|package| (package.name.as_str(), package.crate_rel.as_str()))
        .collect();
    let mut cfgs: HashMap<String, (HashSet<String>, HashSet<String>)> = HashMap::new();
    let Some(build_dir) = deps_dir.parent().map(|profile| profile.join("build")) else {
        return cfgs;
    };
    let Ok(entries) = fs::read_dir(&build_dir) else {
        return cfgs;
    };
    for entry in entries.flatten() {
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        let Some((package_name, hash)) = dir_name.rsplit_once('-') else {
            continue;
        };
        if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let Some(crate_rel) = package_crates.get(package_name) else {
            continue;
        };
        let Ok(output) = fs::read_to_string(entry.path().join("output")) else {
            continue;
        };
        let mut flags = HashSet::new();
        let mut values = HashSet::new();
        for line in output.lines() {
            let Some(argument) = line
                .strip_prefix("cargo:rustc-cfg=")
                .or_else(|| line.strip_prefix("cargo::rustc-cfg="))
            else {
                continue;
            };
            parse_cfg_argument(argument.trim(), &mut flags, &mut values);
        }
        if !flags.is_empty() || !values.is_empty() {
            let entry = cfgs
                .entry((*crate_rel).to_string())
                .or_insert_with(|| (HashSet::new(), HashSet::new()));
            entry.0.extend(flags);
            entry.1.extend(values);
        }
    }
    cfgs
}
