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

fn split_dotted_key(key: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in key.chars() {
        if in_double {
            current.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            current.push(ch);
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => {
                    in_double = true;
                    current.push(ch);
                }
                '\'' => {
                    in_single = true;
                    current.push(ch);
                }
                '.' => {
                    parts.push(toml_string_value(current.trim()));
                    current.clear();
                }
                _ => current.push(ch),
            }
        }
    }
    parts.push(toml_string_value(current.trim()));
    parts
}

fn inline_table_fields(value: &str) -> Option<Vec<(String, String)>> {
    let trimmed = value.trim();
    let inner = trimmed.strip_prefix('{')?.strip_suffix('}')?;
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if in_double {
            current.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            current.push(ch);
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => {
                    in_double = true;
                    current.push(ch);
                }
                '\'' => {
                    in_single = true;
                    current.push(ch);
                }
                ',' => {
                    fields.push(std::mem::take(&mut current));
                }
                _ => current.push(ch),
            }
        }
    }
    fields.push(current);
    let mut parsed = Vec::new();
    for field in fields {
        let field = field.trim();
        if field.is_empty() {
            continue;
        }
        let (name, field_value) = field.split_once('=')?;
        parsed.push((toml_string_value(name.trim()), toml_string_value(field_value.trim())));
    }
    Some(parsed)
}

type ProfileTable = HashMap<String, (Option<String>, Option<bool>)>;

fn apply_profile_text(text: &str, profiles: &mut ProfileTable) {
    let mut table_profile: Option<String> = None;
    let mut profile_table = false;
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.starts_with('[') && line.ends_with(']') {
            let header = split_dotted_key(line[1..line.len() - 1].trim());
            profile_table = header.len() == 1 && header[0] == "profile";
            table_profile = if header.first().map(String::as_str) == Some("profile") && header.len() == 2 {
                Some(header[1].clone())
            } else {
                None
            };
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key_parts = split_dotted_key(key.trim());
        let mut assignments: Vec<(String, String, String)> = Vec::new();
        if let Some(fields) = inline_table_fields(value) {
            let profile_name = if profile_table {
                key_parts.first().cloned()
            } else if key_parts.first().map(String::as_str) == Some("profile") && key_parts.len() == 2 {
                Some(key_parts[1].clone())
            } else {
                None
            };
            let Some(profile_name) = profile_name else {
                continue;
            };
            for (field, field_value) in fields {
                assignments.push((profile_name.clone(), field, field_value));
            }
        } else if key_parts.first().map(String::as_str) == Some("profile") && key_parts.len() >= 3 {
            assignments.push((key_parts[1].clone(), key_parts[2..].join("."), value.trim().to_string()));
        } else if profile_table && key_parts.len() >= 2 {
            assignments.push((key_parts[0].clone(), key_parts[1..].join("."), value.trim().to_string()));
        } else if key_parts.len() == 1
            && let Some(profile) = table_profile.clone()
        {
            assignments.push((profile, key_parts[0].clone(), value.trim().to_string()));
        }
        for (profile_name, field, value) in assignments {
            let entry = profiles.entry(profile_name).or_default();
            match field.as_str() {
                "inherits" => entry.0 = Some(toml_string_value(&value)),
                "debug-assertions" => {
                    entry.1 = match toml_string_value(&value).as_str() {
                        "true" => Some(true),
                        "false" => Some(false),
                        _ => entry.1,
                    };
                }
                _ => {}
            }
        }
    }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

type PackageProfileTable = HashMap<(String, String), Option<bool>>;

fn apply_package_profile_text(text: &str, overrides: &mut PackageProfileTable) {
    let mut table: Option<(String, String)> = None;
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.starts_with('[') && line.ends_with(']') {
            let header = split_dotted_key(line[1..line.len() - 1].trim());
            table = if header.first().map(String::as_str) == Some("profile")
                && header.len() >= 4
                && header.get(2).map(String::as_str) == Some("package")
            {
                Some((header[1].clone(), header[3].clone()))
            } else {
                None
            };
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key_parts = split_dotted_key(key.trim());
        let mut assignments: Vec<(String, String, String)> = Vec::new();
        if let Some((profile, package)) = &table {
            if key_parts.len() == 1 {
                assignments.push((profile.clone(), package.clone(), key_parts[0].clone()));
            }
        } else if key_parts.first().map(String::as_str) == Some("profile")
            && key_parts.len() >= 5
            && key_parts.get(2).map(String::as_str) == Some("package")
        {
            assignments.push((key_parts[1].clone(), key_parts[3].clone(), key_parts[4..].join(".")));
        }
        for (profile, package, field) in assignments {
            if field != "debug-assertions" {
                continue;
            }
            let parsed = match toml_string_value(value).as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => continue,
            };
            overrides.insert((profile, package), parsed);
        }
    }
}

pub(super) fn profile_debug_assertions_for_package(root: &Path, requested: &str, package_name: &str) -> Option<bool> {
    let mut profiles = ProfileTable::new();
    let mut packages = PackageProfileTable::new();
    if let Ok(text) = fs::read_to_string(root.join("Cargo.toml")) {
        apply_profile_text(&text, &mut profiles);
        apply_package_profile_text(&text, &mut packages);
    }
    for config in [root.join(".cargo/config.toml"), root.join(".cargo/config")] {
        if let Ok(text) = fs::read_to_string(config) {
            let mut overrides = ProfileTable::new();
            let mut package_overrides = PackageProfileTable::new();
            apply_profile_text(&text, &mut overrides);
            apply_package_profile_text(&text, &mut package_overrides);
            for (name, (inherits, debug_assertions)) in overrides {
                let entry = profiles.entry(name).or_default();
                if inherits.is_some() {
                    entry.0 = inherits;
                }
                if debug_assertions.is_some() {
                    entry.1 = debug_assertions;
                }
            }
            packages.extend(package_overrides);
        }
    }
    let mut current = requested.to_string();
    let mut seen = HashSet::new();
    while seen.insert(current.clone()) {
        if let Some(value) = packages
            .get(&(current.clone(), package_name.to_string()))
            .and_then(|value| *value)
        {
            return Some(value);
        }
        let env_inherits =
            std::env::var(format!("CARGO_PROFILE_{}_INHERITS", current.to_ascii_uppercase().replace('-', "_"))).ok();
        let Some(parent) = env_inherits.or_else(|| profiles.get(&current).and_then(|(inherits, _)| inherits.clone())) else {
            break;
        };
        current = parent;
    }
    None
}

pub(super) fn profile_debug_assertions_for(root: &Path, requested: &str) -> bool {
    let mut profiles = ProfileTable::new();
    if let Ok(text) = fs::read_to_string(root.join("Cargo.toml")) {
        apply_profile_text(&text, &mut profiles);
    }
    for config in [root.join(".cargo/config.toml"), root.join(".cargo/config")] {
        if let Ok(text) = fs::read_to_string(config) {
            let mut overrides = ProfileTable::new();
            apply_profile_text(&text, &mut overrides);
            for (name, (inherits, debug_assertions)) in overrides {
                let entry = profiles.entry(name).or_default();
                if inherits.is_some() {
                    entry.0 = inherits;
                }
                if debug_assertions.is_some() {
                    entry.1 = debug_assertions;
                }
            }
        }
    }
    let mut current = requested.to_string();
    let mut seen = HashSet::new();
    let mut explicit = None;
    let mut root_profile = requested.to_string();
    while seen.insert(current.clone()) {
        let env_prefix = format!("CARGO_PROFILE_{}_", current.to_ascii_uppercase().replace('-', "_"));
        if let Ok(value) = std::env::var(format!("{env_prefix}DEBUG_ASSERTIONS"))
            && let Some(parsed) = parse_bool(&value)
        {
            explicit = Some(parsed);
        }
        let env_inherits = std::env::var(format!("{env_prefix}INHERITS")).ok();
        let profile_entry = profiles.get(&current).cloned();
        if explicit.is_none()
            && let Some((_, debug_assertions)) = &profile_entry
        {
            explicit = *debug_assertions;
        }
        let Some(parent) = env_inherits
            .or_else(|| profile_entry.and_then(|(inherits, _)| inherits))
            .or_else(|| match current.as_str() {
                "test" => Some("dev".to_string()),
                "bench" => Some("release".to_string()),
                _ => None,
            })
        else {
            break;
        };
        current = parent;
        root_profile = current.clone();
    }
    if let Some(explicit) = explicit {
        return explicit;
    }
    !matches!(root_profile.as_str(), "release" | "bench")
}

pub(super) fn profile_debug_assertions(root: &Path, deps_dir: &Path) -> bool {
    let dir_profile = deps_dir
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .unwrap_or("debug");
    let requested = if dir_profile == "debug" { "dev" } else { dir_profile };
    profile_debug_assertions_for(root, requested)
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
        let crate_key = package_crates
            .get(package_name)
            .map(|crate_rel| (*crate_rel).to_string())
            .unwrap_or_else(|| package_name.replace('-', "_"));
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
            let entry = cfgs.entry(crate_key).or_insert_with(|| (HashSet::new(), HashSet::new()));
            entry.0.extend(flags);
            entry.1.extend(values);
        }
    }
    cfgs
}
