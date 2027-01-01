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
//! Responsible for: parsing Cargo manifest/config profiles with `toml_lite`, resolving effective
//! `debug_assertions` through implicit and explicit profile inheritance plus package overrides, and
//! reading `cargo:rustc-cfg` worlds from Cargo build-script outputs. NOT responsible for:
//! fingerprint features, rustflags, token scanning, or dep-info parsing. Upstream: root
//! `Cargo.toml`, `.cargo/config.toml`, Cargo build directories, and package metadata. Downstream:
//! `build_depinfo.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

use super::package_scan::PackageInfo;
use super::token_util::parse_cfg_argument;
use super::toml_lite::{TomlTable, TomlValue};

pub(super) type CfgWorld = (HashSet<String>, HashSet<String>);

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_profile_toml(text: &str) -> Option<TomlTable> {
    super::toml_lite::parse(text).ok()
}

fn opt_level_value(table: &TomlTable) -> Option<String> {
    match table.get("opt-level") {
        Some(TomlValue::String(value)) => Some(value.clone()),
        Some(TomlValue::Other(value)) if !value.is_empty() && value.chars().all(|ch| ch.is_ascii_digit()) => Some(value.clone()),
        _ => None,
    }
}

#[derive(Default, Clone)]
struct ProfileEntry {
    inherits: Option<String>,
    debug_assertions: Option<bool>,
    opt_level: Option<String>,
}

#[derive(Default, Clone)]
struct BuildOverrideEntry {
    debug_assertions: Option<bool>,
    opt_level: Option<String>,
}

#[derive(Default, Clone)]
pub(super) struct ProfileResolver {
    profiles: BTreeMap<String, ProfileEntry>,
    build_overrides: BTreeMap<String, BuildOverrideEntry>,
    package_overrides: BTreeMap<(String, String), bool>,
}

fn apply_profile_table(
    table: &super::toml_lite::TomlTable,
    profiles: &mut BTreeMap<String, ProfileEntry>,
    build_overrides: &mut BTreeMap<String, BuildOverrideEntry>,
    package_overrides: &mut BTreeMap<(String, String), bool>,
) {
    let Some(profile_table) = table.get_table("profile") else {
        return;
    };
    for (name, value) in profile_table.entries() {
        let Some(profile) = value.as_table() else {
            continue;
        };
        let entry = profiles.entry(name.clone()).or_default();
        if let Some(inherits) = profile.get_str("inherits") {
            entry.inherits = Some(inherits.to_string());
        }
        if let Some(debug_assertions) = profile.get_bool("debug-assertions") {
            entry.debug_assertions = Some(debug_assertions);
        }
        if let Some(opt_level) = opt_level_value(profile) {
            entry.opt_level = Some(opt_level);
        }
        if let Some(build_override) = profile.get_table("build-override") {
            let override_entry = build_overrides.entry(name.clone()).or_default();
            if let Some(debug_assertions) = build_override.get_bool("debug-assertions") {
                override_entry.debug_assertions = Some(debug_assertions);
            }
            if let Some(opt_level) = opt_level_value(build_override) {
                override_entry.opt_level = Some(opt_level);
            }
        }
        if let Some(package_table) = profile.get_table("package") {
            for (package_spec, package_value) in package_table.entries() {
                if let Some(debug_assertions) = package_value
                    .as_table()
                    .and_then(|package| package.get_bool("debug-assertions"))
                {
                    package_overrides.insert((name.clone(), package_spec.clone()), debug_assertions);
                }
            }
        }
    }
}

impl ProfileResolver {
    pub(super) fn load(root: &Path) -> Self {
        let mut resolver = Self::default();
        if let Ok(text) = fs::read_to_string(root.join("Cargo.toml"))
            && let Some(table) = parse_profile_toml(&text)
        {
            apply_profile_table(
                &table,
                &mut resolver.profiles,
                &mut resolver.build_overrides,
                &mut resolver.package_overrides,
            );
        }
        for config in [root.join(".cargo/config.toml"), root.join(".cargo/config")] {
            if let Ok(text) = fs::read_to_string(config)
                && let Some(table) = parse_profile_toml(&text)
            {
                apply_profile_table(
                    &table,
                    &mut resolver.profiles,
                    &mut resolver.build_overrides,
                    &mut resolver.package_overrides,
                );
            }
        }
        resolver
    }

    fn parent_of(&self, current: &str) -> Option<String> {
        let env_key = format!("CARGO_PROFILE_{}_INHERITS", current.to_ascii_uppercase().replace('-', "_"));
        if let Ok(value) = std::env::var(env_key)
            && !value.is_empty()
        {
            return Some(value);
        }
        if let Some(inherits) = self.profiles.get(current).and_then(|entry| entry.inherits.clone()) {
            return Some(inherits);
        }
        match current {
            "test" => Some("dev".to_string()),
            "bench" => Some("release".to_string()),
            _ => None,
        }
    }

    fn package_override(&self, profile: &str, package_name: &str, workspace_member: bool) -> Option<bool> {
        if let Some(value) = self.package_overrides.get(&(profile.to_string(), package_name.to_string())) {
            return Some(*value);
        }
        let normalized = package_name.replace('-', "_");
        for ((candidate_profile, spec), value) in &self.package_overrides {
            if candidate_profile == profile && spec != "*" && spec.replace('-', "_") == normalized {
                return Some(*value);
            }
        }
        if !workspace_member && let Some(value) = self.package_overrides.get(&(profile.to_string(), "*".to_string())) {
            return Some(*value);
        }
        None
    }

    pub(super) fn debug_assertions(&self, requested: &str) -> bool {
        let mut current = requested.to_string();
        let mut seen = HashSet::new();
        let mut explicit = None;
        let mut root_profile = requested.to_string();
        while seen.insert(current.clone()) {
            let env_prefix = format!("CARGO_PROFILE_{}_", current.to_ascii_uppercase().replace('-', "_"));
            if explicit.is_none()
                && let Ok(value) = std::env::var(format!("{env_prefix}DEBUG_ASSERTIONS"))
                && let Some(parsed) = parse_bool(&value)
            {
                explicit = Some(parsed);
            }
            if explicit.is_none()
                && let Some(debug_assertions) = self.profiles.get(&current).and_then(|entry| entry.debug_assertions)
            {
                explicit = Some(debug_assertions);
            }
            let Some(parent) = self.parent_of(&current) else {
                break;
            };
            current = parent;
            root_profile = current.clone();
        }
        explicit.unwrap_or(!matches!(root_profile.as_str(), "release" | "bench"))
    }

    pub(super) fn package_debug_assertions(&self, requested: &str, package_name: &str, workspace_member: bool) -> Option<bool> {
        let mut current = requested.to_string();
        let mut seen = HashSet::new();
        while seen.insert(current.clone()) {
            if let Some(value) = self.package_override(&current, package_name, workspace_member) {
                return Some(value);
            }
            let Some(parent) = self.parent_of(&current) else {
                break;
            };
            current = parent;
        }
        None
    }

    pub(super) fn build_override_debug_assertions(&self, requested: &str) -> bool {
        let mut current = requested.to_string();
        let mut seen = HashSet::new();
        let mut explicit = None;
        let mut root_profile = requested.to_string();
        while seen.insert(current.clone()) {
            if explicit.is_none()
                && let Some(debug_assertions) = self.build_overrides.get(&current).and_then(|entry| entry.debug_assertions)
            {
                explicit = Some(debug_assertions);
            }
            if explicit.is_none()
                && let Some(debug_assertions) = self.profiles.get(&current).and_then(|entry| entry.debug_assertions)
            {
                explicit = Some(debug_assertions);
            }
            let Some(parent) = self.parent_of(&current) else {
                break;
            };
            current = parent;
            root_profile = current.clone();
        }
        explicit.unwrap_or(!matches!(root_profile.as_str(), "release" | "bench"))
    }

    fn opt_level(&self, requested: &str) -> String {
        let mut current = requested.to_string();
        let mut seen = HashSet::new();
        let mut root_profile = requested.to_string();
        while seen.insert(current.clone()) {
            if let Some(opt_level) = self.profiles.get(&current).and_then(|entry| entry.opt_level.clone()) {
                return opt_level;
            }
            let Some(parent) = self.parent_of(&current) else {
                break;
            };
            current = parent;
            root_profile = current.clone();
        }
        if matches!(root_profile.as_str(), "release" | "bench") {
            "3".to_string()
        } else {
            "0".to_string()
        }
    }

    fn build_override_opt_level(&self, requested: &str) -> String {
        let mut current = requested.to_string();
        let mut seen = HashSet::new();
        while seen.insert(current.clone()) {
            if let Some(opt_level) = self.build_overrides.get(&current).and_then(|entry| entry.opt_level.clone()) {
                return opt_level;
            }
            let Some(parent) = self.parent_of(&current) else {
                break;
            };
            current = parent;
        }
        "0".to_string()
    }

    pub(super) fn effective_opt_level(&self, requested: &str, build_unit: bool) -> String {
        if build_unit {
            self.build_override_opt_level(requested)
        } else {
            self.opt_level(requested)
        }
    }

    #[cfg(test)]
    pub(super) fn effective_debug_assertions(&self, requested: &str, package_name: &str, workspace_member: bool) -> bool {
        self.effective_debug_assertions_for_unit(requested, package_name, workspace_member, false)
    }

    pub(super) fn effective_debug_assertions_for_unit(
        &self,
        requested: &str,
        package_name: &str,
        workspace_member: bool,
        build_unit: bool,
    ) -> bool {
        self.package_debug_assertions(requested, package_name, workspace_member)
            .unwrap_or_else(|| {
                if build_unit {
                    self.build_override_debug_assertions(requested)
                } else {
                    self.debug_assertions(requested)
                }
            })
    }
}

#[cfg(test)]
pub(super) fn profile_debug_assertions_for_package(root: &Path, requested: &str, package_name: &str) -> Option<bool> {
    ProfileResolver::load(root).package_debug_assertions(requested, package_name, true)
}

#[cfg(test)]
pub(super) fn profile_debug_assertions_for(root: &Path, requested: &str) -> bool {
    ProfileResolver::load(root).debug_assertions(requested)
}

#[cfg(test)]
pub(super) fn profile_debug_assertions(root: &Path, deps_dir: &Path) -> bool {
    let dir_profile = deps_dir
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .unwrap_or("debug");
    let requested = if dir_profile == "debug" { "dev" } else { dir_profile };
    profile_debug_assertions_for(root, requested)
}

pub(super) fn build_script_cfgs(root: &Path, deps_dir: &Path, packages: &[PackageInfo]) -> HashMap<String, Vec<CfgWorld>> {
    let package_crates = super::depinfo_facts::package_crate_map(root, packages);
    let mut cfgs: HashMap<String, Vec<CfgWorld>> = HashMap::new();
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
        let worlds = cfgs.entry(crate_rel.clone()).or_default();
        if !worlds
            .iter()
            .any(|(existing_flags, existing_values)| *existing_flags == flags && *existing_values == values)
        {
            worlds.push((flags, values));
        }
    }
    cfgs
}
