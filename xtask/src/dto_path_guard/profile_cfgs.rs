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
use std::path::{Path, PathBuf};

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
struct PackageOverride {
    debug_assertions: Option<bool>,
    opt_level: Option<String>,
}

#[derive(Default, Clone)]
pub(super) struct ProfileResolver {
    profiles: BTreeMap<String, ProfileEntry>,
    build_overrides: BTreeMap<String, BuildOverrideEntry>,
    package_overrides: BTreeMap<(String, String), PackageOverride>,
    env: BTreeMap<String, String>,
}

fn profile_env() -> BTreeMap<String, String> {
    std::env::vars()
        .filter(|(key, _)| key.starts_with("CARGO_PROFILE_"))
        .collect()
}

fn apply_profile_table(
    table: &super::toml_lite::TomlTable,
    profiles: &mut BTreeMap<String, ProfileEntry>,
    build_overrides: &mut BTreeMap<String, BuildOverrideEntry>,
    package_overrides: &mut BTreeMap<(String, String), PackageOverride>,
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
                let Some(package) = package_value.as_table() else {
                    continue;
                };
                let entry = package_overrides.entry((name.clone(), package_spec.clone())).or_default();
                if let Some(debug_assertions) = package.get_bool("debug-assertions") {
                    entry.debug_assertions = Some(debug_assertions);
                }
                if let Some(opt_level) = opt_level_value(package) {
                    entry.opt_level = Some(opt_level);
                }
            }
        }
    }
}

fn version_matches(selector: &str, version: &str) -> bool {
    let selector = selector.trim().trim_start_matches('=');
    if selector.is_empty() || selector == "*" {
        return true;
    }
    let without_build = version.split_once('+').map_or(version, |(head, _)| head);
    let core_version = without_build.split_once('-').map_or(without_build, |(head, _)| head);
    let version_parts: Vec<&str> = core_version.split('.').collect();
    let selector_parts: Vec<&str> = selector.split('.').collect();
    if selector_parts.len() > version_parts.len() {
        return false;
    }
    selector_parts
        .iter()
        .zip(version_parts.iter())
        .all(|(selector, actual)| *selector == "*" || selector == actual)
}

/// Cargo package-override spec matching: exact package name (hyphens and underscores are not
/// interchangeable), `name@version`, `name:version` with partial-version prefix matching, and `*`
/// for non-workspace packages only.
fn package_spec_matches(spec: &str, package_name: &str, package_version: &str, workspace_member: bool) -> bool {
    if spec == "*" {
        return !workspace_member;
    }
    if spec == package_name {
        return true;
    }
    let parsed = spec
        .strip_prefix(package_name)
        .and_then(|rest| rest.strip_prefix('@').or_else(|| rest.strip_prefix(':')))
        .filter(|version| !version.is_empty() && spec.len() > package_name.len());
    parsed.is_some_and(|selector| version_matches(selector, package_version))
}

impl ProfileResolver {
    pub(super) fn load(root: &Path) -> Self {
        Self::load_with_env(root, profile_env())
    }

    pub(super) fn load_with_env(root: &Path, env: BTreeMap<String, String>) -> Self {
        Self::load_impl(root, env)
    }

    fn load_impl(root: &Path, env: BTreeMap<String, String>) -> Self {
        let mut resolver = Self { env, ..Self::default() };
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

    fn env_value(&self, key: &str) -> Option<&str> {
        self.env.get(key).map(String::as_str).filter(|value| !value.is_empty())
    }

    fn profile_env_key(current: &str, suffix: &str) -> String {
        format!("CARGO_PROFILE_{}_{suffix}", current.to_ascii_uppercase().replace('-', "_"))
    }

    fn parent_of(&self, current: &str) -> Option<String> {
        let env_key = Self::profile_env_key(current, "INHERITS");
        if let Some(value) = self.env_value(&env_key) {
            return Some(value.to_string());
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

    fn package_override(
        &self,
        profile: &str,
        package_name: &str,
        package_version: &str,
        workspace_member: bool,
    ) -> Option<&PackageOverride> {
        let mut best: Option<&PackageOverride> = None;
        for ((candidate_profile, spec), value) in &self.package_overrides {
            if candidate_profile == profile && package_spec_matches(spec, package_name, package_version, workspace_member) {
                best = Some(value);
            }
        }
        best
    }

    pub(super) fn debug_assertions(&self, requested: &str) -> bool {
        let mut current = requested.to_string();
        let mut seen = HashSet::new();
        let mut explicit = None;
        let mut root_profile = requested.to_string();
        while seen.insert(current.clone()) {
            if explicit.is_none()
                && let Some(value) = self.env_value(&Self::profile_env_key(&current, "DEBUG_ASSERTIONS"))
                && let Some(parsed) = parse_bool(value)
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

    #[cfg(test)]
    pub(super) fn package_debug_assertions(&self, requested: &str, package_name: &str, workspace_member: bool) -> Option<bool> {
        self.package_debug_assertions_with_version(requested, package_name, "", workspace_member)
    }

    pub(super) fn package_debug_assertions_with_version(
        &self,
        requested: &str,
        package_name: &str,
        package_version: &str,
        workspace_member: bool,
    ) -> Option<bool> {
        let mut current = requested.to_string();
        let mut seen = HashSet::new();
        while seen.insert(current.clone()) {
            if let Some(value) = self.package_override(&current, package_name, package_version, workspace_member)
                && let Some(debug_assertions) = value.debug_assertions
            {
                return Some(debug_assertions);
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
                && let Some(value) = self.env_value(&Self::profile_env_key(&current, "BUILD_OVERRIDE_DEBUG_ASSERTIONS"))
                && let Some(parsed) = parse_bool(value)
            {
                explicit = Some(parsed);
            }
            if explicit.is_none()
                && let Some(debug_assertions) = self.build_overrides.get(&current).and_then(|entry| entry.debug_assertions)
            {
                explicit = Some(debug_assertions);
            }
            if explicit.is_none()
                && let Some(value) = self.env_value(&Self::profile_env_key(&current, "DEBUG_ASSERTIONS"))
                && let Some(parsed) = parse_bool(value)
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

    fn opt_level(&self, requested: &str) -> String {
        let mut current = requested.to_string();
        let mut seen = HashSet::new();
        let mut root_profile = requested.to_string();
        while seen.insert(current.clone()) {
            if let Some(value) = self.env_value(&Self::profile_env_key(&current, "OPT_LEVEL"))
                && let Some(opt_level) = normalize_opt_level(value)
            {
                return opt_level;
            }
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
        let mut root_profile = requested.to_string();
        while seen.insert(current.clone()) {
            if let Some(value) = self.env_value(&Self::profile_env_key(&current, "BUILD_OVERRIDE_OPT_LEVEL"))
                && let Some(opt_level) = normalize_opt_level(value)
            {
                return opt_level;
            }
            if let Some(opt_level) = self.build_overrides.get(&current).and_then(|entry| entry.opt_level.clone()) {
                return opt_level;
            }
            if let Some(value) = self.env_value(&Self::profile_env_key(&current, "OPT_LEVEL"))
                && let Some(opt_level) = normalize_opt_level(value)
            {
                return opt_level;
            }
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

    fn package_opt_level(
        &self,
        requested: &str,
        package_name: &str,
        package_version: &str,
        workspace_member: bool,
    ) -> Option<String> {
        let mut current = requested.to_string();
        let mut seen = HashSet::new();
        while seen.insert(current.clone()) {
            if let Some(value) = self.package_override(&current, package_name, package_version, workspace_member)
                && let Some(opt_level) = value.opt_level.clone()
            {
                return Some(opt_level);
            }
            let Some(parent) = self.parent_of(&current) else {
                break;
            };
            current = parent;
        }
        None
    }

    pub(super) fn effective_opt_level(&self, requested: &str, build_unit: bool) -> String {
        if build_unit {
            self.build_override_opt_level(requested)
        } else {
            self.opt_level(requested)
        }
    }

    pub(super) fn effective_opt_level_for_unit(
        &self,
        requested: &str,
        package_name: &str,
        package_version: &str,
        workspace_member: bool,
        build_unit: bool,
    ) -> String {
        self.package_opt_level(requested, package_name, package_version, workspace_member)
            .unwrap_or_else(|| self.effective_opt_level(requested, build_unit))
    }

    #[cfg(test)]
    pub(super) fn effective_debug_assertions(&self, requested: &str, package_name: &str, workspace_member: bool) -> bool {
        self.effective_debug_assertions_for_unit(requested, package_name, workspace_member, false)
    }

    #[cfg(test)]
    pub(super) fn effective_debug_assertions_for_unit(
        &self,
        requested: &str,
        package_name: &str,
        workspace_member: bool,
        build_unit: bool,
    ) -> bool {
        self.effective_debug_assertions_for_unit_with_version(requested, package_name, "", workspace_member, build_unit)
    }

    pub(super) fn effective_debug_assertions_for_unit_with_version(
        &self,
        requested: &str,
        package_name: &str,
        package_version: &str,
        workspace_member: bool,
        build_unit: bool,
    ) -> bool {
        self.package_debug_assertions_with_version(requested, package_name, package_version, workspace_member)
            .unwrap_or_else(|| {
                if build_unit {
                    self.build_override_debug_assertions(requested)
                } else {
                    self.debug_assertions(requested)
                }
            })
    }
}

fn normalize_opt_level(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    Some(value.to_string())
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

#[derive(Clone, Debug, Default)]
pub(super) struct BuildScriptOutputFacts {
    pub(super) cfgs: Vec<CfgWorld>,
    pub(super) envs: BTreeMap<String, String>,
    pub(super) out_dirs: Vec<PathBuf>,
}

fn manifest_build_script(root: &Path, crate_rel: &str) -> Option<(String, bool)> {
    let text = fs::read_to_string(root.join(crate_rel).join("Cargo.toml")).ok()?;
    let table = super::toml_lite::parse(&text).ok()?;
    let package = table.get_table("package")?;
    let name = package.get_str("name")?.to_string();
    let has_build_script = match package.get("build") {
        Some(TomlValue::Bool(false)) => false,
        Some(TomlValue::String(path)) => root.join(crate_rel).join(path).is_file(),
        _ => root.join(crate_rel).join("build.rs").is_file(),
    };
    Some((name, has_build_script))
}

fn package_has_real_build_script(root: &Path, crate_rel: &str, package_name: &str, packages: &[PackageInfo]) -> bool {
    if let Some(package) = packages
        .iter()
        .find(|package| package.crate_rel == crate_rel || package.name == package_name)
        && !package.targets.is_empty()
    {
        return package
            .targets
            .iter()
            .any(|target| target.kinds.iter().any(|kind| kind == "custom-build") && root.join(&target.src_rel).is_file());
    }
    manifest_build_script(root, crate_rel).is_some_and(|(_, has_build_script)| has_build_script)
}

/// Authenticates a Cargo build-script output directory: the package must really have a build
/// script, and Cargo must have recorded a `run-build-script-*` fingerprint for this exact hash.
fn build_script_dir_authenticated(profile_root: &Path, dir_name: &str) -> bool {
    let fingerprint = profile_root.join(".fingerprint").join(dir_name);
    let Ok(entries) = fs::read_dir(&fingerprint) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("run-build-script-") && name.ends_with(".json"))
    })
}

fn parse_build_script_output(output: &str, facts: &mut BuildScriptOutputFacts) {
    let mut flags = HashSet::new();
    let mut values = HashSet::new();
    for line in output.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(argument) = line
            .strip_prefix("cargo:rustc-cfg=")
            .or_else(|| line.strip_prefix("cargo::rustc-cfg="))
        {
            parse_cfg_argument(argument.trim(), &mut flags, &mut values);
        } else if let Some(rest) = line
            .strip_prefix("cargo:rustc-env=")
            .or_else(|| line.strip_prefix("cargo::rustc-env="))
            && let Some((key, value)) = rest.split_once('=')
        {
            let key = key.trim();
            if !key.is_empty() && key.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_') && !facts.envs.contains_key(key) {
                facts.envs.insert(key.to_string(), value.to_string());
            }
        }
    }
    if !facts
        .cfgs
        .iter()
        .any(|(existing_flags, existing_values)| *existing_flags == flags && *existing_values == values)
    {
        facts.cfgs.push((flags, values));
    }
}

pub(super) fn authenticated_build_script_facts(
    profile_root: &Path,
    root: &Path,
    packages: &[PackageInfo],
) -> HashMap<String, BuildScriptOutputFacts> {
    let package_crates = super::depinfo_facts::package_crate_map(root, packages);
    let mut facts: HashMap<String, BuildScriptOutputFacts> = HashMap::new();
    let build_dir = profile_root.join("build");
    let Ok(entries) = fs::read_dir(&build_dir) else {
        return facts;
    };
    for entry in entries.flatten() {
        if !entry.path().is_dir() {
            continue;
        }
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
        if !package_has_real_build_script(root, crate_rel, package_name, packages)
            || !build_script_dir_authenticated(profile_root, &dir_name)
        {
            continue;
        }
        let Ok(output) = fs::read_to_string(entry.path().join("output")) else {
            continue;
        };
        let facts_entry = facts.entry(crate_rel.clone()).or_default();
        parse_build_script_output(&output, facts_entry);
        let out_dir = entry.path().join("out");
        if out_dir.is_dir() {
            let canonical = fs::canonicalize(&out_dir).unwrap_or(out_dir);
            if !facts_entry.out_dirs.contains(&canonical) {
                facts_entry.out_dirs.push(canonical);
            }
        }
    }
    facts
}

pub(super) fn build_script_cfgs(root: &Path, deps_dir: &Path, packages: &[PackageInfo]) -> HashMap<String, Vec<CfgWorld>> {
    let Some(profile_root) = deps_dir.parent() else {
        return HashMap::new();
    };
    authenticated_build_script_facts(profile_root, root, packages)
        .into_iter()
        .map(|(crate_rel, facts)| (crate_rel, facts.cfgs))
        .collect()
}
