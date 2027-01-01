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

//! Cargo-provided compile-time environment and target facts for probes.
//!
//! Responsible for: deriving the `CARGO_PKG_*`, `CARGO_CRATE_NAME`, `CARGO_BIN_NAME`,
//! `CARGO_MANIFEST_PATH`, `CARGO_CFG_*`, and `CARGO_FEATURE_*` variables Cargo exports to rustc
//! from package metadata and the host target cfg, caching the host target triple and `rustc
//! --print cfg` output, and sanitizing unmodeled Cargo environment knobs before spawning helper
//! processes. NOT responsible for: build-script `cargo:rustc-env` facts (owned by `build_facts.rs`)
//! or rustflags precedence. Upstream: package metadata and `rustc --print cfg`. Downstream:
//! `probe.rs` and `package_scan.rs`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use super::package_scan::package_extras;

const SANITIZED_PREFIXES: [&str; 4] = ["CARGO_BUILD_", "CARGO_TARGET_", "CARGO_UNSTABLE_", "CARGO_ENCODED_"];

const SANITIZED_EXACT: [&str; 5] = [
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_INCREMENTAL",
    "CARGO_BUILD_RUSTC",
];

const MODELED_EXACT: [&str; 4] = [
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
];

fn modeled_cargo_env(key: &str) -> bool {
    MODELED_EXACT.contains(&key)
        || key.starts_with("CARGO_PROFILE_")
        || (key.starts_with("CARGO_TARGET_") && key.ends_with("_RUSTFLAGS"))
}

/// Remove ambient Cargo knobs that change compilation but are not modeled by the guard. Keeps
/// the modeled profile/target/rustflags environment (`CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET`,
/// `CARGO_BUILD_RUSTFLAGS`, `CARGO_TARGET_<TRIPLE>_RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`,
/// `CARGO_PROFILE_*`), plus `CARGO_HOME`, `RUSTUP_TOOLCHAIN`, and `CARGO`; every other build,
/// target, wrapper, unstable, or encoded knob is removed before spawning Cargo or rustc.
pub(super) fn sanitize_cargo_env(command: &mut Command) {
    for (key, _) in std::env::vars_os() {
        let Some(key) = key.to_str() else {
            continue;
        };
        if modeled_cargo_env(key) {
            continue;
        }
        if SANITIZED_EXACT.contains(&key) || SANITIZED_PREFIXES.iter().any(|prefix| key.starts_with(prefix)) {
            command.env_remove(key);
        }
    }
}

/// Apply the repository-pinned toolchain when the caller did not pin one.
pub(super) fn pin_rust_toolchain(command: &mut Command, root: &Path) {
    if std::env::var_os("RUSTUP_TOOLCHAIN").is_none()
        && let Some(toolchain) = super::cargo_oracle::pinned_toolchain(root)
    {
        command.env("RUSTUP_TOOLCHAIN", toolchain);
    }
}

struct TargetFactCache {
    triples: Mutex<BTreeMap<PathBuf, String>>,
    cfgs: Mutex<BTreeMap<PathBuf, Vec<String>>>,
}

fn target_cache() -> &'static TargetFactCache {
    static CACHE: OnceLock<TargetFactCache> = OnceLock::new();
    CACHE.get_or_init(|| TargetFactCache {
        triples: Mutex::new(BTreeMap::new()),
        cfgs: Mutex::new(BTreeMap::new()),
    })
}

fn cache_key(root: &Path) -> PathBuf {
    fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
}

fn rustc_command(root: &Path) -> Command {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let mut command = Command::new(rustc);
    pin_rust_toolchain(&mut command, root);
    command
}

pub(super) fn host_target_triple(root: &Path) -> String {
    let key = cache_key(root);
    if let Ok(entries) = target_cache().triples.lock()
        && let Some(triple) = entries.get(&key)
    {
        return triple.clone();
    }
    let triple = rustc_command(root)
        .arg("-vV")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .find_map(|line| line.strip_prefix("host: ").map(|host| host.trim().to_string()))
        })
        .unwrap_or_default();
    if let Ok(mut entries) = target_cache().triples.lock() {
        entries.insert(key, triple.clone());
    }
    triple
}

pub(super) fn host_cfg_lines(root: &Path) -> Vec<String> {
    let key = cache_key(root);
    if let Ok(entries) = target_cache().cfgs.lock()
        && let Some(lines) = entries.get(&key)
    {
        return lines.clone();
    }
    let lines = rustc_command(root)
        .args(["--print", "cfg"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(|line| line.trim().to_string())
                .filter(|line| !line.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if let Ok(mut entries) = target_cache().cfgs.lock() {
        entries.insert(key, lines.clone());
    }
    lines
}

fn env_key_suffix(name: &str) -> String {
    name.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Cargo's `CARGO_CFG_*` variables for the host target cfg.
pub(super) fn cargo_cfg_env_vars(root: &Path) -> Vec<(String, String)> {
    let mut flags: BTreeMap<String, String> = BTreeMap::new();
    let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in host_cfg_lines(root) {
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim();
            let value = value
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .unwrap_or(value);
            values.entry(env_key_suffix(key.trim())).or_default().push(value.to_string());
        } else {
            flags.insert(env_key_suffix(&line), "1".to_string());
        }
    }
    let mut result: Vec<(String, String)> = flags
        .into_iter()
        .map(|(key, value)| (format!("CARGO_CFG_{key}"), value))
        .collect();
    for (key, entries) in values {
        result.push((format!("CARGO_CFG_{key}"), entries.join(",")));
    }
    result
}

fn version_parts(version: &str) -> (String, String, String, String) {
    let (without_build, _) = match version.split_once('+') {
        Some((head, build)) => (head, build),
        None => (version, ""),
    };
    let (core, pre) = match without_build.split_once('-') {
        Some((core, pre)) => (core, pre),
        None => (without_build, ""),
    };
    let mut parts = core.split('.');
    (
        parts.next().unwrap_or("0").to_string(),
        parts.next().unwrap_or("0").to_string(),
        parts.next().unwrap_or("0").to_string(),
        pre.to_string(),
    )
}

/// Environment variables Cargo sets for compiling a package target.
pub(super) fn package_env_vars(
    root: &Path,
    crate_rel: &str,
    package_name: &str,
    package_version: &str,
    source_rel: &str,
    mirror: &Path,
    features: &[String],
) -> Vec<(String, String)> {
    let extras = package_extras(root, crate_rel);
    let (major, minor, patch, pre) = version_parts(package_version);
    let target_name = extras
        .targets
        .iter()
        .find(|target| target.src_rel == source_rel)
        .map(|target| target.name.clone())
        .unwrap_or_else(|| package_name.to_string());
    let target_kinds = extras
        .targets
        .iter()
        .find(|target| target.src_rel == source_rel)
        .map(|target| target.kinds.clone())
        .unwrap_or_default();
    let crate_name = target_name.replace('-', "_");
    let manifest_dir = mirror.join(crate_rel);
    let mut vars = vec![
        ("CARGO_MANIFEST_DIR".to_string(), manifest_dir.to_string_lossy().into_owned()),
        (
            "CARGO_MANIFEST_PATH".to_string(),
            manifest_dir.join("Cargo.toml").to_string_lossy().into_owned(),
        ),
        ("CARGO_PKG_NAME".to_string(), package_name.to_string()),
        ("CARGO_PKG_VERSION".to_string(), package_version.to_string()),
        ("CARGO_PKG_VERSION_MAJOR".to_string(), major),
        ("CARGO_PKG_VERSION_MINOR".to_string(), minor),
        ("CARGO_PKG_VERSION_PATCH".to_string(), patch),
        ("CARGO_PKG_VERSION_PRE".to_string(), pre),
        ("CARGO_PKG_AUTHORS".to_string(), extras.authors.clone()),
        ("CARGO_PKG_DESCRIPTION".to_string(), extras.description.clone()),
        ("CARGO_PKG_HOMEPAGE".to_string(), extras.homepage.clone()),
        ("CARGO_PKG_REPOSITORY".to_string(), extras.repository.clone()),
        ("CARGO_PKG_LICENSE".to_string(), extras.license.clone()),
        ("CARGO_PKG_LICENSE_FILE".to_string(), extras.license_file.clone()),
        ("CARGO_PKG_RUST_VERSION".to_string(), extras.rust_version.clone()),
        ("CARGO_CRATE_NAME".to_string(), crate_name),
    ];
    if target_kinds.iter().any(|kind| kind == "bin") {
        vars.push(("CARGO_BIN_NAME".to_string(), target_name));
    }
    vars.extend(cargo_cfg_env_vars(root));
    for feature in features {
        if feature.contains(':') || feature.contains('/') {
            continue;
        }
        vars.push((format!("CARGO_FEATURE_{}", env_key_suffix(feature)), "1".to_string()));
    }
    vars
}

#[cfg(test)]
mod tests {
    use super::modeled_cargo_env;

    #[test]
    fn modeled_cargo_env_keeps_profile_target_and_rustflags_knobs() {
        for key in [
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_TARGET",
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_PROFILE_DEV_OPT_LEVEL",
            "CARGO_PROFILE_DEV_BUILD_OVERRIDE_DEBUG_ASSERTIONS",
            "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS",
        ] {
            assert!(modeled_cargo_env(key), "{key} should be modeled");
        }
        for key in [
            "CARGO_BUILD_RUSTC",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER",
            "CARGO_UNSTABLE_BUILD_STD",
            "CARGO_ENCODED_RUSTDOCFLAGS",
            "RUSTC_WRAPPER",
        ] {
            assert!(!modeled_cargo_env(key), "{key} should be sanitized");
        }
    }
}
