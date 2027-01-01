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

//! Cargo package metadata and tracked-file enumeration for the DTO path guard.
//!
//! Responsible for: reading `cargo metadata` targets with canonical package-boundary validation,
//! and enumerating tracked sources, generated sources, and symlinks from git. NOT responsible for:
//! rustc probes, cfg widening, path classification, or packaging audits. Upstream: `cargo metadata`
//! and git. Downstream: `dto_path_guard.rs`, `build_depinfo.rs`, and `packaging.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use serde_json::Value;

use super::paths::{dependency_allowed, path_to_slash};

const NON_AUDITED_MEMBERS: &[&str] = &["xtask", "xtask-launcher", "compat/sut"];

/// Per-consumer dependency edge captured from Cargo metadata (features, rename, optionality, target).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct DependencySpec {
    pub(super) root: String,
    pub(super) name: String,
    pub(super) features: Vec<String>,
    pub(super) uses_default_features: bool,
    pub(super) optional: bool,
    pub(super) target: Option<String>,
    pub(super) kind: Option<String>,
}

/// Package metadata beyond `PackageInfo`'s minimal boundary fields, cached per repository root.
#[derive(Clone, Debug, Default)]
pub(super) struct PackageExtras {
    pub(super) authors: String,
    pub(super) description: String,
    pub(super) homepage: String,
    pub(super) repository: String,
    pub(super) license: String,
    pub(super) license_file: String,
    pub(super) rust_version: String,
    pub(super) feature_map: BTreeMap<String, Vec<String>>,
    pub(super) dependencies: Vec<DependencySpec>,
    pub(super) targets: Vec<TargetExtras>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct TargetExtras {
    pub(super) src_rel: String,
    pub(super) name: String,
    pub(super) kinds: Vec<String>,
}

type ExtrasCache = Mutex<HashMap<(PathBuf, String), PackageExtras>>;

fn extras_cache() -> &'static ExtrasCache {
    static CACHE: OnceLock<ExtrasCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_root(root: &Path) -> PathBuf {
    fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
}

pub(super) fn package_extras(root: &Path, crate_rel: &str) -> PackageExtras {
    extras_cache()
        .lock()
        .ok()
        .and_then(|entries| entries.get(&(cache_root(root), crate_rel.to_string())).cloned())
        .unwrap_or_default()
}

/// Resolve the feature set Cargo enables in `dependency` for `spec` (default-features + features,
/// expanded through the dependency's own feature table).
pub(super) fn dependency_feature_set(dependency: &PackageInfo, extras: &PackageExtras, spec: &DependencySpec) -> Vec<String> {
    let mut initial = spec.features.clone();
    if spec.uses_default_features {
        initial.push("default".to_string());
    }
    let mut enabled: HashSet<String> = initial.iter().cloned().collect();
    loop {
        let mut changed = false;
        for name in enabled.clone() {
            if let Some(entries) = extras.feature_map.get(&name) {
                for entry in entries {
                    if !entry.contains(':')
                        && !entry.contains('/')
                        && extras.feature_map.contains_key(entry)
                        && enabled.insert(entry.clone())
                    {
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut resolved: Vec<String> = enabled
        .into_iter()
        .filter(|name| extras.feature_map.contains_key(name))
        .collect();
    for name in initial {
        if (name.contains('/') || name.contains(':')) && !resolved.contains(&name) {
            resolved.push(name);
        }
    }
    let _ = dependency;
    resolved.sort();
    resolved
}

#[derive(Clone)]
pub(super) struct PackageInfo {
    pub(super) crate_rel: String,
    pub(super) name: String,
    pub(super) version: String,
    pub(super) edition: String,
    pub(super) features: Vec<String>,
    pub(super) default_features: Vec<String>,
    pub(super) targets: Vec<TargetInfo>,
    pub(super) dependency_roots: Vec<(String, String)>,
}

#[derive(Clone)]
pub(super) struct TargetInfo {
    pub(super) src_rel: String,
    pub(super) crate_type: String,
    pub(super) test_target: bool,
    pub(super) example_target: bool,
    pub(super) name: String,
    pub(super) kinds: Vec<String>,
    pub(super) required_features: Vec<String>,
}

pub(super) struct TrackedFiles {
    pub(super) sources: Vec<String>,
    pub(super) excluded: Vec<String>,
    pub(super) generated_sources: Vec<String>,
    pub(super) extra_sources: Vec<String>,
    pub(super) support_sources: Vec<String>,
    pub(super) symlinks: Vec<String>,
}

fn resolve_cargo_features(feature_map: &serde_json::Map<String, Value>, initial: &[String]) -> Vec<String> {
    let mut enabled: HashSet<String> = initial.iter().cloned().collect();
    loop {
        let mut changed = false;
        for name in enabled.clone() {
            if let Some(entries) = feature_map.get(&name).and_then(Value::as_array) {
                for entry in entries.iter().filter_map(Value::as_str) {
                    if !entry.contains(':')
                        && !entry.contains('/')
                        && feature_map.contains_key(entry)
                        && enabled.insert(entry.to_string())
                    {
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut resolved: Vec<String> = enabled.into_iter().filter(|name| feature_map.contains_key(name)).collect();
    for name in initial {
        if (name.contains('/') || name.contains(':')) && !resolved.contains(name) {
            resolved.push(name.clone());
        }
    }
    resolved.sort();
    resolved
}

pub(super) fn load_packages(root: &Path) -> Result<Vec<PackageInfo>, String> {
    let root_canon = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    let mut command = Command::new("cargo");
    super::cargo_env::sanitize_cargo_env(&mut command);
    let output = command
        .current_dir(root)
        .args(["metadata", "--no-deps", "--format-version", "1", "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .output()
        .map_err(|error| format!("cannot run cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!("cargo metadata failed: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    let value: Value = serde_json::from_slice(&output.stdout).map_err(|error| format!("cannot parse cargo metadata: {error}"))?;
    let Some(packages) = value.get("packages").and_then(Value::as_array) else {
        return Err("cargo metadata reported no packages".to_string());
    };
    let mut result = Vec::new();
    let mut extras_by_crate: Vec<(String, PackageExtras)> = Vec::new();
    for package in packages {
        let Some(manifest) = package.get("manifest_path").and_then(Value::as_str) else {
            continue;
        };
        let manifest_path = Path::new(manifest);
        let Some(relative) = manifest_path
            .strip_prefix(root)
            .or_else(|_| manifest_path.strip_prefix(&root_canon))
            .ok()
            .and_then(path_to_slash)
        else {
            return Err(format!("{manifest}: workspace package manifest is outside the repository"));
        };
        let Some((crate_rel, _)) = relative.rsplit_once('/') else {
            return Err(format!("{relative}: workspace package is not in an audited crates/<name> directory"));
        };
        if !relative.starts_with("crates/") {
            if NON_AUDITED_MEMBERS.contains(&crate_rel) {
                continue;
            }
            return Err(format!(
                "{relative}: workspace package at {crate_rel} is outside the audited crates/ tree; move it under crates/ or extend the guard"
            ));
        }
        if crate_rel.split('/').count() != 2 || !crate_rel.starts_with("crates/") {
            return Err(format!(
                "{relative}: workspace package directory {crate_rel} is not a direct crates/<name> package"
            ));
        }
        let name = package.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        let version = package.get("version").and_then(Value::as_str).unwrap_or("0.0.0").to_string();
        let edition = package.get("edition").and_then(Value::as_str).unwrap_or("2024").to_string();
        let feature_map_json = package
            .get("features")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let mut features: Vec<String> = feature_map_json.keys().cloned().collect();
        features.sort();
        let default_features = resolve_cargo_features(&feature_map_json, &["default".to_string()]);
        let mut targets = Vec::new();
        if let Some(target_values) = package.get("targets").and_then(Value::as_array) {
            for target in target_values {
                let kinds: Vec<&str> = target
                    .get("kind")
                    .and_then(Value::as_array)
                    .map(|kinds| kinds.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let test_target = kinds.iter().any(|kind| matches!(*kind, "example" | "test" | "bench"));
                let example_target = kinds.contains(&"example");
                let Some(src_path) = target.get("src_path").and_then(Value::as_str) else {
                    continue;
                };
                let target_name = target.get("name").and_then(Value::as_str).unwrap_or("target");
                let src_lexical = Path::new(src_path);
                let Some(src_rel) = src_lexical
                    .strip_prefix(root)
                    .or_else(|_| src_lexical.strip_prefix(&root_canon))
                    .ok()
                    .and_then(path_to_slash)
                else {
                    return Err(format!(
                        "{relative}: package {name} target {target_name} source {src_path} is outside the repository"
                    ));
                };
                if !src_rel.starts_with(&format!("{crate_rel}/")) {
                    return Err(format!(
                        "{relative}: package {name} target {target_name} source {src_rel} is outside crate directory {crate_rel}"
                    ));
                }
                let actual = fs::canonicalize(root.join(&src_rel)).map_err(|error| {
                    format!("{relative}: package {name} target {target_name} source {src_rel} cannot be resolved: {error}")
                })?;
                let Some(actual_rel) = actual.strip_prefix(&root_canon).ok().and_then(path_to_slash) else {
                    return Err(format!(
                        "{relative}: package {name} target {target_name} source {src_rel} resolves outside the repository to {}",
                        actual.display()
                    ));
                };
                if !dependency_allowed(crate_rel, &src_rel, &actual_rel, test_target) {
                    return Err(format!(
                        "{relative}: package {name} target {target_name} source {src_rel} resolves to {actual_rel}, outside crate directory {crate_rel} and the allowed generated mounts"
                    ));
                }
                let crate_type = if kinds.contains(&"proc-macro") {
                    "proc-macro"
                } else if kinds.iter().any(|kind| matches!(*kind, "bin" | "custom-build")) {
                    "bin"
                } else {
                    "lib"
                };
                let required: Vec<String> = target
                    .get("required-features")
                    .and_then(Value::as_array)
                    .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default();
                targets.push(TargetInfo {
                    src_rel,
                    crate_type: crate_type.to_string(),
                    test_target,
                    example_target,
                    name: target_name.to_string(),
                    kinds: kinds.iter().map(|kind| (*kind).to_string()).collect(),
                    required_features: resolve_cargo_features(&feature_map_json, &required),
                });
            }
        }
        let mut dependency_roots = Vec::new();
        let mut dependency_specs = Vec::new();
        if let Some(dependencies) = package.get("dependencies").and_then(Value::as_array) {
            for dependency in dependencies {
                let Some(dep_name) = dependency.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if dep_name == name {
                    continue;
                }
                let root = dependency
                    .get("rename")
                    .and_then(Value::as_str)
                    .unwrap_or(dep_name)
                    .replace('-', "_");
                dependency_roots.push((root.clone(), dep_name.to_string()));
                dependency_specs.push(DependencySpec {
                    root,
                    name: dep_name.to_string(),
                    features: dependency
                        .get("features")
                        .and_then(Value::as_array)
                        .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
                        .unwrap_or_default(),
                    uses_default_features: dependency
                        .get("uses_default_features")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                    optional: dependency.get("optional").and_then(Value::as_bool).unwrap_or(false),
                    target: dependency.get("target").and_then(Value::as_str).map(str::to_string),
                    kind: dependency.get("kind").and_then(Value::as_str).map(str::to_string),
                });
            }
        }
        let mut feature_map = BTreeMap::new();
        for (feature_name, entries) in &feature_map_json {
            feature_map.insert(
                feature_name.clone(),
                entries
                    .as_array()
                    .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default(),
            );
        }
        let targets_extras: Vec<TargetExtras> = targets
            .iter()
            .map(|target| TargetExtras {
                src_rel: target.src_rel.clone(),
                name: target.name.clone(),
                kinds: target.kinds.clone(),
            })
            .collect();
        extras_by_crate.push((
            crate_rel.to_string(),
            PackageExtras {
                authors: metadata_string(package, "authors_joined"),
                description: metadata_string(package, "description"),
                homepage: metadata_string(package, "homepage"),
                repository: metadata_string(package, "repository"),
                license: metadata_string(package, "license"),
                license_file: metadata_string(package, "license_file"),
                rust_version: metadata_string(package, "rust_version"),
                feature_map,
                dependencies: dependency_specs,
                targets: targets_extras,
            },
        ));
        result.push(PackageInfo {
            crate_rel: crate_rel.to_string(),
            name,
            version,
            edition,
            features,
            default_features,
            targets,
            dependency_roots,
        });
    }
    if let Ok(mut entries) = extras_cache().lock() {
        for (crate_rel, extras) in extras_by_crate {
            entries.insert((root_canon.clone(), crate_rel), extras);
        }
    }
    Ok(result)
}

fn metadata_string(package: &Value, key: &str) -> String {
    if key == "authors_joined" {
        return package
            .get("authors")
            .and_then(Value::as_array)
            .map(|authors| authors.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(": "))
            .unwrap_or_default();
    }
    package.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

pub(super) fn tracked_files(root: &Path) -> Result<TrackedFiles, String> {
    let sources_output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.quotepath=false",
            "ls-files",
            "-z",
            "--",
            "crates",
            "generated",
            "fuzz/support",
        ])
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !sources_output.status.success() {
        return Err(format!("git source enumeration failed: {}", sources_output.status));
    }
    let mut sources = Vec::new();
    let mut excluded_sources = Vec::new();
    let mut generated_sources = Vec::new();
    let mut extra_sources = Vec::new();
    let mut support_sources = Vec::new();
    for raw in sources_output.stdout.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let relative = std::str::from_utf8(raw)
            .map_err(|_| "tracked source path is not UTF-8".to_string())?
            .to_string();
        if relative.starts_with("fuzz/support/") {
            support_sources.push(relative);
            continue;
        }
        if !relative.ends_with(".rs") {
            extra_sources.push(relative);
            continue;
        }
        if relative.starts_with("crates/") {
            if super::paths::is_excluded_source(&relative) {
                excluded_sources.push(relative);
            } else {
                sources.push(relative);
            }
        } else if relative.starts_with("generated/") {
            generated_sources.push(relative);
        }
    }
    sources.sort();
    sources.dedup();
    excluded_sources.sort();
    excluded_sources.dedup();
    generated_sources.sort();
    generated_sources.dedup();
    support_sources.sort();
    support_sources.dedup();

    let symlink_output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.quotepath=false",
            "ls-files",
            "--stage",
            "-z",
            "--",
            "crates",
            "generated",
            "fuzz/support",
        ])
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !symlink_output.status.success() {
        return Err(format!("git symlink enumeration failed: {}", symlink_output.status));
    }
    let mut symlinks = Vec::new();
    for raw in symlink_output.stdout.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let entry = std::str::from_utf8(raw).map_err(|_| "tracked source path is not UTF-8".to_string())?;
        let Some((metadata, path)) = entry.split_once('\t') else {
            return Err(format!("unexpected git ls-files entry: {entry}"));
        };
        if metadata.split(' ').next() == Some("120000") {
            symlinks.push(path.to_string());
        }
    }
    symlinks.sort();
    symlinks.dedup();
    let symlink_set: HashSet<&str> = symlinks.iter().map(String::as_str).collect();
    extra_sources.retain(|relative| !symlink_set.contains(relative.as_str()));
    extra_sources.sort();
    extra_sources.dedup();
    Ok(TrackedFiles {
        sources,
        excluded: excluded_sources,
        generated_sources,
        extra_sources,
        support_sources,
        symlinks,
    })
}
