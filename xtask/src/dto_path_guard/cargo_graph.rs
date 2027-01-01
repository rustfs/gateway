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

//! Authoritative Cargo resolved-graph cross-checks for the DTO package guard.
//!
//! Responsible for: running `cargo metadata` with full resolution and the nightly
//! `cargo check --unit-graph` surface, then comparing resolved workspace packages, features,
//! targets, and observed artifact facts against what the guard's metadata/probe model assumes.
//! NOT responsible for: building the workspace, parsing dep-info, or classifying path escapes.
//! Upstream: Cargo metadata/unit-graph JSON. Downstream: `cargo_oracle.rs`/`check-dto-all`.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde_json::Value;

use super::observed_units::CargoArtifact;
use super::package_scan::PackageInfo;

#[derive(Default)]
pub(super) struct ResolvedGraph {
    features_by_package: HashMap<String, BTreeSet<String>>,
    dependency_externs_by_package: HashMap<String, BTreeSet<String>>,
}

#[derive(Default)]
pub(super) struct UnitGraph {
    units: Vec<GraphUnit>,
}

#[derive(Debug, Clone)]
pub(super) struct GraphUnit {
    package_id: String,
    target_kinds: Vec<String>,
    target_name: String,
    src_path: String,
    features: BTreeSet<String>,
    extern_dependencies: BTreeSet<String>,
}

pub(super) fn command(args: &[String]) -> ExitCode {
    let [root] = args else {
        eprintln!("usage: cargo xtask check-dto-graph-oracle <repository-root>");
        return ExitCode::from(2);
    };
    super::finish("check-dto-graph-oracle", verify(Path::new(root), &[]))
}

fn cargo_command(root: &Path) -> Command {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    super::cargo_env::sanitize_cargo_env(&mut command);
    super::cargo_env::pin_rust_toolchain(&mut command, root);
    command.current_dir(root);
    command
}

fn require_lockfile(root: &Path) -> Result<(), String> {
    if root.join("Cargo.lock").is_file() {
        Ok(())
    } else {
        Err("full Cargo graph verification requires Cargo.lock (run cargo generate-lockfile first)".to_string())
    }
}

fn run_metadata(root: &Path) -> Result<(ResolvedGraph, Value), String> {
    let output = cargo_command(root)
        .args(["metadata", "--format-version", "1", "--offline", "--locked", "--all-features"])
        .output()
        .map_err(|error| format!("cannot run cargo metadata for graph verification: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata --locked --offline failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let value: Value =
        serde_json::from_slice(&output.stdout).map_err(|error| format!("cannot parse cargo metadata graph: {error}"))?;
    let graph = parse_metadata_graph(&value)?;
    Ok((graph, value))
}

fn parse_metadata_graph(value: &Value) -> Result<ResolvedGraph, String> {
    let mut graph = ResolvedGraph::default();
    let Some(resolve) = value.get("resolve") else {
        return Err("cargo metadata returned no resolve graph (workspace without a root package?)".to_string());
    };
    let Some(nodes) = resolve.get("nodes").and_then(Value::as_array) else {
        return Err("cargo metadata resolve graph has no nodes".to_string());
    };
    let mut externs_by_package: HashMap<String, BTreeSet<String>> = HashMap::new();
    for package in value.get("packages").and_then(Value::as_array).into_iter().flatten() {
        let Some(id) = package.get("id").and_then(Value::as_str) else {
            continue;
        };
        let mut names = BTreeSet::new();
        if let Some(name) = package.get("name").and_then(Value::as_str) {
            names.insert(name.replace('-', "_"));
        }
        for target in package.get("targets").and_then(Value::as_array).into_iter().flatten() {
            if let Some(name) = target.get("name").and_then(Value::as_str) {
                names.insert(name.replace('-', "_"));
            }
        }
        externs_by_package.insert(id.to_string(), names);
    }
    for node in nodes {
        let Some(id) = node.get("id").and_then(Value::as_str) else {
            return Err("cargo metadata resolve node lacks id".to_string());
        };
        let features: BTreeSet<String> = node
            .get("features")
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        graph.features_by_package.insert(id.to_string(), features);
        let mut allowed = BTreeSet::new();
        for dependency in node.get("deps").and_then(Value::as_array).into_iter().flatten() {
            if let Some(name) = dependency.get("name").and_then(Value::as_str) {
                allowed.insert(name.replace('-', "_"));
            }
            if let Some(package_id) = dependency.get("pkg").and_then(Value::as_str)
                && let Some(names) = externs_by_package.get(package_id)
            {
                allowed.extend(names.iter().cloned());
            }
        }
        graph.dependency_externs_by_package.insert(id.to_string(), allowed);
    }
    Ok(graph)
}

fn run_unit_graph(root: &Path, all_features: bool) -> Result<UnitGraph, String> {
    let temp_target = std::env::temp_dir().join(format!(
        "rustfs-dto-graph-oracle-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let mut args = vec![
        "check".to_string(),
        "--unit-graph".to_string(),
        "-Z".to_string(),
        "unstable-options".to_string(),
        "--workspace".to_string(),
        "--all-targets".to_string(),
        "--offline".to_string(),
        "--locked".to_string(),
    ];
    if all_features {
        args.push("--all-features".to_string());
    }
    let output = cargo_command(root)
        .args(&args)
        .env("RUSTC_BOOTSTRAP", "1")
        .env("CARGO_TARGET_DIR", &temp_target)
        .output()
        .map_err(|error| format!("cannot run cargo unit-graph: {error}"))?;
    let _ = fs::remove_dir_all(&temp_target);
    if !output.status.success() {
        return Err(format!(
            "cargo check --unit-graph failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let value: Value =
        serde_json::from_slice(&output.stdout).map_err(|error| format!("cannot parse cargo unit-graph JSON: {error}"))?;
    parse_unit_graph(&value)
}

fn parse_unit_graph(value: &Value) -> Result<UnitGraph, String> {
    let Some(units) = value.get("units").and_then(Value::as_array) else {
        return Err("cargo unit-graph JSON has no units".to_string());
    };
    let mut graph = UnitGraph::default();
    for unit in units {
        let package_id = unit
            .get("pkg_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "unit-graph unit lacks pkg_id".to_string())?
            .to_string();
        let target = unit.get("target").ok_or_else(|| "unit-graph unit lacks target".to_string())?;
        let target_kinds: Vec<String> = target
            .get("kind")
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        let target_name = target.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        let src_path = target.get("src_path").and_then(Value::as_str).unwrap_or("").to_string();
        let features: BTreeSet<String> = unit
            .get("features")
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
            .unwrap_or_default();
        let extern_dependencies: BTreeSet<String> = unit
            .get("dependencies")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|dep| dep.get("extern_crate_name").and_then(Value::as_str))
                    .map(|name| name.replace('-', "_"))
                    .collect()
            })
            .unwrap_or_default();
        graph.units.push(GraphUnit {
            package_id,
            target_kinds,
            target_name,
            src_path,
            features,
            extern_dependencies,
        });
    }
    Ok(graph)
}

fn metadata_package_for<'a>(metadata: &'a Value, root: &Path, package: &PackageInfo) -> Option<&'a Value> {
    let expected_manifest = fs::canonicalize(root.join(&package.crate_rel).join("Cargo.toml")).ok();
    metadata.get("packages").and_then(Value::as_array).and_then(|packages| {
        packages.iter().find(|candidate| {
            let name = candidate.get("name").and_then(Value::as_str) == Some(package.name.as_str());
            let manifest_ok = candidate
                .get("manifest_path")
                .and_then(Value::as_str)
                .and_then(|path| fs::canonicalize(path).ok())
                .zip(expected_manifest.as_ref())
                .is_some_and(|(left, right)| left == *right);
            name && manifest_ok
        })
    })
}

fn target_key(target: &Value) -> Option<(String, String)> {
    let name = target.get("name").and_then(Value::as_str)?.to_string();
    let kind = target
        .get("kind")
        .and_then(Value::as_array)
        .and_then(|items| items.iter().filter_map(Value::as_str).next())
        .unwrap_or("lib")
        .to_string();
    Some((kind, name))
}

pub(super) fn verify(root: &Path, artifacts: &[CargoArtifact]) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    if let Some(error) = super::cargo_config::compiler_override_error(&root) {
        return Err(error);
    }
    require_lockfile(&root)?;
    let packages = super::package_scan::load_packages(&root)?;
    let (metadata, metadata_json) = run_metadata(&root)?;
    let units = run_unit_graph(&root, true)?;
    let mut issues = Vec::new();
    let mut package_ids: HashMap<String, String> = HashMap::new();
    let mut metadata_targets: HashMap<String, BTreeSet<(String, String)>> = HashMap::new();
    for package in &packages {
        let Some(meta_pkg) = metadata_package_for(&metadata_json, &root, package) else {
            issues.push(format!(
                "{}: full Cargo metadata does not contain workspace package {}",
                package.crate_rel, package.name
            ));
            continue;
        };
        let Some(id) = meta_pkg.get("id").and_then(Value::as_str) else {
            issues.push(format!("{}: metadata package has no id", package.crate_rel));
            continue;
        };
        package_ids.insert(package.crate_rel.clone(), id.to_string());
        if !metadata.features_by_package.contains_key(id) {
            issues.push(format!("{}: full Cargo resolve has no node for package id {id}", package.crate_rel));
        }
        let version = meta_pkg.get("version").and_then(Value::as_str).unwrap_or("");
        if version != package.version {
            issues.push(format!(
                "{}: full metadata version {version} differs from package scan {}",
                package.crate_rel, package.version
            ));
        }
        let meta_targets: BTreeSet<(String, String)> = meta_pkg
            .get("targets")
            .and_then(Value::as_array)
            .map(|targets| targets.iter().filter_map(target_key).collect())
            .unwrap_or_default();
        let scan_targets: BTreeSet<(String, String)> = package
            .targets
            .iter()
            .map(|target| {
                let kind = target
                    .kinds
                    .iter()
                    .find(|kind| *kind != "rlib" && *kind != "dylib")
                    .cloned()
                    .unwrap_or_else(|| target.crate_type.clone());
                (kind, target.name.clone())
            })
            .collect();
        for target in scan_targets.difference(&meta_targets) {
            issues.push(format!(
                "{}: scanned target {:?} is absent from full Cargo metadata",
                package.crate_rel, target
            ));
        }
        for target in meta_targets.difference(&scan_targets) {
            issues.push(format!(
                "{}: Cargo metadata target {:?} is absent from the package scan",
                package.crate_rel, target
            ));
        }
        metadata_targets.insert(id.to_string(), meta_targets);
    }
    let manifest_to_crate: HashMap<PathBuf, String> = packages
        .iter()
        .filter_map(|package| {
            fs::canonicalize(root.join(&package.crate_rel).join("Cargo.toml"))
                .ok()
                .map(|path| (path, package.crate_rel.clone()))
        })
        .collect();
    for artifact in artifacts {
        let Some(manifest) = fs::canonicalize(&artifact.manifest_path).ok() else {
            issues.push(format!("observed artifact manifest {} no longer resolves", artifact.manifest_path));
            continue;
        };
        let Some(crate_rel) = manifest_to_crate.get(&manifest) else {
            continue;
        };
        let Some(id) = package_ids.get(crate_rel) else {
            continue;
        };
        if let Some(resolved) = metadata.features_by_package.get(id) {
            for feature in &artifact.features {
                if !resolved.contains(feature) {
                    issues.push(format!(
                        "{crate_rel}: observed artifact feature {feature} is absent from resolved Cargo features"
                    ));
                }
            }
        }
        let kinds_known = metadata_targets.get(id).is_some_and(|targets| {
            artifact
                .target_kinds
                .iter()
                .any(|kind| targets.iter().any(|(target_kind, _)| target_kind == kind))
        });
        if !kinds_known && !artifact.target_kinds.is_empty() {
            issues.push(format!(
                "{crate_rel}: observed artifact target kinds {:?} are absent from resolved Cargo metadata",
                artifact.target_kinds
            ));
        }
    }
    let units_by_pkg: HashMap<&str, Vec<&GraphUnit>> = {
        let mut map: HashMap<&str, Vec<&GraphUnit>> = HashMap::new();
        for unit in &units.units {
            map.entry(unit.package_id.as_str()).or_default().push(unit);
        }
        map
    };
    for package in &packages {
        let Some(id) = package_ids.get(&package.crate_rel) else {
            continue;
        };
        let Some(pkg_units) = units_by_pkg.get(id.as_str()) else {
            issues.push(format!(
                "{}: Cargo unit-graph has no units for package {}",
                package.crate_rel, package.name
            ));
            continue;
        };
        for target in &package.targets {
            let expected_kind: String = if target.crate_type == "proc-macro" {
                "proc-macro".to_string()
            } else if target.example_target {
                "example".to_string()
            } else if target.test_target {
                target
                    .kinds
                    .iter()
                    .find(|kind| matches!(kind.as_str(), "test" | "bench"))
                    .cloned()
                    .unwrap_or_else(|| "test".to_string())
            } else {
                target
                    .kinds
                    .iter()
                    .find(|kind| matches!(kind.as_str(), "lib" | "bin" | "custom-build"))
                    .cloned()
                    .unwrap_or_else(|| target.crate_type.clone())
            };
            let expected_src = fs::canonicalize(root.join(&target.src_rel)).ok();
            let covered = pkg_units.iter().any(|unit| {
                let unit_src = if Path::new(&unit.src_path).is_absolute() {
                    PathBuf::from(&unit.src_path)
                } else {
                    root.join(&unit.src_path)
                };
                let src_matches = expected_src
                    .as_ref()
                    .is_none_or(|expected| fs::canonicalize(unit_src).is_ok_and(|actual| actual == *expected));
                unit.target_name == target.name
                    && src_matches
                    && (unit.target_kinds.iter().any(|kind| kind == &expected_kind)
                        || (expected_kind == "lib" && unit.target_kinds.iter().any(|kind| kind == "proc-macro")))
            });
            if !covered {
                issues.push(format!(
                    "{}: target {} ({}) is missing from Cargo unit-graph",
                    package.crate_rel, target.name, expected_kind
                ));
            }
        }
        if package
            .targets
            .iter()
            .any(|target| target.kinds.iter().any(|kind| kind == "custom-build"))
            && !pkg_units
                .iter()
                .any(|unit| unit.target_kinds.iter().any(|kind| kind == "custom-build"))
        {
            issues.push(format!(
                "{}: package has a build script but no custom-build unit in Cargo unit-graph",
                package.crate_rel
            ));
        }
        let unit_features: BTreeSet<String> = pkg_units.iter().flat_map(|unit| unit.features.iter().cloned()).collect();
        for feature in &package.default_features {
            if !unit_features.contains(feature) {
                issues.push(format!(
                    "{}: default feature {feature} is absent from Cargo unit-graph features",
                    package.crate_rel
                ));
            }
        }
        if let Some(resolved) = metadata.features_by_package.get(id) {
            for feature in &unit_features {
                if !resolved.contains(feature) {
                    issues.push(format!(
                        "{}: unit-graph feature {feature} is absent from the resolved Cargo feature set",
                        package.crate_rel
                    ));
                }
            }
        }
        let mut allowed_externs: BTreeSet<String> = package.targets.iter().map(|target| target.name.replace('-', "_")).collect();
        allowed_externs.insert(package.name.replace('-', "_"));
        if let Some(graph_externs) = metadata.dependency_externs_by_package.get(id) {
            allowed_externs.extend(graph_externs.iter().cloned());
        }
        for unit in pkg_units {
            for dependency in &unit.extern_dependencies {
                if !allowed_externs.contains(dependency.as_str()) {
                    issues.push(format!(
                        "{}: unit-graph unit {} links extern dependency {dependency} absent from the resolved Cargo graph",
                        package.crate_rel, unit.target_name
                    ));
                }
            }
        }
    }
    issues.sort();
    issues.dedup();
    Ok(issues)
}

#[cfg(test)]
mod tests {
    use super::{parse_metadata_graph, parse_unit_graph};
    use serde_json::json;

    #[test]
    fn parses_resolve_features_and_rejects_missing_nodes() {
        let value = json!({
            "packages": [{
                "id": "path+file:///ws/dep#0.1.0",
                "name": "md-5",
                "targets": [{"name": "md5"}]
            }],
            "resolve": {
                "nodes": [{
                    "id": "path+file:///ws/a#0.1.0",
                    "features": ["base", "default"],
                    "deps": [{"name": "md5", "pkg": "path+file:///ws/dep#0.1.0"}]
                }]
            }
        });
        let graph = parse_metadata_graph(&value).expect("parse metadata graph");
        assert!(graph.features_by_package["path+file:///ws/a#0.1.0"].contains("base"));
        assert!(
            graph.dependency_externs_by_package["path+file:///ws/a#0.1.0"].contains("md5"),
            "{:?}",
            graph.dependency_externs_by_package
        );
        assert!(
            parse_metadata_graph(&json!({"resolve": {"nodes": []}}))
                .expect("empty nodes")
                .features_by_package
                .is_empty()
        );
        assert!(parse_metadata_graph(&json!({"resolve": {}})).is_err());
    }

    #[test]
    fn parses_unit_graph_units_and_extern_dependencies() {
        let value = json!({
            "units": [{
                "pkg_id": "path+file:///ws/a#0.1.0",
                "target": {"kind": ["lib"], "name": "a", "src_path": "/ws/a/src/lib.rs"},
                "features": ["base", "default"],
                "dependencies": [{"extern_crate_name": "dep-name"}]
            }]
        });
        let graph = parse_unit_graph(&value).expect("parse unit graph");
        assert_eq!(graph.units.len(), 1);
        assert_eq!(graph.units[0].target_name, "a");
        assert!(graph.units[0].features.contains("default"));
        assert!(graph.units[0].extern_dependencies.contains("dep_name"));
    }
}
