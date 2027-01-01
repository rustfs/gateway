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

//! Authenticated per-unit Cargo oracle facts for the DTO path guard.
//!
//! Responsible for: deriving observed unit facts from Cargo's own `compiler-artifact` and
//! `build-script-executed` JSON messages plus per-unit fingerprint rustflags facts, and
//! cross-checking/rejecting every `RUSTC_WRAPPER` record whose dep file is unknown or whose
//! security-critical facts conflict with Cargo's messages. NOT responsible for: invoking Cargo or
//! rustc, parsing dep-info, or profile fallback inference. Upstream: `cargo_oracle.rs` message
//! parsing, fingerprint JSON, and the wrapper observe directory. Downstream: `build_depinfo.rs`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::depinfo_facts::{FeatureFacts, dep_file_hash, package_feature_facts};
use super::package_scan::PackageInfo;
use super::paths::path_to_slash;
use super::rustc_flags::resolve_debug_assertions;
use super::rustc_wrapper::{dep_info_digest, split_cfg};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ObservedUnit {
    pub(super) package_name: Option<String>,
    pub(super) features: Vec<String>,
    pub(super) extra_flags: Vec<String>,
    pub(super) extra_values: Vec<String>,
    pub(super) target_features: BTreeMap<String, bool>,
    pub(super) target_cpu: Option<String>,
    pub(super) debug_assertions: bool,
    pub(super) test_unit: bool,
    pub(super) proc_macro: bool,
}

#[derive(Default)]
pub(super) struct ObservedUnits {
    by_dep_file: HashMap<String, ObservedUnit>,
}

impl ObservedUnits {
    pub(super) fn for_dep_file(&self, dep_file: &Path) -> Option<&ObservedUnit> {
        let key = fs::canonicalize(dep_file)
            .map(|canonical| slash_path(&canonical))
            .unwrap_or_else(|_| slash_path(dep_file));
        self.by_dep_file.get(&key)
    }
}

fn slash_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Cargo-reported `compiler-artifact` facts for one compiled (or fresh) Rust unit.
#[derive(Clone, Debug)]
pub(super) struct CargoArtifact {
    pub(super) dep_file: PathBuf,
    pub(super) manifest_path: String,
    pub(super) target_kinds: Vec<String>,
    pub(super) test_profile: bool,
    pub(super) debug_assertions: bool,
    pub(super) opt_level: String,
    pub(super) features: Vec<String>,
    pub(super) command_index: usize,
    pub(super) fresh: bool,
}

/// Cargo-reported `build-script-executed` cfg, env, and OUT_DIR facts for one package build
/// script invocation in one Cargo command.
#[derive(Clone, Debug)]
pub(super) struct CargoBuildScript {
    pub(super) package_id: String,
    pub(super) cfgs: Vec<String>,
    pub(super) env: Vec<(String, String)>,
    pub(super) out_dir: Option<PathBuf>,
    pub(super) command_index: usize,
}

#[derive(Clone, Debug)]
struct WrapperRecord {
    dep_file: String,
    dep_digest: Option<String>,
    package_name: Option<String>,
    features: Vec<String>,
    extra_flags: Vec<String>,
    extra_values: Vec<String>,
    target_features: BTreeMap<String, bool>,
    target_cpu: Option<String>,
    debug_assertions: Option<bool>,
    test_unit: bool,
    proc_macro: bool,
}

pub(super) fn package_name_from_id(package_id: &str) -> Option<String> {
    let (_, rest) = package_id.split_once('#')?;
    let name = rest.split('@').next().unwrap_or(rest).trim();
    (!name.is_empty()).then(|| name.to_string())
}

fn crate_rel_for_manifest(root: &Path, manifest_path: &str) -> Option<String> {
    let canonical = fs::canonicalize(manifest_path).ok()?;
    let directory = canonical.parent()?;
    let relative = directory.strip_prefix(root).ok()?;
    Some(path_to_slash(relative).unwrap_or_default())
}

fn string_array(value: &serde_json::Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn load_wrapper_records(observe_dir: &Path) -> Result<Vec<WrapperRecord>, String> {
    let Ok(entries) = fs::read_dir(observe_dir) else {
        return Ok(Vec::new());
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|extension| extension.to_str()) == Some("json"))
        .collect();
    paths.sort();
    let mut records = Vec::new();
    for path in paths {
        let text = fs::read_to_string(&path).map_err(|error| format!("cannot read observed unit {}: {error}", path.display()))?;
        let value: serde_json::Value =
            serde_json::from_str(&text).map_err(|error| format!("cannot parse observed unit {}: {error}", path.display()))?;
        let cfgs = string_array(&value, "cfgs");
        let mut features = Vec::new();
        let mut extra_flags = Vec::new();
        let mut extra_values = Vec::new();
        for cfg in &cfgs {
            match split_cfg(cfg) {
                (Some(feature), _, _) if !feature.is_empty() => features.push(feature),
                (_, Some(flag), _) => extra_flags.push(flag),
                (_, _, Some(entry)) => extra_values.push(entry),
                _ => {}
            }
        }
        features.sort();
        features.dedup();
        extra_flags.sort();
        extra_flags.dedup();
        extra_values.sort();
        extra_values.dedup();
        let target_features = value
            .get("target_features")
            .and_then(serde_json::Value::as_object)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|(feature, enabled)| enabled.as_bool().map(|enabled| (feature.clone(), enabled)))
                    .collect()
            })
            .unwrap_or_default();
        let Some(raw_dep_file) = value.get("dep_file").and_then(serde_json::Value::as_str) else {
            return Err(format!(
                "observed unit record {} has no dep_file; refusing to skip an unattributable record",
                path.display()
            ));
        };
        if raw_dep_file.trim().is_empty() {
            return Err(format!(
                "observed unit record {} has an empty dep_file; refusing to skip an unattributable record",
                path.display()
            ));
        }
        let dep_path = Path::new(raw_dep_file);
        let canonical = fs::canonicalize(dep_path).unwrap_or_else(|_| dep_path.to_path_buf());
        let dep_file = slash_path(&canonical);
        records.push(WrapperRecord {
            dep_file,
            dep_digest: value
                .get("dep_digest")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            package_name: value
                .get("package_name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            features,
            extra_flags,
            extra_values,
            target_features,
            target_cpu: value
                .get("target_cpu")
                .and_then(serde_json::Value::as_str)
                .filter(|cpu| !cpu.is_empty())
                .map(str::to_string),
            debug_assertions: value.get("debug_assertions").and_then(serde_json::Value::as_bool),
            test_unit: value.get("test_unit").and_then(serde_json::Value::as_bool).unwrap_or(false),
            proc_macro: value.get("proc_macro").and_then(serde_json::Value::as_bool).unwrap_or(false),
        });
    }
    Ok(records)
}

fn comparable_flags(flags: &[String], test_unit: bool) -> Vec<String> {
    flags
        .iter()
        .filter(|flag| !(test_unit && flag.as_str() == "test"))
        .cloned()
        .collect()
}

fn sorted_cfgs(raw: &[String], features: &mut BTreeSet<String>, flags: &mut BTreeSet<String>, values: &mut BTreeSet<String>) {
    for cfg in raw {
        match split_cfg(cfg) {
            (Some(feature), _, _) if !feature.is_empty() => {
                features.insert(feature);
            }
            (_, Some(flag), _) => {
                flags.insert(flag);
            }
            (_, _, Some(entry)) => {
                values.insert(entry);
            }
            _ => {}
        }
    }
}

fn build_authoritative_units(
    root: &Path,
    packages: &[PackageInfo],
    facts: &FeatureFacts,
    artifacts: &[CargoArtifact],
    build_scripts: &[CargoBuildScript],
) -> Result<HashMap<String, ObservedUnit>, String> {
    // Build-script facts belong to the command invocation that reported them; unioning across
    // separate Cargo commands would corrupt per-feature units (for example a required-features
    // per-target command next to the default workspace command).
    let mut build_script_cfgs: HashMap<(usize, String), Vec<String>> = HashMap::new();
    for script in build_scripts {
        if let Some(name) = package_name_from_id(&script.package_id) {
            build_script_cfgs
                .entry((script.command_index, name))
                .or_default()
                .extend(script.cfgs.iter().cloned());
        }
    }
    let mut units: HashMap<String, ObservedUnit> = HashMap::new();
    for artifact in artifacts {
        let Some(crate_rel) = crate_rel_for_manifest(root, &artifact.manifest_path) else {
            continue;
        };
        let Some(package) = packages.iter().find(|package| package.crate_rel == crate_rel) else {
            continue;
        };
        let dep_file = fs::canonicalize(&artifact.dep_file).unwrap_or_else(|_| artifact.dep_file.clone());
        let key = slash_path(&dep_file);
        let extra = dep_file_hash(&dep_file)
            .and_then(|hash| facts.by_hash.get(hash))
            .and_then(|unit| unit.extra.as_ref());
        let rust_explicit = extra.and_then(|extra| extra.debug_assertions);
        let rust_opt = extra.and_then(|extra| extra.opt_level.as_deref());
        let debug_assertions = resolve_debug_assertions(artifact.debug_assertions, &artifact.opt_level, rust_explicit, rust_opt);
        let mut features: BTreeSet<String> = artifact.features.iter().cloned().collect();
        let mut extra_flags = BTreeSet::new();
        let mut extra_values = BTreeSet::new();
        if let Some(extra) = extra {
            let raw_flags: Vec<String> = extra.flags.iter().cloned().collect();
            let raw_values: Vec<String> = extra.values.iter().cloned().collect();
            sorted_cfgs(&raw_flags, &mut features, &mut extra_flags, &mut extra_values);
            sorted_cfgs(&raw_values, &mut features, &mut extra_flags, &mut extra_values);
        }
        let is_build_script = artifact.target_kinds.iter().any(|kind| kind == "custom-build");
        if !is_build_script && let Some(cfgs) = build_script_cfgs.get(&(artifact.command_index, package.name.clone())) {
            sorted_cfgs(cfgs, &mut features, &mut extra_flags, &mut extra_values);
        }
        let test_unit = artifact.test_profile || extra_flags.contains("test");
        let proc_macro = artifact.target_kinds.iter().any(|kind| kind == "proc-macro") && !artifact.test_profile;
        let unit = ObservedUnit {
            package_name: Some(package.name.clone()),
            features: features.into_iter().collect(),
            extra_flags: extra_flags.into_iter().collect(),
            extra_values: extra_values.into_iter().collect(),
            target_features: extra.map(|extra| extra.target_features.clone()).unwrap_or_default(),
            target_cpu: extra.and_then(|extra| extra.target_cpu.clone()),
            debug_assertions,
            test_unit,
            proc_macro,
        };
        if let Some(existing) = units.get(&key) {
            if *existing != unit {
                return Err(format!("Cargo reported conflicting artifact facts for {key}"));
            }
        } else {
            units.insert(key, unit);
        }
    }
    Ok(units)
}

pub(super) struct WrapperScope<'a> {
    pub(super) observe_dir: &'a Path,
    pub(super) owned_dep_files: &'a HashSet<PathBuf>,
    pub(super) group_dep_files: &'a HashSet<PathBuf>,
}

pub(super) fn build_observed_units(
    root: &Path,
    deps_dir: &Path,
    packages: &[PackageInfo],
    artifacts: &[CargoArtifact],
    build_scripts: &[CargoBuildScript],
    scope: &WrapperScope<'_>,
) -> Result<ObservedUnits, String> {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let facts = package_feature_facts(&root, deps_dir, packages);
    let authoritative = build_authoritative_units(&root, packages, &facts, artifacts, build_scripts)?;
    let canonical_slashes = |paths: &HashSet<PathBuf>| -> HashSet<String> {
        paths
            .iter()
            .map(|path| {
                let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                slash_path(&canonical)
            })
            .collect()
    };
    let owned = canonical_slashes(scope.owned_dep_files);
    let group = canonical_slashes(scope.group_dep_files);
    for record in load_wrapper_records(scope.observe_dir)? {
        let dep_file = record.dep_file.as_str();
        if !owned.contains(dep_file) {
            return Err(format!("observed unit record for {dep_file} does not match any Cargo-reported artifact"));
        }
        let digest = record
            .dep_digest
            .as_deref()
            .ok_or_else(|| format!("observed unit record for {dep_file} has no dep-info digest"))?;
        let bytes = fs::read(dep_file)
            .map_err(|error| format!("observed unit dep-info {dep_file} is missing after rustc invocation: {error}"))?;
        if dep_info_digest(&bytes) != digest {
            return Err(format!("observed unit dep-info {dep_file} changed after the rustc invocation"));
        }
        if !group.contains(dep_file) {
            continue;
        }
        if let Some(authorized) = authoritative.get(dep_file) {
            if record.test_unit != authorized.test_unit {
                return Err(format!(
                    "observed unit record for {dep_file} conflicts with Cargo artifact facts: test_unit {} vs {}",
                    record.test_unit, authorized.test_unit
                ));
            }
            if record.proc_macro != authorized.proc_macro {
                return Err(format!(
                    "observed unit record for {dep_file} conflicts with Cargo artifact facts: proc_macro {} vs {}",
                    record.proc_macro, authorized.proc_macro
                ));
            }
            let Some(record_debug) = record.debug_assertions else {
                return Err(format!("observed unit record for {dep_file} is missing debug_assertions"));
            };
            if record_debug != authorized.debug_assertions {
                return Err(format!(
                    "observed unit record for {dep_file} conflicts with Cargo artifact facts: debug_assertions {record_debug} vs {}",
                    authorized.debug_assertions
                ));
            }
            if record.package_name != authorized.package_name {
                return Err(format!(
                    "observed unit record for {dep_file} conflicts with Cargo artifact facts: package {} vs {:?}",
                    record.package_name.as_deref().unwrap_or("<none>"),
                    authorized.package_name
                ));
            }
            if record.features != authorized.features {
                return Err(format!(
                    "observed unit record for {dep_file} conflicts with Cargo artifact facts: features {:?} vs {:?}",
                    record.features, authorized.features
                ));
            }
            let record_flags = comparable_flags(&record.extra_flags, record.test_unit);
            let authorized_flags = comparable_flags(&authorized.extra_flags, authorized.test_unit);
            if record_flags != authorized_flags || record.extra_values != authorized.extra_values {
                return Err(format!(
                    "observed unit record for {dep_file} conflicts with Cargo artifact facts: cfg facts differ"
                ));
            }
            if record.target_features != authorized.target_features {
                return Err(format!(
                    "observed unit record for {dep_file} conflicts with Cargo artifact facts: target features {:?} vs {:?}",
                    record.target_features, authorized.target_features
                ));
            }
            if record.target_cpu != authorized.target_cpu {
                return Err(format!(
                    "observed unit record for {dep_file} conflicts with Cargo artifact facts: target cpu {:?} vs {:?}",
                    record.target_cpu, authorized.target_cpu
                ));
            }
        }
    }
    Ok(ObservedUnits {
        by_dep_file: authoritative,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::{CargoArtifact, CargoBuildScript, ObservedUnit, ObservedUnits, WrapperScope, build_observed_units};
    use crate::dto_path_guard::package_scan::PackageInfo;

    fn package(crate_rel: &str, name: &str) -> PackageInfo {
        PackageInfo {
            crate_rel: crate_rel.to_string(),
            name: name.to_string(),
            version: "0.1.0".to_string(),
            edition: "2021".to_string(),
            features: Vec::new(),
            default_features: Vec::new(),
            targets: Vec::new(),
            dependency_roots: Vec::new(),
        }
    }

    fn fixture_root(label: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("dto-observed-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/consumer/src")).expect("create fixture root");
        fs::write(
            root.join("crates/consumer/Cargo.toml"),
            "[package]\nname = \"fixture-consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("write manifest");
        let deps = root.join("target/debug/deps");
        fs::create_dir_all(&deps).expect("create deps");
        fs::create_dir_all(root.join("target/debug/.fingerprint/fixture-consumer-0123456789abcdef")).expect("create fingerprint");
        fs::write(
            root.join("target/debug/.fingerprint/fixture-consumer-0123456789abcdef/lib-fixture_consumer.json"),
            "{\"features\":\"[\\\"on\\\"]\",\"rustflags\":[]}",
        )
        .expect("write fingerprint json");
        root
    }

    fn artifact(root: &Path, dep_file: PathBuf) -> CargoArtifact {
        CargoArtifact {
            dep_file,
            manifest_path: root.join("crates/consumer/Cargo.toml").to_string_lossy().to_string(),
            target_kinds: vec!["lib".to_string()],
            test_profile: false,
            debug_assertions: true,
            opt_level: "0".to_string(),
            features: vec!["on".to_string()],
            command_index: 0,
            fresh: false,
        }
    }

    #[test]
    fn builds_units_from_cargo_messages_and_matches_dep_file() {
        let root = fixture_root("build");
        let deps = root.join("target/debug/deps");
        let dep_file = deps.join("fixture_consumer-0123456789abcdef.d");
        fs::write(&dep_file, "x:\n").expect("write dep fixture");
        let owned: HashSet<PathBuf> = HashSet::from([dep_file.clone()]);
        let artifacts = vec![artifact(&root, dep_file.clone())];
        let units = build_observed_units(
            &root,
            &deps,
            &[package("crates/consumer", "fixture-consumer")],
            &artifacts,
            &[],
            &WrapperScope {
                observe_dir: &root.join("empty-observe"),
                owned_dep_files: &owned,
                group_dep_files: &owned,
            },
        )
        .expect("build observed units");
        let unit = units.for_dep_file(&dep_file).expect("observed unit matches");
        assert_eq!(unit.features, vec!["on".to_string()]);
        assert!(unit.debug_assertions);
        assert_eq!(unit.package_name.as_deref(), Some("fixture-consumer"));
        assert!(units.for_dep_file(std::path::Path::new("/nonexistent.d")).is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_wrapper_record_conflicting_with_cargo_artifact_facts() {
        let root = fixture_root("conflict");
        let deps = root.join("target/debug/deps");
        let dep_file = deps.join("fixture_consumer-0123456789abcdef.d");
        fs::write(&dep_file, "x:\n").expect("write dep fixture");
        let observe = root.join("observe");
        fs::create_dir_all(&observe).expect("create observe");
        let canonical = fs::canonicalize(&dep_file).expect("canonical dep");
        let record = serde_json::json!({
            "dep_file": canonical.to_string_lossy(),
            "dep_digest": super::dep_info_digest(b"x:\n"),
            "package_name": "fixture-consumer",
            "cfgs": ["feature=\"on\""],
            "debug_assertions": true,
            "test_unit": true,
            "proc_macro": false,
            "target_features": {},
        });
        fs::write(observe.join("zzz-forged.json"), record.to_string()).expect("write forged record");
        let owned: HashSet<PathBuf> = HashSet::from([dep_file.clone()]);
        let artifacts = vec![artifact(&root, dep_file.clone())];
        let error = build_observed_units(
            &root,
            &deps,
            &[package("crates/consumer", "fixture-consumer")],
            &artifacts,
            &[],
            &WrapperScope {
                observe_dir: &observe,
                owned_dep_files: &owned,
                group_dep_files: &owned,
            },
        )
        .err()
        .expect("conflicting record fails closed");
        assert!(error.contains("conflicts with Cargo artifact facts"), "{error}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn applies_build_script_cfgs_and_rejects_unattributable_records() {
        let root = fixture_root("bse");
        let deps = root.join("target/debug/deps");
        let dep_file = deps.join("fixture_consumer-0123456789abcdef.d");
        fs::write(&dep_file, "x:\n").expect("write dep fixture");
        let owned: HashSet<PathBuf> = HashSet::from([dep_file.clone()]);
        let artifacts = vec![artifact(&root, dep_file.clone())];
        let scripts = vec![CargoBuildScript {
            package_id: format!("path+file://{}#fixture-consumer@0.1.0", root.display()),
            cfgs: vec!["bs_cfg".to_string(), "test".to_string()],
            env: Vec::new(),
            out_dir: None,
            command_index: 0,
        }];
        let units = build_observed_units(
            &root,
            &deps,
            &[package("crates/consumer", "fixture-consumer")],
            &artifacts,
            &scripts,
            &WrapperScope {
                observe_dir: &root.join("empty-observe"),
                owned_dep_files: &owned,
                group_dep_files: &owned,
            },
        )
        .expect("build observed units");
        let unit = units.for_dep_file(&dep_file).expect("observed unit");
        assert!(unit.test_unit);
        assert!(unit.extra_flags.contains(&"bs_cfg".to_string()));
        assert!(unit.extra_flags.contains(&"test".to_string()));

        let observe = root.join("observe-unmatched");
        fs::create_dir_all(&observe).expect("create observe");
        fs::write(
            observe.join("zzz-unknown.json"),
            r#"{"dep_file":"/tmp/not-an-artifact-zzz.d","package_name":"x","cfgs":[],"debug_assertions":true,"test_unit":false,"proc_macro":false}"#,
        )
        .expect("write unmatched record");
        let error = build_observed_units(
            &root,
            &deps,
            &[package("crates/consumer", "fixture-consumer")],
            &artifacts,
            &scripts,
            &WrapperScope {
                observe_dir: &observe,
                owned_dep_files: &owned,
                group_dep_files: &owned,
            },
        )
        .err()
        .expect("unmatched record fails closed");
        assert!(error.contains("does not match any Cargo-reported artifact"), "{error}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn lookup_matches_dep_file_path() {
        let mut units = ObservedUnits::default();
        units.by_dep_file.insert(
            "/tmp/deps/fixture_consumer-0123.d".to_string(),
            ObservedUnit {
                features: vec!["default".to_string()],
                debug_assertions: true,
                ..ObservedUnit::default()
            },
        );
        assert!(
            units
                .for_dep_file(std::path::Path::new("/tmp/deps/fixture_consumer-0123.d"))
                .is_some()
        );
        assert!(units.for_dep_file(std::path::Path::new("/tmp/deps/other.d")).is_none());
    }
}
