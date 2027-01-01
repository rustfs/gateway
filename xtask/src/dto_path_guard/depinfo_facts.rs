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

//! Cargo fingerprint and rustflags fact extraction for dep-info auditing.
//!
//! Responsible for: reading Cargo `.fingerprint` JSON metadata, feature sets, and rustflags cfg
//! facts per unit hash. NOT responsible for: dep-info parsing, dependency policy, or include scans.
//! Upstream: Cargo fingerprint directories. Downstream: `build_depinfo.rs`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use super::package_scan::PackageInfo;
use super::rustc_flags::{parse_rustc_arguments, shell_split};
use super::token_util::parse_cfg_argument;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UnitTargetKind {
    Lib,
    Test,
    Bench,
    BuildScript,
    Other,
}

impl UnitTargetKind {
    pub(super) fn is_test(self) -> bool {
        matches!(self, Self::Test | Self::Bench)
    }
}

pub(super) fn package_crate_map(root: &Path, packages: &[PackageInfo]) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = packages
        .iter()
        .map(|package| (package.name.clone(), package.crate_rel.clone()))
        .collect();
    let Ok(entries) = fs::read_dir(root.join("crates")) else {
        return map;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() || !path.join("Cargo.toml").is_file() {
            continue;
        }
        let Some(dir_name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let crate_rel = format!("crates/{dir_name}");
        if map.values().any(|known| known == &crate_rel) {
            continue;
        }
        if let Some(name) = super::proc_macro_deps::manifest_package_name(root, &crate_rel) {
            map.entry(name).or_insert(crate_rel);
        }
    }
    map
}

fn target_kind_from_file_name(name: &str) -> Option<UnitTargetKind> {
    let name = name.strip_suffix(".json")?;
    if name.starts_with("test-bench-") || name.starts_with("bench-") {
        Some(UnitTargetKind::Bench)
    } else if name.starts_with("test-") {
        Some(UnitTargetKind::Test)
    } else if name.starts_with("build-script-") || name.starts_with("run-build-script-") {
        Some(UnitTargetKind::BuildScript)
    } else if name.starts_with("lib-") {
        Some(UnitTargetKind::Lib)
    } else if name.starts_with("bin-") || name.starts_with("example-") {
        Some(UnitTargetKind::Other)
    } else {
        None
    }
}

fn kind_priority(kind: UnitTargetKind) -> u8 {
    match kind {
        UnitTargetKind::Bench => 5,
        UnitTargetKind::Test => 4,
        UnitTargetKind::BuildScript => 3,
        UnitTargetKind::Lib => 2,
        UnitTargetKind::Other => 1,
    }
}

pub(super) fn unit_target_kind(dep_file: &Path) -> UnitTargetKind {
    let Some(stem) = dep_file.file_stem().and_then(|stem| stem.to_str()) else {
        return UnitTargetKind::Other;
    };
    let Some((_, hash)) = stem.rsplit_once('-') else {
        return UnitTargetKind::Other;
    };
    let Some(profile_dir) = dep_file.parent().and_then(|parent| {
        let mut current = Some(parent);
        while let Some(directory) = current {
            if directory.join(".fingerprint").is_dir() {
                return Some(directory);
            }
            current = directory.parent();
        }
        None
    }) else {
        return UnitTargetKind::Other;
    };
    let Ok(entries) = fs::read_dir(profile_dir.join(".fingerprint")) else {
        return UnitTargetKind::Other;
    };
    let mut best: Option<UnitTargetKind> = None;
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().ends_with(&format!("-{hash}")) {
            continue;
        }
        let Ok(files) = fs::read_dir(entry.path()) else {
            continue;
        };
        for file in files.flatten() {
            let name = file.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Some(kind) = target_kind_from_file_name(name)
                && best.is_none_or(|current| kind_priority(kind) > kind_priority(current))
            {
                best = Some(kind);
            }
        }
    }
    best.unwrap_or(UnitTargetKind::Other)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub(super) struct ExtraCfgs {
    pub(super) flags: BTreeSet<String>,
    pub(super) values: BTreeSet<String>,
    pub(super) debug_assertions: Option<bool>,
    pub(super) opt_level: Option<String>,
    pub(super) target_features: BTreeMap<String, bool>,
    pub(super) target_cpu: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub(super) struct SortedExtraCfgs {
    pub(super) flags: Vec<String>,
    pub(super) values: Vec<String>,
    pub(super) debug_assertions: Option<bool>,
    pub(super) target_features: BTreeMap<String, bool>,
    pub(super) target_cpu: Option<String>,
}

impl ExtraCfgs {
    pub(super) fn sorted(&self) -> SortedExtraCfgs {
        SortedExtraCfgs {
            flags: self.flags.iter().cloned().collect(),
            values: self.values.iter().cloned().collect(),
            debug_assertions: self.debug_assertions,
            target_features: self.target_features.clone(),
            target_cpu: self.target_cpu.clone(),
        }
    }
}

pub(super) struct FeatureFacts {
    pub(super) by_crate: HashMap<String, Option<HashSet<String>>>,
    pub(super) by_crate_cfgs: HashMap<String, Option<ExtraCfgs>>,
    pub(super) by_hash: HashMap<String, UnitFacts>,
}

#[derive(Clone)]
pub(super) struct UnitFacts {
    pub(super) features: Option<BTreeSet<String>>,
    pub(super) extra: Option<ExtraCfgs>,
    pub(super) build_override_profile: bool,
}

#[derive(Default)]
struct ObservedUnit {
    feature_sets: BTreeSet<BTreeSet<String>>,
    extra_sets: BTreeSet<ExtraCfgs>,
    profile_hash: Option<u64>,
}

fn parse_rustflags_extra_cfgs(value: Option<&serde_json::Value>) -> Option<ExtraCfgs> {
    // Cargo stores fingerprint rustflags as an argv token array; never join and re-split it,
    // because a `--cfg` value such as `foo="a b"` is a single token that contains a space.
    let raw_flags: Vec<String> = match value {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(serde_json::Value::String(text)) => {
            if text.contains('\u{1f}') {
                text.split('\u{1f}')
                    .filter(|part| !part.is_empty())
                    .map(str::to_string)
                    .collect()
            } else {
                shell_split(text)
            }
        }
        _ => Vec::new(),
    };
    let facts = parse_rustc_arguments(&raw_flags);
    let mut extra = ExtraCfgs {
        opt_level: facts.opt_level,
        target_features: facts.target_features,
        target_cpu: facts.target_cpu,
        ..ExtraCfgs::default()
    };
    for cfg in &facts.cfgs {
        parse_cfg_argument(cfg, &mut extra.flags, &mut extra.values);
    }
    if let Some(explicit) = facts.debug_assertions {
        extra.debug_assertions = Some(explicit);
    }
    Some(extra)
}

type ObservedCrateMap = HashMap<String, HashMap<String, ObservedUnit>>;

fn feature_sets_by_crate_hash(root: &Path, deps_dir: &Path, packages: &[PackageInfo]) -> (ObservedCrateMap, HashSet<u64>) {
    let package_crates = package_crate_map(root, packages);
    let mut observed: ObservedCrateMap = HashMap::new();
    let mut build_script_profiles: HashSet<u64> = HashSet::new();
    let Some(fingerprint_dir) = deps_dir.parent().map(|profile| profile.join(".fingerprint")) else {
        return (observed, build_script_profiles);
    };
    let Ok(entries) = fs::read_dir(&fingerprint_dir) else {
        return (observed, build_script_profiles);
    };
    for entry in entries.flatten() {
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        let Some((package_name, hash)) = dir_name.rsplit_once('-') else {
            continue;
        };
        if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let Some(crate_rel) = package_crates.get(package_name).map(String::as_str) else {
            continue;
        };
        let Ok(json_entries) = fs::read_dir(entry.path()) else {
            continue;
        };
        for json_entry in json_entries.flatten() {
            let path = json_entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                continue;
            }
            let file_name = path.file_name().and_then(|name| name.to_str()).unwrap_or("").to_string();
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            let profile_hash = value.get("profile").and_then(serde_json::Value::as_u64);
            if file_name.starts_with("build-script-")
                && let Some(profile_hash) = profile_hash
            {
                build_script_profiles.insert(profile_hash);
            }
            let features = match value.get("features") {
                Some(serde_json::Value::Array(items)) => items
                    .iter()
                    .map(serde_json::Value::as_str)
                    .map(|feature| feature.map(str::to_string))
                    .collect::<Option<BTreeSet<String>>>(),
                Some(serde_json::Value::String(text)) => serde_json::from_str::<Vec<String>>(text)
                    .ok()
                    .map(|features| features.into_iter().collect::<BTreeSet<String>>()),
                _ => None,
            };
            let extra = parse_rustflags_extra_cfgs(value.get("rustflags"));
            if features.is_none() && extra.is_none() {
                continue;
            }
            let unit = observed
                .entry(crate_rel.to_string())
                .or_default()
                .entry(hash.to_string())
                .or_default();
            if profile_hash.is_some() {
                unit.profile_hash = profile_hash;
            }
            if let Some(features) = features {
                unit.feature_sets.insert(features);
            }
            if let Some(extra) = extra {
                unit.extra_sets.insert(extra);
            }
        }
    }
    (observed, build_script_profiles)
}

pub(super) fn package_feature_facts(root: &Path, deps_dir: &Path, packages: &[PackageInfo]) -> FeatureFacts {
    let (observed, build_script_profiles) = feature_sets_by_crate_hash(root, deps_dir, packages);
    let mut by_crate: HashMap<String, Option<HashSet<String>>> = HashMap::new();
    let mut by_crate_cfgs: HashMap<String, Option<ExtraCfgs>> = HashMap::new();
    let mut by_hash: HashMap<String, UnitFacts> = HashMap::new();
    for (crate_rel, hashes) in observed {
        let mut all_feature_sets: BTreeSet<BTreeSet<String>> = BTreeSet::new();
        let mut all_extra_sets: BTreeSet<ExtraCfgs> = BTreeSet::new();
        for (hash, unit) in &hashes {
            all_feature_sets.extend(unit.feature_sets.iter().cloned());
            all_extra_sets.extend(unit.extra_sets.iter().cloned());
            let features = if unit.feature_sets.len() == 1 {
                unit.feature_sets.iter().next().cloned()
            } else {
                None
            };
            let extra = if unit.extra_sets.len() == 1 {
                unit.extra_sets.iter().next().cloned()
            } else {
                None
            };
            let entry = UnitFacts {
                features,
                extra,
                build_override_profile: unit
                    .profile_hash
                    .is_some_and(|profile| build_script_profiles.contains(&profile)),
            };
            if by_hash.insert(hash.clone(), entry).is_some() {
                by_hash.insert(
                    hash.clone(),
                    UnitFacts {
                        features: None,
                        extra: None,
                        build_override_profile: false,
                    },
                );
            }
        }
        let features = if all_feature_sets.len() == 1 {
            all_feature_sets
                .into_iter()
                .next()
                .map(|set| set.into_iter().collect::<HashSet<String>>())
        } else {
            None
        };
        let cfgs = if all_extra_sets.len() == 1 {
            all_extra_sets.into_iter().next()
        } else {
            None
        };
        by_crate.insert(crate_rel.clone(), features);
        by_crate_cfgs.insert(crate_rel, cfgs);
    }
    FeatureFacts {
        by_crate,
        by_crate_cfgs,
        by_hash,
    }
}

pub(super) fn dep_file_hash(dep_file: &Path) -> Option<&str> {
    let stem = dep_file.file_stem()?.to_str()?;
    let (_, hash) = stem.rsplit_once('-')?;
    (hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(hash)
}
