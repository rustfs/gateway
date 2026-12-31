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

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use super::package_scan::PackageInfo;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(super) struct ExtraCfgs {
    pub(super) flags: BTreeSet<String>,
    pub(super) values: BTreeSet<String>,
    pub(super) debug_assertions: Option<bool>,
}

pub(super) type CrateExtraCfgs = (HashSet<String>, HashSet<String>, Option<bool>);
pub(super) type SortedExtraCfgs = (Vec<String>, Vec<String>, Option<bool>);
pub(super) struct FeatureFacts {
    pub(super) by_crate: HashMap<String, Option<HashSet<String>>>,
    pub(super) by_crate_cfgs: HashMap<String, Option<CrateExtraCfgs>>,
    pub(super) by_hash: HashMap<String, UnitFacts>,
}

#[derive(Clone)]
pub(super) struct UnitFacts {
    pub(super) crate_rel: String,
    pub(super) features: Option<BTreeSet<String>>,
    pub(super) extra: Option<ExtraCfgs>,
}

#[derive(Default)]
struct ObservedUnit {
    feature_sets: BTreeSet<BTreeSet<String>>,
    extra_sets: BTreeSet<ExtraCfgs>,
}

fn parse_cfg_argument(argument: &str, extra: &mut ExtraCfgs) {
    if let Some((name, value)) = argument.split_once('=') {
        let value = value.trim().trim_matches('"');
        extra.values.insert(format!("{}={value}", name.trim()));
    } else if !argument.is_empty() {
        extra.flags.insert(argument.trim().to_string());
    }
}

fn parse_rustflags_extra_cfgs(value: Option<&serde_json::Value>) -> Option<ExtraCfgs> {
    let raw_flags: Vec<String> = match value {
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(serde_json::Value::String(text)) => vec![text.clone()],
        _ => Vec::new(),
    };
    let joined = raw_flags.join(" ");
    let args: Vec<&str> = joined.split_whitespace().collect();
    let mut extra = ExtraCfgs::default();
    let mut index = 0usize;
    while index < args.len() {
        let argument = args[index];
        if argument == "--cfg" {
            if let Some(next) = args.get(index + 1) {
                parse_cfg_argument(next, &mut extra);
                index += 2;
                continue;
            }
        } else if let Some(rest) = argument.strip_prefix("--cfg=") {
            parse_cfg_argument(rest, &mut extra);
        } else if let Some(rest) = argument.strip_prefix("-Cdebug-assertions=") {
            extra.debug_assertions = match rest {
                "on" | "true" | "yes" | "y" | "1" => Some(true),
                "off" | "false" | "no" | "n" | "0" => Some(false),
                _ => None,
            };
        } else if argument == "-C"
            && let Some(next) = args.get(index + 1)
            && let Some(rest) = next.strip_prefix("debug-assertions=")
        {
            extra.debug_assertions = match rest {
                "on" | "true" | "yes" | "y" | "1" => Some(true),
                "off" | "false" | "no" | "n" | "0" => Some(false),
                _ => None,
            };
            index += 1;
        }
        index += 1;
    }
    Some(extra)
}

fn feature_sets_by_crate_hash(deps_dir: &Path, packages: &[PackageInfo]) -> HashMap<String, HashMap<String, ObservedUnit>> {
    let package_crates: HashMap<&str, &str> = packages
        .iter()
        .map(|package| (package.name.as_str(), package.crate_rel.as_str()))
        .collect();
    let mut observed: HashMap<String, HashMap<String, ObservedUnit>> = HashMap::new();
    let Some(fingerprint_dir) = deps_dir.parent().map(|profile| profile.join(".fingerprint")) else {
        return observed;
    };
    let Ok(entries) = fs::read_dir(&fingerprint_dir) else {
        return observed;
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
        let Ok(json_entries) = fs::read_dir(entry.path()) else {
            continue;
        };
        for json_entry in json_entries.flatten() {
            let path = json_entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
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
            if let Some(features) = features {
                unit.feature_sets.insert(features);
            }
            if let Some(extra) = extra {
                unit.extra_sets.insert(extra);
            }
        }
    }
    observed
}

pub(super) fn package_feature_facts(deps_dir: &Path, packages: &[PackageInfo]) -> FeatureFacts {
    let observed = feature_sets_by_crate_hash(deps_dir, packages);
    let mut by_crate: HashMap<String, Option<HashSet<String>>> = HashMap::new();
    let mut by_crate_cfgs: HashMap<String, Option<CrateExtraCfgs>> = HashMap::new();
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
                crate_rel: crate_rel.clone(),
                features,
                extra,
            };
            if by_hash.insert(hash.clone(), entry).is_some() {
                by_hash.insert(
                    hash.clone(),
                    UnitFacts {
                        crate_rel: crate_rel.clone(),
                        features: None,
                        extra: None,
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
            all_extra_sets.into_iter().next().map(|extra| {
                (
                    extra.flags.into_iter().collect::<HashSet<String>>(),
                    extra.values.into_iter().collect::<HashSet<String>>(),
                    extra.debug_assertions,
                )
            })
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
