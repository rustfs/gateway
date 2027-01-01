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

//! Dep-info integrity checks and shared build-depinfo helpers for the DTO path guard.
//!
//! Responsible for: deriving the Cargo unit dep-info files a profile must contain from its
//! `.fingerprint` directories, rejecting missing expected units, and cross-checking statically
//! active code-include targets against the dependencies observed in dep-info so rewritten dep-info
//! cannot hide an escape. Also hosts the profile-candidate, test-unit fallback, audit-completion,
//! and build-script OUT_DIR allowance helpers shared with `build_depinfo.rs`. NOT responsible for:
//! dep-info parsing, include scanning, or rustc invocation. Upstream: Cargo fingerprint
//! directories, dep-info dependency lists, and include-target facts. Downstream: `build_depinfo.rs`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::build_depinfo::WorldIncludeKey;
use super::build_includes::{IncludeTargets, is_include_target};
use super::depinfo_facts::{UnitFacts, UnitTargetKind};
use super::depinfo_scan::anchored_out_dir;
use super::paths::{dependency_allowed, direct_generated_non_dto, path_to_slash};
use super::profile_cfgs::CfgWorld;

pub(super) fn candidate_profiles(dir_profile: &str, kind: UnitTargetKind) -> Vec<String> {
    match dir_profile {
        "debug" => match kind {
            UnitTargetKind::Bench => vec!["bench".to_string(), "release".to_string(), "dev".to_string()],
            _ => vec!["test".to_string(), "dev".to_string()],
        },
        "release" => match kind {
            UnitTargetKind::Test => vec!["test".to_string(), "bench".to_string(), "release".to_string()],
            UnitTargetKind::Bench => vec!["bench".to_string(), "release".to_string()],
            _ => vec!["release".to_string()],
        },
        other => vec![other.to_string()],
    }
}

pub(super) fn fallback_test_unit(
    unit_kind: UnitTargetKind,
    unit_facts: Option<&UnitFacts>,
    build_script_worlds: Option<&Vec<CfgWorld>>,
) -> bool {
    let rust_test = unit_facts
        .and_then(|unit| unit.extra.as_ref())
        .is_some_and(|extra| extra.flags.contains("test"));
    let build_script_test = unit_kind != UnitTargetKind::BuildScript
        && build_script_worlds.is_some_and(|worlds| worlds.iter().any(|(flags, _)| flags.contains("test")));
    unit_kind.is_test() || rust_test || build_script_test
}

pub(super) type SortedCfgWorld = (Vec<String>, Vec<String>);

pub(super) fn sorted_worlds(worlds: &[CfgWorld]) -> Vec<SortedCfgWorld> {
    let mut sorted: Vec<SortedCfgWorld> = worlds
        .iter()
        .map(|(flags, values)| {
            let mut sorted_flags: Vec<String> = flags.iter().cloned().collect();
            sorted_flags.sort();
            let mut sorted_values: Vec<String> = values.iter().cloned().collect();
            sorted_values.sort();
            (sorted_flags, sorted_values)
        })
        .collect();
    sorted.sort();
    sorted.dedup();
    sorted
}

/// True when any unit world statically contains a code-include target that would be an escape;
/// this cheap check avoids rescanning per-unit sources for ordinary crates.
pub(super) fn has_static_escape_candidate(
    root: &Path,
    crate_rel: &str,
    allow_excluded: bool,
    test_context: bool,
    worlds: &[WorldIncludeKey],
    include_cache: &HashMap<WorldIncludeKey, IncludeTargets>,
) -> bool {
    for key in worlds {
        let Some(targets) = include_cache.get(key) else {
            continue;
        };
        for target_key in targets.code.keys() {
            let target_path = Path::new(target_key);
            let filesystem = if target_path.is_absolute() {
                target_path.to_path_buf()
            } else {
                root.join(target_path)
            };
            let Ok(actual) = fs::canonicalize(&filesystem) else {
                continue;
            };
            let actual_rel = actual.strip_prefix(root).ok().and_then(path_to_slash);
            if !is_include_target(&targets.code, target_key, actual_rel.as_deref().unwrap_or(""), crate_rel, test_context) {
                continue;
            }
            if actual_rel.as_deref().is_some_and(|rel| {
                dependency_allowed(crate_rel, target_key, rel, allow_excluded) || direct_generated_non_dto(target_key, rel)
            }) {
                continue;
            }
            return true;
        }
    }
    false
}

pub(super) fn manifest_package_version(root: &Path, crate_rel: &str) -> String {
    fs::read_to_string(root.join(crate_rel).join("Cargo.toml"))
        .ok()
        .and_then(|text| super::toml_lite::parse(&text).ok())
        .and_then(|table| {
            table
                .get_table("package")
                .and_then(|package| package.get_str("version").map(str::to_string))
        })
        .unwrap_or_default()
}

pub(super) fn finish_audit(audited_units: usize, issues: Vec<String>, deps_dir: &Path) -> Result<Vec<String>, String> {
    if audited_units == 0 && issues.is_empty() {
        return Err(format!(
            "no workspace crate source units found in {}; build the workspace before running this audit",
            deps_dir.display()
        ));
    }
    Ok(issues)
}

pub(super) fn build_script_out_dir_allowed(
    actual: &Path,
    package_name: &str,
    layout_root: &Path,
    profile_name: Option<&str>,
    allowed_out_dirs: Option<&HashSet<PathBuf>>,
) -> bool {
    let Some(allowed) = allowed_out_dirs else {
        return false;
    };
    if package_name.is_empty() {
        return false;
    }
    let Ok(relative) = actual.strip_prefix(layout_root) else {
        return false;
    };
    let Some(relative) = path_to_slash(relative) else {
        return false;
    };
    if anchored_out_dir(&relative, package_name, profile_name).is_none() {
        return false;
    }
    allowed.iter().any(|directory| actual.starts_with(directory))
}

/// Derives the dep-info files Cargo should have produced for every fingerprint recorded in the
/// profile directory and reports any that are missing. A build script deleting its own
/// `build_script_*.d` or a unit dep-info removed after compilation is therefore rejected.
pub(super) fn expected_dep_info_issues(profile_root: &Path, deps_dir: &Path) -> Vec<String> {
    let fingerprint_root = profile_root.join(".fingerprint");
    let Ok(entries) = fs::read_dir(&fingerprint_root) else {
        return Vec::new();
    };
    let mut issues = Vec::new();
    let mut seen = HashSet::new();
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
        let Ok(json_entries) = fs::read_dir(entry.path()) else {
            continue;
        };
        for json_entry in json_entries.flatten() {
            let file_name = json_entry.file_name().to_string_lossy().into_owned();
            let Some(stem) = file_name.strip_suffix(".json") else {
                continue;
            };
            if stem.starts_with("run-") {
                continue;
            }
            let Some(candidates) = expected_dep_candidates(profile_root, deps_dir, package_name, hash, stem) else {
                continue;
            };
            if candidates.iter().any(|candidate| candidate.is_file()) {
                continue;
            }
            let expected = candidates
                .first()
                .map(|candidate| candidate.display().to_string())
                .unwrap_or_default();
            let message = format!(
                "expected Cargo dep-info {expected} for fingerprint {dir_name}/{file_name} is missing; build the unit or audit an authentic build before trusting dep-info"
            );
            if seen.insert(message.clone()) {
                issues.push(message);
            }
        }
    }
    issues.sort();
    issues
}

fn expected_dep_candidates(
    profile_root: &Path,
    deps_dir: &Path,
    package_name: &str,
    hash: &str,
    stem: &str,
) -> Option<Vec<PathBuf>> {
    if let Some(target) = stem.strip_prefix("build-script-") {
        let dep_name = target.replace('-', "_");
        return Some(vec![
            profile_root
                .join("build")
                .join(format!("{package_name}-{hash}"))
                .join(format!("{dep_name}-{hash}.d")),
        ]);
    }
    let example = stem.starts_with("test-example-") || stem.starts_with("example-");
    let target = [
        ("test-integration-test-", "test"),
        ("test-bench-", "bench"),
        ("test-example-", "example"),
        ("test-bin-", "bin"),
        ("test-lib-", "lib"),
        ("bench-", "bench"),
        ("example-", "example"),
        ("bin-", "bin"),
        ("lib-", "lib"),
    ]
    .iter()
    .find_map(|(prefix, kind)| stem.strip_prefix(prefix).map(|rest| (rest.replace('-', "_"), *kind)))?;
    let dep_file = format!("{}-{hash}.d", target.0);
    let mut candidates = vec![deps_dir.join(&dep_file)];
    if example || target.1 == "example" {
        candidates.push(profile_root.join("examples").join(&dep_file));
    }
    Some(candidates)
}

pub(super) struct StaticIncludeCheck<'a> {
    pub(super) label: &'a str,
    pub(super) unit_root: &'a str,
    pub(super) root: &'a Path,
    pub(super) crate_rel: &'a str,
    pub(super) allow_excluded: bool,
    pub(super) test_context: bool,
    pub(super) worlds: &'a [Rc<IncludeTargets>],
    pub(super) present_actual: &'a HashSet<PathBuf>,
}

/// Cross-checks code-include targets that are actively outside the crate in every world of this
/// unit against the dep-info dependencies. The worlds are scanned from the unit's own dep-info
/// source files, so targets in other targets of the crate cannot create false positives. A daemon
/// that removes a dependency token after the compile is detected because the statically required
/// target is no longer listed.
pub(super) fn static_code_include_missing_issues(check: &StaticIncludeCheck<'_>) -> Vec<String> {
    let mut intersection: Option<BTreeSet<(PathBuf, String)>> = None;
    for targets in check.worlds {
        let targets = targets.as_ref();
        let mut current: BTreeSet<(PathBuf, String)> = BTreeSet::new();
        for target_key in targets.code.keys() {
            let target_path = Path::new(target_key);
            let filesystem = if target_path.is_absolute() {
                target_path.to_path_buf()
            } else {
                check.root.join(target_path)
            };
            let Ok(actual) = fs::canonicalize(&filesystem) else {
                continue;
            };
            let actual_rel = actual.strip_prefix(check.root).ok().and_then(path_to_slash);
            if !is_include_target(
                &targets.code,
                target_key,
                actual_rel.as_deref().unwrap_or(""),
                check.crate_rel,
                check.test_context,
            ) {
                continue;
            }
            if actual_rel.as_deref().is_some_and(|rel| {
                dependency_allowed(check.crate_rel, target_key, rel, check.allow_excluded)
                    || direct_generated_non_dto(target_key, rel)
            }) {
                continue;
            }
            current.insert((actual, target_key.clone()));
        }
        intersection = Some(match intersection {
            None => current,
            Some(previous) => previous.intersection(&current).cloned().collect(),
        });
    }
    let mut issues = Vec::new();
    for (actual, target_key) in intersection.unwrap_or_default() {
        if !check.present_actual.contains(&actual) {
            issues.push(format!(
                "{}: {}: static code include target {} is missing from dep-info; dep-info was modified or incomplete",
                check.label, check.unit_root, target_key
            ));
        }
    }
    issues
}
