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

//! Real Cargo-build dep-info audit for the DTO package boundary.
//!
//! Responsible for: reading Cargo's `.d` files from a real workspace build, classifying every
//! dependency of each crate source unit, ignoring active owning-crate data includes (excluding
//! dead-cfg, test-only and generated/dto targets) and generated non-dto `include!` targets, and
//! reporting escapes outside the crate and allowed generated mounts.
//! NOT responsible for: running Cargo, static rustc probes, or package-list checks. This pass
//! observes what proc macros and the actual build configuration really expanded into. Upstream:
//! `target/**/deps/*.d` from a Cargo build or test. Downstream: `check-dto-build-depinfo`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::build_includes::{collect_include_targets_for_target, is_include_target};
use super::cfg_polarity::TargetCfg;
use super::depinfo_scan::{collect_build_script_dep_files, collect_profile_dep_files, crate_out_dir_dependency};
use super::package_scan::{PackageInfo, load_packages};
use super::paths::{
    crate_dir_for, dependency_allowed, direct_generated_non_dto, is_excluded_crate_subpath, is_under, lexical_climbs_above_crate,
    normalize_components, path_to_slash, target_matches, test_support_allowed,
};
use super::probe::parse_dep_info;
use super::profile_cfgs::{build_script_cfgs, profile_debug_assertions, profile_debug_assertions_for};

pub(super) fn command(args: &[String]) -> ExitCode {
    let [root, deps_dir] = args else {
        eprintln!("usage: cargo xtask check-dto-build-depinfo <repository-root> <cargo-deps-directory>");
        return ExitCode::from(2);
    };
    match run(Path::new(root), Path::new(deps_dir)) {
        Ok(issues) if issues.is_empty() => ExitCode::SUCCESS,
        Ok(issues) => {
            for issue in issues {
                eprintln!("{issue}");
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("check-dto-build-depinfo: {error}");
            ExitCode::FAILURE
        }
    }
}

pub(super) fn run(root: &Path, deps_dir: &Path) -> Result<Vec<String>, String> {
    run_filtered(root, deps_dir, None)
}

pub(super) fn run_filtered(
    root: &Path,
    deps_dir: &Path,
    allowed_dep_files: Option<&HashSet<PathBuf>>,
) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    let deps_dir = fs::canonicalize(deps_dir).map_err(|error| format!("cannot resolve Cargo deps directory: {error}"))?;
    if !deps_dir.is_dir() {
        return Err(format!("{} is not a directory", deps_dir.display()));
    }
    let packages = load_packages(&root)?;
    let tracked = super::tracked_files(&root)?;
    let facts = package_feature_facts(&deps_dir, &packages);
    let build_script_cfgs = build_script_cfgs(&deps_dir, &packages);
    let base_target_cfg = TargetCfg::from_rustc_target(target_triple_from_deps_dir(&deps_dir).as_deref())?;
    let mut baseline_cfg = base_target_cfg;
    baseline_cfg.set_debug_assertions(profile_debug_assertions(&root, &deps_dir));
    for (crate_rel, features) in &facts.by_crate {
        baseline_cfg.set_crate_features(crate_rel, features.clone());
    }
    for (crate_rel, cfgs) in &facts.by_crate_cfgs {
        if let Some((flags, values, debug_assertions)) = cfgs {
            baseline_cfg.set_crate_extra_cfgs(crate_rel, flags.clone(), values.clone());
            if let Some(enabled) = debug_assertions {
                baseline_cfg.set_debug_assertions(*enabled);
            }
        }
    }
    for (crate_rel, (flags, values)) in &build_script_cfgs {
        baseline_cfg.extend_crate_extra_cfgs(crate_rel, flags, values);
    }
    let sources: Vec<String> = tracked
        .sources
        .iter()
        .chain(tracked.excluded.iter())
        .chain(tracked.generated_sources.iter())
        .chain(tracked.extra_sources.iter())
        .chain(tracked.support_sources.iter())
        .cloned()
        .collect();
    let baseline_key: UnitIncludeKey = (None, None, None);
    let mut include_cache: HashMap<UnitIncludeKey, super::build_includes::IncludeTargets> = HashMap::new();
    include_cache.insert(
        baseline_key.clone(),
        collect_include_targets_for_target(&root, sources.iter(), &baseline_cfg)?,
    );
    let mut dep_files = Vec::new();
    for entry in
        fs::read_dir(&deps_dir).map_err(|error| format!("cannot read Cargo deps directory {}: {error}", deps_dir.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot read Cargo deps entry: {error}"))?;
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) == Some("d") {
            dep_files.push(path);
        }
    }
    if deps_dir.file_name().and_then(|name| name.to_str()) == Some("deps")
        && let Some(profile_dir) = deps_dir.parent()
        && profile_dir.join(".fingerprint").is_dir()
    {
        collect_build_script_dep_files(&profile_dir.join("build"), 0, &mut dep_files);
        collect_profile_dep_files(&profile_dir.join("examples"), 0, &mut dep_files);
    }
    dep_files.sort();
    dep_files.dedup();
    if let Some(allowed) = allowed_dep_files {
        dep_files.retain(|dep_file| allowed.contains(dep_file));
    }
    if dep_files.is_empty() {
        return Err(format!(
            "no Cargo dep-info files found in {}; build the workspace before running this audit",
            deps_dir.display()
        ));
    }
    let mut issues = Vec::new();
    let mut seen = HashSet::new();
    let mut audited_units = 0usize;
    for dep_file in dep_files {
        let name = dep_file
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("dep-info")
            .to_string();
        let text = match fs::read_to_string(&dep_file) {
            Ok(text) => text,
            Err(error) => {
                push_issue(&mut issues, &mut seen, format!("{name}: cannot read dep-info: {error}"));
                continue;
            }
        };
        let dependencies = match parse_dep_info(&text) {
            Ok(dependencies) => dependencies,
            Err(detail) => {
                push_issue(&mut issues, &mut seen, format!("{name}: {detail}"));
                continue;
            }
        };
        let Some(unit_root_raw) = dependencies.first() else {
            continue;
        };
        let unit_root = match dependency_paths(&root, unit_root_raw) {
            Some(paths) => paths,
            None => continue,
        };
        let Some(unit_root_lexical) = unit_root.lexical.as_deref() else {
            continue;
        };
        let Some(crate_rel) = crate_dir_for(unit_root_lexical) else {
            continue;
        };
        let unit_key = unit_include_key(&dep_file, &crate_rel, &facts);
        if let Some(key) = &unit_key
            && !include_cache.contains_key(key)
        {
            let unit_facts = dep_file_hash(&dep_file).and_then(|hash| facts.by_hash.get(hash));
            let mut unit_cfg = baseline_cfg.clone();
            if is_test_unit(&dep_file) {
                unit_cfg.set_debug_assertions(profile_debug_assertions_for(&root, "test"));
            }
            let unit_features = unit_facts
                .and_then(|unit| unit.features.as_ref())
                .map(|features| features.iter().cloned().collect::<HashSet<String>>());
            unit_cfg.set_crate_features(&crate_rel, unit_features);
            if let Some(extra) = unit_facts.and_then(|unit| unit.extra.as_ref()) {
                unit_cfg.set_crate_extra_cfgs(
                    &crate_rel,
                    extra.flags.iter().cloned().collect(),
                    extra.values.iter().cloned().collect(),
                );
                if let Some(enabled) = extra.debug_assertions {
                    unit_cfg.set_debug_assertions(enabled);
                }
            }
            if let Some((flags, values)) = build_script_cfgs.get(&crate_rel) {
                unit_cfg.extend_crate_extra_cfgs(&crate_rel, flags, values);
            }
            include_cache.insert(key.clone(), collect_include_targets_for_target(&root, sources.iter(), &unit_cfg)?);
        }
        let selected_key = unit_key.unwrap_or_else(|| baseline_key.clone());
        let includes = include_cache
            .get(&selected_key)
            .ok_or_else(|| format!("missing include target cache for {name}"))?;
        let excluded_root = is_excluded_crate_subpath(unit_root_lexical, &crate_rel);
        let test_unit = is_test_unit(&dep_file);
        let allow_excluded = test_unit || excluded_root;
        let test_context = test_unit || excluded_root;
        if !unit_root.filesystem.exists() {
            // A Cargo target cache can retain dep-info for a source removed in a later revision.
            continue;
        }
        let resolved_dependencies: Vec<Option<DependencyPath>> =
            dependencies.iter().map(|raw| dependency_paths(&root, raw)).collect();
        if let Some((index, dependency)) = resolved_dependencies
            .iter()
            .enumerate()
            .find(|(_, dependency)| dependency.as_ref().is_none_or(|dependency| dependency.actual.is_none()))
        {
            let raw = dependencies.get(index).map(String::as_str).unwrap_or("<unknown>");
            let _ = dependency;
            push_issue(
                &mut issues,
                &mut seen,
                format!("{name}: {unit_root_lexical}: dependency {raw} is missing; rebuild before auditing"),
            );
            continue;
        }
        if let Ok(dep_modified) = fs::metadata(&dep_file).and_then(|metadata| metadata.modified())
            && let Some(stale) = resolved_dependencies.iter().flatten().find(|dependency| {
                fs::metadata(&dependency.filesystem)
                    .and_then(|metadata| metadata.modified())
                    .is_ok_and(|modified| modified > dep_modified)
            })
        {
            // Source files changed after this cached dep-info was written; Cargo has not rebuilt it
            // in this configuration, so it cannot describe the current tree. Fail closed instead
            // of silently skipping a crate unit.
            push_issue(
                &mut issues,
                &mut seen,
                format!(
                    "{name}: {unit_root_lexical}: dep-info is older than {}; rebuild before auditing",
                    stale.raw
                ),
            );
            continue;
        }
        let Some(unit_root_actual_rel) = unit_root
            .actual
            .as_deref()
            .and_then(|actual| actual.strip_prefix(&root).ok())
            .and_then(path_to_slash)
        else {
            continue;
        };
        if !dependency_allowed(&crate_rel, unit_root_lexical, &unit_root_actual_rel, allow_excluded) {
            push_issue(
                &mut issues,
                &mut seen,
                format!(
                    "{name}: {unit_root_lexical}: target source resolves to {unit_root_actual_rel}, outside crate directory {crate_rel} and the allowed generated mounts"
                ),
            );
            continue;
        }
        audited_units += 1;
        for dependency in resolved_dependencies.into_iter().flatten() {
            let Some(actual) = dependency.actual else {
                continue;
            };
            let actual_rel = match actual.strip_prefix(&root).ok().and_then(path_to_slash) {
                Some(actual_rel) => actual_rel,
                None => {
                    push_issue(
                        &mut issues,
                        &mut seen,
                        format!(
                            "{name}: {unit_root_lexical}: loads {}, which resolves outside the repository to {}",
                            dependency.raw,
                            actual.display()
                        ),
                    );
                    continue;
                }
            };
            let lexical = dependency.lexical.clone().unwrap_or_else(|| dependency.raw.clone());
            if lexical == unit_root_lexical && actual_rel == unit_root_actual_rel {
                continue;
            }
            let data_candidate = !is_under(&lexical, "generated/dto")
                && !is_under(&actual_rel, "generated/dto")
                && !target_matches(&includes.blocked_code_targets, &lexical)
                && !target_matches(&includes.blocked_code_targets, &actual_rel)
                && is_include_target(&includes.data, &lexical, &actual_rel, &crate_rel, test_context);
            let rust_module_source = data_candidate
                && (lexical.ends_with(".rs") || actual_rel.ends_with(".rs") || is_rust_module_source(&dependency.filesystem));
            let data_target = data_candidate && !rust_module_source;
            let package_name = packages
                .iter()
                .find(|package| package.crate_rel == crate_rel)
                .map(|package| package.name.as_str())
                .unwrap_or("");
            if crate_out_dir_dependency(&actual_rel, package_name) {
                continue;
            }
            if Path::new(&dependency.raw).is_absolute() {
                let raw_has_parent = Path::new(&dependency.raw)
                    .components()
                    .any(|component| matches!(component, std::path::Component::ParentDir));
                let canonical_inside_crate =
                    actual.starts_with(root.join(&crate_rel)) && !raw_has_parent && is_under(&lexical, &crate_rel);
                if !(data_target && canonical_inside_crate) {
                    push_issue(
                        &mut issues,
                        &mut seen,
                        format!(
                            "{name}: {unit_root_lexical}: loads {}, which is an absolute dependency path; workspace sources must use relative paths",
                            dependency.raw
                        ),
                    );
                    continue;
                }
            }
            if is_cargo_manifest(&lexical, &actual_rel) {
                continue;
            }
            if data_target {
                continue;
            }
            let relative_raw = if Path::new(&dependency.raw).is_absolute() {
                Path::new(&dependency.raw)
                    .strip_prefix(&root)
                    .ok()
                    .and_then(path_to_slash)
                    .or_else(|| dependency.lexical.clone())
            } else {
                Some(dependency.raw.clone())
            };
            if crate_rel.starts_with("crates/")
                && relative_raw
                    .as_deref()
                    .is_some_and(|relative| lexical_climbs_above_crate(relative, &crate_rel))
                && is_under(&lexical, &crate_rel)
                && is_under(&actual_rel, &crate_rel)
                && !(dependency.lexical.as_deref() == Some("fuzz/support") || lexical.starts_with("fuzz/support/"))
                && !test_support_allowed(&lexical, &actual_rel)
                && !is_under(&lexical, "generated")
                && !is_under(&actual_rel, "generated")
            {
                push_issue(
                    &mut issues,
                    &mut seen,
                    format!("{name}: {unit_root_lexical}: loads {lexical}, which climbs above crate directory {crate_rel}"),
                );
                continue;
            }
            if direct_generated_non_dto(&lexical, &actual_rel)
                && is_include_target(&includes.code, &lexical, &actual_rel, &crate_rel, test_context)
                && !target_matches(&includes.blocked_code_targets, &lexical)
                && !target_matches(&includes.blocked_code_targets, &actual_rel)
            {
                continue;
            }
            if dependency_allowed(&crate_rel, &lexical, &actual_rel, allow_excluded)
                || (excluded_root && test_support_allowed(&lexical, &actual_rel))
            {
                continue;
            }
            push_issue(
                &mut issues,
                &mut seen,
                format!(
                    "{name}: {unit_root_lexical}: loads {lexical}, which resolves to {actual_rel}, outside crate directory {crate_rel} and the allowed generated mounts"
                ),
            );
        }
    }
    if audited_units == 0 {
        return Err(format!(
            "no workspace crate source units found in {}; build the workspace before running this audit",
            deps_dir.display()
        ));
    }
    Ok(issues)
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
struct ExtraCfgs {
    flags: BTreeSet<String>,
    values: BTreeSet<String>,
    debug_assertions: Option<bool>,
}

type CrateExtraCfgs = (HashSet<String>, HashSet<String>, Option<bool>);
type SortedExtraCfgs = (Vec<String>, Vec<String>, Option<bool>);
type UnitIncludeKey = (Option<String>, Option<Vec<String>>, Option<SortedExtraCfgs>);

struct FeatureFacts {
    by_crate: HashMap<String, Option<HashSet<String>>>,
    by_crate_cfgs: HashMap<String, Option<CrateExtraCfgs>>,
    by_hash: HashMap<String, UnitFacts>,
}

#[derive(Clone)]
struct UnitFacts {
    crate_rel: String,
    features: Option<BTreeSet<String>>,
    extra: Option<ExtraCfgs>,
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

fn package_feature_facts(deps_dir: &Path, packages: &[PackageInfo]) -> FeatureFacts {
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

fn dep_file_hash(dep_file: &Path) -> Option<&str> {
    let stem = dep_file.file_stem()?.to_str()?;
    let (_, hash) = stem.rsplit_once('-')?;
    (hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(hash)
}

fn unit_include_key(dep_file: &Path, crate_rel: &str, facts: &FeatureFacts) -> Option<UnitIncludeKey> {
    let ambiguous_features = facts.by_crate.get(crate_rel) == Some(&None);
    let ambiguous_cfgs = facts.by_crate_cfgs.get(crate_rel) == Some(&None);
    if !ambiguous_features && !ambiguous_cfgs {
        return None;
    }
    let hash = dep_file_hash(dep_file)?;
    let unit = facts.by_hash.get(hash)?;
    if unit.crate_rel != crate_rel {
        return None;
    }
    let features = unit.features.as_ref().map(|features| {
        let mut sorted: Vec<String> = features.iter().cloned().collect();
        sorted.sort();
        sorted
    });
    let extra = unit.extra.as_ref().map(|extra| {
        (
            extra.flags.iter().cloned().collect::<Vec<String>>(),
            extra.values.iter().cloned().collect::<Vec<String>>(),
            extra.debug_assertions,
        )
    });
    Some((Some(crate_rel.to_string()), features, extra))
}

fn target_triple_from_deps_dir(deps_dir: &Path) -> Option<String> {
    let parts: Vec<String> = deps_dir
        .components()
        .filter_map(|component| component.as_os_str().to_str().map(str::to_string))
        .collect();
    let target_index = parts.iter().rposition(|part| part == "target")?;
    let between: Vec<&String> = parts.get(target_index + 1..parts.len().saturating_sub(2))?.iter().collect();
    (between.len() == 1).then(|| between[0].clone())
}

pub(super) fn is_test_unit(dep_file: &Path) -> bool {
    let Some(stem) = dep_file.file_stem().and_then(|stem| stem.to_str()) else {
        return false;
    };
    let Some((_, hash)) = stem.rsplit_once('-') else {
        return false;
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
        return false;
    };
    let fingerprint = profile_dir.join(".fingerprint");
    let Ok(entries) = fs::read_dir(&fingerprint) else {
        return false;
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().ends_with(&format!("-{hash}")) {
            continue;
        }
        let Ok(files) = fs::read_dir(entry.path()) else {
            continue;
        };
        if files
            .flatten()
            .any(|file| file.file_name().to_string_lossy().starts_with("test-"))
        {
            return true;
        }
    }
    false
}

struct DependencyPath {
    raw: String,
    lexical: Option<String>,
    actual: Option<PathBuf>,
    filesystem: PathBuf,
}

fn dependency_paths(root: &Path, raw: &str) -> Option<DependencyPath> {
    let raw_path = Path::new(raw);
    let filesystem = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        root.join(raw_path)
    };
    let actual = fs::canonicalize(&filesystem).ok();
    let lexical = if raw_path.is_absolute() {
        raw_path.strip_prefix(root).ok().and_then(path_to_slash).or_else(|| {
            actual
                .as_deref()
                .and_then(|path| path.strip_prefix(root).ok())
                .and_then(path_to_slash)
        })
    } else {
        normalize_components(raw_path)
    };
    Some(DependencyPath {
        raw: raw.to_string(),
        lexical,
        actual,
        filesystem,
    })
}

fn is_cargo_manifest(lexical: &str, actual_rel: &str) -> bool {
    lexical == "Cargo.toml" || actual_rel == "Cargo.toml"
}

fn is_rust_module_source(path: &Path) -> bool {
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    super::rust_source::is_rust_source(&content)
}

fn push_issue(issues: &mut Vec<String>, seen: &mut HashSet<String>, message: String) {
    if seen.insert(message.clone()) {
        issues.push(message);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::is_test_unit;

    #[test]
    fn classifies_cargo_fingerprint_test_units() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let root = std::env::temp_dir().join(format!("dto-build-depinfo-test-{}-{nonce}", std::process::id()));
        let deps = root.join("target/debug/deps");
        let fingerprint = root.join("target/debug/.fingerprint/foo-abc123");
        fs::create_dir_all(&deps).expect("create deps directory");
        fs::create_dir_all(&fingerprint).expect("create fingerprint directory");
        let dep_file = deps.join("foo-abc123.d");
        fs::write(&dep_file, "foo.d: src/main.rs\n").expect("write dep-info fixture");
        fs::write(fingerprint.join("test-lib-foo.json"), "{}").expect("write test fingerprint");
        assert!(is_test_unit(&dep_file));
        fs::remove_file(fingerprint.join("test-lib-foo.json")).expect("remove test fingerprint");
        fs::write(fingerprint.join("lib-foo.json"), "{}").expect("write lib fingerprint");
        assert!(!is_test_unit(&dep_file));
        let missing = deps.join("bar-def456.d");
        assert!(!is_test_unit(&missing));
        fs::remove_dir_all(&root).expect("remove test fixture directory");
    }
}
