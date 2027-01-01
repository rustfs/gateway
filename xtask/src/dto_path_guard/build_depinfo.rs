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

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::time::SystemTime;

use super::build_includes::{IncludeTargets, collect_include_targets_for_target, is_include_target};
use super::cfg_polarity::TargetCfg;
use super::depinfo_facts::{ExtraCfgs, SortedExtraCfgs, UnitTargetKind, dep_file_hash, package_feature_facts, unit_target_kind};
use super::depinfo_integrity::{
    SortedCfgWorld, StaticIncludeCheck, expected_dep_info_issues, has_static_escape_candidate, sorted_worlds,
    static_code_include_missing_issues,
};
pub(super) use super::depinfo_integrity::{build_script_out_dir_allowed, candidate_profiles, fallback_test_unit, finish_audit};
use super::depinfo_scan::{
    DepInfoFormat, crate_sources_for, generated_sources_inert, is_uplifted_example_duplicate, parse_dep_info_detailed,
    rust_like_sources,
};
use super::depinfo_scan::{collect_build_script_dep_files, collect_profile_dep_files};
use super::observed_units::ObservedUnits;
use super::package_scan::load_packages;
use super::paths::{
    crate_dir_for, dependency_allowed, direct_generated_non_dto, is_excluded_crate_subpath, is_under, lexical_climbs_above_crate,
    normalize_components, path_to_slash, target_matches, test_support_allowed,
};
use super::proc_macro_deps::manifest_package_name;
use super::profile_cfgs::{ProfileResolver, build_script_cfgs};
use super::rustc_flags::resolve_debug_assertions;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub(super) struct WorldIncludeKey {
    crate_rel: String,
    features: Option<Vec<String>>,
    extra: Option<SortedExtraCfgs>,
    debug_assertions: bool,
    proc_macro: bool,
    build_script_world: Option<SortedCfgWorld>,
}

struct MergedIncludes {
    worlds: Vec<WorldIncludeKey>,
}

impl MergedIncludes {
    fn code(
        &self,
        cache: &HashMap<WorldIncludeKey, IncludeTargets>,
        lexical: &str,
        actual_rel: &str,
        crate_rel: &str,
        test_unit: bool,
    ) -> bool {
        self.worlds.iter().any(|key| {
            cache
                .get(key)
                .is_some_and(|targets| is_include_target(&targets.code, lexical, actual_rel, crate_rel, test_unit))
        })
    }

    fn data(
        &self,
        cache: &HashMap<WorldIncludeKey, IncludeTargets>,
        lexical: &str,
        actual_rel: &str,
        crate_rel: &str,
        test_unit: bool,
    ) -> bool {
        self.worlds.iter().any(|key| {
            cache
                .get(key)
                .is_some_and(|targets| is_include_target(&targets.data, lexical, actual_rel, crate_rel, test_unit))
        })
    }

    fn blocked(&self, cache: &HashMap<WorldIncludeKey, IncludeTargets>, lexical: &str, actual_rel: &str) -> bool {
        self.worlds.iter().any(|key| {
            cache.get(key).is_some_and(|targets| {
                target_matches(&targets.blocked_code_targets, lexical)
                    || target_matches(&targets.blocked_code_targets, actual_rel)
            })
        })
    }
}

pub(super) fn command(args: &[String]) -> ExitCode {
    let [root, deps_dir] = args else {
        eprintln!("usage: cargo xtask check-dto-build-depinfo <repository-root> <cargo-deps-directory>");
        return ExitCode::from(2);
    };
    super::finish("check-dto-build-depinfo", run(Path::new(root), Path::new(deps_dir)))
}

pub(super) fn run(root: &Path, deps_dir: &Path) -> Result<Vec<String>, String> {
    run_filtered(root, deps_dir, None)
}

pub(super) fn run_filtered(
    root: &Path,
    deps_dir: &Path,
    allowed_dep_files: Option<&HashSet<PathBuf>>,
) -> Result<Vec<String>, String> {
    run_filtered_with(root, deps_dir, allowed_dep_files, None, None, None, None)
}

pub(super) fn run_filtered_with(
    root: &Path,
    deps_dir: &Path,
    allowed_dep_files: Option<&HashSet<PathBuf>>,
    profile_override: Option<&str>,
    layout_root: Option<&Path>,
    allowed_out_dirs: Option<&HashSet<PathBuf>>,
    observed_units: Option<&ObservedUnits>,
) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    let deps_dir = fs::canonicalize(deps_dir).map_err(|error| format!("cannot resolve Cargo deps directory: {error}"))?;
    if !deps_dir.is_dir() {
        return Err(format!("{} is not a directory", deps_dir.display()));
    }
    if let Some(error) = super::cargo_config::compiler_override_error(&root) {
        return Err(error);
    }
    let packages = load_packages(&root)?;
    let tracked = super::tracked_files(&root)?;
    let facts = package_feature_facts(&root, &deps_dir, &packages);
    let build_script_cfgs = build_script_cfgs(&root, &deps_dir, &packages);
    let profiles = ProfileResolver::load(&root);
    let derived_layout_root = derive_layout_root(&deps_dir);
    let layout_root = layout_root.unwrap_or(&derived_layout_root);
    let profile_name = deps_dir.parent().and_then(Path::file_name).and_then(|name| name.to_str());
    let dir_profile = profile_name.unwrap_or("debug");
    let base_target_cfg = TargetCfg::from_rustc_target(target_triple_from_deps_dir(&deps_dir, Some(layout_root)).as_deref())?;
    let mut baseline_cfg = base_target_cfg;
    baseline_cfg.set_concrete_default_false();
    let baseline_requested = if dir_profile == "debug" { "dev" } else { dir_profile };
    let mut baseline_debug = profiles.debug_assertions(baseline_requested);
    baseline_cfg.set_debug_assertions(baseline_debug);
    for (crate_rel, features) in &facts.by_crate {
        baseline_cfg.set_crate_features(crate_rel, features.clone());
    }
    for (crate_rel, cfgs) in &facts.by_crate_cfgs {
        if let Some(extra) = cfgs {
            baseline_cfg.set_crate_extra_cfgs(
                crate_rel,
                extra.flags.iter().cloned().collect(),
                extra.values.iter().cloned().collect(),
            );
            if let Some(enabled) = extra.debug_assertions {
                baseline_debug = enabled;
                baseline_cfg.set_debug_assertions(enabled);
            }
        }
    }
    let sources = rust_like_sources(&root, &tracked);
    let generated_inert = generated_sources_inert(&root, &tracked, &sources);
    let mut include_cache: HashMap<WorldIncludeKey, IncludeTargets> = HashMap::new();
    let mut static_scan_cache: HashMap<(WorldIncludeKey, Vec<String>), Rc<IncludeTargets>> = HashMap::new();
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
    if deps_dir.file_name().and_then(|name| name.to_str()) == Some("deps")
        && let Some(profile_root) = deps_dir.parent()
    {
        for issue in expected_dep_info_issues(profile_root, &deps_dir) {
            push_issue(&mut issues, &mut seen, issue);
        }
    }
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
        let (dependencies, dep_format) = match parse_dep_info_detailed(&text) {
            Ok(parsed) => parsed,
            Err(detail) => {
                push_issue(&mut issues, &mut seen, format!("{name}: {detail}"));
                continue;
            }
        };
        if dep_format == DepInfoFormat::Uplifted && is_uplifted_example_duplicate(&dep_file) {
            continue;
        }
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
        let unit_kind = unit_target_kind(&dep_file);
        let observed = observed_units.and_then(|units| units.for_dep_file(&dep_file));
        let unit_facts = dep_file_hash(&dep_file).and_then(|hash| facts.by_hash.get(hash));
        let test_unit = match observed {
            Some(unit) => unit.test_unit,
            None => fallback_test_unit(unit_kind, unit_facts, build_script_cfgs.get(&crate_rel)),
        };
        let workspace_member = packages.iter().any(|package| package.crate_rel == crate_rel);
        let package_name = observed
            .and_then(|unit| unit.package_name.clone())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| {
                packages
                    .iter()
                    .find(|package| package.crate_rel == crate_rel)
                    .map(|package| package.name.clone())
                    .or_else(|| manifest_package_name(&root, &crate_rel))
                    .unwrap_or_default()
            });
        let package_version = packages
            .iter()
            .find(|package| package.crate_rel == crate_rel)
            .map(|package| package.version.clone())
            .unwrap_or_else(|| super::depinfo_integrity::manifest_package_version(&root, &crate_rel));
        let proc_macro_crate = packages.iter().any(|package| {
            package.crate_rel == crate_rel
                && package
                    .targets
                    .iter()
                    .any(|target| !target.test_target && target.crate_type == "proc-macro")
        });
        if !unit_root.filesystem.exists() {
            // A Cargo target cache can retain dep-info for a source removed in a later revision.
            continue;
        }
        let proc_macro_unit = match observed {
            Some(unit) => unit.proc_macro,
            None => proc_macro_crate && unit_kind == UnitTargetKind::Lib,
        };
        let unit_is_build_override = unit_facts.is_some_and(|unit| unit.build_override_profile);
        let candidate_profiles = match profile_override {
            Some(profile) => vec![profile.to_string()],
            None => candidate_profiles(dir_profile, unit_kind),
        };
        let rust_extra = unit_facts.and_then(|unit| unit.extra.as_ref());
        let rust_explicit = rust_extra.and_then(|extra| extra.debug_assertions);
        let rust_opt = rust_extra.and_then(|extra| extra.opt_level.as_deref());
        let mut debug_values: Vec<bool> = Vec::new();
        if let Some(unit) = observed {
            debug_values.push(unit.debug_assertions);
        } else {
            let build_script_unit = unit_kind == UnitTargetKind::BuildScript;
            let both_modes = proc_macro_unit && !unit_is_build_override;
            for profile in &candidate_profiles {
                let mut modes = vec![build_script_unit || unit_is_build_override];
                if both_modes {
                    modes.push(false);
                    modes.push(true);
                }
                for build_unit in modes {
                    let profile_debug = profiles.effective_debug_assertions_for_unit_with_version(
                        profile,
                        &package_name,
                        &package_version,
                        workspace_member,
                        build_unit,
                    );
                    let profile_opt = profiles.effective_opt_level_for_unit(
                        profile,
                        &package_name,
                        &package_version,
                        workspace_member,
                        build_unit,
                    );
                    let debug_assertions = resolve_debug_assertions(profile_debug, &profile_opt, rust_explicit, rust_opt);
                    if !debug_values.contains(&debug_assertions) {
                        debug_values.push(debug_assertions);
                    }
                }
            }
        }
        debug_values.sort();
        debug_values.dedup();
        let unit_features = match observed {
            Some(unit) => Some(unit.features.iter().cloned().collect::<HashSet<String>>()),
            None => unit_facts
                .and_then(|unit| unit.features.as_ref())
                .map(|features| features.iter().cloned().collect::<HashSet<String>>()),
        };
        let unit_extra = match observed {
            Some(unit) => Some(SortedExtraCfgs {
                flags: unit.extra_flags.clone(),
                values: unit.extra_values.clone(),
                debug_assertions: Some(unit.debug_assertions),
                target_features: unit.target_features.clone(),
                target_cpu: unit.target_cpu.clone(),
            }),
            None => unit_facts.and_then(|unit| unit.extra.as_ref()).map(ExtraCfgs::sorted),
        };
        let ambiguous = facts.by_crate.get(&crate_rel) == Some(&None) || facts.by_crate_cfgs.get(&crate_rel) == Some(&None);
        let has_build_script_outputs = observed.is_none() && build_script_cfgs.contains_key(&crate_rel);
        let crate_worlds = if observed.is_some() {
            Vec::new()
        } else {
            build_script_cfgs
                .get(&crate_rel)
                .map(|worlds| sorted_worlds(worlds))
                .unwrap_or_default()
        };
        let debug_differs = debug_values.len() != 1 || debug_values.first() != Some(&baseline_debug);
        let needs_unit_key = observed.is_some() || ambiguous || proc_macro_unit || debug_differs || has_build_script_outputs;
        let (key_features, key_extra, key_worlds) = if needs_unit_key {
            (
                unit_features.as_ref().map(|features| sorted_strings(features.iter())),
                unit_extra,
                has_build_script_outputs.then(|| crate_worlds.clone()),
            )
        } else {
            let baseline_features = facts
                .by_crate
                .get(&crate_rel)
                .and_then(|features| features.as_ref())
                .map(|features| sorted_strings(features.iter()));
            let baseline_extra = facts
                .by_crate_cfgs
                .get(&crate_rel)
                .and_then(|entry| entry.as_ref())
                .map(ExtraCfgs::sorted);
            (baseline_features, baseline_extra, None)
        };
        let unit_proc_macro = needs_unit_key && proc_macro_unit;
        let world_options: Vec<Option<SortedCfgWorld>> = match &key_worlds {
            Some(worlds) if !worlds.is_empty() => worlds.iter().cloned().map(Some).collect(),
            _ => vec![None],
        };
        let crate_sources = crate_sources_for(&sources, &crate_rel, generated_inert);
        let mut world_keys = Vec::new();
        for debug_assertions in &debug_values {
            for world in &world_options {
                let world_key = WorldIncludeKey {
                    crate_rel: crate_rel.clone(),
                    features: key_features.clone(),
                    extra: key_extra.clone(),
                    debug_assertions: *debug_assertions,
                    proc_macro: unit_proc_macro,
                    build_script_world: world.clone(),
                };
                if !include_cache.contains_key(&world_key) {
                    let targets = compute_unit_world(&root, &baseline_cfg, &world_key, &crate_sources)?;
                    include_cache.insert(world_key.clone(), targets);
                }
                world_keys.push(world_key);
            }
        }
        let includes = MergedIncludes { worlds: world_keys };
        let excluded_root = is_excluded_crate_subpath(unit_root_lexical, &crate_rel);
        let allow_excluded = test_unit || excluded_root;
        let test_context = test_unit || excluded_root;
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
        let present_actual: HashSet<PathBuf> = resolved_dependencies
            .iter()
            .flatten()
            .filter_map(|dependency| dependency.actual.clone())
            .collect();
        if has_static_escape_candidate(&root, &crate_rel, allow_excluded, test_context, &includes.worlds, &include_cache) {
            let present_sources: Vec<String> = crate_sources
                .iter()
                .filter(|relative| fs::canonicalize(root.join(relative)).is_ok_and(|actual| present_actual.contains(&actual)))
                .cloned()
                .collect();
            let mut static_worlds: Vec<Rc<IncludeTargets>> = Vec::with_capacity(includes.worlds.len());
            for key in &includes.worlds {
                let cache_key = (key.clone(), present_sources.clone());
                let targets = match static_scan_cache.get(&cache_key) {
                    Some(cached) => Rc::clone(cached),
                    None => {
                        let unit_cfg = unit_world_cfg(&root, &baseline_cfg, key)?;
                        let computed = Rc::new(collect_include_targets_for_target(&root, present_sources.iter(), &unit_cfg)?);
                        static_scan_cache.insert(cache_key, Rc::clone(&computed));
                        computed
                    }
                };
                static_worlds.push(targets);
            }
            for issue in static_code_include_missing_issues(&StaticIncludeCheck {
                label: &name,
                unit_root: unit_root_lexical,
                root: &root,
                crate_rel: &crate_rel,
                allow_excluded,
                test_context,
                worlds: &static_worlds,
                present_actual: &present_actual,
            }) {
                push_issue(&mut issues, &mut seen, issue);
            }
        }
        if let Ok(dep_modified) = fs::metadata(&dep_file).and_then(|metadata| metadata.modified())
            && let Some(stale) = resolved_dependencies.iter().flatten().find(|dependency| {
                fs::metadata(&dependency.filesystem).is_ok_and(|metadata| dependency_stale(&metadata, dep_modified))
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
            if build_script_out_dir_allowed(&actual, &package_name, layout_root, profile_name, allowed_out_dirs) {
                continue;
            }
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
            let blocked_target = includes.blocked(&include_cache, &lexical, &actual_rel);
            let code_target = includes.code(&include_cache, &lexical, &actual_rel, &crate_rel, test_context);
            let data_candidate = !is_under(&lexical, "generated/dto")
                && !is_under(&actual_rel, "generated/dto")
                && !blocked_target
                && !code_target
                && includes.data(&include_cache, &lexical, &actual_rel, &crate_rel, test_context);
            let rust_module_source = data_candidate
                && (lexical.ends_with(".rs") || actual_rel.ends_with(".rs") || is_rust_module_source(&dependency.filesystem));
            let data_target = data_candidate && !rust_module_source;
            if Path::new(&dependency.raw).is_absolute() && !data_target && !code_target {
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
            if direct_generated_non_dto(&lexical, &actual_rel) && code_target && !blocked_target {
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
    finish_audit(audited_units, issues, &deps_dir)
}

fn sorted_strings<'a>(values: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut sorted: Vec<String> = values.cloned().collect();
    sorted.sort();
    sorted
}

fn compute_unit_world(
    root: &Path,
    baseline_cfg: &TargetCfg,
    key: &WorldIncludeKey,
    crate_sources: &[String],
) -> Result<IncludeTargets, String> {
    let unit_cfg = unit_world_cfg(root, baseline_cfg, key)?;
    collect_include_targets_for_target(root, crate_sources.iter(), &unit_cfg)
}

fn unit_world_cfg(root: &Path, baseline_cfg: &TargetCfg, key: &WorldIncludeKey) -> Result<TargetCfg, String> {
    let mut unit_cfg = baseline_cfg.clone();
    if let Some(cpu) = key.extra.as_ref().and_then(|extra| extra.target_cpu.as_deref()) {
        unit_cfg.apply_target_cpu(cpu, root)?;
    }
    unit_cfg.set_debug_assertions(key.debug_assertions);
    unit_cfg.set_crate_features(
        &key.crate_rel,
        key.features
            .as_ref()
            .map(|features| features.iter().cloned().collect::<HashSet<String>>()),
    );
    if let Some(extra) = &key.extra {
        unit_cfg.set_crate_extra_cfgs(
            &key.crate_rel,
            extra.flags.iter().cloned().collect(),
            extra.values.iter().cloned().collect(),
        );
        unit_cfg.apply_target_features(&extra.target_features);
    }
    if let Some((flags, values)) = &key.build_script_world {
        let flags: HashSet<String> = flags.iter().cloned().collect();
        let values: HashSet<String> = values.iter().cloned().collect();
        unit_cfg.extend_crate_extra_cfgs(&key.crate_rel, &flags, &values);
    }
    if key.proc_macro {
        unit_cfg.extend_crate_extra_cfgs(&key.crate_rel, &HashSet::from(["proc_macro".to_string()]), &HashSet::new());
    }
    Ok(unit_cfg)
}

fn derive_layout_root(deps_dir: &Path) -> PathBuf {
    let Some(profile_dir) = deps_dir.parent() else {
        return deps_dir.to_path_buf();
    };
    for ancestor in profile_dir.ancestors().skip(1) {
        if ancestor.join(".rustc_info.json").is_file() {
            return ancestor.to_path_buf();
        }
    }
    profile_dir.parent().unwrap_or(profile_dir).to_path_buf()
}

#[cfg(unix)]
pub(super) fn dependency_stale(metadata: &fs::Metadata, dep_modified: SystemTime) -> bool {
    use std::os::unix::fs::MetadataExt;
    use std::time::{Duration, UNIX_EPOCH};
    let seconds = metadata.ctime();
    let nanos = metadata.ctime_nsec().clamp(0, 999_999_999) as u32;
    if seconds >= 0
        && let Some(ctime) = UNIX_EPOCH.checked_add(Duration::new(seconds as u64, nanos))
        && ctime > dep_modified
    {
        return true;
    }
    metadata.modified().is_ok_and(|modified| modified > dep_modified)
}

#[cfg(not(unix))]
fn dependency_stale(metadata: &fs::Metadata, dep_modified: SystemTime) -> bool {
    metadata.modified().is_ok_and(|modified| modified > dep_modified)
}

fn target_triple_from_deps_dir(deps_dir: &Path, layout_root: Option<&Path>) -> Option<String> {
    if let Some(layout_root) = layout_root {
        let profile_dir = deps_dir.parent()?;
        let relative = profile_dir.strip_prefix(layout_root).ok()?;
        let parts: Vec<String> = relative
            .components()
            .filter_map(|component| component.as_os_str().to_str().map(str::to_string))
            .collect();
        return match parts.as_slice() {
            [triple, profile] if profile == "debug" || profile == "release" => Some(triple.clone()),
            _ => None,
        };
    }
    let parts: Vec<String> = deps_dir
        .components()
        .filter_map(|component| component.as_os_str().to_str().map(str::to_string))
        .collect();
    let target_index = parts.iter().rposition(|part| part == "target")?;
    let between: Vec<&String> = parts.get(target_index + 1..parts.len().saturating_sub(2))?.iter().collect();
    (between.len() == 1).then(|| between[0].clone())
}

#[cfg(test)]
pub(super) fn is_test_unit(dep_file: &Path) -> bool {
    unit_target_kind(dep_file).is_test()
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
