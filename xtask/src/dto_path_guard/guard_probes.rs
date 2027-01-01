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

//! Target probe passes and dependency classification for the DTO path guard.
//!
//! Responsible for: running widened rustc probe requests for each target, classifying probe
//! dependencies through the probe mirror, and rejecting out-of-crate path or module dependencies.
//! NOT responsible for: crate probes planning, package enumeration, or packaging invariants.
//! Upstream: `dto_path_guard.rs` package/target plans. Downstream: `dto_path_guard.rs`.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use super::Audit;
use super::cfg::CrateProbePlan;
use super::package_scan::{PackageInfo, TargetInfo};
use super::paths::{
    crate_dir_for, dependency_allowed, direct_generated_non_dto, is_excluded_crate_subpath, is_under, lexical_climbs_above_crate,
    normalize_dependency_path, path_to_slash, sorted_target_matches, test_support_allowed,
};
use super::probe::{ProbeContext, ProbeInvocation, ProbeMode, probe};
use super::probe_deps::{DependencyCatalog, install};

pub(super) struct TargetJob<'a> {
    pub(super) package: &'a PackageInfo,
    pub(super) target: &'a TargetInfo,
    pub(super) source: &'a str,
    pub(super) plan: &'a CrateProbePlan,
    pub(super) tag: &'a str,
    pub(super) package_macro_exports: &'a DependencyCatalog,
}

pub(super) fn collect_dependency_catalog(root: &Path, packages: &[PackageInfo], source_paths: &[String]) -> DependencyCatalog {
    let catalog = DependencyCatalog::build(root, packages, source_paths);
    install(root, catalog.clone());
    catalog
}

#[allow(dead_code)] // Kept for unit-level callers that inspect include shadow exports by package.
pub(super) fn collect_package_macro_exports(
    root: &Path,
    packages: &[PackageInfo],
    source_paths: &[String],
) -> HashMap<String, Vec<String>> {
    let catalog = collect_dependency_catalog(root, packages, source_paths);
    let mut exports = HashMap::new();
    for package in packages {
        let Some(lib_target) = package
            .targets
            .iter()
            .find(|target| !target.test_target && target.crate_type == "lib")
        else {
            continue;
        };
        let package_key = super::module_scope::normalize_package(&package.name);
        let lib_key = super::module_scope::normalize_package(&lib_target.name);
        let Some(facts) = catalog.facts_for(&package.crate_rel, &package_key) else {
            continue;
        };
        if facts.shadow_macros.is_empty() {
            continue;
        }
        let names: Vec<String> = facts.shadow_macros.iter().cloned().collect();
        exports.insert(package_key, names.clone());
        exports.entry(lib_key).or_insert(names);
    }
    exports
}

fn dependency_macro_exports(package: &PackageInfo, package_exports: &DependencyCatalog) -> HashMap<String, Vec<String>> {
    package_exports.dependency_exports(package)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TargetProbeKind {
    Standard,
    TestHarnessOnly,
    Example,
    BuildScript,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ProbePassMode {
    pub(super) test_cfg: bool,
    pub(super) test_harness: bool,
    pub(super) crate_type_override: Option<&'static str>,
}

pub(super) fn classify_target_probe(kinds: &[String], test_target: bool, example_target: bool) -> TargetProbeKind {
    if example_target || kinds.iter().any(|kind| kind == "example") {
        TargetProbeKind::Example
    } else if test_target || kinds.iter().any(|kind| kind == "test" || kind == "bench") {
        TargetProbeKind::TestHarnessOnly
    } else {
        TargetProbeKind::Standard
    }
}

pub(super) fn classify_target_probe_for_job(kinds: &[String], test_target: bool, example_target: bool) -> TargetProbeKind {
    if kinds.iter().any(|kind| kind == "custom-build") {
        TargetProbeKind::BuildScript
    } else {
        classify_target_probe(kinds, test_target, example_target)
    }
}

impl TargetProbeKind {
    pub(super) fn primary_pass(self) -> ProbePassMode {
        match self {
            Self::Standard => ProbePassMode {
                test_cfg: true,
                test_harness: false,
                crate_type_override: None,
            },
            Self::TestHarnessOnly | Self::Example => ProbePassMode {
                test_cfg: true,
                test_harness: true,
                crate_type_override: None,
            },
            Self::BuildScript => ProbePassMode {
                test_cfg: false,
                test_harness: false,
                crate_type_override: None,
            },
        }
    }

    pub(super) fn normal_pass(self) -> Option<ProbePassMode> {
        match self {
            Self::TestHarnessOnly | Self::BuildScript => None,
            Self::Standard => Some(ProbePassMode {
                test_cfg: false,
                test_harness: false,
                crate_type_override: None,
            }),
            Self::Example => Some(ProbePassMode {
                test_cfg: false,
                test_harness: false,
                crate_type_override: Some("bin"),
            }),
        }
    }

    pub(super) fn forces_normal_pass(self) -> bool {
        matches!(self, Self::Example)
    }
}

pub(super) fn target_allows_excluded(test_target: bool, example_target: bool) -> bool {
    test_target || example_target
}

pub(super) fn with_required_features(features: &[String], required: &[String]) -> Vec<String> {
    let mut combined = features.to_vec();
    for feature in required {
        if !combined.contains(feature) {
            combined.push(feature.clone());
        }
    }
    combined
}

pub(super) fn run_target_probes(guard: &mut Audit, scratch: &Path, index: &mut usize, job: &TargetJob<'_>, stub_out_dir: bool) {
    guard.observed.clear();
    let target_kind = classify_target_probe_for_job(&job.target.kinds, job.target.test_target, job.target.example_target);
    let skip_fixed_cfgs = job.target.kinds.iter().any(|kind| kind == "custom-build");
    let extra_cfg_sets: Vec<Vec<String>> = job
        .plan
        .extra_cfg_sets
        .iter()
        .map(|set| {
            let mut merged = set.clone();
            if skip_fixed_cfgs {
                merged.retain(|cfg| !job.plan.fixed_cfgs.contains(cfg));
            } else {
                for cfg in &job.plan.fixed_cfgs {
                    if !merged.contains(cfg) {
                        merged.push(cfg.clone());
                    }
                }
            }
            merged
        })
        .collect();
    let feature_sets: Vec<Vec<String>> = job
        .plan
        .feature_sets
        .iter()
        .map(|features| with_required_features(features, &job.target.required_features))
        .collect();
    let dependency_exports = dependency_macro_exports(job.package, job.package_macro_exports);
    let primary_mode = target_kind.primary_pass();
    for overrides in job
        .plan
        .overrides_for(primary_mode.test_cfg)
        .iter()
        .chain(job.plan.conservative_for(primary_mode.test_cfg).iter())
    {
        for features in &feature_sets {
            for extra_cfgs in &extra_cfg_sets {
                for debug_assertions in &job.plan.debug_variants {
                    let test_request = ProbeRequest {
                        target: job.target,
                        source: job.source,
                        features,
                        extra_cfgs,
                        test_cfg: primary_mode.test_cfg,
                        test_harness: primary_mode.test_harness,
                        crate_type_override: primary_mode.crate_type_override,
                        debug_assertions: *debug_assertions,
                        overrides,
                        tag: job.tag,
                        stub_out_dir,
                        dependency_macro_exports: &dependency_exports,
                    };
                    run_probe_pass(guard, scratch, index, job.package, &test_request);
                }
            }
        }
    }
    let omitted_excluded = guard
        .observed
        .iter()
        .any(|path| is_excluded_crate_subpath(path, &job.package.crate_rel));
    let normal_mode = target_kind
        .normal_pass()
        .filter(|_| target_kind.forces_normal_pass() || job.plan.needs_normal || omitted_excluded);
    if let Some(normal_mode) = normal_mode {
        for overrides in job
            .plan
            .overrides_for(normal_mode.test_cfg)
            .iter()
            .chain(job.plan.conservative_for(normal_mode.test_cfg).iter())
        {
            for features in &feature_sets {
                for extra_cfgs in &extra_cfg_sets {
                    for debug_assertions in &job.plan.debug_variants {
                        let normal_request = ProbeRequest {
                            target: job.target,
                            source: job.source,
                            features,
                            extra_cfgs,
                            test_cfg: normal_mode.test_cfg,
                            test_harness: normal_mode.test_harness,
                            crate_type_override: normal_mode.crate_type_override,
                            debug_assertions: *debug_assertions,
                            overrides,
                            tag: job.tag,
                            stub_out_dir,
                            dependency_macro_exports: &dependency_exports,
                        };
                        run_probe_pass(guard, scratch, index, job.package, &normal_request);
                    }
                }
            }
        }
    }
    let dependency_shadows: std::collections::HashSet<String> = dependency_exports.values().flatten().cloned().collect();
    let mut coverage_features: std::collections::HashSet<String> = job.package.features.iter().cloned().collect();
    coverage_features.extend(job.target.required_features.iter().cloned());
    let source_role = job.target.src_rel.split('/').nth(2).unwrap_or("");
    let coverage_test_build =
        job.target.test_target || job.target.example_target || matches!(source_role, "tests" | "benches" | "examples");
    let coverage_query = super::probe_coverage::CoverageQuery {
        root: &guard.root,
        root_canon: &guard.root_canon,
        crate_rel: &job.package.crate_rel,
        source_rel: &job.target.src_rel,
        source: job.source,
        dependency_shadows: &dependency_shadows,
        test_build: coverage_test_build,
        features: &coverage_features,
    };
    let coverage_issues = super::probe_coverage::unwitnessed_targets(&coverage_query, &guard.observed);
    match coverage_issues {
        Ok(targets) => {
            for target in targets {
                guard.issue(format!(
                    "{}: static target {target} is not witnessed by any probe world (probe coverage gap)",
                    job.target.src_rel
                ));
            }
        }
        Err(detail) => guard.issue(format!("{}: probe coverage analysis failed: {detail}", job.target.src_rel)),
    }
    if job.plan.narrow_probe {
        let narrow_feature_sets: Vec<Vec<String>> = job
            .plan
            .narrow_feature_worlds(&job.target.required_features)
            .into_iter()
            .map(|features| with_required_features(&features, &job.target.required_features))
            .collect();
        let narrow_overrides = &job.plan.narrow_overrides;
        let mut polarities = vec![primary_mode];
        if let Some(normal_mode) = normal_mode {
            polarities.push(normal_mode);
        }
        for narrow_features in &narrow_feature_sets {
            for mode in &polarities {
                let covered = job
                    .plan
                    .overrides_for(mode.test_cfg)
                    .iter()
                    .chain(job.plan.conservative_for(mode.test_cfg).iter())
                    .any(|overrides| overrides == narrow_overrides)
                    && feature_sets.contains(narrow_features);
                if covered {
                    continue;
                }
                for extra_cfgs in &extra_cfg_sets {
                    for debug_assertions in &job.plan.debug_variants {
                        let request = ProbeRequest {
                            target: job.target,
                            source: job.source,
                            features: narrow_features,
                            extra_cfgs,
                            test_cfg: mode.test_cfg,
                            test_harness: mode.test_harness,
                            crate_type_override: mode.crate_type_override,
                            debug_assertions: *debug_assertions,
                            overrides: narrow_overrides,
                            tag: job.tag,
                            stub_out_dir,
                            dependency_macro_exports: &dependency_exports,
                        };
                        run_probe_pass(guard, scratch, index, job.package, &request);
                    }
                }
            }
        }
    }
}

struct ProbeRequest<'a> {
    target: &'a TargetInfo,
    source: &'a str,
    features: &'a [String],
    extra_cfgs: &'a [String],
    test_cfg: bool,
    test_harness: bool,
    crate_type_override: Option<&'static str>,
    debug_assertions: bool,
    overrides: &'a HashMap<String, String>,
    tag: &'a str,
    stub_out_dir: bool,
    dependency_macro_exports: &'a HashMap<String, Vec<String>>,
}

fn run_probe_pass(guard: &mut Audit, scratch: &Path, index: &mut usize, package: &PackageInfo, request: &ProbeRequest<'_>) {
    let current = *index;
    *index += 1;
    let crate_type = request.crate_type_override.unwrap_or(&request.target.crate_type);
    let package_bin_names: Vec<String> = package
        .targets
        .iter()
        .filter(|target| target.kinds.iter().any(|kind| kind == "bin"))
        .map(|target| target.name.clone())
        .collect();
    let extra_test_cfg = request.extra_cfgs.iter().any(|cfg| {
        let trimmed = cfg.trim();
        trimmed == "test" || trimmed == "test=\"true\"" || trimmed == "test=\"1\""
    });
    let effective_test_cfg = request.test_cfg || extra_test_cfg;
    let standalone_source = matches!(request.tag, "unreachable" | "generated");
    let context = ProbeContext {
        source_rel: &request.target.src_rel,
        crate_rel: &package.crate_rel,
        edition: &package.edition,
        crate_type,
        features: request.features,
        package_name: &package.name,
        package_version: &package.version,
        extra_cfgs: request.extra_cfgs,
        test_cfg: effective_test_cfg,
        allow_excluded: effective_test_cfg
            || standalone_source
            || target_allows_excluded(request.target.test_target, request.target.example_target),
        package_bin_names: &package_bin_names,
        dependency_macro_exports: request.dependency_macro_exports,
    };
    let invocation = ProbeInvocation {
        scratch,
        index: current,
        tag: request.tag,
        overrides: request.overrides,
    };
    let outcome = match probe(
        &guard.root,
        &context,
        request.source,
        ProbeMode {
            test_cfg: request.test_cfg,
            test_harness: request.test_harness,
            shadow_include: false,
            debug_assertions: request.debug_assertions,
            stub_out_dir: request.stub_out_dir,
        },
        &invocation,
    ) {
        Ok(outcome) => outcome,
        Err(detail) => {
            guard.issue(format!("{}: {detail}", request.target.src_rel));
            return;
        }
    };
    let tentative = audit_probe_dependencies(guard, &outcome.mirror, &context, &outcome.dependencies);
    if tentative.is_empty() {
        return;
    }
    let include_targets = match super::probe_targets::collect_probe_include_targets(
        &guard.root,
        &guard.root_canon,
        &outcome.mirror,
        context.source_rel,
        &outcome.dependencies,
        context.test_cfg,
    ) {
        Ok(targets) => targets,
        Err(detail) => {
            guard.issue(format!("{}: {detail}", context.source_rel));
            return;
        }
    };
    let path_targets = match super::probe_targets::collect_probe_path_targets(
        &guard.root,
        &guard.root_canon,
        &outcome.mirror,
        context.source_rel,
        &outcome.dependencies,
    ) {
        Ok(targets) => targets,
        Err(detail) => {
            guard.issue(format!("{}: {detail}", context.source_rel));
            return;
        }
    };
    let shadow_index = *index;
    *index += 1;
    let shadow_tag = format!("{}-no-include", request.tag);
    let shadow_invocation = ProbeInvocation {
        scratch,
        index: shadow_index,
        tag: &shadow_tag,
        overrides: request.overrides,
    };
    match probe(
        &guard.root,
        &context,
        request.source,
        ProbeMode {
            test_cfg: request.test_cfg,
            test_harness: request.test_harness,
            shadow_include: true,
            debug_assertions: request.debug_assertions,
            stub_out_dir: request.stub_out_dir,
        },
        &shadow_invocation,
    ) {
        Ok(shadowed) => {
            let remaining: BTreeSet<String> = shadowed
                .dependencies
                .iter()
                .filter_map(|dependency| normalize_dependency_path(dependency, &shadowed.mirror, &guard.root_canon).ok())
                .collect();
            for dependency in tentative {
                if remaining.contains(&dependency)
                    || !include_targets.contains(&dependency)
                    || sorted_target_matches(&path_targets, &dependency)
                {
                    guard.issue(format!(
                        "{}: loads {dependency} as a path or module dependency, outside crate directory {} and the allowed generated mounts",
                        context.source_rel, context.crate_rel
                    ));
                }
            }
        }
        Err(detail) => guard.issue(format!(
            "{}: cannot classify generated include dependencies: {detail}",
            context.source_rel
        )),
    }
}

fn audit_probe_dependencies(
    guard: &mut Audit,
    mirror: &Path,
    context: &ProbeContext<'_>,
    dependencies: &[String],
) -> BTreeSet<String> {
    let mut tentative = BTreeSet::new();
    for dependency in dependencies {
        audit_dependency(guard, mirror, context, dependency, &mut tentative);
    }
    tentative
}

fn audit_dependency(guard: &mut Audit, mirror: &Path, context: &ProbeContext<'_>, raw: &str, tentative: &mut BTreeSet<String>) {
    let raw_path = Path::new(raw);
    if raw_path.is_absolute() && !raw_path.starts_with(mirror) {
        guard.issue(format!(
            "{}: loads {raw}, which is an absolute dependency path; sources must reach files through the crate directory or its generated mounts",
            context.source_rel
        ));
        return;
    }
    let lexical = match normalize_dependency_path(raw, mirror, &guard.root_canon) {
        Ok(lexical) => lexical,
        Err(detail) => {
            guard.issue(format!("{}: {detail}", context.source_rel));
            return;
        }
    };
    guard.observed.insert(lexical.clone());
    let relative_raw = if raw_path.is_absolute() {
        raw_path
            .strip_prefix(mirror)
            .ok()
            .or_else(|| raw_path.strip_prefix(&guard.root_canon).ok())
            .and_then(path_to_slash)
    } else {
        Some(raw.to_string())
    };
    let filesystem_path = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        mirror.join(raw_path)
    };
    let actual = match std::fs::canonicalize(&filesystem_path) {
        Ok(actual) => actual,
        Err(error) => {
            guard.issue(format!(
                "{}: loads {lexical}, which cannot be resolved through symlinks: {error}",
                context.source_rel
            ));
            return;
        }
    };
    let actual_rel = match actual
        .strip_prefix(&guard.root_canon)
        .or_else(|_| actual.strip_prefix(mirror))
        .ok()
        .and_then(path_to_slash)
    {
        Some(actual_rel) => actual_rel,
        None => {
            guard.issue(format!(
                "{}: loads {lexical}, which resolves outside the repository to {}",
                context.source_rel,
                actual.display()
            ));
            return;
        }
    };
    guard.observed.insert(actual_rel.clone());
    if context.crate_rel.starts_with("crates/")
        && relative_raw
            .as_deref()
            .is_some_and(|relative| lexical_climbs_above_crate(relative, context.crate_rel))
        && is_under(&lexical, context.crate_rel)
        && is_under(&actual_rel, context.crate_rel)
        && !crate_dir_rel_support_allowed(&lexical, &actual_rel)
        && !is_under(&lexical, "generated")
        && !is_under(&actual_rel, "generated")
    {
        guard.issue(format!(
            "{}: loads {lexical}, which climbs above crate directory {}",
            context.source_rel, context.crate_rel
        ));
        return;
    }
    if (lexical == context.source_rel && actual_rel == context.source_rel)
        || dependency_allowed(context.crate_rel, &lexical, &actual_rel, context.allow_excluded)
        || (context.allow_excluded && test_support_allowed(&lexical, &actual_rel))
    {
        guard.loaded.insert(actual_rel);
    } else if direct_generated_non_dto(&lexical, &actual_rel) {
        tentative.insert(lexical);
    } else {
        guard.issue(format!(
            "{}: loads {lexical}, which resolves to {actual_rel}, outside crate directory {} and the allowed generated mounts",
            context.source_rel, context.crate_rel
        ));
    }
}

fn crate_dir_rel_support_allowed(lexical: &str, actual_rel: &str) -> bool {
    crate_dir_for(actual_rel).is_none() && actual_rel.starts_with("fuzz/support/") && lexical.starts_with("fuzz/support/")
}
