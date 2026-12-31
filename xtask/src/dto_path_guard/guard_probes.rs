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
    normalize_dependency_path, path_to_slash, sorted_target_matches,
};
use super::probe::{ProbeContext, ProbeInvocation, ProbeMode, probe};

pub(super) struct TargetJob<'a> {
    pub(super) package: &'a PackageInfo,
    pub(super) target: &'a TargetInfo,
    pub(super) source: &'a str,
    pub(super) plan: &'a CrateProbePlan,
    pub(super) tag: &'a str,
}

pub(super) fn run_target_probes(guard: &mut Audit, scratch: &Path, index: &mut usize, job: &TargetJob<'_>, stub_out_dir: bool) {
    guard.observed.clear();
    for overrides in job
        .plan
        .overrides_for(true)
        .iter()
        .chain(job.plan.conservative_for(true).iter())
    {
        for features in &job.plan.feature_sets {
            for extra_cfgs in &job.plan.extra_cfg_sets {
                for debug_assertions in &job.plan.debug_variants {
                    let test_request = ProbeRequest {
                        target: job.target,
                        source: job.source,
                        features,
                        extra_cfgs,
                        test_cfg: true,
                        debug_assertions: *debug_assertions,
                        overrides,
                        tag: job.tag,
                        stub_out_dir,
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
    if job.plan.needs_normal || omitted_excluded {
        for overrides in job
            .plan
            .overrides_for(false)
            .iter()
            .chain(job.plan.conservative_for(false).iter())
        {
            for features in &job.plan.feature_sets {
                for extra_cfgs in &job.plan.extra_cfg_sets {
                    for debug_assertions in &job.plan.debug_variants {
                        let normal_request = ProbeRequest {
                            target: job.target,
                            source: job.source,
                            features,
                            extra_cfgs,
                            test_cfg: false,
                            debug_assertions: *debug_assertions,
                            overrides,
                            tag: job.tag,
                            stub_out_dir,
                        };
                        run_probe_pass(guard, scratch, index, job.package, &normal_request);
                    }
                }
            }
        }
    }
    if job.plan.narrow_probe {
        let narrow_feature_sets = job.plan.narrow_feature_worlds(&job.target.required_features);
        let narrow_overrides = &job.plan.narrow_overrides;
        for narrow_features in &narrow_feature_sets {
            for test_build in [true, false] {
                if !test_build && !(job.plan.needs_normal || omitted_excluded) {
                    continue;
                }
                let covered = job
                    .plan
                    .overrides_for(test_build)
                    .iter()
                    .chain(job.plan.conservative_for(test_build).iter())
                    .any(|overrides| overrides == narrow_overrides)
                    && job.plan.feature_sets.contains(narrow_features);
                if covered {
                    continue;
                }
                for extra_cfgs in &job.plan.extra_cfg_sets {
                    for debug_assertions in &job.plan.debug_variants {
                        let request = ProbeRequest {
                            target: job.target,
                            source: job.source,
                            features: narrow_features,
                            extra_cfgs,
                            test_cfg: test_build,
                            debug_assertions: *debug_assertions,
                            overrides: narrow_overrides,
                            tag: job.tag,
                            stub_out_dir,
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
    debug_assertions: bool,
    overrides: &'a HashMap<String, String>,
    tag: &'a str,
    stub_out_dir: bool,
}

fn run_probe_pass(guard: &mut Audit, scratch: &Path, index: &mut usize, package: &PackageInfo, request: &ProbeRequest<'_>) {
    let current = *index;
    *index += 1;
    let context = ProbeContext {
        source_rel: &request.target.src_rel,
        crate_rel: &package.crate_rel,
        edition: &package.edition,
        crate_type: &request.target.crate_type,
        features: request.features,
        package_name: &package.name,
        package_version: &package.version,
        extra_cfgs: request.extra_cfgs,
        test_cfg: request.test_cfg,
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
        request.test_cfg,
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
        || dependency_allowed(context.crate_rel, &lexical, &actual_rel, context.test_cfg)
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
