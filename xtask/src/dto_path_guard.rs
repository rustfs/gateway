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

//! Compiler-observed enforcement of ADR-0005's DTO package boundary.
//!
//! Responsible for: invoking rustc dep-info probes for every workspace target, unmounted tracked
//! source, and generated source loaded through mounts/includes; rejecting dependencies outside the
//! crate or allowed generated mounts; auditing packaging invariants (mount symlink, tracked
//! symlinks, package list); and auditing real Cargo build dep-info for proc-macro expansions.
//! NOT responsible for: macro expansion semantics (rustc owns them), package compilation, or
//! dependency resolution. Upstream: `cargo metadata`, rustc dep-info, git, Cargo build dep-info,
//! and `cargo package --list`. Downstream: `scripts/check_generated_dto_packaged.sh` and the CI
//! workspace-test jobs.

mod alias_paths;
mod attribute_includes;
mod build_depinfo;
mod build_includes;
mod cfg;
mod cfg_conflicts;
mod cfg_polarity;
mod cfg_risk;
mod cfg_scan;
mod include_aliases;
mod macro_expand;
mod macro_guard;
mod macro_invocations;
mod macro_rewrite;
mod macro_template;
mod module_scope;
mod package_scan;
mod packaging;
mod path_targets;
mod paths;
mod probe;
mod probe_targets;
mod profile_cfgs;
mod rust_source;
mod source_scan;
mod static_targets;
#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use cfg::{CrateProbePlan, crate_probe_plan};
use package_scan::{PackageInfo, TargetInfo, load_packages, tracked_files};
use packaging::{audit_mount_symlink, audit_package_list, audit_tracked_symlink};
use paths::{
    crate_dir_for, dependency_allowed, direct_generated_non_dto, is_excluded_crate_subpath, normalize_dependency_path,
    path_to_slash, sorted_target_matches, test_support_allowed,
};
use probe::{ProbeContext, ProbeInvocation, ProbeMode, probe};

pub(crate) fn command(args: &[String]) -> ExitCode {
    let [root] = args else {
        eprintln!("usage: cargo xtask check-dto-packaged-paths <repository-root>");
        return ExitCode::from(2);
    };
    match run(Path::new(root)) {
        Ok(issues) if issues.is_empty() => ExitCode::SUCCESS,
        Ok(issues) => {
            for issue in issues {
                eprintln!("{issue}");
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("check-dto-packaged-paths: {error}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn build_depinfo_command(args: &[String]) -> ExitCode {
    build_depinfo::command(args)
}

pub(crate) fn invariants_command(args: &[String]) -> ExitCode {
    let [root] = args else {
        eprintln!("usage: cargo xtask check-dto-packaged-invariants <repository-root>");
        return ExitCode::from(2);
    };
    match run_invariants(Path::new(root)) {
        Ok(issues) if issues.is_empty() => ExitCode::SUCCESS,
        Ok(issues) => {
            for issue in issues {
                eprintln!("{issue}");
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("check-dto-packaged-invariants: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_invariants(root: &Path) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    let packages = load_packages(&root)?;
    let tracked = tracked_files(&root)?;
    let mut guard = Audit {
        root: root.clone(),
        root_canon: root,
        issues: Vec::new(),
        seen: HashSet::new(),
        loaded: HashSet::new(),
        observed: HashSet::new(),
    };
    audit_mount_symlink(&mut guard);
    for symlink in &tracked.symlinks {
        audit_tracked_symlink(&mut guard, symlink);
    }
    audit_package_list(&mut guard, &packages);
    Ok(guard.issues)
}

struct Audit {
    root: PathBuf,
    root_canon: PathBuf,
    issues: Vec<String>,
    seen: HashSet<String>,
    loaded: HashSet<String>,
    observed: HashSet<String>,
}

impl Audit {
    fn issue(&mut self, message: String) {
        if self.seen.insert(message.clone()) {
            self.issues.push(message);
        }
    }
}

fn run(root: &Path) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    let packages = load_packages(&root)?;
    let tracked = tracked_files(&root)?;
    let tracked_sources = tracked.sources;
    let all_sources: Vec<String> = tracked_sources.iter().chain(tracked.excluded.iter()).cloned().collect();
    let extra_sources: Vec<String> = tracked
        .extra_sources
        .iter()
        .filter(|relative| fs::read_to_string(root.join(relative)).is_ok_and(|source| rust_source::is_rust_source(&source)))
        .cloned()
        .collect();
    let mut guard = Audit {
        root: root.clone(),
        root_canon: root,
        issues: Vec::new(),
        seen: HashSet::new(),
        loaded: HashSet::new(),
        observed: HashSet::new(),
    };
    audit_mount_symlink(&mut guard);
    for symlink in &tracked.symlinks {
        audit_tracked_symlink(&mut guard, symlink);
    }
    let scratch = Scratch::new()?;
    let mut index = 0usize;
    let mut template_scan_sources = all_sources.clone();
    template_scan_sources.extend(tracked.generated_sources.iter().cloned());
    template_scan_sources.extend(extra_sources.iter().cloned());
    template_scan_sources.extend(tracked.support_sources.iter().cloned());
    let package_names: Vec<String> = packages.iter().map(|package| package.name.clone()).collect();
    let workspace_template_shadows =
        macro_template::workspace_template_shadows(&guard.root, &package_names, &template_scan_sources);
    let mut plans: HashMap<String, CrateProbePlan> = packages
        .iter()
        .map(|package| {
            (
                package.crate_rel.clone(),
                crate_probe_plan(
                    &guard.root,
                    &all_sources,
                    &tracked.generated_sources,
                    &extra_sources,
                    &package.crate_rel,
                    &package.features,
                    &workspace_template_shadows,
                ),
            )
        })
        .collect();
    for plan in plans.values() {
        for error in &plan.errors {
            guard.issue(error.clone());
        }
    }
    for package in &packages {
        let fallback_plan = CrateProbePlan::default_for(&package.features);
        let plan = plans.get(&package.crate_rel).unwrap_or(&fallback_plan);
        for target in &package.targets {
            if target.test_target {
                continue;
            }
            let source_path = guard.root.join(&target.src_rel);
            let source = match fs::read_to_string(&source_path) {
                Ok(source) => source,
                Err(error) => {
                    guard.issue(format!("{}: cannot read target source: {error}", target.src_rel));
                    continue;
                }
            };
            guard.loaded.insert(target.src_rel.clone());
            let job = TargetJob {
                package,
                target,
                source: &source,
                plan,
                tag: "probe",
            };
            run_target_probes(&mut guard, &scratch.path, &mut index, &job);
        }
    }
    let unloaded: Vec<String> = tracked_sources
        .iter()
        .filter(|source| !guard.loaded.contains(*source))
        .cloned()
        .collect();
    for relative in unloaded {
        let source_path = guard.root.join(&relative);
        let source = match fs::read_to_string(&source_path) {
            Ok(source) => source,
            Err(error) => {
                guard.issue(format!("{relative}: cannot read tracked source: {error}"));
                continue;
            }
        };
        let crate_rel = crate_dir_for(&relative).unwrap_or_else(|| relative.clone());
        let package = packages
            .iter()
            .find(|package| package.crate_rel == crate_rel)
            .cloned()
            .unwrap_or_else(|| PackageInfo {
                crate_rel,
                name: "unreachable".to_string(),
                version: "0.0.0".to_string(),
                edition: "2024".to_string(),
                features: Vec::new(),
                targets: Vec::new(),
            });
        if !plans.contains_key(&package.crate_rel) {
            let plan = crate_probe_plan(
                &guard.root,
                &all_sources,
                &tracked.generated_sources,
                &extra_sources,
                &package.crate_rel,
                &package.features,
                &workspace_template_shadows,
            );
            for error in &plan.errors {
                guard.issue(error.clone());
            }
            plans.insert(package.crate_rel.clone(), plan);
        }
        let fallback_plan = CrateProbePlan::default_for(&package.features);
        let plan = plans.get(&package.crate_rel).unwrap_or(&fallback_plan);
        let target = TargetInfo {
            src_rel: relative.clone(),
            crate_type: "lib".to_string(),
            test_target: false,
        };
        guard.loaded.insert(relative);
        let job = TargetJob {
            package: &package,
            target: &target,
            source: &source,
            plan,
            tag: "unreachable",
        };
        run_target_probes(&mut guard, &scratch.path, &mut index, &job);
    }
    let unloaded_generated: Vec<String> = tracked
        .generated_sources
        .iter()
        .filter(|source| !guard.loaded.contains(*source))
        .cloned()
        .collect();
    for relative in unloaded_generated {
        let source_path = guard.root.join(&relative);
        let source = match fs::read_to_string(&source_path) {
            Ok(source) => source,
            Err(error) => {
                guard.issue(format!("{relative}: cannot read tracked generated source: {error}"));
                continue;
            }
        };
        match cfg::source_requires_standalone_probe(&source) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(detail) => {
                guard.issue(format!("{relative}: {detail}"));
                continue;
            }
        }
        let crate_rel = if relative.starts_with("generated/dto/") {
            "generated/dto".to_string()
        } else {
            crate_dir_for(&relative)
                .or_else(|| relative.rsplit_once('/').map(|(parent, _)| parent.to_string()))
                .unwrap_or_else(|| relative.clone())
        };
        let package = packages
            .iter()
            .find(|package| package.crate_rel == crate_rel)
            .cloned()
            .unwrap_or_else(|| PackageInfo {
                crate_rel: crate_rel.clone(),
                name: "unreachable".to_string(),
                version: "0.0.0".to_string(),
                edition: "2024".to_string(),
                features: Vec::new(),
                targets: Vec::new(),
            });
        if !plans.contains_key(&package.crate_rel) {
            let plan = crate_probe_plan(
                &guard.root,
                &all_sources,
                &tracked.generated_sources,
                &extra_sources,
                &package.crate_rel,
                &package.features,
                &workspace_template_shadows,
            );
            for error in &plan.errors {
                guard.issue(error.clone());
            }
            plans.insert(package.crate_rel.clone(), plan);
        }
        let fallback_plan = CrateProbePlan::default_for(&package.features);
        let plan = plans.get(&package.crate_rel).unwrap_or(&fallback_plan);
        let target = TargetInfo {
            src_rel: relative.clone(),
            crate_type: "lib".to_string(),
            test_target: false,
        };
        guard.loaded.insert(relative);
        let job = TargetJob {
            package: &package,
            target: &target,
            source: &source,
            plan,
            tag: "generated",
        };
        run_target_probes(&mut guard, &scratch.path, &mut index, &job);
    }
    audit_excluded_sources(&mut guard, &tracked.excluded, &tracked.support_sources)?;
    audit_package_list(&mut guard, &packages);
    Ok(guard.issues)
}

fn audit_excluded_sources(guard: &mut Audit, excluded: &[String], support_sources: &[String]) -> Result<(), String> {
    let mut file_macro_names = HashMap::new();
    for relative in excluded.iter().chain(support_sources.iter()) {
        let Ok(file_source) = fs::read_to_string(guard.root.join(relative)) else {
            continue;
        };
        if !module_scope::source_contains_word(&file_source, "macro_rules") {
            file_macro_names.insert(relative.clone(), Vec::new());
            continue;
        }
        if let Ok(tokens) = rust_source::tokenize(&file_source) {
            file_macro_names.insert(
                relative.clone(),
                include_aliases::collect_macro_use_export_names(&tokens, include_aliases::GateMode::ProbeWidened),
            );
        }
    }
    for relative in excluded {
        let Ok(source) = fs::read_to_string(guard.root.join(relative)) else {
            continue;
        };
        let Some(crate_rel) = crate_dir_for(relative) else {
            continue;
        };
        audit_excluded_file(guard, relative, &crate_rel, &source, &file_macro_names)?;
    }
    for relative in support_sources {
        let Ok(source) = fs::read_to_string(guard.root.join(relative)) else {
            continue;
        };
        audit_excluded_file(guard, relative, "fuzz/support", &source, &file_macro_names)?;
    }
    Ok(())
}

fn audit_excluded_file(
    guard: &mut Audit,
    relative: &str,
    crate_rel: &str,
    source: &str,
    file_macro_names: &HashMap<String, Vec<String>>,
) -> Result<(), String> {
    let parent = relative.rsplit_once('/').map_or("", |(parent, _)| parent).to_string();
    let mut bases = BTreeSet::new();
    bases.insert(parent);
    for target in path_targets::collect_path_attribute_targets_with_bases(source, relative, &bases)? {
        audit_excluded_target(guard, relative, crate_rel, &target);
    }
    for target in probe_targets::collect_code_include_targets(source, relative)? {
        audit_excluded_target(guard, relative, crate_rel, &target);
    }
    for target in path_targets::raw_code_include_targets(source, relative, Some(file_macro_names))? {
        audit_excluded_target(guard, relative, crate_rel, &target);
    }
    Ok(())
}

fn audit_excluded_target(guard: &mut Audit, relative: &str, crate_rel: &str, target: &str) {
    let actual_rel = match fs::canonicalize(guard.root.join(target)) {
        Ok(actual) => match actual.strip_prefix(&guard.root).ok().and_then(path_to_slash) {
            Some(actual_rel) => actual_rel,
            None => {
                guard.issue(format!(
                    "{relative}: loads {target}, which resolves outside the repository to {}",
                    actual.display()
                ));
                return;
            }
        },
        Err(_) => target.to_string(),
    };
    if dependency_allowed(crate_rel, target, &actual_rel, true) || test_support_allowed(target, &actual_rel) {
        return;
    }
    guard.issue(format!(
        "{relative}: loads {target}, which resolves to {actual_rel}, outside crate directory {crate_rel} and the allowed generated mounts"
    ));
}

struct TargetJob<'a> {
    package: &'a PackageInfo,
    target: &'a TargetInfo,
    source: &'a str,
    plan: &'a CrateProbePlan,
    tag: &'a str,
}

fn run_target_probes(guard: &mut Audit, scratch: &Path, index: &mut usize, job: &TargetJob<'_>) {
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
                        };
                        run_probe_pass(guard, scratch, index, job.package, &normal_request);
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
    let include_targets = match probe_targets::collect_probe_include_targets(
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
    let path_targets = match probe_targets::collect_probe_path_targets(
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
    let filesystem_path = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        mirror.join(raw_path)
    };
    let actual = match fs::canonicalize(&filesystem_path) {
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

struct Scratch {
    path: PathBuf,
}

impl Scratch {
    fn new() -> Result<Self, String> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let path = std::env::temp_dir().join(format!("rustfs-dto-path-guard-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&path).map_err(|error| format!("cannot create guard scratch directory: {error}"))?;
        let path = fs::canonicalize(&path).unwrap_or(path);
        Ok(Self { path })
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
