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

mod build_depinfo;
mod build_includes;
mod cfg;
mod cfg_conflicts;
mod cfg_polarity;
mod cfg_risk;
mod cfg_scan;
mod packaging;
mod paths;
mod probe;
#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use cfg::{CrateProbePlan, crate_probe_plan};
use packaging::{audit_mount_symlink, audit_package_list, audit_tracked_symlink};
use paths::{
    crate_dir_for, dependency_allowed, direct_generated_non_dto, is_excluded_crate_subpath, is_excluded_source,
    normalize_dependency_path, path_to_slash,
};
use probe::{ProbeContext, ProbeInvocation, ProbeMode, probe};
use serde_json::Value;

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

#[derive(Clone)]
struct PackageInfo {
    crate_rel: String,
    name: String,
    version: String,
    edition: String,
    features: Vec<String>,
    targets: Vec<TargetInfo>,
}

#[derive(Clone)]
struct TargetInfo {
    src_rel: String,
    crate_type: String,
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
    let plans: HashMap<String, CrateProbePlan> = packages
        .iter()
        .map(|package| {
            (
                package.crate_rel.clone(),
                crate_probe_plan(
                    &guard.root,
                    &all_sources,
                    &tracked.generated_sources,
                    &tracked.extra_sources,
                    &package.crate_rel,
                    &package.features,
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
        let plan = plans
            .get(&package.crate_rel)
            .cloned()
            .unwrap_or_else(|| CrateProbePlan::default_for(&package.features));
        for target in &package.targets {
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
                plan: &plan,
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
        let plan = plans.get(&package.crate_rel).cloned().unwrap_or_else(|| {
            crate_probe_plan(
                &guard.root,
                &all_sources,
                &tracked.generated_sources,
                &tracked.extra_sources,
                &package.crate_rel,
                &package.features,
            )
        });
        for error in &plan.errors {
            guard.issue(error.clone());
        }
        let target = TargetInfo {
            src_rel: relative.clone(),
            crate_type: "lib".to_string(),
        };
        guard.loaded.insert(relative);
        let job = TargetJob {
            package: &package,
            target: &target,
            source: &source,
            plan: &plan,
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
        if !cfg::source_requires_standalone_probe(&source) {
            continue;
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
        let plan = plans.get(&package.crate_rel).cloned().unwrap_or_else(|| {
            crate_probe_plan(
                &guard.root,
                &all_sources,
                &tracked.generated_sources,
                &tracked.extra_sources,
                &package.crate_rel,
                &package.features,
            )
        });
        for error in &plan.errors {
            guard.issue(error.clone());
        }
        let target = TargetInfo {
            src_rel: relative.clone(),
            crate_type: "lib".to_string(),
        };
        guard.loaded.insert(relative);
        let job = TargetJob {
            package: &package,
            target: &target,
            source: &source,
            plan: &plan,
            tag: "generated",
        };
        run_target_probes(&mut guard, &scratch.path, &mut index, &job);
    }
    audit_package_list(&mut guard, &packages);
    Ok(guard.issues)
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
    let include_targets = build_includes::collect_probe_include_targets(
        &guard.root,
        &guard.root_canon,
        &outcome.mirror,
        context.source_rel,
        &outcome.dependencies,
    );
    let path_targets = build_includes::collect_probe_path_targets(
        &guard.root,
        &guard.root_canon,
        &outcome.mirror,
        context.source_rel,
        &outcome.dependencies,
    );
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
                if remaining.contains(&dependency) || !include_targets.contains(&dependency) || path_targets.contains(&dependency)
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
    if lexical == context.source_rel {
        guard.loaded.insert(lexical);
        return;
    }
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
    if dependency_allowed(context.crate_rel, &lexical, &actual_rel, context.test_cfg) {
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

pub(super) fn validate_packages(root: &Path) -> Result<(), String> {
    load_packages(root).map(|_| ())
}
fn load_packages(root: &Path) -> Result<Vec<PackageInfo>, String> {
    let output = Command::new("cargo")
        .current_dir(root)
        .args(["metadata", "--no-deps", "--format-version", "1", "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .output()
        .map_err(|error| format!("cannot run cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!("cargo metadata failed: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    let value: Value = serde_json::from_slice(&output.stdout).map_err(|error| format!("cannot parse cargo metadata: {error}"))?;
    let Some(packages) = value.get("packages").and_then(Value::as_array) else {
        return Err("cargo metadata reported no packages".to_string());
    };
    let mut result = Vec::new();
    for package in packages {
        let Some(manifest) = package.get("manifest_path").and_then(Value::as_str) else {
            continue;
        };
        let manifest_path = Path::new(manifest);
        let relative = manifest_path
            .strip_prefix(root)
            .ok()
            .and_then(path_to_slash)
            .unwrap_or_default();
        if !relative.starts_with("crates/") {
            continue;
        }
        let Some((crate_rel, _)) = relative.rsplit_once('/') else {
            continue;
        };
        if crate_rel.split('/').count() != 2 || !crate_rel.starts_with("crates/") {
            continue;
        }
        let name = package.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        let version = package.get("version").and_then(Value::as_str).unwrap_or("0.0.0").to_string();
        let edition = package.get("edition").and_then(Value::as_str).unwrap_or("2024").to_string();
        let mut features: Vec<String> = package
            .get("features")
            .and_then(Value::as_object)
            .map(|features| features.keys().cloned().collect())
            .unwrap_or_default();
        features.sort();
        let mut targets = Vec::new();
        if let Some(target_values) = package.get("targets").and_then(Value::as_array) {
            for target in target_values {
                let kinds: Vec<&str> = target
                    .get("kind")
                    .and_then(Value::as_array)
                    .map(|kinds| kinds.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                if kinds.iter().any(|kind| matches!(*kind, "example" | "test" | "bench")) {
                    continue;
                }
                let Some(src_path) = target.get("src_path").and_then(Value::as_str) else {
                    continue;
                };
                let target_name = target.get("name").and_then(Value::as_str).unwrap_or("target");
                let Some(src_rel) = Path::new(src_path).strip_prefix(root).ok().and_then(path_to_slash) else {
                    return Err(format!(
                        "{relative}: package {name} target {target_name} source {src_path} is outside the repository"
                    ));
                };
                if !src_rel.starts_with(&format!("{crate_rel}/")) {
                    return Err(format!(
                        "{relative}: package {name} target {target_name} source {src_rel} is outside crate directory {crate_rel}"
                    ));
                }
                if is_excluded_crate_subpath(&src_rel, crate_rel) {
                    return Err(format!(
                        "{relative}: package {name} target {target_name} source {src_rel} is under an excluded test/bench/example directory"
                    ));
                }
                let crate_type = if kinds.contains(&"proc-macro") {
                    "proc-macro"
                } else if kinds.iter().any(|kind| matches!(*kind, "bin" | "custom-build")) {
                    "bin"
                } else {
                    "lib"
                };
                targets.push(TargetInfo {
                    src_rel,
                    crate_type: crate_type.to_string(),
                });
            }
        }
        result.push(PackageInfo {
            crate_rel: crate_rel.to_string(),
            name,
            version,
            edition,
            features,
            targets,
        });
    }
    Ok(result)
}

struct TrackedFiles {
    sources: Vec<String>,
    excluded: Vec<String>,
    generated_sources: Vec<String>,
    extra_sources: Vec<String>,
    symlinks: Vec<String>,
}

fn tracked_files(root: &Path) -> Result<TrackedFiles, String> {
    let sources_output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "core.quotepath=false", "ls-files", "-z", "--", "crates", "generated"])
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !sources_output.status.success() {
        return Err(format!("git source enumeration failed: {}", sources_output.status));
    }
    let mut sources = Vec::new();
    let mut excluded_sources = Vec::new();
    let mut generated_sources = Vec::new();
    let mut extra_sources = Vec::new();
    for raw in sources_output.stdout.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let relative = std::str::from_utf8(raw)
            .map_err(|_| "tracked source path is not UTF-8".to_string())?
            .to_string();
        if !relative.ends_with(".rs") {
            extra_sources.push(relative);
            continue;
        }
        if relative.starts_with("crates/") {
            if is_excluded_source(&relative) {
                excluded_sources.push(relative);
            } else {
                sources.push(relative);
            }
        } else if relative.starts_with("generated/") {
            generated_sources.push(relative);
        }
    }
    sources.sort();
    sources.dedup();
    excluded_sources.sort();
    excluded_sources.dedup();
    generated_sources.sort();
    generated_sources.dedup();

    let symlink_output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.quotepath=false",
            "ls-files",
            "--stage",
            "-z",
            "--",
            "crates",
            "generated",
        ])
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !symlink_output.status.success() {
        return Err(format!("git symlink enumeration failed: {}", symlink_output.status));
    }
    let mut symlinks = Vec::new();
    for raw in symlink_output.stdout.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let entry = std::str::from_utf8(raw).map_err(|_| "tracked source path is not UTF-8".to_string())?;
        let Some((metadata, path)) = entry.split_once('\t') else {
            return Err(format!("unexpected git ls-files entry: {entry}"));
        };
        if metadata.split(' ').next() == Some("120000") {
            symlinks.push(path.to_string());
        }
    }
    symlinks.sort();
    symlinks.dedup();
    let symlink_set: HashSet<&str> = symlinks.iter().map(String::as_str).collect();
    extra_sources.retain(|relative| !symlink_set.contains(relative.as_str()));
    extra_sources.sort();
    extra_sources.dedup();
    Ok(TrackedFiles {
        sources,
        excluded: excluded_sources,
        generated_sources,
        extra_sources,
        symlinks,
    })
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
