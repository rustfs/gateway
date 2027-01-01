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
mod build_facts;
mod build_includes;
mod build_script_eval;
mod build_script_parse;
mod cargo_config;
mod cargo_env;
mod cargo_graph;
mod cargo_oracle;
mod cfg;
mod cfg_conflicts;
mod cfg_polarity;
mod cfg_risk;
mod cfg_scan;
mod dep_reexports;
mod depinfo_facts;
mod depinfo_integrity;
mod depinfo_scan;
mod excluded_audit;
mod expansion_oracle;
mod feature_solver;
mod guard_probes;
mod include_aliases;
mod include_eval;
mod include_syntax;
mod macro_expand;
mod macro_exports;
mod macro_guard;
mod macro_invocations;
mod macro_rewrite;
mod macro_template;
mod module_macros;
mod module_scope;
mod observed_units;
mod out_dir_stubs;
mod package_scan;
mod packaging;
mod path_targets;
mod paths;
mod probe;
mod probe_closure;
mod probe_coverage;
mod probe_deps;
mod probe_diag;
mod probe_gates;
mod probe_rewrite;
mod probe_rewrite_scope;
mod probe_shadow;
mod probe_targets;
mod proc_macro_allowlist;
mod proc_macro_builders;
mod proc_macro_deps;
mod proc_macro_format;
mod proc_macro_invocation;
mod proc_macro_reexport;
mod proc_macro_risk;
mod proc_macro_safety;
mod proc_macro_scan;
mod proc_macro_sink;
mod proc_macro_strings;
mod proc_macro_taint;
mod proc_macro_text;
mod proc_macro_tokens;
mod profile_cfgs;
mod rust_source;
mod rustc_flags;
mod rustc_wrapper;
mod source_scan;
mod static_targets;
#[cfg(test)]
mod tests;
mod token_util;
mod toml_lite;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use cfg::{CrateProbePlan, crate_probe_plan};
use guard_probes::{TargetJob, run_target_probes};
use package_scan::{PackageInfo, TargetInfo, load_packages, tracked_files};
use packaging::{audit_mount_symlink, audit_package_list, audit_tracked_symlink};
use paths::crate_dir_for;

pub(crate) fn command(args: &[String]) -> ExitCode {
    let [root] = args else {
        eprintln!("usage: cargo xtask check-dto-packaged-paths <repository-root>");
        return ExitCode::from(2);
    };
    finish("check-dto-packaged-paths", run(Path::new(root)))
}

fn finish(command: &str, result: Result<Vec<String>, String>) -> ExitCode {
    match result {
        Ok(issues) if issues.is_empty() => ExitCode::SUCCESS,
        Ok(issues) => {
            for issue in issues {
                eprintln!("{issue}");
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("{command}: {error}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn build_depinfo_command(args: &[String]) -> ExitCode {
    build_depinfo::command(args)
}

pub(crate) fn rustc_wrapper_command(args: &[String]) -> ExitCode {
    rustc_wrapper::wrapper_command(args)
}

pub(crate) fn cargo_oracle_command(args: &[String]) -> ExitCode {
    cargo_oracle::command(args)
}

pub(crate) fn all_guard_command(args: &[String]) -> ExitCode {
    cargo_oracle::all_command(args)
}

pub(crate) fn graph_oracle_command(args: &[String]) -> ExitCode {
    cargo_graph::command(args)
}

pub(crate) fn expansion_oracle_command(args: &[String]) -> ExitCode {
    expansion_oracle::command(args)
}

pub(crate) fn invariants_command(args: &[String]) -> ExitCode {
    let [root] = args else {
        eprintln!("usage: cargo xtask check-dto-packaged-invariants <repository-root>");
        return ExitCode::from(2);
    };
    finish("check-dto-packaged-invariants", run_invariants(Path::new(root)))
}

pub(super) fn run_invariants(root: &Path) -> Result<Vec<String>, String> {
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
    run_with(root, false)
}

pub(super) fn run_for_oracle(root: &Path) -> Result<Vec<String>, String> {
    run_with(root, true)
}

fn run_with(root: &Path, stub_out_dir: bool) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    let config_issues = cargo_config::compiler_override_issues(&root);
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
    for issue in config_issues {
        guard.issue(format!("repository Cargo configuration overrides the compiler: {issue}"));
    }
    let mut macro_export_sources = all_sources.clone();
    macro_export_sources.extend(tracked.generated_sources.iter().cloned());
    macro_export_sources.extend(tracked.support_sources.iter().cloned());
    let package_macro_exports = guard_probes::collect_dependency_catalog(&guard.root, &packages, &macro_export_sources);
    let scratch = Scratch::new()?;
    let mut index = 0usize;
    let mut template_scan_sources = all_sources.clone();
    template_scan_sources.extend(tracked.generated_sources.iter().cloned());
    template_scan_sources.extend(extra_sources.iter().cloned());
    template_scan_sources.extend(tracked.support_sources.iter().cloned());
    let package_names: Vec<String> = packages.iter().map(|package| package.name.clone()).collect();
    let workspace_template_shadows =
        macro_template::workspace_template_shadows(&guard.root, &package_names, &template_scan_sources);
    let mut proc_macro_scan_sources = all_sources.clone();
    proc_macro_scan_sources.extend(tracked.support_sources.iter().cloned());
    proc_macro_scan_sources.extend(tracked.generated_sources.iter().cloned());
    proc_macro_scan_sources.extend(extra_sources.iter().cloned());
    let proc_macro_risks = proc_macro_risk::collect_proc_macro_risks(&guard.root, &packages, &proc_macro_scan_sources)?;
    let mut plans: HashMap<String, CrateProbePlan> = packages
        .iter()
        .map(|package| {
            let template_shadows = package_template_shadows(&package.dependency_roots, &workspace_template_shadows);
            let proc_macro_roots = proc_macro_risk::package_proc_macro_roots(package);
            (
                package.crate_rel.clone(),
                crate_probe_plan(
                    &guard.root,
                    &all_sources,
                    &tracked.generated_sources,
                    &extra_sources,
                    &package.crate_rel,
                    Some(&package.name),
                    &package.features,
                    &package.default_features,
                    &template_shadows,
                    &tracked.support_sources,
                    &proc_macro_risks,
                    &proc_macro_roots,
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
                package_macro_exports: &package_macro_exports,
            };
            run_target_probes(&mut guard, &scratch.path, &mut index, &job, stub_out_dir);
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
                default_features: Vec::new(),
                targets: Vec::new(),
                dependency_roots: Vec::new(),
            });
        if !plans.contains_key(&package.crate_rel) {
            let template_shadows = package_template_shadows(&package.dependency_roots, &workspace_template_shadows);
            let proc_macro_roots = proc_macro_risk::package_proc_macro_roots(&package);
            let plan = crate_probe_plan(
                &guard.root,
                &all_sources,
                &tracked.generated_sources,
                &extra_sources,
                &package.crate_rel,
                Some(&package.name),
                &package.features,
                &package.default_features,
                &template_shadows,
                &tracked.support_sources,
                &proc_macro_risks,
                &proc_macro_roots,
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
            example_target: false,
            name: package.name.replace('-', "_"),
            kinds: Vec::new(),
            required_features: Vec::new(),
        };
        guard.loaded.insert(relative);
        let job = TargetJob {
            package: &package,
            target: &target,
            source: &source,
            plan,
            tag: "unreachable",
            package_macro_exports: &package_macro_exports,
        };
        run_target_probes(&mut guard, &scratch.path, &mut index, &job, stub_out_dir);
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
                default_features: Vec::new(),
                targets: Vec::new(),
                dependency_roots: Vec::new(),
            });
        if !plans.contains_key(&package.crate_rel) {
            let template_shadows = package_template_shadows(&package.dependency_roots, &workspace_template_shadows);
            let proc_macro_roots = proc_macro_risk::package_proc_macro_roots(&package);
            let plan = crate_probe_plan(
                &guard.root,
                &all_sources,
                &tracked.generated_sources,
                &extra_sources,
                &package.crate_rel,
                Some(&package.name),
                &package.features,
                &package.default_features,
                &template_shadows,
                &tracked.support_sources,
                &proc_macro_risks,
                &proc_macro_roots,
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
            example_target: false,
            name: package.name.replace('-', "_"),
            kinds: Vec::new(),
            required_features: Vec::new(),
        };
        guard.loaded.insert(relative);
        let job = TargetJob {
            package: &package,
            target: &target,
            source: &source,
            plan,
            tag: "generated",
            package_macro_exports: &package_macro_exports,
        };
        run_target_probes(&mut guard, &scratch.path, &mut index, &job, stub_out_dir);
    }
    excluded_audit::audit_excluded_sources(
        &mut guard,
        &tracked_sources,
        &tracked.excluded,
        &tracked.support_sources,
        &extra_sources,
        &packages,
        &proc_macro_risks,
    )?;
    audit_package_list(&mut guard, &packages);
    Ok(guard.issues)
}

fn package_template_shadows(dependency_roots: &[(String, String)], workspace_shadows: &HashSet<String>) -> HashSet<String> {
    let mut shadows = workspace_shadows.clone();
    for marker in macro_template::dependency_template_markers(dependency_roots) {
        shadows.insert(marker);
    }
    shadows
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
