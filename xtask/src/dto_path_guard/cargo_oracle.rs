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

//! Cargo-driven compiler oracle for the DTO package boundary.
//!
//! Responsible for: selecting every workspace target (including required-features targets), invoking
//! Cargo offline per workspace, covering target configurations, collecting emitted dep-info files,
//! verifying every metadata target was observed, and delegating dependency classification to
//! `build_depinfo`. NOT responsible for: rustc probe overlays, static excluded audits, packaging
//! invariants, or feature discovery beyond metadata/default/all-features modes. Upstream: Cargo and
//! workspace metadata. Downstream: `cargo_oracle_command`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use super::build_depinfo;
use super::observed_units::{CargoArtifact, CargoBuildScript, WrapperScope, build_observed_units};
use super::package_scan::{PackageInfo, TargetInfo, load_packages};
use super::paths::path_to_slash;
use super::probe::parse_dep_info;
use super::rustc_wrapper::OBSERVE_ENV;

#[derive(Clone, Copy, Default)]
pub(super) struct OracleOptions {
    pub(super) all_features: bool,
    pub(super) require_fresh: bool,
    pub(super) graph: bool,
    pub(super) invariants: bool,
}

struct TargetScratch {
    path: PathBuf,
}

impl TargetScratch {
    fn new() -> Result<Self, String> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rustfs-dto-oracle-target-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&path).map_err(|error| format!("cannot create isolated oracle target directory: {error}"))?;
        Ok(Self { path })
    }
}

impl Drop for TargetScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn parse_oracle_args(args: &[String], all_command: bool) -> Result<(PathBuf, Option<PathBuf>, OracleOptions), String> {
    let mut options = OracleOptions {
        graph: all_command,
        invariants: all_command,
        ..OracleOptions::default()
    };
    let mut positional = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--all-features" => options.all_features = true,
            "--fresh" => options.require_fresh = true,
            "--graph" => options.graph = true,
            "--no-graph" => options.graph = false,
            "--no-invariants" => options.invariants = false,
            value if value.starts_with('-') => return Err(format!("unknown option {value}")),
            value => positional.push(value.to_string()),
        }
    }
    let (root, target_dir) = match positional.as_slice() {
        [root] => (PathBuf::from(root), None),
        [root, target_dir] => (PathBuf::from(root), Some(PathBuf::from(target_dir))),
        _ => {
            return Err(format!(
                "usage: cargo xtask check-dto-{} [--all-features] [--fresh] [--graph|--no-graph] <repository-root> [<cargo-target-dir>]",
                if all_command { "all" } else { "cargo-oracle" }
            ));
        }
    };
    Ok((root, target_dir, options))
}

pub(super) fn command(args: &[String]) -> ExitCode {
    let (root, target_dir, options) = match parse_oracle_args(args, false) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("check-dto-cargo-oracle: {error}");
            return ExitCode::from(2);
        }
    };
    let fresh_scratch = if target_dir.is_none() && options.require_fresh {
        match TargetScratch::new() {
            Ok(scratch) => Some(scratch),
            Err(error) => {
                eprintln!("check-dto-cargo-oracle: {error}");
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };
    let default_target = root.join("target");
    let target = target_dir
        .as_deref()
        .or_else(|| fresh_scratch.as_ref().map(|scratch| scratch.path.as_path()))
        .unwrap_or(&default_target);
    super::finish("check-dto-cargo-oracle", run(&root, target, options))
}

pub(super) fn all_command(args: &[String]) -> ExitCode {
    let (root, target_dir, mut options) = match parse_oracle_args(args, true) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("check-dto-all: {error}");
            return ExitCode::from(2);
        }
    };
    if target_dir.is_none() {
        options.require_fresh = true;
    }
    let fresh_scratch = if target_dir.is_none() {
        match TargetScratch::new() {
            Ok(scratch) => Some(scratch),
            Err(error) => {
                eprintln!("check-dto-all: {error}");
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };
    let default_target = root.join("target");
    let target = target_dir
        .as_deref()
        .or_else(|| fresh_scratch.as_ref().map(|scratch| scratch.path.as_path()))
        .unwrap_or(&default_target);
    super::finish("check-dto-all", run(&root, target, options))
}

fn target_cargo_args(package: &PackageInfo, target: &TargetInfo) -> Vec<String> {
    let mut args = vec![
        "check".to_string(),
        "--offline".to_string(),
        "-p".to_string(),
        package.name.clone(),
    ];
    if !target.required_features.is_empty() {
        args.push("--features".to_string());
        args.push(target.required_features.join(","));
    }
    let has_kind = |kind: &str| target.kinds.iter().any(|candidate| candidate == kind);
    if target.example_target || has_kind("example") {
        args.push("--example".to_string());
        args.push(target.name.clone());
    } else if has_kind("bench") || (target.kinds.is_empty() && target.test_target && target.src_rel.contains("/benches/")) {
        args.push("--bench".to_string());
        args.push(target.name.clone());
    } else if has_kind("test") || (target.kinds.is_empty() && target.test_target) {
        args.push("--test".to_string());
        args.push(target.name.clone());
    } else if has_kind("bin") || (!has_kind("lib") && target.required_features.is_empty() && target.crate_type == "bin") {
        args.push("--bin".to_string());
        args.push(target.name.clone());
    } else if has_kind("lib")
        || has_kind("proc-macro")
        || has_kind("rlib")
        || has_kind("dylib")
        || target.crate_type == "proc-macro"
        || target.crate_type == "lib"
        || target.src_rel.ends_with("/build.rs")
    {
        args.push("--lib".to_string());
    }
    args
}

pub(super) fn pinned_toolchain(root: &Path) -> Option<String> {
    let manifest = fs::read_to_string(root.join("rust-toolchain.toml")).ok()?;
    let table = super::toml_lite::parse(&manifest).ok()?;
    let channel = super::toml_lite::lookup(&table, &["toolchain", "channel"])?.as_str()?;
    let channel = channel.trim();
    (!channel.is_empty()).then(|| channel.to_string())
}

fn artifact_dep_file(path: &Path) -> Option<PathBuf> {
    if path.extension().and_then(|extension| extension.to_str()) == Some("d") {
        return path.is_file().then(|| path.to_path_buf());
    }
    let parent = path.parent()?;
    let file_name = path.file_name()?.to_str()?;
    if file_name.contains("build-script-build")
        && let Ok(entries) = fs::read_dir(parent)
    {
        for entry in entries.flatten() {
            let candidate = entry.path();
            if candidate
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("build_script_") && name.ends_with(".d"))
            {
                return Some(candidate);
            }
        }
    }
    let mut stem = file_name.to_string();
    for extension in ["rmeta", "rlib", "dylib", "so", "a", "dll", "lib", "pdb", "exe"] {
        if let Some(rest) = stem.strip_suffix(&format!(".{extension}")) {
            stem = rest.to_string();
            break;
        }
    }
    if let Some(rest) = stem.strip_prefix("lib") {
        let candidate = parent.join(format!("{rest}.d"));
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let candidate = parent.join(format!("{stem}.d"));
    candidate.is_file().then_some(candidate)
}

struct ObserveScratch {
    path: PathBuf,
}

impl ObserveScratch {
    fn new() -> Result<Self, String> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rustfs-dto-observe-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&path).map_err(|error| format!("cannot create observe directory: {error}"))?;
        let path = fs::canonicalize(&path).unwrap_or(path);
        Ok(Self { path })
    }
}

impl Drop for ObserveScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CargoRunFacts {
    owned: HashSet<PathBuf>,
    out_dirs: HashSet<PathBuf>,
    artifacts: Vec<CargoArtifact>,
    build_scripts: Vec<CargoBuildScript>,
}

fn message_strings(message: &serde_json::Value, key: &str) -> Vec<String> {
    message
        .get(key)
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn run_cargo(root: &Path, target_dir: &Path, args: &[String], observe_dir: &Path) -> Result<CargoRunFacts, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command_args = args.to_vec();
    command_args.push("--message-format=json-render-diagnostics".to_string());
    let mut command = Command::new(cargo);
    super::cargo_env::sanitize_cargo_env(&mut command);
    super::cargo_env::pin_rust_toolchain(&mut command, root);
    command
        .args(&command_args)
        .current_dir(root)
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_NET_OFFLINE", "true");
    let wrapper =
        std::env::current_exe().map_err(|error| format!("cannot resolve xtask executable for RUSTC_WRAPPER: {error}"))?;
    command
        .env("RUSTC_WRAPPER", wrapper)
        .env("DTO_GUARD_WRAPPER_MODE", "1")
        .env(OBSERVE_ENV, observe_dir);
    let output = command
        .output()
        .map_err(|error| format!("cannot invoke cargo {}: {error}", args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tail: Vec<&str> = stderr.lines().rev().take(25).collect::<Vec<_>>().into_iter().rev().collect();
        return Err(format!("cargo {} failed in {}:\n{}", args.join(" "), root.display(), tail.join("\n")));
    }
    let mut facts = CargoRunFacts {
        owned: HashSet::new(),
        out_dirs: HashSet::new(),
        artifacts: Vec::new(),
        build_scripts: Vec::new(),
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let Ok(message) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        match message.get("reason").and_then(serde_json::Value::as_str) {
            Some("compiler-artifact") => {
                let mut artifact_dep = None;
                if let Some(filenames) = message.get("filenames").and_then(serde_json::Value::as_array) {
                    for filename in filenames.iter().filter_map(serde_json::Value::as_str) {
                        if let Some(dep_file) = artifact_dep_file(Path::new(filename))
                            && let Ok(canonical) = fs::canonicalize(dep_file)
                        {
                            if artifact_dep.is_none() {
                                artifact_dep = Some(canonical.clone());
                            }
                            facts.owned.insert(canonical);
                        }
                    }
                }
                if let Some(dep_file) = artifact_dep
                    && let Some(manifest_path) = message.get("manifest_path").and_then(serde_json::Value::as_str)
                {
                    let target = message.get("target");
                    let profile = message.get("profile");
                    let mut target_kinds = target.map(|target| message_strings(target, "kind")).unwrap_or_default();
                    if target_kinds.is_empty()
                        && let Some(target) = target
                    {
                        target_kinds = message_strings(target, "crate_types");
                    }
                    let test_profile = profile
                        .and_then(|profile| profile.get("test"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let debug_assertions = profile
                        .and_then(|profile| profile.get("debug_assertions"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let opt_level = profile
                        .and_then(|profile| profile.get("opt_level"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    facts.artifacts.push(CargoArtifact {
                        dep_file,
                        manifest_path: manifest_path.to_string(),
                        target_kinds,
                        test_profile,
                        debug_assertions,
                        opt_level,
                        features: message_strings(&message, "features"),
                        command_index: 0,
                        fresh: message.get("fresh").and_then(serde_json::Value::as_bool).unwrap_or(false),
                    });
                }
            }
            Some("build-script-executed") => {
                let out_dir = message.get("out_dir").and_then(serde_json::Value::as_str).map(PathBuf::from);
                if let Some(package_id) = message.get("package_id").and_then(serde_json::Value::as_str) {
                    let env = message
                        .get("env")
                        .and_then(serde_json::Value::as_array)
                        .map(|pairs| {
                            pairs
                                .iter()
                                .filter_map(|pair| {
                                    let pair = pair.as_array()?;
                                    let key = pair.first()?.as_str()?;
                                    let value = pair.get(1)?.as_str()?;
                                    Some((key.to_string(), value.to_string()))
                                })
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    facts.build_scripts.push(CargoBuildScript {
                        package_id: package_id.to_string(),
                        cfgs: message_strings(&message, "cfgs"),
                        env,
                        out_dir: out_dir
                            .as_deref()
                            .and_then(|path| fs::canonicalize(path).ok())
                            .or_else(|| out_dir.clone()),
                        command_index: 0,
                    });
                }
                if let Some(out_path) = out_dir.as_deref() {
                    if let Ok(canonical) = fs::canonicalize(out_path) {
                        facts.out_dirs.insert(canonical);
                    }
                    if let Some(unit_dir) = out_path.parent()
                        && let Ok(entries) = fs::read_dir(unit_dir)
                    {
                        for entry in entries.flatten() {
                            let path = entry.path();
                            if path
                                .file_name()
                                .and_then(|name| name.to_str())
                                .is_some_and(|name| name.starts_with("build_script_") && name.ends_with(".d"))
                                && let Ok(canonical) = fs::canonicalize(path)
                            {
                                facts.owned.insert(canonical);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if facts.owned.is_empty() {
        return Err(format!(
            "Cargo reported no dep-info artifacts for `cargo {}` in {}",
            args.join(" "),
            root.display()
        ));
    }
    Ok(facts)
}

fn profile_root_for_dep(dep_file: &Path) -> Option<PathBuf> {
    for ancestor in dep_file.ancestors() {
        if ancestor.file_name().and_then(|name| name.to_str()) == Some("debug")
            && (ancestor.join(".fingerprint").is_dir() || ancestor.join("deps").is_dir())
        {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

fn dependency_matches(dep: &str, root: &Path, root_canon: &Path, src_rel: &str) -> bool {
    let normalized = dep.replace('\\', "/");
    if normalized == src_rel || normalized.ends_with(&format!("/{src_rel}")) {
        return true;
    }
    let path = Path::new(dep);
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    fs::canonicalize(absolute)
        .ok()
        .and_then(|resolved| resolved.strip_prefix(root_canon).ok().and_then(path_to_slash))
        .is_some_and(|relative| relative == src_rel)
}

fn run(root: &Path, target_dir: &Path, options: OracleOptions) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    if let Some(error) = super::cargo_config::compiler_override_error(&root) {
        return Err(error);
    }
    let root_canon = root.clone();
    fs::create_dir_all(target_dir)
        .map_err(|error| format!("cannot create Cargo target directory {}: {error}", target_dir.display()))?;
    let target_dir = fs::canonicalize(target_dir).map_err(|error| format!("cannot resolve Cargo target directory: {error}"))?;
    let packages = load_packages(&root)?;

    let mut commands: Vec<Vec<String>> = Vec::new();
    let mut base = vec![
        "check".to_string(),
        "--workspace".to_string(),
        "--all-targets".to_string(),
        "--offline".to_string(),
    ];
    if options.all_features {
        base.push("--all-features".to_string());
    }
    if root.join("Cargo.lock").is_file() {
        base.push("--locked".to_string());
    }
    commands.push(base);
    for package in &packages {
        for target in &package.targets {
            if target.required_features.is_empty() {
                continue;
            }
            let mut args = target_cargo_args(package, target);
            if options.all_features && !args.iter().any(|arg| arg == "--all-features") {
                args.push("--all-features".to_string());
            }
            if root.join("Cargo.lock").is_file() && !args.iter().any(|arg| arg == "--locked") {
                args.push("--locked".to_string());
            }
            if !commands.iter().any(|existing| existing == &args) {
                commands.push(args);
            }
        }
    }
    let observe_dir = ObserveScratch::new()?;
    let mut owned_dep_files: HashSet<PathBuf> = HashSet::new();
    let mut executed_out_dirs: HashSet<PathBuf> = HashSet::new();
    let mut artifacts: Vec<CargoArtifact> = Vec::new();
    let mut build_scripts: Vec<CargoBuildScript> = Vec::new();
    for (command_index, args) in commands.iter().enumerate() {
        let mut facts = run_cargo(&root, &target_dir, args, &observe_dir.path)?;
        for artifact in &mut facts.artifacts {
            artifact.command_index = command_index;
        }
        for script in &mut facts.build_scripts {
            script.command_index = command_index;
        }
        owned_dep_files.extend(facts.owned);
        executed_out_dirs.extend(facts.out_dirs);
        artifacts.extend(facts.artifacts);
        build_scripts.extend(facts.build_scripts);
    }
    if owned_dep_files.is_empty() {
        return Err(format!("Cargo produced no dep-info files under {}", target_dir.display()));
    }
    if options.require_fresh {
        let fresh: Vec<String> = artifacts
            .iter()
            .filter(|artifact| artifact.fresh)
            .map(|artifact| artifact.dep_file.display().to_string())
            .collect();
        if !fresh.is_empty() {
            return Err(format!(
                "Cargo marked units fresh (cached) although --fresh was requested: {}",
                fresh.join(", ")
            ));
        }
    }
    let mut observed = BTreeSet::new();
    for dep_file in &owned_dep_files {
        let text =
            fs::read_to_string(dep_file).map_err(|error| format!("cannot read dep-info {}: {error}", dep_file.display()))?;
        for dependency in parse_dep_info(&text)? {
            observed.insert(dependency);
        }
    }
    let mut missing = Vec::new();
    for package in &packages {
        for target in &package.targets {
            if !observed
                .iter()
                .any(|dependency| dependency_matches(dependency, &root, &root_canon, &target.src_rel))
            {
                missing.push(format!("{}:{}", package.name, target.src_rel));
            }
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "Cargo oracle did not observe target sources in dep-info (coverage gap): {}",
            missing.join(", ")
        ));
    }
    let mut groups: HashMap<PathBuf, HashSet<PathBuf>> = HashMap::new();
    for dep_file in &owned_dep_files {
        let Some(profile_root) = profile_root_for_dep(dep_file) else {
            return Err(format!("cannot determine Cargo profile directory for dep-info {}", dep_file.display()));
        };
        groups.entry(profile_root).or_default().insert(dep_file.clone());
    }
    let mut issues = Vec::new();
    for (profile_root, dep_files) in groups {
        let deps_dir = profile_root.join("deps");
        if !deps_dir.is_dir() {
            return Err(format!("Cargo profile has no deps directory: {}", deps_dir.display()));
        }
        let group_artifacts: Vec<CargoArtifact> = artifacts
            .iter()
            .filter(|artifact| dep_files.contains(&artifact.dep_file))
            .cloned()
            .collect();
        let observed_units = build_observed_units(
            &root,
            &deps_dir,
            &packages,
            &group_artifacts,
            &build_scripts,
            &WrapperScope {
                observe_dir: &observe_dir.path,
                owned_dep_files: &owned_dep_files,
                group_dep_files: &dep_files,
            },
        )?;
        issues.extend(build_depinfo::run_filtered_with(
            &root,
            &deps_dir,
            Some(&dep_files),
            Some("dev"),
            Some(&target_dir),
            Some(&executed_out_dirs),
            Some(&observed_units),
        )?);
    }
    register_probe_build_facts(&root, &packages, &build_scripts, &target_dir);
    issues.extend(super::run_for_oracle(&root)?);
    if options.graph {
        issues.extend(super::cargo_graph::verify(&root, &artifacts)?);
    }
    if options.invariants {
        issues.extend(super::run_invariants(&root)?);
    }
    issues.sort();
    issues.dedup();
    Ok(issues)
}

#[derive(Default)]
struct MergedProbeBuildFacts {
    envs: BTreeMap<String, Option<String>>,
    out_dirs: Vec<PathBuf>,
}

/// Registers Cargo's authoritative build-script env and OUT_DIR facts for oracle probes. Conflicting
/// values for the same key across commands are dropped so the probe still fails closed.
fn register_probe_build_facts(root: &Path, packages: &[PackageInfo], build_scripts: &[CargoBuildScript], target_dir: &Path) {
    let by_name: HashMap<&str, &str> = packages
        .iter()
        .map(|package| (package.name.as_str(), package.crate_rel.as_str()))
        .collect();
    let mut merged: HashMap<String, MergedProbeBuildFacts> = HashMap::new();
    for script in build_scripts {
        let Some(name) = super::observed_units::package_name_from_id(&script.package_id) else {
            continue;
        };
        let Some(crate_rel) = by_name.get(name.as_str()) else {
            continue;
        };
        let entry = merged.entry((*crate_rel).to_string()).or_default();
        for (key, value) in &script.env {
            match entry.envs.get_mut(key) {
                Some(existing) if existing.as_deref() != Some(value.as_str()) => *existing = None,
                Some(_) => {}
                None => {
                    entry.envs.insert(key.clone(), Some(value.clone()));
                }
            }
        }
        if let Some(out_dir) = &script.out_dir {
            let out_dir = fs::canonicalize(out_dir).unwrap_or_else(|_| out_dir.clone());
            if out_dir.starts_with(target_dir) && !entry.out_dirs.contains(&out_dir) {
                entry.out_dirs.push(out_dir);
            }
        }
    }
    let facts = merged
        .into_iter()
        .map(|(crate_rel, merged)| {
            (
                crate_rel,
                super::build_facts::AuthoritativeBuildFacts {
                    envs: merged
                        .envs
                        .into_iter()
                        .filter_map(|(key, value)| value.map(|value| (key, value)))
                        .collect(),
                    out_dirs: merged.out_dirs,
                },
            )
        })
        .collect();
    super::build_facts::register_authoritative_build_facts(root, facts);
}

#[cfg(test)]
mod tests {
    use super::{dependency_matches, parse_oracle_args};
    use std::path::{Path, PathBuf};

    #[test]
    fn oracle_argument_defaults_distinguish_all_from_cargo_oracle() {
        let args: Vec<String> = ["/repo", "/tmp/target"].into_iter().map(str::to_string).collect();
        let (root, target, oracle) = parse_oracle_args(&args, false).expect("cargo oracle args");
        assert_eq!(root, PathBuf::from("/repo"));
        assert_eq!(target, Some(PathBuf::from("/tmp/target")));
        assert!(!oracle.graph && !oracle.invariants && !oracle.all_features && !oracle.require_fresh);
        let (_, _, all) = parse_oracle_args(&args, true).expect("all args");
        assert!(all.graph && all.invariants);
        let flags: Vec<String> = ["--fresh", "--all-features", "--no-graph", "--no-invariants", "/repo"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let (_, target, tuned) = parse_oracle_args(&flags, true).expect("tuned all args");
        assert_eq!(target, None);
        assert!(tuned.require_fresh && tuned.all_features && !tuned.graph && !tuned.invariants);
        assert!(parse_oracle_args(&["--bogus".to_string(), "/repo".to_string()], false).is_err());
        assert!(parse_oracle_args(&[], false).is_err());
    }

    #[test]
    fn dependency_matching_accepts_relative_and_absolute_paths() {
        let root = Path::new("/tmp/cargo-oracle-root");
        assert!(dependency_matches("crates/consumer/src/lib.rs", root, root, "crates/consumer/src/lib.rs"));
        assert!(dependency_matches(
            "/tmp/cargo-oracle-root/crates/consumer/src/lib.rs",
            root,
            root,
            "crates/consumer/src/lib.rs"
        ));
        assert!(!dependency_matches(
            "crates/consumer/src/other.rs",
            root,
            root,
            "crates/consumer/src/lib.rs"
        ));
    }
}
