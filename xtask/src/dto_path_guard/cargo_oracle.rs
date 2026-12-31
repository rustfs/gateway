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

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use super::build_depinfo;
use super::package_scan::{PackageInfo, TargetInfo, load_packages};
use super::paths::path_to_slash;
use super::probe::parse_dep_info;

pub(super) fn command(args: &[String]) -> ExitCode {
    let mut all_features = false;
    let mut positional = Vec::new();
    for arg in args {
        if arg == "--all-features" {
            all_features = true;
        } else if arg.starts_with('-') {
            eprintln!("check-dto-cargo-oracle: unknown option {arg}");
            return ExitCode::from(2);
        } else {
            positional.push(arg.clone());
        }
    }
    let (root, target_dir) = match positional.as_slice() {
        [root] => (PathBuf::from(root), None),
        [root, target_dir] => (PathBuf::from(root), Some(PathBuf::from(target_dir))),
        _ => {
            eprintln!("usage: cargo xtask check-dto-cargo-oracle [--all-features] <repository-root> [<cargo-target-dir>]");
            return ExitCode::from(2);
        }
    };
    let default_target = root.join("target");
    match run(&root, target_dir.as_deref().unwrap_or(&default_target), all_features) {
        Ok(issues) if issues.is_empty() => ExitCode::SUCCESS,
        Ok(issues) => {
            for issue in issues {
                eprintln!("{issue}");
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("check-dto-cargo-oracle: {error}");
            ExitCode::FAILURE
        }
    }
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
    if target.example_target {
        args.push("--example".to_string());
        args.push(target.name.clone());
    } else if target.src_rel.ends_with("/build.rs")
        || target.crate_type == "proc-macro"
        || (target.crate_type == "lib" && !target.test_target)
    {
        args.push("--lib".to_string());
    } else if target.test_target && target.src_rel.contains("/benches/") {
        args.push("--bench".to_string());
        args.push(target.name.clone());
    } else if target.test_target {
        args.push("--test".to_string());
        args.push(target.name.clone());
    } else if target.crate_type == "bin" {
        args.push("--bin".to_string());
        args.push(target.name.clone());
    }
    args
}

fn pinned_toolchain(root: &Path) -> Option<String> {
    let manifest = fs::read_to_string(root.join("rust-toolchain.toml")).ok()?;
    manifest.lines().find_map(|line| {
        let trimmed = line.trim();
        let value = trimmed.strip_prefix("channel")?.trim().strip_prefix('=')?.trim();
        Some(value.trim_matches('"').trim_matches('\'').to_string()).filter(|value| !value.is_empty())
    })
}

fn run_cargo(root: &Path, target_dir: &Path, args: &[String]) -> Result<(), String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .args(args)
        .current_dir(root)
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_NET_OFFLINE", "true");
    if std::env::var_os("RUSTUP_TOOLCHAIN").is_none()
        && let Some(toolchain) = pinned_toolchain(root)
    {
        command.env("RUSTUP_TOOLCHAIN", toolchain);
    }
    let output = command
        .output()
        .map_err(|error| format!("cannot invoke cargo {}: {error}", args.join(" ")))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let tail: Vec<&str> = stderr.lines().rev().take(25).collect::<Vec<_>>().into_iter().rev().collect();
    Err(format!("cargo {} failed in {}:\n{}", args.join(" "), root.display(), tail.join("\n")))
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

fn run(root: &Path, target_dir: &Path, all_features: bool) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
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
    if all_features {
        base.push("--all-features".to_string());
    }
    commands.push(base);
    for package in &packages {
        for target in &package.targets {
            if target.required_features.is_empty() {
                continue;
            }
            let mut args = target_cargo_args(package, target);
            if all_features && !args.iter().any(|arg| arg == "--all-features") {
                args.push("--all-features".to_string());
            }
            if !commands.iter().any(|existing| existing == &args) {
                commands.push(args);
            }
        }
    }
    for args in &commands {
        run_cargo(&root, &target_dir, args)?;
    }

    let deps_dir = target_dir.join("debug/deps");
    if !deps_dir.is_dir() {
        return Err(format!("Cargo did not produce {}; cannot audit build dep-info", deps_dir.display()));
    }
    let mut dep_files = Vec::new();
    build_depinfo::collect_profile_dep_files(&target_dir.join("debug"), 0, &mut dep_files);
    if dep_files.is_empty() {
        return Err(format!("Cargo produced no dep-info files under {}", target_dir.display()));
    }
    let mut observed = BTreeSet::new();
    for dep_file in &dep_files {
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
    let mut issues = build_depinfo::run(&root, &deps_dir)?;
    issues.sort();
    issues.dedup();
    Ok(issues)
}

#[cfg(test)]
mod tests {
    use super::dependency_matches;
    use std::path::Path;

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
