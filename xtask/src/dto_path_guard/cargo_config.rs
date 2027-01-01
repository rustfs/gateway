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

//! Repository Cargo-config compiler override detection for the DTO path guard.
//!
//! Responsible for: detecting repository-controlled `.cargo/config` and `.cargo/config.toml`
//! files (at the repository root, in nested packages, or anywhere in the tree) that override
//! Cargo's compiler or wrapper selection via `[build] rustc`, `rustc-wrapper`,
//! `rustc-workspace-wrapper` (hyphen or underscore spelling), `[env]` entries for `RUSTC`,
//! `RUSTC_WRAPPER`, or `RUSTC_WORKSPACE_WRAPPER`, or the output/target layout via `[build]
//! target-dir` and non-host `[build] target`. NOT responsible for: parsing rustflags facts
//! (those are legitimate and parsed separately) or invoking Cargo. Upstream: repository files.
//! Downstream: `cargo_oracle.rs`, `build_depinfo.rs`, and `dto_path_guard.rs`.

use std::fs;
use std::path::{Path, PathBuf};

const COMPILER_BUILD_KEYS: &[&str] = &[
    "rustc",
    "rustc-wrapper",
    "rustc-workspace-wrapper",
    "rustc_wrapper",
    "rustc_workspace_wrapper",
];
const COMPILER_ENV_KEYS: &[&str] = &["RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"];

fn push_cargo_configs(directory: &Path, out: &mut Vec<PathBuf>) {
    let cargo_dir = directory.join(".cargo");
    for file in ["config.toml", "config"] {
        let candidate = cargo_dir.join(file);
        if candidate.is_file() {
            out.push(candidate);
        }
    }
}

fn collect_config_paths(directory: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 16 {
        return;
    }
    push_cargo_configs(directory, out);
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if matches!(name, "target" | ".git" | "node_modules" | ".cargo") {
            continue;
        }
        collect_config_paths(&path, out, depth + 1);
    }
}

fn config_override_issues_in(path: &Path, root: &Path) -> Vec<String> {
    let mut issues = Vec::new();
    let relative = path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/");
    let Ok(text) = fs::read_to_string(path) else {
        return issues;
    };
    let Ok(table) = super::toml_lite::parse(&text) else {
        issues.push(format!("{relative}: cannot parse repository Cargo config; refusing to trust the build"));
        return issues;
    };
    if let Some(build) = table.get_table("build") {
        for key in COMPILER_BUILD_KEYS {
            if build.get(key).is_some() {
                issues.push(format!("{relative}: [build] {key} overrides the Cargo compiler"));
            }
        }
        if build.get("target-dir").is_some() || build.get("target_dir").is_some() {
            issues.push(format!(
                "{relative}: [build] target-dir redirects Cargo output away from the audited directory"
            ));
        }
        if let Some(target) = build.get("target") {
            let host = super::cargo_env::host_target_triple(root);
            let is_host = !host.is_empty() && target.as_str().map(str::trim) == Some(host.as_str());
            if !is_host {
                issues.push(format!("{relative}: [build] target overrides the Cargo build target"));
            }
        }
    }
    if let Some(env) = table.get_table("env") {
        for key in COMPILER_ENV_KEYS {
            if env.get(key).is_some() {
                issues.push(format!("{relative}: [env] {key} overrides the Cargo compiler"));
            }
        }
    }
    issues
}

pub(super) fn compiler_override_issues(root: &Path) -> Vec<String> {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut paths = Vec::new();
    collect_config_paths(&root, &mut paths, 0);
    paths.sort();
    paths.dedup();
    let mut issues = Vec::new();
    for path in paths {
        issues.extend(config_override_issues_in(&path, &root));
    }
    issues.sort();
    issues.dedup();
    issues
}

pub(super) fn compiler_override_error(root: &Path) -> Option<String> {
    let issues = compiler_override_issues(root);
    (!issues.is_empty()).then(|| {
        format!(
            "repository Cargo configuration overrides the compiler or target layout and is not trusted: {}",
            issues.join("; ")
        )
    })
}
