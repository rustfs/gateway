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

//! Packaging-boundary audits for the DTO path guard.
//!
//! Responsible for: checking the `crates/types/generated` mount symlink, auditing tracked
//! symlinks under `crates/` and `generated/`, and verifying `cargo package --list` includes
//! exactly the tracked `generated/dto` tree. NOT responsible for: rustc dep-info probes, build
//! dep-info, or source path classification. Upstream: git, Cargo metadata, and `cargo package`.
//! Downstream: `dto_path_guard.rs` and `check-dto-packaged-invariants`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use super::paths::{
    allowed_mount_target, crate_dir_for, is_under, normalize_components, path_to_slash, symlink_target_inside_crate,
};
use super::{Audit, PackageInfo};

pub(super) fn audit_mount_symlink(guard: &mut Audit) {
    let relative = "crates/types/generated";
    let expected = "generated/dto";
    let path = guard.root.join(relative);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let link = match fs::read_link(&path) {
                Ok(link) => link,
                Err(error) => {
                    guard.issue(format!("{relative}: cannot read mount symlink: {error}"));
                    return;
                }
            };
            let Some(link_str) = link.to_str() else {
                guard.issue(format!("{relative}: mount symlink has a non-UTF-8 target"));
                return;
            };
            let parent = relative.rsplit_once('/').map_or("", |(parent, _)| parent);
            let resolved = normalize_components(Path::new(&format!("{parent}/{link_str}")));
            if resolved.as_deref() != Some(expected) {
                guard.issue(format!(
                    "{relative}: mount symlink -> {link_str} resolves to {}, expected {expected}",
                    resolved.as_deref().unwrap_or(link_str)
                ));
                return;
            }
            match fs::canonicalize(&path) {
                Ok(actual) => {
                    let expected_actual = guard.root_canon.join(expected);
                    if actual != expected_actual {
                        guard.issue(format!(
                            "{relative}: mount symlink resolves to {}, expected {}",
                            actual.display(),
                            expected_actual.display()
                        ));
                    }
                }
                Err(error) => guard.issue(format!("{relative}: cannot resolve mount symlink: {error}")),
            }
        }
        Ok(metadata) if metadata.is_dir() => {
            guard.issue(format!(
                "{relative}: is a real directory; it must be a symlink to {expected} (a copy of generated output drifts unpoliced)"
            ));
        }
        Ok(_) => {
            guard.issue(format!(
                "{relative}: exists but is not a symlink; a Windows checkout without core.symlinks produces exactly this"
            ));
        }
        Err(_) => {
            guard.issue(format!(
                "{relative}: missing; rustfs-gateway-types mounts its generated dto through this symlink"
            ));
        }
    }
}

pub(super) fn audit_tracked_symlink(guard: &mut Audit, relative: &str) {
    if relative.ends_with(".rs") {
        guard.issue(format!(
            "{relative}: tracked Rust source is a symlink; symlinked sources can escape the package boundary"
        ));
        return;
    }
    let link = match fs::read_link(guard.root.join(relative)) {
        Ok(link) => link,
        Err(error) => {
            guard.issue(format!("{relative}: cannot read tracked symlink: {error}"));
            return;
        }
    };
    let Some(link_str) = link.to_str() else {
        guard.issue(format!("{relative}: tracked symlink has a non-UTF-8 target"));
        return;
    };
    if link.is_absolute() {
        guard.issue(format!("{relative}: tracked symlink -> {link_str} is an absolute target"));
        return;
    }
    if link_str.contains('\\') {
        guard.issue(format!("{relative}: tracked symlink -> {link_str} has a backslash target"));
        return;
    }
    if let Some(expected) = allowed_mount_target(relative) {
        let parent = relative.rsplit_once('/').map_or("", |(parent, _)| parent);
        let resolved = normalize_components(Path::new(&format!("{parent}/{link_str}")));
        if resolved.as_deref() != Some(expected) {
            guard.issue(format!(
                "{relative}: tracked symlink -> {link_str} resolves to {}, expected {expected}",
                resolved.as_deref().unwrap_or(link_str)
            ));
        }
        return;
    }
    let crate_rel = crate_dir_for(relative);
    match fs::canonicalize(guard.root.join(relative)) {
        Ok(actual) => {
            let actual_rel = actual.strip_prefix(&guard.root_canon).ok().and_then(path_to_slash);
            if let (Some(crate_rel), Some(actual_rel)) = (&crate_rel, &actual_rel)
                && is_under(actual_rel, crate_rel)
            {
                return;
            }
            guard.issue(format!(
                "{relative}: tracked symlink points to {}, outside crate directory {} and the allowed generated mounts",
                actual_rel.unwrap_or_else(|| actual.display().to_string()),
                crate_rel.unwrap_or_else(|| "the repository".to_string())
            ));
        }
        Err(_) => {
            if let Some(crate_rel) = &crate_rel
                && symlink_target_inside_crate(relative, link_str, crate_rel)
            {
                return;
            }
            guard.issue(format!(
                "{relative}: tracked symlink -> {link_str} escapes crate directory {}",
                crate_rel.unwrap_or_else(|| "the repository".to_string())
            ));
        }
    }
}

pub(super) fn audit_package_list(guard: &mut Audit, packages: &[PackageInfo]) {
    if !packages.iter().any(|package| package.name == "rustfs-gateway-types") {
        guard.issue("workspace package rustfs-gateway-types is missing; ADR-0005 requires its generated dto mount".to_string());
        return;
    }
    let output = match Command::new("cargo")
        .current_dir(&guard.root)
        .args([
            "package",
            "-p",
            "rustfs-gateway-types",
            "--list",
            "--allow-dirty",
            "--offline",
        ])
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            guard.issue(format!("cannot run cargo package --list: {error}"));
            return;
        }
    };
    if !output.status.success() {
        guard.issue(format!(
            "cargo package --list failed for rustfs-gateway-types: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
        return;
    }
    let listed: BTreeSet<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.starts_with("generated/"))
        .map(str::to_string)
        .collect();
    let tracked = match git_tracked_generated_dto(&guard.root) {
        Ok(tracked) => tracked,
        Err(detail) => {
            guard.issue(detail);
            return;
        }
    };
    let expected: BTreeSet<String> = tracked
        .into_iter()
        .map(|relative| format!("generated/{}", relative.trim_start_matches("generated/dto/")))
        .collect();
    for missing in expected.difference(&listed) {
        guard.issue(format!(
            "cargo package -p rustfs-gateway-types omits {missing}; the generated dto mount must package every tracked dto file"
        ));
    }
    for extra in listed.difference(&expected) {
        guard.issue(format!(
            "cargo package -p rustfs-gateway-types includes {extra}, which is not a tracked generated/dto file"
        ));
    }
}

fn git_tracked_generated_dto(root: &Path) -> Result<Vec<String>, String> {
    let mut files = BTreeSet::new();
    git_paths(root, &["ls-files", "-z", "--", "generated/dto"], &mut files)?;
    let head = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", "--quiet", "HEAD"])
        .output()
        .map_err(|error| format!("cannot inspect git HEAD: {error}"))?;
    if head.status.success() {
        // A staged deletion removes the path from the index, but the tracked file that the
        // package must still contain is defined by HEAD until that deletion is committed.
        git_paths(root, &["ls-tree", "-r", "--name-only", "-z", "HEAD", "--", "generated/dto"], &mut files)?;
    } else if head.status.code() != Some(1) {
        return Err(format!("git HEAD inspection failed: {}", head.status));
    }
    Ok(files.into_iter().collect())
}

fn git_paths(root: &Path, args: &[&str], files: &mut BTreeSet<String>) -> Result<(), String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "core.quotepath=false"])
        .args(args)
        .output()
        .map_err(|error| format!("cannot run git for generated/dto: {error}"))?;
    if !output.status.success() {
        return Err(format!("git generated/dto enumeration failed: {}", output.status));
    }
    for raw in output.stdout.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let path = std::str::from_utf8(raw)
            .map_err(|_| "tracked generated path is not UTF-8".to_string())?
            .to_string();
        files.insert(path);
    }
    Ok(())
}
