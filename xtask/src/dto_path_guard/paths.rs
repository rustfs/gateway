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

//! Filesystem path resolution for the DTO path guard.
//!
//! Responsible for: lexical path normalization, symlink-mount validation, the ADR-0005
//! generated-tree boundary checks, and enumerating tracked symlinks under `crates/`.
//! NOT responsible for: parsing Rust source, collecting module declarations, or reporting issues.
//! Upstream: the repository root and `crate_dir`. Downstream: `FileWalker` and `run` in
//! `dto_path_guard.rs`.

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::process::Command;

const MAX_SYMLINK_EXPANSIONS: usize = 32;

// ADR-0005 mounts the generated dto through `crates/types/generated -> generated/dto`;
// `crates/core/generated -> generated` is the pre-existing generated-codec mount.
pub(super) const ALLOWED_MOUNTS: &[(&str, &str)] = &[
    ("crates/types/generated", "generated/dto"),
    ("crates/core/generated", "generated"),
];

pub(super) fn is_absolute_path(path: &str) -> bool {
    path.starts_with('/') || (path.len() >= 2 && path.as_bytes()[0].is_ascii_alphabetic() && path.as_bytes()[1] == b':')
}

pub(super) fn join_path(a: &str, b: &str) -> String {
    if is_absolute_path(b) {
        return b.to_string();
    }
    if a.is_empty() {
        return b.to_string();
    }
    format!("{a}/{b}")
}

pub(super) fn is_under(path: &str, prefix: &str) -> bool {
    path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

pub(super) fn is_under_allowed_mount(path: &str) -> bool {
    ALLOWED_MOUNTS.iter().any(|(mount, _)| is_under(path, mount))
}

pub(super) fn is_excluded_crate_subpath(path: &str, crate_dir: &str) -> bool {
    let Some(rest) = path.strip_prefix(crate_dir).and_then(|rest| rest.strip_prefix('/')) else {
        return false;
    };
    matches!(rest.split('/').next(), Some("tests" | "benches" | "examples"))
}

pub(super) fn validate_generated_route(lexical: &str, actual: &str) -> Result<(), String> {
    let types_mount_route = is_under(lexical, "crates/types/generated");
    if is_under(actual, "generated/dto") && !types_mount_route {
        return Err(format!(
            "reaches {actual}, but generated/dto is only mounted through crates/types/generated"
        ));
    }
    if is_under(actual, "generated") && !types_mount_route && !is_under(lexical, "crates/core/generated") {
        return Err(format!("resolves through a symlink to {actual}, outside the allowed crate mounts"));
    }
    Ok(())
}

pub(super) fn tracked_symlink_paths(root: &Path) -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "core.quotepath=false", "ls-files", "--stage", "-z", "--", "crates"])
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !output.status.success() {
        return Err(format!("git source enumeration failed: {}", output.status));
    }
    let mut paths = Vec::new();
    for raw in output.stdout.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let entry = std::str::from_utf8(raw).map_err(|_| "tracked source path is not UTF-8".to_string())?;
        let (metadata, path) = entry
            .split_once('\t')
            .ok_or_else(|| format!("unexpected git ls-files entry: {entry}"))?;
        if metadata.split(' ').next() == Some("120000") {
            paths.push(path.to_string());
        }
    }
    Ok(paths)
}

pub(super) fn walk_path(root: &Path, crate_dir: &str, path: &str) -> (String, Option<String>, bool) {
    let mut out: Vec<String> = Vec::new();
    let mut walk_symlink = None;
    let mut walk_above = false;
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if out.is_empty() || out.last().is_some_and(|last| last == "..") {
                out.push("..".to_string());
            } else {
                let current = out.join("/");
                if walk_symlink.is_none() && is_symlink(root, &current) {
                    walk_symlink = Some(current);
                }
                out.pop();
            }
            let resolved_now = out.join("/");
            if resolved_now != crate_dir && !resolved_now.starts_with(&format!("{crate_dir}/")) {
                walk_above = true;
            }
        } else {
            out.push(part.to_string());
        }
    }
    (out.join("/"), walk_symlink, walk_above)
}

pub(super) fn check_symlink_traversal(root: &Path, crate_dir: &str, path: &str) -> Result<String, String> {
    let mut pending: VecDeque<String> = path.split('/').filter(|part| !part.is_empty()).map(str::to_string).collect();
    let mut resolved: Vec<String> = Vec::new();
    let mut expansions = 0usize;
    while let Some(part) = pending.pop_front() {
        match part.as_str() {
            "." => continue,
            ".." => {
                if resolved.is_empty() || resolved.last().is_some_and(|last| last == "..") {
                    resolved.push("..".to_string());
                } else {
                    resolved.pop();
                }
                continue;
            }
            _ => resolved.push(part),
        }
        let relative = resolved.join("/");
        if !is_symlink(root, &relative) {
            continue;
        }
        expansions += 1;
        if expansions > MAX_SYMLINK_EXPANSIONS {
            return Err(format!("traverses more than {MAX_SYMLINK_EXPANSIONS} symlink expansions at {relative}"));
        }
        let link = fs::read_link(root.join(&relative)).map_err(|error| format!("cannot read symlink {relative}: {error}"))?;
        if link.is_absolute() {
            return Err(format!("traverses symlink {relative} -> {}, which is an absolute target", link.display()));
        }
        let Some(link_str) = link.to_str() else {
            return Err(format!("traverses symlink {relative} with a non-UTF-8 target"));
        };
        if link_str.contains('\\') {
            return Err(format!("traverses symlink {relative} -> {link_str} with a backslash target"));
        }
        let parent = resolved[..resolved.len() - 1].to_vec();
        let Some(target_parts) = normalize_relative(&parent, link_str) else {
            return Err(format!(
                "traverses symlink {relative} -> {link_str}, which resolves outside the repository"
            ));
        };
        let target = target_parts.join("/");
        let inside_crate = is_under(&target, crate_dir);
        let allowed_mount = ALLOWED_MOUNTS
            .iter()
            .any(|(mount, target_dir)| *mount == relative && *target_dir == target);
        if !inside_crate && !allowed_mount {
            return Err(format!(
                "traverses symlink {relative} -> {link_str}, which leaves the crate directory {crate_dir} without an allowed mount"
            ));
        }
        resolved.pop();
        for token in link_str.split('/').filter(|part| !part.is_empty()).rev() {
            pending.push_front(token.to_string());
        }
    }
    let final_path = resolved.join("/");
    if final_path == ".." || final_path.starts_with("../") || final_path.is_empty() {
        return Err("resolves outside the repository through symlinks".to_string());
    }
    if !is_under(&final_path, crate_dir) && !is_under(&final_path, "generated") {
        return Err(format!(
            "resolves through symlinks to {final_path}, outside the crate directory {crate_dir} and the generated tree"
        ));
    }
    Ok(final_path)
}

fn normalize_relative(parent: &[String], target: &str) -> Option<Vec<String>> {
    let mut out = parent.to_vec();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if out.is_empty() || out.last().is_some_and(|last| last == "..") {
                    return None;
                }
                out.pop();
            }
            other => out.push(other.to_string()),
        }
    }
    Some(out)
}

pub(super) fn is_symlink(root: &Path, relative: &str) -> bool {
    fs::symlink_metadata(root.join(relative)).is_ok_and(|metadata| metadata.file_type().is_symlink())
}
