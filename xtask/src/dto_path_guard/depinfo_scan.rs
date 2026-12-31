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

//! Profile dep-info file collection and OUT_DIR classification helpers.
//!
//! Responsible for: recursively gathering Cargo dep-info files for profiles/examples/build scripts
//! while skipping build-script `out` content, and recognizing a crate's own build-script OUT_DIR
//! dependency. NOT responsible for: dep-info parsing, dependency policy, or feature parsing.
//! Upstream: Cargo target directories. Downstream: `build_depinfo.rs` and `cargo_oracle.rs`.

use std::fs;
use std::path::{Path, PathBuf};

fn unit_matches_package(unit_dir: &str, package_name: &str) -> bool {
    if package_name.is_empty() {
        return false;
    }
    let normalized = package_name.replace('-', "_");
    let matches_unit = |prefix: &str| {
        unit_dir == prefix
            || unit_dir
                .strip_prefix(&format!("{prefix}-"))
                .is_some_and(|hash| hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
    };
    matches_unit(package_name) || matches_unit(&normalized)
}

pub(super) fn crate_out_dir_dependency(actual_rel: &str, package_name: &str) -> bool {
    if package_name.is_empty() {
        return false;
    }
    let parts: Vec<&str> = actual_rel.split('/').collect();
    parts.iter().enumerate().any(|(index, part)| {
        *part == "build"
            && parts
                .get(index + 1)
                .is_some_and(|unit_dir| unit_matches_package(unit_dir, package_name))
            && parts.get(index + 2) == Some(&"out")
    })
}

/// Anchors an OUT_DIR path to `<layout>/[<triple>/]<profile>/build/<pkg>-<hash>/out/...` and
/// returns the unit directory name plus the relative profile prefix (e.g. `debug` or
/// `<triple>/debug`).
pub(super) fn anchored_out_dir<'a>(
    relative: &'a str,
    package_name: &str,
    profile_name: Option<&str>,
) -> Option<(&'a str, &'a str)> {
    if !crate_out_dir_dependency(relative, package_name) {
        return None;
    }
    let parts: Vec<&str> = relative.split('/').collect();
    let (unit_index, profile_index) = if parts.len() >= 5 && parts.get(1) == Some(&"build") {
        (2, 0)
    } else if parts.len() >= 6 && parts.get(2) == Some(&"build") {
        (3, 1)
    } else {
        return None;
    };
    if parts.get(unit_index + 1) != Some(&"out") {
        return None;
    }
    let unit_dir = *parts.get(unit_index)?;
    if !unit_matches_package(unit_dir, package_name) {
        return None;
    }
    let profile = *parts.get(profile_index)?;
    if profile_name.is_some_and(|expected| expected != profile) {
        return None;
    }
    let prefix = if profile_index == 0 {
        parts[0]
    } else {
        let mut segments = relative.splitn(3, '/');
        let first = segments.next()?;
        let second = segments.next()?;
        relative.get(..first.len() + 1 + second.len())?
    };
    Some((unit_dir, prefix))
}

pub(super) fn collect_build_script_dep_files(dir: &Path, depth: usize, dep_files: &mut Vec<PathBuf>) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|name| name.to_str()) == Some("out") {
                continue;
            }
            collect_build_script_dep_files(&path, depth + 1, dep_files);
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("build_script_") && name.ends_with(".d"))
        {
            dep_files.push(path);
        }
    }
}

pub(super) fn collect_profile_dep_files(dir: &Path, depth: usize, dep_files: &mut Vec<PathBuf>) {
    if depth > 8 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|name| name.to_str()) == Some("incremental") {
                continue;
            }
            collect_profile_dep_files(&path, depth + 1, dep_files);
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("d") {
            dep_files.push(path);
        }
    }
}
