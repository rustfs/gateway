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

pub(super) fn crate_out_dir_dependency(actual_rel: &str, package_name: &str) -> bool {
    if package_name.is_empty() {
        return false;
    }
    let parts: Vec<&str> = actual_rel.split('/').collect();
    let Some(build_index) = parts.iter().position(|part| *part == "build") else {
        return false;
    };
    let Some(unit_dir) = parts.get(build_index + 1) else {
        return false;
    };
    let normalized = package_name.replace('-', "_");
    let matches_unit = |prefix: &str| {
        *unit_dir == prefix
            || unit_dir
                .strip_prefix(&format!("{prefix}-"))
                .is_some_and(|hash| hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
    };
    let matches_package = matches_unit(package_name) || matches_unit(&normalized);
    matches_package && parts.iter().skip(build_index + 2).any(|part| *part == "out")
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
