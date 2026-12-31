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

//! Path classification for compiler-observed DTO dependencies.
//!
//! Responsible for: normalizing rustc dep-info paths, checking crate and allowed generated-mount
//! containment, and recognising tracked source paths. NOT responsible for: invoking rustc,
//! reading dep-info files, or reporting issues. Upstream: rustc dep-info and the repository root.
//! Downstream: the DTO path guard.

use std::collections::{BTreeSet, HashSet};
use std::path::{Component, Path, PathBuf};

// ADR-0005 mounts the generated dto through `crates/types/generated -> generated/dto`;
// `crates/core/generated -> generated` is the pre-existing generated-codec mount.
pub(super) const ALLOWED_MOUNTS: &[(&str, &str)] = &[
    ("crates/types/generated", "generated/dto"),
    ("crates/core/generated", "generated"),
];

pub(super) fn is_under(path: &str, prefix: &str) -> bool {
    path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

pub(super) fn target_matches(entries: &HashSet<String>, path: &str) -> bool {
    entries.contains(path)
        || entries.iter().any(|entry| {
            entry
                .strip_suffix('/')
                .is_some_and(|directory| directory.is_empty() || is_under(path, directory))
        })
}

pub(super) fn sorted_target_matches(entries: &BTreeSet<String>, path: &str) -> bool {
    entries.contains(path)
        || entries.iter().any(|entry| {
            entry
                .strip_suffix('/')
                .is_some_and(|directory| directory.is_empty() || is_under(path, directory))
        })
}

pub(super) fn crate_dir_for(relative: &str) -> Option<String> {
    let mut parts = relative.split('/');
    if parts.next() != Some("crates") {
        return None;
    }
    let name = parts.next()?;
    if name.is_empty() {
        return None;
    }
    Some(format!("crates/{name}"))
}

pub(super) fn is_excluded_source(relative: &str) -> bool {
    let parts: Vec<&str> = relative.split('/').collect();
    parts.len() > 3 && parts[0] == "crates" && matches!(parts[2], "tests" | "benches" | "examples")
}

pub(super) fn normalize_dependency_path(raw: &str, mirror: &Path, root_canon: &Path) -> Result<String, String> {
    let path = Path::new(raw);
    let relative: PathBuf = if path.is_absolute() {
        if let Ok(rest) = path.strip_prefix(mirror) {
            rest.to_path_buf()
        } else if let Ok(rest) = path.strip_prefix(root_canon) {
            rest.to_path_buf()
        } else {
            return Err(format!("loads {raw}, which is outside the repository"));
        }
    } else {
        path.to_path_buf()
    };
    normalize_components(&relative).ok_or_else(|| format!("loads {raw}, which escapes the repository root"))
}

pub(super) fn normalize_components(path: &Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::Normal(part) => parts.push(part.to_string_lossy().into_owned()),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(parts.join("/"))
}

pub(super) fn path_to_slash(path: &Path) -> Option<String> {
    normalize_components(path)
}

pub(super) fn is_excluded_crate_subpath(path: &str, crate_rel: &str) -> bool {
    let Some(rest) = path.strip_prefix(crate_rel).and_then(|rest| rest.strip_prefix('/')) else {
        return false;
    };
    matches!(rest.split('/').next(), Some("tests" | "benches" | "examples"))
}

pub(super) fn test_support_allowed(lexical: &str, actual_rel: &str) -> bool {
    is_under(lexical, "fuzz/support") && is_under(actual_rel, "fuzz/support")
}

pub(super) fn dependency_allowed(crate_rel: &str, lexical: &str, actual_rel: &str, allow_excluded: bool) -> bool {
    if !allow_excluded && (is_excluded_crate_subpath(lexical, crate_rel) || is_excluded_crate_subpath(actual_rel, crate_rel)) {
        return false;
    }
    if is_under(lexical, crate_rel) && is_under(actual_rel, crate_rel) {
        return true;
    }
    for (mount, target) in ALLOWED_MOUNTS {
        let mount_crate = mount.rsplit_once('/').map_or(*mount, |(crate_dir, _)| crate_dir);
        if crate_rel == mount_crate && is_under(lexical, mount) && is_under(actual_rel, target) {
            if *target == "generated" && is_under(actual_rel, "generated/dto") {
                continue;
            }
            return true;
        }
    }
    false
}

pub(super) fn direct_generated_non_dto(lexical: &str, actual_rel: &str) -> bool {
    is_under(lexical, "generated")
        && is_under(actual_rel, "generated")
        && !is_under(lexical, "generated/dto")
        && !is_under(actual_rel, "generated/dto")
}

pub(super) fn allowed_mount_target(relative: &str) -> Option<&'static str> {
    ALLOWED_MOUNTS
        .iter()
        .find(|(mount, _)| *mount == relative)
        .map(|(_, target)| *target)
}

pub(super) fn symlink_target_inside_crate(link_relative: &str, link_target: &str, crate_rel: &str) -> bool {
    let parent = link_relative.rsplit_once('/').map_or("", |(parent, _)| parent);
    let combined = if parent.is_empty() {
        link_target.to_string()
    } else {
        format!("{parent}/{link_target}")
    };
    normalize_components(Path::new(&combined)).is_some_and(|target| is_under(&target, crate_rel))
}

pub(super) fn lexical_climbs_above_crate(raw: &str, crate_rel: &str) -> bool {
    let crate_depth = crate_rel.split('/').filter(|segment| !segment.is_empty()).count();
    let mut depth = 0usize;
    for component in Path::new(raw).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                if depth == 0 {
                    return true;
                }
                depth -= 1;
                if depth < crate_depth {
                    return true;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    false
}
