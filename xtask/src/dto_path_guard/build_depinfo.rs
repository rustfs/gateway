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

//! Real Cargo-build dep-info audit for the DTO package boundary.
//!
//! Responsible for: reading Cargo's `.d` files from a real workspace build, classifying every
//! dependency of each crate source unit, ignoring active owning-crate data includes (excluding
//! dead-cfg, test-only and generated/dto targets) and generated non-dto `include!` targets, and
//! reporting escapes outside the crate and allowed generated mounts.
//! NOT responsible for: running Cargo, static rustc probes, or package-list checks. This pass
//! observes what proc macros and the actual build configuration really expanded into. Upstream:
//! `target/**/deps/*.d` from a Cargo build or test. Downstream: `check-dto-build-depinfo`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::build_includes::{collect_include_targets, is_include_data_candidate, is_include_data_target, is_include_target};
use super::paths::{
    crate_dir_for, dependency_allowed, direct_generated_non_dto, is_excluded_crate_subpath, is_under, normalize_components,
    path_to_slash, target_matches,
};
use super::probe::parse_dep_info;

pub(super) fn command(args: &[String]) -> ExitCode {
    let [root, deps_dir] = args else {
        eprintln!("usage: cargo xtask check-dto-build-depinfo <repository-root> <cargo-deps-directory>");
        return ExitCode::from(2);
    };
    match run(Path::new(root), Path::new(deps_dir)) {
        Ok(issues) if issues.is_empty() => ExitCode::SUCCESS,
        Ok(issues) => {
            for issue in issues {
                eprintln!("{issue}");
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("check-dto-build-depinfo: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(root: &Path, deps_dir: &Path) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    let deps_dir = fs::canonicalize(deps_dir).map_err(|error| format!("cannot resolve Cargo deps directory: {error}"))?;
    if !deps_dir.is_dir() {
        return Err(format!("{} is not a directory", deps_dir.display()));
    }
    super::validate_packages(&root)?;
    let tracked = super::tracked_files(&root)?;
    let includes = collect_include_targets(
        &root,
        tracked
            .sources
            .iter()
            .chain(tracked.excluded.iter())
            .chain(tracked.generated_sources.iter())
            .chain(tracked.extra_sources.iter()),
    )?;
    let mut dep_files = Vec::new();
    for entry in
        fs::read_dir(&deps_dir).map_err(|error| format!("cannot read Cargo deps directory {}: {error}", deps_dir.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot read Cargo deps entry: {error}"))?;
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) == Some("d") {
            dep_files.push(path);
        }
    }
    if let Some(build_dir) = deps_dir.parent().map(|parent| parent.join("build")) {
        collect_build_dep_files(&build_dir, 0, &mut dep_files);
    }
    dep_files.sort();
    dep_files.dedup();
    if dep_files.is_empty() {
        return Err(format!(
            "no Cargo dep-info files found in {}; build the workspace before running this audit",
            deps_dir.display()
        ));
    }
    let mut issues = Vec::new();
    let mut seen = HashSet::new();
    let mut audited_units = 0usize;
    for dep_file in dep_files {
        let name = dep_file
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("dep-info")
            .to_string();
        let text = match fs::read_to_string(&dep_file) {
            Ok(text) => text,
            Err(error) => {
                push_issue(&mut issues, &mut seen, format!("{name}: cannot read dep-info: {error}"));
                continue;
            }
        };
        let dependencies = match parse_dep_info(&text) {
            Ok(dependencies) => dependencies,
            Err(detail) => {
                push_issue(&mut issues, &mut seen, format!("{name}: {detail}"));
                continue;
            }
        };
        let Some(unit_root_raw) = dependencies.first() else {
            continue;
        };
        let unit_root = match dependency_paths(&root, unit_root_raw) {
            Some(paths) => paths,
            None => continue,
        };
        let Some(unit_root_lexical) = unit_root.lexical.as_deref() else {
            continue;
        };
        let Some(crate_rel) = crate_dir_for(unit_root_lexical) else {
            continue;
        };
        if is_excluded_crate_subpath(unit_root_lexical, &crate_rel) {
            continue;
        }
        if !unit_root.filesystem.exists() {
            // A Cargo target cache can retain dep-info for a source removed in a later revision.
            continue;
        }
        let resolved_dependencies: Vec<Option<DependencyPath>> =
            dependencies.iter().map(|raw| dependency_paths(&root, raw)).collect();
        if resolved_dependencies
            .iter()
            .any(|dependency| dependency.as_ref().is_none_or(|dependency| dependency.actual.is_none()))
        {
            // A cached dep-info file with any missing dependency belongs to an older revision.
            continue;
        }
        if let Ok(dep_modified) = fs::metadata(&dep_file).and_then(|metadata| metadata.modified())
            && let Some(stale) = resolved_dependencies.iter().flatten().find(|dependency| {
                fs::metadata(&dependency.filesystem)
                    .and_then(|metadata| metadata.modified())
                    .is_ok_and(|modified| modified > dep_modified)
            })
        {
            // Source files changed after this cached dep-info was written; Cargo has not rebuilt it
            // in this configuration, so it cannot describe the current tree. Fail closed instead
            // of silently skipping a crate unit.
            push_issue(
                &mut issues,
                &mut seen,
                format!(
                    "{name}: {unit_root_lexical}: dep-info is older than {}; rebuild before auditing",
                    stale.raw
                ),
            );
            continue;
        }
        let Some(unit_root_actual_rel) = unit_root
            .actual
            .as_deref()
            .and_then(|actual| actual.strip_prefix(&root).ok())
            .and_then(path_to_slash)
        else {
            continue;
        };
        if !dependency_allowed(&crate_rel, unit_root_lexical, &unit_root_actual_rel, false) {
            push_issue(
                &mut issues,
                &mut seen,
                format!(
                    "{name}: {unit_root_lexical}: target source resolves to {unit_root_actual_rel}, outside crate directory {crate_rel} and the allowed generated mounts"
                ),
            );
            continue;
        }
        audited_units += 1;
        let test_unit = is_test_unit(&dep_file);
        for dependency in resolved_dependencies.into_iter().flatten() {
            let Some(actual) = dependency.actual else {
                continue;
            };
            let actual_rel = match actual.strip_prefix(&root).ok().and_then(path_to_slash) {
                Some(actual_rel) => actual_rel,
                None => {
                    push_issue(
                        &mut issues,
                        &mut seen,
                        format!(
                            "{name}: {unit_root_lexical}: loads {}, which resolves outside the repository to {}",
                            dependency.raw,
                            actual.display()
                        ),
                    );
                    continue;
                }
            };
            let lexical = dependency.lexical.clone().unwrap_or_else(|| dependency.raw.clone());
            if lexical == unit_root_lexical && actual_rel == unit_root_actual_rel {
                continue;
            }
            let data_candidate = !is_under(&lexical, "generated/dto")
                && !is_under(&actual_rel, "generated/dto")
                && !target_matches(&includes.blocked_code_targets, &lexical)
                && !target_matches(&includes.blocked_code_targets, &actual_rel)
                && is_include_data_candidate(&includes.data, &lexical, &actual_rel);
            let rust_module_source = data_candidate
                && (lexical.ends_with(".rs") || actual_rel.ends_with(".rs") || is_rust_module_source(&dependency.filesystem));
            let data_target = data_candidate
                && is_include_data_target(&includes.data, &lexical, &actual_rel, &crate_rel, test_unit, rust_module_source);
            if Path::new(&dependency.raw).is_absolute() {
                let raw_has_parent = Path::new(&dependency.raw)
                    .components()
                    .any(|component| matches!(component, std::path::Component::ParentDir));
                let canonical_inside_crate =
                    actual.starts_with(root.join(&crate_rel)) && !raw_has_parent && is_under(&lexical, &crate_rel);
                if !(data_target && canonical_inside_crate) {
                    push_issue(
                        &mut issues,
                        &mut seen,
                        format!(
                            "{name}: {unit_root_lexical}: loads {}, which is an absolute dependency path; workspace sources must use relative paths",
                            dependency.raw
                        ),
                    );
                    continue;
                }
            }
            if is_cargo_manifest(&lexical, &actual_rel) {
                continue;
            }
            if data_target {
                continue;
            }
            if direct_generated_non_dto(&lexical, &actual_rel)
                && is_include_target(&includes.code, &lexical, &actual_rel, &crate_rel, test_unit)
                && !target_matches(&includes.blocked_code_targets, &lexical)
                && !target_matches(&includes.blocked_code_targets, &actual_rel)
            {
                continue;
            }
            if dependency_allowed(&crate_rel, &lexical, &actual_rel, test_unit) {
                continue;
            }
            push_issue(
                &mut issues,
                &mut seen,
                format!(
                    "{name}: {unit_root_lexical}: loads {lexical}, which resolves to {actual_rel}, outside crate directory {crate_rel} and the allowed generated mounts"
                ),
            );
        }
    }
    if audited_units == 0 {
        return Err(format!(
            "no workspace crate source units found in {}; build the workspace before running this audit",
            deps_dir.display()
        ));
    }
    Ok(issues)
}

fn collect_build_dep_files(dir: &Path, depth: usize, dep_files: &mut Vec<PathBuf>) {
    if depth > 2 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_build_dep_files(&path, depth + 1, dep_files);
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("d") {
            dep_files.push(path);
        }
    }
}

pub(super) fn is_test_unit(dep_file: &Path) -> bool {
    let Some(stem) = dep_file.file_stem().and_then(|stem| stem.to_str()) else {
        return false;
    };
    let Some((_, hash)) = stem.rsplit_once('-') else {
        return false;
    };
    let Some(profile_dir) = dep_file.parent().and_then(Path::parent) else {
        return false;
    };
    let fingerprint = profile_dir.join(".fingerprint");
    let Ok(entries) = fs::read_dir(&fingerprint) else {
        return false;
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().ends_with(&format!("-{hash}")) {
            continue;
        }
        let Ok(files) = fs::read_dir(entry.path()) else {
            continue;
        };
        if files
            .flatten()
            .any(|file| file.file_name().to_string_lossy().starts_with("test-"))
        {
            return true;
        }
    }
    false
}

struct DependencyPath {
    raw: String,
    lexical: Option<String>,
    actual: Option<PathBuf>,
    filesystem: PathBuf,
}

fn dependency_paths(root: &Path, raw: &str) -> Option<DependencyPath> {
    let raw_path = Path::new(raw);
    let filesystem = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        root.join(raw_path)
    };
    let actual = fs::canonicalize(&filesystem).ok();
    let lexical = if raw_path.is_absolute() {
        raw_path.strip_prefix(root).ok().and_then(path_to_slash).or_else(|| {
            actual
                .as_deref()
                .and_then(|path| path.strip_prefix(root).ok())
                .and_then(path_to_slash)
        })
    } else {
        normalize_components(raw_path)
    };
    Some(DependencyPath {
        raw: raw.to_string(),
        lexical,
        actual,
        filesystem,
    })
}

fn is_cargo_manifest(lexical: &str, actual_rel: &str) -> bool {
    lexical == "Cargo.toml" || actual_rel == "Cargo.toml"
}

fn is_rust_module_source(path: &Path) -> bool {
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    syn::parse_file(&content).is_ok()
}

fn push_issue(issues: &mut Vec<String>, seen: &mut HashSet<String>, message: String) {
    if seen.insert(message.clone()) {
        issues.push(message);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::is_test_unit;

    #[test]
    fn classifies_cargo_fingerprint_test_units() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let root = std::env::temp_dir().join(format!("dto-build-depinfo-test-{}-{nonce}", std::process::id()));
        let deps = root.join("target/debug/deps");
        let fingerprint = root.join("target/debug/.fingerprint/foo-abc123");
        fs::create_dir_all(&deps).expect("create deps directory");
        fs::create_dir_all(&fingerprint).expect("create fingerprint directory");
        let dep_file = deps.join("foo-abc123.d");
        fs::write(&dep_file, "foo.d: src/main.rs\n").expect("write dep-info fixture");
        fs::write(fingerprint.join("test-lib-foo.json"), "{}").expect("write test fingerprint");
        assert!(is_test_unit(&dep_file));
        fs::remove_file(fingerprint.join("test-lib-foo.json")).expect("remove test fingerprint");
        fs::write(fingerprint.join("lib-foo.json"), "{}").expect("write lib fingerprint");
        assert!(!is_test_unit(&dep_file));
        let missing = deps.join("bar-def456.d");
        assert!(!is_test_unit(&missing));
        fs::remove_dir_all(&root).expect("remove test fixture directory");
    }
}
