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

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::build_includes::{collect_include_targets_for_target, is_include_target};
use super::cfg_polarity::TargetCfg;
use super::package_scan::{PackageInfo, load_packages};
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
    let packages = load_packages(&root)?;
    let tracked = super::tracked_files(&root)?;
    let facts = package_feature_facts(&deps_dir, &packages);
    let base_target_cfg = TargetCfg::from_rustc_target(target_triple_from_deps_dir(&deps_dir).as_deref())?;
    let mut baseline_cfg = base_target_cfg;
    for (crate_rel, features) in &facts.by_crate {
        baseline_cfg.set_crate_features(crate_rel, features.clone());
    }
    let sources: Vec<String> = tracked
        .sources
        .iter()
        .chain(tracked.excluded.iter())
        .chain(tracked.generated_sources.iter())
        .chain(tracked.extra_sources.iter())
        .cloned()
        .collect();
    type IncludeCacheKey = (Option<String>, Option<Vec<String>>);
    let baseline_key: IncludeCacheKey = (None, None);
    let mut include_cache: HashMap<IncludeCacheKey, super::build_includes::IncludeTargets> = HashMap::new();
    include_cache.insert(
        baseline_key.clone(),
        collect_include_targets_for_target(&root, sources.iter(), &baseline_cfg)?,
    );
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
        let unit_key = unit_include_key(&dep_file, &crate_rel, &facts);
        if let Some(key) = &unit_key
            && !include_cache.contains_key(key)
        {
            let unit_features = dep_file_hash(&dep_file)
                .and_then(|hash| facts.by_hash.get(hash))
                .and_then(|(_, features)| features.clone());
            let mut unit_cfg = baseline_cfg.clone();
            unit_cfg.set_crate_features(&crate_rel, unit_features);
            include_cache.insert(key.clone(), collect_include_targets_for_target(&root, sources.iter(), &unit_cfg)?);
        }
        let selected_key = unit_key.unwrap_or_else(|| baseline_key.clone());
        let includes = include_cache
            .get(&selected_key)
            .ok_or_else(|| format!("missing include target cache for {name}"))?;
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
                && is_include_target(&includes.data, &lexical, &actual_rel, &crate_rel, test_unit);
            let rust_module_source = data_candidate
                && (lexical.ends_with(".rs") || actual_rel.ends_with(".rs") || is_rust_module_source(&dependency.filesystem));
            let data_target = data_candidate && !rust_module_source;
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

struct FeatureFacts {
    by_crate: HashMap<String, Option<HashSet<String>>>,
    by_hash: HashMap<String, (String, Option<HashSet<String>>)>,
}

fn feature_sets_by_crate_hash(
    deps_dir: &Path,
    packages: &[PackageInfo],
) -> HashMap<String, HashMap<String, BTreeSet<BTreeSet<String>>>> {
    let package_crates: HashMap<&str, &str> = packages
        .iter()
        .map(|package| (package.name.as_str(), package.crate_rel.as_str()))
        .collect();
    let mut observed: HashMap<String, HashMap<String, BTreeSet<BTreeSet<String>>>> = HashMap::new();
    let Some(fingerprint_dir) = deps_dir.parent().map(|profile| profile.join(".fingerprint")) else {
        return observed;
    };
    let Ok(entries) = fs::read_dir(&fingerprint_dir) else {
        return observed;
    };
    for entry in entries.flatten() {
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        let Some((package_name, hash)) = dir_name.rsplit_once('-') else {
            continue;
        };
        if hash.len() != 16 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let Some(crate_rel) = package_crates.get(package_name) else {
            continue;
        };
        let Ok(json_entries) = fs::read_dir(entry.path()) else {
            continue;
        };
        for json_entry in json_entries.flatten() {
            let path = json_entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            let features = match value.get("features") {
                Some(serde_json::Value::Array(items)) => items
                    .iter()
                    .map(serde_json::Value::as_str)
                    .map(|feature| feature.map(str::to_string))
                    .collect::<Option<BTreeSet<String>>>(),
                Some(serde_json::Value::String(text)) => serde_json::from_str::<Vec<String>>(text)
                    .ok()
                    .map(|features| features.into_iter().collect::<BTreeSet<String>>()),
                _ => None,
            };
            let Some(features) = features else {
                continue;
            };
            observed
                .entry(crate_rel.to_string())
                .or_default()
                .entry(hash.to_string())
                .or_default()
                .insert(features);
        }
    }
    observed
}

fn package_feature_facts(deps_dir: &Path, packages: &[PackageInfo]) -> FeatureFacts {
    let observed = feature_sets_by_crate_hash(deps_dir, packages);
    let mut by_crate: HashMap<String, Option<HashSet<String>>> = HashMap::new();
    let mut by_hash: HashMap<String, (String, Option<HashSet<String>>)> = HashMap::new();
    for (crate_rel, hashes) in observed {
        let mut all_sets: BTreeSet<BTreeSet<String>> = BTreeSet::new();
        for (hash, sets) in &hashes {
            all_sets.extend(sets.iter().cloned());
            let features = if sets.len() == 1 {
                sets.iter().next().map(|set| set.iter().cloned().collect::<HashSet<String>>())
            } else {
                None
            };
            if by_hash.insert(hash.clone(), (crate_rel.clone(), features)).is_some() {
                by_hash.insert(hash.clone(), (crate_rel.clone(), None));
            }
        }
        let features = if all_sets.len() == 1 {
            all_sets
                .into_iter()
                .next()
                .map(|set| set.into_iter().collect::<HashSet<String>>())
        } else {
            None
        };
        by_crate.insert(crate_rel, features);
    }
    FeatureFacts { by_crate, by_hash }
}

fn dep_file_hash(dep_file: &Path) -> Option<&str> {
    let stem = dep_file.file_stem()?.to_str()?;
    let (_, hash) = stem.rsplit_once('-')?;
    (hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(hash)
}

fn unit_include_key(dep_file: &Path, crate_rel: &str, facts: &FeatureFacts) -> Option<(Option<String>, Option<Vec<String>>)> {
    if facts.by_crate.get(crate_rel) != Some(&None) {
        return None;
    }
    let hash = dep_file_hash(dep_file)?;
    let (unit_crate, features) = facts.by_hash.get(hash)?;
    if unit_crate != crate_rel {
        return None;
    }
    let features = features.as_ref()?;
    let mut sorted: Vec<String> = features.iter().cloned().collect();
    sorted.sort();
    Some((Some(crate_rel.to_string()), Some(sorted)))
}

fn target_triple_from_deps_dir(deps_dir: &Path) -> Option<String> {
    let parts: Vec<String> = deps_dir
        .components()
        .filter_map(|component| component.as_os_str().to_str().map(str::to_string))
        .collect();
    let target_index = parts.iter().rposition(|part| part == "target")?;
    let between: Vec<&String> = parts.get(target_index + 1..parts.len().saturating_sub(2))?.iter().collect();
    (between.len() == 1).then(|| between[0].clone())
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
    super::rust_source::is_rust_source(&content)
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
