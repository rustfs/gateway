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

//! Static-vs-probe witness coverage for the DTO path guard.
//!
//! Responsible for: collecting statically visible code `include!`/`#[path]` targets outside the
//! crate directory and allowed mounts for a probe target (accounting for macro-export and local
//! macro shadows, data includes, and dead cfg predicates), and reporting targets not witnessed by
//! any probe world's dep-info. NOT responsible for: rustc invocation, dep-info parsing, or
//! deciding dependency rejection (handled by `guard_probes.rs`). Upstream: tracked source text and
//! probe dependency observations. Downstream: `guard_probes.rs`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use super::build_includes::collect_file_includes_scan;
use super::include_aliases::GateMode;
use super::macro_exports::{collect_macro_export_names_with_context, reachable_module_files_indexed};
use super::module_scope::{SourceIndex, export_aliases_for};
use super::path_targets::collect_file_macro_environment;
use super::paths::{dependency_allowed, direct_generated_non_dto, normalize_components};
use super::probe_targets::collect_probe_path_targets;
use super::rust_source::{is_rust_source, tokenize};

type CandidateCache = Mutex<HashMap<(PathBuf, String, String), Result<BTreeSet<String>, String>>>;
type CrateFilesCache = Mutex<HashMap<(PathBuf, String), Arc<HashMap<String, String>>>>;

fn cache() -> &'static CandidateCache {
    static CACHE: OnceLock<CandidateCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn crate_files_cache() -> &'static CrateFilesCache {
    static CACHE: OnceLock<CrateFilesCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

const MAX_CRATE_FILES: usize = 4000;

pub(super) struct CoverageQuery<'a> {
    pub(super) root: &'a Path,
    pub(super) root_canon: &'a Path,
    pub(super) crate_rel: &'a str,
    pub(super) source_rel: &'a str,
    pub(super) source: &'a str,
    pub(super) dependency_shadows: &'a HashSet<String>,
    pub(super) test_build: bool,
    pub(super) features: &'a HashSet<String>,
}

fn collect_crate_files(root: &Path, crate_rel: &str, files: &mut HashMap<String, String>) {
    let dir = root.join(crate_rel);
    let mut stack = vec![(dir, crate_rel.to_string())];
    let mut seen = 0usize;
    while let Some((path, relative)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > MAX_CRATE_FILES {
                return;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let child_relative = format!("{relative}/{name}");
            if metadata.is_dir() {
                if name != "target" {
                    stack.push((entry.path(), child_relative));
                }
            } else if name.ends_with(".rs")
                && let Ok(source) = fs::read_to_string(entry.path())
            {
                files.insert(child_relative, source);
            }
        }
    }
}

fn candidate_targets(query: &CoverageQuery<'_>) -> Result<BTreeSet<String>, String> {
    let root = query.root;
    let root_canon = query.root_canon;
    let crate_rel = query.crate_rel;
    let source_rel = query.source_rel;
    let source = query.source;
    let dependency_shadows = query.dependency_shadows;
    let test_build = query.test_build;
    let features = query.features;
    let hints = super::source_scan::SourceHints::scan(source);
    if !hints.include && !hints.path {
        return Ok(BTreeSet::new());
    }
    let cache_key = (root_canon.to_path_buf(), crate_rel.to_string());
    let cached_files = crate_files_cache()
        .lock()
        .ok()
        .and_then(|entries| entries.get(&cache_key).cloned());
    let cached_files = match cached_files {
        Some(files) => files,
        None => {
            let mut collected = HashMap::new();
            collect_crate_files(root, crate_rel, &mut collected);
            let files = Arc::new(collected);
            if let Ok(mut entries) = crate_files_cache().lock() {
                entries.insert(cache_key.clone(), Arc::clone(&files));
            }
            files
        }
    };
    let mut files: HashMap<String, String> = (*cached_files).clone();
    files.insert(source_rel.to_string(), source.to_string());

    let pairs: Vec<(String, String)> = files
        .iter()
        .map(|(relative, text)| (relative.clone(), text.clone()))
        .collect();
    let index = SourceIndex::from_pairs(&pairs);
    let reachable = reachable_module_files_indexed(&index, source_rel, test_build, Some(features), None);
    let export_mode = GateMode::ProbePolarity { test_build };
    let mut exports: HashSet<String> = HashSet::new();
    for relative in &reachable {
        let Some(tokens) = index.tokens(relative) else {
            continue;
        };
        collect_macro_export_names_with_context(&tokens, &mut exports, export_mode, Some(features), None);
    }
    let mut macro_shadows = exports.clone();
    macro_shadows.extend(dependency_shadows.iter().cloned());

    let mut targets: BTreeSet<String> = BTreeSet::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut pending: Vec<String> = vec![source_rel.to_string()];
    let mut scanned_files: Vec<(String, String)> = pairs.clone();
    let (mut file_macro_names, mut file_macro_defs) = collect_file_macro_environment(&scanned_files);
    let mut macro_env_dirty = false;
    while let Some(relative) = pending.pop() {
        if !visited.insert(relative.clone()) {
            continue;
        }
        if macro_env_dirty {
            let (names, defs) = collect_file_macro_environment(&scanned_files);
            file_macro_names = names;
            file_macro_defs = defs;
            macro_env_dirty = false;
        }
        let Some(text) = files.get(&relative).cloned() else {
            continue;
        };
        let mut edges = Vec::new();
        let includes = collect_file_includes_scan(
            &text,
            &relative,
            None,
            false,
            GateMode::ProbeWidened,
            None,
            Some(&file_macro_names),
            Some(&file_macro_defs),
            export_aliases_for(Some(&macro_shadows)),
            HashMap::new(),
            Some(root),
            &mut edges,
        )
        .map_err(|error| format!("{relative}: {error}"))?;
        for (target, _) in includes.code {
            targets.insert(target.clone());
            if visited.contains(&target) {
                continue;
            }
            if let Some(lexical) = normalize_components(Path::new(&target))
                && let Ok(included) = fs::read_to_string(root.join(&lexical))
                && (lexical.ends_with(".rs") || is_rust_source(&included))
                && files.len() < MAX_CRATE_FILES
                && let Ok(tokens) = tokenize(&included)
            {
                let mut nested_exports = HashSet::new();
                collect_macro_export_names_with_context(&tokens, &mut nested_exports, export_mode, Some(features), None);
                exports.extend(nested_exports.iter().cloned());
                macro_shadows.extend(nested_exports);
                files.insert(lexical.clone(), included.clone());
                if included.contains("macro_rules") {
                    macro_env_dirty = true;
                }
                scanned_files.push((lexical.clone(), included));
                pending.push(lexical);
            }
        }
    }

    let extra_relatives: Vec<String> = visited
        .iter()
        .filter(|relative| *relative != source_rel && root.join(relative.as_str()).is_file())
        .cloned()
        .collect();
    if let Ok(path_targets) = collect_probe_path_targets(root, root_canon, root, source_rel, &extra_relatives) {
        targets.extend(path_targets);
    }

    let mut candidates = BTreeSet::new();
    for target in targets {
        let lexical = normalize_components(Path::new(&target));
        if let Some(lexical) = &lexical {
            let actual = fs::canonicalize(root.join(lexical))
                .ok()
                .and_then(|path| path.strip_prefix(root_canon).ok().and_then(super::paths::path_to_slash))
                .unwrap_or_else(|| lexical.clone());
            if dependency_allowed(crate_rel, lexical, &actual, true) || direct_generated_non_dto(lexical, &actual) {
                continue;
            }
            if !root.join(lexical).exists() {
                continue;
            }
        }
        candidates.insert(target);
    }
    Ok(candidates)
}

fn cached_candidates(query: &CoverageQuery<'_>) -> Result<BTreeSet<String>, String> {
    let root_canon = query.root_canon;
    let crate_rel = query.crate_rel;
    let source_rel = query.source_rel;
    let source = query.source;
    let dependency_shadows = query.dependency_shadows;
    let test_build = query.test_build;
    let features = query.features;
    let mut shadow_key: Vec<String> = dependency_shadows.iter().cloned().collect();
    shadow_key.sort();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    std::hash::Hash::hash(&source, &mut hasher);
    let source_hash = std::hash::Hasher::finish(&hasher);
    let mut feature_key: Vec<String> = features.iter().cloned().collect();
    feature_key.sort();
    let key = (
        root_canon.to_path_buf(),
        crate_rel.to_string(),
        format!(
            "{source_rel}|{source_hash}|{}|{test_build}|{}",
            shadow_key.join(","),
            feature_key.join(",")
        ),
    );
    if let Ok(entries) = cache().lock()
        && let Some(result) = entries.get(&key)
    {
        return result.clone();
    }
    let result = candidate_targets(query);
    if let Ok(mut entries) = cache().lock() {
        entries.insert(key, result.clone());
    }
    result
}

/// Static code targets outside the crate/allowed mounts that no probe world's dependency list
/// witnessed.
pub(super) fn unwitnessed_targets(query: &CoverageQuery<'_>, observed: &HashSet<String>) -> Result<Vec<String>, String> {
    let candidates = cached_candidates(query)?;
    let mut missing = Vec::new();
    for target in candidates {
        let lexical = normalize_components(Path::new(&target));
        let actual = lexical
            .as_ref()
            .and_then(|lexical| fs::canonicalize(query.root.join(lexical)).ok())
            .and_then(|path| path.strip_prefix(query.root_canon).ok().and_then(super::paths::path_to_slash));
        let witnessed = observed.contains(&target)
            || lexical.as_ref().is_some_and(|lexical| observed.contains(lexical))
            || actual.as_ref().is_some_and(|actual| observed.contains(actual));
        if !witnessed {
            missing.push(target);
        }
    }
    Ok(missing)
}
