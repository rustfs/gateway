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

//! Include!-splice closure rewriting for probe mirrors.
//!
//! Responsible for: following code `include!` targets transitively from a probe source and writing
//! dependency-rewritten copies of in-crate `.rs` fragments into the probe mirror, so dependency
//! `use`/alias rewriting reaches spliced files. NOT responsible for: rustc invocation, dep-info
//! classification, or cfg overlays (which are applied after by `probe.rs`). Upstream: probe source
//! text and dependency facts. Downstream: `probe.rs`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use super::build_includes::collect_file_includes_scan;
use super::include_aliases::GateMode;
use super::probe_rewrite::{RewriteDeps, RewriteWorld, rewrite_source};
use super::rust_source::is_rust_source;

pub(super) fn rewrite_include_closure(
    root: &Path,
    mirror: &Path,
    crate_rel: &str,
    source_rel: &str,
    initial_source: &str,
    world: &RewriteWorld<'_>,
    deps: &RewriteDeps,
) -> Result<(), String> {
    let prefix = format!("{crate_rel}/");
    let mut visited: HashSet<String> = HashSet::new();
    let mut pending: Vec<(String, String)> = vec![(source_rel.to_string(), initial_source.to_string())];
    while let Some((relative, source)) = pending.pop() {
        if !visited.insert(relative.clone()) {
            continue;
        }
        let mut edges = Vec::new();
        let includes = collect_file_includes_scan(
            &source,
            &relative,
            None,
            false,
            GateMode::ProbeWidened,
            None,
            None,
            None,
            HashMap::new(),
            HashMap::new(),
            Some(root),
            &mut edges,
        )?;
        for (target, _) in includes.code {
            if visited.contains(&target) || !target.starts_with(&prefix) {
                continue;
            }
            let target_path = root.join(&target);
            let Ok(content) = fs::read_to_string(&target_path) else {
                continue;
            };
            if !target.ends_with(".rs") && !is_rust_source(&content) {
                continue;
            }
            let rewritten = rewrite_source(&target, &content, world, deps)?;
            let effective = rewritten.source.clone().unwrap_or_else(|| content.clone());
            if let Some(source) = rewritten.source {
                materialize_mirror_file(mirror, &target, &source)?;
            }
            pending.push((target, effective));
        }
    }
    Ok(())
}

fn materialize_mirror_file(mirror: &Path, relative: &str, content: &str) -> Result<(), String> {
    let components: Vec<&str> = relative.split('/').collect();
    if components.is_empty() || components.iter().any(|part| part.is_empty() || *part == "." || *part == "..") {
        return Err(format!("unexpected include closure path {relative}"));
    }
    let mut current = mirror.to_path_buf();
    for (index, component) in components.iter().enumerate() {
        let next = current.join(component);
        if index + 1 == components.len() {
            match fs::symlink_metadata(&next) {
                Ok(metadata) if metadata.file_type().is_symlink() || metadata.is_file() => {
                    fs::remove_file(&next).map_err(|error| format!("cannot replace mirror entry {}: {error}", next.display()))?;
                }
                Ok(metadata) if metadata.is_dir() => {
                    fs::remove_dir_all(&next)
                        .map_err(|error| format!("cannot replace mirror directory {}: {error}", next.display()))?;
                }
                _ => {}
            }
            fs::write(&next, content).map_err(|error| format!("cannot write mirror closure {}: {error}", next.display()))?;
            return Ok(());
        }
        match fs::symlink_metadata(&next) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                fs::remove_file(&next).map_err(|error| format!("cannot replace mirror entry {}: {error}", next.display()))?;
                fs::create_dir_all(&next)
                    .map_err(|error| format!("cannot create mirror directory {}: {error}", next.display()))?;
            }
            Ok(_) => {}
            Err(_) => {
                fs::create_dir_all(&next)
                    .map_err(|error| format!("cannot create mirror directory {}: {error}", next.display()))?;
            }
        }
        current = next;
    }
    Ok(())
}
