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

//! Build-script and rustflags fact collection for the DTO path guard's probes.
//!
//! Responsible for: evaluating a package's build script through `build_script_eval` (static
//! cfg/env directives plus dynamic markers), resolving Cargo rustflags by precedence
//! (`CARGO_ENCODED_RUSTFLAGS`, `RUSTFLAGS`, matching `[target.*]` config entries, `[build]`
//! rustflags), evaluating `[target.<triple>]` and `[target.'cfg(...)']` selectors against the
//! effective target, and caching fixed cfgs and environment pairs per package. NOT responsible for
//! hosting rustc commands, evaluating cfg expressions in source, or classifying probe
//! dependencies. Upstream: package manifest, `build.rs`, environment variables, and Cargo config.
//! Downstream: `probe.rs`, `guard_probes.rs`, `cfg.rs`, and `probe_deps.rs`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use super::cargo_env;
use super::cfg_polarity::{TargetCfg, expression_definite_truth_with_target};
use super::cfg_scan::parse_cfg_expr;
use super::profile_cfgs::BuildScriptOutputFacts;
use super::rustc_flags::{parse_rustc_arguments, shell_split};
use super::toml_lite::TomlValue;

#[derive(Clone, Debug, Default)]
pub(super) struct PackageBuildFacts {
    pub(super) cfgs: Vec<String>,
    pub(super) envs: BTreeMap<String, String>,
    pub(super) out_dirs: Vec<PathBuf>,
    pub(super) dynamic_cfgs: bool,
    pub(super) dynamic_env_keys: BTreeSet<String>,
    pub(super) dynamic_env_any_key: bool,
}

/// Authoritative build-script `cargo:rustc-env`/`OUT_DIR` facts supplied by the Cargo oracle JSON
/// messages for a specific repository root.
#[derive(Clone, Debug, Default)]
pub(super) struct AuthoritativeBuildFacts {
    pub(super) envs: BTreeMap<String, String>,
    pub(super) out_dirs: Vec<PathBuf>,
}

fn authoritative_facts() -> &'static Mutex<HashMap<PathBuf, HashMap<String, AuthoritativeBuildFacts>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, HashMap<String, AuthoritativeBuildFacts>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn register_authoritative_build_facts(root: &Path, facts: HashMap<String, AuthoritativeBuildFacts>) {
    let root_key = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if let Ok(mut registry) = authoritative_facts().lock() {
        registry.insert(root_key.clone(), facts);
    }
    if let Ok(mut entries) = cache().lock() {
        entries.retain(|(cached_root, _), _| cached_root != &root_key);
    }
}

fn authoritative_for(root: &Path, crate_rel: &str) -> Option<AuthoritativeBuildFacts> {
    let root_key = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    authoritative_facts()
        .lock()
        .ok()
        .and_then(|registry| registry.get(&root_key).and_then(|facts| facts.get(crate_rel).cloned()))
}

fn disk_build_facts(root: &Path) -> HashMap<String, BuildScriptOutputFacts> {
    static DISK_CACHE: OnceLock<Mutex<HashMap<PathBuf, HashMap<String, BuildScriptOutputFacts>>>> = OnceLock::new();
    let cache = DISK_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let root_key = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if let Ok(entries) = cache.lock()
        && let Some(facts) = entries.get(&root_key)
    {
        return facts.clone();
    }
    let mut merged: HashMap<String, BuildScriptOutputFacts> = HashMap::new();
    for profile_root in target_profile_roots(root) {
        let profile_facts = super::profile_cfgs::authenticated_build_script_facts(&profile_root, root, &[]);
        for (crate_rel, facts) in profile_facts {
            let entry = merged.entry(crate_rel).or_default();
            for world in facts.cfgs {
                if !entry.cfgs.contains(&world) {
                    entry.cfgs.push(world);
                }
            }
            for (key, value) in facts.envs {
                entry.envs.entry(key).or_insert(value);
            }
            for out_dir in facts.out_dirs {
                if !entry.out_dirs.contains(&out_dir) {
                    entry.out_dirs.push(out_dir);
                }
            }
        }
    }
    if let Ok(mut entries) = cache.lock() {
        entries.insert(root_key, merged.clone());
    }
    merged
}

fn target_profile_roots(root: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let Ok(entries) = fs::read_dir(root.join("target")) else {
        return roots;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if path.join(".fingerprint").is_dir() && path.join("build").is_dir() {
            roots.push(path);
            continue;
        }
        if let Ok(children) = fs::read_dir(&path) {
            for child in children.flatten() {
                let child_path = child.path();
                if child_path.is_dir() && child_path.join(".fingerprint").is_dir() && child_path.join("build").is_dir() {
                    roots.push(child_path);
                }
            }
        }
    }
    roots.sort();
    roots
}

type BuildFactsCache = Mutex<HashMap<(PathBuf, String), Arc<PackageBuildFacts>>>;

fn cache() -> &'static BuildFactsCache {
    static CACHE: OnceLock<BuildFactsCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_key(root: &Path, crate_rel: &str) -> (PathBuf, String) {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    (root, crate_rel.to_string())
}

pub(super) fn package_facts(root: &Path, crate_rel: &str) -> Arc<PackageBuildFacts> {
    let key = cache_key(root, crate_rel);
    if let Ok(entries) = cache().lock()
        && let Some(facts) = entries.get(&key)
    {
        return Arc::clone(facts);
    }
    let facts = Arc::new(compute_package_facts(root, crate_rel));
    if let Ok(mut entries) = cache().lock() {
        entries.insert(key, Arc::clone(&facts));
    }
    facts
}

pub(super) fn package_cfgs(root: &Path, crate_rel: &str) -> Vec<String> {
    package_facts(root, crate_rel).cfgs.clone()
}

#[cfg(test)]
pub(super) fn package_envs(root: &Path, crate_rel: &str) -> BTreeMap<String, String> {
    package_facts(root, crate_rel).envs.clone()
}

fn compute_package_facts(root: &Path, crate_rel: &str) -> PackageBuildFacts {
    let mut result = PackageBuildFacts::default();
    global_rustflags_cfgs(root, &mut result.cfgs);
    if let Some(build_script) = build_script_path(root, crate_rel) {
        let eval = super::build_script_parse::evaluate_build_script(&build_script);
        result.cfgs.extend(eval.cfgs);
        result.envs = eval.envs;
        result.dynamic_cfgs = eval.dynamic_cfgs;
        result.dynamic_env_keys = eval.dynamic_env_keys;
        result.dynamic_env_any_key = eval.dynamic_env_any_key;
    }
    if let Some(disk) = disk_build_facts(root).get(crate_rel) {
        for (key, value) in &disk.envs {
            result.envs.insert(key.clone(), value.clone());
        }
        result.out_dirs.extend(disk.out_dirs.iter().cloned());
    }
    if let Some(authoritative) = authoritative_for(root, crate_rel) {
        for (key, value) in authoritative.envs {
            result.envs.insert(key, value);
        }
        result.out_dirs.extend(authoritative.out_dirs);
    }
    result.out_dirs.sort();
    result.out_dirs.dedup();
    result.cfgs.sort();
    result.cfgs.dedup();
    result
}

/// Returns `Some(relative)` when `value` is the authenticated build-script OUT_DIR itself or a
/// path inside it.
pub(super) fn out_dir_relative_value(value: &str, out_dir: &Path) -> Option<PathBuf> {
    let raw = Path::new(value);
    if let Ok(canonical) = fs::canonicalize(raw)
        && let Ok(relative) = canonical.strip_prefix(out_dir)
    {
        return Some(relative.to_path_buf());
    }
    raw.strip_prefix(out_dir).ok().map(Path::to_path_buf)
}

/// Copies authenticated build-script OUT_DIR files into a probe-mirror stub directory so that
/// generated code is compiled with its real contents, bounded and refusing symlinks or traversal.
pub(super) fn materialize_out_dirs(out_dirs: &[PathBuf], stub_root: &Path) -> Result<(), String> {
    let stub_canonical =
        fs::canonicalize(stub_root).map_err(|error| format!("cannot resolve probe OUT_DIR stub directory: {error}"))?;
    let mut budget = MaterializeBudget { files: 0, bytes: 0 };
    for out_dir in out_dirs {
        let metadata = match fs::symlink_metadata(out_dir) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(format!(
                "authenticated build-script OUT_DIR {} is not a real directory",
                out_dir.display()
            ));
        }
        copy_out_dir_tree(out_dir, &stub_canonical, Path::new(""), &mut budget, 0)?;
    }
    Ok(())
}

struct MaterializeBudget {
    files: usize,
    bytes: u64,
}

const MATERIALIZE_FILE_LIMIT: usize = 512;
const MATERIALIZE_BYTE_LIMIT: u64 = 8 * 1024 * 1024;
const MATERIALIZE_FILE_SIZE_LIMIT: u64 = 2 * 1024 * 1024;

fn copy_out_dir_tree(
    source: &Path,
    stub_root: &Path,
    relative: &Path,
    budget: &mut MaterializeBudget,
    depth: usize,
) -> Result<(), String> {
    if depth > 8 {
        return Err("build-script OUT_DIR nesting exceeds the probe limit".to_string());
    }
    let entries =
        fs::read_dir(source).map_err(|error| format!("cannot read build-script OUT_DIR {}: {error}", source.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read build-script OUT_DIR entry: {error}"))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err("build-script OUT_DIR entry name is not UTF-8".to_string());
        };
        if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
            return Err(format!("unsafe build-script OUT_DIR entry name {name:?}"));
        }
        let child_relative = relative.join(name);
        let destination = stub_root.join(&child_relative);
        let metadata =
            fs::symlink_metadata(entry.path()).map_err(|error| format!("cannot inspect build-script OUT_DIR entry: {error}"))?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "build-script OUT_DIR entry {} is a symlink; refusing to copy it",
                entry.path().display()
            ));
        }
        if metadata.is_dir() {
            match fs::symlink_metadata(&destination) {
                Ok(existing) if existing.file_type().is_symlink() || !existing.is_dir() => {
                    return Err("probe OUT_DIR stub path conflicts with a generated directory".to_string());
                }
                Ok(_) => {}
                Err(_) => fs::create_dir(&destination)
                    .map_err(|error| format!("cannot create probe OUT_DIR stub directory: {error}"))?,
            }
            copy_out_dir_tree(&entry.path(), stub_root, &child_relative, budget, depth + 1)?;
            continue;
        }
        if !metadata.is_file() {
            return Err(format!("build-script OUT_DIR entry {} is not a regular file", entry.path().display()));
        }
        if metadata.len() > MATERIALIZE_FILE_SIZE_LIMIT {
            return Err("build-script OUT_DIR file exceeds the probe size limit".to_string());
        }
        budget.files += 1;
        budget.bytes = budget.bytes.saturating_add(metadata.len());
        if budget.files > MATERIALIZE_FILE_LIMIT || budget.bytes > MATERIALIZE_BYTE_LIMIT {
            return Err("build-script OUT_DIR exceeds the probe materialization limit".to_string());
        }
        let content = fs::read(entry.path()).map_err(|error| format!("cannot read build-script OUT_DIR file: {error}"))?;
        match fs::symlink_metadata(&destination) {
            Ok(existing) if existing.file_type().is_symlink() || !existing.is_file() => {
                return Err("probe OUT_DIR stub path conflicts with a generated file".to_string());
            }
            Ok(_) => {
                let existing = fs::read(&destination).map_err(|error| format!("cannot read probe OUT_DIR stub file: {error}"))?;
                if existing != content {
                    return Err("conflicting build-script OUT_DIR generated file contents".to_string());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&destination)
                    .map_err(|error| format!("cannot write probe OUT_DIR stub file: {error}"))?;
                std::io::Write::write_all(&mut file, &content)
                    .map_err(|error| format!("cannot write probe OUT_DIR stub file: {error}"))?;
            }
            Err(error) => return Err(format!("cannot inspect probe OUT_DIR stub path: {error}")),
        }
    }
    Ok(())
}

fn build_script_path(root: &Path, crate_rel: &str) -> Option<PathBuf> {
    let manifest = root.join(crate_rel).join("Cargo.toml");
    if let Ok(text) = fs::read_to_string(&manifest)
        && let Ok(table) = super::toml_lite::parse(&text)
        && let Some(package) = table.get_table("package")
        && let Some(value) = package.get("build")
    {
        match value {
            TomlValue::Bool(false) => return None,
            TomlValue::String(path) => return Some(root.join(crate_rel).join(path)),
            _ => {}
        }
    }
    let default = root.join(crate_rel).join("build.rs");
    default.is_file().then_some(default)
}

fn load_config(root: &Path) -> Option<super::toml_lite::TomlTable> {
    let legacy = root.join(".cargo/config");
    let modern = root.join(".cargo/config.toml");
    let path = if legacy.is_file() { legacy } else { modern };
    let text = fs::read_to_string(path).ok()?;
    super::toml_lite::parse(&text).ok()
}

fn env_key_suffix(name: &str) -> String {
    name.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn target_values(value: &TomlValue) -> Vec<String> {
    match value {
        TomlValue::String(text) => vec![text.trim().to_string()],
        TomlValue::Array(items) => items
            .iter()
            .filter_map(TomlValue::as_str)
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn effective_targets(root: &Path, build: Option<&super::toml_lite::TomlTable>) -> Vec<String> {
    if let Some(value) = build.and_then(|table| table.get("target")) {
        let targets = target_values(value);
        if !targets.is_empty() {
            return targets;
        }
    }
    if let Ok(value) = std::env::var("CARGO_BUILD_TARGET") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return vec![trimmed.to_string()];
        }
    }
    let host = cargo_env::host_target_triple(root);
    vec![host]
}

fn target_cfg_for(root: &Path, triple: &str, cache: &mut HashMap<String, Option<TargetCfg>>) -> Option<TargetCfg> {
    cache
        .entry(triple.to_string())
        .or_insert_with(|| {
            let target = (!triple.is_empty()).then_some(triple);
            let mut cfg = TargetCfg::from_rustc_target_with_root(target, root).ok()?;
            cfg.set_concrete_default_false();
            Some(cfg)
        })
        .clone()
}

fn selector_matches(key: &str, triple: &str, root: &Path, cache: &mut HashMap<String, Option<TargetCfg>>) -> bool {
    if let Some(inner) = key.strip_prefix("cfg(").and_then(|rest| rest.strip_suffix(')')) {
        let Ok(tokens) = super::rust_source::tokenize(inner) else {
            return false;
        };
        let Some(expression) = parse_cfg_expr(&tokens) else {
            return false;
        };
        let target = target_cfg_for(root, triple, cache);
        return target.is_some_and(|cfg| expression_definite_truth_with_target(&expression, &cfg) == Some(true));
    }
    !triple.is_empty() && key == triple
}

fn config_rustflags(root: &Path) -> Vec<String> {
    let config = load_config(root);
    let build = config.as_ref().and_then(|table| table.get_table("build"));
    let triples = effective_targets(root, build);
    let mut target_args = Vec::new();
    let mut found_target = false;
    let mut cfg_cache: HashMap<String, Option<TargetCfg>> = HashMap::new();
    if let Some(targets) = config.as_ref().and_then(|table| table.get_table("target")) {
        for (key, value) in targets.entries() {
            let Some(table) = value.as_table() else {
                continue;
            };
            let Some(rustflags) = table.get("rustflags") else {
                continue;
            };
            if triples
                .iter()
                .any(|triple| selector_matches(key, triple, root, &mut cfg_cache))
            {
                found_target = true;
                push_rustflags_value(rustflags, &mut target_args);
            }
        }
    }
    for triple in &triples {
        if triple.is_empty() {
            continue;
        }
        let env_name = format!("CARGO_TARGET_{}_RUSTFLAGS", env_key_suffix(triple));
        if let Ok(value) = std::env::var(&env_name) {
            found_target = true;
            target_args.extend(shell_split(&value));
        }
    }
    if found_target {
        return target_args;
    }
    if let Ok(value) = std::env::var("CARGO_BUILD_RUSTFLAGS") {
        return shell_split(&value);
    }
    if let Some(rustflags) = build.and_then(|table| table.get("rustflags")) {
        let mut arguments = Vec::new();
        push_rustflags_value(rustflags, &mut arguments);
        return arguments;
    }
    Vec::new()
}

fn rustflags_arguments(root: &Path) -> Vec<String> {
    if let Ok(value) = std::env::var("CARGO_ENCODED_RUSTFLAGS") {
        return value
            .split('\u{1f}')
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect();
    }
    if let Ok(value) = std::env::var("RUSTFLAGS") {
        return shell_split(&value);
    }
    config_rustflags(root)
}

fn global_rustflags_cfgs(root: &Path, cfgs: &mut Vec<String>) {
    let arguments = rustflags_arguments(root);
    let facts = parse_rustc_arguments(&arguments);
    let mut set = BTreeSet::new();
    for cfg in &facts.cfgs {
        if let Some(clean) = clean_cfg_argument(cfg) {
            set.insert(clean.to_string());
        }
    }
    cfgs.extend(set);
}

fn push_rustflags_value(value: &TomlValue, arguments: &mut Vec<String>) {
    match value {
        TomlValue::String(text) => arguments.extend(shell_split(text)),
        TomlValue::Array(items) => {
            for item in items {
                if let Some(text) = item.as_str() {
                    arguments.push(text.to_string());
                }
            }
        }
        _ => {}
    }
}

fn clean_cfg_argument(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let trimmed = trimmed
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .unwrap_or(trimmed)
        .trim();
    valid_cfg_argument(trimmed).then_some(trimmed)
}

fn valid_cfg_argument(argument: &str) -> bool {
    if argument.is_empty() || argument.contains('\u{0}') {
        return false;
    }
    let valid_ident = |name: &str| {
        let mut chars = name.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        (first == '_' || first.is_ascii_alphabetic()) && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    };
    if let Some((key, value)) = argument.split_once('=') {
        valid_ident(key) && value.len() >= 2 && value.starts_with('"') && value.ends_with('"')
    } else {
        valid_ident(argument)
    }
}
