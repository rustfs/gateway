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

//! Isolated rustc dep-info probes for the DTO path guard.
//!
//! Responsible for: creating a symlink mirror of one source tree, shadowing data-only
//! `include_str!`/`include_bytes!` macros, invoking rustc with `--emit=dep-info`, and parsing the
//! emitted dependency list. NOT responsible for: deciding whether a dependency is allowed,
//! cargo metadata, or package/file-list checks. Upstream: a crate target root from `cargo
//! metadata`. Downstream: the DTO path guard.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use syn::spanned::Spanned as _;
use syn::{AttrStyle, File};

use super::include_aliases::INCLUDE_MACROS;
use super::paths::ALLOWED_MOUNTS;
use super::probe_deps::DependencyFacts;
use super::probe_rewrite::{RewriteDeps, RewriteWorld};
use super::token_util::normalize_ident;

#[cfg(test)]
const INCLUDE_STR_SHADOW_FILE: &str = "__dto_guard_include_str_shadow.rs";
const INCLUDE_STR_SHADOW_PREFIX: &str = "__dto_guard_include_str_shadow";

fn include_shadows(shadow_path: &str) -> String {
    let literal = format!("{shadow_path:?}");
    format!(
        r#"
#[allow(unused_macros)]
macro_rules! include_str {{ ($($t:tt)*) => {{ {literal} }}; }}
#[allow(unused_macros)]
macro_rules! include_bytes {{ ($($t:tt)*) => {{ b"" }}; }}
"#
    )
}

const INCLUDE_MACRO_SHADOW: &str = r#"
#[allow(unused_macros)]
macro_rules! include { ($($t:tt)*) => {}; }
"#;

pub(super) struct ProbeContext<'a> {
    pub(super) source_rel: &'a str,
    pub(super) crate_rel: &'a str,
    pub(super) edition: &'a str,
    pub(super) crate_type: &'a str,
    pub(super) features: &'a [String],
    pub(super) package_name: &'a str,
    pub(super) package_version: &'a str,
    pub(super) extra_cfgs: &'a [String],
    pub(super) test_cfg: bool,
    pub(super) allow_excluded: bool,
    pub(super) package_bin_names: &'a [String],
    pub(super) dependency_macro_exports: &'a HashMap<String, Vec<String>>,
}

#[derive(Clone, Copy)]
pub(super) struct ProbeMode {
    pub(super) test_cfg: bool,
    pub(super) test_harness: bool,
    pub(super) shadow_include: bool,
    pub(super) debug_assertions: bool,
    pub(super) stub_out_dir: bool,
}

pub(super) struct ProbeOutcome {
    pub(super) mirror: PathBuf,
    pub(super) dependencies: Vec<String>,
}

pub(super) struct ProbeInvocation<'a> {
    pub(super) scratch: &'a Path,
    pub(super) index: usize,
    pub(super) tag: &'a str,
    pub(super) overrides: &'a HashMap<String, String>,
}

const STUB_ROUND_LIMIT: usize = 64;

pub(super) fn probe_rustc_args(context: &ProbeContext<'_>, mode: ProbeMode, out_dir: &Path) -> Vec<String> {
    let mut args = vec!["--edition".to_string(), context.edition.to_string()];
    if mode.test_harness {
        args.push("--test".to_string());
    } else {
        args.push("--crate-type".to_string());
        args.push(context.crate_type.to_string());
    }
    args.push("--crate-name".to_string());
    args.push("dto_path_guard_probe".to_string());
    args.push(format!("-Cdebug-assertions={}", if mode.debug_assertions { "on" } else { "off" }));
    args.push("--emit=dep-info".to_string());
    args.push("--error-format=json".to_string());
    args.push("--out-dir".to_string());
    args.push(out_dir.to_string_lossy().into_owned());
    args.push(context.source_rel.to_string());
    if mode.test_cfg && !mode.test_harness {
        args.push("--cfg".to_string());
        args.push("test".to_string());
    }
    for feature in context.features {
        args.push("--cfg".to_string());
        args.push(format!("feature=\"{feature}\""));
    }
    for cfg in context.extra_cfgs {
        args.push("--cfg".to_string());
        args.push(cfg.clone());
    }
    args
}

fn dynamic_placeholder(key: &str) -> String {
    format!("__dto_guard_dynamic_env_{key}__")
}

#[allow(clippy::too_many_arguments)] // Probe invocation threads mirror, output, stub, and dynamic env explicitly.
fn run_probe_rustc(
    root: &Path,
    context: &ProbeContext<'_>,
    mode: ProbeMode,
    mirror: &Path,
    out_dir: &Path,
    out_dir_env: Option<&Path>,
    probe_envs: &[(String, String)],
    dynamic_envs: &HashMap<String, String>,
) -> Result<std::process::Output, String> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let mut command = Command::new(rustc);
    super::cargo_env::sanitize_cargo_env(&mut command);
    if std::env::var_os("RUSTUP_TOOLCHAIN").is_none()
        && let Some(toolchain) = super::cargo_oracle::pinned_toolchain(root)
    {
        command.env("RUSTUP_TOOLCHAIN", toolchain);
    }
    command
        .current_dir(mirror)
        .args(probe_rustc_args(context, mode, out_dir))
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("OUT_DIR");
    for (key, value) in super::cargo_env::package_env_vars(
        root,
        context.crate_rel,
        context.package_name,
        context.package_version,
        context.source_rel,
        mirror,
        context.features,
    ) {
        command.env(key, value);
    }
    let facts = super::build_facts::package_facts(root, context.crate_rel);
    for (key, value) in probe_envs {
        command.env(key, value);
    }
    for key in &facts.dynamic_env_keys {
        if !facts.envs.contains_key(key) && !dynamic_envs.contains_key(key) {
            command.env(key, dynamic_placeholder(key));
        }
    }
    for (key, value) in dynamic_envs {
        command.env(key, value);
    }
    for bin in context.package_bin_names {
        command.env(format!("CARGO_BIN_EXE_{bin}"), mirror.join("target/debug").join(bin));
    }
    if let Some(out_dir_env) = out_dir_env {
        command.env("OUT_DIR", out_dir_env);
    }
    command.output().map_err(|error| format!("cannot run rustc: {error}"))
}

fn missing_out_dir_paths(stderr: &str) -> Vec<&str> {
    let mut paths = Vec::new();
    for line in stderr.lines() {
        let Some(rest) = line.trim_start().strip_prefix("error: couldn't read `") else {
            continue;
        };
        let Some((path, _)) = rest.split_once('`') else {
            continue;
        };
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
}

fn unresolved_env_variable(stderr: &str) -> Option<String> {
    for line in stderr.lines() {
        if !line.contains("not defined at compile time") {
            continue;
        }
        if let Some((_, rest)) = line.split_once("environment variable `")
            && let Some((variable, _)) = rest.split_once('`')
        {
            return Some(variable.to_string());
        }
    }
    None
}

fn probe_dependency_facts(root: &Path, context: &ProbeContext<'_>) -> RewriteDeps {
    let catalog = super::probe_deps::lookup(root);
    let mut facts = HashMap::new();
    for key in context.dependency_macro_exports.keys() {
        let normalized = normalize_ident(key.strip_prefix("r#").unwrap_or(key));
        let value = if let Some(catalog) = &catalog {
            catalog.facts_for(context.crate_rel, key).cloned().unwrap_or_default()
        } else {
            let mut fallback = DependencyFacts::default();
            for name in context.dependency_macro_exports.get(key).into_iter().flatten() {
                fallback.exported_names.insert(name.clone());
                if INCLUDE_MACROS.contains(&name.as_str()) {
                    fallback.shadow_macros.insert(name.clone());
                }
            }
            fallback
        };
        facts.insert(normalized, value);
    }
    RewriteDeps { facts }
}

fn include_shadow_file_name(root: &Path, source_rel: &str, index: usize, tag: &str) -> String {
    let components: Vec<&str> = source_rel.split('/').collect();
    let (real_dir, source_file) = match components.split_last() {
        Some((file, parent)) => {
            let mut dir = root.to_path_buf();
            for component in parent {
                dir.push(component);
            }
            (dir, *file)
        }
        None => (root.to_path_buf(), ""),
    };
    let safe_tag: String = tag
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
        .take(24)
        .collect();
    let mut candidate = format!("{INCLUDE_STR_SHADOW_PREFIX}_{index}_{safe_tag}.rs");
    let mut suffix = 0usize;
    while candidate == source_file || fs::symlink_metadata(real_dir.join(&candidate)).is_ok() {
        suffix += 1;
        candidate = format!("{INCLUDE_STR_SHADOW_PREFIX}_{index}_{safe_tag}_{suffix}.rs");
        if suffix > 1024 {
            break;
        }
    }
    candidate
}

pub(super) fn probe(
    root: &Path,
    context: &ProbeContext<'_>,
    source: &str,
    mode: ProbeMode,
    invocation: &ProbeInvocation<'_>,
) -> Result<ProbeOutcome, String> {
    let mirror = invocation
        .scratch
        .join(format!("mirror-{}-{}", invocation.index, invocation.tag));
    fs::create_dir_all(&mirror).map_err(|error| format!("cannot create probe mirror: {error}"))?;
    let effective_source = invocation.overrides.get(context.source_rel).map_or(source, String::as_str);
    let rewrite_deps = probe_dependency_facts(root, context);
    let mut dependency_roots: Vec<String> = context.dependency_macro_exports.keys().cloned().collect();
    dependency_roots.push("proc_macro".to_string());
    for (alias, target) in super::probe_diag::dependency_aliases(effective_source, &dependency_roots) {
        let facts = rewrite_deps.facts(&target);
        if facts.shadow_macros.is_empty() && facts.builtin_reexports.is_empty() && facts.exported_names.is_empty() {
            dependency_roots.push(alias);
        }
    }
    let extra_test_cfg = context.extra_cfgs.iter().any(|cfg| {
        let trimmed = cfg.trim();
        trimmed == "test" || trimmed == "test=\"true\"" || trimmed == "test=\"1\""
    });
    let rewrite_world = RewriteWorld {
        features: context.features,
        extra_cfgs: context.extra_cfgs,
        test_cfg: mode.test_cfg || mode.test_harness || extra_test_cfg,
        debug_assertions: mode.debug_assertions,
    };
    let shadow_name = include_shadow_file_name(root, context.source_rel, invocation.index, invocation.tag);
    prepare_mirror(
        root,
        &mirror,
        context.source_rel,
        effective_source,
        mode.shadow_include,
        &shadow_name,
        &rewrite_world,
        &rewrite_deps,
    )?;
    super::probe_closure::rewrite_include_closure(
        root,
        &mirror,
        context.crate_rel,
        context.source_rel,
        effective_source,
        &rewrite_world,
        &rewrite_deps,
    )?;
    materialize_overrides(root, &mirror, context.source_rel, invocation.overrides)?;
    relax_mounts(&mirror, context.crate_rel, invocation.overrides)?;
    let out_dir = invocation
        .scratch
        .join(format!("out-{}-{}", invocation.index, invocation.tag));
    fs::create_dir_all(&out_dir).map_err(|error| format!("cannot create probe output directory: {error}"))?;
    let facts = super::build_facts::package_facts(root, context.crate_rel);
    let needs_env_out_dir = facts.envs.iter().any(|(key, value)| {
        !matches!(key.as_str(), "OUT_DIR" | "CARGO_MANIFEST_DIR" | "CARGO_PKG_NAME" | "CARGO_PKG_VERSION")
            && facts
                .out_dirs
                .iter()
                .any(|out_dir| super::build_facts::out_dir_relative_value(value, out_dir).is_some())
    });
    let mut stub_root = if mode.stub_out_dir || needs_env_out_dir {
        let real_stub = root.join(context.crate_rel).join(super::out_dir_stubs::OUT_DIR_STUB_DIR);
        if fs::symlink_metadata(&real_stub).is_ok() {
            return Err(format!(
                "probe OUT_DIR stub path {} already exists in the crate directory; refusing to reuse it",
                real_stub.display()
            ));
        }
        Some(super::out_dir_stubs::OutDirStubRoot::prepare(&mirror, context.crate_rel)?)
    } else {
        None
    };
    if let Some(stub) = stub_root.as_ref() {
        super::build_facts::materialize_out_dirs(&facts.out_dirs, stub.root())?;
    }
    let stub_out_dir = stub_root.as_ref().map(|root| root.root().to_path_buf());
    let out_dir_env = if mode.stub_out_dir { stub_out_dir.as_deref() } else { None };
    let probe_envs: Vec<(String, String)> = facts
        .envs
        .iter()
        .filter_map(|(key, value)| {
            if matches!(key.as_str(), "OUT_DIR" | "CARGO_MANIFEST_DIR" | "CARGO_PKG_NAME" | "CARGO_PKG_VERSION") {
                return None;
            }
            let rewritten = stub_root.as_ref().and_then(|stub| {
                facts.out_dirs.iter().find_map(|out_dir| {
                    super::build_facts::out_dir_relative_value(value, out_dir).map(|relative| {
                        if relative.as_os_str().is_empty() {
                            stub.root().to_path_buf()
                        } else {
                            stub.root().join(relative)
                        }
                    })
                })
            });
            Some((
                key.clone(),
                rewritten
                    .map(|path| path.to_string_lossy().into_owned())
                    .unwrap_or_else(|| value.clone()),
            ))
        })
        .collect();
    let dep_file = out_dir.join("dto_path_guard_probe.d");
    let mut dynamic_envs: HashMap<String, String> = HashMap::new();
    let mut stub_round = 0usize;
    let (output, diagnostics) = loop {
        let output = run_probe_rustc(root, context, mode, &mirror, &out_dir, out_dir_env, &probe_envs, &dynamic_envs)?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        let diagnostics = super::probe_diag::parse(&stderr);
        let text = diagnostics.text();
        if !mode.stub_out_dir && text.contains("OUT_DIR") {
            return Err(out_dir_probe_message(context.source_rel));
        }
        if let Some(variable) = unresolved_env_variable(&text) {
            if facts.dynamic_env_any_key && !dynamic_envs.contains_key(&variable) && dynamic_envs.len() < 32 {
                dynamic_envs.insert(variable.clone(), dynamic_placeholder(&variable));
                continue;
            }
            return Err(format!(
                "rustc probe for {} requires build-script environment variable {variable} that no literal build.rs cargo:rustc-env provides; run check-dto-cargo-oracle for build-script values",
                context.source_rel
            ));
        }
        if dep_file.is_file() {
            break (output, diagnostics);
        }
        if !mode.stub_out_dir {
            let detail = diagnostics.concise();
            let error = match fs::read_to_string(&dep_file) {
                Ok(_) => "dep-info file is missing".to_string(),
                Err(error) => error.to_string(),
            };
            return Err(format!("rustc did not emit dep-info for {}: {detail} ({error})", context.source_rel));
        }
        let Some(stub_root) = stub_root.as_mut() else {
            return Err("missing probe OUT_DIR stub root".to_string());
        };
        if stub_round >= STUB_ROUND_LIMIT {
            return Err(stub_out_dir_probe_message(context.source_rel, &diagnostics.concise()));
        }
        let mut created = false;
        for raw in missing_out_dir_paths(&text) {
            if let Some(relative) = stub_root.relative_from_diagnostic(raw)
                && stub_root.ensure_stub(&relative)?
            {
                created = true;
            }
        }
        if !created {
            return Err(stub_out_dir_probe_message(context.source_rel, &diagnostics.concise()));
        }
        stub_round += 1;
    };
    let standalone_auxiliary = matches!(invocation.tag, "unreachable" | "generated")
        || invocation.tag.starts_with("unreachable-")
        || invocation.tag.starts_with("generated-");
    if !standalone_auxiliary {
        diagnostics
            .gate(output.status.success(), &dependency_roots, true)
            .map_err(|detail| format!("rustc probe for {} failed: {detail}", context.source_rel))?;
    }
    let dep_info = match fs::read_to_string(&dep_file) {
        Ok(dep_info) => dep_info,
        Err(error) => {
            if mode.stub_out_dir {
                return Err(stub_out_dir_probe_message(context.source_rel, &diagnostics.concise()));
            }
            return Err(format!(
                "rustc did not emit dep-info for {}: {} ({error})",
                context.source_rel,
                diagnostics.concise()
            ));
        }
    };
    let dependencies = parse_dep_info(&dep_info)?;
    Ok(ProbeOutcome { mirror, dependencies })
}

pub(super) use super::depinfo_scan::parse_dep_info;

fn out_dir_probe_message(source_rel: &str) -> String {
    format!("rustc probe for {source_rel} requires build-script OUT_DIR; run check-dto-cargo-oracle for Cargo-generated paths")
}

fn stub_out_dir_probe_message(source_rel: &str, detail: &str) -> String {
    format!("rustc probe for {source_rel} could not resolve build-script OUT_DIR paths: {detail}")
}

#[allow(clippy::too_many_arguments)] // Probe mirror setup threads source, shadow, and rewrite inputs explicitly.
fn prepare_mirror(
    root: &Path,
    mirror: &Path,
    source_rel: &str,
    source: &str,
    shadow_include: bool,
    shadow_name: &str,
    rewrite_world: &RewriteWorld<'_>,
    rewrite_deps: &RewriteDeps,
) -> Result<(), String> {
    let components: Vec<&str> = source_rel.split('/').collect();
    if components.is_empty() || components.iter().any(|part| part.is_empty() || *part == "." || *part == "..") {
        return Err(format!("unexpected source path {source_rel}"));
    }
    let mut mirror_dir = mirror.to_path_buf();
    let mut real_dir = root.to_path_buf();
    for (index, component) in components.iter().enumerate() {
        let is_last = index + 1 == components.len();
        if is_last {
            link_siblings(&real_dir, &mirror_dir, component)?;
            let shadow_file = mirror_dir.join(shadow_name);
            write_mirror_shadow(&shadow_file, source_rel)?;
            let shadow_path = shadow_file.to_string_lossy().into_owned();
            let injected =
                inject_include_shadows_with_path(source, source_rel, shadow_include, &shadow_path, rewrite_world, rewrite_deps)?;
            fs::write(mirror_dir.join(component), injected)
                .map_err(|error| format!("cannot write probe source for {source_rel}: {error}"))?;
            return Ok(());
        }
        let next_mirror = mirror_dir.join(component);
        let next_real = real_dir.join(component);
        fs::create_dir_all(&next_mirror).map_err(|error| format!("cannot create mirror directory: {error}"))?;
        link_siblings(&real_dir, &mirror_dir, component)?;
        mirror_dir = next_mirror;
        real_dir = next_real;
    }
    Ok(())
}

fn write_mirror_shadow(shadow_file: &Path, source_rel: &str) -> Result<(), String> {
    match fs::symlink_metadata(shadow_file) {
        Ok(metadata) if metadata.file_type().is_symlink() || metadata.is_file() => {
            fs::remove_file(shadow_file)
                .map_err(|error| format!("cannot replace mirror shadow entry for {source_rel}: {error}"))?;
        }
        Ok(_) => {
            return Err(format!(
                "probe mirror shadow path {} for {source_rel} is not a regular file; refusing to overwrite it",
                shadow_file.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("cannot inspect mirror shadow path for {source_rel}: {error}")),
    }
    fs::write(shadow_file, "").map_err(|error| format!("cannot write include_str shadow for {source_rel}: {error}"))
}

fn link_siblings(real_dir: &Path, mirror_dir: &Path, skip: &str) -> Result<(), String> {
    let entries = fs::read_dir(real_dir)
        .map_err(|error| format!("cannot read {} while preparing probe mirror: {error}", real_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read {} entry: {error}", real_dir.display()))?;
        if entry.file_name().to_str() == Some(skip) {
            continue;
        }
        let link = mirror_dir.join(entry.file_name());
        if fs::symlink_metadata(&link).is_ok() {
            continue;
        }
        symlink_entry(&entry.path(), &link)
            .map_err(|error| format!("cannot create mirror symlink {}: {error}", link.display()))?;
    }
    Ok(())
}

fn relax_mounts(mirror: &Path, crate_rel: &str, overrides: &HashMap<String, String>) -> Result<(), String> {
    for (mount, target) in ALLOWED_MOUNTS {
        if mount.rsplit_once('/').map_or("", |(parent, _)| parent) != crate_rel {
            continue;
        }
        let prefix = format!("{target}/");
        if !overrides
            .keys()
            .any(|relative| relative == target || relative.starts_with(&prefix))
        {
            continue;
        }
        let mount_path = mirror.join(mount);
        let metadata = match fs::symlink_metadata(&mount_path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.file_type().is_symlink() || metadata.is_file() {
            fs::remove_file(&mount_path)
                .map_err(|error| format!("cannot replace mirror mount {}: {error}", mount_path.display()))?;
            symlink_entry(&mirror.join(target), &mount_path)
                .map_err(|error| format!("cannot link mirror mount {}: {error}", mount_path.display()))?;
        }
    }
    Ok(())
}

fn materialize_overrides(
    root: &Path,
    mirror: &Path,
    source_rel: &str,
    overrides: &HashMap<String, String>,
) -> Result<(), String> {
    let mut relative_paths: Vec<&String> = overrides.keys().filter(|relative| relative.as_str() != source_rel).collect();
    relative_paths.sort();
    for relative in relative_paths {
        let Some(content) = overrides.get(relative) else {
            continue;
        };
        materialize_override(root, mirror, relative, content)?;
    }
    Ok(())
}

fn materialize_override(root: &Path, mirror: &Path, relative: &str, content: &str) -> Result<(), String> {
    let components: Vec<&str> = relative.split('/').collect();
    if components.is_empty()
        || components
            .iter()
            .any(|component| component.is_empty() || *component == "." || *component == "..")
    {
        return Err(format!("unexpected override path {relative}"));
    }
    let mut mirror_dir = mirror.to_path_buf();
    let mut real_dir = root.to_path_buf();
    for (index, component) in components.iter().enumerate() {
        let is_last = index + 1 == components.len();
        let next_mirror = mirror_dir.join(component);
        let next_real = real_dir.join(component);
        if is_last {
            match fs::symlink_metadata(&next_mirror) {
                Ok(metadata) if metadata.file_type().is_symlink() || metadata.is_file() => {
                    fs::remove_file(&next_mirror)
                        .map_err(|error| format!("cannot replace mirror entry {}: {error}", next_mirror.display()))?;
                }
                Ok(metadata) if metadata.is_dir() => {
                    fs::remove_dir_all(&next_mirror)
                        .map_err(|error| format!("cannot replace mirror directory {}: {error}", next_mirror.display()))?;
                }
                Ok(_) => {}
                Err(_) => {}
            }
            fs::write(&next_mirror, content)
                .map_err(|error| format!("cannot write override {}: {error}", next_mirror.display()))?;
            return Ok(());
        }
        materialize_directory(&next_real, &next_mirror)?;
        mirror_dir = next_mirror;
        real_dir = next_real;
    }
    Ok(())
}

fn materialize_directory(real_dir: &Path, mirror_dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(mirror_dir) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            fs::remove_file(mirror_dir)
                .map_err(|error| format!("cannot replace mirror entry {}: {error}", mirror_dir.display()))?;
            fs::create_dir_all(mirror_dir)
                .map_err(|error| format!("cannot create mirror directory {}: {error}", mirror_dir.display()))?;
        }
        Ok(_) => {}
        Err(_) => {
            fs::create_dir_all(mirror_dir)
                .map_err(|error| format!("cannot create mirror directory {}: {error}", mirror_dir.display()))?;
        }
    }
    link_missing_entries(real_dir, mirror_dir)
}

fn link_missing_entries(real_dir: &Path, mirror_dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(real_dir)
        .map_err(|error| format!("cannot read {} while preparing probe mirror: {error}", real_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read {} entry: {error}", real_dir.display()))?;
        let link = mirror_dir.join(entry.file_name());
        if fs::symlink_metadata(&link).is_ok() {
            continue;
        }
        symlink_entry(&entry.path(), &link)
            .map_err(|error| format!("cannot create mirror symlink {}: {error}", link.display()))?;
    }
    Ok(())
}

#[cfg(unix)]
fn symlink_entry(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn symlink_entry(target: &Path, link: &Path) -> std::io::Result<()> {
    if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    }
}

#[cfg(test)]
pub(super) fn inject_include_shadows(source: &str, source_rel: &str, shadow_include: bool) -> Result<String, String> {
    let world = RewriteWorld {
        features: &[],
        extra_cfgs: &[],
        test_cfg: false,
        debug_assertions: true,
    };
    let deps = RewriteDeps::default();
    inject_include_shadows_with_path(source, source_rel, shadow_include, INCLUDE_STR_SHADOW_FILE, &world, &deps)
}

fn inject_include_shadows_with_path(
    source: &str,
    source_rel: &str,
    shadow_include: bool,
    shadow_path: &str,
    rewrite_world: &RewriteWorld<'_>,
    rewrite_deps: &RewriteDeps,
) -> Result<String, String> {
    let rewritten = super::probe_rewrite::rewrite_source(source_rel, source, rewrite_world, rewrite_deps)?;
    let source = rewritten.source.as_deref().unwrap_or(source);
    let file = super::rust_source::parse_masked_file(source)
        .map_err(|error| format!("{source_rel}: cannot parse Rust source: {error}"))?;
    let offset = leading_inner_attribute_end(&file, source);
    let mut shadows = if shadow_include {
        format!("{}{}", include_shadows(shadow_path), INCLUDE_MACRO_SHADOW)
    } else {
        include_shadows(shadow_path)
    };
    shadows.push_str(&rewritten.prelude);
    Ok(format!("{}{}\n{}", &source[..offset], shadows, &source[offset..]))
}

fn leading_inner_attribute_end(file: &File, source: &str) -> usize {
    let bom_len = source.strip_prefix('\u{feff}').map_or(0, |_| '\u{feff}'.len_utf8());
    let shebang_len = super::rust_source::prefix_offset(source).saturating_sub(bom_len);
    let mut relative = shebang_len;
    if let Some(frontmatter) = &file.frontmatter {
        let _ = frontmatter;
    }
    for attr in &file.attrs {
        if matches!(attr.style, AttrStyle::Inner(_)) {
            let end = attr.span().byte_range().end;
            if end <= source.len().saturating_sub(bom_len) {
                relative = relative.max(end);
            }
        }
    }
    bom_len + relative
}
