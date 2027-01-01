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

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use syn::spanned::Spanned as _;
use syn::{AttrStyle, File};

use super::paths::ALLOWED_MOUNTS;

const INCLUDE_STR_SHADOW_FILE: &str = "__dto_guard_include_str_shadow.rs";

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

fn run_probe_rustc(
    root: &Path,
    context: &ProbeContext<'_>,
    mode: ProbeMode,
    mirror: &Path,
    out_dir: &Path,
    stub_out_dir: Option<&Path>,
) -> Result<std::process::Output, String> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let mut command = Command::new(rustc);
    if std::env::var_os("RUSTUP_TOOLCHAIN").is_none()
        && let Some(toolchain) = super::cargo_oracle::pinned_toolchain(root)
    {
        command.env("RUSTUP_TOOLCHAIN", toolchain);
    }
    command
        .current_dir(mirror)
        .args(probe_rustc_args(context, mode, out_dir))
        .env("CARGO_MANIFEST_DIR", mirror.join(context.crate_rel))
        .env("CARGO_PKG_NAME", context.package_name)
        .env("CARGO_PKG_VERSION", context.package_version)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    if let Some(stub_out_dir) = stub_out_dir {
        command.env("OUT_DIR", stub_out_dir);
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
    prepare_mirror(
        root,
        &mirror,
        context.source_rel,
        effective_source,
        mode.shadow_include,
        context.dependency_macro_exports,
    )?;
    materialize_overrides(root, &mirror, context.source_rel, invocation.overrides)?;
    relax_mounts(&mirror, context.crate_rel, invocation.overrides)?;
    let out_dir = invocation
        .scratch
        .join(format!("out-{}-{}", invocation.index, invocation.tag));
    fs::create_dir_all(&out_dir).map_err(|error| format!("cannot create probe output directory: {error}"))?;
    let mut stub_root = if mode.stub_out_dir {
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
    let stub_out_dir = stub_root.as_ref().map(|root| root.root().to_path_buf());
    let dep_file = out_dir.join("dto_path_guard_probe.d");
    let mut stub_round = 0usize;
    let output = loop {
        let output = run_probe_rustc(root, context, mode, &mirror, &out_dir, stub_out_dir.as_deref())?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !mode.stub_out_dir && stderr.contains("OUT_DIR") {
            return Err(out_dir_probe_message(context.source_rel));
        }
        if dep_file.is_file() {
            break output;
        }
        if !mode.stub_out_dir {
            let detail = concise_rustc_error(&stderr);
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
            return Err(stub_out_dir_probe_message(context.source_rel, &concise_rustc_error(&stderr)));
        }
        let mut created = false;
        for raw in missing_out_dir_paths(&stderr) {
            if let Some(relative) = stub_root.relative_from_diagnostic(raw)
                && stub_root.ensure_stub(&relative)?
            {
                created = true;
            }
        }
        if !created {
            return Err(stub_out_dir_probe_message(context.source_rel, &concise_rustc_error(&stderr)));
        }
        stub_round += 1;
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    let dep_info = match fs::read_to_string(&dep_file) {
        Ok(dep_info) => dep_info,
        Err(error) => {
            if mode.stub_out_dir {
                return Err(stub_out_dir_probe_message(context.source_rel, &concise_rustc_error(&stderr)));
            }
            let detail = concise_rustc_error(&stderr);
            return Err(format!("rustc did not emit dep-info for {}: {detail} ({error})", context.source_rel));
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

fn concise_rustc_error(stderr: &str) -> String {
    let mut lines = stderr
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(4)
        .collect::<Vec<_>>();
    if lines.is_empty() {
        return "rustc reported no diagnostic".to_string();
    }
    if lines.get(1).is_some_and(|line| line.starts_with('|')) {
        lines.remove(1);
    }
    lines.join("; ")
}

fn prepare_mirror(
    root: &Path,
    mirror: &Path,
    source_rel: &str,
    source: &str,
    shadow_include: bool,
    dependency_exports: &HashMap<String, Vec<String>>,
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
            let shadow_file = mirror_dir.join(INCLUDE_STR_SHADOW_FILE);
            fs::write(&shadow_file, "").map_err(|error| format!("cannot write include_str shadow for {source_rel}: {error}"))?;
            let shadow_path = shadow_file.to_string_lossy().into_owned();
            let injected =
                inject_include_shadows_with_path(source, source_rel, shadow_include, &shadow_path, dependency_exports)?;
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
    inject_include_shadows_with_path(source, source_rel, shadow_include, INCLUDE_STR_SHADOW_FILE, &HashMap::new())
}

fn inject_include_shadows_with_path(
    source: &str,
    source_rel: &str,
    shadow_include: bool,
    shadow_path: &str,
    dependency_exports: &HashMap<String, Vec<String>>,
) -> Result<String, String> {
    let (sanitized, prelude) = rewrite_extern_crates(source, dependency_exports);
    let source = sanitized.as_deref().unwrap_or(source);
    let file = super::rust_source::parse_masked_file(source)
        .map_err(|error| format!("{source_rel}: cannot parse Rust source: {error}"))?;
    let offset = leading_inner_attribute_end(&file, source);
    let mut shadows = if shadow_include {
        format!("{}{}", include_shadows(shadow_path), INCLUDE_MACRO_SHADOW)
    } else {
        include_shadows(shadow_path)
    };
    shadows.push_str(&prelude);
    Ok(format!("{}{}\n{}", &source[..offset], shadows, &source[offset..]))
}

fn normalize_crate_ident(name: &str) -> String {
    name.strip_prefix("r#").unwrap_or(name).replace('-', "_")
}

fn token_ident_name(token: Option<&proc_macro2::TokenTree>) -> Option<String> {
    match token {
        Some(proc_macro2::TokenTree::Ident(ident)) => {
            let raw = ident.to_string();
            Some(raw.strip_prefix("r#").unwrap_or(&raw).to_string())
        }
        _ => None,
    }
}

fn token_is_punct(token: Option<&proc_macro2::TokenTree>, ch: char) -> bool {
    matches!(token, Some(proc_macro2::TokenTree::Punct(punct)) if punct.as_char() == ch)
}

fn token_ident_is(token: Option<&proc_macro2::TokenTree>, expected: &str) -> bool {
    token_ident_name(token).as_deref() == Some(expected)
}

fn is_double_colon_tokens(tokens: &[proc_macro2::TokenTree], index: usize) -> bool {
    token_is_punct(tokens.get(index), ':') && token_is_punct(tokens.get(index + 1), ':')
}

fn macro_rules_definition_at(tokens: &[proc_macro2::TokenTree], index: usize) -> bool {
    token_ident_is(tokens.get(index), "macro_rules")
        && token_is_punct(tokens.get(index + 1), '!')
        && matches!(tokens.get(index + 2), Some(proc_macro2::TokenTree::Ident(_)))
        && matches!(tokens.get(index + 3), Some(proc_macro2::TokenTree::Group(_)))
}

fn extern_crate_at(tokens: &[proc_macro2::TokenTree], index: usize) -> bool {
    token_ident_is(tokens.get(index), "extern") && token_ident_is(tokens.get(index + 1), "crate")
}

fn extern_crate_is_builtin(tokens: &[proc_macro2::TokenTree], index: usize) -> bool {
    matches!(tokens.get(index + 2), Some(proc_macro2::TokenTree::Ident(ident))
        if matches!(ident.to_string().as_str(), "self" | "std" | "core" | "alloc" | "proc_macro"))
}

fn preceding_macro_use(tokens: &[proc_macro2::TokenTree], mut index: usize) -> bool {
    let mut macro_use = false;
    while index >= 2
        && matches!(tokens.get(index - 1), Some(proc_macro2::TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Bracket)
        && token_is_punct(tokens.get(index - 2), '#')
    {
        if let Some(proc_macro2::TokenTree::Group(group)) = tokens.get(index - 1) {
            let inner: Vec<proc_macro2::TokenTree> = group.stream().into_iter().collect();
            if inner.iter().any(|token| token_ident_is(Some(token), "macro_use")) {
                macro_use = true;
            }
        }
        index -= 2;
    }
    macro_use
}

fn collect_extern_shadow_scopes(
    tokens: &[proc_macro2::TokenTree],
    dependency_exports: &HashMap<String, Vec<String>>,
    aliases: &mut HashMap<String, Vec<String>>,
    plain_shadows: &mut BTreeMap<String, String>,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if macro_rules_definition_at(tokens, index) {
            index += 4;
            continue;
        }
        if extern_crate_at(tokens, index)
            && !extern_crate_is_builtin(tokens, index)
            && let Some(root) = token_ident_name(tokens.get(index + 2))
            && let Some(exports) = dependency_exports.get(&normalize_crate_ident(&root))
            && !exports.is_empty()
        {
            let alias = if token_ident_is(tokens.get(index + 3), "as") {
                token_ident_name(tokens.get(index + 4))
            } else {
                None
            };
            if preceding_macro_use(tokens, index) {
                for name in exports {
                    plain_shadows.entry(name.clone()).or_insert_with(|| name.clone());
                }
            }
            let alias_key = normalize_crate_ident(alias.as_deref().unwrap_or(&root));
            let entry = aliases.entry(alias_key).or_default();
            for name in exports {
                if !entry.contains(name) {
                    entry.push(name.clone());
                }
            }
        }
        if let Some(proc_macro2::TokenTree::Group(group)) = tokens.get(index) {
            let contents: Vec<proc_macro2::TokenTree> = group.stream().into_iter().collect();
            collect_extern_shadow_scopes(&contents, dependency_exports, aliases, plain_shadows);
        }
        index += 1;
    }
}

fn unique_shadow_macro(name: &str) -> String {
    format!("__dto_guard_extern_{name}")
}

fn shadow_macro_definition(name: &str, kind: &str) -> String {
    match kind {
        "include_str" => format!("#[allow(unused_macros)]\nmacro_rules! {name} {{ ($($t:tt)*) => {{ \"\" }}; }}\n"),
        "include_bytes" => format!("#[allow(unused_macros)]\nmacro_rules! {name} {{ ($($t:tt)*) => {{ b\"\" }}; }}\n"),
        _ => format!("#[allow(unused_macros)]\nmacro_rules! {name} {{ ($($t:tt)*) => {{}}; }}\n"),
    }
}

fn matching_qualified_alias_macro(
    tokens: &[proc_macro2::TokenTree],
    index: usize,
    aliases: &HashMap<String, Vec<String>>,
) -> Option<(usize, String, String)> {
    let mut cursor = index;
    if is_double_colon_tokens(tokens, cursor) {
        if index > 0
            && (matches!(tokens.get(index - 1), Some(proc_macro2::TokenTree::Ident(_)))
                || token_is_punct(tokens.get(index - 1), ':'))
        {
            return None;
        }
        cursor += 2;
    } else if index >= 2 && is_double_colon_tokens(tokens, index - 2) {
        return None;
    }
    let alias = token_ident_name(tokens.get(cursor))?;
    let exports = aliases.get(&normalize_crate_ident(&alias))?;
    if !is_double_colon_tokens(tokens, cursor + 1) {
        return None;
    }
    let name = token_ident_name(tokens.get(cursor + 3))?;
    if !exports.contains(&name) || !token_is_punct(tokens.get(cursor + 4), '!') {
        return None;
    }
    Some((cursor + 4, unique_shadow_macro(&name), name))
}

fn matching_alias_use(
    tokens: &[proc_macro2::TokenTree],
    index: usize,
    aliases: &HashMap<String, Vec<String>>,
) -> Option<(usize, String, String)> {
    let mut cursor = index + 1;
    if is_double_colon_tokens(tokens, cursor) {
        cursor += 2;
    }
    let alias = token_ident_name(tokens.get(cursor))?;
    let exports = aliases.get(&normalize_crate_ident(&alias))?;
    if !is_double_colon_tokens(tokens, cursor + 1) {
        return None;
    }
    let name = token_ident_name(tokens.get(cursor + 3))?;
    if !exports.contains(&name) {
        return None;
    }
    let mut cursor = cursor + 4;
    let imported = if token_ident_is(tokens.get(cursor), "as") {
        let alias = token_ident_name(tokens.get(cursor + 1))?;
        cursor += 2;
        alias
    } else {
        name.clone()
    };
    if !token_is_punct(tokens.get(cursor), ';') {
        return None;
    }
    Some((cursor + 1, imported, name))
}

fn strip_extern_attribute_prefix(output: &mut Vec<proc_macro2::TokenTree>) {
    while let Some(last) = output.last() {
        match last {
            proc_macro2::TokenTree::Group(group) if group.delimiter() == proc_macro2::Delimiter::Bracket => {
                if output.len() >= 2
                    && matches!(&output[output.len() - 2], proc_macro2::TokenTree::Punct(punct) if punct.as_char() == '#')
                {
                    output.truncate(output.len() - 2);
                    continue;
                }
                break;
            }
            proc_macro2::TokenTree::Ident(ident) if ident == "pub" => {
                output.pop();
                if matches!(output.last(), Some(proc_macro2::TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Parenthesis)
                {
                    output.pop();
                }
                continue;
            }
            _ => break,
        }
    }
}

fn rewrite_extern_tokens(
    tokens: &[proc_macro2::TokenTree],
    aliases: &HashMap<String, Vec<String>>,
    plain_shadows: &mut BTreeMap<String, String>,
    output: &mut Vec<proc_macro2::TokenTree>,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if macro_rules_definition_at(tokens, index) {
            output.extend(tokens[index..index + 4].iter().cloned());
            index += 4;
            continue;
        }
        if extern_crate_at(tokens, index) && !extern_crate_is_builtin(tokens, index) {
            strip_extern_attribute_prefix(output);
            index += 2;
            while index < tokens.len() && !token_is_punct(tokens.get(index), ';') {
                index += 1;
            }
            if index < tokens.len() {
                index += 1;
            }
            continue;
        }
        if token_ident_is(tokens.get(index), "use")
            && let Some((next_index, imported, kind)) = matching_alias_use(tokens, index, aliases)
        {
            strip_extern_attribute_prefix(output);
            plain_shadows.entry(imported).or_insert(kind);
            index = next_index;
            continue;
        }
        if let Some((next_index, unique, kind)) = matching_qualified_alias_macro(tokens, index, aliases) {
            let span = tokens[index].span();
            plain_shadows.entry(unique.clone()).or_insert(kind);
            output.push(proc_macro2::TokenTree::Ident(proc_macro2::Ident::new(&unique, span)));
            index = next_index;
            continue;
        }
        match &tokens[index] {
            proc_macro2::TokenTree::Group(group) => {
                let mut inner = Vec::new();
                let contents: Vec<proc_macro2::TokenTree> = group.stream().into_iter().collect();
                rewrite_extern_tokens(&contents, aliases, plain_shadows, &mut inner);
                output.push(proc_macro2::TokenTree::Group(proc_macro2::Group::new(
                    group.delimiter(),
                    proc_macro2::TokenStream::from_iter(inner),
                )));
            }
            token => output.push(token.clone()),
        }
        index += 1;
    }
}

fn rewrite_extern_crates(source: &str, dependency_exports: &HashMap<String, Vec<String>>) -> (Option<String>, String) {
    if !source.contains("extern") || !source.contains("crate") {
        return (None, String::new());
    }
    let Some(tokens) = super::rust_source::tokenize(source).ok() else {
        return (None, String::new());
    };
    let mut aliases: HashMap<String, Vec<String>> = HashMap::new();
    let mut plain_shadows: BTreeMap<String, String> = BTreeMap::new();
    collect_extern_shadow_scopes(&tokens, dependency_exports, &mut aliases, &mut plain_shadows);
    let mut output = Vec::new();
    rewrite_extern_tokens(&tokens, &aliases, &mut plain_shadows, &mut output);
    let mut prelude = String::new();
    for (name, kind) in &plain_shadows {
        prelude.push_str(&shadow_macro_definition(name, kind));
    }
    (Some(proc_macro2::TokenStream::from_iter(output).to_string()), prelude)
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
