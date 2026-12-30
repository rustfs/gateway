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

//! Compiler-observed enforcement of ADR-0005's DTO package boundary.
//!
//! Responsible for: invoking rustc dep-info probes for every workspace target and unreachable
//! tracked source, rejecting dependencies that resolve outside their crate or allowed generated
//! mounts, auditing tracked symlinks under `crates/`, and checking `cargo package --list` includes
//! the tracked generated dto tree. NOT responsible for: macro expansion semantics (rustc owns
//! them), package compilation, or dependency resolution. Upstream: `cargo metadata`, rustc
//! dep-info, git, and `cargo package --list`. Downstream: `scripts/check_generated_dto_packaged.sh`.

mod paths;
mod probe;
#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use serde_json::Value;

use paths::{
    allowed_mount_target, crate_dir_for, dependency_allowed, direct_generated_non_dto, is_excluded_source, is_under,
    normalize_components, normalize_dependency_path, path_to_slash, symlink_target_inside_crate,
};
use probe::{ProbeContext, ProbeMode, probe};

pub(crate) fn command(args: &[String]) -> ExitCode {
    let [root] = args else {
        eprintln!("usage: cargo xtask check-dto-packaged-paths <repository-root>");
        return ExitCode::from(2);
    };
    match run(Path::new(root)) {
        Ok(issues) if issues.is_empty() => ExitCode::SUCCESS,
        Ok(issues) => {
            for issue in issues {
                eprintln!("{issue}");
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("check-dto-packaged-paths: {error}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Clone)]
struct PackageInfo {
    crate_rel: String,
    name: String,
    version: String,
    edition: String,
    features: Vec<String>,
    targets: Vec<TargetInfo>,
}

#[derive(Clone)]
struct TargetInfo {
    src_rel: String,
    crate_type: String,
}

struct Audit {
    root: PathBuf,
    root_canon: PathBuf,
    issues: Vec<String>,
    seen: HashSet<String>,
    loaded: HashSet<String>,
}

impl Audit {
    fn issue(&mut self, message: String) {
        if self.seen.insert(message.clone()) {
            self.issues.push(message);
        }
    }
}

fn run(root: &Path) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    let packages = load_packages(&root)?;
    let (tracked_sources, tracked_symlinks) = tracked_files(&root)?;
    let mut guard = Audit {
        root: root.clone(),
        root_canon: root,
        issues: Vec::new(),
        seen: HashSet::new(),
        loaded: HashSet::new(),
    };
    for symlink in &tracked_symlinks {
        audit_tracked_symlink(&mut guard, symlink);
    }
    let scratch = Scratch::new()?;
    let mut index = 0usize;
    for package in &packages {
        let needs_normal = crate_needs_normal_pass(&guard.root, &tracked_sources, &package.crate_rel);
        for target in &package.targets {
            let source_path = guard.root.join(&target.src_rel);
            let source = match fs::read_to_string(&source_path) {
                Ok(source) => source,
                Err(error) => {
                    guard.issue(format!("{}: cannot read target source: {error}", target.src_rel));
                    continue;
                }
            };
            guard.loaded.insert(target.src_rel.clone());
            run_probe_pass(&mut guard, &scratch.path, &mut index, package, target, &source, true, "test");
            if needs_normal {
                run_probe_pass(&mut guard, &scratch.path, &mut index, package, target, &source, false, "normal");
            }
        }
    }
    let unloaded: Vec<String> = tracked_sources
        .iter()
        .filter(|source| !guard.loaded.contains(*source))
        .cloned()
        .collect();
    for relative in unloaded {
        let source_path = guard.root.join(&relative);
        let source = match fs::read_to_string(&source_path) {
            Ok(source) => source,
            Err(error) => {
                guard.issue(format!("{relative}: cannot read tracked source: {error}"));
                continue;
            }
        };
        let crate_rel = crate_dir_for(&relative).unwrap_or_else(|| relative.clone());
        let package = packages
            .iter()
            .find(|package| package.crate_rel == crate_rel)
            .cloned()
            .unwrap_or_else(|| PackageInfo {
                crate_rel,
                name: "unreachable".to_string(),
                version: "0.0.0".to_string(),
                edition: "2024".to_string(),
                features: Vec::new(),
                targets: Vec::new(),
            });
        let target = TargetInfo {
            src_rel: relative.clone(),
            crate_type: "lib".to_string(),
        };
        guard.loaded.insert(relative);
        run_probe_pass(&mut guard, &scratch.path, &mut index, &package, &target, &source, true, "test");
        run_probe_pass(&mut guard, &scratch.path, &mut index, &package, &target, &source, false, "normal");
    }
    audit_package_list(&mut guard, &packages);
    Ok(guard.issues)
}

#[allow(clippy::too_many_arguments)]
fn run_probe_pass(
    guard: &mut Audit,
    scratch: &Path,
    index: &mut usize,
    package: &PackageInfo,
    target: &TargetInfo,
    source: &str,
    test_cfg: bool,
    tag: &str,
) {
    let current = *index;
    *index += 1;
    let context = ProbeContext {
        source_rel: &target.src_rel,
        crate_rel: &package.crate_rel,
        edition: &package.edition,
        crate_type: &target.crate_type,
        features: &package.features,
        package_name: &package.name,
        package_version: &package.version,
    };
    let outcome = match probe(
        &guard.root,
        scratch,
        current,
        tag,
        &context,
        source,
        ProbeMode {
            test_cfg,
            shadow_include: false,
        },
    ) {
        Ok(outcome) => outcome,
        Err(detail) => {
            guard.issue(format!("{}: {detail}", target.src_rel));
            return;
        }
    };
    let tentative = audit_probe_dependencies(guard, &outcome.mirror, &context, &outcome.dependencies);
    if tentative.is_empty() {
        return;
    }
    let shadow_index = *index;
    *index += 1;
    match probe(
        &guard.root,
        scratch,
        shadow_index,
        &format!("{tag}-no-include"),
        &context,
        source,
        ProbeMode {
            test_cfg,
            shadow_include: true,
        },
    ) {
        Ok(shadowed) => {
            let remaining: BTreeSet<String> = shadowed
                .dependencies
                .iter()
                .filter_map(|dependency| normalize_dependency_path(dependency, &shadowed.mirror, &guard.root_canon).ok())
                .collect();
            for dependency in tentative {
                if remaining.contains(&dependency) {
                    guard.issue(format!(
                        "{}: loads {dependency} as a path or module dependency, outside crate directory {} and the allowed generated mounts",
                        context.source_rel, context.crate_rel
                    ));
                }
            }
        }
        Err(detail) => guard.issue(format!(
            "{}: cannot classify generated include dependencies: {detail}",
            context.source_rel
        )),
    }
}

fn audit_probe_dependencies(
    guard: &mut Audit,
    mirror: &Path,
    context: &ProbeContext<'_>,
    dependencies: &[String],
) -> BTreeSet<String> {
    let mut tentative = BTreeSet::new();
    for dependency in dependencies {
        audit_dependency(guard, mirror, context, dependency, &mut tentative);
    }
    tentative
}

fn audit_dependency(guard: &mut Audit, mirror: &Path, context: &ProbeContext<'_>, raw: &str, tentative: &mut BTreeSet<String>) {
    let lexical = match normalize_dependency_path(raw, mirror, &guard.root_canon) {
        Ok(lexical) => lexical,
        Err(detail) => {
            guard.issue(format!("{}: {detail}", context.source_rel));
            return;
        }
    };
    if lexical == context.source_rel {
        guard.loaded.insert(lexical);
        return;
    }
    let raw_path = Path::new(raw);
    let filesystem_path = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        mirror.join(raw_path)
    };
    let actual = match fs::canonicalize(&filesystem_path) {
        Ok(actual) => actual,
        Err(error) => {
            guard.issue(format!(
                "{}: loads {lexical}, which cannot be resolved through symlinks: {error}",
                context.source_rel
            ));
            return;
        }
    };
    let actual_rel = match actual.strip_prefix(&guard.root_canon).ok().and_then(path_to_slash) {
        Some(actual_rel) => actual_rel,
        None => {
            guard.issue(format!(
                "{}: loads {lexical}, which resolves outside the repository to {}",
                context.source_rel,
                actual.display()
            ));
            return;
        }
    };
    if dependency_allowed(context.crate_rel, &lexical, &actual_rel) {
        guard.loaded.insert(actual_rel);
    } else if direct_generated_non_dto(&lexical, &actual_rel) {
        tentative.insert(lexical);
    } else {
        guard.issue(format!(
            "{}: loads {lexical}, which resolves to {actual_rel}, outside crate directory {} and the allowed generated mounts",
            context.source_rel, context.crate_rel
        ));
    }
}

fn audit_tracked_symlink(guard: &mut Audit, relative: &str) {
    if relative.ends_with(".rs") {
        guard.issue(format!(
            "{relative}: tracked Rust source is a symlink; symlinked sources can escape the package boundary"
        ));
        return;
    }
    let link = match fs::read_link(guard.root.join(relative)) {
        Ok(link) => link,
        Err(error) => {
            guard.issue(format!("{relative}: cannot read tracked symlink: {error}"));
            return;
        }
    };
    let Some(link_str) = link.to_str() else {
        guard.issue(format!("{relative}: tracked symlink has a non-UTF-8 target"));
        return;
    };
    if link.is_absolute() {
        guard.issue(format!("{relative}: tracked symlink -> {link_str} is an absolute target"));
        return;
    }
    if link_str.contains('\\') {
        guard.issue(format!("{relative}: tracked symlink -> {link_str} has a backslash target"));
        return;
    }
    if let Some(expected) = allowed_mount_target(relative) {
        let parent = relative.rsplit_once('/').map_or("", |(parent, _)| parent);
        let resolved = normalize_components(Path::new(&format!("{parent}/{link_str}")));
        if resolved.as_deref() != Some(expected) {
            guard.issue(format!(
                "{relative}: tracked symlink -> {link_str} resolves to {}, expected {expected}",
                resolved.as_deref().unwrap_or(link_str)
            ));
        }
        return;
    }
    let crate_rel = crate_dir_for(relative);
    match fs::canonicalize(guard.root.join(relative)) {
        Ok(actual) => {
            let actual_rel = actual.strip_prefix(&guard.root_canon).ok().and_then(path_to_slash);
            if let (Some(crate_rel), Some(actual_rel)) = (&crate_rel, &actual_rel)
                && is_under(actual_rel, crate_rel)
            {
                return;
            }
            guard.issue(format!(
                "{relative}: tracked symlink points to {}, outside crate directory {} and the allowed generated mounts",
                actual_rel.unwrap_or_else(|| actual.display().to_string()),
                crate_rel.unwrap_or_else(|| "the repository".to_string())
            ));
        }
        Err(_) => {
            if let Some(crate_rel) = &crate_rel
                && symlink_target_inside_crate(relative, link_str, crate_rel)
            {
                return;
            }
            guard.issue(format!(
                "{relative}: tracked symlink -> {link_str} escapes crate directory {}",
                crate_rel.unwrap_or_else(|| "the repository".to_string())
            ));
        }
    }
}

fn crate_needs_normal_pass(root: &Path, tracked_sources: &[String], crate_rel: &str) -> bool {
    let prefix = format!("{crate_rel}/");
    tracked_sources
        .iter()
        .filter(|relative| relative.starts_with(&prefix))
        .any(|relative| {
            let Ok(source) = fs::read_to_string(root.join(relative)) else {
                return false;
            };
            contains_cfg_not_test(&source)
        })
}

fn contains_cfg_not_test(source: &str) -> bool {
    if !source.contains("not") || !source.contains("test") {
        return false;
    }
    let Ok(stream) = source.parse::<TokenStream>() else {
        return true;
    };
    stream_contains_not_test(stream)
}

fn stream_contains_not_test(stream: TokenStream) -> bool {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && let Some(TokenTree::Group(group)) = tokens.get(index + 1)
            && group.delimiter() == Delimiter::Parenthesis
        {
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            if ident == "cfg" && predicate_contains_not_test(&arguments) {
                return true;
            }
            if ident == "cfg_attr" && cfg_attr_uses_not_test(&arguments) {
                return true;
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && stream_contains_not_test(group.stream())
        {
            return true;
        }
        index += 1;
    }
    false
}

fn predicate_contains_not_test(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident == "not"
            && let Some(TokenTree::Group(group)) = tokens.get(index + 1)
            && group.delimiter() == Delimiter::Parenthesis
            && matches!(
                group.stream().into_iter().collect::<Vec<_>>().as_slice(),
                [TokenTree::Ident(ident)] if ident == "test"
            )
        {
            return true;
        }
        if let TokenTree::Group(group) = &tokens[index]
            && predicate_contains_not_test(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

fn cfg_attr_uses_not_test(arguments: &[TokenTree]) -> bool {
    let mut parts: Vec<Vec<TokenTree>> = Vec::new();
    let mut current = Vec::new();
    for token in arguments {
        if matches!(token, TokenTree::Punct(punct) if punct.as_char() == ',') {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(token.clone());
        }
    }
    parts.push(current);
    if parts.is_empty() || !predicate_contains_not_test(&parts[0]) {
        return false;
    }
    parts.iter().skip(1).any(|part| {
        !matches!(
            part.first(),
            Some(TokenTree::Ident(ident))
                if matches!(ident.to_string().as_str(), "allow" | "deny" | "warn" | "forbid" | "expect")
        )
    })
}

fn load_packages(root: &Path) -> Result<Vec<PackageInfo>, String> {
    let output = Command::new("cargo")
        .current_dir(root)
        .args(["metadata", "--no-deps", "--format-version", "1", "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .output()
        .map_err(|error| format!("cannot run cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!("cargo metadata failed: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    let value: Value = serde_json::from_slice(&output.stdout).map_err(|error| format!("cannot parse cargo metadata: {error}"))?;
    let Some(packages) = value.get("packages").and_then(Value::as_array) else {
        return Err("cargo metadata reported no packages".to_string());
    };
    let mut result = Vec::new();
    for package in packages {
        let Some(manifest) = package.get("manifest_path").and_then(Value::as_str) else {
            continue;
        };
        let manifest_path = Path::new(manifest);
        let relative = manifest_path
            .strip_prefix(root)
            .ok()
            .and_then(path_to_slash)
            .unwrap_or_default();
        if !relative.starts_with("crates/") {
            continue;
        }
        let Some((crate_rel, _)) = relative.rsplit_once('/') else {
            continue;
        };
        if crate_rel.split('/').count() != 2 || !crate_rel.starts_with("crates/") {
            continue;
        }
        let name = package.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        let version = package.get("version").and_then(Value::as_str).unwrap_or("0.0.0").to_string();
        let edition = package.get("edition").and_then(Value::as_str).unwrap_or("2024").to_string();
        let mut features: Vec<String> = package
            .get("features")
            .and_then(Value::as_object)
            .map(|features| features.keys().cloned().collect())
            .unwrap_or_default();
        features.sort();
        let mut targets = Vec::new();
        if let Some(target_values) = package.get("targets").and_then(Value::as_array) {
            for target in target_values {
                let kinds: Vec<&str> = target
                    .get("kind")
                    .and_then(Value::as_array)
                    .map(|kinds| kinds.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                if kinds.iter().any(|kind| matches!(*kind, "example" | "test" | "bench")) {
                    continue;
                }
                let Some(src_path) = target.get("src_path").and_then(Value::as_str) else {
                    continue;
                };
                let src_rel = Path::new(src_path)
                    .strip_prefix(root)
                    .ok()
                    .and_then(path_to_slash)
                    .unwrap_or_default();
                if !src_rel.starts_with(&format!("{crate_rel}/")) {
                    continue;
                }
                let crate_type = if kinds.contains(&"proc-macro") {
                    "proc-macro"
                } else if kinds.iter().any(|kind| matches!(*kind, "bin" | "custom-build")) {
                    "bin"
                } else {
                    "lib"
                };
                targets.push(TargetInfo {
                    src_rel,
                    crate_type: crate_type.to_string(),
                });
            }
        }
        result.push(PackageInfo {
            crate_rel: crate_rel.to_string(),
            name,
            version,
            edition,
            features,
            targets,
        });
    }
    Ok(result)
}

fn tracked_files(root: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let sources_output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "core.quotepath=false", "ls-files", "-z", "--", "crates"])
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !sources_output.status.success() {
        return Err(format!("git source enumeration failed: {}", sources_output.status));
    }
    let mut sources = Vec::new();
    for raw in sources_output.stdout.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let relative = std::str::from_utf8(raw)
            .map_err(|_| "tracked source path is not UTF-8".to_string())?
            .to_string();
        if relative.ends_with(".rs") && !is_excluded_source(&relative) {
            sources.push(relative);
        }
    }
    sources.sort();
    sources.dedup();

    let symlink_output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "core.quotepath=false", "ls-files", "--stage", "-z", "--", "crates"])
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !symlink_output.status.success() {
        return Err(format!("git symlink enumeration failed: {}", symlink_output.status));
    }
    let mut symlinks = Vec::new();
    for raw in symlink_output.stdout.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let entry = std::str::from_utf8(raw).map_err(|_| "tracked source path is not UTF-8".to_string())?;
        let Some((metadata, path)) = entry.split_once('\t') else {
            return Err(format!("unexpected git ls-files entry: {entry}"));
        };
        if metadata.split(' ').next() == Some("120000") {
            symlinks.push(path.to_string());
        }
    }
    symlinks.sort();
    symlinks.dedup();
    Ok((sources, symlinks))
}

fn audit_package_list(guard: &mut Audit, packages: &[PackageInfo]) {
    if !packages.iter().any(|package| package.name == "rustfs-gateway-types") {
        guard.issue("workspace package rustfs-gateway-types is missing; ADR-0005 requires its generated dto mount".to_string());
        return;
    }
    let output = match Command::new("cargo")
        .current_dir(&guard.root)
        .args([
            "package",
            "-p",
            "rustfs-gateway-types",
            "--list",
            "--allow-dirty",
            "--offline",
        ])
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            guard.issue(format!("cannot run cargo package --list: {error}"));
            return;
        }
    };
    if !output.status.success() {
        guard.issue(format!(
            "cargo package --list failed for rustfs-gateway-types: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
        return;
    }
    let listed: BTreeSet<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.starts_with("generated/"))
        .map(str::to_string)
        .collect();
    let tracked = match git_tracked_generated_dto(&guard.root) {
        Ok(tracked) => tracked,
        Err(detail) => {
            guard.issue(detail);
            return;
        }
    };
    let expected: BTreeSet<String> = tracked
        .into_iter()
        .map(|relative| format!("generated/{}", relative.trim_start_matches("generated/dto/")))
        .collect();
    for missing in expected.difference(&listed) {
        guard.issue(format!(
            "cargo package -p rustfs-gateway-types omits {missing}; the generated dto mount must package every tracked dto file"
        ));
    }
    for extra in listed.difference(&expected) {
        guard.issue(format!(
            "cargo package -p rustfs-gateway-types includes {extra}, which is not a tracked generated/dto file"
        ));
    }
}

fn git_tracked_generated_dto(root: &Path) -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "core.quotepath=false", "ls-files", "-z", "--", "generated/dto"])
        .output()
        .map_err(|error| format!("cannot run git for generated/dto: {error}"))?;
    if !output.status.success() {
        return Err(format!("git generated/dto enumeration failed: {}", output.status));
    }
    let mut files = Vec::new();
    for raw in output.stdout.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let path = std::str::from_utf8(raw)
            .map_err(|_| "tracked generated path is not UTF-8".to_string())?
            .to_string();
        files.push(path);
    }
    files.sort();
    files.dedup();
    Ok(files)
}

struct Scratch {
    path: PathBuf,
}

impl Scratch {
    fn new() -> Result<Self, String> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let path = std::env::temp_dir().join(format!("rustfs-dto-path-guard-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&path).map_err(|error| format!("cannot create guard scratch directory: {error}"))?;
        Ok(Self { path })
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
