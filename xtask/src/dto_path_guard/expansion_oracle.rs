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

//! Real macro-expansion oracle for the DTO package boundary guard.
//!
//! Responsible for: invoking Cargo's pinned compiler with `-Zunpretty=expanded` behind
//! `RUSTC_BOOTSTRAP=1`, collecting expanded token streams and emitted dep-info, and flagging
//! expanded path/include constructs or loaded files outside the package boundary. NOT responsible
//! for: replacing the default PR gate, compiling release artifacts, or checking unbuilt sources.
//! Upstream: Cargo/rustc expanded output. Downstream: `check-dto-expansion-oracle` (manual,
//! differential oracle for proc-macro and include closure verification).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use proc_macro2::{Delimiter, TokenTree};
use serde_json::Value;

use super::package_scan::{PackageInfo, TargetInfo, load_packages};
use super::paths::{dependency_allowed, normalize_components, path_to_slash};
use super::probe::parse_dep_info;
use super::token_util::{macro_rules_name_at, parent_dir};

pub(super) fn command(args: &[String]) -> ExitCode {
    let mut all_features = false;
    let mut require_fresh = false;
    let mut positional = Vec::new();
    for arg in args {
        if arg == "--all-features" {
            all_features = true;
        } else if arg == "--fresh" {
            require_fresh = true;
        } else if arg.starts_with('-') {
            eprintln!("check-dto-expansion-oracle: unknown option {arg}");
            return ExitCode::from(2);
        } else {
            positional.push(arg.clone());
        }
    }
    let (root, target_dir) = match positional.as_slice() {
        [root] => (PathBuf::from(root), None),
        [root, target] => (PathBuf::from(root), Some(PathBuf::from(target))),
        _ => {
            eprintln!(
                "usage: cargo xtask check-dto-expansion-oracle [--all-features] [--fresh] <repository-root> [<target-dir>]"
            );
            return ExitCode::from(2);
        }
    };
    super::finish(
        "check-dto-expansion-oracle",
        run(&root, target_dir.as_deref(), all_features, require_fresh),
    )
}

struct ExpansionScratch {
    path: PathBuf,
}

impl ExpansionScratch {
    fn new() -> Result<Self, String> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rustfs-dto-expansion-oracle-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&path).map_err(|error| format!("cannot create expansion scratch: {error}"))?;
        Ok(Self { path })
    }
}

impl Drop for ExpansionScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn target_args(package: &PackageInfo, target: &TargetInfo, all_features: bool) -> Vec<String> {
    if target.kinds.iter().any(|kind| kind == "custom-build") || target.src_rel.ends_with("/build.rs") {
        return Vec::new();
    }
    let mut args = vec![
        "rustc".to_string(),
        "--offline".to_string(),
        "-p".to_string(),
        package.name.clone(),
    ];
    if all_features {
        args.push("--all-features".to_string());
    } else if !target.required_features.is_empty() {
        args.push("--features".to_string());
        args.push(target.required_features.join(","));
    }
    let has_kind = |kind: &str| target.kinds.iter().any(|candidate| candidate == kind);
    if target.example_target || has_kind("example") {
        args.push("--example".to_string());
        args.push(target.name.clone());
    } else if has_kind("bench") || (target.kinds.is_empty() && target.test_target && target.src_rel.contains("/benches/")) {
        args.push("--bench".to_string());
        args.push(target.name.clone());
    } else if has_kind("test") || (target.kinds.is_empty() && target.test_target) {
        args.push("--test".to_string());
        args.push(target.name.clone());
    } else if has_kind("bin") || (!has_kind("lib") && target.required_features.is_empty() && target.crate_type == "bin") {
        args.push("--bin".to_string());
        args.push(target.name.clone());
    } else if (has_kind("lib") || has_kind("proc-macro") || target.crate_type == "lib" || target.crate_type == "proc-macro")
        && !has_kind("custom-build")
        && !target.src_rel.ends_with("/build.rs")
    {
        args.push("--lib".to_string());
    } else {
        return Vec::new();
    }
    args.push("--message-format=json-render-diagnostics".to_string());
    args.push("--".to_string());
    args.push("-Zunpretty=expanded".to_string());
    args
}

fn cargo_base(root: &Path, target_dir: &Path) -> Command {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    super::cargo_env::sanitize_cargo_env(&mut command);
    super::cargo_env::pin_rust_toolchain(&mut command, root);
    command.current_dir(root).env("CARGO_TARGET_DIR", target_dir);
    command.env("CARGO_NET_OFFLINE", "true");
    command.env("RUSTC_BOOTSTRAP", "1");
    command
}

fn display_issue_path(root: &Path, raw: &str) -> Option<String> {
    let root_canon = fs::canonicalize(root).ok()?;
    let path = Path::new(raw);
    let relative = if path.is_absolute() {
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        canonical
            .strip_prefix(&root_canon)
            .ok()
            .and_then(path_to_slash)
            .or_else(|| path_to_slash(&canonical))?
    } else {
        let joined = root.join(path);
        let canonical = fs::canonicalize(&joined).unwrap_or(joined);
        canonical
            .strip_prefix(&root_canon)
            .ok()
            .and_then(path_to_slash)
            .or_else(|| normalize_components(path).and_then(|normalized| path_to_slash(Path::new(&normalized))))?
    };
    Some(relative)
}

fn rust_like_file(root: &Path, relative: &str) -> bool {
    if relative.ends_with(".rs") {
        return true;
    }
    let path = if Path::new(relative).is_absolute() {
        PathBuf::from(relative)
    } else {
        root.join(relative)
    };
    match fs::read_to_string(path) {
        Ok(content) => super::rust_source::is_rust_source(&content),
        Err(_) => true,
    }
}

fn dependency_boundary_issue(root: &Path, crate_rel: &str, dependency_crates: &HashSet<String>, raw: &str) -> Option<String> {
    let relative = display_issue_path(root, raw)?;
    if dependency_allowed(crate_rel, &relative, &relative, true)
        || relative.starts_with("generated/")
        || dependency_crates
            .iter()
            .any(|dependency| relative == *dependency || relative.starts_with(&format!("{dependency}/")))
    {
        return None;
    }
    if !rust_like_file(root, &relative) {
        return None;
    }
    Some(relative)
}

fn dependency_crates(packages: &[PackageInfo], current: &PackageInfo) -> HashSet<String> {
    let by_name: HashMap<&str, &PackageInfo> = packages.iter().map(|package| (package.name.as_str(), package)).collect();
    let mut allowed = HashSet::new();
    let mut stack: Vec<&PackageInfo> = vec![current];
    while let Some(package) = stack.pop() {
        for (_, dependency) in &package.dependency_roots {
            if let Some(next) = by_name.get(dependency.as_str())
                && allowed.insert(next.crate_rel.clone())
            {
                stack.push(next);
            }
        }
    }
    allowed
}

fn dependency_snapshot(target_dir: &Path) -> Result<HashMap<PathBuf, (u64, std::time::SystemTime)>, String> {
    let mut snapshot = HashMap::new();
    for path in collect_dep_files(target_dir)? {
        let metadata = fs::metadata(&path).map_err(|error| format!("cannot inspect dep-info {}: {error}", path.display()))?;
        let modified = metadata.modified().unwrap_or(std::time::UNIX_EPOCH);
        snapshot.insert(path, (metadata.len(), modified));
    }
    Ok(snapshot)
}

fn target_dep_file_name_matches(dep_file: &Path, target_name: &str) -> bool {
    let expected = target_name.replace('-', "_");
    let Some(stem) = dep_file.file_stem().and_then(|stem| stem.to_str()) else {
        return false;
    };
    stem == expected || stem.starts_with(&format!("{expected}-"))
}

fn path_literal(tokens: &[TokenTree]) -> Option<String> {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Punct(punct) = &tokens[index]
            && punct.as_char() == '='
            && let Some(TokenTree::Literal(literal)) = tokens.get(index + 1)
        {
            let stream = proc_macro2::TokenStream::from(TokenTree::Literal(literal.clone()));
            if let Ok(value) = syn::parse2::<syn::LitStr>(stream) {
                return Some(value.value());
            }
        }
        index += 1;
    }
    None
}

fn nested_path_key_literals(tokens: &[TokenTree], out: &mut Vec<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && super::cfg_scan::ident_name(ident) == "path"
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
            && let Some(TokenTree::Literal(literal)) = tokens.get(index + 2)
        {
            let stream = proc_macro2::TokenStream::from(TokenTree::Literal(literal.clone()));
            if let Ok(value) = syn::parse2::<syn::LitStr>(stream) {
                out.push(value.value());
            }
            index += 3;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            nested_path_key_literals(&group.stream().into_iter().collect::<Vec<_>>(), out);
        }
        index += 1;
    }
}

fn attribute_path_literals(inner: &[TokenTree]) -> Vec<String> {
    let first = inner.first().and_then(|token| match token {
        TokenTree::Ident(ident) => Some(super::cfg_scan::ident_name(ident)),
        _ => None,
    });
    match first.as_deref() {
        Some("path") => path_literal(inner).into_iter().collect(),
        Some("cfg_attr") => {
            let mut literals = Vec::new();
            nested_path_key_literals(inner, &mut literals);
            literals
        }
        _ => Vec::new(),
    }
}

fn literal_target_path(root: &Path, crate_rel: &str, source_dir: &str, literal: &str) -> PathBuf {
    if Path::new(literal).is_absolute() {
        return PathBuf::from(literal);
    }
    let base = if source_dir.is_empty() {
        crate_rel.to_string()
    } else {
        format!("{crate_rel}/{source_dir}")
    };
    let joined = format!("{base}/{literal}");
    let normalized = normalize_components(Path::new(&joined)).unwrap_or(joined);
    root.join(normalized)
}

fn literal_target_is_rust_like(root: &Path, crate_rel: &str, source_dir: &str, literal: &str) -> bool {
    let path = literal_target_path(root, crate_rel, source_dir, literal);
    if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
        return true;
    }
    match fs::read_to_string(&path) {
        Ok(content) => super::rust_source::is_rust_source(&content),
        Err(_) => true,
    }
}

fn escapes_crate(root: &Path, crate_rel: &str, source_dir: &str, literal: &str) -> bool {
    let root_canon = fs::canonicalize(root).ok();
    if Path::new(literal).is_absolute() {
        let path = Path::new(literal);
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let relative = canonical
            .strip_prefix(root_canon.as_deref().unwrap_or(Path::new("/")))
            .ok()
            .and_then(path_to_slash);
        return relative.is_none_or(|relative| !dependency_allowed(crate_rel, &relative, &relative, true));
    }
    let base = if source_dir.is_empty() {
        crate_rel.to_string()
    } else {
        format!("{crate_rel}/{source_dir}")
    };
    let joined = format!("{base}/{literal}");
    let normalized = normalize_components(Path::new(&joined)).unwrap_or(joined);
    !dependency_allowed(crate_rel, &normalized, &normalized, true) && !normalized.starts_with("generated/")
}

fn scan_include_args(
    arguments: &[TokenTree],
    macro_name: &str,
    root: &Path,
    crate_rel: &str,
    source_dir: &str,
    source_rel: &str,
    issues: &mut BTreeSet<String>,
) {
    let first: Vec<TokenTree> = arguments
        .iter()
        .take_while(|token| !matches!(token, TokenTree::Punct(punct) if punct.as_char() == ','))
        .cloned()
        .collect();
    if let Some(TokenTree::Literal(literal)) = first.first() {
        let stream = proc_macro2::TokenStream::from(TokenTree::Literal(literal.clone()));
        if let Ok(value) = syn::parse2::<syn::LitStr>(stream) {
            let literal = value.value();
            if escapes_crate(root, crate_rel, source_dir, &literal)
                && (macro_name == "include" || literal_target_is_rust_like(root, crate_rel, source_dir, &literal))
            {
                issues.insert(format!(
                    "{source_rel}: expanded token stream contains an include macro escaping crate {crate_rel}: {literal}"
                ));
            }
        }
    }
}

fn scan_tokens(
    tokens: &[TokenTree],
    root: &Path,
    crate_rel: &str,
    source_dir: &str,
    source_rel: &str,
    issues: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth > 64 {
        issues.insert(format!("{source_rel}: expanded token stream nesting exceeds limit"));
        return;
    }
    let mut index = 0usize;
    while index < tokens.len() {
        if macro_rules_name_at(tokens, index).is_some() {
            index += 4;
            continue;
        }
        if let TokenTree::Punct(punct) = &tokens[index]
            && punct.as_char() == '#'
        {
            let mut next = index + 1;
            if matches!(tokens.get(next), Some(TokenTree::Punct(punct)) if punct.as_char() == '!') {
                next += 1;
            }
            if let Some(TokenTree::Group(group)) = tokens.get(next)
                && group.delimiter() == Delimiter::Bracket
            {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                for literal in attribute_path_literals(&inner) {
                    if escapes_crate(root, crate_rel, source_dir, &literal) {
                        issues.insert(format!(
                            "{source_rel}: expanded token stream contains a path attribute escaping crate {crate_rel}: {literal}"
                        ));
                    }
                }
                scan_tokens(&inner, root, crate_rel, source_dir, source_rel, issues, depth + 1);
                index = next + 1;
                continue;
            }
        }
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = super::cfg_scan::ident_name(ident);
            if matches!(name.as_str(), "include" | "include_str" | "include_bytes")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
            {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                scan_include_args(&inner, &name, root, crate_rel, source_dir, source_rel, issues);
                scan_tokens(&inner, root, crate_rel, source_dir, source_rel, issues, depth + 1);
                index += 3;
                continue;
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            scan_tokens(&inner, root, crate_rel, source_dir, source_rel, issues, depth + 1);
        }
        index += 1;
    }
}

fn expanded_source_issues(
    root: &Path,
    package: &PackageInfo,
    target: &TargetInfo,
    expanded: &str,
) -> Result<Vec<String>, String> {
    let tokens = super::rust_source::tokenize(expanded)
        .map_err(|error| format!("{}: cannot tokenize expanded source: {error}", target.src_rel))?;
    let mut issues = BTreeSet::new();
    let prefix = format!("{}/", package.crate_rel);
    let source_dir = parent_dir(&target.src_rel).strip_prefix(&prefix).unwrap_or("").to_string();
    scan_tokens(&tokens, root, &package.crate_rel, &source_dir, &target.src_rel, &mut issues, 0);
    Ok(issues.into_iter().collect())
}

fn run(root: &Path, target_dir: Option<&Path>, all_features: bool, require_fresh: bool) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    if let Some(error) = super::cargo_config::compiler_override_error(&root) {
        return Err(error);
    }
    let packages = load_packages(&root)?;
    let scratch = if let Some(target_dir) = target_dir {
        fs::create_dir_all(target_dir)
            .map_err(|error| format!("cannot create target directory {}: {error}", target_dir.display()))?;
        None
    } else {
        Some(ExpansionScratch::new()?)
    };
    let target_dir = target_dir
        .map(Path::to_path_buf)
        .or_else(|| scratch.as_ref().map(|scratch| scratch.path.clone()))
        .expect("target dir selected above");
    let lock_present = root.join("Cargo.lock").is_file();
    let mut issues = Vec::new();
    let mut expanded_any = false;
    for package in &packages {
        for target in &package.targets {
            let mut args = target_args(package, target, all_features);
            if args.is_empty() {
                continue;
            }
            // Insert --locked before the `--` terminator when a lockfile is present.
            if lock_present && let Some(split) = args.iter().position(|arg| arg == "--") {
                args.insert(split, "--locked".to_string());
            }
            let deps_before = dependency_snapshot(&target_dir)?;
            let output = cargo_base(&root, &target_dir)
                .args(&args)
                .output()
                .map_err(|error| format!("cannot run cargo {}: {error}", args.join(" ")))?;
            if !output.status.success() {
                return Err(format!(
                    "expansion oracle command `cargo {}` failed for {}: {}",
                    args.join(" "),
                    target.src_rel,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            let mut expanded = String::new();
            let mut fresh_artifact = false;
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                if line.trim_start().starts_with('{')
                    && let Ok(value) = serde_json::from_str::<Value>(line)
                {
                    if value.get("reason").and_then(Value::as_str) == Some("compiler-artifact")
                        && value.get("fresh").and_then(Value::as_bool) == Some(true)
                    {
                        fresh_artifact = true;
                    }
                    continue;
                }
                expanded.push_str(line);
                expanded.push('\n');
            }
            if fresh_artifact && require_fresh {
                return Err(format!("{}: expansion oracle observed a fresh cached artifact", target.src_rel));
            }
            if expanded.trim().is_empty() {
                return Err(format!("{}: cargo rustc emitted no expanded source", target.src_rel));
            }
            expanded_any = true;
            issues.extend(expanded_source_issues(&root, package, target, &expanded)?);
            let dependency_crates = dependency_crates(&packages, package);
            for dep_file in collect_dep_files(&target_dir)? {
                let metadata = fs::metadata(&dep_file)
                    .map_err(|error| format!("cannot inspect expanded dep-info {}: {error}", dep_file.display()))?;
                let signature = (metadata.len(), metadata.modified().unwrap_or(std::time::UNIX_EPOCH));
                if deps_before.get(&dep_file) == Some(&signature) || !target_dep_file_name_matches(&dep_file, &target.name) {
                    continue;
                }
                let text = fs::read_to_string(&dep_file)
                    .map_err(|error| format!("cannot read expanded dep-info {}: {error}", dep_file.display()))?;
                for dependency in parse_dep_info(&text)? {
                    if let Some(relative) = dependency_boundary_issue(&root, &package.crate_rel, &dependency_crates, &dependency)
                    {
                        issues.push(format!(
                            "{}: expanded dep-info loads {relative}, outside crate directory {}",
                            target.src_rel, package.crate_rel
                        ));
                    }
                }
            }
        }
    }
    if !expanded_any {
        return Err("expansion oracle found no expandable workspace targets".to_string());
    }
    issues.sort();
    issues.dedup();
    Ok(issues)
}

fn collect_dep_files(target_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut stack = vec![target_dir.to_path_buf()];
    let mut files = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|extension| extension.to_str()) == Some("d") {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::expanded_source_issues;
    use crate::dto_path_guard::package_scan::{PackageInfo, TargetInfo};

    fn package(crate_rel: &str, name: &str, src_rel: &str) -> (PackageInfo, TargetInfo) {
        (
            PackageInfo {
                crate_rel: crate_rel.to_string(),
                name: name.to_string(),
                version: "0.1.0".to_string(),
                edition: "2021".to_string(),
                features: Vec::new(),
                default_features: Vec::new(),
                targets: Vec::new(),
                dependency_roots: Vec::new(),
            },
            TargetInfo {
                src_rel: src_rel.to_string(),
                crate_type: "lib".to_string(),
                test_target: false,
                example_target: false,
                name: name.to_string(),
                kinds: vec!["lib".to_string()],
                required_features: Vec::new(),
            },
        )
    }

    #[test]
    fn expanded_tokens_flag_outside_path_and_include_constructs() {
        let root = std::env::temp_dir().join(format!(
            "dto-expansion-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("crates/consumer/src")).expect("create fixture");
        std::fs::create_dir_all(root.join("crates/consumer/tests")).expect("create tests");
        std::fs::write(root.join("outside.rs"), "pub fn outside() {}\n").expect("write outside");
        std::fs::write(root.join("outside.txt"), "hello data\n").expect("write outside data");
        std::fs::write(root.join("crates/consumer/tests/support.rs"), "pub fn support() {}\n").expect("write support");
        let (pkg, target) = package("crates/consumer", "fixture-consumer", "crates/consumer/src/lib.rs");
        let inside = expanded_source_issues(
            &root,
            &pkg,
            &target,
            "#[path = \"../tests/support.rs\"]\nmod support;\nfn f() { let _ = include_str!(\"../tests/support.rs\"); }\n",
        )
        .expect("inside path");
        assert!(inside.is_empty(), "{inside:?}");
        let outside = expanded_source_issues(
            &root,
            &pkg,
            &target,
            "#[path = \"../../../outside.rs\"]\nmod pwn;\nfn f() { include!(\"../../../outside.rs\"); }\n",
        )
        .expect("outside path");
        assert!(outside.iter().any(|issue| issue.contains("path attribute escaping")), "{outside:?}");
        assert!(outside.iter().any(|issue| issue.contains("include macro escaping")), "{outside:?}");
        let cfg_attr = expanded_source_issues(
            &root,
            &pkg,
            &target,
            "#[cfg_attr(any(), path = \"../../../outside.rs\")]\nmod pwn;\nfn f() { let _ = include_str!(\"../../../outside.rs\"); }\n",
        )
        .expect("cfg_attr outside");
        assert!(cfg_attr.iter().any(|issue| issue.contains("path attribute escaping")), "{cfg_attr:?}");
        assert!(cfg_attr.iter().any(|issue| issue.contains("include macro escaping")), "{cfg_attr:?}");
        let bracketed =
            expanded_source_issues(&root, &pkg, &target, "include![\"../../../outside.rs\"];\n").expect("bracketed include");
        assert!(bracketed.iter().any(|issue| issue.contains("include macro escaping")), "{bracketed:?}");
        let data_include =
            expanded_source_issues(&root, &pkg, &target, "fn f() { let _ = include_str!(\"../../../outside.txt\"); }\n")
                .expect("data include control");
        assert!(data_include.is_empty(), "{data_include:?}");
        std::fs::remove_dir_all(&root).expect("remove fixture");
    }

    #[test]
    fn target_selection_skips_build_scripts_and_maps_kinds() {
        use super::target_args;
        let (pkg, mut target) = package("crates/consumer", "fixture-consumer", "crates/consumer/src/lib.rs");
        assert_eq!(
            target_args(&pkg, &target, false),
            vec![
                "rustc",
                "--offline",
                "-p",
                "fixture-consumer",
                "--lib",
                "--message-format=json-render-diagnostics",
                "--",
                "-Zunpretty=expanded"
            ]
        );
        target.kinds = vec!["custom-build".to_string()];
        assert!(target_args(&pkg, &target, false).is_empty());
        target.kinds = vec!["lib".to_string()];
        target.src_rel = "crates/consumer/build.rs".to_string();
        assert!(target_args(&pkg, &target, false).is_empty());
        target.src_rel = "crates/consumer/examples/e.rs".to_string();
        target.kinds = vec!["example".to_string()];
        target.example_target = true;
        target.name = "e".to_string();
        target.required_features = vec!["feat".to_string()];
        let args = target_args(&pkg, &target, false);
        assert!(args.windows(2).any(|pair| pair == ["--example", "e"]), "{args:?}");
        assert!(args.windows(2).any(|pair| pair == ["--features", "feat"]), "{args:?}");
        let all = target_args(&pkg, &target, true);
        assert!(all.contains(&"--all-features".to_string()), "{all:?}");
    }
}
