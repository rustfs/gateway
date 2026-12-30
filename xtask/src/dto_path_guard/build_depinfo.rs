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
//! dependency of each crate source unit, ignoring owning-crate data includes (rejecting Rust-source
//! data targets in non-test units) and generated non-dto `include!` targets, and reporting escapes
//! outside the crate and allowed generated mounts.
//! NOT responsible for: running Cargo, static rustc probes, or package-list checks. This pass
//! observes what proc macros and the actual build configuration really expanded into. Upstream:
//! `target/**/deps/*.d` from a Cargo build or test. Downstream: `check-dto-build-depinfo`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::cfg_scan::{collect_include_aliases, is_preceded_by_double_colon};
use super::paths::{
    crate_dir_for, dependency_allowed, direct_generated_non_dto, is_excluded_crate_subpath, normalize_components, path_to_slash,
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

#[derive(Default)]
struct IncludeOwners {
    wildcard: bool,
    crates: HashSet<String>,
}

impl IncludeOwners {
    fn allows(&self, crate_rel: &str) -> bool {
        self.wildcard || self.crates.contains(crate_rel)
    }
}

#[derive(Default)]
struct IncludeTargets {
    data: HashMap<String, IncludeOwners>,
    code: HashMap<String, IncludeOwners>,
}

fn run(root: &Path, deps_dir: &Path) -> Result<Vec<String>, String> {
    let root = fs::canonicalize(root).map_err(|error| format!("cannot resolve repository root: {error}"))?;
    let deps_dir = fs::canonicalize(deps_dir).map_err(|error| format!("cannot resolve Cargo deps directory: {error}"))?;
    if !deps_dir.is_dir() {
        return Err(format!("{} is not a directory", deps_dir.display()));
    }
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
    dep_files.sort();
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
        audited_units += 1;
        let test_unit = is_test_unit(&dep_file);
        for raw in &dependencies {
            let Some(dependency) = dependency_paths(&root, raw) else {
                continue;
            };
            let Some(actual) = dependency.actual else {
                // Cargo target caches retain dep-info entries for sources a later revision
                // removed. A fresh build cannot compile a missing dependency, so skip stale entries.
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
            if is_include_target(&includes.data, &lexical, &actual_rel, &crate_rel)
                && (test_unit || !is_rust_source_file(&actual))
            {
                continue;
            }
            if is_cargo_manifest(&lexical, &actual_rel) {
                continue;
            }
            if direct_generated_non_dto(&lexical, &actual_rel)
                && is_include_target(&includes.code, &lexical, &actual_rel, &crate_rel)
            {
                continue;
            }
            if Path::new(&dependency.raw).is_absolute() {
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

fn is_include_target(targets: &HashMap<String, IncludeOwners>, lexical: &str, actual_rel: &str, crate_rel: &str) -> bool {
    [lexical, actual_rel]
        .iter()
        .any(|target| targets.get(*target).is_some_and(|owners| owners.allows(crate_rel)))
}

fn is_rust_source_file(path: &Path) -> bool {
    let Ok(source) = fs::read_to_string(path) else {
        return false;
    };
    let source = source.strip_prefix('\u{feff}').unwrap_or(&source);
    syn::parse_file(source).is_ok()
}

fn push_issue(issues: &mut Vec<String>, seen: &mut HashSet<String>, message: String) {
    if seen.insert(message.clone()) {
        issues.push(message);
    }
}

fn collect_include_targets<'a>(root: &Path, sources: impl Iterator<Item = &'a String>) -> Result<IncludeTargets, String> {
    let mut targets = IncludeTargets::default();
    for relative in sources {
        let Ok(source) = fs::read_to_string(root.join(relative)) else {
            continue;
        };
        let Ok(stream) = source.parse::<TokenStream>() else {
            continue;
        };
        let owner = crate_dir_for(relative);
        collect_include_tokens(
            &stream.into_iter().collect::<Vec<_>>(),
            relative,
            owner.as_deref(),
            &HashMap::new(),
            &mut targets,
        );
    }
    Ok(targets)
}

fn record_include_target(owners: &mut HashMap<String, IncludeOwners>, target: String, owner: Option<&str>) {
    let entry = owners.entry(target).or_default();
    match owner {
        Some(crate_rel) => {
            entry.crates.insert(crate_rel.to_string());
        }
        None => entry.wildcard = true,
    }
}

fn collect_include_tokens(
    tokens: &[TokenTree],
    source_rel: &str,
    owner: Option<&str>,
    inherited_aliases: &HashMap<String, String>,
    targets: &mut IncludeTargets,
) {
    let mut aliases = inherited_aliases.clone();
    collect_include_aliases(tokens, &mut aliases);
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let mut name = ident.to_string();
            let mut macro_offset = 0usize;
            let mut qualified = false;
            if matches!(name.as_str(), "std" | "core")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && let Some(TokenTree::Ident(macro_name)) = tokens.get(index + 3)
            {
                name = macro_name.to_string();
                macro_offset = 3;
                qualified = true;
            } else if let Some(original) = aliases.get(&name)
                && !is_preceded_by_double_colon(tokens, index)
            {
                name = original.clone();
            }
            if matches!(name.as_str(), "include" | "include_str" | "include_bytes")
                && matches!(tokens.get(index + macro_offset + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + macro_offset + 2)
                && group.delimiter() == Delimiter::Parenthesis
            {
                let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                if let Some(normalized) = evaluate_include_path(&arguments, source_rel) {
                    if name == "include" {
                        record_include_target(&mut targets.code, normalized, owner);
                    } else {
                        record_include_target(&mut targets.data, normalized, owner);
                    }
                }
                if qualified {
                    index += macro_offset;
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let module_body = index >= 2
                && matches!(&tokens[index - 2], TokenTree::Ident(ident) if ident == "mod")
                && matches!(&tokens[index - 1], TokenTree::Ident(_));
            let child_aliases = if module_body { HashMap::new() } else { aliases.clone() };
            collect_include_tokens(
                &group.stream().into_iter().collect::<Vec<_>>(),
                source_rel,
                owner,
                &child_aliases,
                targets,
            );
        }
        index += 1;
    }
}

pub(super) fn evaluate_include_path(arguments: &[TokenTree], source_rel: &str) -> Option<String> {
    let (value, anchored) = evaluate_string_tokens(arguments, source_rel)?;
    if anchored {
        if value.starts_with('/') {
            return None;
        }
        return normalize_components(Path::new(&value));
    }
    let parent = source_rel.rsplit_once('/').map_or("", |(parent, _)| parent);
    let joined = if parent.is_empty() {
        value
    } else {
        format!("{parent}/{value}")
    };
    normalize_components(Path::new(&joined))
}

fn evaluate_string_tokens(tokens: &[TokenTree], source_rel: &str) -> Option<(String, bool)> {
    if tokens.len() == 1
        && let TokenTree::Literal(literal) = &tokens[0]
        && let Ok(path) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
    {
        return Some((path.value(), false));
    }
    let (ident, group) = match tokens {
        [TokenTree::Ident(ident), TokenTree::Punct(punct), TokenTree::Group(group)] if punct.as_char() == '!' => (ident, group),
        [TokenTree::Ident(ident), TokenTree::Group(group)] => (ident, group),
        _ => return None,
    };
    if group.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
    if ident == "env" {
        let parts = split_commas(&arguments);
        let first = parts.first()?;
        if first.len() == 1
            && let TokenTree::Literal(literal) = &first[0]
            && let Ok(name) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
            && name.value() == "CARGO_MANIFEST_DIR"
            && source_rel.starts_with("crates/")
        {
            let crate_rel = source_rel.split('/').take(2).collect::<Vec<_>>().join("/");
            return Some((crate_rel, true));
        }
        return None;
    }
    if ident == "concat" {
        let mut value = String::new();
        let mut anchored = false;
        for part in split_commas(&arguments) {
            if part.is_empty() {
                continue;
            }
            let (part_value, part_anchored) = evaluate_string_tokens(&part, source_rel)?;
            value.push_str(&part_value);
            anchored |= part_anchored;
        }
        return Some((value, anchored));
    }
    None
}

fn split_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for token in tokens {
        if matches!(token, TokenTree::Punct(punct) if punct.as_char() == ',') {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(token.clone());
        }
    }
    parts.push(current);
    parts
}
#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use proc_macro2::TokenStream;

    use super::{evaluate_include_path, is_test_unit};

    fn evaluate(expression: &str, source: &str) -> Option<String> {
        let stream: TokenStream = expression.parse().ok()?;
        evaluate_include_path(&stream.into_iter().collect::<Vec<_>>(), source)
    }

    #[test]
    fn evaluates_literal_concat_env_and_chained_include_paths() {
        assert_eq!(
            evaluate(r#""../../../conformance/case.schema.json""#, "crates/conformance/src/schema.rs").as_deref(),
            Some("conformance/case.schema.json")
        );
        assert_eq!(
            evaluate(
                r#"concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/case.schema.json")"#,
                "crates/conformance/src/schema.rs"
            )
            .as_deref(),
            Some("conformance/case.schema.json")
        );
        assert_eq!(
            evaluate(
                r#"concat!(env!("CARGO_MANIFEST_DIR"), "/../../generated/contract.rs")"#,
                "crates/types/src/lib.rs"
            )
            .as_deref(),
            Some("generated/contract.rs")
        );
        assert_eq!(
            evaluate(r#""nested.rs""#, "generated/contract.rs").as_deref(),
            Some("generated/nested.rs")
        );
        assert!(evaluate(r#"concat!(env!("UNKNOWN_VAR"), "/../x.rs")"#, "crates/types/src/lib.rs").is_none());
        assert!(evaluate(r#"concat!("a", "b")"#, "crates/types/src/lib.rs").is_some());
    }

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
