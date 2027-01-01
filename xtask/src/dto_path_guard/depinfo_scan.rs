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

//! Rustc/Cargo dep-info parsing and profile dep-info file collection helpers.
//!
//! Responsible for: parsing multi-rule and single-rule rustc dep-info safely against the tail
//! dependency list, recursively gathering Cargo dep-info files for profiles/examples/build scripts
//! while skipping build-script `out` content, selecting rust-like tracked sources, proving
//! generated sources inert for include-target scanning, and recognizing a crate's own build-script
//! OUT_DIR dependency. NOT responsible for: dependency policy, feature parsing, or rustc invocation.
//! Upstream: Cargo target directories and dep-info text. Downstream: `probe.rs`, `build_depinfo.rs`,
//! and `cargo_oracle.rs`.

use std::fs;
use std::path::{Path, PathBuf};

use proc_macro2::TokenTree;

use super::depinfo_facts::dep_file_hash;
use super::package_scan::TrackedFiles;

fn unit_matches_package(unit_dir: &str, package_name: &str) -> bool {
    if package_name.is_empty() {
        return false;
    }
    let normalized = package_name.replace('-', "_");
    let matches_unit = |prefix: &str| {
        unit_dir == prefix
            || unit_dir
                .strip_prefix(&format!("{prefix}-"))
                .is_some_and(|hash| hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
    };
    matches_unit(package_name) || matches_unit(&normalized)
}

pub(super) fn crate_out_dir_dependency(actual_rel: &str, package_name: &str) -> bool {
    if package_name.is_empty() {
        return false;
    }
    let parts: Vec<&str> = actual_rel.split('/').collect();
    parts.iter().enumerate().any(|(index, part)| {
        *part == "build"
            && parts
                .get(index + 1)
                .is_some_and(|unit_dir| unit_matches_package(unit_dir, package_name))
            && parts.get(index + 2) == Some(&"out")
    })
}

/// Anchors an OUT_DIR path to `<layout>/[<triple>/]<profile>/build/<pkg>-<hash>/out/...` and
/// returns the unit directory name plus the relative profile prefix (e.g. `debug` or
/// `<triple>/debug`).
pub(super) fn anchored_out_dir<'a>(
    relative: &'a str,
    package_name: &str,
    profile_name: Option<&str>,
) -> Option<(&'a str, &'a str)> {
    if !crate_out_dir_dependency(relative, package_name) {
        return None;
    }
    let parts: Vec<&str> = relative.split('/').collect();
    let (unit_index, profile_index) = if parts.len() >= 5 && parts.get(1) == Some(&"build") {
        (2, 0)
    } else if parts.len() >= 6 && parts.get(2) == Some(&"build") {
        (3, 1)
    } else {
        return None;
    };
    if parts.get(unit_index + 1) != Some(&"out") {
        return None;
    }
    let unit_dir = *parts.get(unit_index)?;
    if !unit_matches_package(unit_dir, package_name) {
        return None;
    }
    let profile = *parts.get(profile_index)?;
    if profile_name.is_some_and(|expected| expected != profile) {
        return None;
    }
    let prefix = if profile_index == 0 {
        parts[0]
    } else {
        let mut segments = relative.splitn(3, '/');
        let first = segments.next()?;
        let second = segments.next()?;
        relative.get(..first.len() + 1 + second.len())?
    };
    Some((unit_dir, prefix))
}

pub(super) fn collect_build_script_dep_files(dir: &Path, depth: usize, dep_files: &mut Vec<PathBuf>) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|name| name.to_str()) == Some("out") {
                continue;
            }
            collect_build_script_dep_files(&path, depth + 1, dep_files);
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("build_script_") && name.ends_with(".d"))
        {
            dep_files.push(path);
        }
    }
}

pub(super) fn collect_profile_dep_files(dir: &Path, depth: usize, dep_files: &mut Vec<PathBuf>) {
    if depth > 8 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|name| name.to_str()) == Some("incremental") {
                continue;
            }
            collect_profile_dep_files(&path, depth + 1, dep_files);
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("d") {
            dep_files.push(path);
        }
    }
}

const DEP_PARSE_STEP_LIMIT: usize = 32_000_000;
const DEP_PIECE_LIMIT: usize = 512;
const DEP_TAIL_CANDIDATE_LIMIT: usize = 64;
const DEP_RULE_LIMIT: usize = 64;
const DEP_RULE_SEPARATOR_LIMIT: usize = 16;
const DEP_TOKENIZE_LIMIT: usize = 512;
const DEP_TOKENIZE_STEP_LIMIT: usize = 4_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DepInfoFormat {
    Tailed,
    Uplifted,
}

fn too_ambiguous_rules() -> String {
    "rustc dep-info rules are too ambiguous to parse safely".to_string()
}

struct ParseBudget {
    steps: usize,
}

impl ParseBudget {
    fn charge(&mut self, amount: usize) -> Result<(), String> {
        self.steps = self.steps.saturating_add(amount);
        if self.steps > DEP_PARSE_STEP_LIMIT {
            Err(too_ambiguous_rules())
        } else {
            Ok(())
        }
    }
}

fn strip_env_dep_section(body: &str) -> &str {
    let Some(position) = body.rfind("\n\n# env-dep:") else {
        return body;
    };
    let suffix = &body[position + 2..];
    if suffix
        .split('\n')
        .all(|line| line.starts_with("# env-dep:") || line.starts_with("# ") || line == "#")
    {
        &body[..position]
    } else {
        body
    }
}

enum TokenEnd {
    More(usize),
    Last(usize),
    Invalid,
}

fn consume_tail_terminator(tail: &[u8], colon: usize) -> TokenEnd {
    if tail.get(colon) != Some(&b':') {
        return TokenEnd::Invalid;
    }
    let after = colon + 1;
    if after == tail.len() {
        TokenEnd::Last(after)
    } else if tail.get(after) == Some(&b'\n') {
        TokenEnd::More(after + 1)
    } else {
        TokenEnd::Invalid
    }
}

fn convert_tokens(tokens: Vec<Vec<u8>>) -> Result<Vec<String>, String> {
    tokens
        .into_iter()
        .map(|token| String::from_utf8(token).map_err(|_| "cannot parse rustc dep-info rules".to_string()))
        .collect()
}

fn match_payload_against_tail(
    payload: &str,
    tail: &str,
    budget: &mut ParseBudget,
) -> Result<Option<(Vec<String>, usize)>, String> {
    let pb = payload.as_bytes();
    let tb = tail.as_bytes();
    let mut i = 0usize;
    let mut j = 0usize;
    let mut deps: Vec<Vec<u8>> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let mut started = false;
    while i < pb.len() {
        budget.charge(1)?;
        if started && tb.get(j) == Some(&b':') && pb[i..].starts_with(b"\n\n") {
            let TokenEnd::Last(after) = consume_tail_terminator(tb, j) else {
                return Ok(None);
            };
            if after != tb.len() {
                return Ok(None);
            }
            deps.push(std::mem::take(&mut current));
            return Ok(Some((convert_tokens(deps)?, i)));
        }
        let byte = pb[i];
        if byte == b'\\' && pb.get(i + 1) == Some(&b' ') {
            if tb.get(j) != Some(&b'\\') {
                return Ok(None);
            }
            match tb.get(j + 1) {
                Some(b' ') => {
                    current.push(b' ');
                    started = true;
                    i += 2;
                    j += 2;
                    continue;
                }
                Some(b':') => {
                    current.push(b'\\');
                    deps.push(std::mem::take(&mut current));
                    started = false;
                    i += 2;
                    match consume_tail_terminator(tb, j + 1) {
                        TokenEnd::Last(after) if after == tb.len() => {
                            return Ok(Some((convert_tokens(deps)?, i)));
                        }
                        TokenEnd::More(next) => {
                            j = next;
                            continue;
                        }
                        _ => return Ok(None),
                    }
                }
                _ => return Ok(None),
            }
        }
        if byte == b' ' {
            if !started {
                i += 1;
                continue;
            }
            i += 1;
            deps.push(std::mem::take(&mut current));
            started = false;
            match consume_tail_terminator(tb, j) {
                TokenEnd::Last(after) if after == tb.len() => {
                    return Ok(Some((convert_tokens(deps)?, i)));
                }
                TokenEnd::More(next) => {
                    j = next;
                    continue;
                }
                _ => return Ok(None),
            }
        }
        if tb.get(j) != Some(&byte) {
            return Ok(None);
        }
        current.push(byte);
        started = true;
        i += 1;
        j += 1;
    }
    if started {
        deps.push(current);
        if let TokenEnd::Last(after) = consume_tail_terminator(tb, j)
            && after == tb.len()
        {
            return Ok(Some((convert_tokens(deps)?, pb.len())));
        }
        return Ok(None);
    }
    Ok(None)
}

fn parse_rule_chain(
    rules_text: &str,
    position: usize,
    tail: &str,
    budget: &mut ParseBudget,
    rule_index: usize,
    expected: Option<&Vec<String>>,
    out: &mut Vec<Vec<String>>,
) -> Result<(), String> {
    if position >= rules_text.len() {
        return Ok(());
    }
    if rule_index >= DEP_RULE_LIMIT {
        return Err(too_ambiguous_rules());
    }
    budget.charge(1)?;
    let remaining = &rules_text[position..];
    let line_end = remaining.find('\n').unwrap_or(remaining.len());
    let positions: Vec<usize> = remaining[..line_end]
        .match_indices(": ")
        .map(|(index, _)| index)
        .take(DEP_RULE_SEPARATOR_LIMIT + 1)
        .collect();
    if positions.len() > DEP_RULE_SEPARATOR_LIMIT {
        return Err(too_ambiguous_rules());
    }
    for separator in positions {
        if separator == 0 {
            continue;
        }
        let payload_start = position + separator + 2;
        let payload = &rules_text[payload_start..];
        let Some((deps, consumed)) = match_payload_against_tail(payload, tail, budget)? else {
            continue;
        };
        if expected.is_some_and(|expected| expected != &deps) {
            continue;
        }
        let after = payload_start + consumed;
        if after == rules_text.len() {
            if !out.contains(&deps) {
                out.push(deps);
            }
            continue;
        }
        if rules_text[after..].starts_with("\n\n") {
            let next_position = after + 2;
            if next_position >= rules_text.len() {
                continue;
            }
            parse_rule_chain(rules_text, next_position, tail, budget, rule_index + 1, Some(&deps), out)?;
        }
    }
    Ok(())
}

fn tokenize_unverified(payload: &str) -> Result<Vec<Vec<String>>, String> {
    let chars: Vec<char> = payload.chars().collect();
    let mut candidates: Vec<Vec<String>> = Vec::new();
    let mut stack: Vec<(usize, String, Vec<String>)> = vec![(0, String::new(), Vec::new())];
    let mut steps = 0usize;
    while let Some((index, current, tokens)) = stack.pop() {
        steps += 1;
        if steps > DEP_TOKENIZE_STEP_LIMIT {
            return Err("rustc dep-info dependency list is too ambiguous to parse safely".to_string());
        }
        if index >= chars.len() {
            if current.is_empty() {
                continue;
            }
            let mut finished = tokens;
            finished.push(current);
            if !candidates.contains(&finished) {
                candidates.push(finished);
                if candidates.len() > DEP_TOKENIZE_LIMIT {
                    return Err("rustc dep-info dependency list is too ambiguous to parse safely".to_string());
                }
            }
            continue;
        }
        if chars[index] == '\\' && chars.get(index + 1) == Some(&' ') {
            let mut escaped = current.clone();
            escaped.push(' ');
            stack.push((index + 2, escaped, tokens.clone()));
            let mut raw = current;
            raw.push('\\');
            let mut raw_tokens = tokens;
            raw_tokens.push(raw);
            stack.push((index + 2, String::new(), raw_tokens));
        } else if chars[index] == ' ' {
            if current.is_empty() {
                continue;
            }
            let mut next_tokens = tokens;
            next_tokens.push(current);
            stack.push((index + 1, String::new(), next_tokens));
        } else {
            let mut next = current;
            next.push(chars[index]);
            stack.push((index + 1, next, tokens));
        }
    }
    Ok(candidates)
}

fn parse_uplifted_single_rule(line: &str) -> Result<Vec<String>, String> {
    if line.contains('\n') || line.contains('\r') {
        return Err("cannot parse rustc dep-info rules".to_string());
    }
    let positions: Vec<usize> = line.match_indices(": ").map(|(index, _)| index).take(2).collect();
    if positions.len() > 1 {
        return Err(too_ambiguous_rules());
    }
    let Some(&separator) = positions.first() else {
        return Err("cannot parse rustc dep-info rules".to_string());
    };
    if separator == 0 {
        return Err("cannot parse rustc dep-info rules".to_string());
    }
    let payload = &line[separator + 2..];
    if payload.is_empty() {
        return Err("cannot parse rustc dep-info rules".to_string());
    }
    let mut candidates = tokenize_unverified(payload)?;
    match candidates.len() {
        1 => match candidates.pop() {
            Some(deps) => Ok(deps),
            None => Err("cannot parse rustc dep-info rules".to_string()),
        },
        0 => Err("cannot parse rustc dep-info rules".to_string()),
        _ => Err("rustc dep-info dependency list is too ambiguous to parse safely".to_string()),
    }
}

pub(super) fn parse_dep_info_detailed(text: &str) -> Result<(Vec<String>, DepInfoFormat), String> {
    let body = text.strip_suffix('\n').unwrap_or(text);
    if body.is_empty() {
        return Err("rustc emitted no dependency rules".to_string());
    }
    let body = strip_env_dep_section(body);
    let pieces: Vec<&str> = body.split("\n\n").collect();
    if pieces.len() > DEP_PIECE_LIMIT {
        return Err(too_ambiguous_rules());
    }
    if pieces.len() == 1 {
        if body.contains('\n') {
            return Err("cannot parse rustc dep-info rules".to_string());
        }
        return Ok((parse_uplifted_single_rule(body)?, DepInfoFormat::Uplifted));
    }
    let Some(last_separator_piece) = pieces.iter().rposition(|piece| piece.contains(": ")) else {
        return Err("cannot parse rustc dep-info rules".to_string());
    };
    let candidates = pieces.len().saturating_sub(last_separator_piece + 1);
    if candidates == 0 {
        return Err("cannot parse rustc dep-info rules".to_string());
    }
    if candidates > DEP_TAIL_CANDIDATE_LIMIT {
        return Err(too_ambiguous_rules());
    }
    let mut budget = ParseBudget { steps: 0 };
    let mut distinct: Vec<Vec<String>> = Vec::new();
    for k in (last_separator_piece + 1)..pieces.len() {
        let copy_cost: usize = pieces.iter().map(|piece| piece.len()).sum::<usize>() + 2 * pieces.len();
        budget.charge(copy_cost)?;
        let tail = pieces[k..].join("\n\n");
        if tail.is_empty() {
            continue;
        }
        let rules_text = pieces[..k].join("\n\n");
        let mut results = Vec::new();
        parse_rule_chain(&rules_text, 0, &tail, &mut budget, 0, None, &mut results)?;
        for deps in results {
            if !distinct.contains(&deps) {
                distinct.push(deps);
                if distinct.len() > 1 {
                    return Err("ambiguous rustc dep-info rules; rebuild before auditing".to_string());
                }
            }
        }
    }
    match distinct.len() {
        0 => Err("cannot parse rustc dep-info rules".to_string()),
        1 => match distinct.pop() {
            Some(deps) => Ok((deps, DepInfoFormat::Tailed)),
            None => Err("cannot parse rustc dep-info rules".to_string()),
        },
        _ => Err("ambiguous rustc dep-info rules; rebuild before auditing".to_string()),
    }
}

pub(super) fn parse_dep_info(text: &str) -> Result<Vec<String>, String> {
    parse_dep_info_detailed(text).map(|(dependencies, _)| dependencies)
}

pub(super) fn rust_like_sources(root: &Path, tracked: &TrackedFiles) -> Vec<String> {
    let mut sources = Vec::new();
    for relative in tracked
        .sources
        .iter()
        .chain(tracked.excluded.iter())
        .chain(tracked.generated_sources.iter())
        .chain(tracked.extra_sources.iter())
        .chain(tracked.support_sources.iter())
    {
        if relative.ends_with(".rs")
            || fs::read_to_string(root.join(relative)).is_ok_and(|content| super::rust_source::is_rust_source(&content))
        {
            sources.push(relative.clone());
        }
    }
    sources.sort();
    sources.dedup();
    sources
}

pub(super) fn token_stream_mentions_include_constructs(tokens: &[TokenTree]) -> bool {
    tokens.iter().any(|token| match token {
        TokenTree::Ident(ident) => {
            let name = ident.to_string();
            let name = name.strip_prefix("r#").unwrap_or(&name);
            matches!(
                name,
                "include" | "include_str" | "include_bytes" | "path" | "macro_rules" | "macro_export" | "macro_use" | "cfg_attr"
            )
        }
        TokenTree::Group(group) => {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            token_stream_mentions_include_constructs(&inner)
        }
        _ => false,
    })
}

pub(super) fn generated_sources_inert(root: &Path, tracked: &TrackedFiles, sources: &[String]) -> bool {
    if sources
        .iter()
        .any(|source| source.starts_with("generated/") && !source.ends_with(".rs"))
    {
        return false;
    }
    tracked.generated_sources.iter().all(|relative| {
        fs::read_to_string(root.join(relative))
            .ok()
            .and_then(|source| super::rust_source::tokenize(&source).ok())
            .is_some_and(|tokens| !token_stream_mentions_include_constructs(&tokens))
    })
}

pub(super) fn crate_sources_for(sources: &[String], crate_rel: &str, generated_inert: bool) -> Vec<String> {
    let prefix = format!("{crate_rel}/");
    sources
        .iter()
        .filter(|source| {
            source.starts_with(&prefix)
                || source.starts_with("fuzz/support/")
                || (!generated_inert && source.starts_with("generated/"))
        })
        .cloned()
        .collect()
}

pub(super) fn is_uplifted_example_duplicate(dep_file: &Path) -> bool {
    let Some(parent) = dep_file.parent() else {
        return false;
    };
    if parent.file_name().and_then(|name| name.to_str()) != Some("examples") || dep_file_hash(dep_file).is_some() {
        return false;
    }
    let Some(stem) = dep_file.file_stem().and_then(|stem| stem.to_str()) else {
        return false;
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return false;
        };
        let Some(rest) = name.strip_prefix(stem).and_then(|rest| rest.strip_prefix('-')) else {
            return false;
        };
        rest.strip_suffix(".d")
            .is_some_and(|hash| hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
    })
}
