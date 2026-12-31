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

//! Active-source scanning and synthesis-risk classification for workspace proc macros.
//!
//! Responsible for: walking the non-test module graph of workspace proc-macro crates, collecting
//! string/token synthesis markers while skipping `cfg(test)` items, and returning active source
//! files. NOT responsible for: proc-macro invocation resolution, reexport propagation, or report
//! formatting. Upstream: workspace source files and package metadata. Downstream:
//! `proc_macro_risk.rs`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::build_includes::collect_file_includes_scan;
use super::cfg_polarity::{GateState, combine_gate_states};
use super::include_aliases::{GateMode, attribute_gate_state};
use super::package_scan::PackageInfo;
use super::path_targets::item_end;
use super::paths::is_excluded_source;
use super::proc_macro_risk::RISKY_STRING_MARKERS;
use super::rust_source::tokenize;

pub(super) fn package_lib_root(package: &PackageInfo) -> Option<String> {
    package
        .targets
        .iter()
        .find(|target| !target.test_target && matches!(target.crate_type.as_str(), "lib" | "proc-macro"))
        .map(|target| target.src_rel.clone())
}

pub(super) fn active_package_sources(
    root: &Path,
    package: &PackageInfo,
    lib_root: &str,
    sources: &[String],
) -> Result<Vec<(String, String)>, String> {
    let prefix = format!("{}/", package.crate_rel);
    let available: HashSet<&str> = sources
        .iter()
        .filter(|relative| relative.starts_with(&prefix) && !is_excluded_source(relative))
        .map(String::as_str)
        .collect();
    let mut pending = vec![lib_root.to_string()];
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    let empty_names = HashMap::new();
    let empty_defs = HashMap::new();
    while let Some(relative) = pending.pop() {
        if !seen.insert(relative.clone()) {
            continue;
        }
        let Ok(source) = fs::read_to_string(root.join(&relative)) else {
            continue;
        };
        let mut edges = Vec::new();
        let includes = collect_file_includes_scan(
            &source,
            &relative,
            false,
            GateMode::ProbePolarity { test_build: false },
            None,
            Some(&empty_names),
            Some(&empty_defs),
            HashMap::new(),
            HashMap::new(),
            Some(root),
            &mut edges,
        )?;
        for target in includes.code.iter().map(|(target, _)| target) {
            if available.contains(target.as_str()) {
                pending.push(target.clone());
            }
        }
        for edge in edges {
            for candidate in edge.candidates {
                if available.contains(candidate.as_str()) {
                    pending.push(candidate);
                }
            }
        }
        files.push((relative, source));
    }
    Ok(files)
}

#[derive(Default)]
struct SynthesisSummary {
    risky_literal: bool,
    has_hash_attr: bool,
    has_path_word: bool,
    has_mod_word: bool,
    has_include_word: bool,
    has_bang: bool,
    token_risk: bool,
}

impl SynthesisSummary {
    fn record_literal(&mut self, value: &str) {
        let lower = value.to_ascii_lowercase();
        if RISKY_STRING_MARKERS.iter().any(|marker| lower.contains(marker)) {
            self.risky_literal = true;
        }
        if lower.contains("#[") {
            self.has_hash_attr = true;
        }
        if lower == "path" || lower.contains("path =") || lower.contains("path=") || lower.contains("path =") {
            self.has_path_word = true;
        }
        if lower
            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
            .any(|word| word == "mod")
        {
            self.has_mod_word = true;
        }
        if matches!(lower.as_str(), "include" | "include_str" | "include_bytes") {
            self.has_include_word = true;
        }
        if value.contains('!') {
            self.has_bang = true;
        }
    }

    fn is_risky(&self) -> bool {
        self.token_risk
            || self.risky_literal
            || (self.has_hash_attr && (self.has_path_word || self.has_mod_word))
            || (self.has_path_word && self.has_mod_word)
            || (self.has_include_word && self.has_bang)
    }
}

fn scan_risky_slice(tokens: &[TokenTree], inside_macro: bool, depth: usize, summary: &mut SynthesisSummary) {
    if depth > 64 {
        summary.token_risk = true;
        return;
    }
    let mut index = 0usize;
    while index < tokens.len() {
        if !inside_macro && super::cfg_scan::attribute_start(tokens, index).is_some() {
            let mut current = index;
            let mut gate = GateState::Normal;
            while let Some((group_index, _, _)) = super::cfg_scan::attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    let state = attribute_gate_state(&inner, GateMode::ProbePolarity { test_build: false });
                    gate = combine_gate_states(gate, state);
                }
                current = group_index + 1;
            }
            if gate == GateState::Dead {
                index = item_end(tokens, current).max(current);
                continue;
            }
            index = current;
            continue;
        }
        match &tokens[index] {
            TokenTree::Literal(literal) => {
                if let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone()))) {
                    summary.record_literal(&value.value());
                }
            }
            TokenTree::Punct(punct) if inside_macro && punct.as_char() == '#' => {
                if let Some(TokenTree::Group(group)) = tokens.get(index + 1)
                    && group.delimiter() == Delimiter::Bracket
                {
                    let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                    if contents.first().is_some_and(|token| {
                        matches!(token, TokenTree::Ident(ident)
                            if matches!(super::cfg_scan::ident_name(ident).as_str(), "path" | "cfg_attr"))
                    }) {
                        summary.token_risk = true;
                    }
                }
            }
            TokenTree::Ident(ident) => {
                let name = super::cfg_scan::ident_name(ident);
                if name == "macro_rules"
                    && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
                    && let Some(TokenTree::Group(body)) = tokens.get(index + 3)
                {
                    let inner: Vec<TokenTree> = body.stream().into_iter().collect();
                    scan_risky_slice(&inner, true, depth + 1, summary);
                    index += 4;
                    continue;
                }
                if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                {
                    if inside_macro && matches!(name.as_str(), "include" | "include_str" | "include_bytes") {
                        summary.token_risk = true;
                    }
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    scan_risky_slice(&inner, true, depth + 1, summary);
                    index += 3;
                    continue;
                }
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                scan_risky_slice(&inner, inside_macro, depth + 1, summary);
            }
            _ => {}
        }
        index += 1;
    }
}

pub(super) fn risky_synthesis_in_sources(files: &[(String, String)]) -> Result<bool, String> {
    let mut summary = SynthesisSummary::default();
    for (relative, source) in files {
        let tokens = tokenize(source).map_err(|error| format!("{relative}: cannot tokenize proc-macro source: {error}"))?;
        scan_risky_slice(&tokens, false, 0, &mut summary);
    }
    Ok(summary.is_risky())
}
