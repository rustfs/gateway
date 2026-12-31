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
//! string/token synthesis markers while skipping `cfg(test)` items and file-level inner cfg gates,
//! folding literal `format!`/`concat!`/`include_str!` expressions, collecting exported proc-macro
//! names, and returning active source files. NOT responsible for: proc-macro invocation resolution, reexport propagation, or report
//! formatting. Upstream: workspace source files and package metadata. Downstream:
//! `proc_macro_risk.rs`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use proc_macro2::{Delimiter, TokenTree};

use super::build_includes::collect_file_includes_scan;
use super::cfg_polarity::{GateState, combine_gate_states};
use super::include_aliases::{GateMode, attribute_emits_ident, attribute_gate_state};
use super::package_scan::PackageInfo;
use super::path_targets::item_end;
use super::paths::is_excluded_source;
use super::proc_macro_sink::{expression_risky_text, is_diagnostic_macro, is_parse_sink_name};
use super::proc_macro_strings::{
    BuilderUpdate, ScanContext, assignment_update, collect_const_strings, evaluate_string_expr,
    parenthesized_string_method_update, parse_let_binding, parse_path_call_at, string_method_update, ufcs_string_update,
    write_macro_update,
};
use super::proc_macro_taint::{
    collect_pattern_bindings, function_signature_parameters, let_rhs_range, rhs_alias_target, rhs_has_unknown_call,
    rhs_reference_aliases, tokens_mention_any,
};
use super::proc_macro_text::SynthesisSummary;
use super::proc_macro_tokens::{
    bracket_mentions_path_or_cfg_attr, collect_token_aliases, interpolated_attr_bracket_is_risky, note_token_api_call,
};
use super::rust_source::tokenize;

const PROC_MACRO_ATTRIBUTES: [&str; 3] = ["proc_macro", "proc_macro_attribute", "proc_macro_derive"];

pub(super) fn collect_export_names(tokens: &[TokenTree], names: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#')
            && let Some(TokenTree::Group(attribute)) = tokens.get(index + 1)
            && attribute.delimiter() == Delimiter::Bracket
        {
            let contents: Vec<TokenTree> = attribute.stream().into_iter().collect();
            let is_proc_macro = PROC_MACRO_ATTRIBUTES
                .iter()
                .any(|expected| attribute_emits_ident(&contents, expected, GateMode::ProbeWidened));
            if is_proc_macro {
                if attribute_emits_ident(&contents, "proc_macro_derive", GateMode::ProbeWidened)
                    && let Some(derive_name) = derive_export_name(&contents)
                {
                    names.insert(derive_name);
                }
                let mut cursor = index + 2;
                while cursor < tokens.len() {
                    match &tokens[cursor] {
                        TokenTree::Ident(ident) => {
                            let name = super::cfg_scan::ident_name(ident);
                            if matches!(name.as_str(), "pub" | "unsafe" | "const" | "async" | "extern" | "default") {
                                cursor += 1;
                                if matches!(tokens.get(cursor), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
                                {
                                    cursor += 1;
                                }
                                continue;
                            }
                            if name == "fn"
                                && let Some(TokenTree::Ident(fn_name)) = tokens.get(cursor + 1)
                            {
                                names.insert(super::cfg_scan::ident_name(fn_name));
                            }
                            break;
                        }
                        TokenTree::Punct(punct) if punct.as_char() == '#' => {
                            cursor += 1;
                            if let Some(TokenTree::Group(group)) = tokens.get(cursor)
                                && group.delimiter() == Delimiter::Bracket
                            {
                                cursor += 1;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_export_names(&group.stream().into_iter().collect::<Vec<_>>(), names);
        }
        index += 1;
    }
}

fn derive_export_name(tokens: &[TokenTree]) -> Option<String> {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && super::cfg_scan::ident_name(ident) == "proc_macro_derive"
            && let Some(TokenTree::Group(group)) = tokens.get(index + 1)
            && group.delimiter() == Delimiter::Parenthesis
        {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            if let Some(TokenTree::Ident(name)) = inner.first() {
                return Some(super::cfg_scan::ident_name(name));
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && let Some(name) = derive_export_name(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return Some(name);
        }
        index += 1;
    }
    None
}

pub(super) fn package_lib_root(package: &PackageInfo) -> Option<String> {
    package
        .targets
        .iter()
        .find(|target| !target.test_target && matches!(target.crate_type.as_str(), "lib" | "proc-macro"))
        .map(|target| target.src_rel.clone())
}

fn inner_attributes_dead(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    let mut gate = GateState::Normal;
    while index + 2 < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#')
            && matches!(&tokens[index + 1], TokenTree::Punct(punct) if punct.as_char() == '!')
            && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
            && group.delimiter() == Delimiter::Bracket
        {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            gate = combine_gate_states(gate, attribute_gate_state(&inner, GateMode::ProbePolarity { test_build: false }));
            index += 3;
            continue;
        }
        break;
    }
    gate == GateState::Dead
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
    let mut module_dirs: HashMap<String, String> = HashMap::new();
    module_dirs.insert(
        lib_root.to_string(),
        lib_root.rsplit_once('/').map_or("", |(parent, _)| parent).to_string(),
    );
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
        if let Ok(tokens) = tokenize(&source)
            && inner_attributes_dead(&tokens)
        {
            continue;
        }
        let module_dir = module_dirs
            .get(&relative)
            .cloned()
            .unwrap_or_else(|| relative.strip_suffix(".rs").unwrap_or(&relative).to_string());
        let mut edges = Vec::new();
        let includes = collect_file_includes_scan(
            &source,
            &relative,
            Some(&module_dir),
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
                let target_dir = target.rsplit_once('/').map_or("", |(parent, _)| parent).to_string();
                module_dirs.entry(target.clone()).or_insert(target_dir);
                pending.push(target.clone());
            }
        }
        for edge in edges {
            for candidate in edge.candidates {
                if available.contains(candidate.as_str()) {
                    let child_dir = if edge.path_mounted {
                        candidate.rsplit_once('/').map_or("", |(parent, _)| parent).to_string()
                    } else if let Some(prefix) = candidate.strip_suffix("/mod.rs") {
                        prefix.to_string()
                    } else {
                        candidate.strip_suffix(".rs").unwrap_or(&candidate).to_string()
                    };
                    module_dirs.entry(candidate.clone()).or_insert(child_dir);
                    pending.push(candidate);
                }
            }
        }
        files.push((relative, source));
    }
    Ok(files)
}

struct ScopeState {
    values: HashMap<String, String>,
    declared: HashSet<String>,
}

fn merge_child_scope(parent: &mut HashMap<String, String>, child: ScopeState) {
    for (name, value) in child.values {
        if child.declared.contains(&name) {
            continue;
        }
        parent.insert(name, value);
    }
}

fn apply_builder_update(update: Option<BuilderUpdate>, _summary: &mut SynthesisSummary, scoped: &mut HashMap<String, String>) {
    match update {
        Some(BuilderUpdate::Updated(binding, value)) => {
            let value = if value.contains(super::proc_macro_strings::UNKNOWN_BUILDER) {
                super::proc_macro_strings::UNKNOWN_BUILDER.to_string()
            } else {
                value
            };
            scoped.insert(binding, value);
        }
        Some(BuilderUpdate::Failed(binding)) => {
            scoped.insert(binding, super::proc_macro_strings::UNKNOWN_BUILDER.to_string());
        }
        None => {}
    }
}

fn receiver_start(tokens: &[TokenTree], dot_index: usize) -> usize {
    let mut start = dot_index;
    while start > 0 {
        match &tokens[start - 1] {
            TokenTree::Punct(punct) if matches!(punct.as_char(), ';' | ',' | '=' | '{' | '}') => break,
            TokenTree::Ident(ident)
                if matches!(
                    super::cfg_scan::ident_name(ident).as_str(),
                    "let" | "return" | "if" | "else" | "match" | "in" | "for" | "while" | "fn" | "pub" | "const" | "static"
                ) =>
            {
                break;
            }
            _ => start -= 1,
        }
    }
    start
}

fn note_parse_sink(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    scoped: &HashMap<String, String>,
    summary: &mut SynthesisSummary,
) {
    if index == 0 || !matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == '.') {
        return;
    }
    let dot_index = index - 1;
    let start = receiver_start(tokens, dot_index);
    if start < dot_index && expression_risky_text(&tokens[start..dot_index], context, scoped) {
        summary.risky = true;
    }
}

#[allow(clippy::too_many_arguments)] // Source scanning threads lexical scope and context flags explicitly.
fn scan_risky_slice(
    tokens: &[TokenTree],
    inside_macro: bool,
    in_repetition: bool,
    diagnostic: bool,
    tail_risk: bool,
    depth: usize,
    context: &ScanContext<'_>,
    locals: &HashMap<String, String>,
    summary: &mut SynthesisSummary,
) -> ScopeState {
    let mut scoped = locals.clone();
    let mut declared = HashSet::new();
    let mut pending_fn_taints: Vec<HashSet<String>> = Vec::new();
    if depth > 64 {
        summary.risky = true;
        return ScopeState {
            values: scoped,
            declared,
        };
    }
    let mut index = 0usize;
    while index < tokens.len() {
        if !inside_macro && super::cfg_scan::attribute_start(tokens, index).is_some() {
            let mut current = index;
            let mut gate = GateState::Normal;
            let mut inner_gate = GateState::Normal;
            while let Some((group_index, inner, _)) = super::cfg_scan::attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let inner_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
                    let state = attribute_gate_state(&inner_tokens, GateMode::ProbePolarity { test_build: false });
                    if inner {
                        inner_gate = combine_gate_states(inner_gate, state);
                    } else {
                        gate = combine_gate_states(gate, state);
                    }
                }
                current = group_index + 1;
            }
            if inner_gate == GateState::Dead {
                return ScopeState {
                    values: scoped,
                    declared,
                };
            }
            if gate == GateState::Dead {
                index = item_end(tokens, current).max(current);
                continue;
            }
            index = current;
            continue;
        }
        match &tokens[index] {
            TokenTree::Literal(_) => {}
            TokenTree::Punct(punct) if inside_macro && punct.as_char() == '#' => {
                if let Some(TokenTree::Group(group)) = tokens.get(index + 1)
                    && group.delimiter() == Delimiter::Bracket
                {
                    let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                    let tainted = if in_repetition
                        && contents.len() == 2
                        && matches!(contents.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '#')
                        && let Some(TokenTree::Ident(name)) = contents.get(1)
                    {
                        summary.tainted.contains(&super::cfg_scan::ident_name(name))
                    } else {
                        false
                    };
                    if contents.first().is_some_and(|token| {
                        matches!(token, TokenTree::Ident(ident)
                            if matches!(super::cfg_scan::ident_name(ident).as_str(), "path" | "cfg_attr"))
                    }) || bracket_mentions_path_or_cfg_attr(&contents)
                        || interpolated_attr_bracket_is_risky(&contents, in_repetition, tainted)
                    {
                        summary.risky = true;
                    }
                } else if let Some(TokenTree::Ident(variable)) = tokens.get(index + 1) {
                    let variable = super::cfg_scan::ident_name(variable);
                    if let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                        && group.delimiter() == Delimiter::Bracket
                    {
                        let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                        if bracket_mentions_path_or_cfg_attr(&contents) {
                            summary.risky = true;
                        }
                    }
                    if matches!(variable.as_str(), "include" | "include_str" | "include_bytes")
                        && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    {
                        summary.risky = true;
                    }
                }
            }
            TokenTree::Ident(ident) => {
                let name = super::cfg_scan::ident_name(ident);
                if name == "fn"
                    && let Some(parameters) = function_signature_parameters(tokens, index + 1)
                {
                    pending_fn_taints.push(parameters);
                }
                if name == "let" {
                    let mut bound = Vec::new();
                    let mut failed = false;
                    if let Some((binding, value)) = parse_let_binding(tokens, index, context, &scoped) {
                        bound.push(binding.clone());
                        declared.insert(binding.clone());
                        scoped.insert(binding, value);
                    } else {
                        failed = true;
                        let mut pattern_end = index + 1;
                        while pattern_end < tokens.len()
                            && !matches!(&tokens[pattern_end], TokenTree::Punct(punct) if punct.as_char() == '=')
                            && !matches!(&tokens[pattern_end], TokenTree::Punct(punct) if punct.as_char() == ';')
                        {
                            pattern_end += 1;
                        }
                        collect_pattern_bindings(&tokens[index + 1..pattern_end], &mut bound);
                    }
                    if let Some((start, end)) = let_rhs_range(tokens, index) {
                        let rhs = &tokens[start..end];
                        if failed {
                            for binding in &bound {
                                declared.insert(binding.clone());
                            }
                            let risky_rhs = expression_risky_text(rhs, context, &scoped) || rhs_has_unknown_call(rhs);
                            if risky_rhs {
                                for binding in &bound {
                                    scoped.insert(binding.clone(), super::proc_macro_strings::UNKNOWN_BUILDER.to_string());
                                }
                            }
                            let mut aliases = Vec::new();
                            rhs_reference_aliases(rhs, &scoped, &mut aliases);
                            if let Some(target) = rhs_alias_target(rhs, &scoped) {
                                aliases.push(target);
                            }
                            for target in aliases {
                                scoped.insert(target, super::proc_macro_strings::UNKNOWN_BUILDER.to_string());
                            }
                        }
                        if tokens_mention_any(rhs, &summary.tainted) {
                            for binding in &bound {
                                summary.tainted.insert(binding.clone());
                            }
                        }
                    }
                }
                if name == "parse" {
                    note_parse_sink(tokens, index, context, &scoped, summary);
                } else if name == "return" {
                    let mut end = index + 1;
                    while end < tokens.len() && !matches!(&tokens[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
                        end += 1;
                    }
                    if expression_risky_text(&tokens[index + 1..end], context, &scoped) {
                        summary.risky = true;
                    }
                } else if is_parse_sink_name(&name)
                    && let Some((_, _, arguments)) = parse_path_call_at(tokens, index)
                {
                    for part in super::proc_macro_strings::split_commas(&arguments) {
                        if !part.is_empty() && expression_risky_text(&part, context, &scoped) {
                            summary.risky = true;
                        }
                    }
                }
                apply_builder_update(string_method_update(tokens, index, context, &scoped), summary, &mut scoped);
                apply_builder_update(ufcs_string_update(tokens, index, context, &scoped), summary, &mut scoped);
                apply_builder_update(assignment_update(tokens, index, context, &scoped), summary, &mut scoped);
                note_token_api_call(tokens, index, context, &scoped, summary);
                if name == "macro_rules"
                    && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
                    && let Some(TokenTree::Group(body)) = tokens.get(index + 3)
                {
                    let inner: Vec<TokenTree> = body.stream().into_iter().collect();
                    let _ = scan_risky_slice(&inner, true, false, diagnostic, true, depth + 1, context, &scoped, summary);
                    index += 4;
                    continue;
                }
                if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                {
                    if inside_macro && matches!(name.as_str(), "include" | "include_str" | "include_bytes") {
                        summary.risky = true;
                    }
                    let macro_is_diagnostic = is_diagnostic_macro(&name);
                    let write_arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                    if !diagnostic && !macro_is_diagnostic {
                        apply_builder_update(write_macro_update(&name, &write_arguments, context, &scoped), summary, &mut scoped);
                    }
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    let _ = scan_risky_slice(
                        &inner,
                        true,
                        false,
                        diagnostic || macro_is_diagnostic,
                        false,
                        depth + 1,
                        context,
                        &scoped,
                        summary,
                    );
                    index += 3;
                    continue;
                }
            }
            TokenTree::Group(group) => {
                apply_builder_update(parenthesized_string_method_update(tokens, index, context, &scoped), summary, &mut scoped);
                let child_repetition = inside_macro
                    && (in_repetition
                        || (index > 0 && matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == '#')));
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                let child_tail_risk = !diagnostic && group.delimiter() == Delimiter::Brace;
                let body_taint = if group.delimiter() == Delimiter::Brace && !pending_fn_taints.is_empty() {
                    Some(pending_fn_taints.remove(0))
                } else {
                    None
                };
                let saved_taint = body_taint.map(|taint| std::mem::replace(&mut summary.tainted, taint));
                let child = scan_risky_slice(
                    &inner,
                    inside_macro,
                    child_repetition,
                    diagnostic,
                    child_tail_risk,
                    depth + 1,
                    context,
                    &scoped,
                    summary,
                );
                if let Some(saved) = saved_taint {
                    summary.tainted = saved;
                }
                merge_child_scope(&mut scoped, child);
            }
            _ => {}
        }
        if !pending_fn_taints.is_empty() && matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ';') {
            pending_fn_taints.clear();
        }
        index += 1;
    }
    if tail_risk && !diagnostic {
        if let Some(TokenTree::Ident(ident)) = tokens.last() {
            let name = super::cfg_scan::ident_name(ident);
            if scoped
                .get(&name)
                .is_some_and(|value| super::proc_macro_text::is_risky_text(value))
            {
                summary.risky = true;
            }
        }
        let tail_start = tokens
            .iter()
            .rposition(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == ';'))
            .map_or(0, |position| position + 1);
        if tail_start < tokens.len() {
            let tail = &tokens[tail_start..];
            let tail_risky = match evaluate_string_expr(tail, context, &scoped, 0) {
                Some(value) => {
                    value.contains(super::proc_macro_strings::UNKNOWN_BUILDER) || super::proc_macro_text::is_risky_text(&value)
                }
                None => {
                    matches!(tail.first(), Some(TokenTree::Ident(ident))
                        if matches!(super::cfg_scan::ident_name(ident).as_str(), "if" | "match"))
                        && expression_risky_text(tail, context, &scoped)
                }
            };
            if tail_risky {
                summary.risky = true;
            }
        }
    }
    ScopeState {
        values: scoped,
        declared,
    }
}

pub(super) fn risky_synthesis_in_sources(root: &Path, files: &[(String, String)]) -> Result<bool, String> {
    let mut parsed = Vec::new();
    for (relative, source) in files {
        let tokens = tokenize(source).map_err(|error| format!("{relative}: cannot tokenize proc-macro source: {error}"))?;
        if inner_attributes_dead(&tokens) {
            continue;
        }
        parsed.push((relative.clone(), tokens));
    }
    let mut shared_consts = HashMap::new();
    for (relative, tokens) in &parsed {
        collect_const_strings(tokens, &mut shared_consts, Some(root), relative);
    }
    let empty_locals = HashMap::new();
    let mut global_aliases = HashMap::new();
    for (_, tokens) in &parsed {
        global_aliases.extend(collect_token_aliases(tokens));
    }
    for (relative, tokens) in &parsed {
        let context = ScanContext {
            root: Some(root),
            source_rel: relative,
            consts: &shared_consts,
        };
        let mut summary = SynthesisSummary {
            token_aliases: global_aliases.clone(),
            ..SynthesisSummary::default()
        };
        let _ = scan_risky_slice(tokens, false, false, false, false, 0, &context, &empty_locals, &mut summary);
        if summary.risky {
            return Ok(true);
        }
    }
    Ok(false)
}
