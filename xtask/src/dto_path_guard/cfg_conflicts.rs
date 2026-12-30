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

//! Conflict grouping for macro_rules definitions and macro-split path attributes.
//!
//! Responsible for: grouping cfg-gated definitions of the same macro_rules name and path-producing
//! attributes shared between a macro definition and its invocations into overlay conflict groups,
//! and reporting definitions that contain path attributes but are never invoked. NOT responsible
//! for: source rewriting, rustc invocation, or include/path classification. Upstream: token streams
//! and collected cfg occurrences. Downstream: `cfg.rs`.

use std::collections::HashMap;

use proc_macro2::TokenTree;

use super::cfg_scan::{CfgOccurrence, ConflictGroup, attribute_start, ident_is, ident_name};

pub(super) fn collect_macro_conflict_groups(
    tokens: &[TokenTree],
    occurrences: &[CfgOccurrence],
    groups: &mut Vec<ConflictGroup>,
) {
    let mut by_start: HashMap<usize, usize> = HashMap::new();
    for (index, occurrence) in occurrences.iter().enumerate() {
        by_start.insert(occurrence.start, index);
    }
    let mut definitions: HashMap<String, Vec<Vec<usize>>> = HashMap::new();
    collect_macro_gate_definitions(tokens, &by_start, occurrences, &[], &mut definitions);
    for gates in definitions.into_values() {
        if gates.len() >= 2 {
            groups.push(ConflictGroup {
                alternatives: gates,
                disable_with_cfg: true,
            });
        }
    }
}

pub(super) fn collect_macro_path_conflicts(tokens: &[TokenTree], occurrences: &[CfgOccurrence], groups: &mut Vec<ConflictGroup>) {
    let mut definitions: HashMap<String, Vec<usize>> = HashMap::new();
    let mut invocations: HashMap<String, Vec<usize>> = HashMap::new();
    collect_macro_path_uses(tokens, occurrences, &mut definitions, &mut invocations);
    for (name, mut indices) in definitions {
        if let Some(invoked) = invocations.remove(&name) {
            indices.extend(invoked);
        }
        indices.sort_unstable();
        indices.dedup();
        if indices.len() >= 2 {
            groups.push(ConflictGroup {
                alternatives: indices.into_iter().map(|index| vec![index]).collect(),
                disable_with_cfg: false,
            });
        }
    }
}

fn occurrences_within(occurrences: &[CfgOccurrence], start: usize, end: usize, path_only: bool) -> Vec<usize> {
    occurrences
        .iter()
        .enumerate()
        .filter(|(_, occurrence)| {
            occurrence.start >= start && occurrence.end <= end && (!path_only || occurrence.produces_path())
        })
        .map(|(index, _)| index)
        .collect()
}

pub(super) fn collect_macro_definition_path_names(tokens: &[TokenTree], occurrences: &[CfgOccurrence]) -> Vec<String> {
    let mut definitions: HashMap<String, Vec<usize>> = HashMap::new();
    let mut invocations: HashMap<String, Vec<usize>> = HashMap::new();
    collect_macro_path_uses(tokens, occurrences, &mut definitions, &mut invocations);
    let mut names: std::collections::HashSet<String> = definitions.into_keys().collect();
    collect_macro_definition_include_names(tokens, &mut names);
    let mut result: Vec<String> = names.into_iter().collect();
    result.sort();
    result
}

fn collect_macro_definition_include_names(tokens: &[TokenTree], names: &mut std::collections::HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "macro_rules")
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 2)
            && let Some(TokenTree::Group(group)) = tokens.get(index + 3)
        {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            if tokens_contain_include_macro(&body) {
                names.insert(ident_name(name));
            }
            collect_macro_definition_include_names(&body, names);
            index += 4;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_macro_definition_include_names(&group.stream().into_iter().collect::<Vec<_>>(), names);
        }
        index += 1;
    }
}

fn tokens_contain_include_macro(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident_name(ident);
            if matches!(name.as_str(), "include" | "include_str" | "include_bytes")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            {
                return true;
            }
            if matches!(name.as_str(), "std" | "core")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && let Some(TokenTree::Ident(macro_name)) = tokens.get(index + 3)
                && matches!(ident_name(macro_name).as_str(), "include" | "include_str" | "include_bytes")
                && matches!(tokens.get(index + 4), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            {
                return true;
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && tokens_contain_include_macro(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

fn collect_macro_path_uses(
    tokens: &[TokenTree],
    occurrences: &[CfgOccurrence],
    definitions: &mut HashMap<String, Vec<usize>>,
    invocations: &mut HashMap<String, Vec<usize>>,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "macro_rules")
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 2)
            && let Some(TokenTree::Group(group)) = tokens.get(index + 3)
        {
            let range = group.span().byte_range();
            let found = occurrences_within(occurrences, range.start, range.end, true);
            if !found.is_empty() {
                definitions.entry(ident_name(name)).or_default().extend(found);
            }
            index += 4;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
        {
            let range = group.span().byte_range();
            let found = occurrences_within(occurrences, range.start, range.end, true);
            if !found.is_empty() {
                invocations.entry(ident_name(ident)).or_default().extend(found);
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_macro_path_uses(&group.stream().into_iter().collect::<Vec<_>>(), occurrences, definitions, invocations);
        }
        index += 1;
    }
}

fn collect_macro_gate_definitions(
    tokens: &[TokenTree],
    by_start: &HashMap<usize, usize>,
    occurrences: &[CfgOccurrence],
    inherited_gates: &[usize],
    definitions: &mut HashMap<String, Vec<Vec<usize>>>,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if attribute_start(tokens, index).is_some() {
            let mut gates = inherited_gates.to_vec();
            let mut current = index;
            while let Some((group_index, _, start)) = attribute_start(tokens, current) {
                if let Some(occurrence_index) = by_start.get(&start)
                    && occurrences[*occurrence_index].is_cfg_gate()
                {
                    gates.push(*occurrence_index);
                }
                current = group_index + 1;
            }
            if matches!(tokens.get(current), Some(TokenTree::Ident(ident)) if ident_is(ident, "macro_rules"))
                && matches!(tokens.get(current + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Ident(name)) = tokens.get(current + 2)
                && matches!(tokens.get(current + 3), Some(TokenTree::Group(_)))
            {
                if !gates.is_empty() {
                    definitions.entry(ident_name(name)).or_default().push(gates);
                }
                index = current + 4;
                continue;
            }
            if let Some(brace_index) = inline_module_brace(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(brace_index) {
                    collect_macro_gate_definitions(
                        &group.stream().into_iter().collect::<Vec<_>>(),
                        by_start,
                        occurrences,
                        &gates,
                        definitions,
                    );
                }
                index = brace_index + 1;
                continue;
            }
            index = current;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "macro_rules")
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 2)
            && matches!(tokens.get(index + 3), Some(TokenTree::Group(_)))
        {
            if !inherited_gates.is_empty() {
                definitions
                    .entry(ident_name(name))
                    .or_default()
                    .push(inherited_gates.to_vec());
            }
            index += 4;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_macro_gate_definitions(
                &group.stream().into_iter().collect::<Vec<_>>(),
                by_start,
                occurrences,
                inherited_gates,
                definitions,
            );
        }
        index += 1;
    }
}

fn inline_module_brace(tokens: &[TokenTree], mut index: usize) -> Option<usize> {
    if matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "pub")) {
        index += 1;
        if matches!(tokens.get(index), Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Parenthesis)
        {
            index += 1;
        }
    }
    if !matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if ident_is(ident, "mod")) {
        return None;
    }
    index += 1;
    if !matches!(tokens.get(index), Some(TokenTree::Ident(_))) {
        return None;
    }
    index += 1;
    matches!(tokens.get(index), Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Brace)
        .then_some(index)
}
