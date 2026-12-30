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

//! Configuration widening for the DTO path guard's rustc probes.
//!
//! Responsible for: reading every tracked crate and generated source, finding every `cfg`,
//! `cfg_attr`, and `path` attribute (including macro metavariables), and producing cfg-widened
//! source overlays that enable every branch a real build could reach. Mutually exclusive `path`
//! alternatives on one item become separate overlay variants so rustc's first-attribute rule
//! cannot hide a second alternative. NOT responsible for: invoking rustc, path classification,
//! or crate metadata. Upstream: tracked source files. Downstream: the DTO path guard.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};

use super::cfg_risk::{
    collect_attributed_macro_names, collect_cfg_atoms, collect_cfg_expressions, collect_feature_mentions,
    collect_metavariable_macro_invocation_atoms, collect_metavariable_negated_invocations, contains_metavariable_attribute,
    risk_feature_sets,
};
use super::cfg_scan::{
    CfgOccurrence, collect_occurrences, collect_qualified_macro_edits, meta_predicate_occurrence, tokens_contain_ident,
};

#[derive(Clone, Default)]
pub(super) struct CrateProbePlan {
    pub(super) needs_normal: bool,
    pub(super) feature_sets: Vec<Vec<String>>,
    pub(super) extra_cfg_sets: Vec<Vec<String>>,
    pub(super) debug_variants: Vec<bool>,
    normal_overrides: Vec<HashMap<String, String>>,
    test_overrides: Vec<HashMap<String, String>>,
    normal_conservative: Vec<HashMap<String, String>>,
    test_conservative: Vec<HashMap<String, String>>,
    pub(super) errors: Vec<String>,
}

impl CrateProbePlan {
    pub(super) fn default_for(features: &[String]) -> Self {
        Self {
            needs_normal: false,
            feature_sets: vec![features.to_vec()],
            extra_cfg_sets: vec![Vec::new()],
            debug_variants: vec![true],
            normal_overrides: vec![HashMap::new()],
            test_overrides: vec![HashMap::new()],
            normal_conservative: Vec::new(),
            test_conservative: Vec::new(),
            errors: Vec::new(),
        }
    }

    pub(super) fn overrides_for(&self, test_cfg: bool) -> &[HashMap<String, String>] {
        if test_cfg {
            &self.test_overrides
        } else {
            &self.normal_overrides
        }
    }

    pub(super) fn conservative_for(&self, test_cfg: bool) -> &[HashMap<String, String>] {
        if test_cfg {
            &self.test_conservative
        } else {
            &self.normal_conservative
        }
    }
}

pub(super) fn crate_probe_plan(
    root: &Path,
    tracked_sources: &[String],
    generated_sources: &[String],
    extra_sources: &[String],
    crate_rel: &str,
    features: &[String],
) -> CrateProbePlan {
    let prefix = format!("{crate_rel}/");
    let mut sources = Vec::new();
    for relative in tracked_sources.iter().filter(|relative| relative.starts_with(&prefix)) {
        if let Ok(source) = fs::read_to_string(root.join(relative)) {
            sources.push((relative.clone(), source));
        }
    }
    for relative in generated_sources {
        if relative.starts_with("generated/dto/") && crate_rel != "crates/types" && !crate_rel.starts_with("generated/dto") {
            continue;
        }
        if let Ok(source) = fs::read_to_string(root.join(relative)) {
            sources.push((relative.clone(), source));
        }
    }
    for relative in extra_sources {
        let under_crate = relative.starts_with(&prefix);
        let under_generated =
            relative.starts_with("generated/") && !(relative.starts_with("generated/dto/") && crate_rel != "crates/types");
        if (!under_crate && !under_generated) || relative.ends_with(".rs") {
            continue;
        }
        if let Ok(source) = fs::read_to_string(root.join(relative)) {
            sources.push((relative.clone(), source));
        }
    }
    plan_for_sources(features, &sources)
}

pub(super) fn plan_for_sources(features: &[String], sources: &[(String, String)]) -> CrateProbePlan {
    let mut needs_normal = false;
    let mut macro_cfg_risk = false;
    let mut feature_mentions = HashSet::new();
    let mut cfg_atoms = BTreeSet::new();
    let mut cfg_expressions = Vec::new();
    let mut any_opaque = false;
    let mut mentions_debug_assertions = false;
    let mut errors = Vec::new();
    let mut normal_default = HashMap::new();
    let mut test_default = HashMap::new();
    let mut normal_extras: Vec<(String, Option<String>)> = Vec::new();
    let mut test_extras: Vec<(String, Option<String>)> = Vec::new();
    let mut conservative_normal_default = HashMap::new();
    let mut conservative_test_default = HashMap::new();
    let mut conservative_normal_extras: Vec<(String, Option<String>)> = Vec::new();
    let mut conservative_test_extras: Vec<(String, Option<String>)> = Vec::new();
    let attributed_macro_names = collect_attributed_macro_names(sources);
    for (relative, source) in sources {
        if !source.contains("cfg") && !source.contains("path") && !source.contains("include") && !source.contains('$') {
            continue;
        }
        let Ok(stream) = source.parse::<TokenStream>() else {
            continue;
        };
        let mut source_text = source.clone();
        let mut tokens: Vec<TokenTree> = stream.into_iter().collect();
        let qualified_edits = collect_qualified_macro_edits(&tokens);
        if !qualified_edits.is_empty()
            && let Some(rewritten) = apply_edits(source, qualified_edits)
            && let Ok(stream) = rewritten.parse::<TokenStream>()
        {
            source_text = rewritten;
            tokens = stream.into_iter().collect();
        }
        if contains_metavariable_attribute(&tokens) {
            macro_cfg_risk = true;
        }
        if tokens_contain_ident(&tokens, "debug_assertions") {
            mentions_debug_assertions = true;
        }
        collect_feature_mentions(&tokens, features, &mut feature_mentions);
        collect_cfg_atoms(&tokens, &mut cfg_atoms);
        collect_metavariable_macro_invocation_atoms(&tokens, &attributed_macro_names, &mut cfg_atoms);
        collect_cfg_expressions(&tokens, &mut cfg_expressions);
        let mut occurrences = Vec::new();
        let mut groups = Vec::new();
        collect_occurrences(&tokens, &mut occurrences, &mut groups, false, false);
        for (start, end, predicate, grouped) in collect_metavariable_negated_invocations(&tokens, &attributed_macro_names) {
            if occurrences
                .iter()
                .any(|occurrence| start < occurrence.end && occurrence.start < end)
            {
                continue;
            }
            occurrences.push(meta_predicate_occurrence(start, end, predicate, grouped));
        }
        for occurrence in &occurrences {
            if occurrence.multiple_path_attributes() {
                errors.push(format!(
                    "{relative}: cfg_attr applies multiple path attributes on one item; split them into separate attributes"
                ));
                break;
            }
        }
        if occurrences.iter().any(|occurrence| occurrence.opaque) {
            any_opaque = true;
            macro_cfg_risk = true;
        }
        for occurrence in &occurrences {
            if occurrence.test_polarity().1 {
                needs_normal = true;
            }
        }
        for test_cfg in [false, true] {
            for conservative in [false, true] {
                let mut contents = build_file_variants(&source_text, &occurrences, &groups, test_cfg, conservative);
                if source_text != *source {
                    for content in &mut contents {
                        if content.is_none() {
                            *content = Some(source_text.clone());
                        }
                    }
                }
                let (default_map, extras) = match (conservative, test_cfg) {
                    (false, false) => (&mut normal_default, &mut normal_extras),
                    (false, true) => (&mut test_default, &mut test_extras),
                    (true, false) => (&mut conservative_normal_default, &mut conservative_normal_extras),
                    (true, true) => (&mut conservative_test_default, &mut conservative_test_extras),
                };
                for (index, content) in contents.into_iter().enumerate() {
                    if index == 0 {
                        if let Some(content) = content {
                            default_map.insert(relative.clone(), content);
                        }
                    } else {
                        extras.push((relative.clone(), content));
                    }
                }
            }
        }
    }
    let normal_overrides = assemble_variants(normal_default, normal_extras);
    let test_overrides = assemble_variants(test_default, test_extras);
    let (normal_conservative, test_conservative) = if any_opaque {
        (
            assemble_variants(conservative_normal_default, conservative_normal_extras),
            assemble_variants(conservative_test_default, conservative_test_extras),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let (feature_sets, extra_cfg_sets, debug_variants) = if macro_cfg_risk {
        needs_normal = true;
        let extra_cfg_sets = if cfg_atoms.is_empty() {
            vec![Vec::new()]
        } else {
            vec![Vec::new(), cfg_atoms.into_iter().collect()]
        };
        let debug_variants = if mentions_debug_assertions {
            vec![true, false]
        } else {
            vec![true]
        };
        (
            risk_feature_sets(features, &feature_mentions, &cfg_expressions),
            extra_cfg_sets,
            debug_variants,
        )
    } else {
        (vec![features.to_vec()], vec![Vec::new()], vec![true])
    };
    CrateProbePlan {
        needs_normal,
        feature_sets,
        extra_cfg_sets,
        debug_variants,
        normal_overrides,
        test_overrides,
        normal_conservative,
        test_conservative,
        errors,
    }
}

pub(super) fn source_requires_standalone_probe(source: &str) -> bool {
    if !source.contains("path") && !source.contains("include") && !source.contains('$') {
        return false;
    }
    let Ok(stream) = source.parse::<TokenStream>() else {
        return false;
    };
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let mut occurrences = Vec::new();
    let mut groups = Vec::new();
    collect_occurrences(&tokens, &mut occurrences, &mut groups, false, false);
    if occurrences.iter().any(|occurrence| occurrence.produces_path()) {
        return true;
    }
    contains_metavariable_attribute(&tokens) || tokens_contain_include_macro(&tokens) || tokens_contain_out_of_line_mod(&tokens)
}

fn tokens_contain_out_of_line_mod(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident == "mod"
            && matches!(tokens.get(index + 1), Some(TokenTree::Ident(_)))
            && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ';')
        {
            return true;
        }
        if let TokenTree::Group(group) = &tokens[index]
            && tokens_contain_out_of_line_mod(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

fn tokens_contain_include_macro(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident.to_string();
            if matches!(name.as_str(), "include" | "include_str" | "include_bytes")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            {
                return true;
            }
            if matches!(name.as_str(), "std" | "core")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && matches!(tokens.get(index + 3), Some(TokenTree::Ident(macro_name))
                    if matches!(macro_name.to_string().as_str(), "include" | "include_str" | "include_bytes"))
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

fn assemble_variants(
    default_map: HashMap<String, String>,
    extras: Vec<(String, Option<String>)>,
) -> Vec<HashMap<String, String>> {
    let mut variants = vec![default_map];
    for (path, content) in extras {
        let mut map = variants[0].clone();
        match content {
            Some(content) => {
                map.insert(path, content);
            }
            None => {
                map.remove(&path);
            }
        }
        variants.push(map);
    }
    variants
}

fn build_file_variants(
    source: &str,
    occurrences: &[CfgOccurrence],
    groups: &[Vec<usize>],
    test_cfg: bool,
    conservative: bool,
) -> Vec<Option<String>> {
    let mut conflicts: Vec<Vec<usize>> = Vec::new();
    for group in groups {
        let active: Vec<usize> = group
            .iter()
            .copied()
            .filter(|index| !(conservative && occurrences[*index].opaque))
            .filter(|index| occurrence_active(&occurrences[*index], test_cfg))
            .collect();
        if active.len() >= 2 {
            conflicts.push(active);
        }
    }
    let mut choices_list = vec![vec![0usize; conflicts.len()]];
    for (group_index, active) in conflicts.iter().enumerate() {
        for alternative in 1..active.len() {
            let mut choices = vec![0usize; conflicts.len()];
            choices[group_index] = alternative;
            choices_list.push(choices);
        }
    }
    choices_list
        .into_iter()
        .map(|choices| apply_edits(source, edit_occurrences(occurrences, &conflicts, &choices, test_cfg, conservative)))
        .collect()
}

fn edit_occurrences(
    occurrences: &[CfgOccurrence],
    conflicts: &[Vec<usize>],
    choices: &[usize],
    test_cfg: bool,
    conservative: bool,
) -> Vec<(usize, usize, String)> {
    let mut edits = Vec::new();
    for (index, occurrence) in occurrences.iter().enumerate() {
        if conservative && occurrence.opaque {
            continue;
        }
        let mut disable = false;
        if let Some(group_index) = conflicts.iter().position(|group| group.contains(&index)) {
            let chosen = conflicts[group_index][choices[group_index]];
            if chosen != index {
                disable = true;
            }
        }
        if disable {
            edits.push((occurrence.start, occurrence.end, String::new()));
            continue;
        }
        if occurrence.is_path_attribute() {
            continue;
        }
        if occurrence_active(occurrence, test_cfg) {
            edits.push((occurrence.start, occurrence.end, occurrence.replacement()));
        }
    }
    edits
}

fn occurrence_active(occurrence: &CfgOccurrence, test_cfg: bool) -> bool {
    if occurrence.is_path_attribute() {
        return true;
    }
    let (positive_test, negative_test) = occurrence.test_polarity();
    if test_cfg {
        positive_test || !negative_test
    } else {
        negative_test || !positive_test
    }
}

fn apply_edits(source: &str, mut edits: Vec<(usize, usize, String)>) -> Option<String> {
    if edits.is_empty() {
        return None;
    }
    edits.sort_by_key(|(start, _, _)| std::cmp::Reverse(*start));
    let mut transformed = source.to_string();
    for (start, end, replacement) in edits {
        if start <= end && end <= transformed.len() && transformed.is_char_boundary(start) && transformed.is_char_boundary(end) {
            transformed.replace_range(start..end, &replacement);
        }
    }
    Some(transformed)
}
