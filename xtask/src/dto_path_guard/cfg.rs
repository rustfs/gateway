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

use proc_macro2::TokenTree;

use super::cfg_conflicts::{collect_macro_conflict_groups, collect_macro_definition_path_names, collect_macro_path_conflicts};
use super::cfg_risk::{
    collect_attributed_macro_names, collect_cfg_atoms, collect_cfg_expressions, collect_feature_mentions,
    collect_metavariable_macro_invocation_atoms, collect_metavariable_negated_invocations, contains_metavariable_attribute,
    has_shadow_macro_source, risk_feature_sets_with_defaults,
};
use super::cfg_scan::{
    CfgOccurrence, ConflictGroup, collect_occurrences, ident_name, meta_predicate_occurrence, tokens_contain_ident,
};
use super::feature_solver::{self, FeatureExpr};
use super::include_aliases::is_include_macro_alias;
use super::macro_invocations::{collect_local_macro_aliases, collect_macro_invocations};
use super::macro_rewrite::collect_qualified_macro_edits_with_env;
use super::source_scan::SourceHints;

const MAX_OVERLAY_VARIANTS: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct CrateProbePlan {
    pub(super) needs_normal: bool,
    pub(super) feature_sets: Vec<Vec<String>>,
    pub(super) extra_cfg_sets: Vec<Vec<String>>,
    pub(super) debug_variants: Vec<bool>,
    normal_overrides: Vec<HashMap<String, String>>,
    test_overrides: Vec<HashMap<String, String>>,
    normal_conservative: Vec<HashMap<String, String>>,
    test_conservative: Vec<HashMap<String, String>>,
    pub(super) narrow_overrides: HashMap<String, String>,
    pub(super) narrow_probe: bool,
    pub(super) errors: Vec<String>,
    package_features: Vec<String>,
    default_features: Vec<String>,
    narrow_relevant: Vec<String>,
    narrow_predicates: Vec<FeatureExpr>,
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
            narrow_overrides: HashMap::new(),
            narrow_probe: false,
            errors: Vec::new(),
            package_features: features.to_vec(),
            default_features: Vec::new(),
            narrow_relevant: Vec::new(),
            narrow_predicates: Vec::new(),
        }
    }

    pub(super) fn narrow_feature_worlds(&self, required_features: &[String]) -> Vec<Vec<String>> {
        feature_solver::enabled_feature_worlds(
            &self.package_features,
            &self.default_features,
            required_features,
            &self.narrow_relevant,
            &self.narrow_predicates,
            feature_solver::MAX_FEATURE_WORLDS,
        )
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

#[allow(clippy::too_many_arguments)] // Crate plan threads sources and workspace-level facts explicitly.
pub(super) fn crate_probe_plan(
    root: &Path,
    tracked_sources: &[String],
    generated_sources: &[String],
    extra_sources: &[String],
    crate_rel: &str,
    own_package: Option<&str>,
    features: &[String],
    default_features: &[String],
    external_template_shadows: &HashSet<String>,
    global_sources: &[String],
    proc_macro_risks: &super::proc_macro_risk::ProcMacroRisks,
    dependency_roots: &[(String, String)],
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
    let mut global_pairs = Vec::new();
    for relative in global_sources {
        if let Ok(source) = fs::read_to_string(root.join(relative)) {
            global_pairs.push((relative.clone(), source));
        }
    }
    plan_for_sources_with(
        features,
        default_features,
        &sources,
        false,
        external_template_shadows,
        &global_pairs,
        proc_macro_risks,
        dependency_roots,
        own_package,
    )
}

#[cfg(test)]
pub(super) fn plan_for_sources(features: &[String], sources: &[(String, String)]) -> CrateProbePlan {
    plan_for_sources_with_with_defaults(features, &[], sources)
}

#[cfg(test)]
pub(super) fn plan_for_sources_with_defaults(
    features: &[String],
    default_features: &[String],
    sources: &[(String, String)],
) -> CrateProbePlan {
    plan_for_sources_with_with_defaults(features, default_features, sources)
}

#[cfg(test)]
fn plan_for_sources_with_with_defaults(
    features: &[String],
    default_features: &[String],
    sources: &[(String, String)],
) -> CrateProbePlan {
    plan_for_sources_with(
        features,
        default_features,
        sources,
        false,
        &HashSet::new(),
        &[],
        &Default::default(),
        &[],
        None,
    )
}

#[cfg(test)]
pub(super) fn plan_for_sources_forced(features: &[String], sources: &[(String, String)]) -> CrateProbePlan {
    plan_for_sources_with(features, &[], sources, true, &HashSet::new(), &[], &Default::default(), &[], None)
}

#[allow(clippy::too_many_arguments)] // Crate plan threads sources and workspace-level facts explicitly.
fn plan_for_sources_with(
    features: &[String],
    default_features: &[String],
    sources: &[(String, String)],
    forced: bool,
    external_template_shadows: &HashSet<String>,
    global_sources: &[(String, String)],
    proc_macro_risks: &super::proc_macro_risk::ProcMacroRisks,
    dependency_roots: &[(String, String)],
    own_package: Option<&str>,
) -> CrateProbePlan {
    let mut needs_normal = false;
    let mut macro_cfg_risk = false;
    let mut feature_mentions = HashSet::new();
    let mut cfg_atoms = BTreeSet::new();
    let mut cfg_expressions = Vec::new();
    let mut any_opaque = false;
    let mut mentions_debug_assertions = false;
    let mut errors = Vec::new();
    let narrow_probe = sources.iter().any(|(_, source)| has_shadow_macro_source(source));
    let mut normal_default = HashMap::new();
    let mut test_default = HashMap::new();
    let mut normal_extras: Vec<(String, Vec<Option<String>>)> = Vec::new();
    let mut test_extras: Vec<(String, Vec<Option<String>>)> = Vec::new();
    let mut conservative_normal_default = HashMap::new();
    let mut conservative_test_default = HashMap::new();
    let mut conservative_normal_extras: Vec<(String, Vec<Option<String>>)> = Vec::new();
    let mut conservative_test_extras: Vec<(String, Vec<Option<String>>)> = Vec::new();
    let mut narrow_overrides = HashMap::new();
    let attributed_macro_names = match collect_attributed_macro_names(sources) {
        Ok(names) => names,
        Err(error) => {
            errors.push(error);
            BTreeSet::new()
        }
    };
    let macro_guard_facts = super::macro_guard::collect_macro_guard_facts(sources, external_template_shadows);
    for error in &macro_guard_facts.errors {
        if !errors.contains(error) {
            errors.push(error.clone());
        }
    }
    if !global_sources.is_empty() {
        let global_facts = super::macro_guard::collect_macro_guard_facts(global_sources, external_template_shadows);
        for error in &global_facts.errors {
            if !errors.contains(error) {
                errors.push(error.clone());
            }
        }
        for (relative, source) in global_sources {
            let hints = SourceHints::scan(source);
            if let Ok(tokens) = super::rust_source::tokenize(source) {
                if let Some(detail) = super::macro_guard::macro_path_synthesis_error(&tokens, hints, &global_facts) {
                    errors.push(format!("{relative}: {detail}"));
                }
                if let Some(detail) = super::proc_macro_risk::proc_macro_synthesis_error_with_polarity(
                    &tokens,
                    proc_macro_risks,
                    dependency_roots,
                    super::proc_macro_risk::source_proc_macro_polarity(relative),
                ) {
                    errors.push(format!("{relative}: {detail}"));
                }
            } else {
                errors.push(format!("{relative}: cannot tokenize Rust source"));
            }
        }
    }
    let mut invoked_macro_names = HashSet::new();
    let mut skipped_macro_sources: Vec<(&str, &str)> = Vec::new();
    let mut deferred_definition_errors: Vec<(String, String)> = Vec::new();
    let module_alias_envs = super::module_scope::module_alias_environments(sources);
    let empty_alias_env = HashMap::new();
    for (relative, source) in sources {
        let hints = if forced {
            SourceHints::all()
        } else {
            SourceHints::scan(source)
        };
        let calls_attributed_macro = !attributed_macro_names.is_empty()
            && hints.macro_invocation
            && attributed_macro_names.iter().any(|name| source.contains(name.as_str()));
        let calls_risky_macro = hints.macro_invocation
            && macro_guard_facts
                .metavariable_macros
                .iter()
                .any(|name| source.contains(name.as_str()));
        let env_has_include_alias = module_alias_envs
            .get(relative)
            .is_some_and(|env| env.values().any(|value| is_include_macro_alias(value)));
        if !forced
            && !hints.needs_plan()
            && !hints.qualified_macro_invocation
            && !calls_attributed_macro
            && !calls_risky_macro
            && !env_has_include_alias
            && proc_macro_risks.is_empty()
        {
            // A skipped file can still name a macro defined elsewhere; its invocation names
            // must stay in `invoked_macro_names` so a defined-but-uninvoked check is accurate.
            if hints.macro_invocation {
                skipped_macro_sources.push((relative.as_str(), source.as_str()));
            }
            continue;
        }
        let mut tokens = match super::rust_source::tokenize(source) {
            Ok(tokens) => tokens,
            Err(error) => {
                errors.push(format!("{relative}: cannot tokenize Rust source: {error}"));
                continue;
            }
        };
        if let Some(detail) = super::proc_macro_risk::proc_macro_synthesis_error_with_context(
            &tokens,
            proc_macro_risks,
            dependency_roots,
            super::proc_macro_risk::source_proc_macro_polarity(relative),
            own_package,
        ) {
            errors.push(format!("{relative}: {detail}"));
        }
        let has_cfg_syntax = hints.has_cfg_syntax();
        let has_include = hints.include;
        let has_macro_rules = hints.macro_rules;
        let mut source_text = source.clone();
        if hints.macro_invocation {
            let local_macro_aliases = collect_local_macro_aliases(&tokens);
            collect_macro_invocations(&tokens, &local_macro_aliases, &macro_guard_facts.macro_defs, &mut invoked_macro_names);
        }
        let qualified_edits = if has_include || hints.qualified_macro_invocation || env_has_include_alias {
            collect_qualified_macro_edits_with_env(&tokens, module_alias_envs.get(relative).unwrap_or(&empty_alias_env))
        } else {
            Vec::new()
        };
        if !qualified_edits.is_empty()
            && let Some(rewritten) = apply_edits(source, qualified_edits)
        {
            match super::rust_source::tokenize(&rewritten) {
                Ok(rewritten_tokens) => {
                    source_text = rewritten;
                    tokens = rewritten_tokens;
                }
                Err(error) => {
                    errors.push(format!("{relative}: cannot tokenize rewritten Rust source: {error}"));
                    continue;
                }
            }
        }
        if source_text != *source {
            narrow_overrides.insert(relative.clone(), source_text.clone());
        }
        if (hints.dollar || hints.cfg) && contains_metavariable_attribute(&tokens) {
            macro_cfg_risk = true;
        }
        if hints.debug_assertions && tokens_contain_ident(&tokens, "debug_assertions") {
            mentions_debug_assertions = true;
        }
        if !features.is_empty() {
            collect_feature_mentions(&tokens, features, &mut feature_mentions);
        }
        collect_metavariable_macro_invocation_atoms(&tokens, &attributed_macro_names, &mut cfg_atoms);
        let mut occurrences = Vec::new();
        let mut groups = Vec::new();
        if has_cfg_syntax {
            collect_cfg_atoms(&tokens, &mut cfg_atoms);
            collect_cfg_expressions(&tokens, &mut cfg_expressions);
            collect_occurrences(&tokens, &mut occurrences, &mut groups, false, false);
            collect_macro_conflict_groups(&tokens, &occurrences, &mut groups);
            collect_macro_path_conflicts(&tokens, &occurrences, &mut groups);
        }
        if !attributed_macro_names.is_empty() {
            for (start, end, predicate, grouped) in collect_metavariable_negated_invocations(&tokens, &attributed_macro_names) {
                if occurrences
                    .iter()
                    .any(|occurrence| start < occurrence.end && occurrence.start < end)
                {
                    continue;
                }
                occurrences.push(meta_predicate_occurrence(start, end, predicate, grouped));
            }
        }
        if occurrences
            .iter()
            .any(|occurrence| occurrence.opaque && occurrence.produces_path())
        {
            errors.push(format!(
                "{relative}: path-producing attribute inside a macro_rules! body or macro invocation is not supported; write the attribute directly on the module"
            ));
        }
        if let Some(detail) = super::macro_guard::macro_path_synthesis_error(&tokens, hints, &macro_guard_facts) {
            errors.push(format!("{relative}: {detail}"));
        }
        for occurrence in &occurrences {
            if occurrence.multiple_path_attributes() {
                errors.push(format!(
                    "{relative}: cfg_attr applies multiple path attributes on one item; split them into separate attributes"
                ));
                break;
            }
        }
        if !occurrences.is_empty() || (has_macro_rules && has_include) {
            for name in collect_macro_definition_path_names(&tokens, &occurrences) {
                deferred_definition_errors.push((relative.clone(), name));
            }
        }
        if occurrences.iter().any(|occurrence| occurrence.opaque) {
            any_opaque = true;
            macro_cfg_risk = true;
        }
        for occurrence in &occurrences {
            if occurrence.requires_normal_probe() {
                needs_normal = true;
            }
        }
        if !occurrences.is_empty() || !groups.is_empty() || source_text != *source {
            for test_cfg in [false, true] {
                for conservative in [false, true] {
                    let mut contents = match build_file_variants(&source_text, &occurrences, &groups, test_cfg, conservative) {
                        Ok(contents) => contents,
                        Err(error) => {
                            errors.push(format!("{relative}: {error}"));
                            continue;
                        }
                    };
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
                    let mut contents = contents.into_iter();
                    if let Some(Some(content)) = contents.next() {
                        default_map.insert(relative.clone(), content);
                    }
                    let alternatives: Vec<Option<String>> = contents.collect();
                    if !alternatives.is_empty() {
                        extras.push((relative.clone(), alternatives));
                    }
                }
            }
        }
    }
    if !deferred_definition_errors.is_empty() {
        for (relative, source) in skipped_macro_sources {
            match super::rust_source::tokenize(source) {
                Ok(tokens) => {
                    let local_macro_aliases = collect_local_macro_aliases(&tokens);
                    collect_macro_invocations(
                        &tokens,
                        &local_macro_aliases,
                        &macro_guard_facts.macro_defs,
                        &mut invoked_macro_names,
                    );
                }
                Err(error) => errors.push(format!("{relative}: cannot tokenize Rust source: {error}")),
            }
        }
    }
    for (relative, name) in deferred_definition_errors {
        if !invoked_macro_names.contains(&name) {
            errors.push(format!(
                "{relative}: macro_rules! {name} is never invoked and its body contains a path attribute; remove it or invoke it so the compiler probes its dependency"
            ));
        }
    }
    let collect_variants = |result: Result<Vec<HashMap<String, String>>, String>, errors: &mut Vec<String>| match result {
        Ok(variants) => variants,
        Err(error) => {
            errors.push(error);
            Vec::new()
        }
    };
    let normal_overrides = collect_variants(assemble_variants(normal_default, normal_extras), &mut errors);
    let test_overrides = collect_variants(assemble_variants(test_default, test_extras), &mut errors);
    let (normal_conservative, test_conservative) = if any_opaque {
        (
            collect_variants(assemble_variants(conservative_normal_default, conservative_normal_extras), &mut errors),
            collect_variants(assemble_variants(conservative_test_default, conservative_test_extras), &mut errors),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    if narrow_probe {
        needs_normal = true;
    }
    let narrow_predicates = feature_solver::feature_expressions(&cfg_expressions);
    let mut narrow_relevant_set: HashSet<String> = feature_mentions
        .iter()
        .filter(|feature| features.contains(feature) && feature.as_str() != "default")
        .cloned()
        .collect();
    for predicate in &narrow_predicates {
        let mut predicate_features = HashSet::new();
        predicate.collect_features(&mut predicate_features);
        for feature in predicate_features {
            if features.contains(&feature) && feature != "default" {
                narrow_relevant_set.insert(feature);
            }
        }
    }
    let mut narrow_relevant: Vec<String> = narrow_relevant_set.into_iter().collect();
    narrow_relevant.sort();
    let debug_variants = if mentions_debug_assertions || narrow_probe {
        vec![true, false]
    } else {
        vec![true]
    };
    let (feature_sets, extra_cfg_sets) = if macro_cfg_risk {
        needs_normal = true;
        let extra_cfg_sets = if cfg_atoms.is_empty() {
            vec![Vec::new()]
        } else {
            vec![Vec::new(), cfg_atoms.into_iter().collect()]
        };
        (
            risk_feature_sets_with_defaults(features, default_features, &feature_mentions, &cfg_expressions),
            extra_cfg_sets,
        )
    } else {
        (vec![features.to_vec()], vec![Vec::new()])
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
        narrow_overrides,
        narrow_probe,
        errors,
        package_features: features.to_vec(),
        default_features: default_features.to_vec(),
        narrow_relevant,
        narrow_predicates,
    }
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

pub(super) fn source_requires_standalone_probe(source: &str) -> Result<bool, String> {
    if !source.contains("path")
        && !source.contains("include")
        && !source.contains('$')
        && !source.contains("mod")
        && !source.contains("cfg")
    {
        return Ok(false);
    }
    let tokens = super::rust_source::tokenize(source)?;
    let mut occurrences = Vec::new();
    let mut groups = Vec::new();
    collect_occurrences(&tokens, &mut occurrences, &mut groups, false, false);
    if occurrences.iter().any(|occurrence| occurrence.produces_path()) {
        return Ok(true);
    }
    Ok(contains_metavariable_attribute(&tokens)
        || tokens_contain_include_macro(&tokens, &HashMap::new())
        || tokens_contain_out_of_line_mod(&tokens))
}

fn tokens_contain_include_macro(tokens: &[TokenTree], inherited_aliases: &HashMap<String, String>) -> bool {
    let mut aliases = inherited_aliases.clone();
    super::include_aliases::collect_include_aliases(tokens, &mut aliases);
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident_name(ident);
            if matches!(name.as_str(), "include" | "include_str" | "include_bytes")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            {
                return true;
            }
            if aliases
                .get(&name)
                .is_some_and(|original| matches!(original.as_str(), "include" | "include_str" | "include_bytes"))
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            {
                return true;
            }
            if matches!(name.as_str(), "std" | "core")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && matches!(tokens.get(index + 3), Some(TokenTree::Ident(macro_name))
                    if matches!(ident_name(macro_name).as_str(), "include" | "include_str" | "include_bytes"))
                && matches!(tokens.get(index + 4), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            {
                return true;
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && tokens_contain_include_macro(&group.stream().into_iter().collect::<Vec<_>>(), &aliases)
        {
            return true;
        }
        index += 1;
    }
    false
}

fn assemble_variants(
    default_map: HashMap<String, String>,
    extras: Vec<(String, Vec<Option<String>>)>,
) -> Result<Vec<HashMap<String, String>>, String> {
    let mut variants = vec![default_map];
    for (path, alternatives) in extras {
        if alternatives.is_empty() {
            continue;
        }
        let factor = alternatives.len() + 1;
        if variants.len().saturating_mul(factor) > MAX_OVERLAY_VARIANTS {
            return Err("too many cfg/path overlay combinations".to_string());
        }
        let mut next = Vec::with_capacity(variants.len() * factor);
        for base in &variants {
            next.push(base.clone());
            for content in &alternatives {
                let mut map = base.clone();
                match content {
                    Some(content) => {
                        map.insert(path.clone(), content.clone());
                    }
                    None => {
                        map.remove(&path);
                    }
                }
                next.push(map);
            }
        }
        variants = next;
    }
    Ok(variants)
}

fn build_file_variants(
    source: &str,
    occurrences: &[CfgOccurrence],
    groups: &[ConflictGroup],
    test_cfg: bool,
    conservative: bool,
) -> Result<Vec<Option<String>>, String> {
    let mut conflicts: Vec<(Vec<Vec<usize>>, bool)> = Vec::new();
    for group in groups {
        let active_alternatives: Vec<Vec<usize>> = group
            .alternatives
            .iter()
            .filter(|alternative| {
                alternative.iter().all(|index| {
                    !(conservative && occurrences[*index].opaque) && occurrence_active(&occurrences[*index], test_cfg)
                })
            })
            .cloned()
            .collect();
        if active_alternatives.len() >= 2 {
            conflicts.push((active_alternatives, group.disable_with_cfg));
        }
    }
    let mut choices_list = vec![Vec::<usize>::new()];
    for (active, _) in &conflicts {
        if choices_list.len().saturating_mul(active.len()) > MAX_OVERLAY_VARIANTS {
            return Err("too many mutually exclusive cfg/path variants".to_string());
        }
        let mut next = Vec::with_capacity(choices_list.len() * active.len());
        for base in &choices_list {
            for alternative in 0..active.len() {
                let mut choices = base.clone();
                choices.push(alternative);
                next.push(choices);
            }
        }
        choices_list = next;
    }
    Ok(choices_list
        .into_iter()
        .map(|choices| apply_edits(source, edit_occurrences(occurrences, &conflicts, &choices, test_cfg, conservative)))
        .collect())
}

fn edit_occurrences(
    occurrences: &[CfgOccurrence],
    conflicts: &[(Vec<Vec<usize>>, bool)],
    choices: &[usize],
    test_cfg: bool,
    conservative: bool,
) -> Vec<(usize, usize, String)> {
    let mut delete_disabled = HashSet::new();
    let mut cfg_disabled = HashSet::new();
    for ((alternatives, disable_with_cfg), choice) in conflicts.iter().zip(choices) {
        for (alternative_index, alternative) in alternatives.iter().enumerate() {
            if alternative_index == *choice {
                continue;
            }
            for index in alternative {
                if *disable_with_cfg {
                    cfg_disabled.insert(*index);
                } else {
                    delete_disabled.insert(*index);
                }
            }
        }
    }
    let mut edits = Vec::new();
    for (index, occurrence) in occurrences.iter().enumerate() {
        if conservative && occurrence.opaque {
            continue;
        }
        if delete_disabled.contains(&index) {
            edits.push((occurrence.start, occurrence.end, String::new()));
            continue;
        }
        if cfg_disabled.contains(&index) {
            edits.push((occurrence.start, occurrence.end, occurrence.disabled_replacement()));
            continue;
        }
        if occurrence.is_path_attribute() {
            continue;
        }
        if occurrence_active(occurrence, test_cfg) && occurrence.has_effective_attribute(test_cfg) {
            edits.push((occurrence.start, occurrence.end, occurrence.replacement(test_cfg)));
        }
    }
    edits
}

fn occurrence_active(occurrence: &CfgOccurrence, test_cfg: bool) -> bool {
    occurrence.can_be_active(test_cfg)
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
