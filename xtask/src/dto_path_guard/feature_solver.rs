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

//! Bounded cfg-expression feature-world solver for the DTO path guard.
//!
//! Responsible for: converting parsed cfg expressions over package features, searching feature
//! assignments that satisfy both truth polarities of each expression, enumerating exhaustive
//! worlds for small feature sets, and producing bounded partial-default and combination worlds.
//! NOT responsible for: parsing cfg syntax, rustc invocation, or path classification. Upstream:
//! `CfgExpr` values from `cfg_scan`/`cfg_risk` and package feature metadata. Downstream: `cfg.rs`,
//! `cfg_risk.rs`, `excluded_audit.rs`, and `dto_path_guard.rs`.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::cfg_scan::CfgExpr;

/// Default maximum number of worlds returned by the solver helpers.
pub(super) const MAX_FEATURE_WORLDS: usize = 64;

/// Hard bound on witness-driven world scaling; exceeding it fails closed.
pub(super) const MAX_FEATURE_WORLDS_HARD: usize = 2048;

/// Solver copy of `CfgExpr` with structural equality and hashing for deduplication.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum FeatureExpr {
    Test,
    Other,
    Atom { name: String, value: Option<String> },
    Feature(String),
    Any(Vec<FeatureExpr>),
    All(Vec<FeatureExpr>),
    Not(Box<FeatureExpr>),
}

impl FeatureExpr {
    pub(super) fn from_cfg(expression: &CfgExpr) -> Self {
        match expression {
            CfgExpr::Test => Self::Test,
            CfgExpr::Other => Self::Other,
            CfgExpr::Atom { name, value } => Self::Atom {
                name: name.clone(),
                value: value.clone(),
            },
            CfgExpr::Feature(feature) => Self::Feature(feature.clone()),
            CfgExpr::Any(children) => Self::Any(children.iter().map(Self::from_cfg).collect()),
            CfgExpr::All(children) => Self::All(children.iter().map(Self::from_cfg).collect()),
            CfgExpr::Not(child) => Self::Not(Box::new(Self::from_cfg(child))),
        }
    }

    pub(super) fn collect_features(&self, features: &mut HashSet<String>) {
        match self {
            Self::Feature(feature) => {
                features.insert(feature.clone());
            }
            Self::Not(child) => child.collect_features(features),
            Self::Any(children) | Self::All(children) => {
                for child in children {
                    child.collect_features(features);
                }
            }
            Self::Test | Self::Other | Self::Atom { .. } => {}
        }
    }

    fn has_features(&self) -> bool {
        let mut features = HashSet::new();
        self.collect_features(&mut features);
        !features.is_empty()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tri {
    False,
    True,
    Unknown,
}

fn eval_assigned(expression: &FeatureExpr, assignment: &HashMap<String, bool>) -> Tri {
    match expression {
        FeatureExpr::Feature(feature) => match assignment.get(feature) {
            Some(true) => Tri::True,
            Some(false) => Tri::False,
            None => Tri::Unknown,
        },
        FeatureExpr::Test | FeatureExpr::Other | FeatureExpr::Atom { .. } => Tri::Unknown,
        FeatureExpr::Not(child) => match eval_assigned(child, assignment) {
            Tri::True => Tri::False,
            Tri::False => Tri::True,
            Tri::Unknown => Tri::Unknown,
        },
        FeatureExpr::Any(children) => {
            let mut result = Tri::False;
            for child in children {
                result = match (result, eval_assigned(child, assignment)) {
                    (Tri::True, _) | (_, Tri::True) => Tri::True,
                    (Tri::Unknown, _) | (_, Tri::Unknown) => Tri::Unknown,
                    _ => Tri::False,
                };
            }
            result
        }
        FeatureExpr::All(children) => {
            let mut result = Tri::True;
            for child in children {
                result = match (result, eval_assigned(child, assignment)) {
                    (Tri::False, _) | (_, Tri::False) => Tri::False,
                    (Tri::Unknown, _) | (_, Tri::Unknown) => Tri::Unknown,
                    _ => Tri::True,
                };
            }
            result
        }
    }
}

/// Evaluates an expression over a concrete enabled feature set; non-feature leaves stay unknown.
#[cfg(test)]
pub(super) fn evaluate_feature_expr(expression: &FeatureExpr, enabled: &HashSet<String>) -> Option<bool> {
    let mut features = HashSet::new();
    expression.collect_features(&mut features);
    let assignment: HashMap<String, bool> = features
        .into_iter()
        .map(|feature| {
            let value = enabled.contains(&feature);
            (feature, value)
        })
        .collect();
    match eval_assigned(expression, &assignment) {
        Tri::True => Some(true),
        Tri::False => Some(false),
        Tri::Unknown => None,
    }
}

fn backtrack(
    expression: &FeatureExpr,
    variables: &[String],
    index: usize,
    target: bool,
    assignment: &mut HashMap<String, bool>,
    budget: &mut usize,
    exhausted: &mut bool,
) -> bool {
    if *budget == 0 {
        *exhausted = true;
        return false;
    }
    *budget -= 1;
    match eval_assigned(expression, assignment) {
        Tri::True => return target,
        Tri::False => return !target,
        Tri::Unknown => {}
    }
    let Some(variable) = variables.get(index) else {
        return false;
    };
    for value in [false, true] {
        assignment.insert(variable.clone(), value);
        if backtrack(expression, variables, index + 1, target, assignment, budget, exhausted) {
            return true;
        }
        if *exhausted {
            return false;
        }
        assignment.remove(variable);
    }
    false
}

fn solve_witness(
    expression: &FeatureExpr,
    variables: &[String],
    fixed_true: &HashSet<String>,
    target: bool,
) -> Result<Option<BTreeSet<String>>, ()> {
    let variables: Vec<String> = variables
        .iter()
        .filter(|variable| !fixed_true.contains(*variable))
        .cloned()
        .collect();
    let mut assignment = HashMap::new();
    for feature in fixed_true {
        assignment.insert(feature.clone(), true);
    }
    let mut budget = 4096usize;
    let mut exhausted = false;
    if !backtrack(expression, &variables, 0, target, &mut assignment, &mut budget, &mut exhausted) {
        return if exhausted { Err(()) } else { Ok(None) };
    }
    Ok(Some(
        variables
            .into_iter()
            .filter(|feature| assignment.get(feature) == Some(&true))
            .collect(),
    ))
}

fn push_candidate(ordered: &mut Vec<BTreeSet<String>>, seen: &mut HashSet<BTreeSet<String>>, candidate: BTreeSet<String>) {
    if seen.insert(candidate.clone()) {
        ordered.push(candidate);
    }
}

fn candidate_active_sets(
    relevant: &[String],
    default_members: &[String],
    expressions: &[FeatureExpr],
    max_sets: usize,
) -> Vec<BTreeSet<String>> {
    let relevant_set: HashSet<&str> = relevant.iter().map(String::as_str).collect();
    let empty_fixed = HashSet::new();
    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    for expression in expressions {
        let mut expression_features = HashSet::new();
        expression.collect_features(&mut expression_features);
        let mut variables: Vec<String> = expression_features
            .into_iter()
            .filter(|feature| relevant_set.contains(feature.as_str()))
            .collect();
        variables.sort();
        if variables.is_empty() {
            continue;
        }
        for target in [true, false] {
            if let Ok(Some(witness)) = solve_witness(expression, &variables, &empty_fixed, target) {
                push_candidate(&mut ordered, &mut seen, witness);
                if ordered.len() >= max_sets {
                    return ordered;
                }
            }
        }
    }
    let defaults: Vec<String> = default_members
        .iter()
        .filter(|feature| relevant_set.contains(feature.as_str()))
        .cloned()
        .collect();
    if defaults.len() <= 4 {
        for mask in 0usize..(1usize << defaults.len()) {
            let mut candidate = BTreeSet::new();
            for (index, feature) in defaults.iter().enumerate() {
                if mask & (1usize << index) != 0 {
                    candidate.insert(feature.clone());
                }
            }
            push_candidate(&mut ordered, &mut seen, candidate);
            if ordered.len() >= max_sets {
                return ordered;
            }
        }
    } else {
        let empty = BTreeSet::new();
        push_candidate(&mut ordered, &mut seen, empty);
        let all_defaults: BTreeSet<String> = defaults.iter().cloned().collect();
        push_candidate(&mut ordered, &mut seen, all_defaults.clone());
        for feature in &defaults {
            let mut single = BTreeSet::new();
            single.insert(feature.clone());
            push_candidate(&mut ordered, &mut seen, single);
            let mut without = all_defaults.clone();
            without.remove(feature);
            push_candidate(&mut ordered, &mut seen, without);
            if ordered.len() >= max_sets {
                return ordered;
            }
        }
    }
    let all_relevant: BTreeSet<String> = relevant.iter().cloned().collect();
    push_candidate(&mut ordered, &mut seen, BTreeSet::new());
    push_candidate(&mut ordered, &mut seen, all_relevant.clone());
    if ordered.len() >= max_sets {
        ordered.truncate(max_sets);
        return ordered;
    }
    for feature in relevant {
        let mut single = BTreeSet::new();
        single.insert(feature.clone());
        push_candidate(&mut ordered, &mut seen, single);
        let mut without = all_relevant.clone();
        without.remove(feature);
        push_candidate(&mut ordered, &mut seen, without);
        if ordered.len() >= max_sets {
            ordered.truncate(max_sets);
            return ordered;
        }
    }
    for left in 0..relevant.len() {
        for right in (left + 1)..relevant.len() {
            let mut without = all_relevant.clone();
            without.remove(&relevant[left]);
            without.remove(&relevant[right]);
            push_candidate(&mut ordered, &mut seen, without);
            if ordered.len() >= max_sets {
                ordered.truncate(max_sets);
                return ordered;
            }
        }
    }
    for left in 0..relevant.len() {
        for right in (left + 1)..relevant.len() {
            let mut pair = BTreeSet::new();
            pair.insert(relevant[left].clone());
            pair.insert(relevant[right].clone());
            push_candidate(&mut ordered, &mut seen, pair);
            if ordered.len() >= max_sets {
                ordered.truncate(max_sets);
                return ordered;
            }
        }
    }
    ordered.truncate(max_sets);
    ordered
}

fn normalized_world(features: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut world: Vec<String> = features.into_iter().collect();
    world.sort();
    world.dedup();
    world
}

fn push_world(worlds: &mut Vec<Vec<String>>, seen: &mut HashSet<Vec<String>>, world: Vec<String>, max_worlds: usize) -> bool {
    if seen.insert(world.clone()) {
        worlds.push(world);
    }
    worlds.len() >= max_worlds
}

/// Converts parsed cfg expressions into deduplicated feature-bearing solver predicates.
pub(super) fn feature_expressions(expressions: &[Option<CfgExpr>]) -> Vec<FeatureExpr> {
    let mut result = Vec::new();
    for expression in expressions.iter().flatten() {
        let converted = FeatureExpr::from_cfg(expression);
        if converted.has_features() && !result.contains(&converted) {
            result.push(converted);
        }
    }
    result
}

fn witness_active_sets(
    toggles: &[String],
    required: &HashSet<String>,
    expressions: &[FeatureExpr],
) -> Result<Vec<BTreeSet<String>>, String> {
    let toggle_set: HashSet<&str> = toggles.iter().map(String::as_str).collect();
    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    for expression in expressions {
        let mut expression_features = HashSet::new();
        expression.collect_features(&mut expression_features);
        let mut variables: Vec<String> = expression_features
            .iter()
            .filter(|feature| toggle_set.contains(feature.as_str()))
            .cloned()
            .collect();
        variables.sort();
        if variables.is_empty() {
            continue;
        }
        for target in [true, false] {
            match solve_witness(expression, &variables, required, target) {
                Ok(Some(witness)) => push_candidate(&mut ordered, &mut seen, witness),
                Ok(None) => {}
                Err(()) => {
                    return Err("feature cfg solver exhausted its budget while finding witness worlds".to_string());
                }
            }
        }
    }
    Ok(ordered)
}

/// Produces enabled-feature worlds covering both polarities of every expression plus partial
/// default-feature combinations. Witness worlds for every expression are emitted before
/// auxiliary default and combination worlds; exceeding the hard bound fails closed.
pub(super) fn enabled_feature_worlds_checked(
    package_features: &[String],
    default_features: &[String],
    required_features: &[String],
    relevant: &[String],
    expressions: &[FeatureExpr],
    max_worlds: usize,
) -> Result<Vec<Vec<String>>, String> {
    let package_set: HashSet<&str> = package_features.iter().map(String::as_str).collect();
    let mut toggle_set: BTreeSet<String> = relevant
        .iter()
        .filter(|feature| feature.as_str() != "default" && package_set.contains(feature.as_str()))
        .cloned()
        .collect();
    for expression in expressions {
        let mut expression_features = HashSet::new();
        expression.collect_features(&mut expression_features);
        for feature in expression_features {
            if feature != "default" && package_set.contains(feature.as_str()) {
                toggle_set.insert(feature);
            }
        }
    }
    let toggles: Vec<String> = toggle_set.into_iter().collect();
    let default_members: Vec<String> = default_features
        .iter()
        .filter(|feature| feature.as_str() != "default" && package_set.contains(feature.as_str()))
        .cloned()
        .collect();
    if toggles.len() <= 6 && (1usize << toggles.len()).saturating_mul(2) <= max_worlds {
        let active_sets: Vec<BTreeSet<String>> = (0usize..(1usize << toggles.len()))
            .map(|mask| {
                toggles
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| mask & (1usize << index) != 0)
                    .map(|(_, feature)| feature.clone())
                    .collect()
            })
            .collect();
        let mut worlds = Vec::new();
        let mut seen = HashSet::new();
        for active in active_sets {
            let bare: Vec<String> = required_features.iter().cloned().chain(active.iter().cloned()).collect();
            if push_world(&mut worlds, &mut seen, normalized_world(bare), max_worlds) {
                break;
            }
            let with_default: Vec<String> = required_features
                .iter()
                .cloned()
                .chain(default_features.iter().cloned())
                .chain(active.iter().cloned())
                .collect();
            if push_world(&mut worlds, &mut seen, normalized_world(with_default), max_worlds) {
                break;
            }
        }
        return Ok(worlds);
    }
    let required_set: HashSet<String> = required_features.iter().cloned().collect();
    let witness_sets = witness_active_sets(&toggles, &required_set, expressions)?;
    let witness_upper = witness_sets.len().saturating_mul(2);
    if witness_upper > MAX_FEATURE_WORLDS_HARD {
        return Err(format!(
            "feature cfg witness worlds ({witness_upper}) exceed the hard bound {MAX_FEATURE_WORLDS_HARD}"
        ));
    }
    let cap = if witness_upper <= max_worlds {
        max_worlds
    } else {
        witness_upper.saturating_add(max_worlds)
    }
    .min(MAX_FEATURE_WORLDS_HARD);
    let mut worlds = Vec::new();
    let mut seen = HashSet::new();
    let mut expected_witness_worlds = Vec::new();
    for active in &witness_sets {
        let bare: Vec<String> = required_features.iter().cloned().chain(active.iter().cloned()).collect();
        let bare = normalized_world(bare);
        expected_witness_worlds.push(bare.clone());
        push_world_capped(&mut worlds, &mut seen, bare, cap);
        let with_default: Vec<String> = required_features
            .iter()
            .cloned()
            .chain(default_features.iter().cloned())
            .chain(active.iter().cloned())
            .collect();
        push_world_capped(&mut worlds, &mut seen, normalized_world(with_default), cap);
    }
    for witness_world in &expected_witness_worlds {
        if !seen.contains(witness_world) {
            return Err(format!(
                "feature cfg solver could not include required witness world {}",
                witness_world.join(",")
            ));
        }
    }
    let remaining = cap.saturating_sub(worlds.len());
    if remaining > 0 {
        let max_aux_sets = remaining.div_ceil(2).min(max_worlds.max(8));
        let aux_sets = candidate_active_sets(&toggles, &default_members, &[], max_aux_sets);
        for active in aux_sets {
            if worlds.len() >= cap {
                break;
            }
            let bare: Vec<String> = required_features.iter().cloned().chain(active.iter().cloned()).collect();
            push_world_capped(&mut worlds, &mut seen, normalized_world(bare), cap);
            if worlds.len() >= cap {
                break;
            }
            let with_default: Vec<String> = required_features
                .iter()
                .cloned()
                .chain(default_features.iter().cloned())
                .chain(active.iter().cloned())
                .collect();
            push_world_capped(&mut worlds, &mut seen, normalized_world(with_default), cap);
        }
    }
    Ok(worlds)
}

/// Produces enabled-feature worlds covering both polarities of every expression plus partial
/// default-feature combinations. Each active set yields a default-feature world and a bare world.
pub(super) fn enabled_feature_worlds(
    package_features: &[String],
    default_features: &[String],
    required_features: &[String],
    relevant: &[String],
    expressions: &[FeatureExpr],
    max_worlds: usize,
) -> Vec<Vec<String>> {
    enabled_feature_worlds_checked(package_features, default_features, required_features, relevant, expressions, max_worlds)
        .unwrap_or_default()
}

fn push_world_capped(
    worlds: &mut Vec<Vec<String>>,
    seen: &mut HashSet<Vec<String>>,
    world: Vec<String>,
    max_worlds: usize,
) -> bool {
    if worlds.len() >= max_worlds {
        return true;
    }
    push_world(worlds, seen, world, max_worlds)
}

fn fallback_disable_world_count(relevant_len: usize) -> usize {
    let pairs = relevant_len.saturating_mul(relevant_len.saturating_sub(1)) / 2;
    2usize.saturating_add(relevant_len).saturating_add(pairs)
}

fn for_each_fallback_disable_world(package_features: &[String], relevant: &[String], mut visit: impl FnMut(Vec<String>) -> bool) {
    let without = |removed: &[&str]| -> Vec<String> {
        normalized_world(
            package_features
                .iter()
                .filter(|candidate| !removed.contains(&candidate.as_str()))
                .cloned(),
        )
    };
    if visit(normalized_world(package_features.iter().cloned())) {
        return;
    }
    for feature in relevant {
        if visit(without(&[feature.as_str()])) {
            return;
        }
    }
    for (left, first) in relevant.iter().enumerate() {
        for second in &relevant[left + 1..] {
            if visit(without(&[first.as_str(), second.as_str()])) {
                return;
            }
        }
    }
    let relevant_set: HashSet<&str> = relevant.iter().map(String::as_str).collect();
    visit(normalized_world(
        package_features
            .iter()
            .filter(|candidate| !relevant_set.contains(candidate.as_str()))
            .cloned(),
    ));
}

/// Probe worlds for macro-risk planning: small relevant sets enumerate every disable mask;
/// larger sets keep the bounded fallback masks plus solver witnesses, partial defaults, and pairs.
pub(super) fn risk_probe_worlds(
    package_features: &[String],
    default_features: &[String],
    relevant: &[String],
    expressions: &[FeatureExpr],
    max_worlds: usize,
) -> Vec<Vec<String>> {
    let package_set: HashSet<&str> = package_features.iter().map(String::as_str).collect();
    let mut toggles: Vec<String> = relevant
        .iter()
        .filter(|feature| feature.as_str() != "default" && package_set.contains(feature.as_str()))
        .cloned()
        .collect();
    toggles.sort();
    toggles.dedup();
    let default_members: Vec<String> = default_features
        .iter()
        .filter(|feature| feature.as_str() != "default" && package_set.contains(feature.as_str()))
        .cloned()
        .collect();
    let mut worlds = Vec::new();
    let mut seen = HashSet::new();
    if toggles.len() <= 6 && (1usize << toggles.len()) <= max_worlds {
        let relevant_set: HashSet<&str> = toggles.iter().map(String::as_str).collect();
        for mask in 0usize..(1usize << toggles.len()) {
            let world = normalized_world(
                package_features
                    .iter()
                    .filter(|feature| {
                        let name = feature.as_str();
                        !relevant_set.contains(name)
                            || mask & (1usize << toggles.iter().position(|f| f == name).unwrap_or(0)) == 0
                    })
                    .cloned(),
            );
            if push_world(&mut worlds, &mut seen, world, max_worlds) {
                return worlds;
            }
        }
        if !default_members.is_empty() {
            for world in
                enabled_feature_worlds(package_features, default_features, &[], &default_members, expressions, max_worlds)
            {
                if worlds.len() >= max_worlds || push_world(&mut worlds, &mut seen, world, max_worlds) {
                    return worlds;
                }
            }
        }
        return worlds;
    }
    let fallback_count = fallback_disable_world_count(toggles.len());
    let max_sets = max_worlds.saturating_sub(fallback_count.min(max_worlds)).max(8);
    let active_sets = candidate_active_sets(&toggles, &default_members, expressions, max_sets);
    let toggles_set: HashSet<&str> = toggles.iter().map(String::as_str).collect();
    for active in active_sets {
        let world = normalized_world(
            package_features
                .iter()
                .filter(|feature| !toggles_set.contains(feature.as_str()) || active.contains(feature.as_str()))
                .cloned(),
        );
        if push_world(&mut worlds, &mut seen, world, max_worlds) {
            return worlds;
        }
    }
    if !default_members.is_empty() {
        for world in enabled_feature_worlds(package_features, default_features, &[], &default_members, expressions, max_worlds) {
            if worlds.len() >= max_worlds || push_world(&mut worlds, &mut seen, world, max_worlds) {
                return worlds;
            }
        }
    }
    for_each_fallback_disable_world(package_features, &toggles, |world| {
        worlds.len() >= max_worlds || push_world(&mut worlds, &mut seen, world, max_worlds)
    });
    worlds
}
