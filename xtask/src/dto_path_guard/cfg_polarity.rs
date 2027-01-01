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

//! Test-polarity evaluation for cfg predicates in the DTO path guard.
//!
//! Responsible for: deciding whether a parsed cfg predicate should be widened in a given test or
//! normal probe, including dead-branch widening when the predicate is false independent of test
//! polarity. NOT responsible for: token scanning, overlay rewriting, or rustc invocation. Upstream:
//! parsed cfg expressions from `cfg_scan`. Downstream: `cfg_scan` overlay decisions.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use super::cfg_scan::CfgExpr;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CfgTruth {
    False,
    Unknown,
    True,
}

const CFG_SAT_BUDGET: usize = 4096;

fn cfg_variable_key(expression: &CfgExpr) -> Option<String> {
    match expression {
        CfgExpr::Test => Some("#test".to_string()),
        CfgExpr::Other => Some("#other".to_string()),
        CfgExpr::Feature(name) => Some(format!("#feature:{name}")),
        CfgExpr::Atom { name, value } => Some(match value {
            Some(value) => format!("#atom:{name}={value}"),
            None => format!("#atom:{name}"),
        }),
        CfgExpr::Any(_) | CfgExpr::All(_) | CfgExpr::Not(_) => None,
    }
}

fn collect_cfg_variables(expression: &CfgExpr, variables: &mut std::collections::BTreeSet<String>) {
    match expression {
        CfgExpr::Not(child) => collect_cfg_variables(child, variables),
        CfgExpr::Any(children) | CfgExpr::All(children) => {
            for child in children {
                collect_cfg_variables(child, variables);
            }
        }
        leaf => {
            if let Some(key) = cfg_variable_key(leaf) {
                variables.insert(key);
            }
        }
    }
}

fn eval_cfg_tri(expression: &CfgExpr, fixed: &HashMap<String, bool>, assignment: &HashMap<String, bool>) -> CfgTruth {
    let lookup = |key: &str| match fixed.get(key).or_else(|| assignment.get(key)) {
        Some(true) => CfgTruth::True,
        Some(false) => CfgTruth::False,
        None => CfgTruth::Unknown,
    };
    match expression {
        CfgExpr::Test => lookup("#test"),
        CfgExpr::Other => lookup("#other"),
        CfgExpr::Feature(name) => lookup(&format!("#feature:{name}")),
        CfgExpr::Atom { name, value } => {
            let key = match value {
                Some(value) => format!("#atom:{name}={value}"),
                None => format!("#atom:{name}"),
            };
            lookup(&key)
        }
        CfgExpr::Not(child) => match eval_cfg_tri(child, fixed, assignment) {
            CfgTruth::True => CfgTruth::False,
            CfgTruth::False => CfgTruth::True,
            CfgTruth::Unknown => CfgTruth::Unknown,
        },
        CfgExpr::Any(children) => {
            let mut result = CfgTruth::False;
            for child in children {
                result = match (result, eval_cfg_tri(child, fixed, assignment)) {
                    (CfgTruth::True, _) | (_, CfgTruth::True) => CfgTruth::True,
                    (CfgTruth::Unknown, _) | (_, CfgTruth::Unknown) => CfgTruth::Unknown,
                    _ => CfgTruth::False,
                };
            }
            result
        }
        CfgExpr::All(children) => {
            let mut result = CfgTruth::True;
            for child in children {
                result = match (result, eval_cfg_tri(child, fixed, assignment)) {
                    (CfgTruth::False, _) | (_, CfgTruth::False) => CfgTruth::False,
                    (CfgTruth::Unknown, _) | (_, CfgTruth::Unknown) => CfgTruth::Unknown,
                    _ => CfgTruth::True,
                };
            }
            result
        }
    }
}

fn sat_dfs(
    expression: &CfgExpr,
    variables: &[String],
    index: usize,
    fixed: &HashMap<String, bool>,
    assignment: &mut HashMap<String, bool>,
    want: bool,
    budget: &mut usize,
) -> Option<bool> {
    match eval_cfg_tri(expression, fixed, assignment) {
        CfgTruth::True => return Some(want),
        CfgTruth::False => return Some(!want),
        CfgTruth::Unknown => {}
    }
    let Some(variable) = variables.get(index) else {
        return Some(false);
    };
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    for value in [false, true] {
        assignment.insert(variable.clone(), value);
        match sat_dfs(expression, variables, index + 1, fixed, assignment, want, budget) {
            Some(true) => return Some(true),
            None => return None,
            Some(false) => {}
        }
        assignment.remove(variable);
    }
    Some(false)
}

/// Returns `Some(true)` when an assignment satisfies `expression == want`, `Some(false)` when the
/// opposite is proven, and `None` when the bounded search could not decide.
fn cfg_satisfiability(expression: &CfgExpr, want: bool, fixed: &HashMap<String, bool>) -> Option<bool> {
    let mut all_variables = std::collections::BTreeSet::new();
    collect_cfg_variables(expression, &mut all_variables);
    let variables: Vec<String> = all_variables
        .into_iter()
        .filter(|variable| !fixed.contains_key(variable))
        .collect();
    let mut assignment = HashMap::new();
    let mut budget = CFG_SAT_BUDGET;
    sat_dfs(expression, &variables, 0, fixed, &mut assignment, want, &mut budget)
}

/// True when no assignment of `test`, target atoms, and feature leaves can satisfy the expression.
pub(super) fn expression_never_true(expression: &CfgExpr) -> bool {
    cfg_satisfiability(expression, true, &HashMap::new()) == Some(false)
}

/// True when every assignment of `test`, target atoms, and feature leaves satisfies the expression.
pub(super) fn expression_always_true(expression: &CfgExpr) -> bool {
    cfg_satisfiability(expression, false, &HashMap::new()) == Some(false)
}

/// Evaluates `expression` in the fixed `test`/`debug_assertions` world while every other cfg leaf
/// remains freely variable. Returns `Some(true)` when definitely active, `Some(false)` when
/// definitely inactive, and `None` when the answer depends on unknown atoms or features.
pub(super) fn expression_world_truth(expression: &CfgExpr, test_build: bool, debug_assertions: bool) -> Option<bool> {
    let mut fixed = HashMap::new();
    fixed.insert("#test".to_string(), test_build);
    fixed.insert("#atom:debug_assertions".to_string(), debug_assertions);
    let can_true = cfg_satisfiability(expression, true, &fixed);
    let can_false = cfg_satisfiability(expression, false, &fixed);
    match (can_true, can_false) {
        (Some(false), _) => Some(false),
        (_, Some(false)) => Some(true),
        _ => None,
    }
}

fn evaluate_cfg(
    expression: &CfgExpr,
    test_cfg: bool,
    features: Option<&HashSet<String>>,
    target: Option<&TargetCfg>,
) -> CfgTruth {
    match expression {
        CfgExpr::Test => {
            if test_cfg {
                CfgTruth::True
            } else {
                CfgTruth::False
            }
        }
        CfgExpr::Feature(name) => match features {
            Some(features) if features.contains(name) => CfgTruth::True,
            Some(_) => CfgTruth::False,
            None => CfgTruth::Unknown,
        },
        CfgExpr::Atom { name, value } => match target {
            Some(target) => target.atom_truth(name, value.as_deref(), None),
            None => CfgTruth::Unknown,
        },
        CfgExpr::Other => CfgTruth::Unknown,
        CfgExpr::Not(child) => match evaluate_cfg(child, test_cfg, features, target) {
            CfgTruth::False => CfgTruth::True,
            CfgTruth::True => CfgTruth::False,
            CfgTruth::Unknown => CfgTruth::Unknown,
        },
        CfgExpr::Any(children) => {
            let mut result = CfgTruth::False;
            for child in children {
                result = match (result, evaluate_cfg(child, test_cfg, features, target)) {
                    (CfgTruth::True, _) | (_, CfgTruth::True) => CfgTruth::True,
                    (CfgTruth::Unknown, _) | (_, CfgTruth::Unknown) => CfgTruth::Unknown,
                    _ => CfgTruth::False,
                };
            }
            result
        }
        CfgExpr::All(children) => {
            let mut result = CfgTruth::True;
            for child in children {
                result = match (result, evaluate_cfg(child, test_cfg, features, target)) {
                    (CfgTruth::False, _) | (_, CfgTruth::False) => CfgTruth::False,
                    (CfgTruth::Unknown, _) | (_, CfgTruth::Unknown) => CfgTruth::Unknown,
                    _ => CfgTruth::True,
                };
            }
            result
        }
    }
}

fn expression_test_polarity(expression: &CfgExpr) -> (bool, bool) {
    fn walk(expression: &CfgExpr, negated: bool) -> (bool, bool) {
        match expression {
            CfgExpr::Test => {
                if negated {
                    (false, true)
                } else {
                    (true, false)
                }
            }
            CfgExpr::Other | CfgExpr::Atom { .. } | CfgExpr::Feature(_) => (false, false),
            CfgExpr::Not(child) => walk(child, !negated),
            CfgExpr::Any(children) | CfgExpr::All(children) => {
                let mut positive = false;
                let mut negative = false;
                for child in children {
                    let (child_positive, child_negative) = walk(child, negated);
                    positive |= child_positive;
                    negative |= child_negative;
                }
                (positive, negative)
            }
        }
    }
    walk(expression, false)
}

pub(super) fn expression_active_at(expression: &CfgExpr, test_cfg: bool) -> bool {
    if evaluate_cfg(expression, test_cfg, None, None) != CfgTruth::False {
        return true;
    }
    // Stated-false branches are still widened (for example `cfg(any())`), except when the solver
    // can only be false because of the current `test` polarity (such as `all(test, any())` in a
    // normal build). The old polarity filter keeps dead branches compatible with their side.
    let (positive_test, negative_test) = expression_test_polarity(expression);
    if test_cfg {
        positive_test || !negative_test
    } else {
        negative_test || !positive_test
    }
}

pub(super) fn expression_definite_truth(expression: &CfgExpr, test_cfg: bool) -> Option<bool> {
    expression_definite_truth_with_features(expression, test_cfg, None)
}

pub(super) fn expression_definite_truth_with_features(
    expression: &CfgExpr,
    test_cfg: bool,
    features: Option<&HashSet<String>>,
) -> Option<bool> {
    expression_definite_truth_with_context(expression, test_cfg, features, None)
}

pub(super) fn expression_definite_truth_with_context(
    expression: &CfgExpr,
    test_cfg: bool,
    features: Option<&HashSet<String>>,
    target: Option<&TargetCfg>,
) -> Option<bool> {
    match evaluate_cfg(expression, test_cfg, features, target) {
        CfgTruth::True => Some(true),
        CfgTruth::False => Some(false),
        CfgTruth::Unknown => None,
    }
}

/// Definite value of `expression` against a concrete target cfg (used to match Cargo
/// `[target.'cfg(...)']` selectors).
pub(super) fn expression_definite_truth_with_target(expression: &CfgExpr, target: &TargetCfg) -> Option<bool> {
    match evaluate_target(expression, false, target, None) {
        Definite::True => Some(true),
        Definite::False => Some(false),
        Definite::Unknown => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GateState {
    Dead,
    Normal,
    NormalOnly,
    TestOnly,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Definite {
    False,
    True,
    Unknown,
}

pub(super) fn combine_gate_states(left: GateState, right: GateState) -> GateState {
    use GateState::{Dead, Normal, NormalOnly, TestOnly, Unknown};
    match (left, right) {
        (Dead, _) | (_, Dead) => Dead,
        (Normal, state) | (state, Normal) => state,
        (NormalOnly, NormalOnly) => NormalOnly,
        (NormalOnly, TestOnly) | (TestOnly, NormalOnly) => Dead,
        (TestOnly, TestOnly) => TestOnly,
        _ => Unknown,
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct TargetCfg {
    initialized: bool,
    flags: HashSet<String>,
    flag_keys: HashSet<String>,
    values: HashSet<String>,
    value_keys: HashSet<String>,
    crate_flags: HashMap<String, HashSet<String>>,
    crate_values: HashMap<String, HashSet<String>>,
    features: HashMap<String, Option<HashSet<String>>>,
    concrete_default_false: bool,
    target: Option<String>,
    target_cpu: Option<String>,
}

fn print_cfg_cache() -> &'static Mutex<HashMap<String, String>> {
    static CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn print_cfg_key(root: &Path, target: Option<&str>, target_cpu: Option<&str>) -> String {
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        root.to_string_lossy(),
        target.unwrap_or(""),
        target_cpu.unwrap_or(""),
        std::env::var("RUSTUP_TOOLCHAIN").unwrap_or_default(),
        std::env::var("RUSTC").unwrap_or_default(),
    )
}

const KNOWN_BOOLEAN_FLAGS: [&str; 4] = ["unix", "windows", "debug_assertions", "proc_macro"];
const KNOWN_TARGET_VALUE_KEYS: [&str; 14] = [
    "panic",
    "target_abi",
    "target_arch",
    "target_endian",
    "target_env",
    "target_family",
    "target_feature",
    "target_has_atomic",
    "target_has_atomic_equal_alignment",
    "target_has_atomic_load_store",
    "target_os",
    "target_pointer_width",
    "target_thread_local",
    "target_vendor",
];

impl TargetCfg {
    pub(super) fn parse(output: &str) -> Self {
        let mut cfg = Self {
            initialized: true,
            ..Self::default()
        };
        for raw_line in output.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                let value = value.trim();
                let value = value
                    .strip_prefix('"')
                    .and_then(|rest| rest.strip_suffix('"'))
                    .unwrap_or(value);
                let key = key.trim();
                cfg.value_keys.insert(key.to_string());
                cfg.values.insert(format!("{key}={value}"));
            } else {
                cfg.flag_keys.insert(line.to_string());
                cfg.flags.insert(line.to_string());
            }
        }
        cfg
    }

    pub(super) fn from_rustc_target(target: Option<&str>) -> Result<Self, String> {
        Self::from_rustc_target_with_root(target, Path::new("."))
    }

    pub(super) fn from_rustc_target_with_root(target: Option<&str>, root: &Path) -> Result<Self, String> {
        Self::from_rustc_target_with_root_and_cpu(target, None, root)
    }

    pub(super) fn from_rustc_target_with_root_and_cpu(
        target: Option<&str>,
        target_cpu: Option<&str>,
        root: &Path,
    ) -> Result<Self, String> {
        let key = print_cfg_key(root, target, target_cpu);
        if let Ok(entries) = print_cfg_cache().lock()
            && let Some(stdout) = entries.get(&key)
        {
            return Ok(Self::from_printed_cfg(stdout, target, target_cpu));
        }
        let mut command = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
        super::cargo_env::pin_rust_toolchain(&mut command, root);
        command.arg("--print").arg("cfg");
        if let Some(target) = target {
            command.arg("--target").arg(target);
        }
        if let Some(cpu) = target_cpu.filter(|cpu| !cpu.is_empty()) {
            command.arg("-C").arg(format!("target-cpu={cpu}"));
        }
        let output = command
            .output()
            .map_err(|error| format!("cannot run rustc --print cfg: {error}"))?;
        if !output.status.success() {
            return Err(format!("rustc --print cfg failed: {}", String::from_utf8_lossy(&output.stderr).trim()));
        }
        let stdout = String::from_utf8(output.stdout).map_err(|error| format!("rustc --print cfg is not UTF-8: {error}"))?;
        if let Ok(mut entries) = print_cfg_cache().lock() {
            entries.insert(key, stdout.clone());
        }
        Ok(Self::from_printed_cfg(&stdout, target, target_cpu))
    }

    fn from_printed_cfg(stdout: &str, target: Option<&str>, target_cpu: Option<&str>) -> Self {
        let mut cfg = Self::parse(stdout);
        cfg.target = target.map(str::to_string);
        cfg.target_cpu = target_cpu.filter(|cpu| !cpu.is_empty()).map(str::to_string);
        cfg
    }

    /// Rebuilds the baseline `target_feature` world from `rustc --print cfg -C target-cpu=...`,
    /// replacing the host/default feature set while leaving explicit target-feature toggles to be
    /// applied afterwards with `apply_target_features`.
    pub(super) fn apply_target_cpu(&mut self, cpu: &str, root: &Path) -> Result<(), String> {
        if cpu.is_empty() || self.target_cpu.as_deref() == Some(cpu) || !self.initialized {
            return Ok(());
        }
        let cpu_cfg = Self::from_rustc_target_with_root_and_cpu(self.target.as_deref(), Some(cpu), root)?;
        self.apply_target_cpu_cfg(&cpu_cfg, cpu);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn apply_target_cpu_from_cfg(&mut self, cpu_cfg: &Self, cpu: &str) {
        self.apply_target_cpu_cfg(cpu_cfg, cpu);
    }

    fn apply_target_cpu_cfg(&mut self, cpu_cfg: &Self, cpu: &str) {
        self.values.retain(|value| !value.starts_with("target_feature="));
        for value in &cpu_cfg.values {
            if value.starts_with("target_feature=") {
                self.values.insert(value.clone());
            }
        }
        self.value_keys.insert("target_feature".to_string());
        self.target_cpu = Some(cpu.to_string());
    }

    pub(super) fn set_crate_features(&mut self, crate_rel: &str, features: Option<HashSet<String>>) {
        self.features.insert(crate_rel.to_string(), features);
    }

    pub(super) fn set_crate_extra_cfgs(&mut self, crate_rel: &str, flags: HashSet<String>, values: HashSet<String>) {
        self.crate_flags.insert(crate_rel.to_string(), flags);
        self.crate_values.insert(crate_rel.to_string(), values);
    }

    pub(super) fn extend_crate_extra_cfgs(&mut self, crate_rel: &str, flags: &HashSet<String>, values: &HashSet<String>) {
        self.crate_flags
            .entry(crate_rel.to_string())
            .or_default()
            .extend(flags.iter().cloned());
        self.crate_values
            .entry(crate_rel.to_string())
            .or_default()
            .extend(values.iter().cloned());
    }

    pub(super) fn set_concrete_default_false(&mut self) {
        self.concrete_default_false = true;
    }

    pub(super) fn apply_target_features(&mut self, toggles: &std::collections::BTreeMap<String, bool>) {
        if toggles.is_empty() {
            return;
        }
        self.value_keys.insert("target_feature".to_string());
        for (feature, enabled) in toggles {
            let entry = format!("target_feature={feature}");
            if *enabled {
                self.values.insert(entry);
            } else {
                self.values.remove(&entry);
            }
        }
    }

    pub(super) fn set_debug_assertions(&mut self, enabled: bool) {
        if enabled {
            self.flag_keys.insert("debug_assertions".to_string());
            self.flags.insert("debug_assertions".to_string());
        } else {
            self.flags.remove("debug_assertions");
        }
    }

    fn feature_truth(&self, crate_rel: Option<&str>, feature: &str) -> CfgTruth {
        if !self.initialized {
            return CfgTruth::Unknown;
        }
        let Some(crate_rel) = crate_rel else {
            return CfgTruth::Unknown;
        };
        let build_script_value = format!("feature={feature}");
        if self
            .crate_values
            .get(crate_rel)
            .is_some_and(|values| values.contains(&build_script_value))
        {
            return CfgTruth::True;
        }
        match self.features.get(crate_rel) {
            Some(Some(features)) => {
                if features.contains(feature) {
                    CfgTruth::True
                } else {
                    CfgTruth::False
                }
            }
            _ => CfgTruth::Unknown,
        }
    }

    fn atom_truth(&self, name: &str, value: Option<&str>, crate_rel: Option<&str>) -> CfgTruth {
        if !self.initialized {
            return CfgTruth::Unknown;
        }
        let crate_flags = crate_rel.and_then(|crate_rel| self.crate_flags.get(crate_rel));
        let crate_values = crate_rel.and_then(|crate_rel| self.crate_values.get(crate_rel));
        match value {
            None => {
                if self.flags.contains(name) || crate_flags.is_some_and(|flags| flags.contains(name)) {
                    CfgTruth::True
                } else if self.flag_keys.contains(name) || KNOWN_BOOLEAN_FLAGS.contains(&name) || self.concrete_default_false {
                    CfgTruth::False
                } else {
                    CfgTruth::Unknown
                }
            }
            Some(value) => {
                let entry = format!("{name}={value}");
                if self.values.contains(&entry) || crate_values.is_some_and(|values| values.contains(&entry)) {
                    CfgTruth::True
                } else if self.value_keys.contains(name) || KNOWN_TARGET_VALUE_KEYS.contains(&name) || self.concrete_default_false
                {
                    CfgTruth::False
                } else {
                    CfgTruth::Unknown
                }
            }
        }
    }
}

fn evaluate_target(expression: &CfgExpr, test_cfg: bool, target: &TargetCfg, crate_rel: Option<&str>) -> Definite {
    match expression {
        CfgExpr::Test => {
            if test_cfg {
                Definite::True
            } else {
                Definite::False
            }
        }
        CfgExpr::Atom { name, value } => match target.atom_truth(name, value.as_deref(), crate_rel) {
            CfgTruth::True => Definite::True,
            CfgTruth::False => Definite::False,
            CfgTruth::Unknown => Definite::Unknown,
        },
        CfgExpr::Feature(feature) => match target.feature_truth(crate_rel, feature) {
            CfgTruth::True => Definite::True,
            CfgTruth::False => Definite::False,
            CfgTruth::Unknown => Definite::Unknown,
        },
        CfgExpr::Other => Definite::Unknown,
        CfgExpr::Not(child) => match evaluate_target(child, test_cfg, target, crate_rel) {
            Definite::False => Definite::True,
            Definite::True => Definite::False,
            Definite::Unknown => Definite::Unknown,
        },
        CfgExpr::Any(children) => {
            let mut result = Definite::False;
            for child in children {
                result = match (result, evaluate_target(child, test_cfg, target, crate_rel)) {
                    (Definite::True, _) | (_, Definite::True) => Definite::True,
                    (Definite::Unknown, _) | (_, Definite::Unknown) => Definite::Unknown,
                    _ => Definite::False,
                };
            }
            result
        }
        CfgExpr::All(children) => {
            let mut result = Definite::True;
            for child in children {
                result = match (result, evaluate_target(child, test_cfg, target, crate_rel)) {
                    (Definite::False, _) | (_, Definite::False) => Definite::False,
                    (Definite::Unknown, _) | (_, Definite::Unknown) => Definite::Unknown,
                    _ => Definite::True,
                };
            }
            result
        }
    }
}

#[cfg(test)]
pub(super) fn gate_state_with_target(expression: &CfgExpr, target: &TargetCfg) -> GateState {
    gate_state_with_crate(expression, target, None)
}

#[cfg(test)]
pub(super) fn gate_state_with_crate(expression: &CfgExpr, target: &TargetCfg, crate_rel: Option<&str>) -> GateState {
    match (
        evaluate_target(expression, false, target, crate_rel),
        evaluate_target(expression, true, target, crate_rel),
    ) {
        (Definite::False, Definite::False) => GateState::Dead,
        (Definite::True, Definite::True) => GateState::Normal,
        (Definite::True, Definite::False) => GateState::NormalOnly,
        (Definite::False, Definite::True) => GateState::TestOnly,
        _ => GateState::Unknown,
    }
}

pub(super) fn gate_state_at_polarity(
    expression: &CfgExpr,
    target: &TargetCfg,
    crate_rel: Option<&str>,
    test_build: bool,
) -> GateState {
    let current = evaluate_target(expression, test_build, target, crate_rel);
    let other = evaluate_target(expression, !test_build, target, crate_rel);
    match (current, other) {
        (Definite::False, _) => GateState::Dead,
        (Definite::Unknown, _) => GateState::Unknown,
        (Definite::True, Definite::True) => GateState::Normal,
        (Definite::True, Definite::False) if test_build => GateState::TestOnly,
        (Definite::True, Definite::False) => GateState::NormalOnly,
        (Definite::True, Definite::Unknown) => GateState::Unknown,
    }
}

pub(super) fn probe_gate_state(expression: &CfgExpr) -> GateState {
    match (expression_active_at(expression, false), expression_active_at(expression, true)) {
        (true, true) => GateState::Normal,
        (true, false) => GateState::NormalOnly,
        (false, true) => GateState::TestOnly,
        (false, false) => GateState::Dead,
    }
}

#[cfg(test)]
pub(super) fn apply_gate_test_context(state: GateState, test_only_context: bool) -> GateState {
    if !test_only_context {
        return state;
    }
    match state {
        GateState::Normal | GateState::TestOnly => GateState::TestOnly,
        GateState::NormalOnly | GateState::Dead => GateState::Dead,
        GateState::Unknown => GateState::Unknown,
    }
}
