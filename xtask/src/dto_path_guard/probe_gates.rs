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

//! Probe-world cfg evaluation helpers for the DTO path guard.
//!
//! Responsible for: evaluating parsed cfg expressions and item attributes against a concrete probe
//! world (features, extra cfgs, test/debug polarity) with conservative treatment of target-cfg and
//! debug-gated dependency exports, and detecting target-cfg atoms in shadow macro attributes.
//! NOT responsible for: source rewriting, dependency export collection, or rustc invocation.
//! Upstream: cfg expressions from `cfg_scan`, probe worlds from `probe.rs` and `probe_deps.rs`.
//! Downstream: `probe_rewrite.rs`, `probe_shadow.rs`, and `probe_deps.rs`.

use std::collections::HashSet;

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_scan::{CfgExpr, ident_is, ident_name, parse_cfg_expr, tokens_contain_ident};
use super::token_util::{parse_cfg_argument, split_commas};

pub(super) fn is_target_cfg_atom(name: &str) -> bool {
    matches!(name, "unix" | "windows" | "panic" | "proc_macro") || name.starts_with("target_")
}

pub(super) fn expression_mentions_target(expression: &CfgExpr) -> bool {
    match expression {
        CfgExpr::Atom { name, .. } => is_target_cfg_atom(name),
        CfgExpr::Not(child) => expression_mentions_target(child),
        CfgExpr::Any(children) | CfgExpr::All(children) => children.iter().any(expression_mentions_target),
        CfgExpr::Test | CfgExpr::Feature(_) | CfgExpr::Other => false,
    }
}

fn tokens_mention_target_fallback(tokens: &[TokenTree]) -> bool {
    tokens.iter().any(|token| match token {
        TokenTree::Ident(ident) => is_target_cfg_atom(&ident_name(ident)),
        TokenTree::Group(group) => tokens_mention_target_fallback(&group.stream().into_iter().collect::<Vec<_>>()),
        _ => false,
    })
}

fn predicate_tokens_mention_target(tokens: &[TokenTree]) -> bool {
    match parse_cfg_expr(tokens) {
        Some(expression) => expression_mentions_target(&expression),
        None => tokens_mention_target_fallback(tokens),
    }
}

pub(super) fn attribute_mentions_target(attribute: &[TokenTree]) -> bool {
    match attribute.first() {
        Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg") => {
            let Some(TokenTree::Group(group)) = attribute.get(1) else {
                return false;
            };
            if group.delimiter() != Delimiter::Parenthesis {
                return false;
            }
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            predicate_tokens_mention_target(&arguments)
        }
        Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg_attr") => {
            let Some(TokenTree::Group(group)) = attribute.get(1) else {
                return false;
            };
            if group.delimiter() != Delimiter::Parenthesis {
                return false;
            }
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            let parts = split_commas(&arguments);
            let Some(predicate) = parts.first() else {
                return false;
            };
            // Only a cfg-like or path payload changes item existence/module selection; an export
            // attribute such as `cfg_attr(unix, macro_export)` leaves the local macro in scope on
            // every target.
            let payload_gates = parts.iter().skip(1).any(|part| {
                matches!(part.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg") || ident_is(ident, "cfg_attr") || ident_is(ident, "path"))
            });
            (predicate_tokens_mention_target(predicate) && payload_gates)
                || parts.iter().skip(1).any(|part| attribute_mentions_target(part))
        }
        _ => false,
    }
}

pub(super) struct CfgWorld<'a> {
    pub(super) features: &'a [String],
    pub(super) test_cfg: bool,
    pub(super) debug_assertions: bool,
    pub(super) target_unknown: bool,
    pub(super) debug_unknown: bool,
    flags: HashSet<String>,
    values: HashSet<String>,
}

impl<'a> CfgWorld<'a> {
    pub(super) fn for_probe(features: &'a [String], extra_cfgs: &'a [String], test_cfg: bool, debug_assertions: bool) -> Self {
        Self::build(features, extra_cfgs, test_cfg, debug_assertions, true, false)
    }

    pub(super) fn for_dependency(features: &'a [String], extra_cfgs: &'a [String]) -> Self {
        Self::build(features, extra_cfgs, false, false, true, true)
    }

    fn build(
        features: &'a [String],
        extra_cfgs: &'a [String],
        test_cfg: bool,
        debug_assertions: bool,
        target_unknown: bool,
        debug_unknown: bool,
    ) -> Self {
        let mut flags = HashSet::new();
        let mut values = HashSet::new();
        for raw in extra_cfgs {
            parse_cfg_argument(raw, &mut flags, &mut values);
        }
        Self {
            features,
            test_cfg,
            debug_assertions,
            target_unknown,
            debug_unknown,
            flags,
            values,
        }
    }

    fn atom_truth(&self, name: &str, value: Option<&str>) -> Option<bool> {
        if value.is_none() && name == "debug_assertions" {
            return if self.debug_unknown {
                None
            } else {
                Some(self.debug_assertions)
            };
        }
        let target = is_target_cfg_atom(name);
        if target && self.target_unknown {
            return None;
        }
        match value {
            None => Some(self.flags.contains(name)),
            Some(value) => Some(self.values.contains(&format!("{name}={value}"))),
        }
    }

    pub(super) fn truth(&self, expression: &CfgExpr) -> Option<bool> {
        match expression {
            CfgExpr::Test => Some(self.test_cfg),
            CfgExpr::Feature(name) => Some(self.features.iter().any(|feature| feature == name)),
            CfgExpr::Atom { name, value } => self.atom_truth(name, value.as_deref()),
            CfgExpr::Other => None,
            CfgExpr::Not(child) => self.truth(child).map(|value| !value),
            CfgExpr::Any(children) => {
                let mut result = Some(false);
                for child in children {
                    result = match (result, self.truth(child)) {
                        (Some(true), _) | (_, Some(true)) => Some(true),
                        (None, _) | (_, None) => None,
                        _ => Some(false),
                    };
                }
                result
            }
            CfgExpr::All(children) => {
                let mut result = Some(true);
                for child in children {
                    result = match (result, self.truth(child)) {
                        (Some(false), _) | (_, Some(false)) => Some(false),
                        (None, _) | (_, None) => None,
                        _ => Some(true),
                    };
                }
                result
            }
        }
    }
}

pub(super) struct ItemGate {
    pub(super) active: bool,
    pub(super) macro_use: bool,
}

fn attribute_allows(attribute: &[TokenTree], world: &CfgWorld<'_>, macro_use: &mut bool) -> bool {
    match attribute.first() {
        Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg") => {
            let Some(TokenTree::Group(group)) = attribute.get(1) else {
                return false;
            };
            if group.delimiter() != Delimiter::Parenthesis {
                return false;
            }
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            parse_cfg_expr(&arguments).and_then(|expression| world.truth(&expression)) == Some(true)
        }
        Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg_attr") => {
            let Some(TokenTree::Group(group)) = attribute.get(1) else {
                return false;
            };
            if group.delimiter() != Delimiter::Parenthesis {
                return false;
            }
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            let parts = split_commas(&arguments);
            let Some(predicate) = parts.first() else {
                return false;
            };
            let predicate_truth = parse_cfg_expr(predicate).and_then(|expression| world.truth(&expression));
            match predicate_truth {
                Some(false) => true,
                Some(true) => {
                    let mut allowed = true;
                    for payload in parts.iter().skip(1) {
                        if payload.is_empty() {
                            continue;
                        }
                        if matches!(payload.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg") || ident_is(ident, "cfg_attr"))
                        {
                            allowed &= attribute_allows(payload, world, macro_use);
                        } else if tokens_contain_ident(payload, "macro_use") {
                            *macro_use = true;
                        }
                    }
                    allowed
                }
                None => false,
            }
        }
        _ => {
            if tokens_contain_ident(attribute, "macro_use") {
                *macro_use = true;
            }
            true
        }
    }
}

pub(super) fn item_attributes(attributes: &[Vec<TokenTree>], world: &CfgWorld<'_>) -> ItemGate {
    let mut active = true;
    let mut macro_use = false;
    for attribute in attributes {
        active &= attribute_allows(attribute, world, &mut macro_use);
    }
    ItemGate { active, macro_use }
}
