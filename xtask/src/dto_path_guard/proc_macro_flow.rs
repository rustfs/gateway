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

//! Scope-flow handlers for proc-macro source scanning: mutation invalidation, assignments,
//! `let`/`while let`/`if let`/`for` binding propagation, destructuring, and quote-bracket
//! interpolation checks.
//!
//! Responsible for: applying taint/safety updates for mutating method calls (including unknown
//! methods on tracked receivers), chained assignments, composite destructuring, and loop/condition
//! bindings. NOT responsible for: token-stream walking, quote collection evaluation, string
//! folding, or source traversal. Upstream: token slices and `ScopeState`. Downstream:
//! `proc_macro_scan.rs`.

use std::collections::HashMap;

use proc_macro2::TokenTree;

use super::super::proc_macro_builders::{
    PostfixChain, apply_assignment, apply_builder_update, apply_method_at, chain_assignment_op, parse_let_binding, postfix_chain,
};
use super::super::proc_macro_safety::{
    argument_provably_safe, mutable_borrow_method, mutator_method, positional_first_argument, quote_macro_binding_safe,
    read_only_method, removal_or_reorder_only, safe_quote_repetition_rhs,
};
use super::super::proc_macro_sink::{expression_risky_text, parsed_stream_binding_status};
use super::super::proc_macro_strings::{PARAM_TOKEN, ScanContext, UNKNOWN_BUILDER, split_commas};
use super::super::proc_macro_taint::values::{
    bind_pattern_slots, composite_from_expression, expression_root_ident, let_pattern_tokens, slot_for_expression,
};
use super::super::proc_macro_taint::{
    ScopeState, ValueSlot, collect_mutable_iterator_targets, collect_mutable_reference_targets, for_loop_info,
    let_condition_info, let_pattern_bindings, let_rhs_range, rhs_alias_target, rhs_has_mutable_reference,
    rhs_has_unknown_call_in, rhs_mentions_unknown, rhs_reference_aliases, tokens_mention_any,
};
use super::super::proc_macro_text::{SynthesisSummary, UNKNOWN_FORMAT, is_risky_text};
use super::super::proc_macro_tokens::{
    bracket_mentions_path_or_cfg_attr, interpolated_attr_bracket_is_risky, is_risky_ident_name, resolve_delimiter_expression,
    rhs_constructor_item, rhs_dangerous_ident_assignment,
};

fn interpolation_risky(name: &str, scoped: &HashMap<String, String>, summary: &SynthesisSummary) -> bool {
    if summary.dangerous_idents.contains(name) || summary.tainted.contains(name) {
        return true;
    }
    if summary.safe_attr_vars.contains(name) {
        return false;
    }
    match scoped.get(name) {
        Some(value) => {
            value.contains(UNKNOWN_BUILDER)
                || value.contains(UNKNOWN_FORMAT)
                || value.contains(PARAM_TOKEN)
                || is_risky_ident_name(value)
                || is_risky_text(value)
        }
        None => true,
    }
}

pub(super) fn interpolate_handle_bracket(contents: &[TokenTree], summary: &mut SynthesisSummary) {
    let known_safe = if contents.len() == 2
        && matches!(contents.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '#')
        && let Some(TokenTree::Ident(name)) = contents.get(1)
    {
        let name = super::super::cfg_scan::ident_name(name);
        summary.safe_attr_vars.contains(&name) && !summary.tainted.contains(&name)
    } else {
        false
    };
    if contents.first().is_some_and(|token| {
        matches!(token, TokenTree::Ident(ident)
            if matches!(super::super::cfg_scan::ident_name(ident).as_str(), "path" | "cfg_attr"))
    }) || bracket_mentions_path_or_cfg_attr(contents)
        || interpolated_attr_bracket_is_risky(contents, known_safe)
    {
        summary.risky = true;
    }
}

pub(super) fn interpolation_is_risky(name: &str, scoped: &HashMap<String, String>, summary: &SynthesisSummary) -> bool {
    interpolation_risky(name, scoped, summary)
}

fn mutation_targets(chain: &PostfixChain, scope: &ScopeState) -> Vec<String> {
    let mut keys = vec![chain.key.clone()];
    if chain.base != chain.key {
        keys.push(chain.base.clone());
    }
    let mut index = 0usize;
    while index < keys.len() && index < 16 {
        let key = keys[index].clone();
        if let Some(target) = scope.aliases.get(&key)
            && !keys.contains(target)
        {
            keys.push(target.clone());
        }
        index += 1;
    }
    if let Some(target) = scope.aliases.get(&chain.base)
        && !keys.contains(target)
    {
        keys.push(target.clone());
    }
    keys.sort();
    keys.dedup();
    keys
}

fn invalidate_targets(chain: &PostfixChain, scope: &mut ScopeState, summary: &mut SynthesisSummary) {
    for key in mutation_targets(chain, scope) {
        summary.safe_attr_vars.remove(&key);
        summary.tainted.insert(key.clone());
        scope.values.insert(key.clone(), UNKNOWN_BUILDER.to_string());
        scope.composites.remove(&key);
    }
}

fn chain_receiver_tracked(chain: &PostfixChain, scope: &ScopeState, summary: &SynthesisSummary) -> bool {
    mutation_targets(chain, scope).iter().any(|key| {
        summary.safe_attr_vars.contains(key)
            || summary.tainted.contains(key)
            || scope.values.contains_key(key)
            || scope.aliases.contains_key(key)
            || scope.composites.contains_key(key)
    })
}

fn handle_mutator(
    chain: &PostfixChain,
    method: &str,
    arguments: &[TokenTree],
    context: &ScanContext<'_>,
    scope: &mut ScopeState,
    summary: &mut SynthesisSummary,
) {
    let parts = split_commas(arguments);
    let mut content_parts: Vec<&Vec<TokenTree>> = parts.iter().filter(|part| !part.is_empty()).collect();
    if positional_first_argument(method) && !content_parts.is_empty() {
        content_parts.remove(0);
    }
    let args_safe = content_parts
        .iter()
        .all(|part| argument_provably_safe(part, context, &scope.values, &summary.safe_attr_vars, &summary.macro_aliases));
    let args_tainted = tokens_mention_any(arguments, &summary.tainted)
        || rhs_has_unknown_call_in(arguments, &summary.macro_aliases)
        || rhs_mentions_unknown(arguments, &scope.values);
    let targets = mutation_targets(chain, scope);
    let mut inserted_parsed: Option<bool> = None;
    for part in &content_parts {
        if let Some(status) = parsed_stream_binding_status(part, context, &scope.values, &scope.parsed_streams) {
            inserted_parsed = Some(inserted_parsed.unwrap_or(true) && status);
        }
    }
    if let Some(status) = inserted_parsed {
        for key in &targets {
            let previous = scope.parsed_streams.get(key).copied();
            let next = match previous {
                Some(previous) => previous && status,
                None => status,
            };
            scope.parsed_streams.insert(key.clone(), next);
        }
    }
    let receiver_safe = targets.iter().any(|key| summary.safe_attr_vars.contains(key));
    if receiver_safe && (removal_or_reorder_only(method) || (args_safe && !args_tainted)) {
        return;
    }
    for key in &targets {
        summary.safe_attr_vars.remove(key);
        if args_tainted || !args_safe {
            summary.tainted.insert(key.clone());
        }
    }
    let is_string_mutator = super::super::proc_macro_builders::is_string_mutator(method);
    if is_string_mutator {
        let update = apply_method_at(&chain.key, method, arguments, context, &scope.values);
        apply_builder_update(update, scope);
    }
    if args_tainted || !args_safe {
        let key_unknown = scope
            .values
            .get(&chain.key)
            .is_some_and(|value| value.contains(UNKNOWN_BUILDER));
        if !is_string_mutator || key_unknown {
            for key in &targets {
                scope.values.insert(key.clone(), UNKNOWN_BUILDER.to_string());
                scope.composites.remove(key);
            }
        }
    }
}

fn chain_deref_mutation(
    targets: &[String],
    rhs: &[TokenTree],
    context: &ScanContext<'_>,
    scope: &mut ScopeState,
    summary: &mut SynthesisSummary,
) {
    let rhs_tainted = tokens_mention_any(rhs, &summary.tainted);
    let rhs_unknown = expression_risky_text(rhs, context, &scope.values, &summary.macro_aliases)
        || rhs_has_unknown_call_in(rhs, &summary.macro_aliases)
        || rhs_mentions_unknown(rhs, &scope.values);
    let rhs_safe = safe_quote_repetition_rhs(rhs, &summary.safe_attr_vars, &summary.macro_aliases);
    for key in targets {
        if !rhs_safe {
            summary.safe_attr_vars.remove(key);
        }
        if rhs_tainted || rhs_unknown {
            summary.tainted.insert(key.clone());
            scope.values.insert(key.clone(), UNKNOWN_BUILDER.to_string());
            scope.composites.remove(key);
        }
    }
}

pub(super) fn handle_chain(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    scope: &mut ScopeState,
    summary: &mut SynthesisSummary,
) {
    let Some(chain) = postfix_chain(tokens, index) else {
        return;
    };
    if let Some((method, arguments)) = &chain.method {
        if mutator_method(method) {
            handle_mutator(&chain, method, arguments, context, scope, summary);
        } else if mutable_borrow_method(method) || (!read_only_method(method) && chain_receiver_tracked(&chain, scope, summary)) {
            invalidate_targets(&chain, scope, summary);
        }
        return;
    }
    let Some((append, rhs_start)) = chain_assignment_op(tokens, chain.end) else {
        return;
    };
    let mut end = rhs_start;
    while end < tokens.len() && !matches!(&tokens[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
        end += 1;
    }
    let rhs = &tokens[rhs_start..end];
    if rhs.is_empty() {
        return;
    }
    let targets = mutation_targets(&chain, scope);
    let parsed_rhs = parsed_stream_binding_status(rhs, context, &scope.values, &scope.parsed_streams);
    for key in &targets {
        match parsed_rhs {
            Some(benign) => {
                scope.parsed_streams.insert(key.clone(), benign);
            }
            None => {
                scope.parsed_streams.remove(key);
            }
        }
    }
    chain_deref_mutation(&targets, rhs, context, scope, summary);
    if !chain.has_suffix {
        let dangerous_rhs = rhs_dangerous_ident_assignment(rhs, context, &scope.values, summary)
            || tokens_mention_any(rhs, &summary.dangerous_idents);
        if dangerous_rhs {
            summary.dangerous_idents.insert(chain.base.clone());
        } else {
            summary.dangerous_idents.remove(&chain.base);
        }
    }
    let update = apply_assignment(&chain.key, append, rhs, context, &scope.values);
    apply_builder_update(update, scope);
}

fn pattern_is_plain_binding(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while matches!(
        tokens.get(index),
        Some(TokenTree::Ident(ident))
            if matches!(super::super::cfg_scan::ident_name(ident).as_str(), "mut" | "ref")
    ) {
        index += 1;
    }
    matches!(tokens.get(index), Some(TokenTree::Ident(_))) && index + 1 == tokens.len()
}

fn apply_parsed_binding(scope: &mut ScopeState, bound: &[String], status: Option<bool>) {
    for binding in bound {
        match status {
            Some(benign) => {
                scope.parsed_streams.insert(binding.clone(), benign);
            }
            None => {
                scope.parsed_streams.remove(binding);
            }
        }
    }
}

fn binding_value_from_slot(slot: &ValueSlot) -> String {
    match &slot.value {
        Some(value) if !value.contains(UNKNOWN_BUILDER) && !value.contains(PARAM_TOKEN) && !value.contains(UNKNOWN_FORMAT) => {
            value.clone()
        }
        _ => UNKNOWN_BUILDER.to_string(),
    }
}

fn handle_condition_let(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    scope: &mut ScopeState,
    summary: &mut SynthesisSummary,
) {
    let Some(info) = let_condition_info(tokens, index) else {
        return;
    };
    let rhs = info.rhs;
    let rhs_tainted = tokens_mention_any(rhs, &summary.tainted);
    let rhs_risky = expression_risky_text(rhs, context, &scope.values, &summary.macro_aliases)
        || rhs_has_unknown_call_in(rhs, &summary.macro_aliases)
        || rhs_mentions_unknown(rhs, &scope.values);
    let rhs_parsed = parsed_stream_binding_status(rhs, context, &scope.values, &scope.parsed_streams);
    let mut targets = Vec::new();
    collect_mutable_reference_targets(rhs, &mut targets);
    collect_mutable_iterator_targets(rhs, &mut targets);
    targets.sort();
    targets.dedup();
    let root_safe = targets.is_empty()
        && !rhs_tainted
        && !rhs_risky
        && expression_root_ident(rhs).is_some_and(|name| summary.safe_attr_vars.contains(&name));
    for target in &targets {
        let mut keys = vec![target.clone()];
        if let Some(alias) = scope.aliases.get(target).cloned()
            && !keys.contains(&alias)
        {
            keys.push(alias);
        }
        for key in keys {
            summary.safe_attr_vars.remove(&key);
            summary.tainted.insert(key.clone());
            scope.values.insert(key.clone(), UNKNOWN_BUILDER.to_string());
            scope.composites.remove(&key);
        }
    }
    for binding in &info.bindings {
        scope.declared.insert(binding.clone());
        summary.safe_attr_vars.remove(binding);
        summary.dangerous_idents.remove(binding);
        scope.composites.remove(binding);
        if root_safe {
            summary.tainted.remove(binding);
            summary.safe_attr_vars.insert(binding.clone());
            scope.values.insert(binding.clone(), String::new());
        } else if rhs_tainted || rhs_risky || !targets.is_empty() {
            summary.tainted.insert(binding.clone());
            scope.values.insert(binding.clone(), UNKNOWN_BUILDER.to_string());
        } else {
            summary.tainted.remove(binding);
            scope.values.insert(binding.clone(), UNKNOWN_BUILDER.to_string());
        }
        if let Some(status) = rhs_parsed {
            scope.parsed_streams.insert(binding.clone(), status);
        } else {
            scope.parsed_streams.remove(binding);
        }
        for target in &targets {
            scope.aliases.insert(binding.clone(), target.clone());
        }
    }
}

pub(super) fn handle_for_loop(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    scope: &mut ScopeState,
    summary: &mut SynthesisSummary,
) {
    let Some((bindings, targets, iter)) = for_loop_info(tokens, index) else {
        return;
    };
    let rhs_tainted = tokens_mention_any(&iter, &summary.tainted);
    let rhs_risky = expression_risky_text(&iter, context, &scope.values, &summary.macro_aliases)
        || rhs_has_unknown_call_in(&iter, &summary.macro_aliases)
        || rhs_mentions_unknown(&iter, &scope.values);
    let iter_parsed = parsed_stream_binding_status(&iter, context, &scope.values, &scope.parsed_streams);
    let root_safe = targets.is_empty()
        && !rhs_tainted
        && !rhs_risky
        && expression_root_ident(&iter).is_some_and(|name| summary.safe_attr_vars.contains(&name));
    for target in &targets {
        let mut keys = vec![target.clone()];
        if let Some(alias) = scope.aliases.get(target).cloned()
            && !keys.contains(&alias)
        {
            keys.push(alias);
        }
        for key in keys {
            summary.safe_attr_vars.remove(&key);
            summary.tainted.insert(key.clone());
            scope.values.insert(key.clone(), UNKNOWN_BUILDER.to_string());
            scope.composites.remove(&key);
        }
    }
    for binding in &bindings {
        scope.declared.insert(binding.clone());
        summary.safe_attr_vars.remove(binding);
        summary.dangerous_idents.remove(binding);
        scope.composites.remove(binding);
        if root_safe {
            summary.tainted.remove(binding);
            summary.safe_attr_vars.insert(binding.clone());
            scope.values.insert(binding.clone(), String::new());
        } else if rhs_tainted || rhs_risky || !targets.is_empty() {
            summary.tainted.insert(binding.clone());
            scope.values.insert(binding.clone(), UNKNOWN_BUILDER.to_string());
        } else {
            summary.tainted.remove(binding);
            scope.values.insert(binding.clone(), UNKNOWN_BUILDER.to_string());
        }
        if let Some(status) = iter_parsed {
            scope.parsed_streams.insert(binding.clone(), status);
        } else {
            scope.parsed_streams.remove(binding);
        }
        for target in &targets {
            scope.aliases.insert(binding.clone(), target.clone());
        }
    }
}

pub(super) fn scan_let(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    scope: &mut ScopeState,
    summary: &mut SynthesisSummary,
) {
    let Some(rhs_range) = let_rhs_range(tokens, index) else {
        handle_condition_let(tokens, index, context, scope, summary);
        return;
    };
    let (start, end) = rhs_range;
    let rhs = &tokens[start..end];
    let parsed_status = parsed_stream_binding_status(rhs, context, &scope.values, &scope.parsed_streams);
    let composite = composite_from_expression(rhs, &scope.composites, context, &scope.values, &summary.tainted);
    let parsed = parse_let_binding(tokens, index, context, &scope.values);
    let mut bound = Vec::new();
    let mut parsed_binding: Option<(String, String)> = None;
    if let Some((binding, value)) = parsed {
        if composite.is_none() {
            parsed_binding = Some((binding.clone(), value));
        }
        bound.push(binding);
    } else {
        bound = let_pattern_bindings(tokens, index);
    }
    for binding in &bound {
        scope.declared.insert(binding.clone());
    }
    let delimiter_binding = resolve_delimiter_expression(rhs, summary, scope);
    for binding in &bound {
        match &delimiter_binding {
            Some(variant) => {
                scope.delimiters.insert(binding.clone(), variant.clone());
            }
            None => {
                scope.delimiters.remove(binding);
            }
        }
    }
    let constructor = rhs_constructor_item(rhs, summary, scope);
    let dangerous_rhs = rhs_dangerous_ident_assignment(rhs, context, &scope.values, summary)
        || tokens_mention_any(rhs, &summary.dangerous_idents);
    let rhs_tainted = tokens_mention_any(rhs, &summary.tainted);
    let rhs_text_risky = expression_risky_text(rhs, context, &scope.values, &summary.macro_aliases);
    let rhs_risky = rhs_text_risky
        || rhs_has_unknown_call_in(rhs, &summary.macro_aliases)
        || rhs_mentions_unknown(rhs, &scope.values)
        || dangerous_rhs;
    let quote_safe = safe_quote_repetition_rhs(rhs, &summary.safe_attr_vars, &summary.macro_aliases)
        || quote_macro_binding_safe(rhs, &summary.safe_attr_vars, &summary.macro_aliases);
    let safe_rhs = !dangerous_rhs && !rhs_tainted && quote_safe && !rhs_text_risky;
    let pattern_tokens = let_pattern_tokens(tokens, index);
    if safe_rhs {
        for binding in &bound {
            summary.dangerous_idents.remove(binding);
            summary.tainted.remove(binding);
            summary.safe_attr_vars.insert(binding.clone());
            scope.values.insert(binding.clone(), String::new());
            scope.composites.remove(binding);
            scope.aliases.remove(binding);
            match &constructor {
                Some(owner) => {
                    scope.constructors.insert(binding.clone(), owner.clone());
                }
                None => {
                    scope.constructors.remove(binding);
                }
            }
        }
        apply_parsed_binding(scope, &bound, parsed_status);
        return;
    }
    if let Some((binding, value)) = parsed_binding {
        if dangerous_rhs {
            summary.dangerous_idents.insert(binding.clone());
        } else {
            summary.dangerous_idents.remove(&binding);
        }
        if rhs_tainted {
            summary.tainted.insert(binding.clone());
        } else {
            summary.tainted.remove(&binding);
        }
        summary.safe_attr_vars.remove(&binding);
        match &constructor {
            Some(owner) => {
                scope.constructors.insert(binding.clone(), owner.clone());
            }
            None => {
                scope.constructors.remove(&binding);
            }
        }
        scope.values.insert(binding, value);
        apply_parsed_binding(scope, &bound, parsed_status);
        return;
    }
    let mut fallback = slot_for_expression(rhs, context, &scope.values, &summary.tainted);
    if rhs_risky || rhs_tainted || dangerous_rhs {
        fallback.risky = true;
    }
    let plain_binding = pattern_tokens.is_some_and(pattern_is_plain_binding);
    let slots = match (&composite, pattern_tokens) {
        (Some(_), _) if plain_binding => bound
            .iter()
            .map(|binding| (binding.clone(), fallback.clone()))
            .collect::<Vec<_>>(),
        (Some(composite), Some(pattern)) => bind_pattern_slots(pattern, Some(composite), &fallback),
        _ => match pattern_tokens {
            Some(pattern) => bind_pattern_slots(pattern, None, &fallback),
            None => bound.iter().map(|binding| (binding.clone(), fallback.clone())).collect(),
        },
    };
    for (binding, slot) in slots {
        scope.declared.insert(binding.clone());
        summary.safe_attr_vars.remove(&binding);
        summary.dangerous_idents.remove(&binding);
        scope.composites.remove(&binding);
        let slot_risky = slot.risky;
        if slot_risky {
            summary.tainted.insert(binding.clone());
        } else {
            summary.tainted.remove(&binding);
        }
        if plain_binding {
            apply_parsed_binding(scope, std::slice::from_ref(&binding), parsed_status);
        } else if slot_risky && parsed_status == Some(false) {
            scope.parsed_streams.insert(binding.clone(), false);
        } else {
            scope.parsed_streams.remove(&binding);
        }
        let value = binding_value_from_slot(&slot);
        scope.values.insert(binding.clone(), value);
        match &constructor {
            Some(owner) => {
                scope.constructors.insert(binding, owner.clone());
            }
            None => {
                scope.constructors.remove(&binding);
            }
        }
    }
    if let Some(composite) = &composite
        && plain_binding
        && let Some(binding) = bound.first()
    {
        scope.composites.insert(binding.clone(), composite.clone());
    }
    let mut reference_targets = Vec::new();
    rhs_reference_aliases(rhs, &scope.values, &mut reference_targets);
    let has_reference = !reference_targets.is_empty();
    let mutable = rhs_has_mutable_reference(rhs);
    if let Some(target) = rhs_alias_target(rhs, &scope.values) {
        reference_targets.push(target);
    }
    reference_targets.sort();
    reference_targets.dedup();
    for target in &reference_targets {
        let target_value = scope.values.get(target).cloned();
        let target_safe = summary.safe_attr_vars.contains(target);
        if let Some(target_value) = &target_value {
            for binding in &bound {
                if !scope.values.contains_key(binding) {
                    scope.values.insert(binding.clone(), target_value.clone());
                }
            }
        }
        if has_reference && (target_value.is_some() || target_safe) {
            scope.values.insert(target.clone(), UNKNOWN_BUILDER.to_string());
            scope.composites.remove(target);
            summary.safe_attr_vars.remove(target);
            if mutable || rhs_risky {
                summary.tainted.insert(target.clone());
            }
        }
        if has_reference && bound.len() == 1 {
            for binding in &bound {
                scope.aliases.insert(binding.clone(), target.clone());
            }
        }
    }
}
