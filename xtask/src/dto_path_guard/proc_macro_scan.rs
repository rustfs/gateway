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
//! Responsible for: walking the non-test module graph of proc-macro crates, collecting
//! string/token synthesis markers while tracking per-scope taint/safety/alias state, skipping
//! `cfg(test)` items and file-level inner cfg gates, folding literal
//! `format!`/`concat!`/`include_str!` expressions, and returning active source files. NOT
//! responsible for: proc-macro invocation resolution, reexport propagation, manifest parsing, or
//! report formatting. Upstream: workspace source files and package metadata. Downstream:
//! `proc_macro_risk.rs`.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_polarity::{GateState, combine_gate_states};
use super::include_aliases::{GateMode, attribute_gate_state};
use super::path_targets::item_end;
use super::proc_macro_builders::{
    apply_assignment, apply_builder_update, apply_method_at, chain_assignment_op, chain_root, parenthesized_string_method_update,
    parse_let_binding, postfix_chain, ufcs_string_update, write_macro_update,
};
use super::proc_macro_safety::{
    argument_provably_safe, brace_is_block, closure_pipe_start, is_control_flow_block, mutator_method, push_like_method,
    rhs_is_closure_or_match, rhs_is_quote_macro, rhs_is_simple_literal, safe_quote_repetition_rhs,
};
use super::proc_macro_sink::{
    expression_risky_text, is_diagnostic_macro, is_parse_sink_name, note_parse_sink, sink_expression_is_risky, tail_risky,
};
use super::proc_macro_strings::{
    PARAM_TOKEN, ScanContext, UNKNOWN_BUILDER, collect_const_strings, parse_path_call_at, receiver_ident, split_commas,
};
use super::proc_macro_taint::{
    ScopeSnapshot, ScopeState, closure_parameter_names, for_loop_info, function_signature_parameters, let_pattern_bindings,
    let_rhs_range, merge_child_scope, restore_names, rhs_alias_target, rhs_has_mutable_reference, rhs_has_unknown_call,
    rhs_mentions_unknown, rhs_reference_aliases, snapshot_scope, tokens_mention_any,
};
use super::proc_macro_text::{SynthesisSummary, is_risky_text};
use super::proc_macro_tokens::{
    bracket_mentions_path_or_cfg_attr, collect_token_source_aliases, interpolated_attr_bracket_is_risky, is_risky_ident_name,
    note_token_api_call, rhs_constructor_item, rhs_dangerous_ident_assignment,
};
use super::rust_source::tokenize;

fn interpolation_risky(name: &str, scoped: &HashMap<String, String>, summary: &SynthesisSummary) -> bool {
    if summary.dangerous_idents.contains(name) || summary.tainted.contains(name) {
        return true;
    }
    scoped.get(name).is_some_and(|value| {
        value.contains(UNKNOWN_BUILDER)
            || value.contains(super::proc_macro_text::UNKNOWN_FORMAT)
            || value.contains(PARAM_TOKEN)
            || is_risky_ident_name(value)
            || is_risky_text(value)
    })
}

fn interpolate_handle_bracket(contents: &[TokenTree], summary: &mut SynthesisSummary) {
    let known_safe = if contents.len() == 2
        && matches!(contents.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '#')
        && let Some(TokenTree::Ident(name)) = contents.get(1)
    {
        let name = super::cfg_scan::ident_name(name);
        summary.safe_attr_vars.contains(&name) && !summary.tainted.contains(&name)
    } else {
        false
    };
    if contents.first().is_some_and(|token| {
        matches!(token, TokenTree::Ident(ident)
            if matches!(super::cfg_scan::ident_name(ident).as_str(), "path" | "cfg_attr"))
    }) || bracket_mentions_path_or_cfg_attr(contents)
        || interpolated_attr_bracket_is_risky(contents, known_safe)
    {
        summary.risky = true;
    }
}

fn mutation_targets(chain: &super::proc_macro_builders::PostfixChain, scope: &ScopeState) -> Vec<String> {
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

fn handle_mutator(
    chain: &super::proc_macro_builders::PostfixChain,
    method: &str,
    arguments: &[TokenTree],
    context: &ScanContext<'_>,
    scope: &mut ScopeState,
    summary: &mut SynthesisSummary,
) {
    let parts = split_commas(arguments);
    let args_safe = parts
        .iter()
        .filter(|part| !part.is_empty())
        .all(|part| argument_provably_safe(part, context, &scope.values));
    let args_tainted = tokens_mention_any(arguments, &summary.tainted)
        || rhs_has_unknown_call(arguments)
        || rhs_mentions_unknown(arguments, &scope.values);
    let targets = mutation_targets(chain, scope);
    let receiver_safe = targets.iter().any(|key| summary.safe_attr_vars.contains(key));
    if push_like_method(method) && args_safe && !args_tainted && receiver_safe {
        return;
    }
    for key in &targets {
        summary.safe_attr_vars.remove(key);
        if args_tainted || !args_safe {
            summary.tainted.insert(key.clone());
        }
    }
    let is_string_mutator = super::proc_macro_builders::is_string_mutator(method);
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
    let rhs_unknown = expression_risky_text(rhs, context, &scope.values)
        || rhs_has_unknown_call(rhs)
        || rhs_mentions_unknown(rhs, &scope.values);
    let rhs_safe = safe_quote_repetition_rhs(rhs);
    for key in targets {
        if !rhs_safe {
            summary.safe_attr_vars.remove(key);
        }
        if rhs_tainted || rhs_unknown {
            summary.tainted.insert(key.clone());
            scope.values.insert(key.clone(), UNKNOWN_BUILDER.to_string());
        }
    }
}

fn handle_chain(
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

fn scan_let(
    tokens: &[TokenTree],
    index: usize,
    context: &ScanContext<'_>,
    scope: &mut ScopeState,
    summary: &mut SynthesisSummary,
) {
    let rhs_range = let_rhs_range(tokens, index);
    let parsed = parse_let_binding(tokens, index, context, &scope.values);
    let mut bound = Vec::new();
    let success = if let Some((binding, value)) = parsed {
        bound.push(binding.clone());
        scope.declared.insert(binding.clone());
        scope.values.insert(binding, value);
        true
    } else {
        bound = let_pattern_bindings(tokens, index);
        for binding in &bound {
            scope.declared.insert(binding.clone());
        }
        false
    };
    let Some((start, end)) = rhs_range else {
        return;
    };
    let rhs = &tokens[start..end];
    let constructor = rhs_constructor_item(rhs, summary, scope);
    let dangerous_rhs = rhs_dangerous_ident_assignment(rhs, context, &scope.values, summary)
        || tokens_mention_any(rhs, &summary.dangerous_idents);
    let rhs_tainted = tokens_mention_any(rhs, &summary.tainted);
    let rhs_risky = expression_risky_text(rhs, context, &scope.values)
        || rhs_has_unknown_call(rhs)
        || rhs_mentions_unknown(rhs, &scope.values);
    let safe_rhs = !dangerous_rhs && !rhs_tainted && !rhs_risky && safe_quote_repetition_rhs(rhs);
    for binding in &bound {
        if dangerous_rhs {
            summary.dangerous_idents.insert(binding.clone());
        } else {
            summary.dangerous_idents.remove(binding);
        }
        if rhs_tainted {
            summary.tainted.insert(binding.clone());
        } else {
            summary.tainted.remove(binding);
        }
        summary.safe_attr_vars.remove(binding);
        if safe_rhs {
            summary.safe_attr_vars.insert(binding.clone());
        }
        match &constructor {
            Some(owner) => {
                scope.constructors.insert(binding.clone(), owner.clone());
            }
            None => {
                scope.constructors.remove(binding);
            }
        }
    }
    if success {
        return;
    }
    let skip_unknown = safe_rhs
        || constructor.is_some()
        || rhs_is_closure_or_match(rhs)
        || rhs_is_quote_macro(rhs)
        || rhs_is_simple_literal(rhs);
    for binding in &bound {
        if safe_rhs {
            scope.values.insert(binding.clone(), String::new());
        } else if !skip_unknown {
            scope.values.insert(binding.clone(), UNKNOWN_BUILDER.to_string());
            if rhs_risky {
                summary.tainted.insert(binding.clone());
            }
        }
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

type ClosureRestore = (ScopeSnapshot, HashSet<String>);

#[allow(clippy::too_many_arguments)] // Source scanning threads lexical scope and context flags explicitly.
fn scan_risky_slice(
    tokens: &[TokenTree],
    inside_macro: bool,
    in_repetition: bool,
    diagnostic: bool,
    tail_risk: bool,
    depth: usize,
    context: &ScanContext<'_>,
    initial: &ScopeState,
    summary: &mut SynthesisSummary,
) -> ScopeState {
    let mut scope = initial.clone();
    scope.declared.clear();
    let mut pending_fn_taints: Vec<HashSet<String>> = Vec::new();
    let mut closure_restores: Vec<ClosureRestore> = Vec::new();
    if depth > 64 {
        summary.risky = true;
        return scope;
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
                return scope;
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
                let mut cursor = index + 1;
                if matches!(tokens.get(cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == '!') {
                    cursor += 1;
                }
                if let Some(TokenTree::Group(group)) = tokens.get(cursor)
                    && group.delimiter() == Delimiter::Bracket
                {
                    let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                    interpolate_handle_bracket(&contents, summary);
                } else if let Some(TokenTree::Ident(variable)) = tokens.get(cursor) {
                    let variable = super::cfg_scan::ident_name(variable);
                    if interpolation_risky(&variable, &scope.values, summary) {
                        summary.risky = true;
                    }
                    if let Some(TokenTree::Group(group)) = tokens.get(cursor + 1)
                        && group.delimiter() == Delimiter::Bracket
                    {
                        let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                        if bracket_mentions_path_or_cfg_attr(&contents) {
                            summary.risky = true;
                        }
                    }
                    if matches!(tokens.get(cursor + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!') {
                        if matches!(variable.as_str(), "include" | "include_str" | "include_bytes") {
                            summary.risky = true;
                        }
                        if scope.values.get(&variable).is_some_and(|value| is_risky_ident_name(value)) {
                            summary.risky = true;
                        }
                    }
                }
            }
            TokenTree::Punct(punct) if !inside_macro && punct.as_char() == '&' => {
                if matches!(tokens.get(index + 1), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "mut") {
                    let mut cursor = index + 2;
                    while matches!(tokens.get(cursor), Some(TokenTree::Punct(next)) if matches!(next.as_char(), '*' | '&')) {
                        cursor += 1;
                    }
                    if let Some(TokenTree::Ident(base)) = tokens.get(cursor) {
                        let base = super::cfg_scan::ident_name(base);
                        let tracked = summary.safe_attr_vars.contains(&base)
                            || scope.values.contains_key(&base)
                            || scope.aliases.contains_key(&base);
                        if tracked {
                            summary.safe_attr_vars.remove(&base);
                            summary.tainted.insert(base.clone());
                            scope.values.insert(base, UNKNOWN_BUILDER.to_string());
                        }
                    }
                }
            }
            TokenTree::Punct(punct) if !inside_macro && punct.as_char() == '|' && closure_pipe_start(tokens, index) => {
                if let Some(end) = (index + 1..tokens.len())
                    .find(|cursor| matches!(tokens.get(*cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == '|'))
                    && let Some(params) = closure_parameter_names(&tokens[index + 1..end])
                {
                    let brace_body =
                        matches!(tokens.get(end + 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace);
                    if brace_body {
                        pending_fn_taints.push(params);
                    } else if !params.is_empty() {
                        let snapshot = snapshot_scope(summary, &scope);
                        for parameter in &params {
                            scope.values.insert(parameter.clone(), PARAM_TOKEN.to_string());
                            scope.aliases.remove(parameter);
                            scope.constructors.remove(parameter);
                            summary.tainted.insert(parameter.clone());
                            summary.safe_attr_vars.remove(parameter);
                            summary.dangerous_idents.remove(parameter);
                        }
                        closure_restores.push((snapshot, params));
                    }
                }
            }
            TokenTree::Ident(ident) => {
                let name = super::cfg_scan::ident_name(ident);
                if !inside_macro {
                    if name == "fn"
                        && let Some(parameters) = function_signature_parameters(tokens, index + 1)
                    {
                        pending_fn_taints.push(parameters);
                    }
                    if name == "for"
                        && let Some((bindings, targets)) = for_loop_info(tokens, index)
                        && let Some(target) = targets.first()
                    {
                        summary.safe_attr_vars.remove(target);
                        summary.tainted.insert(target.clone());
                        scope.values.insert(target.clone(), UNKNOWN_BUILDER.to_string());
                        for binding in &bindings {
                            scope.aliases.insert(binding.clone(), target.clone());
                        }
                    }
                    if name == "let" {
                        scan_let(tokens, index, context, &mut scope, summary);
                    }
                    if name != "let" && chain_root(tokens, index) {
                        apply_builder_update(ufcs_string_update(tokens, index, context, &scope.values), &mut scope);
                        handle_chain(tokens, index, context, &mut scope, summary);
                    }
                }
                if name == "parse" {
                    note_parse_sink(tokens, index, context, &scope.values, summary);
                } else if name == "return" {
                    let mut end = index + 1;
                    while end < tokens.len() && !matches!(&tokens[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
                        end += 1;
                    }
                    if expression_risky_text(&tokens[index + 1..end], context, &scope.values) {
                        summary.risky = true;
                    }
                } else if is_parse_sink_name(&name)
                    && let Some((_, _, arguments)) = parse_path_call_at(tokens, index)
                {
                    for part in split_commas(&arguments) {
                        if !part.is_empty() && sink_expression_is_risky(&part, context, &scope.values) {
                            summary.risky = true;
                        }
                    }
                }
                note_token_api_call(tokens, index, context, &scope, summary);
                if name == "macro_rules"
                    && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
                    && let Some(TokenTree::Group(body)) = tokens.get(index + 3)
                {
                    let inner: Vec<TokenTree> = body.stream().into_iter().collect();
                    let _ = scan_risky_slice(&inner, true, false, diagnostic, true, depth + 1, context, &scope, summary);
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
                    if matches!(name.as_str(), "write" | "writeln")
                        && tokens_mention_any(&write_arguments, &summary.tainted)
                        && let Some(receiver) =
                            receiver_ident(split_commas(&write_arguments).first().map(Vec::as_slice).unwrap_or(&[]))
                    {
                        summary.tainted.insert(receiver);
                    }
                    if !diagnostic && !macro_is_diagnostic {
                        apply_builder_update(write_macro_update(&name, &write_arguments, context, &scope.values), &mut scope);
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
                        &scope,
                        summary,
                    );
                    index += 3;
                    continue;
                }
            }
            TokenTree::Group(group) => {
                apply_builder_update(parenthesized_string_method_update(tokens, index, context, &scope.values), &mut scope);
                let child_repetition = inside_macro
                    && (in_repetition
                        || (index > 0 && matches!(&tokens[index - 1], TokenTree::Punct(punct) if punct.as_char() == '#')));
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                let body_taint = if group.delimiter() == Delimiter::Brace && !pending_fn_taints.is_empty() {
                    Some(pending_fn_taints.remove(0))
                } else {
                    None
                };
                let child_tail_risk = !diagnostic
                    && group.delimiter() == Delimiter::Brace
                    && brace_is_block(tokens, index, body_taint.is_some())
                    && !is_control_flow_block(tokens, index);
                let snapshot = snapshot_scope(summary, &scope);
                let mut child_initial = scope.clone();
                let mut declared_params = HashSet::new();
                if let Some(parameters) = &body_taint {
                    for parameter in parameters {
                        child_initial.values.insert(parameter.clone(), PARAM_TOKEN.to_string());
                        child_initial.aliases.remove(parameter);
                        child_initial.constructors.remove(parameter);
                        summary.tainted.insert(parameter.clone());
                        summary.safe_attr_vars.remove(parameter);
                        summary.dangerous_idents.remove(parameter);
                        declared_params.insert(parameter.clone());
                    }
                }
                let mut child = scan_risky_slice(
                    &inner,
                    inside_macro,
                    child_repetition,
                    diagnostic,
                    child_tail_risk,
                    depth + 1,
                    context,
                    &child_initial,
                    summary,
                );
                for parameter in declared_params {
                    child.declared.insert(parameter);
                }
                merge_child_scope(&mut scope, child, &snapshot, summary);
            }
            _ => {}
        }
        if matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if matches!(punct.as_char(), ';' | ',')) {
            if !pending_fn_taints.is_empty()
                && matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ';')
            {
                pending_fn_taints.clear();
            }
            while let Some((snapshot, names)) = closure_restores.pop() {
                restore_names(&mut scope, summary, &snapshot, &names);
            }
        }
        index += 1;
    }
    while let Some((snapshot, names)) = closure_restores.pop() {
        restore_names(&mut scope, summary, &snapshot, &names);
    }
    if tail_risk && !diagnostic && tail_risky(tokens, context, &scope.values) {
        summary.risky = true;
    }
    scope
}

pub(super) fn risky_synthesis_in_sources(root: &Path, files: &[(String, String)]) -> Result<bool, String> {
    let mut parsed = Vec::new();
    for (relative, source) in files {
        let tokens = tokenize(source).map_err(|error| format!("{relative}: cannot tokenize proc-macro source: {error}"))?;
        if super::proc_macro_deps::inner_attributes_dead(&tokens) {
            continue;
        }
        parsed.push((relative.clone(), tokens));
    }
    let mut per_file_consts: Vec<HashMap<String, String>> = Vec::new();
    let mut global_values: HashMap<String, String> = HashMap::new();
    let mut global_conflicts: HashSet<String> = HashSet::new();
    for (relative, tokens) in &parsed {
        let mut consts = HashMap::new();
        let mut conflicts = HashSet::new();
        collect_const_strings(tokens, &mut consts, &mut conflicts, Some(root), relative);
        for (name, value) in &consts {
            match global_values.get(name) {
                Some(existing) if existing != value => {
                    global_conflicts.insert(name.clone());
                }
                Some(_) => {}
                None => {
                    global_values.insert(name.clone(), value.clone());
                }
            }
        }
        for name in conflicts {
            global_conflicts.insert(name);
        }
        per_file_consts.push(consts);
    }
    for consts in per_file_consts.iter_mut() {
        for name in &global_conflicts {
            consts.insert(name.clone(), UNKNOWN_BUILDER.to_string());
        }
        for (name, value) in &global_values {
            if !consts.contains_key(name) && !global_conflicts.contains(name) {
                consts.insert(name.clone(), value.clone());
            }
        }
    }
    let aliases = collect_token_source_aliases(&parsed);
    for (index, (relative, tokens)) in parsed.iter().enumerate() {
        let context = ScanContext {
            root: Some(root),
            source_rel: relative,
            consts: &per_file_consts[index],
        };
        let mut summary = SynthesisSummary {
            token_aliases: aliases.per_file.get(index).cloned().unwrap_or_default(),
            token_modules: aliases.modules.clone(),
            source_module: aliases.module_of_file.get(index).cloned().unwrap_or_default(),
            ..SynthesisSummary::default()
        };
        let _ = scan_risky_slice(tokens, false, false, false, false, 0, &context, &ScopeState::default(), &mut summary);
        if summary.risky {
            return Ok(true);
        }
    }
    Ok(false)
}
