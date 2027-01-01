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

use super::cfg_polarity::GateState;
use super::include_aliases::leading_probe_attribute_gate;
use super::path_targets::item_end;
use super::proc_macro_builders::{
    apply_builder_update, chain_root, parenthesized_string_method_update, ufcs_string_update, write_macro_update,
};
use super::proc_macro_safety::{brace_is_block, closure_pipe_start, is_control_flow_block};
use super::proc_macro_sink::{
    is_diagnostic_macro, is_parse_sink_name, note_parse_sink, note_parsed_fragment_collection, note_token_stream_assembly,
    return_expression_is_risky, sink_expression_is_risky, tail_risky,
};
use super::proc_macro_strings::{
    PARAM_TOKEN, ScanContext, UNKNOWN_BUILDER, collect_const_strings, parse_path_call_at, receiver_ident, split_commas,
};
use super::proc_macro_taint::{
    ScopeSnapshot, ScopeState, closure_parameter_names, function_signature_parameters, merge_child_scope, restore_names,
    snapshot_scope, tokens_mention_any,
};
use super::proc_macro_text::SynthesisSummary;
use super::proc_macro_tokens::{
    bracket_mentions_path_or_cfg_attr, collect_token_source_aliases, delimiter_variant_from_use_path, is_delimiter_glob,
    is_risky_ident_name, note_token_api_call, record_delimiter_const,
};
use super::rust_source::tokenize;
use super::token_util::{parse_use_entries, use_clause_at};

#[path = "proc_macro_flow.rs"]
mod flow;

type ClosureRestore = (ScopeSnapshot, HashSet<String>);

enum UseBindingKind {
    Quote,
    QuoteSpanned,
    FormatIdent,
    ParseSink,
    DelimiterVariant(&'static str),
    Other,
}

fn use_binding_kind(path: &[String]) -> UseBindingKind {
    if let Some(variant) = delimiter_variant_from_use_path(path) {
        return UseBindingKind::DelimiterVariant(variant);
    }
    match path {
        [origin, name] if origin == "quote" && name == "quote" => UseBindingKind::Quote,
        [origin, name] if origin == "quote" && name == "quote_spanned" => UseBindingKind::QuoteSpanned,
        [origin, name] if origin == "quote" && name == "format_ident" => UseBindingKind::FormatIdent,
        [origin, name] if origin == "syn" && matches!(name.as_str(), "parse_str" | "parse2" | "parse_macro_input" | "parse") => {
            UseBindingKind::ParseSink
        }
        [root, module, name] if matches!(root.as_str(), "std" | "core" | "alloc") && module == "str" && name == "FromStr" => {
            UseBindingKind::ParseSink
        }
        _ => UseBindingKind::Other,
    }
}

fn record_macro_use_aliases(tokens: &[TokenTree], index: usize, summary: &mut SynthesisSummary) {
    let Some((clause, _)) = use_clause_at(tokens, index) else {
        return;
    };
    let mut cursor = 0usize;
    let mut entries = Vec::new();
    let mut globs = Vec::new();
    parse_use_entries(&clause, &mut cursor, &[], &mut entries, &mut globs);
    for (path, binding) in entries {
        if summary.macro_aliases.shadowed.contains(&binding) {
            continue;
        }
        match use_binding_kind(&path) {
            UseBindingKind::Quote => {
                summary.macro_aliases.clear_binding(&binding);
                summary.macro_aliases.quote.insert(binding);
            }
            UseBindingKind::QuoteSpanned => {
                summary.macro_aliases.clear_binding(&binding);
                summary.macro_aliases.quote_spanned.insert(binding);
            }
            UseBindingKind::FormatIdent => {
                summary.macro_aliases.clear_binding(&binding);
                summary.macro_aliases.format_ident.insert(binding);
            }
            UseBindingKind::ParseSink => {
                summary.macro_aliases.clear_binding(&binding);
                summary.macro_aliases.parse_sink.insert(binding);
            }
            UseBindingKind::DelimiterVariant(variant) => {
                summary.macro_aliases.clear_binding(&binding);
                summary.macro_aliases.delimiters.insert(binding, variant.to_string());
            }
            UseBindingKind::Other => {
                summary.macro_aliases.clear_binding(&binding);
                summary.macro_aliases.shadowed.insert(binding);
            }
        }
    }
    for glob in globs {
        if is_delimiter_glob(&glob) {
            for variant in ["Bracket", "Brace", "Parenthesis", "None"] {
                if !summary.macro_aliases.shadowed.contains(variant) {
                    summary
                        .macro_aliases
                        .delimiters
                        .insert(variant.to_string(), variant.to_string());
                }
            }
        }
    }
}

fn inline_module_name(tokens: &[TokenTree], index: usize) -> Option<String> {
    if index >= 2
        && let TokenTree::Ident(name) = &tokens[index - 1]
        && matches!(&tokens[index - 2], TokenTree::Ident(keyword) if super::cfg_scan::ident_name(keyword) == "mod")
    {
        return Some(super::cfg_scan::ident_name(name));
    }
    None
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
            let (current, gate, inner_gate) = leading_probe_attribute_gate(tokens, index);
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
                if matches!(tokens.get(cursor), Some(TokenTree::Punct(next)) if next.as_char() == '$') {
                    summary.risky = true;
                } else if let Some(TokenTree::Group(group)) = tokens.get(cursor) {
                    let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                    if contents
                        .iter()
                        .any(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == '$'))
                    {
                        summary.risky = true;
                    }
                    if group.delimiter() == Delimiter::Bracket {
                        flow::interpolate_handle_bracket(&contents, summary);
                    }
                } else if let Some(TokenTree::Ident(variable)) = tokens.get(cursor) {
                    let variable = super::cfg_scan::ident_name(variable);
                    if flow::interpolation_is_risky(&variable, &scope.values, summary) {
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
                            scope.composites.remove(&base);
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
                            scope.composites.remove(parameter);
                            scope.parsed_streams.remove(parameter);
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
                    if name == "for" {
                        flow::handle_for_loop(tokens, index, context, &mut scope, summary);
                    }
                    if name == "let" {
                        flow::scan_let(tokens, index, context, &mut scope, summary);
                    }
                    if name == "use" {
                        record_macro_use_aliases(tokens, index, summary);
                    }
                    if matches!(name.as_str(), "const" | "static") {
                        record_delimiter_const(tokens, index, summary, &scope);
                    }
                    if name != "let" && chain_root(tokens, index) {
                        apply_builder_update(ufcs_string_update(tokens, index, context, &scope.values), &mut scope);
                        flow::handle_chain(tokens, index, context, &mut scope, summary);
                    }
                }
                if name == "parse" {
                    note_parse_sink(tokens, index, context, &scope.values, summary);
                } else if name == "return" {
                    let mut end = index + 1;
                    while end < tokens.len() && !matches!(&tokens[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
                        end += 1;
                    }
                    if return_expression_is_risky(&tokens[index + 1..end], context, &scope.values, &summary.macro_aliases) {
                        summary.risky = true;
                    }
                } else if (is_parse_sink_name(&name) || summary.macro_aliases.is_parse_sink(&name))
                    && let Some((_, _, arguments)) = parse_path_call_at(tokens, index)
                {
                    for part in split_commas(&arguments) {
                        if !part.is_empty() && sink_expression_is_risky(&part, context, &scope.values) {
                            summary.risky = true;
                        }
                    }
                }
                if (name == "parse_macro_input" || summary.macro_aliases.is_parse_sink(&name))
                    && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                {
                    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                    if sink_expression_is_risky(&arguments, context, &scope.values) {
                        summary.risky = true;
                    }
                }
                note_token_stream_assembly(tokens, index, context, &scope.values, &scope.parsed_streams, summary);
                note_token_api_call(tokens, index, context, &scope, summary);
                if let Some((macro_name, body)) = super::token_util::macro_rules_body_at(tokens, index) {
                    let macro_name = super::cfg_scan::ident_name(macro_name);
                    summary.macro_aliases.clear_binding(&macro_name);
                    summary.macro_aliases.shadowed.insert(macro_name);
                    let saved_aliases = summary.macro_aliases.clone();
                    let saved_module = summary.source_module.clone();
                    let inner: Vec<TokenTree> = body.stream().into_iter().collect();
                    let _ = scan_risky_slice(&inner, true, false, diagnostic, true, depth + 1, context, &scope, summary);
                    summary.macro_aliases = saved_aliases;
                    summary.source_module = saved_module;
                    index += 4;
                    continue;
                }
                if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                {
                    if name == "vec" && group.delimiter() == Delimiter::Bracket {
                        let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                        note_parsed_fragment_collection(&contents, context, &scope.values, &scope.parsed_streams, summary);
                    }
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
                    let saved_aliases = summary.macro_aliases.clone();
                    let saved_module = summary.source_module.clone();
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
                    summary.macro_aliases = saved_aliases;
                    summary.source_module = saved_module;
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
                if !inside_macro && group.delimiter() == Delimiter::Bracket {
                    note_parsed_fragment_collection(&inner, context, &scope.values, &scope.parsed_streams, summary);
                }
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
                if !inside_macro
                    && group.delimiter() == Delimiter::Brace
                    && let Some(module_name) = inline_module_name(tokens, index)
                {
                    summary.source_module = if snapshot.source_module.is_empty() {
                        module_name
                    } else {
                        format!("{}::{module_name}", snapshot.source_module)
                    };
                }
                let mut child_initial = scope.clone();
                let mut declared_params = HashSet::new();
                if let Some(parameters) = &body_taint {
                    for parameter in parameters {
                        child_initial.values.insert(parameter.clone(), PARAM_TOKEN.to_string());
                        child_initial.aliases.remove(parameter);
                        child_initial.constructors.remove(parameter);
                        child_initial.composites.remove(parameter);
                        child_initial.parsed_streams.remove(parameter);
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
    if tail_risk && !diagnostic && tail_risky(tokens, context, &scope.values, &scope.parsed_streams, &summary.macro_aliases) {
        summary.risky = true;
    }
    scope
}

#[derive(Default)]
pub(super) struct SynthesisFindings {
    pub(super) risky: bool,
    pub(super) punct_hash: bool,
    pub(super) punct_bang: bool,
    pub(super) bracket_group: bool,
    pub(super) ident_danger: bool,
}

impl SynthesisFindings {
    fn merge_summary(&mut self, summary: &SynthesisSummary) {
        self.risky |= summary.risky;
        self.punct_hash |= summary.punct_hash;
        self.punct_bang |= summary.punct_bang;
        self.bracket_group |= summary.bracket_group;
        self.ident_danger |= summary.ident_danger;
    }

    pub(super) fn merge(&mut self, other: &SynthesisFindings) {
        self.risky |= other.risky;
        self.punct_hash |= other.punct_hash;
        self.punct_bang |= other.punct_bang;
        self.bracket_group |= other.bracket_group;
        self.ident_danger |= other.ident_danger;
    }

    fn token_api_risky(&self) -> bool {
        (self.punct_hash && self.bracket_group) || (self.ident_danger && (self.punct_hash || self.punct_bang))
    }

    pub(super) fn is_risky(&self) -> bool {
        self.risky || self.token_api_risky()
    }
}

pub(super) fn synthesis_findings_in_sources(root: &Path, files: &[(String, String)]) -> Result<SynthesisFindings, String> {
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
    let mut findings = SynthesisFindings::default();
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
        findings.merge_summary(&summary);
        if findings.is_risky() {
            return Ok(findings);
        }
    }
    Ok(findings)
}

pub(super) fn risky_synthesis_in_sources(root: &Path, files: &[(String, String)]) -> Result<bool, String> {
    Ok(synthesis_findings_in_sources(root, files)?.is_risky())
}
