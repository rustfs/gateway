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

//! Taint, pattern, and scope-state helpers for proc-macro source scanning.
//!
//! Responsible for: extracting per-function parameter taint sets, propagating reference aliases and
//! unknown builder calls, pattern bindings (including typed, destructured, and composite-value
//! forms), loop/`while let`/`if let` binding propagation, lexical scope snapshots, and identifier
//! mentions. NOT responsible for: token stream risk classification, quote analysis, or source
//! traversal. Upstream: proc-macro token trees. Downstream: `proc_macro_scan.rs`.

use std::collections::{HashMap, HashSet};

use proc_macro2::{Delimiter, TokenTree};

use super::proc_macro_text::{MacroAliases, SynthesisSummary};

#[path = "proc_macro_values.rs"]
pub(super) mod values;

/// One destructured value: its folded string (when evaluable) and whether it carries taint or an
/// unresolved producer.
#[derive(Clone, Debug)]
pub(super) struct ValueSlot {
    pub(super) value: Option<String>,
    pub(super) risky: bool,
    pub(super) composite: Option<Box<CompositeValue>>,
}

#[derive(Clone, Debug)]
pub(super) enum CompositeValue {
    Tuple(Vec<ValueSlot>),
    Array(Vec<ValueSlot>),
    Struct(Vec<(String, ValueSlot)>),
}

/// Lexical state tracked per source-token scope.
#[derive(Clone, Default)]
pub(super) struct ScopeState {
    pub(super) values: HashMap<String, String>,
    pub(super) aliases: HashMap<String, String>,
    pub(super) constructors: HashMap<String, String>,
    pub(super) composites: HashMap<String, CompositeValue>,
    pub(super) parsed_streams: HashMap<String, bool>,
    pub(super) delimiters: HashMap<String, String>,
    pub(super) declared: HashSet<String>,
}

/// Snapshot of the cross-scope summary sets and scope maps taken before entering a child scope.
pub(super) struct ScopeSnapshot {
    pub(super) tainted: HashSet<String>,
    pub(super) safe: HashSet<String>,
    pub(super) dangerous: HashSet<String>,
    pub(super) values: HashMap<String, String>,
    pub(super) aliases: HashMap<String, String>,
    pub(super) constructors: HashMap<String, String>,
    pub(super) composites: HashMap<String, CompositeValue>,
    pub(super) parsed_streams: HashMap<String, bool>,
    pub(super) delimiters: HashMap<String, String>,
    pub(super) macro_aliases: MacroAliases,
    pub(super) source_module: String,
}

pub(super) fn snapshot_scope(summary: &SynthesisSummary, scope: &ScopeState) -> ScopeSnapshot {
    ScopeSnapshot {
        tainted: summary.tainted.clone(),
        safe: summary.safe_attr_vars.clone(),
        dangerous: summary.dangerous_idents.clone(),
        values: scope.values.clone(),
        aliases: scope.aliases.clone(),
        constructors: scope.constructors.clone(),
        composites: scope.composites.clone(),
        parsed_streams: scope.parsed_streams.clone(),
        delimiters: scope.delimiters.clone(),
        macro_aliases: summary.macro_aliases.clone(),
        source_module: summary.source_module.clone(),
    }
}

fn merged_set(current: &HashSet<String>, before: &HashSet<String>, declared: &HashSet<String>) -> HashSet<String> {
    let mut merged = current.clone();
    for name in declared {
        if before.contains(name) {
            merged.insert(name.clone());
        } else {
            merged.remove(name);
        }
    }
    merged
}

fn merged_map(
    current: &HashMap<String, String>,
    before: &HashMap<String, String>,
    declared: &HashSet<String>,
) -> HashMap<String, String> {
    let mut merged = current.clone();
    for name in declared {
        match before.get(name) {
            Some(value) => {
                merged.insert(name.clone(), value.clone());
            }
            None => {
                merged.remove(name);
            }
        }
    }
    merged
}

fn merged_composite_map(
    current: &HashMap<String, CompositeValue>,
    before: &HashMap<String, CompositeValue>,
    declared: &HashSet<String>,
) -> HashMap<String, CompositeValue> {
    let mut merged = current.clone();
    for name in declared {
        match before.get(name) {
            Some(value) => {
                merged.insert(name.clone(), value.clone());
            }
            None => {
                merged.remove(name);
            }
        }
    }
    merged
}

fn merged_bool_map(
    current: &HashMap<String, bool>,
    before: &HashMap<String, bool>,
    declared: &HashSet<String>,
) -> HashMap<String, bool> {
    let mut merged = current.clone();
    for name in declared {
        match before.get(name) {
            Some(value) => {
                merged.insert(name.clone(), *value);
            }
            None => {
                merged.remove(name);
            }
        }
    }
    merged
}

/// Restores the captured state for `names` only, keeping mutations to all other bindings.
pub(super) fn restore_names(
    scope: &mut ScopeState,
    summary: &mut SynthesisSummary,
    snapshot: &ScopeSnapshot,
    names: &HashSet<String>,
) {
    summary.tainted = merged_set(&summary.tainted, &snapshot.tainted, names);
    summary.safe_attr_vars = merged_set(&summary.safe_attr_vars, &snapshot.safe, names);
    summary.dangerous_idents = merged_set(&summary.dangerous_idents, &snapshot.dangerous, names);
    scope.values = merged_map(&scope.values, &snapshot.values, names);
    scope.aliases = merged_map(&scope.aliases, &snapshot.aliases, names);
    scope.constructors = merged_map(&scope.constructors, &snapshot.constructors, names);
    scope.composites = merged_composite_map(&scope.composites, &snapshot.composites, names);
    scope.parsed_streams = merged_bool_map(&scope.parsed_streams, &snapshot.parsed_streams, names);
    scope.delimiters = merged_map(&scope.delimiters, &snapshot.delimiters, names);
}

/// Merges a scanned child scope into its parent: declared names are restored to the parent state,
/// while mutations of outer bindings propagate. Import aliases and the active module path are
/// lexical, so they always restore to the parent state after the child scope ends.
pub(super) fn merge_child_scope(
    parent: &mut ScopeState,
    child: ScopeState,
    snapshot: &ScopeSnapshot,
    summary: &mut SynthesisSummary,
) {
    summary.tainted = merged_set(&summary.tainted, &snapshot.tainted, &child.declared);
    summary.safe_attr_vars = merged_set(&summary.safe_attr_vars, &snapshot.safe, &child.declared);
    summary.dangerous_idents = merged_set(&summary.dangerous_idents, &snapshot.dangerous, &child.declared);
    summary.macro_aliases = snapshot.macro_aliases.clone();
    summary.source_module = snapshot.source_module.clone();
    parent.values = merged_map(&child.values, &snapshot.values, &child.declared);
    parent.aliases = merged_map(&child.aliases, &snapshot.aliases, &child.declared);
    parent.constructors = merged_map(&child.constructors, &snapshot.constructors, &child.declared);
    parent.composites = merged_composite_map(&child.composites, &snapshot.composites, &child.declared);
    parent.parsed_streams = merged_bool_map(&child.parsed_streams, &snapshot.parsed_streams, &child.declared);
    parent.delimiters = merged_map(&child.delimiters, &snapshot.delimiters, &child.declared);
}

fn split_top_level(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    let mut angle_depth = 0usize;
    for token in tokens {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == '<' => {
                angle_depth += 1;
                current.push(token.clone());
            }
            TokenTree::Punct(punct) if punct.as_char() == '>' => {
                angle_depth = angle_depth.saturating_sub(1);
                current.push(token.clone());
            }
            TokenTree::Punct(punct) if punct.as_char() == ',' && angle_depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(token.clone()),
        }
    }
    parts.push(current);
    parts
}

fn is_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && (matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
            || (index > 0 && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')))
}

pub(super) fn split_pattern_and_type(part: &[TokenTree]) -> &[TokenTree] {
    let mut angle_depth = 0usize;
    for (index, token) in part.iter().enumerate() {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == '<' => angle_depth += 1,
            TokenTree::Punct(punct) if punct.as_char() == '>' => angle_depth = angle_depth.saturating_sub(1),
            TokenTree::Punct(punct) if punct.as_char() == ':' && angle_depth == 0 && !is_double_colon(part, index) => {
                return &part[..index];
            }
            _ => {}
        }
    }
    part
}

pub(super) fn parameter_pattern_names(part: &[TokenTree]) -> HashSet<String> {
    let mut names = Vec::new();
    collect_pattern_bindings(split_pattern_and_type(part), &mut names);
    names.into_iter().collect()
}

fn function_parameter_names(parameters: &proc_macro2::Group) -> HashSet<String> {
    let inner: Vec<TokenTree> = parameters.stream().into_iter().collect();
    let mut names = HashSet::new();
    for part in split_top_level(&inner) {
        if part.is_empty() {
            continue;
        }
        names.extend(parameter_pattern_names(&part));
    }
    names
}

pub(super) fn closure_parameter_names(tokens: &[TokenTree]) -> Option<HashSet<String>> {
    let mut names = HashSet::new();
    for part in split_top_level(tokens) {
        if part.is_empty() {
            continue;
        }
        for token in &part {
            if let TokenTree::Punct(punct) = token
                && !matches!(punct.as_char(), '&' | '*' | ':' | '\'' | '<' | '>' | '+' | '?')
            {
                return None;
            }
        }
        names.extend(parameter_pattern_names(&part));
    }
    Some(names)
}

pub(super) fn function_signature_parameters(tokens: &[TokenTree], start: usize) -> Option<HashSet<String>> {
    if !matches!(tokens.get(start), Some(TokenTree::Ident(_))) {
        return None;
    }
    let mut cursor = start + 1;
    let mut angle_depth = 0usize;
    while cursor < tokens.len() {
        match &tokens[cursor] {
            TokenTree::Punct(punct) if punct.as_char() == '<' => angle_depth += 1,
            TokenTree::Punct(punct) if punct.as_char() == '>' => angle_depth = angle_depth.saturating_sub(1),
            TokenTree::Punct(punct) if punct.as_char() == ';' || punct.as_char() == '{' => return None,
            TokenTree::Group(group) if group.delimiter() == Delimiter::Parenthesis && angle_depth == 0 => {
                return Some(function_parameter_names(group));
            }
            TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => return None,
            _ => {}
        }
        cursor += 1;
    }
    None
}

pub(super) fn let_rhs_range(tokens: &[TokenTree], index: usize) -> Option<(usize, usize)> {
    let mut cursor = index + 1;
    let mut equals = None;
    while cursor < tokens.len() {
        match &tokens[cursor] {
            TokenTree::Punct(punct) if punct.as_char() == '=' && equals.is_none() => {
                if matches!(tokens.get(cursor + 1), Some(TokenTree::Punct(next)) if matches!(next.as_char(), '=' | '>')) {
                    return None;
                }
                equals = Some(cursor + 1);
            }
            TokenTree::Punct(punct) if punct.as_char() == ';' => {
                return equals.map(|start| (start, cursor));
            }
            _ => {}
        }
        cursor += 1;
    }
    None
}

/// Returns the bound names of a `let` pattern, including typed and destructured patterns.
pub(super) fn let_pattern_bindings(tokens: &[TokenTree], index: usize) -> Vec<String> {
    let Some((rhs_start, _)) = let_rhs_range(tokens, index) else {
        return Vec::new();
    };
    let equals = rhs_start.saturating_sub(1);
    if equals <= index + 1 {
        return Vec::new();
    }
    let pattern = split_pattern_and_type(&tokens[index + 1..equals]);
    let mut names = Vec::new();
    collect_pattern_bindings(pattern, &mut names);
    names
}

pub(super) fn rhs_reference_aliases(tokens: &[TokenTree], scoped: &HashMap<String, String>, out: &mut Vec<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '&') {
            let mut cursor = index + 1;
            if matches!(tokens.get(cursor), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "mut") {
                cursor += 1;
            }
            while matches!(tokens.get(cursor), Some(TokenTree::Punct(punct)) if matches!(punct.as_char(), '*' | '&')) {
                cursor += 1;
            }
            if let Some(TokenTree::Ident(ident)) = tokens.get(cursor) {
                let name = super::cfg_scan::ident_name(ident);
                if scoped.contains_key(&name) {
                    out.push(name);
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            rhs_reference_aliases(&inner, scoped, out);
        }
        index += 1;
    }
}

pub(super) fn rhs_has_mutable_reference(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '&')
            && matches!(tokens.get(index + 1), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "mut")
        {
            return true;
        }
        if let TokenTree::Group(group) = &tokens[index]
            && rhs_has_mutable_reference(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

pub(super) fn rhs_has_unknown_call(tokens: &[TokenTree]) -> bool {
    rhs_has_unknown_call_in(tokens, &MacroAliases::default())
}

pub(super) fn rhs_has_unknown_call_in(tokens: &[TokenTree], quote_aliases: &MacroAliases) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = super::cfg_scan::ident_name(ident);
            if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
            {
                if name != "quote" && name != "quote_spanned" && !quote_aliases.is_quote_like(&name) {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    if rhs_has_unknown_call_in(&inner, quote_aliases) {
                        return true;
                    }
                }
                index += 3;
                continue;
            }
            if let Some(TokenTree::Group(group)) = tokens.get(index + 1)
                && group.delimiter() == Delimiter::Parenthesis
                && !matches!(tokens.get(index.wrapping_sub(1)), Some(TokenTree::Punct(punct)) if punct.as_char() == '.')
                && !matches!(
                    name.as_str(),
                    "String"
                        | "vec"
                        | "format"
                        | "concat"
                        | "quote"
                        | "include_str"
                        | "include_bytes"
                        | "new"
                        | "new_raw"
                        | "call_site"
                        | "span"
                        | "from"
                        | "from_iter"
                        | "once"
                        | "empty"
                        | "repeat"
                        | "iter"
                        | "into_iter"
                        | "collect"
                        | "cloned"
                        | "copied"
                        | "chain"
                        | "default"
                        | "with_capacity"
                )
            {
                return true;
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && rhs_has_unknown_call_in(&group.stream().into_iter().collect::<Vec<_>>(), quote_aliases)
        {
            return true;
        }
        index += 1;
    }
    false
}

pub(super) fn collect_pattern_bindings(tokens: &[TokenTree], names: &mut Vec<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Ident(ident) => {
                let name = super::cfg_scan::ident_name(ident);
                if matches!(name.as_str(), "mut" | "ref" | "_" | "self") {
                    index += 1;
                    continue;
                }
                if index > 0
                    && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                    && matches!(tokens.get(index - 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                {
                    index += 1;
                    continue;
                }
                if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                    && !is_double_colon(tokens, index + 1)
                {
                    index += 2;
                    continue;
                }
                if let Some(TokenTree::Group(group)) = tokens.get(index + 1) {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    collect_pattern_bindings(&inner, names);
                    index += 2;
                    continue;
                }
                names.push(name);
                index += 1;
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                collect_pattern_bindings(&inner, names);
                index += 1;
            }
            _ => index += 1,
        }
    }
}

/// Extracts `for <pattern> in <iter> { ... }` binding names, mutable iterator targets, and the
/// iterated expression tokens.
pub(super) fn for_loop_info(tokens: &[TokenTree], index: usize) -> Option<(Vec<String>, Vec<String>, Vec<TokenTree>)> {
    if !matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "for") {
        return None;
    }
    let mut cursor = index + 1;
    let mut in_index = None;
    while cursor < tokens.len() {
        if matches!(&tokens[cursor], TokenTree::Ident(ident) if super::cfg_scan::ident_name(ident) == "in") {
            in_index = Some(cursor);
            break;
        }
        cursor += 1;
    }
    let in_index = in_index?;
    let pattern = split_pattern_and_type(&tokens[index + 1..in_index]);
    let mut bindings = Vec::new();
    collect_pattern_bindings(pattern, &mut bindings);
    let mut iter_end = in_index + 1;
    while iter_end < tokens.len() {
        if matches!(tokens.get(iter_end), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace) {
            break;
        }
        iter_end += 1;
    }
    let iter_tokens = tokens[in_index + 1..iter_end].to_vec();
    let mut targets = Vec::new();
    collect_mutable_reference_targets(&iter_tokens, &mut targets);
    collect_mutable_iterator_targets(&iter_tokens, &mut targets);
    targets.sort();
    targets.dedup();
    Some((bindings, targets, iter_tokens))
}

/// Extracts bindings, iterated expression tokens, and the body start index for `while let` /
/// `if let` conditions (which have no terminating semicolon before the body).
pub(super) struct LetCondition<'a> {
    pub(super) bindings: Vec<String>,
    pub(super) rhs: &'a [TokenTree],
}

pub(super) fn let_condition_info<'a>(tokens: &'a [TokenTree], let_index: usize) -> Option<LetCondition<'a>> {
    if let_index == 0 {
        return None;
    }
    let TokenTree::Ident(previous) = tokens.get(let_index - 1)? else {
        return None;
    };
    if !matches!(super::cfg_scan::ident_name(previous).as_str(), "while" | "if") {
        return None;
    }
    let mut cursor = let_index + 1;
    let mut equals = None;
    while cursor < tokens.len() {
        match &tokens[cursor] {
            TokenTree::Punct(punct) if punct.as_char() == '=' && equals.is_none() => {
                if matches!(tokens.get(cursor + 1), Some(TokenTree::Punct(next)) if matches!(next.as_char(), '=' | '>')) {
                    return None;
                }
                equals = Some(cursor);
                break;
            }
            TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => return None,
            TokenTree::Punct(punct) if punct.as_char() == ';' => return None,
            _ => {}
        }
        cursor += 1;
    }
    let equals = equals?;
    let pattern = split_pattern_and_type(&tokens[let_index + 1..equals]);
    let mut bindings = Vec::new();
    collect_pattern_bindings(pattern, &mut bindings);
    let mut end = equals + 1;
    while end < tokens.len() {
        if matches!(tokens.get(end), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace) {
            break;
        }
        end += 1;
    }
    Some(LetCondition {
        bindings,
        rhs: &tokens[equals + 1..end],
    })
}

pub(super) fn collect_mutable_iterator_targets(tokens: &[TokenTree], out: &mut Vec<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = super::cfg_scan::ident_name(ident);
            if super::proc_macro_safety::mutable_borrow_method(&name)
                && matches!(tokens.get(index + 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
                && index >= 2
                && matches!(tokens.get(index - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '.')
            {
                let mut cursor = index - 2;
                while let Some(TokenTree::Ident(receiver)) = tokens.get(cursor) {
                    out.push(super::cfg_scan::ident_name(receiver));
                    if cursor >= 2 && matches!(tokens.get(cursor - 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '.') {
                        cursor -= 2;
                        continue;
                    }
                    break;
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_mutable_iterator_targets(&group.stream().into_iter().collect::<Vec<_>>(), out);
        }
        index += 1;
    }
}

pub(super) fn collect_mutable_reference_targets(tokens: &[TokenTree], out: &mut Vec<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '&')
            && matches!(tokens.get(index + 1), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "mut")
        {
            let mut cursor = index + 2;
            while matches!(tokens.get(cursor), Some(TokenTree::Punct(punct)) if matches!(punct.as_char(), '*' | '&')) {
                cursor += 1;
            }
            if let Some(TokenTree::Ident(ident)) = tokens.get(cursor) {
                out.push(super::cfg_scan::ident_name(ident));
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            collect_mutable_reference_targets(&inner, out);
        }
        index += 1;
    }
}

pub(super) fn rhs_alias_target(tokens: &[TokenTree], scoped: &HashMap<String, String>) -> Option<String> {
    let mut cursor = 0usize;
    if matches!(tokens.get(cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == '&') {
        cursor += 1;
    }
    if matches!(tokens.get(cursor), Some(TokenTree::Ident(ident)) if super::cfg_scan::ident_name(ident) == "mut") {
        cursor += 1;
    }
    if cursor + 1 == tokens.len()
        && let TokenTree::Ident(ident) = &tokens[cursor]
    {
        let name = super::cfg_scan::ident_name(ident);
        if scoped.contains_key(&name) {
            return Some(name);
        }
    }
    None
}

pub(super) fn tokens_mention_any(tokens: &[TokenTree], names: &HashSet<String>) -> bool {
    let mut previous: Option<&TokenTree> = None;
    let mut before_previous: Option<&TokenTree> = None;
    for token in tokens {
        match token {
            TokenTree::Ident(ident) if names.contains(&super::cfg_scan::ident_name(ident)) => {
                let after_dot = matches!(previous, Some(TokenTree::Punct(punct)) if punct.as_char() == '.');
                let after_path = matches!(previous, Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                    && matches!(before_previous, Some(TokenTree::Punct(punct)) if punct.as_char() == ':');
                if !after_dot && !after_path {
                    return true;
                }
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if tokens_mention_any(&inner, names) {
                    return true;
                }
            }
            _ => {}
        }
        before_previous = previous;
        previous = Some(token);
    }
    false
}

pub(super) fn rhs_mentions_unknown(tokens: &[TokenTree], scoped: &HashMap<String, String>) -> bool {
    let mut previous: Option<&TokenTree> = None;
    let mut before_previous: Option<&TokenTree> = None;
    for token in tokens {
        match token {
            TokenTree::Ident(ident) => {
                let after_dot = matches!(previous, Some(TokenTree::Punct(punct)) if punct.as_char() == '.');
                let after_path = matches!(previous, Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                    && matches!(before_previous, Some(TokenTree::Punct(punct)) if punct.as_char() == ':');
                if !after_dot
                    && !after_path
                    && scoped.get(&super::cfg_scan::ident_name(ident)).is_some_and(|value| {
                        value.contains(super::proc_macro_strings::UNKNOWN_BUILDER)
                            || value.contains(super::proc_macro_text::UNKNOWN_FORMAT)
                    })
                {
                    return true;
                }
            }
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if rhs_mentions_unknown(&inner, scoped) {
                    return true;
                }
            }
            _ => {}
        }
        before_previous = previous;
        previous = Some(token);
    }
    false
}
