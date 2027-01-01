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

//! Macro-risk and probe-configuration scanning for the DTO path guard.
//!
//! Responsible for: detecting metavariable-built attributes and attributed macro invocations,
//! collecting cfg atoms and feature mentions from source tokens, and choosing feature/target/debug
//! probe variants for crates whose cfg predicates are synthesized by macros. NOT responsible for: source rewriting, rustc
//! invocation, or path classification. Upstream: token streams of tracked sources. Downstream:
//! `cfg.rs`.

use std::collections::{BTreeSet, HashSet};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::cfg_scan::{CfgExpr, cfg_always_false, ident_is, ident_name, parse_cfg_expr, split_commas};

pub(super) fn contains_metavariable_attribute(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#') {
            let inner = matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!');
            let next = if inner { index + 2 } else { index + 1 };
            match tokens.get(next) {
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket => {
                    let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                    let metavariable_head = matches!(contents.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '$');
                    let metavariable_cfg = matches!(
                        contents.first(),
                        Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg") || ident_is(ident, "cfg_attr")
                    ) && tokens_contain_dollar(&contents);
                    if metavariable_head || metavariable_cfg {
                        return true;
                    }
                }
                Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg") || ident_is(ident, "cfg_attr") => return true,
                _ => {}
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && contains_metavariable_attribute(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

pub(super) fn tokens_contain_dollar(tokens: &[TokenTree]) -> bool {
    tokens.iter().any(|token| match token {
        TokenTree::Punct(punct) => punct.as_char() == '$',
        TokenTree::Group(group) => tokens_contain_dollar(&group.stream().into_iter().collect::<Vec<_>>()),
        _ => false,
    })
}

pub(super) fn collect_cfg_atoms(tokens: &[TokenTree], atoms: &mut BTreeSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#') {
            let inner = matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!');
            let next = if inner { index + 2 } else { index + 1 };
            if let Some(TokenTree::Group(group)) = tokens.get(next)
                && group.delimiter() == Delimiter::Bracket
            {
                let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                collect_metavariable_predicate_atoms(&contents, atoms);
            }
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && (ident_is(ident, "cfg") || ident_is(ident, "cfg_attr"))
        {
            let group_index = if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!') {
                index + 2
            } else {
                index + 1
            };
            if let Some(TokenTree::Group(group)) = tokens.get(group_index)
                && group.delimiter() == Delimiter::Parenthesis
            {
                let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                if ident_is(ident, "cfg_attr") {
                    let parts = split_commas(&arguments);
                    if let Some(predicate) = parts.first() {
                        collect_predicate_atoms(predicate, atoms);
                    }
                    for attribute in parts.iter().skip(1) {
                        collect_metavariable_predicate_atoms(attribute, atoms);
                    }
                } else {
                    collect_predicate_atoms(&arguments, atoms);
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_cfg_atoms(&group.stream().into_iter().collect::<Vec<_>>(), atoms);
        }
        index += 1;
    }
}

pub(super) fn collect_attributed_macro_names(sources: &[(String, String)]) -> Result<BTreeSet<String>, String> {
    let mut definitions: Vec<(String, Vec<TokenTree>)> = Vec::new();
    for (relative, source) in sources {
        if !source.contains("macro_rules") || !source.contains('$') {
            continue;
        }
        let tokens =
            super::rust_source::tokenize(source).map_err(|error| format!("{relative}: cannot tokenize Rust source: {error}"))?;
        collect_macro_definitions(&tokens, &mut definitions);
    }
    let mut attributed: BTreeSet<String> = definitions
        .iter()
        .filter(|(_, transcriber)| contains_metavariable_attributed_attribute(transcriber))
        .map(|(name, _)| name.clone())
        .collect();
    if attributed.is_empty() {
        return Ok(attributed);
    }
    loop {
        let mut changed = false;
        for (name, transcriber) in &definitions {
            if attributed.contains(name) {
                continue;
            }
            if tokens_invoke_any(transcriber, &attributed) {
                attributed.insert(name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    Ok(attributed)
}

pub(super) fn collect_metavariable_macro_invocation_atoms(
    tokens: &[TokenTree],
    attributed: &BTreeSet<String>,
    atoms: &mut BTreeSet<String>,
) {
    if attributed.is_empty() {
        return;
    }
    collect_invocations_of(tokens, attributed, atoms);
}

pub(super) fn collect_metavariable_negated_invocations(
    tokens: &[TokenTree],
    attributed: &BTreeSet<String>,
) -> Vec<(usize, usize, Vec<TokenTree>, bool)> {
    let mut invocations = Vec::new();
    if attributed.is_empty() {
        return invocations;
    }
    collect_negated_invocations_of(tokens, attributed, &mut invocations);
    invocations
}

fn expression_contains_negation(expression: &CfgExpr) -> bool {
    match expression {
        CfgExpr::Not(_) => true,
        CfgExpr::Any(children) | CfgExpr::All(children) => children.iter().any(expression_contains_negation),
        _ => false,
    }
}

fn collect_negated_invocations_of(
    tokens: &[TokenTree],
    names: &BTreeSet<String>,
    invocations: &mut Vec<(usize, usize, Vec<TokenTree>, bool)>,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && names.contains(&ident_name(ident))
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
        {
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            for part in split_commas(&arguments) {
                if part.is_empty()
                    || tokens_contain_dollar_token(&part)
                    || matches!(part.as_slice(), [TokenTree::Ident(head)] if ident_is(head, "cfg") || ident_is(head, "cfg_attr"))
                {
                    continue;
                }
                if parse_cfg_expr(&part).is_none() {
                    continue;
                }
                let (predicate, grouped) = match part.as_slice() {
                    [TokenTree::Group(group)] if group.delimiter() == Delimiter::Parenthesis => {
                        (group.stream().into_iter().collect::<Vec<_>>(), true)
                    }
                    _ => (part.clone(), false),
                };
                if parse_cfg_expr(&predicate)
                    .as_ref()
                    .is_some_and(|expression| expression_contains_negation(expression) || cfg_always_false(expression))
                {
                    let start = part[0].span().byte_range().start;
                    let end = part[part.len() - 1].span().byte_range().end;
                    invocations.push((start, end, predicate, grouped));
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_negated_invocations_of(&group.stream().into_iter().collect::<Vec<_>>(), names, invocations);
        }
        index += 1;
    }
}

fn contains_metavariable_attributed_attribute(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#') {
            let inner = matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!');
            let next = if inner { index + 2 } else { index + 1 };
            if let Some(TokenTree::Group(group)) = tokens.get(next)
                && group.delimiter() == Delimiter::Bracket
            {
                let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                if attribute_contents_have_metavariable_attributed(&contents) {
                    return true;
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && contains_metavariable_attributed_attribute(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

fn attribute_contents_have_metavariable_attributed(contents: &[TokenTree]) -> bool {
    if matches!(contents.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '$')
        && (contents
            .iter()
            .skip(2)
            .any(|token| matches!(token, TokenTree::Group(group) if group.delimiter() == Delimiter::Parenthesis))
            || contents
                .iter()
                .filter(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == '$'))
                .count()
                >= 2)
    {
        return true;
    }
    if let Some(TokenTree::Ident(head)) = contents.first()
        && (ident_is(head, "cfg") || ident_is(head, "cfg_attr"))
        && tokens_contain_dollar(contents)
    {
        return true;
    }
    match contents {
        [TokenTree::Ident(head), TokenTree::Group(arguments)]
            if ident_is(head, "cfg_attr") && arguments.delimiter() == Delimiter::Parenthesis =>
        {
            let parts = split_commas(&arguments.stream().into_iter().collect::<Vec<_>>());
            parts
                .iter()
                .skip(1)
                .any(|part| attribute_part_has_metavariable_attributed(part))
        }
        _ => false,
    }
}

fn attribute_part_has_metavariable_attributed(tokens: &[TokenTree]) -> bool {
    if matches!(tokens.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '$') {
        return matches!(tokens.get(1), Some(TokenTree::Ident(_)))
            && matches!(tokens.get(2), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis);
    }
    match tokens {
        [TokenTree::Ident(head), TokenTree::Group(arguments)]
            if ident_is(head, "cfg_attr") && arguments.delimiter() == Delimiter::Parenthesis =>
        {
            let parts = split_commas(&arguments.stream().into_iter().collect::<Vec<_>>());
            parts
                .iter()
                .skip(1)
                .any(|part| attribute_part_has_metavariable_attributed(part))
        }
        _ => false,
    }
}

fn collect_macro_definitions(tokens: &[TokenTree], definitions: &mut Vec<(String, Vec<TokenTree>)>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident == "macro_rules"
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 2)
            && let Some(TokenTree::Group(group)) = tokens.get(index + 3)
        {
            definitions.push((ident_name(name), group.stream().into_iter().collect()));
            index += 4;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_macro_definitions(&group.stream().into_iter().collect::<Vec<_>>(), definitions);
        }
        index += 1;
    }
}

fn tokens_invoke_any(tokens: &[TokenTree], names: &BTreeSet<String>) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && names.contains(&ident_name(ident))
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && matches!(tokens.get(index + 2), Some(TokenTree::Group(_)))
        {
            return true;
        }
        if let TokenTree::Group(group) = &tokens[index]
            && tokens_invoke_any(&group.stream().into_iter().collect::<Vec<_>>(), names)
        {
            return true;
        }
        index += 1;
    }
    false
}

fn tokens_contain_dollar_token(tokens: &[TokenTree]) -> bool {
    tokens.iter().any(|token| match token {
        TokenTree::Punct(punct) => punct.as_char() == '$',
        TokenTree::Group(group) => tokens_contain_dollar_token(&group.stream().into_iter().collect::<Vec<_>>()),
        _ => false,
    })
}

fn collect_invocations_of(tokens: &[TokenTree], names: &BTreeSet<String>, atoms: &mut BTreeSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && names.contains(&ident_name(ident))
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
        {
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            for part in split_commas(&arguments) {
                if part.is_empty()
                    || tokens_contain_dollar_token(&part)
                    || matches!(part.as_slice(), [TokenTree::Ident(head)] if ident_is(head, "cfg") || ident_is(head, "cfg_attr"))
                    || parse_cfg_expr(&part).is_none()
                {
                    continue;
                }
                if !matches!(part.as_slice(), [TokenTree::Literal(_)]) {
                    collect_predicate_atoms(&part, atoms);
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_invocations_of(&group.stream().into_iter().collect::<Vec<_>>(), names, atoms);
        }
        index += 1;
    }
}

pub(super) fn collect_cfg_expressions(tokens: &[TokenTree], expressions: &mut Vec<Option<CfgExpr>>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && (ident_is(ident, "cfg") || ident_is(ident, "cfg_attr"))
        {
            let group_index = if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!') {
                index + 2
            } else {
                index + 1
            };
            if let Some(TokenTree::Group(group)) = tokens.get(group_index)
                && group.delimiter() == Delimiter::Parenthesis
            {
                let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                if ident_is(ident, "cfg_attr") {
                    if let Some(predicate) = split_commas(&arguments).first() {
                        expressions.push(parse_cfg_expr(predicate));
                    }
                } else {
                    expressions.push(parse_cfg_expr(&arguments));
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_cfg_expressions(&group.stream().into_iter().collect::<Vec<_>>(), expressions);
        }
        index += 1;
    }
}

fn collect_metavariable_predicate_atoms(tokens: &[TokenTree], atoms: &mut BTreeSet<String>) {
    let mut index = 0usize;
    while index + 2 < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '$')
            && matches!(&tokens[index + 1], TokenTree::Ident(_))
            && let TokenTree::Group(arguments) = &tokens[index + 2]
            && arguments.delimiter() == Delimiter::Parenthesis
        {
            collect_predicate_atoms(&arguments.stream().into_iter().collect::<Vec<_>>(), atoms);
            index += 3;
            continue;
        }
        index += 1;
    }
}

fn is_rust_keyword(name: &str) -> bool {
    matches!(
        name,
        "as" | "async"
            | "await"
            | "break"
            | "const"
            | "continue"
            | "crate"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
    )
}

fn collect_predicate_atoms(tokens: &[TokenTree], atoms: &mut BTreeSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        let TokenTree::Ident(ident) = &tokens[index] else {
            if let TokenTree::Group(group) = &tokens[index] {
                collect_predicate_atoms(&group.stream().into_iter().collect::<Vec<_>>(), atoms);
            }
            index += 1;
            continue;
        };
        let raw_name = ident.to_string();
        let name = raw_name.strip_prefix("r#").unwrap_or(&raw_name).to_string();
        if matches!(name.as_str(), "all" | "any" | "not" | "test" | "debug_assertions" | "true" | "false")
            || is_rust_keyword(&name)
        {
            index += 1;
            continue;
        }
        if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
            && let Some(TokenTree::Literal(literal)) = tokens.get(index + 2)
            && let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
        {
            if name != "feature" {
                atoms.insert(format!("{name}=\"{}\"", value.value().escape_default()));
            }
            index += 3;
            continue;
        }
        if name != "feature" {
            atoms.insert(name);
        }
        index += 1;
    }
}

pub(super) fn collect_feature_mentions(tokens: &[TokenTree], package_features: &[String], mentions: &mut HashSet<String>) {
    if package_features.is_empty() {
        return;
    }
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#') {
            let mut group_index = index + 1;
            if matches!(tokens.get(group_index), Some(TokenTree::Punct(punct)) if punct.as_char() == '!') {
                group_index += 1;
            }
            if let Some(TokenTree::Group(group)) = tokens.get(group_index)
                && group.delimiter() == Delimiter::Bracket
            {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                if !matches!(inner.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "doc")) {
                    collect_feature_mentions(&inner, package_features, mentions);
                }
                index = group_index + 1;
                continue;
            }
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "feature")
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
            && let Some(TokenTree::Literal(literal)) = tokens.get(index + 2)
            && literal_is_string_like(literal)
            && let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
        {
            mentions.insert(value.value());
            index += 3;
            continue;
        }
        if let TokenTree::Literal(literal) = &tokens[index]
            && literal_is_string_like(literal)
            && let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
            && package_features.contains(&value.value())
        {
            mentions.insert(value.value());
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_feature_mentions(&group.stream().into_iter().collect::<Vec<_>>(), package_features, mentions);
        }
        index += 1;
    }
}

fn literal_is_string_like(literal: &proc_macro2::Literal) -> bool {
    let text = literal.to_string();
    text.starts_with('"') || text.starts_with("r\"") || text.starts_with("r#")
}

pub(super) fn tokens_have_include_macro_rules(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_name(ident) == "macro_rules"
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 2)
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && matches!(ident_name(name).as_str(), "include" | "include_str" | "include_bytes")
        {
            return true;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            if tokens_have_include_macro_rules(&body) {
                return true;
            }
        }
        index += 1;
    }
    false
}

fn tokens_have_include_shadow_source(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident_name(ident);
            if name == "use" {
                let mut cursor = index + 1;
                let mut mentions_include = false;
                while cursor < tokens.len() {
                    if matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
                        break;
                    }
                    if let TokenTree::Ident(item) = &tokens[cursor]
                        && matches!(ident_name(item).as_str(), "include" | "include_str" | "include_bytes")
                    {
                        mentions_include = true;
                    }
                    if let TokenTree::Group(group) = &tokens[cursor] {
                        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                        if tokens_have_include_shadow_source(&inner) {
                            return true;
                        }
                    }
                    cursor += 1;
                }
                if mentions_include {
                    return true;
                }
                index = cursor.saturating_add(1);
                continue;
            }
            if name == "mod"
                && matches!(tokens.get(index + 1), Some(TokenTree::Ident(module))
                    if matches!(ident_name(module).as_str(), "std" | "core"))
            {
                return true;
            }
            if name == "extern" && matches!(tokens.get(index + 1), Some(TokenTree::Ident(krate)) if ident_name(krate) == "crate")
            {
                if matches!(tokens.get(index + 2), Some(TokenTree::Ident(root)) if ident_name(root) == "self") {
                    return true;
                }
                let mut cursor = index + 2;
                while cursor < tokens.len() {
                    if matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
                        break;
                    }
                    if let TokenTree::Ident(item) = &tokens[cursor]
                        && ident_name(item) == "as"
                        && matches!(tokens.get(cursor + 1), Some(TokenTree::Ident(alias))
                            if matches!(ident_name(alias).as_str(), "std" | "core"))
                    {
                        return true;
                    }
                    cursor += 1;
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            if tokens_have_include_shadow_source(&inner) {
                return true;
            }
        }
        index += 1;
    }
    false
}

pub(super) fn has_shadow_macro_source(source: &str) -> bool {
    if source.contains("macro_export") || source.contains("macro_use") {
        return true;
    }
    let looks_like_shadow = source.contains("macro_rules")
        || source.contains(" as include")
        || source.contains(" as include_str")
        || source.contains(" as include_bytes")
        || source.contains("::include")
        || source.contains("include as ")
        || source.contains("mod std")
        || source.contains("mod core")
        || source.contains("extern crate self")
        || (source.contains("extern crate") && (source.contains(" as std") || source.contains(" as core")));
    if !looks_like_shadow {
        return false;
    }
    super::rust_source::tokenize(source)
        .is_ok_and(|tokens| tokens_have_include_macro_rules(&tokens) || tokens_have_include_shadow_source(&tokens))
}

#[cfg(test)]
pub(super) fn risk_feature_sets(
    package_features: &[String],
    mentions: &HashSet<String>,
    cfg_expressions: &[Option<CfgExpr>],
) -> Vec<Vec<String>> {
    risk_feature_sets_with_defaults(package_features, &[], mentions, cfg_expressions)
}

pub(super) fn risk_feature_sets_with_defaults(
    package_features: &[String],
    default_features: &[String],
    mentions: &HashSet<String>,
    cfg_expressions: &[Option<CfgExpr>],
) -> Vec<Vec<String>> {
    let mut relevant: Vec<String> = mentions
        .iter()
        .filter(|feature| package_features.contains(feature))
        .cloned()
        .collect();
    relevant.sort();
    relevant.dedup();
    let expressions = super::feature_solver::feature_expressions(cfg_expressions);
    super::feature_solver::risk_probe_worlds(
        package_features,
        default_features,
        &relevant,
        &expressions,
        super::feature_solver::MAX_FEATURE_WORLDS,
    )
}
