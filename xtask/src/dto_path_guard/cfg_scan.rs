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

//! Token scanning and attribute analysis for the DTO path guard's cfg overlays.
//!
//! Responsible for: locating cfg/cfg_attr/path attributes and macro metavariable cfg tokens,
//! parsing predicates, test polarity, macro_rules matcher vs transcriber handling, and qualified
//! include macro rewriting. NOT responsible for: overlay variant assembly, rustc invocation, or
//! path classification. Upstream: token streams of tracked sources. Downstream: `cfg.rs`.

use std::collections::HashMap;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::cfg_risk::tokens_contain_dollar;

pub(super) fn collect_qualified_macro_edits(tokens: &[TokenTree]) -> Vec<(usize, usize, String)> {
    let mut edits = Vec::new();
    let aliases = HashMap::new();
    collect_qualified_macro_edits_into(tokens, &aliases, &mut edits);
    edits
}

fn collect_qualified_macro_edits_into(
    tokens: &[TokenTree],
    inherited_aliases: &HashMap<String, String>,
    edits: &mut Vec<(usize, usize, String)>,
) {
    let mut aliases = inherited_aliases.clone();
    collect_include_aliases(tokens, &mut aliases);
    let mut index = 0usize;
    while index < tokens.len() {
        let (start_index, root_index) = if is_double_colon(tokens, index) {
            (index, index + 2)
        } else {
            (index, index)
        };
        if let Some(TokenTree::Ident(root)) = tokens.get(root_index)
            && (root == "std" || root == "core")
            && is_double_colon(tokens, root_index + 1)
            && let Some(TokenTree::Ident(name)) = tokens.get(root_index + 3)
            && matches!(name.to_string().as_str(), "include" | "include_str" | "include_bytes")
            && matches!(tokens.get(root_index + 4), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
        {
            let start = tokens[start_index].span().byte_range().start;
            let end = tokens[root_index + 3].span().byte_range().end;
            edits.push((start, end, name.to_string()));
            index = root_index + 5;
            continue;
        }
        if let Some(TokenTree::Ident(ident)) = tokens.get(index)
            && let Some(original) = aliases.get(&ident.to_string())
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && !is_preceded_by_double_colon(tokens, index)
        {
            let start = ident.span().byte_range().start;
            let end = ident.span().byte_range().end;
            edits.push((start, end, original.clone()));
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let module_body = index >= 2
                && matches!(&tokens[index - 2], TokenTree::Ident(ident) if ident == "mod")
                && matches!(&tokens[index - 1], TokenTree::Ident(_));
            let child_aliases = if module_body { HashMap::new() } else { aliases.clone() };
            collect_qualified_macro_edits_into(&group.stream().into_iter().collect::<Vec<_>>(), &child_aliases, edits);
        }
        index += 1;
    }
}

pub(super) fn is_preceded_by_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    index >= 2 && is_double_colon(tokens, index - 2)
}

pub(super) fn collect_include_aliases(tokens: &[TokenTree], aliases: &mut HashMap<String, String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident == "use"
        {
            let mut cursor = index + 1;
            if is_double_colon(tokens, cursor) {
                cursor += 2;
            }
            if !matches!(tokens.get(cursor), Some(TokenTree::Ident(root)) if root == "std" || root == "core") {
                index += 1;
                continue;
            }
            if is_double_colon(tokens, cursor + 1)
                && let Some(TokenTree::Ident(name)) = tokens.get(cursor + 3)
                && matches!(name.to_string().as_str(), "include" | "include_str" | "include_bytes")
                && matches!(tokens.get(cursor + 4), Some(TokenTree::Ident(ident)) if ident == "as")
                && let Some(TokenTree::Ident(alias)) = tokens.get(cursor + 5)
                && matches!(tokens.get(cursor + 6), Some(TokenTree::Punct(punct)) if punct.as_char() == ';')
            {
                aliases.insert(alias.to_string(), name.to_string());
            } else if is_double_colon(tokens, cursor + 1)
                && let Some(TokenTree::Group(group)) = tokens.get(cursor + 3)
                && group.delimiter() == Delimiter::Brace
            {
                for part in split_commas(&group.stream().into_iter().collect::<Vec<_>>()) {
                    if let [TokenTree::Ident(name), TokenTree::Ident(ident_as), TokenTree::Ident(alias)] = part.as_slice()
                        && matches!(name.to_string().as_str(), "include" | "include_str" | "include_bytes")
                        && ident_as == "as"
                    {
                        aliases.insert(alias.to_string(), name.to_string());
                    }
                }
            }
        }
        index += 1;
    }
}

fn is_double_colon(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
}

#[derive(Clone)]
pub(super) struct ConflictGroup {
    pub(super) alternatives: Vec<Vec<usize>>,
    pub(super) disable_with_cfg: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CfgTruth {
    False,
    Unknown,
    True,
}

#[derive(Clone)]
pub(super) enum CfgExpr {
    Test,
    Other,
    Feature(String),
    Any(Vec<CfgExpr>),
    All(Vec<CfgExpr>),
    Not(Box<CfgExpr>),
}

fn evaluate_cfg(expression: &CfgExpr, test_cfg: bool) -> CfgTruth {
    match expression {
        CfgExpr::Test => {
            if test_cfg {
                CfgTruth::True
            } else {
                CfgTruth::False
            }
        }
        CfgExpr::Other | CfgExpr::Feature(_) => CfgTruth::Unknown,
        CfgExpr::Not(child) => match evaluate_cfg(child, test_cfg) {
            CfgTruth::False => CfgTruth::True,
            CfgTruth::True => CfgTruth::False,
            CfgTruth::Unknown => CfgTruth::Unknown,
        },
        CfgExpr::Any(children) => {
            if children.is_empty() {
                return CfgTruth::Unknown;
            }
            let mut result = CfgTruth::False;
            for child in children {
                result = match (result, evaluate_cfg(child, test_cfg)) {
                    (CfgTruth::True, _) | (_, CfgTruth::True) => CfgTruth::True,
                    (CfgTruth::Unknown, _) | (_, CfgTruth::Unknown) => CfgTruth::Unknown,
                    _ => CfgTruth::False,
                };
            }
            result
        }
        CfgExpr::All(children) => {
            if children.is_empty() {
                return CfgTruth::Unknown;
            }
            let mut result = CfgTruth::True;
            for child in children {
                result = match (result, evaluate_cfg(child, test_cfg)) {
                    (CfgTruth::False, _) | (_, CfgTruth::False) => CfgTruth::False,
                    (CfgTruth::Unknown, _) | (_, CfgTruth::Unknown) => CfgTruth::Unknown,
                    _ => CfgTruth::True,
                };
            }
            result
        }
    }
}

fn expression_active_at(expression: &CfgExpr, test_cfg: bool) -> bool {
    if evaluate_cfg(expression, test_cfg) != CfgTruth::False {
        return true;
    }
    // Dead cfg branches (for example `cfg(any())`) are widened too; skip only predicates that
    // are false solely because of the current `test` value, such as `cfg(test)` in a normal build.
    evaluate_cfg(expression, !test_cfg) == CfgTruth::False
}

pub(super) fn ident_is(ident: &proc_macro2::Ident, expected: &str) -> bool {
    ident == expected || ident.to_string().strip_prefix("r#") == Some(expected)
}

#[derive(Clone)]
enum CfgKind {
    Cfg { inner: bool },
    CfgAttr { inner: bool, attributes: Vec<Vec<TokenTree>> },
    PathAttr,
    MetaCfg,
    MetaCfgAttr { attributes: Vec<Vec<TokenTree>> },
    MetaPredicate(bool),
}

#[derive(Clone)]
pub(super) struct CfgOccurrence {
    pub(super) start: usize,
    pub(super) end: usize,
    kind: CfgKind,
    expr: Option<CfgExpr>,
    pub(super) opaque: bool,
}

impl CfgOccurrence {
    pub(super) fn is_path_attribute(&self) -> bool {
        matches!(self.kind, CfgKind::PathAttr)
    }

    pub(super) fn produces_path(&self) -> bool {
        match &self.kind {
            CfgKind::PathAttr => true,
            CfgKind::CfgAttr { attributes, .. } | CfgKind::MetaCfgAttr { attributes } => attributes_produce_path(attributes),
            _ => false,
        }
    }

    pub(super) fn multiple_path_attributes(&self) -> bool {
        match &self.kind {
            CfgKind::CfgAttr { attributes, .. } | CfgKind::MetaCfgAttr { attributes } => path_attribute_count(attributes) > 1,
            _ => false,
        }
    }

    pub(super) fn is_cfg_gate(&self) -> bool {
        matches!(self.kind, CfgKind::Cfg { .. } | CfgKind::CfgAttr { .. })
    }

    pub(super) fn can_be_active(&self, test_cfg: bool) -> bool {
        if self.is_path_attribute() {
            return true;
        }
        match &self.expr {
            Some(expression) => expression_active_at(expression, test_cfg),
            None => true,
        }
    }

    pub(super) fn has_effective_attribute(&self, test_cfg: bool) -> bool {
        match &self.kind {
            CfgKind::CfgAttr { attributes, .. } | CfgKind::MetaCfgAttr { attributes } => attributes
                .iter()
                .any(|attribute| attribute_meta_effective(attribute, test_cfg)),
            _ => true,
        }
    }

    pub(super) fn disabled_replacement(&self) -> String {
        match &self.kind {
            CfgKind::Cfg { inner: true } => "#![cfg(any())]".to_string(),
            _ => "#[cfg(any())]".to_string(),
        }
    }

    pub(super) fn replacement(&self, test_cfg: bool) -> String {
        match &self.kind {
            CfgKind::Cfg { inner: false } => "#[cfg(all())]".to_string(),
            CfgKind::Cfg { inner: true } => "#![cfg(all())]".to_string(),
            CfgKind::CfgAttr { inner, attributes } => {
                let attributes = normalized_attributes(attributes, test_cfg);
                let wrapper = if *inner { "#![cfg_attr(all(), " } else { "#[cfg_attr(all(), " };
                format!("{wrapper}{})]", attributes)
            }
            CfgKind::PathAttr => String::new(),
            CfgKind::MetaCfg => "cfg(all())".to_string(),
            CfgKind::MetaCfgAttr { attributes } => {
                format!("cfg_attr(all(), {})", normalized_attributes(attributes, test_cfg))
            }
            CfgKind::MetaPredicate(grouped) => {
                if *grouped {
                    "(all())".to_string()
                } else {
                    "all()".to_string()
                }
            }
        }
    }
}

fn normalized_attributes(attributes: &[Vec<TokenTree>], test_cfg: bool) -> String {
    attributes
        .iter()
        .filter(|attribute| !attribute.is_empty())
        .map(|attribute| normalize_attribute_meta(attribute, test_cfg))
        .collect::<Vec<_>>()
        .join(", ")
}

fn normalize_attribute_meta(attribute: &[TokenTree], test_cfg: bool) -> String {
    if let Some(predicate) = metavariable_false_predicate(attribute)
        && parse_cfg_expr(&predicate)
            .as_ref()
            .is_some_and(|expression| expression_active_at(expression, test_cfg))
    {
        return "cfg(all())".to_string();
    }
    if let Some((kind, predicate)) = parse_cfg_meta(attribute) {
        let expression = parse_cfg_expr(&predicate);
        let predicate = reduced_predicate(expression.as_ref(), test_cfg);
        match kind {
            CfgKind::Cfg { .. } => format!("cfg({predicate})"),
            CfgKind::CfgAttr { attributes, .. } => {
                if predicate == "all()" && attributes.len() == 1 {
                    return normalize_attribute_meta(&attributes[0], test_cfg);
                }
                format!("cfg_attr({predicate}, {})", normalized_attributes(&attributes, test_cfg))
            }
            _ => {
                let stream: TokenStream = attribute.iter().cloned().collect();
                stream.to_string()
            }
        }
    } else {
        let stream: TokenStream = attribute.iter().cloned().collect();
        stream.to_string()
    }
}

fn reduced_predicate(expression: Option<&CfgExpr>, test_cfg: bool) -> String {
    let Some(expression) = expression else {
        return "all()".to_string();
    };
    if !expression_active_at(expression, test_cfg) {
        return "any()".to_string();
    }
    if !expression_active_at(expression, !test_cfg) {
        return if test_cfg { "test" } else { "not(test)" }.to_string();
    }
    "all()".to_string()
}

fn attribute_meta_effective(attribute: &[TokenTree], test_cfg: bool) -> bool {
    if let Some(predicate) = metavariable_false_predicate(attribute)
        && let Some(expression) = parse_cfg_expr(&predicate)
        && cfg_always_false(&expression)
    {
        return expression_active_at(&expression, test_cfg);
    }
    let Some((kind, predicate)) = parse_cfg_meta(attribute) else {
        return true;
    };
    let expression = parse_cfg_expr(&predicate);
    let active = expression
        .as_ref()
        .is_none_or(|expression| expression_active_at(expression, test_cfg));
    match kind {
        CfgKind::Cfg { .. } => active,
        CfgKind::CfgAttr { attributes, .. } => {
            active
                && attributes
                    .iter()
                    .any(|attribute| attribute_meta_effective(attribute, test_cfg))
        }
        _ => true,
    }
}

pub(super) fn attribute_start(tokens: &[TokenTree], index: usize) -> Option<(usize, bool, usize)> {
    if !matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == '#') {
        return None;
    }
    let start = tokens[index].span().byte_range().start;
    let inner = matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!');
    let group_index = if inner { index + 2 } else { index + 1 };
    match tokens.get(group_index) {
        Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket => Some((group_index, inner, start)),
        _ => None,
    }
}

pub(super) fn meta_predicate_occurrence(start: usize, end: usize, predicate: Vec<TokenTree>, grouped: bool) -> CfgOccurrence {
    let expr = parse_cfg_expr(&predicate);
    CfgOccurrence {
        start,
        end,
        kind: CfgKind::MetaPredicate(grouped),
        expr,
        opaque: true,
    }
}

pub(super) fn collect_occurrences(
    tokens: &[TokenTree],
    occurrences: &mut Vec<CfgOccurrence>,
    groups: &mut Vec<ConflictGroup>,
    in_macro: bool,
    skip_metavariables: bool,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if attribute_start(tokens, index).is_some() {
            let mut path_indices = Vec::new();
            let mut current = index;
            while let Some((group_index, inner, start)) = attribute_start(tokens, current) {
                let Some(TokenTree::Group(group)) = tokens.get(group_index) else {
                    break;
                };
                let end = group.span().byte_range().end;
                let inner_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
                if !(skip_metavariables && tokens_contain_dollar(&inner_tokens)) {
                    if let Some((kind, predicate)) = cfg_attribute(&inner_tokens, inner) {
                        let path_producing = match &kind {
                            CfgKind::PathAttr => true,
                            CfgKind::CfgAttr { attributes, .. } | CfgKind::MetaCfgAttr { attributes } => {
                                attributes_produce_path(attributes)
                            }
                            _ => false,
                        };
                        let occurrence_index = occurrences.len();
                        if path_producing {
                            path_indices.push(occurrence_index);
                        }
                        let expr = parse_cfg_expr(&predicate);
                        occurrences.push(CfgOccurrence {
                            start,
                            end,
                            kind,
                            expr,
                            opaque: in_macro,
                        });
                    } else if let Some(predicate) = metavariable_false_predicate(&inner_tokens) {
                        let expr = parse_cfg_expr(&predicate);
                        if expr.as_ref().is_some_and(cfg_always_false) {
                            occurrences.push(CfgOccurrence {
                                start,
                                end,
                                kind: CfgKind::Cfg { inner },
                                expr,
                                opaque: in_macro,
                            });
                        }
                    }
                }
                current = group_index + 1;
            }
            if path_indices.len() >= 2 {
                groups.push(ConflictGroup {
                    alternatives: path_indices.into_iter().map(|index| vec![index]).collect(),
                    disable_with_cfg: false,
                });
            }
            index = current;
            continue;
        }
        if in_macro
            && let TokenTree::Ident(ident) = &tokens[index]
            && (ident_is(ident, "cfg") || ident_is(ident, "cfg_attr"))
            && let Some(TokenTree::Group(group)) = tokens.get(index + 1)
            && group.delimiter() == Delimiter::Parenthesis
        {
            let start = tokens[index].span().byte_range().start;
            let end = group.span().byte_range().end;
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            if skip_metavariables && tokens_contain_dollar(&arguments) {
                // Macro matcher patterns stay unrewritten when they interpolate tokens.
            } else if ident_is(ident, "cfg") {
                let expr = parse_cfg_expr(&arguments);
                occurrences.push(CfgOccurrence {
                    start,
                    end,
                    kind: CfgKind::MetaCfg,
                    expr,
                    opaque: in_macro,
                });
            } else {
                let mut parts = split_commas(&arguments);
                if !parts.is_empty() {
                    let predicate = parts.remove(0);
                    let attributes: Vec<Vec<TokenTree>> = parts.into_iter().filter(|part| !part.is_empty()).collect();
                    if !predicate.is_empty()
                        && !attributes.is_empty()
                        && !attributes.iter().all(|attribute| is_lint_attribute(attribute))
                    {
                        let expr = parse_cfg_expr(&predicate);
                        occurrences.push(CfgOccurrence {
                            start,
                            end,
                            kind: CfgKind::MetaCfgAttr { attributes },
                            expr,
                            opaque: in_macro,
                        });
                    }
                }
            }
            index += 2;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index] {
            if ident == "macro_rules"
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
                && let Some(TokenTree::Group(group)) = tokens.get(index + 3)
            {
                collect_macro_rules_body(&group.stream().into_iter().collect::<Vec<_>>(), occurrences, groups);
                index += 4;
                continue;
            }
            if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
            {
                collect_occurrences(
                    &group.stream().into_iter().collect::<Vec<_>>(),
                    occurrences,
                    groups,
                    true,
                    skip_metavariables,
                );
                index += 3;
                continue;
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_occurrences(
                &group.stream().into_iter().collect::<Vec<_>>(),
                occurrences,
                groups,
                in_macro,
                skip_metavariables,
            );
        }
        index += 1;
    }
}

fn collect_macro_rules_body(tokens: &[TokenTree], occurrences: &mut Vec<CfgOccurrence>, groups: &mut Vec<ConflictGroup>) {
    let mut index = 0usize;
    while index < tokens.len() {
        let mut matcher_end = index;
        while matcher_end + 1 < tokens.len()
            && !(matches!(&tokens[matcher_end], TokenTree::Punct(punct) if punct.as_char() == '=')
                && matches!(&tokens[matcher_end + 1], TokenTree::Punct(punct) if punct.as_char() == '>'))
        {
            matcher_end += 1;
        }
        if matcher_end + 1 >= tokens.len() {
            break;
        }
        collect_occurrences(&tokens[index..matcher_end], occurrences, groups, true, true);
        let mut transcriber_index = matcher_end + 2;
        if let Some(TokenTree::Group(group)) = tokens.get(transcriber_index) {
            collect_occurrences(&group.stream().into_iter().collect::<Vec<_>>(), occurrences, groups, true, false);
            transcriber_index += 1;
        } else {
            let mut end = transcriber_index;
            while end < tokens.len() && !matches!(&tokens[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
                end += 1;
            }
            collect_occurrences(&tokens[transcriber_index..end], occurrences, groups, true, false);
            transcriber_index = end;
        }
        if matches!(tokens.get(transcriber_index), Some(TokenTree::Punct(punct)) if punct.as_char() == ';') {
            transcriber_index += 1;
        }
        index = transcriber_index;
    }
}

fn metavariable_false_predicate(inner_tokens: &[TokenTree]) -> Option<Vec<TokenTree>> {
    if !matches!(inner_tokens.first(), Some(TokenTree::Punct(punct)) if punct.as_char() == '$')
        || !matches!(inner_tokens.get(1), Some(TokenTree::Ident(_)))
    {
        return None;
    }
    match inner_tokens.get(2) {
        Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis => {
            Some(group.stream().into_iter().collect())
        }
        _ => None,
    }
}

pub(super) fn cfg_always_false(expression: &CfgExpr) -> bool {
    match expression {
        CfgExpr::Any(children) => children.iter().all(cfg_always_false),
        CfgExpr::All(children) => children.iter().any(cfg_always_false),
        CfgExpr::Not(child) => cfg_always_true(child),
        _ => false,
    }
}

fn cfg_always_true(expression: &CfgExpr) -> bool {
    match expression {
        CfgExpr::All(children) => children.iter().all(cfg_always_true),
        CfgExpr::Any(children) => children.iter().any(cfg_always_true),
        CfgExpr::Not(child) => cfg_always_false(child),
        _ => false,
    }
}

pub(super) enum CfgAttributeGate {
    Cfg,
    CfgAttr,
}

pub(super) fn cfg_attribute_gate(tokens: &[TokenTree]) -> Option<(CfgAttributeGate, bool)> {
    let (kind, predicate) = parse_cfg_meta(tokens)?;
    let gate = match kind {
        CfgKind::Cfg { .. } => CfgAttributeGate::Cfg,
        CfgKind::CfgAttr { .. } => CfgAttributeGate::CfgAttr,
        _ => return None,
    };
    let always_false = parse_cfg_expr(&predicate).as_ref().is_some_and(cfg_always_false);
    Some((gate, always_false))
}

fn cfg_attribute(inner_tokens: &[TokenTree], inner_attr: bool) -> Option<(CfgKind, Vec<TokenTree>)> {
    if is_path_attribute(inner_tokens) {
        return Some((CfgKind::PathAttr, Vec::new()));
    }
    let (kind, predicate) = parse_cfg_meta(inner_tokens)?;
    let kind = match kind {
        CfgKind::Cfg { .. } => CfgKind::Cfg { inner: inner_attr },
        CfgKind::CfgAttr { attributes, .. } => CfgKind::CfgAttr {
            inner: inner_attr,
            attributes,
        },
        _ => return None,
    };
    Some((kind, predicate))
}

fn parse_cfg_meta(tokens: &[TokenTree]) -> Option<(CfgKind, Vec<TokenTree>)> {
    let TokenTree::Ident(ident) = tokens.first()? else {
        return None;
    };
    let TokenTree::Group(arguments) = tokens.get(1)? else {
        return None;
    };
    if arguments.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let tokens: Vec<TokenTree> = arguments.stream().into_iter().collect();
    if ident_is(ident, "cfg") {
        return Some((CfgKind::Cfg { inner: false }, tokens));
    }
    if ident_is(ident, "cfg_attr") {
        let mut parts = split_commas(&tokens);
        let predicate = if parts.is_empty() { Vec::new() } else { parts.remove(0) };
        if predicate.is_empty() {
            return None;
        }
        let attributes: Vec<Vec<TokenTree>> = parts.into_iter().filter(|part| !part.is_empty()).collect();
        if attributes.is_empty() || attributes.iter().all(|attribute| is_lint_attribute(attribute)) {
            return None;
        }
        return Some((
            CfgKind::CfgAttr {
                inner: false,
                attributes,
            },
            predicate,
        ));
    }
    None
}

fn is_path_attribute(tokens: &[TokenTree]) -> bool {
    matches!(
        tokens.first(),
        Some(TokenTree::Ident(ident)) if ident == "path" || ident == "r#path"
    ) && matches!(tokens.get(1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
}

fn attributes_produce_path(attributes: &[Vec<TokenTree>]) -> bool {
    path_attribute_count(attributes) > 0
}

fn path_attribute_count(attributes: &[Vec<TokenTree>]) -> usize {
    attributes
        .iter()
        .map(|attribute| {
            if is_path_attribute(attribute) {
                return 1;
            }
            match parse_cfg_meta(attribute) {
                Some((CfgKind::CfgAttr { attributes, .. }, _)) => path_attribute_count(&attributes),
                _ => 0,
            }
        })
        .sum()
}

fn is_lint_attribute(attribute: &[TokenTree]) -> bool {
    matches!(
        attribute.first(),
        Some(TokenTree::Ident(ident))
            if matches!(
                ident.to_string().as_str(),
                "allow" | "deny" | "warn" | "forbid" | "expect"
            )
    )
}

pub(super) fn parse_cfg_expr(tokens: &[TokenTree]) -> Option<CfgExpr> {
    let tokens: Vec<&TokenTree> = tokens
        .iter()
        .filter(|token| !matches!(token, TokenTree::Punct(punct) if punct.as_char() == ','))
        .collect();
    if tokens.is_empty() {
        return None;
    }
    if tokens.len() == 1 {
        let TokenTree::Ident(ident) = tokens[0] else {
            return None;
        };
        let raw = ident.to_string();
        let name = raw.strip_prefix("r#").unwrap_or(&raw);
        return Some(match name {
            "test" => CfgExpr::Test,
            _ => CfgExpr::Other,
        });
    }
    if tokens.len() == 3
        && let TokenTree::Ident(ident) = tokens[0]
        && matches!(tokens[1], TokenTree::Punct(punct) if punct.as_char() == '=')
        && let TokenTree::Literal(literal) = tokens[2]
    {
        if ident_is(ident, "feature")
            && let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
        {
            return Some(CfgExpr::Feature(value.value()));
        }
        return Some(CfgExpr::Other);
    }
    if tokens.len() == 2
        && let TokenTree::Ident(ident) = tokens[0]
        && let TokenTree::Group(group) = tokens[1]
        && group.delimiter() == Delimiter::Parenthesis
    {
        let raw = ident.to_string();
        let name = raw.strip_prefix("r#").unwrap_or(&raw).to_string();
        if !matches!(name.as_str(), "all" | "any" | "not") {
            return Some(CfgExpr::Other);
        }
        let mut arguments = Vec::new();
        for part in split_commas(&group.stream().into_iter().collect::<Vec<_>>()) {
            if part.is_empty() {
                continue;
            }
            arguments.push(parse_cfg_expr(&part)?);
        }
        return match name.as_str() {
            "all" => Some(CfgExpr::All(arguments)),
            "any" => Some(CfgExpr::Any(arguments)),
            "not" if arguments.len() == 1 => Some(CfgExpr::Not(Box::new(arguments.remove(0)))),
            _ => None,
        };
    }
    None
}

pub(super) fn split_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for token in tokens {
        if matches!(token, TokenTree::Punct(punct) if punct.as_char() == ',') {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(token.clone());
        }
    }
    parts.push(current);
    parts
}

pub(super) fn tokens_contain_ident(tokens: &[TokenTree], name: &str) -> bool {
    tokens.iter().any(|token| match token {
        TokenTree::Ident(ident) => ident == name,
        TokenTree::Group(group) => tokens_contain_ident(&group.stream().into_iter().collect::<Vec<_>>(), name),
        _ => false,
    })
}
