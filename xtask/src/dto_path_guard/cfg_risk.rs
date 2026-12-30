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
//! Responsible for: detecting metavariable-built attributes, collecting cfg atoms and feature
//! mentions from source tokens, and choosing feature/target/debug probe variants for crates whose
//! cfg predicates are synthesized by macros. NOT responsible for: source rewriting, rustc
//! invocation, or path classification. Upstream: token streams of tracked sources. Downstream:
//! `cfg.rs`.

use std::collections::{BTreeSet, HashSet};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::cfg_scan::split_commas;

const MAX_EXHAUSTIVE_RISK_FEATURES: usize = 8;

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
                        Some(TokenTree::Ident(ident)) if ident == "cfg" || ident == "cfg_attr"
                    ) && tokens_contain_dollar(&contents);
                    if metavariable_head || metavariable_cfg {
                        return true;
                    }
                }
                Some(TokenTree::Ident(ident)) if ident == "cfg" || ident == "cfg_attr" => return true,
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
        if let TokenTree::Ident(ident) = &tokens[index]
            && (ident == "cfg" || ident == "cfg_attr")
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
                if ident == "cfg_attr" {
                    if let Some(predicate) = split_commas(&arguments).first() {
                        collect_predicate_atoms(predicate, atoms);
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
        let name = ident.to_string();
        if matches!(name.as_str(), "all" | "any" | "not" | "test" | "debug_assertions" | "true" | "false") {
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
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident == "feature"
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
            && let Some(TokenTree::Literal(literal)) = tokens.get(index + 2)
            && let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
        {
            mentions.insert(value.value());
            index += 3;
            continue;
        }
        if let TokenTree::Literal(literal) = &tokens[index]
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

pub(super) fn risk_feature_sets(package_features: &[String], mentions: &HashSet<String>) -> Vec<Vec<String>> {
    let mut relevant: Vec<String> = mentions
        .iter()
        .filter(|feature| package_features.contains(feature))
        .cloned()
        .collect();
    relevant.sort();
    if relevant.is_empty() {
        return vec![package_features.to_vec()];
    }
    if relevant.len() <= MAX_EXHAUSTIVE_RISK_FEATURES {
        let mut sets = Vec::new();
        for mask in 0usize..(1usize << relevant.len()) {
            let disabled: HashSet<&str> = relevant
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1usize << index) != 0)
                .map(|(_, feature)| feature.as_str())
                .collect();
            sets.push(
                package_features
                    .iter()
                    .filter(|feature| !disabled.contains(feature.as_str()))
                    .cloned()
                    .collect(),
            );
        }
        return sets;
    }
    let mut sets = vec![package_features.to_vec()];
    for feature in &relevant {
        sets.push(
            package_features
                .iter()
                .filter(|candidate| *candidate != feature)
                .cloned()
                .collect(),
        );
    }
    for (left, first) in relevant.iter().enumerate() {
        for second in &relevant[left + 1..] {
            sets.push(
                package_features
                    .iter()
                    .filter(|candidate| *candidate != first && *candidate != second)
                    .cloned()
                    .collect(),
            );
        }
    }
    sets.push(
        package_features
            .iter()
            .filter(|candidate| !relevant.contains(candidate))
            .cloned()
            .collect(),
    );
    sets
}
