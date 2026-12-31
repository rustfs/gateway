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

//! Conservative local `macro_rules!` matching and transcription for the include scanner.
//!
//! Responsible for: parsing local `macro_rules!` definitions, matching simple token-tree
//! matchers (literals, identifiers, token trees, and repetitions) against an invocation, and
//! substituting matched metavariables into the transcriber. NOT responsible for: evaluating cfg
//! gates, resolving include paths, or handling proc macros or unsupported fragment specifiers.
//! Upstream: token streams for local macro definitions and invocations. Downstream:
//! `build_includes.rs`.

use std::collections::HashMap;

use proc_macro2::{Delimiter, Group, Punct, Spacing, TokenStream, TokenTree};

use super::cfg_risk::contains_metavariable_attribute;

const MAXREP_DEPTH: usize = 64;

type Bindings = HashMap<String, Vec<Vec<TokenTree>>>;

#[derive(Clone)]
struct Rule {
    pattern: Vec<PatElem>,
    transcriber: Vec<TokenTree>,
}

#[derive(Clone)]
pub(super) struct MacroDef {
    rules: Vec<Rule>,
}

#[derive(Clone)]
enum PatElem {
    Literal(String),
    Meta {
        name: String,
        fragment: String,
    },
    Repetition {
        inner: Vec<PatElem>,
        separator: Option<String>,
        min: usize,
        max: Option<usize>,
    },
}

fn parse_pattern(tokens: &[TokenTree]) -> Option<Vec<PatElem>> {
    let mut elements = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Punct(punct) if punct.as_char() == '$' => match tokens.get(index + 1) {
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis => {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    let inner = parse_pattern(&inner)?;
                    index += 2;
                    let separator = if matches!(tokens.get(index), Some(TokenTree::Punct(p)) if matches!(p.as_char(), '*' | '+' | '?'))
                    {
                        None
                    } else {
                        let separator = tokens.get(index)?.to_string();
                        index += 1;
                        Some(separator)
                    };
                    let Some(TokenTree::Punct(operator)) = tokens.get(index) else {
                        return None;
                    };
                    let (min, max) = match operator.as_char() {
                        '*' => (0, None),
                        '+' => (1, None),
                        '?' => (0, Some(1)),
                        _ => return None,
                    };
                    index += 1;
                    elements.push(PatElem::Repetition {
                        inner,
                        separator,
                        min,
                        max,
                    });
                }
                Some(TokenTree::Ident(name)) => {
                    let Some(TokenTree::Punct(colon)) = tokens.get(index + 2) else {
                        return None;
                    };
                    if colon.as_char() != ':' {
                        return None;
                    }
                    let Some(TokenTree::Ident(fragment)) = tokens.get(index + 3) else {
                        return None;
                    };
                    elements.push(PatElem::Meta {
                        name: name.to_string(),
                        fragment: fragment.to_string(),
                    });
                    index += 4;
                }
                _ => return None,
            },
            token => {
                elements.push(PatElem::Literal(token.to_string()));
                index += 1;
            }
        }
    }
    Some(elements)
}

fn token_matches(actual: &TokenTree, expected: &str) -> bool {
    let actual_text = actual.to_string();
    actual_text == expected
}

fn parses_stmt(tokens: &[TokenTree]) -> bool {
    if tokens.is_empty() {
        return false;
    }
    if tokens.len() == 1 && matches!(&tokens[0], TokenTree::Punct(punct) if punct.as_char() == ';') {
        return true;
    }
    let ends_semicolon = matches!(tokens.last(), Some(TokenTree::Punct(punct)) if punct.as_char() == ';');
    let stream: TokenStream = tokens.iter().cloned().collect();
    if ends_semicolon {
        return matches!(syn::parse2::<syn::Item>(stream), Ok(item) if !matches!(item, syn::Item::Macro(_)));
    }
    if syn::parse2::<syn::Item>(stream.clone()).is_ok() || syn::parse2::<syn::Expr>(stream).is_ok() {
        return true;
    }
    let mut extended: Vec<TokenTree> = tokens.to_vec();
    extended.push(TokenTree::Punct(Punct::new(';', Spacing::Alone)));
    let extended_stream: TokenStream = extended.into_iter().collect();
    matches!(syn::parse2::<syn::Stmt>(extended_stream), Ok(syn::Stmt::Local(_)))
}

fn parses_fragment(fragment: &str, tokens: &[TokenTree]) -> bool {
    let stream: TokenStream = tokens.iter().cloned().collect();
    match fragment {
        "expr" | "expr_2021" => {
            if tokens.len() == 1 && matches!(&tokens[0], TokenTree::Ident(ident) if ident == "_") {
                return false;
            }
            syn::parse2::<syn::Expr>(stream).is_ok()
        }
        "ty" => syn::parse2::<syn::Type>(stream).is_ok(),
        "path" => syn::parse2::<syn::Path>(stream).is_ok(),
        "meta" => syn::parse2::<syn::Meta>(stream).is_ok(),
        "pat" => syn::parse::Parser::parse2(syn::Pat::parse_multi_with_leading_vert, stream).is_ok(),
        "pat_param" => syn::parse::Parser::parse2(syn::Pat::parse_single, stream).is_ok(),
        "item" => syn::parse2::<syn::Item>(stream).is_ok(),
        "stmt" => parses_stmt(tokens),
        _ => false,
    }
}

fn fragment_candidate_ends(
    args: &[TokenTree],
    pos: usize,
    remainder: &[PatElem],
    in_repetition: bool,
    separator: Option<&str>,
) -> Vec<usize> {
    if let Some(PatElem::Literal(expected)) = remainder.first() {
        return (pos + 1..args.len())
            .filter(|end| args.get(*end).is_some_and(|token| token_matches(token, expected)))
            .collect();
    }
    if !remainder.is_empty() {
        return (pos + 1..=args.len()).collect();
    }
    if in_repetition {
        if let Some(separator) = separator {
            return (pos + 1..args.len())
                .filter(|end| args.get(*end).is_some_and(|token| token_matches(token, separator)))
                .chain(std::iter::once(args.len()))
                .collect();
        }
        return (pos + 1..=args.len()).collect();
    }
    vec![args.len()]
}

fn match_fragment(
    fragment: &str,
    args: &[TokenTree],
    pos: usize,
    remainder: &[PatElem],
    in_repetition: bool,
    separator: Option<&str>,
) -> Vec<(usize, Vec<TokenTree>)> {
    if matches!(fragment, "vis") {
        if matches!(args.get(pos), Some(TokenTree::Ident(ident)) if ident == "pub") {
            let mut end = pos + 1;
            if matches!(args.get(end), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
                end += 1;
            }
            return vec![(end, args[pos..end].to_vec())];
        }
        if !remainder.is_empty() {
            return vec![(pos, Vec::new())];
        }
        return Vec::new();
    }
    let Some(token) = args.get(pos) else {
        return Vec::new();
    };
    if matches!(
        fragment,
        "expr" | "expr_2021" | "ty" | "path" | "meta" | "pat" | "pat_param" | "item" | "stmt"
    ) {
        if in_repetition {
            let boundary_matches = |end: usize| {
                if end == args.len() {
                    true
                } else if let Some(PatElem::Literal(expected)) = remainder.first() {
                    args.get(end).is_some_and(|token| token_matches(token, expected))
                } else if remainder.is_empty() {
                    separator.is_none_or(|separator| args.get(end).is_some_and(|token| token_matches(token, separator)))
                } else {
                    true
                }
            };
            if remainder.is_empty() && separator.is_some() {
                for end in pos + 1..=args.len() {
                    if boundary_matches(end) && parses_fragment(fragment, &args[pos..end]) {
                        return vec![(end, args[pos..end].to_vec())];
                    }
                }
                return Vec::new();
            }
            if remainder.is_empty() {
                for end in (pos + 1..=args.len()).rev() {
                    if boundary_matches(end) && parses_fragment(fragment, &args[pos..end]) {
                        return vec![(end, args[pos..end].to_vec())];
                    }
                }
                return Vec::new();
            }
            return (pos + 1..=args.len())
                .filter(|end| boundary_matches(*end) && parses_fragment(fragment, &args[pos..*end]))
                .map(|end| (end, args[pos..end].to_vec()))
                .collect();
        }
        return fragment_candidate_ends(args, pos, remainder, in_repetition, separator)
            .into_iter()
            .filter(|end| parses_fragment(fragment, &args[pos..*end]))
            .map(|end| (end, args[pos..end].to_vec()))
            .collect();
    }
    let end = match fragment {
        "ident" => match token {
            TokenTree::Ident(ident) if ident != "_" => Some(pos + 1),
            _ => None,
        },
        "literal" => match token {
            TokenTree::Literal(_) => Some(pos + 1),
            TokenTree::Ident(ident) if ident == "true" || ident == "false" => Some(pos + 1),
            TokenTree::Punct(punct) if punct.as_char() == '-' => match args.get(pos + 1) {
                Some(TokenTree::Literal(_)) => Some(pos + 2),
                Some(TokenTree::Ident(ident)) if ident == "true" || ident == "false" => Some(pos + 2),
                _ => None,
            },
            _ => None,
        },
        "tt" => Some(pos + 1),
        "block" => matches!(token, TokenTree::Group(group) if group.delimiter() == Delimiter::Brace).then_some(pos + 1),
        "lifetime" => match token {
            TokenTree::Punct(punct) if punct.as_char() == '\'' && matches!(args.get(pos + 1), Some(TokenTree::Ident(_))) => {
                Some(pos + 2)
            }
            _ => None,
        },
        _ => None,
    };
    match end {
        Some(end) => vec![(end, args[pos..end].to_vec())],
        None => Vec::new(),
    }
}

fn match_elems(
    elems: &[PatElem],
    args: &[TokenTree],
    pos: usize,
    bindings: Bindings,
    in_repetition: bool,
    separator: Option<&str>,
) -> Vec<(usize, Bindings)> {
    let mut frontier = vec![(pos, bindings, 0usize)];
    let mut results = Vec::new();
    while let Some((current_pos, current_bindings, elem_index)) = frontier.pop() {
        if elem_index == elems.len() {
            results.push((current_pos, current_bindings));
            continue;
        }
        match &elems[elem_index] {
            PatElem::Literal(expected) => {
                if args.get(current_pos).is_some_and(|token| token_matches(token, expected)) {
                    frontier.push((current_pos + 1, current_bindings, elem_index + 1));
                }
            }
            PatElem::Meta { name, fragment } => {
                let remainder = &elems[elem_index + 1..];
                for (next_pos, captured) in match_fragment(fragment, args, current_pos, remainder, in_repetition, separator) {
                    let mut next_bindings = current_bindings.clone();
                    next_bindings.entry(name.clone()).or_default().push(captured);
                    frontier.push((next_pos, next_bindings, elem_index + 1));
                }
            }
            PatElem::Repetition {
                inner,
                separator,
                min,
                max,
            } => {
                let mut states = vec![(current_pos, current_bindings, 0usize)];
                let mut matched_states = Vec::new();
                let mut iterations = 0usize;
                let max_iterations = args.len().saturating_mul(16).max(MAXREP_DEPTH);
                while let Some((state_pos, state_bindings, count)) = states.pop() {
                    if count >= *min {
                        matched_states.push((state_pos, state_bindings.clone(), count));
                    }
                    if max.is_some_and(|limit| count >= limit) || iterations > max_iterations {
                        continue;
                    }
                    iterations += 1;
                    let entry_pos = if count == 0 {
                        Some(state_pos)
                    } else if let Some(separator) = separator {
                        args.get(state_pos)
                            .is_some_and(|token| token_matches(token, separator))
                            .then_some(state_pos + 1)
                    } else {
                        Some(state_pos)
                    };
                    let Some(entry_pos) = entry_pos else {
                        continue;
                    };
                    for (end_pos, next_bindings) in
                        match_elems(inner, args, entry_pos, state_bindings.clone(), true, separator.as_deref())
                    {
                        if end_pos == entry_pos {
                            continue;
                        }
                        states.push((end_pos, next_bindings, count + 1));
                    }
                }
                for (state_pos, state_bindings, _) in matched_states {
                    frontier.push((state_pos, state_bindings, elem_index + 1));
                }
            }
        }
    }
    results
}

fn parse_macro_rule_body(body: &Group) -> Option<Vec<Rule>> {
    let tokens: Vec<TokenTree> = body.stream().into_iter().collect();
    let mut rules = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        while matches!(tokens.get(index), Some(TokenTree::Punct(p)) if matches!(p.as_char(), ';' | ',')) {
            index += 1;
        }
        if index >= tokens.len() {
            break;
        }
        let Some(TokenTree::Group(matcher)) = tokens.get(index) else {
            return None;
        };
        if !matches!(matcher.delimiter(), Delimiter::Parenthesis | Delimiter::Bracket | Delimiter::Brace) {
            return None;
        }
        index += 1;
        let Some(TokenTree::Punct(arrow)) = tokens.get(index) else {
            return None;
        };
        if arrow.as_char() != '=' {
            return None;
        }
        let Some(TokenTree::Punct(greater)) = tokens.get(index + 1) else {
            return None;
        };
        if greater.as_char() != '>' {
            return None;
        }
        index += 2;
        let Some(TokenTree::Group(transcriber)) = tokens.get(index) else {
            return None;
        };
        index += 1;
        let pattern_tokens: Vec<TokenTree> = matcher.stream().into_iter().collect();
        let transcriber_tokens: Vec<TokenTree> = transcriber.stream().into_iter().collect();
        if contains_metavariable_attribute(&transcriber_tokens) {
            return None;
        }
        rules.push(Rule {
            pattern: parse_pattern(&pattern_tokens)?,
            transcriber: transcriber_tokens,
        });
    }
    Some(rules)
}

impl MacroDef {
    pub(super) fn parse(body: &Group) -> Option<Self> {
        Some(Self {
            rules: parse_macro_rule_body(body)?,
        })
    }

    pub(super) fn expand(&self, args: &[TokenTree]) -> Option<Vec<TokenTree>> {
        for rule in &self.rules {
            for (end_pos, bindings) in match_elems(&rule.pattern, args, 0, Bindings::new(), false, None) {
                if end_pos != args.len() {
                    continue;
                }
                if let Some(expanded) = substitute(&rule.transcriber, &bindings, 0) {
                    return Some(expanded);
                }
            }
        }
        None
    }
}

fn substitute(tokens: &[TokenTree], bindings: &Bindings, depth: usize) -> Option<Vec<TokenTree>> {
    if depth > MAXREP_DEPTH {
        return None;
    }
    let mut output = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Punct(punct) if punct.as_char() == '$' => match tokens.get(index + 1) {
                Some(TokenTree::Ident(name)) => {
                    let captured = bindings.get(&name.to_string())?;
                    if captured.len() != 1 {
                        return None;
                    }
                    output.extend(captured[0].iter().cloned());
                    index += 2;
                    continue;
                }
                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis => {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    index += 2;
                    let separator = if matches!(tokens.get(index), Some(TokenTree::Punct(p)) if matches!(p.as_char(), '*' | '+' | '?'))
                    {
                        None
                    } else {
                        let separator = tokens.get(index).cloned();
                        index += 1;
                        separator
                    };
                    let Some(TokenTree::Punct(operator)) = tokens.get(index) else {
                        return None;
                    };
                    let (min, max) = match operator.as_char() {
                        '*' => (0, None),
                        '+' => (1, None),
                        '?' => (0, Some(1)),
                        _ => return None,
                    };
                    index += 1;
                    let names = metavariable_names(&inner);
                    if names.is_empty() {
                        return None;
                    }
                    let count = names
                        .iter()
                        .filter_map(|name| bindings.get(name))
                        .map(Vec::len)
                        .max()
                        .unwrap_or(0);
                    if count < min || max.is_some_and(|limit| count > limit) {
                        return None;
                    }
                    for position in 0..count {
                        if position > 0
                            && let Some(separator) = &separator
                        {
                            output.push(separator.clone());
                        }
                        let mut scoped = bindings.clone();
                        for name in &names {
                            if let Some(values) = bindings.get(name) {
                                let value = values.get(position)?;
                                scoped.insert(name.clone(), vec![value.clone()]);
                            }
                        }
                        output.extend(substitute(&inner, &scoped, depth + 1)?);
                    }
                    continue;
                }
                _ => return None,
            },
            TokenTree::Group(group) => {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                let inner = substitute(&inner, bindings, depth + 1)?;
                let mut stream = TokenStream::new();
                stream.extend(inner);
                output.push(TokenTree::Group(Group::new(group.delimiter(), stream)));
                index += 1;
            }
            token => {
                output.push(token.clone());
                index += 1;
            }
        }
    }
    Some(output)
}

fn metavariable_names(tokens: &[TokenTree]) -> Vec<String> {
    let mut names = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(p) if p.as_char() == '$')
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
        {
            let name = name.to_string();
            if !names.contains(&name) {
                names.push(name);
            }
            index += 2;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            for name in metavariable_names(&inner) {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        index += 1;
    }
    names
}

pub(super) fn collect_macro_definitions(tokens: &[TokenTree], defs: &mut HashMap<String, MacroDef>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let Some((name, def)) = parse_macro_rules_definition(tokens, index) {
            defs.entry(name).or_insert(def);
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_macro_definitions(&group.stream().into_iter().collect::<Vec<_>>(), defs);
        }
        index += 1;
    }
}

pub(super) fn parse_macro_rules_definition(tokens: &[TokenTree], macro_index: usize) -> Option<(String, MacroDef)> {
    if !matches!(tokens.get(macro_index), Some(TokenTree::Ident(ident)) if ident == "macro_rules") {
        return None;
    }
    if !matches!(tokens.get(macro_index + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!') {
        return None;
    }
    let TokenTree::Ident(name) = tokens.get(macro_index + 2)? else {
        return None;
    };
    let TokenTree::Group(body) = tokens.get(macro_index + 3)? else {
        return None;
    };
    Some((name.to_string(), MacroDef::parse(body)?))
}

pub(super) fn parse_macro_rules_item(item: &[TokenTree]) -> Option<(String, MacroDef)> {
    let mut index = 0usize;
    if matches!(item.get(index), Some(TokenTree::Ident(ident)) if ident == "pub") {
        index += 1;
        if matches!(item.get(index), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
            index += 1;
        }
    }
    parse_macro_rules_definition(item, index)
}
