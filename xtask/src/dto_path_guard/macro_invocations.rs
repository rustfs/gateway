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

//! Macro invocation and alias collection for cfg-plan deferred checks.
//!
//! Responsible for: collecting local `use` macro aliases, resolving invoked macro names through
//! them, and recognizing metavariable macro invocations and their identifier arguments. NOT
//! responsible for: tokenizing sources, evaluating cfg predicates, or writing source overlays.
//! Upstream: tokenized tracked sources. Downstream: `cfg.rs`.

use std::collections::{HashMap, HashSet};

use proc_macro2::TokenTree;

use super::cfg_scan::{ident_is, ident_name};

pub(super) fn collect_local_macro_aliases(tokens: &[TokenTree]) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    collect_local_macro_aliases_in(tokens, &mut aliases);
    aliases
}

fn collect_local_macro_aliases_in(tokens: &[TokenTree], aliases: &mut HashMap<String, String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "use")
        {
            let mut cursor = index + 1;
            while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
                cursor += 1;
            }
            let clause = &tokens[index + 1..cursor];
            let mut last_ident = None;
            let mut as_alias = None;
            let mut position = 0usize;
            while position < clause.len() {
                if let TokenTree::Ident(ident) = &clause[position] {
                    if ident_is(ident, "as") {
                        if let Some(TokenTree::Ident(alias)) = clause.get(position + 1) {
                            as_alias = Some(ident_name(alias));
                        }
                        position += 2;
                        continue;
                    }
                    if !ident_is(ident, "self") {
                        last_ident = Some(ident_name(ident));
                    }
                }
                position += 1;
            }
            if let (Some(original), Some(alias)) = (last_ident, as_alias) {
                aliases.insert(alias, original);
            }
            index = cursor.saturating_add(1);
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let mut child = aliases.clone();
            collect_local_macro_aliases_in(&group.stream().into_iter().collect::<Vec<_>>(), &mut child);
            for (key, value) in child {
                aliases.entry(key).or_insert(value);
            }
        }
        index += 1;
    }
}

fn resolve_macro_alias(name: &str, aliases: &HashMap<String, String>) -> String {
    let mut current = name.to_string();
    for _ in 0..4 {
        let Some(next) = aliases.get(&current) else {
            break;
        };
        if next == &current {
            break;
        }
        current = next.clone();
    }
    current
}

pub(super) fn collect_metavariable_invoking_macros(tokens: &[TokenTree], names: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident_is(ident, "macro_rules")
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Ident(name)) = tokens.get(index + 2)
            && let Some(TokenTree::Group(body)) = tokens.get(index + 3)
        {
            let body_tokens: Vec<TokenTree> = body.stream().into_iter().collect();
            if tokens_contain_metavariable_macro_invocation(&body_tokens) {
                names.insert(ident_name(name));
            }
            collect_metavariable_invoking_macros(&body_tokens, names);
            index += 4;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_metavariable_invoking_macros(&group.stream().into_iter().collect::<Vec<_>>(), names);
        }
        index += 1;
    }
}

fn tokens_contain_metavariable_macro_invocation(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '$') {
            let after = if matches!(tokens.get(index + 1), Some(TokenTree::Ident(_) | TokenTree::Group(_))) {
                Some(index + 2)
            } else {
                None
            };
            if let Some(bang) = after
                && matches!(tokens.get(bang), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(bang + 1), Some(TokenTree::Group(_)))
            {
                return true;
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && tokens_contain_metavariable_macro_invocation(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

fn collect_argument_identifiers(tokens: &[TokenTree], aliases: &HashMap<String, String>, names: &mut HashSet<String>) {
    for token in tokens {
        match token {
            TokenTree::Ident(ident) => {
                let name = ident_name(ident);
                names.insert(resolve_macro_alias(&name, aliases));
                names.insert(name);
            }
            TokenTree::Group(group) => {
                collect_argument_identifiers(&group.stream().into_iter().collect::<Vec<_>>(), aliases, names);
            }
            _ => {}
        }
    }
}

pub(super) fn collect_macro_invocations(
    tokens: &[TokenTree],
    aliases: &HashMap<String, String>,
    metavariable_macros: &HashSet<String>,
    names: &mut HashSet<String>,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
        {
            if !ident_is(ident, "macro_rules") {
                let raw_name = ident_name(ident);
                let resolved = resolve_macro_alias(&raw_name, aliases);
                names.insert(raw_name);
                names.insert(resolved.clone());
                if metavariable_macros.contains(&resolved) || metavariable_macros.contains(&ident_name(ident)) {
                    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                    collect_argument_identifiers(&arguments, aliases, names);
                }
            }
            collect_macro_invocations(&group.stream().into_iter().collect::<Vec<_>>(), aliases, metavariable_macros, names);
        } else if let TokenTree::Group(group) = &tokens[index] {
            collect_macro_invocations(&group.stream().into_iter().collect::<Vec<_>>(), aliases, metavariable_macros, names);
        }
        index += 1;
    }
}
