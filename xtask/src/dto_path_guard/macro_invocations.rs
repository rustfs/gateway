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

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_scan::{ident_is, ident_name};
use super::include_aliases::{GateMode, collect_macro_use_export_names, item_has_macro_use};
use super::macro_expand::MacroDef;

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
            && !matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '<')
        {
            let mut cursor = index + 1;
            while cursor < tokens.len() && !matches!(&tokens[cursor], TokenTree::Punct(punct) if punct.as_char() == ';') {
                cursor += 1;
            }
            let clause = &tokens[index + 1..cursor];
            collect_use_clause_aliases(clause, aliases);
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

fn collect_use_clause_aliases(clause: &[TokenTree], aliases: &mut HashMap<String, String>) {
    let mut parts: Vec<Vec<TokenTree>> = vec![Vec::new()];
    for token in clause {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == ',' => parts.push(Vec::new()),
            TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => {
                collect_use_clause_aliases(&group.stream().into_iter().collect::<Vec<_>>(), aliases);
            }
            other => {
                if let Some(part) = parts.last_mut() {
                    part.push(other.clone());
                }
            }
        }
    }
    for part in parts {
        if part
            .iter()
            .any(|token| matches!(token, TokenTree::Punct(punct) if punct.as_char() == '*'))
        {
            continue;
        }
        let mut last_ident = None;
        let mut as_alias = None;
        let mut position = 0usize;
        while position < part.len() {
            if let TokenTree::Ident(ident) = &part[position] {
                if ident_is(ident, "as") {
                    if let Some(TokenTree::Ident(alias)) = part.get(position + 1) {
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
        if let Some(original) = last_ident {
            let alias = as_alias.unwrap_or_else(|| original.clone());
            aliases.insert(alias, original);
        }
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

fn collect_macro_invocations_inner(
    tokens: &[TokenTree],
    aliases: &HashMap<String, String>,
    macro_defs: &HashMap<String, MacroDef>,
    names: &mut HashSet<String>,
    depth: usize,
) {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Ident(ident) if ident_is(ident, "macro_rules"))
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
            && matches!(tokens.get(index + 3), Some(TokenTree::Group(_)))
        {
            index += 4;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
        {
            let raw_name = ident_name(ident);
            let resolved = resolve_macro_alias(&raw_name, aliases);
            names.insert(raw_name.clone());
            names.insert(resolved.clone());
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            let mut expanded_selected = false;
            if depth < 8
                && let Some(def) = macro_defs.get(&resolved).or_else(|| macro_defs.get(&raw_name))
                && let Some(expanded) = def.expand(&arguments)
            {
                expanded_selected = true;
                collect_macro_invocations_inner(&expanded, aliases, macro_defs, names, depth + 1);
            }
            if !expanded_selected {
                collect_macro_invocations_inner(&arguments, aliases, macro_defs, names, depth);
            }
        } else if let TokenTree::Group(group) = &tokens[index] {
            collect_macro_invocations_inner(&group.stream().into_iter().collect::<Vec<_>>(), aliases, macro_defs, names, depth);
        }
        index += 1;
    }
}

pub(super) fn collect_macro_invocations(
    tokens: &[TokenTree],
    aliases: &HashMap<String, String>,
    macro_defs: &HashMap<String, MacroDef>,
    names: &mut HashSet<String>,
) {
    collect_macro_invocations_inner(tokens, aliases, macro_defs, names, 0);
}

pub(super) fn collect_macro_use_requests(
    tokens: &[TokenTree],
    module_dir: &str,
    inline_imported: &mut HashSet<String>,
    out_of_line_uses: &mut Vec<(String, String)>,
) {
    let mut index = 0usize;
    while index + 2 < tokens.len() {
        let TokenTree::Ident(ident) = &tokens[index] else {
            index += 1;
            continue;
        };
        if !ident_is(ident, "mod") {
            if let TokenTree::Group(group) = &tokens[index]
                && group.delimiter() == Delimiter::Brace
            {
                let body: Vec<TokenTree> = group.stream().into_iter().collect();
                collect_macro_use_requests(&body, module_dir, inline_imported, out_of_line_uses);
            }
            index += 1;
            continue;
        }
        let Some(TokenTree::Ident(name)) = tokens.get(index + 1) else {
            index += 1;
            continue;
        };
        let module_name = ident_name(name);
        if !item_has_macro_use(tokens, index) {
            if let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                && group.delimiter() == Delimiter::Brace
            {
                let body: Vec<TokenTree> = group.stream().into_iter().collect();
                let child_dir = super::module_scope::join_module_dir(module_dir, &module_name);
                collect_macro_use_requests(&body, &child_dir, inline_imported, out_of_line_uses);
            }
            index += 3;
            continue;
        }
        match tokens.get(index + 2) {
            Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => {
                let body: Vec<TokenTree> = group.stream().into_iter().collect();
                let names = collect_macro_use_export_names(&body, GateMode::ProbeWidened);
                inline_imported.extend(names);
                let child_dir = super::module_scope::join_module_dir(module_dir, &module_name);
                collect_macro_use_requests(&body, &child_dir, inline_imported, out_of_line_uses);
            }
            Some(TokenTree::Punct(punct)) if punct.as_char() == ';' => {
                out_of_line_uses.push((module_dir.to_string(), module_name));
            }
            _ => {}
        }
        index += 3;
    }
}
