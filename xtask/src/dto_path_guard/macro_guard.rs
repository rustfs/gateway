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

//! Fail-closed macro synthesis detection for the DTO path guard.
//!
//! Responsible for: rejecting code and path dependencies synthesized inside macro_rules! bodies or
//! macro invocations (include! code includes, path-producing attributes attached in macros, and
//! metavariable-built attributes that can attach to a module). NOT responsible for: ordinary
//! attribute/cfg scanning, overlay rewriting, or rustc invocation. Upstream: source token streams.
//! Downstream: `cfg.rs`.

use std::collections::{HashMap, HashSet};

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_risk::tokens_contain_dollar;
use super::cfg_scan::{attribute_start, ident_is, ident_name};
use super::include_aliases::collect_include_aliases;
use super::macro_expand::{MacroDef, collect_macro_definitions};
use super::macro_invocations::collect_macro_use_requests;
use super::macro_template::{collect_template_shadowing, contains_token_split_attribute_marker};
use super::source_scan::SourceHints;
use super::token_util::{macro_rules_body_at, macro_rules_name_at};

#[derive(Default)]
pub(super) struct MacroGuardFacts {
    pub(super) shadowed_template_macros: HashSet<String>,
    pub(super) metavariable_macros: HashSet<String>,
    pub(super) imported_macros: HashSet<String>,
    pub(super) macro_defs: HashMap<String, MacroDef>,
    pub(super) errors: Vec<String>,
}

pub(super) fn collect_macro_guard_facts(
    sources: &[(String, String)],
    external_template_shadows: &HashSet<String>,
) -> MacroGuardFacts {
    let mut facts = MacroGuardFacts {
        shadowed_template_macros: external_template_shadows.clone(),
        ..Default::default()
    };
    let mut file_defined_macros: HashMap<String, HashSet<String>> = HashMap::new();
    let mut inline_imported: HashSet<String> = HashSet::new();
    let mut out_of_line_uses: Vec<(String, String)> = Vec::new();
    for (relative, source) in sources {
        let template_candidate = source.contains("quote") || source.contains("stringify");
        let macro_candidate = source.contains("macro_rules");
        let use_candidate = source.contains("macro_use");
        let metavariable_candidate = macro_candidate && source.contains('$');
        if !template_candidate && !macro_candidate && !use_candidate {
            continue;
        }
        let tokens = match super::rust_source::tokenize(source) {
            Ok(tokens) => tokens,
            Err(error) => {
                facts.errors.push(format!("{relative}: cannot tokenize Rust source: {error}"));
                continue;
            }
        };
        if template_candidate {
            let mut local_shadows = external_template_shadows.clone();
            collect_template_shadowing(&tokens, &mut local_shadows);
            for key in local_shadows {
                if !super::macro_template::is_scoped_marker(&key) {
                    facts.shadowed_template_macros.insert(key);
                }
            }
        }
        if macro_candidate {
            let defined: HashSet<String> =
                super::include_aliases::collect_macro_use_export_names(&tokens, super::include_aliases::GateMode::ProbeWidened)
                    .into_iter()
                    .collect();
            file_defined_macros.insert(relative.clone(), defined);
            collect_macro_definitions(&tokens, &mut facts.macro_defs);
            super::include_aliases::collect_macro_export_names(
                &tokens,
                &mut facts.imported_macros,
                super::include_aliases::GateMode::ProbeWidened,
            );
        }
        if use_candidate {
            let module_dir = super::module_scope::file_module_dir(relative);
            collect_macro_use_requests(&tokens, &module_dir, &mut inline_imported, &mut out_of_line_uses);
        }
        if metavariable_candidate {
            collect_metavariable_macro_names(&tokens, &mut facts.metavariable_macros);
        }
    }
    facts.imported_macros.extend(inline_imported);
    for (module_dir, module_name) in out_of_line_uses {
        for candidate in super::module_scope::module_file_candidates(&module_dir, &module_name) {
            if let Some(names) = file_defined_macros.get(&candidate) {
                facts.imported_macros.extend(names.iter().cloned());
                break;
            }
        }
    }
    facts
}

pub(super) fn macro_path_synthesis_error(
    tokens: &[TokenTree],
    hints: SourceHints,
    facts: &MacroGuardFacts,
) -> Option<&'static str> {
    if hints.include && contains_macro_synthesized_code_include(tokens) {
        return Some("include! inside a macro_rules! body or macro invocation is not supported; include the file directly");
    }
    if !facts.metavariable_macros.is_empty() && metavariable_macro_include_error(tokens, facts) {
        return Some(
            "include! inside a macro_rules! body or macro invocation is not supported (metavariable macro expansion); include the file directly",
        );
    }
    if hints.macro_rules && tokens_contain_module_attribute_synthesis(tokens) {
        return Some(
            "a metavariable-built attribute in a macro_rules! body can attach to a module; write the attribute explicitly",
        );
    }
    if hints.bare_hash
        && (hints.macro_rules || hints.macro_invocation)
        && contains_token_split_attribute_marker(tokens, &facts.shadowed_template_macros)
    {
        return Some(
            "token-split attribute marker inside a macro_rules! body or macro invocation is not supported; write the attribute directly on the item",
        );
    }
    if hints.macro_rules && tokens_contain_synthesized_module_item(tokens) {
        return Some(
            "out-of-line or macro-synthesized module declaration inside a macro_rules! body is not supported; declare the module directly",
        );
    }
    None
}

fn collect_metavariable_macro_names(tokens: &[TokenTree], names: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if let Some((name, body)) = macro_rules_body_at(tokens, index) {
            let body_tokens: Vec<TokenTree> = body.stream().into_iter().collect();
            if tokens_contain_metavariable_macro_invocation(&body_tokens) {
                names.insert(ident_name(name));
            }
            collect_metavariable_macro_names(&body_tokens, names);
            index += 4;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_metavariable_macro_names(&group.stream().into_iter().collect::<Vec<_>>(), names);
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

fn metavariable_macro_include_error(tokens: &[TokenTree], facts: &MacroGuardFacts) -> bool {
    let mut alias_names = HashSet::new();
    let mut aliases = HashMap::new();
    collect_alias_names(tokens, &mut aliases, &mut alias_names);
    scan_risky_macro_invocations(tokens, &facts.metavariable_macros, &facts.imported_macros, &alias_names)
}

fn collect_alias_names(tokens: &[TokenTree], aliases: &mut HashMap<String, String>, alias_names: &mut HashSet<String>) {
    collect_include_aliases(tokens, aliases);
    for (name, original) in aliases.iter() {
        if original == "include" {
            alias_names.insert(name.clone());
        }
    }
    for group in tokens {
        if let TokenTree::Group(group) = group {
            let mut child_aliases = aliases.clone();
            collect_alias_names(&group.stream().into_iter().collect::<Vec<_>>(), &mut child_aliases, alias_names);
        }
    }
}

fn scan_risky_macro_invocations(
    tokens: &[TokenTree],
    risky: &HashSet<String>,
    inherited_macros: &HashSet<String>,
    alias_names: &HashSet<String>,
) -> bool {
    let mut local_macros = inherited_macros.clone();
    let mut index = 0usize;
    while index < tokens.len() {
        if let Some(name) = macro_rules_name_at(tokens, index) {
            local_macros.insert(ident_name(name));
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && risky.contains(&ident_name(ident))
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && let Some(TokenTree::Group(arguments)) = tokens.get(index + 2)
            && risky_arguments(&arguments.stream().into_iter().collect::<Vec<_>>(), &local_macros, alias_names)
        {
            return true;
        }
        if let TokenTree::Group(group) = &tokens[index]
            && scan_risky_macro_invocations(&group.stream().into_iter().collect::<Vec<_>>(), risky, &local_macros, alias_names)
        {
            return true;
        }
        index += 1;
    }
    false
}

fn risky_arguments(tokens: &[TokenTree], local_macros: &HashSet<String>, alias_names: &HashSet<String>) -> bool {
    tokens.iter().any(|token| match token {
        TokenTree::Punct(punct) if punct.as_char() == '$' => true,
        TokenTree::Ident(ident) => {
            let name = ident_name(ident);
            !local_macros.contains(&name) || alias_names.contains(&name)
        }
        TokenTree::Group(group) => risky_arguments(&group.stream().into_iter().collect::<Vec<_>>(), local_macros, alias_names),
        _ => false,
    })
}

fn tokens_contain_synthesized_module_item(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident == "macro_rules"
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
            && let Some(TokenTree::Group(body)) = tokens.get(index + 3)
        {
            let body_tokens: Vec<TokenTree> = body.stream().into_iter().collect();
            if macro_body_has_unsupported_module_item(&body_tokens) || tokens_contain_synthesized_module_item(&body_tokens) {
                return true;
            }
            index += 4;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index]
            && tokens_contain_synthesized_module_item(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

fn macro_body_has_unsupported_module_item(body: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < body.len() {
        let mut matcher_end = index;
        while matcher_end + 1 < body.len()
            && !(matches!(&body[matcher_end], TokenTree::Punct(punct) if punct.as_char() == '=')
                && matches!(&body[matcher_end + 1], TokenTree::Punct(punct) if punct.as_char() == '>'))
        {
            matcher_end += 1;
        }
        if matcher_end + 1 >= body.len() {
            break;
        }
        let transcriber_index = matcher_end + 2;
        let (transcriber, next): (Vec<TokenTree>, usize) = match body.get(transcriber_index) {
            Some(TokenTree::Group(group)) => (group.stream().into_iter().collect(), transcriber_index + 1),
            _ => {
                let mut end = transcriber_index;
                while end < body.len() && !matches!(&body[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
                    end += 1;
                }
                (body[transcriber_index..end].to_vec(), end)
            }
        };
        if transcriber_has_unsupported_module_item(&transcriber) {
            return true;
        }
        index = if matches!(body.get(next), Some(TokenTree::Punct(punct)) if punct.as_char() == ';') {
            next + 1
        } else {
            next
        };
    }
    false
}

fn transcriber_has_unsupported_module_item(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident == "mod"
        {
            let inline = match (tokens.get(index + 1), tokens.get(index + 2)) {
                (Some(TokenTree::Ident(_)), Some(TokenTree::Group(group))) if group.delimiter() == Delimiter::Brace => true,
                (Some(TokenTree::Punct(punct)), Some(TokenTree::Ident(_)))
                    if punct.as_char() == '$'
                        && matches!(tokens.get(index + 3), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace) =>
                {
                    true
                }
                _ => false,
            };
            if !inline {
                return true;
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && transcriber_has_unsupported_module_item(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

fn crate_include_alias_names(tokens: &[TokenTree]) -> HashSet<String> {
    let mut aliases = HashMap::new();
    collect_include_aliases(tokens, &mut aliases);
    aliases
        .into_iter()
        .filter(|(_, original)| original == "include")
        .map(|(name, _)| name)
        .collect()
}

fn contains_macro_synthesized_code_include(tokens: &[TokenTree]) -> bool {
    let alias_names = crate_include_alias_names(tokens);
    contains_macro_synthesized_code_include_with(tokens, &alias_names)
}

fn contains_macro_synthesized_code_include_with(tokens: &[TokenTree], alias_names: &HashSet<String>) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident_name(ident);
            if name == "macro_rules"
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
                && let Some(TokenTree::Group(group)) = tokens.get(index + 3)
            {
                if macro_context_contains_code_include(&group.stream().into_iter().collect::<Vec<_>>(), alias_names) {
                    return true;
                }
                index += 4;
                continue;
            }
            if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                && macro_context_contains_code_include(&group.stream().into_iter().collect::<Vec<_>>(), alias_names)
            {
                return true;
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && contains_macro_synthesized_code_include_with(&group.stream().into_iter().collect::<Vec<_>>(), alias_names)
        {
            return true;
        }
        index += 1;
    }
    false
}

fn ident_is_option(token: Option<&TokenTree>, expected: &str) -> bool {
    matches!(token, Some(TokenTree::Ident(ident)) if ident_is(ident, expected))
}

fn crate_macro_alias_invocation_at(tokens: &[TokenTree], index: usize, alias_names: &HashSet<String>) -> bool {
    if !matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '$')
        || !ident_is_option(tokens.get(index + 1), "crate")
        || !matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
        || !matches!(tokens.get(index + 3), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
    {
        return false;
    }
    let mut cursor = index + 4;
    let mut last = String::new();
    while let Some(TokenTree::Ident(ident)) = tokens.get(cursor) {
        last = ident_name(ident);
        cursor += 1;
        if matches!(tokens.get(cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
            && matches!(tokens.get(cursor + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
            && matches!(tokens.get(cursor + 2), Some(TokenTree::Ident(_)))
        {
            cursor += 2;
            continue;
        }
        break;
    }
    !last.is_empty()
        && (last == "include" || alias_names.contains(&last))
        && matches!(tokens.get(cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
        && matches!(tokens.get(cursor + 1), Some(TokenTree::Group(_)))
}

fn macro_context_contains_code_include(tokens: &[TokenTree], alias_names: &HashSet<String>) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if crate_macro_alias_invocation_at(tokens, index, alias_names) {
            return true;
        }
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident_name(ident);
            if name == "include"
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(index + 2), Some(TokenTree::Group(_)))
            {
                return true;
            }
            if matches!(name.as_str(), "std" | "core")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && let Some(TokenTree::Ident(macro_name)) = tokens.get(index + 3)
                && ident_name(macro_name) == "include"
                && matches!(tokens.get(index + 4), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(index + 5), Some(TokenTree::Group(_)))
            {
                return true;
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && macro_context_contains_code_include(&group.stream().into_iter().collect::<Vec<_>>(), alias_names)
        {
            return true;
        }
        index += 1;
    }
    false
}

fn tokens_contain_module_attribute_synthesis(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index]
            && ident == "macro_rules"
            && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
            && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
            && let Some(TokenTree::Group(group)) = tokens.get(index + 3)
        {
            let body: Vec<TokenTree> = group.stream().into_iter().collect();
            if macro_body_risks_metavariable_module_attribute(&body) || tokens_contain_module_attribute_synthesis(&body) {
                return true;
            }
            index += 4;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index]
            && tokens_contain_module_attribute_synthesis(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

fn macro_body_risks_metavariable_module_attribute(body: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < body.len() {
        let mut matcher_end = index;
        while matcher_end + 1 < body.len()
            && !(matches!(&body[matcher_end], TokenTree::Punct(punct) if punct.as_char() == '=')
                && matches!(&body[matcher_end + 1], TokenTree::Punct(punct) if punct.as_char() == '>'))
        {
            matcher_end += 1;
        }
        if matcher_end + 1 >= body.len() {
            break;
        }
        let transcriber_index = matcher_end + 2;
        let (transcriber, next): (Vec<TokenTree>, usize) = match body.get(transcriber_index) {
            Some(TokenTree::Group(group)) => (group.stream().into_iter().collect(), transcriber_index + 1),
            _ => {
                let mut end = transcriber_index;
                while end < body.len() && !matches!(&body[end], TokenTree::Punct(punct) if punct.as_char() == ';') {
                    end += 1;
                }
                (body[transcriber_index..end].to_vec(), end)
            }
        };
        if transcriber_risks_metavariable_module_attribute(&transcriber) || transcriber_has_spliced_module_item(&transcriber) {
            return true;
        }
        index = if matches!(body.get(next), Some(TokenTree::Punct(punct)) if punct.as_char() == ';') {
            next + 1
        } else {
            next
        };
    }
    false
}

fn transcriber_risks_metavariable_module_attribute(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        let (end, has_metavariable, has_inner_metavariable) = attribute_sequence(tokens, index);
        if end > index {
            if has_metavariable && (has_inner_metavariable || attribute_target_risks_module(tokens, end)) {
                return true;
            }
            index = end;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index]
            && transcriber_risks_metavariable_module_attribute(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

fn transcriber_has_spliced_module_item(tokens: &[TokenTree]) -> bool {
    let mut prefix_special = false;
    let mut index = 0usize;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Punct(punct) if punct.as_char() == '$' => {
                prefix_special = true;
            }
            TokenTree::Punct(punct) if punct.as_char() == '#' => {
                let literal_attribute =
                    matches!(tokens.get(index + 1), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket);
                if !literal_attribute {
                    prefix_special = true;
                }
            }
            TokenTree::Punct(punct) if punct.as_char() == ';' => {
                prefix_special = false;
            }
            TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => {
                if transcriber_has_spliced_module_item(&group.stream().into_iter().collect::<Vec<_>>()) {
                    return true;
                }
                prefix_special = false;
            }
            TokenTree::Ident(ident) if ident == "mod" && prefix_special => return true,
            _ => {}
        }
        index += 1;
    }
    false
}

fn attribute_sequence(tokens: &[TokenTree], start: usize) -> (usize, bool, bool) {
    let mut index = start;
    let mut has_metavariable = false;
    let mut has_inner_metavariable = false;
    let mut progressed = false;
    loop {
        if let Some((group_index, inner, _)) = attribute_start(tokens, index) {
            progressed = true;
            if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                if attribute_contents_metavariable_built(&contents) {
                    has_metavariable = true;
                    has_inner_metavariable |= inner;
                }
            }
            index = group_index + 1;
            continue;
        }
        if matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == '$')
            && let Some(TokenTree::Group(group)) = tokens.get(index + 1)
            && group.delimiter() == Delimiter::Parenthesis
        {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            let (inner_end, inner_metavariable, inner_inner_metavariable) = attribute_sequence(&inner, 0);
            if inner_end == inner.len() && inner_end > 0 {
                let mut after = index + 2;
                if matches!(tokens.get(after), Some(TokenTree::Punct(punct)) if matches!(punct.as_char(), '*' | '+' | '?')) {
                    after += 1;
                } else if matches!(tokens.get(after + 1), Some(TokenTree::Punct(punct)) if matches!(punct.as_char(), '*' | '+' | '?'))
                {
                    after += 2;
                } else {
                    break;
                }
                progressed = true;
                has_metavariable |= inner_metavariable;
                has_inner_metavariable |= inner_inner_metavariable;
                index = after;
                continue;
            }
            break;
        }
        break;
    }
    if progressed {
        (index, has_metavariable, has_inner_metavariable)
    } else {
        (start, false, false)
    }
}

fn attribute_contents_metavariable_built(contents: &[TokenTree]) -> bool {
    match contents.first() {
        Some(TokenTree::Punct(punct)) if punct.as_char() == '$' => true,
        Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg") || ident_is(ident, "cfg_attr") => tokens_contain_dollar(contents),
        _ => false,
    }
}

fn attribute_target_risks_module(tokens: &[TokenTree], mut index: usize) -> bool {
    while let Some(TokenTree::Ident(ident)) = tokens.get(index) {
        let name = ident_name(ident);
        match name.as_str() {
            "pub" => {
                index += 1;
                if let Some(TokenTree::Group(group)) = tokens.get(index)
                    && group.delimiter() == Delimiter::Parenthesis
                {
                    index += 1;
                }
            }
            "unsafe" | "async" | "const" | "extern" | "default" => {
                index += 1;
                if name == "extern"
                    && let Some(TokenTree::Literal(_)) = tokens.get(index)
                {
                    index += 1;
                }
            }
            "mod" => return true,
            _ => return false,
        }
    }
    matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == '$')
}
