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

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_risk::tokens_contain_dollar;
use super::cfg_scan::{attribute_start, ident_is, ident_name};

pub(super) fn macro_path_synthesis_error(tokens: &[TokenTree]) -> Option<&'static str> {
    if contains_macro_synthesized_code_include(tokens) {
        return Some("include! inside a macro_rules! body or macro invocation is not supported; include the file directly");
    }
    if tokens_contain_module_attribute_synthesis(tokens) {
        return Some(
            "a metavariable-built attribute in a macro_rules! body can attach to a module; write the attribute explicitly",
        );
    }
    None
}

fn contains_macro_synthesized_code_include(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident_name(ident);
            if name == "macro_rules"
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && matches!(tokens.get(index + 2), Some(TokenTree::Ident(_)))
                && let Some(TokenTree::Group(group)) = tokens.get(index + 3)
            {
                if macro_context_contains_code_include(&group.stream().into_iter().collect::<Vec<_>>()) {
                    return true;
                }
                index += 4;
                continue;
            }
            if matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                && macro_context_contains_code_include(&group.stream().into_iter().collect::<Vec<_>>())
            {
                return true;
            }
        }
        if let TokenTree::Group(group) = &tokens[index]
            && contains_macro_synthesized_code_include(&group.stream().into_iter().collect::<Vec<_>>())
        {
            return true;
        }
        index += 1;
    }
    false
}

fn macro_context_contains_code_include(tokens: &[TokenTree]) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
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
            && macro_context_contains_code_include(&group.stream().into_iter().collect::<Vec<_>>())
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
        let (end, has_metavariable) = attribute_sequence(tokens, index);
        if end > index {
            if has_metavariable && attribute_target_risks_module(tokens, end) {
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
            TokenTree::Punct(punct) if punct.as_char() == '$' || punct.as_char() == '#' => {
                prefix_special = true;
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

fn attribute_sequence(tokens: &[TokenTree], start: usize) -> (usize, bool) {
    let mut index = start;
    let mut has_metavariable = false;
    let mut progressed = false;
    loop {
        if let Some((group_index, _, _)) = attribute_start(tokens, index) {
            progressed = true;
            if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                if attribute_contents_metavariable_built(&contents) {
                    has_metavariable = true;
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
            let (inner_end, inner_metavariable) = attribute_sequence(&inner, 0);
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
                index = after;
                continue;
            }
            break;
        }
        break;
    }
    if progressed {
        (index, has_metavariable)
    } else {
        (start, false)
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
