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

//! Include-path expression evaluation for the DTO boundary scanner.
//!
//! Responsible for: evaluating literal, `concat!`, `env!`, alias, and `macro_rules!`-expanded
//! include path expressions with the current alias and macro-definition environment, including
//! `include_str!` path indirection and climb-out detection. NOT responsible for: token scanning,
//! cfg gates, or path-attribute walking. Upstream: token streams and repository files. Downstream:
//! `path_targets.rs` and `build_includes.rs`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::cfg_scan::{ident_name, is_double_colon};
use super::include_aliases::{LOCAL_SHADOW, MACRO_ALIAS_PREFIX, ROOT_ALIAS_PREFIX, is_include_macro_alias};
use super::macro_expand::MacroDef;
use super::paths::{is_under, lexical_climbs_above_crate, normalize_components};

fn split_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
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

#[derive(Clone, Copy)]
pub(super) struct EvalContext<'a> {
    pub(super) aliases: &'a HashMap<String, String>,
    pub(super) macro_defs: &'a HashMap<String, MacroDef>,
    pub(super) root: Option<&'a Path>,
    pub(super) module_path: &'a str,
    pub(super) crate_rel: Option<&'a str>,
    pub(super) code_include: bool,
}

#[cfg(test)]
pub(super) fn evaluate_include_path(arguments: &[TokenTree], source_rel: &str) -> Option<String> {
    let aliases = HashMap::new();
    let defs = HashMap::new();
    let context = EvalContext {
        aliases: &aliases,
        macro_defs: &defs,
        root: None,
        module_path: "",
        crate_rel: None,
        code_include: false,
    };
    evaluate_include_path_with(arguments, source_rel, &context)
}

pub(super) fn evaluate_include_path_with(arguments: &[TokenTree], source_rel: &str, context: &EvalContext<'_>) -> Option<String> {
    evaluate_include_path_in_base_with(arguments, parent_dir(source_rel), source_rel, context)
}

pub(super) fn evaluate_include_path_in_base(arguments: &[TokenTree], base: &str, source_rel: &str) -> Option<String> {
    let aliases = HashMap::new();
    let defs = HashMap::new();
    let context = EvalContext {
        aliases: &aliases,
        macro_defs: &defs,
        root: None,
        module_path: "",
        crate_rel: None,
        code_include: false,
    };
    evaluate_include_path_in_base_with(arguments, base, source_rel, &context)
}

pub(super) fn evaluate_include_path_in_base_with(
    arguments: &[TokenTree],
    base: &str,
    source_rel: &str,
    context: &EvalContext<'_>,
) -> Option<String> {
    let (value, anchored) = evaluate_string_tokens(arguments, source_rel, context, 0)?;
    if value.starts_with('/') {
        return Some(value);
    }
    let raw_path = if anchored || base.is_empty() {
        value
    } else {
        format!("{base}/{value}")
    };
    let normalized = normalize_components(Path::new(&raw_path));
    if context.code_include
        && context.crate_rel.is_some_and(|crate_rel| {
            lexical_climbs_above_crate(&raw_path, crate_rel)
                && normalized
                    .as_deref()
                    .is_some_and(|normalized| is_under(normalized, crate_rel))
        })
        && normalized
            .as_deref()
            .is_some_and(|normalized| !is_under(normalized, "fuzz/support") && !is_under(normalized, "generated"))
    {
        return Some(raw_path);
    }
    Some(normalized.unwrap_or(raw_path))
}

fn parent_dir(source_rel: &str) -> &str {
    source_rel.rsplit_once('/').map_or("", |(parent, _)| parent)
}

enum StringMacro {
    Concat,
    Env,
    IncludeStr,
    IncludeBytes,
    Local(String),
}

fn macro_invocation_parts(tokens: &[TokenTree]) -> Option<(Vec<String>, Vec<TokenTree>)> {
    let Some(TokenTree::Group(group)) = tokens.last() else {
        return None;
    };
    let mut end = tokens.len().checked_sub(1)?;
    if end == 0 || !matches!(&tokens[end - 1], TokenTree::Punct(punct) if punct.as_char() == '!') {
        return None;
    }
    end -= 1;
    let mut segments = Vec::new();
    let mut cursor = 0usize;
    if is_double_colon(tokens, cursor) {
        cursor += 2;
    }
    loop {
        let TokenTree::Ident(ident) = tokens.get(cursor)? else {
            return None;
        };
        segments.push(ident_name(ident));
        cursor += 1;
        if cursor == end {
            break;
        }
        if !is_double_colon(tokens, cursor) {
            return None;
        }
        cursor += 2;
    }
    Some((segments, group.stream().into_iter().collect()))
}

fn builtin_string_macro(name: &str) -> Option<StringMacro> {
    match name {
        "concat" => Some(StringMacro::Concat),
        "env" => Some(StringMacro::Env),
        "include_str" => Some(StringMacro::IncludeStr),
        "include_bytes" => Some(StringMacro::IncludeBytes),
        _ => None,
    }
}

fn local_macro_key(name: &str, context: &EvalContext<'_>) -> Option<String> {
    if context.macro_defs.contains_key(name) {
        return Some(name.to_string());
    }
    if !context.module_path.is_empty() {
        let qualified = format!("{}::{name}", context.module_path);
        if context.macro_defs.contains_key(&qualified) {
            return Some(qualified);
        }
    }
    None
}

fn resolve_string_macro(segments: &[String], context: &EvalContext<'_>) -> Option<StringMacro> {
    if segments.is_empty() {
        return None;
    }
    if segments.len() == 1 {
        let name = &segments[0];
        if let Some(value) = context.aliases.get(name) {
            if value == LOCAL_SHADOW {
                return local_macro_key(name, context).map(StringMacro::Local);
            }
            if matches!(value.as_str(), "concat" | "env") {
                return builtin_string_macro(value);
            }
            if is_include_macro_alias(value) {
                return builtin_string_macro(value);
            }
            if value.is_empty() {
                return None;
            }
            if value.starts_with(ROOT_ALIAS_PREFIX) || value.starts_with(MACRO_ALIAS_PREFIX) {
                return local_macro_key(name, context).map(StringMacro::Local);
            }
            return None;
        }
        if let Some(local) = local_macro_key(name, context) {
            return Some(StringMacro::Local(local));
        }
        return builtin_string_macro(name);
    }
    let mut expanded = segments.to_vec();
    for _ in 0..4 {
        let first = expanded.first()?.clone();
        let Some(value) = context.aliases.get(&first) else {
            break;
        };
        let Some(target) = value.strip_prefix(ROOT_ALIAS_PREFIX) else {
            break;
        };
        if target.is_empty() {
            return None;
        }
        expanded[0] = target.to_string();
    }
    let root = expanded.first()?.as_str();
    let last = expanded.last()?.as_str();
    if matches!(root, "std" | "core") {
        if super::alias_paths::path_root_blocked(context.aliases, root) {
            return None;
        }
        return builtin_string_macro(last);
    }
    let joined = expanded.join("::");
    if context.macro_defs.contains_key(&joined) {
        return Some(StringMacro::Local(joined));
    }
    None
}

fn evaluate_macro_expansion(
    key: &str,
    arguments: &[TokenTree],
    source_rel: &str,
    context: &EvalContext<'_>,
    depth: usize,
) -> Option<(String, bool)> {
    if depth >= 16 {
        return None;
    }
    let def = context.macro_defs.get(key)?;
    let expanded = def.expand(arguments)?;
    evaluate_string_tokens(&expanded, source_rel, context, depth + 1)
}

fn evaluate_string_tokens(
    tokens: &[TokenTree],
    source_rel: &str,
    context: &EvalContext<'_>,
    depth: usize,
) -> Option<(String, bool)> {
    if tokens.len() == 1
        && let TokenTree::Literal(literal) = &tokens[0]
        && let Ok(path) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
    {
        return Some((path.value(), false));
    }
    if tokens.len() == 1
        && let TokenTree::Group(group) = &tokens[0]
        && matches!(group.delimiter(), Delimiter::Parenthesis | Delimiter::Brace)
    {
        let inner: Vec<TokenTree> = group.stream().into_iter().collect();
        return evaluate_string_tokens(&inner, source_rel, context, depth);
    }
    let (segments, arguments) = macro_invocation_parts(tokens)?;
    match resolve_string_macro(&segments, context)? {
        StringMacro::Local(key) => evaluate_macro_expansion(&key, &arguments, source_rel, context, depth),
        StringMacro::Concat => {
            let mut value = String::new();
            let mut anchored = false;
            for part in split_commas(&arguments) {
                if part.is_empty() {
                    continue;
                }
                let (part_value, part_anchored) = evaluate_string_tokens(&part, source_rel, context, depth)?;
                value.push_str(&part_value);
                anchored |= part_anchored;
            }
            Some((value, anchored))
        }
        StringMacro::Env => {
            let parts = split_commas(&arguments);
            let first = parts.first()?;
            if first.len() == 1
                && let TokenTree::Literal(literal) = &first[0]
                && let Ok(name) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
                && name.value() == "CARGO_MANIFEST_DIR"
                && source_rel.starts_with("crates/")
            {
                let crate_rel = source_rel.split('/').take(2).collect::<Vec<_>>().join("/");
                return Some((crate_rel, true));
            }
            None
        }
        StringMacro::IncludeStr => {
            let path = evaluate_include_path_in_base_with(&arguments, parent_dir(source_rel), source_rel, context)?;
            if Path::new(&path).is_absolute() {
                return None;
            }
            let normalized = normalize_components(Path::new(&path))?;
            if normalized.is_empty() {
                return None;
            }
            let root = context.root?;
            let root_canon = fs::canonicalize(root).ok()?;
            let file = fs::canonicalize(root.join(&normalized)).ok()?;
            if !file.starts_with(&root_canon) {
                return None;
            }
            let contents = fs::read_to_string(file).ok()?;
            Some((contents, false))
        }
        StringMacro::IncludeBytes => None,
    }
}
