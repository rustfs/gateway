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

//! Narrow-probe overlays for host-target-gated include shadow delivery.
//!
//! Responsible for: finding `macro_rules!` include definitions, out-of-line `mod` declarations
//! (including `#[path]` / `#[cfg_attr(..., path = "...")]` selection), module-level `include!`
//! fragments, and inline modules whose own or enclosing cfg/cfg_attr gate mentions a target atom
//! (`unix`, `windows`, `target_os`, ...), producing a probe-only source copy where those target
//! gated definitions/declarations/fragments are dead so the builtin include macro is exposed in a
//! conservative non-host target world. NOT responsible for: feature, test, debug, or build-script
//! cfg worlds, dependency shadows, or source parsing beyond tokens. Upstream: tracked source text.
//! Downstream: `cfg.rs` narrow probe overlays.

use std::collections::HashMap;

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_scan::{attribute_start, ident_name, tokens_contain_ident};
use super::include_aliases::INCLUDE_MACROS;
use super::include_syntax::path_attribute_base;
use super::module_scope::module_file_candidates;
use super::path_targets::{item_end, path_attribute_targets};
use super::probe_gates::attribute_mentions_target;
use super::token_util::{macro_rules_name_at, parent_dir, skip_visibility};

#[cfg(test)]
pub(super) fn disable_target_gated_include_shadows(source: &str) -> Result<Option<String>, String> {
    disable_target_gated_include_shadows_with_files("", source, None)
}

pub(super) fn disable_target_gated_include_shadows_with_files(
    source_rel: &str,
    source: &str,
    files: Option<&HashMap<&str, &str>>,
) -> Result<Option<String>, String> {
    let tokens = super::rust_source::tokenize(source)?;
    let mut offsets = Vec::new();
    walk_tokens(&tokens, false, true, parent_dir(source_rel), source_rel, files, &mut offsets);
    if offsets.is_empty() {
        return Ok(None);
    }
    offsets.sort_unstable();
    offsets.dedup();
    let mut transformed = source.to_string();
    for offset in offsets.into_iter().rev() {
        if offset > transformed.len() || !transformed.is_char_boundary(offset) {
            continue;
        }
        transformed.insert_str(offset, "#[cfg(any())]\n");
    }
    Ok(Some(transformed))
}

fn attribute_group_tokens(tokens: &[TokenTree], group_index: usize) -> Vec<TokenTree> {
    match tokens.get(group_index) {
        Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket => group.stream().into_iter().collect(),
        _ => Vec::new(),
    }
}

fn record_include_macro(tokens: &[TokenTree], macro_index: usize, offsets: &mut Vec<usize>) {
    let Some(name) = macro_rules_name_at(tokens, macro_index) else {
        return;
    };
    if !INCLUDE_MACROS.contains(&ident_name(name).as_str()) {
        return;
    }
    offsets.push(tokens[macro_index].span().byte_range().start);
}

fn include_macro_invocation_at(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if ident_name(ident) == "include")
        && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
        && matches!(tokens.get(index + 2), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
}

fn out_of_line_mod_at(tokens: &[TokenTree], index: usize) -> Option<usize> {
    if matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if ident_name(ident) == "mod")
        && matches!(tokens.get(index + 1), Some(TokenTree::Ident(_)))
        && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ';')
    {
        Some(tokens[index].span().byte_range().start)
    } else {
        None
    }
}

fn file_defines_include_macro(files: &HashMap<&str, &str>, relative: &str) -> bool {
    let Some(text) = files.get(relative) else {
        return false;
    };
    if !text.contains("macro_rules") {
        return false;
    }
    let Ok(tokens) = super::rust_source::tokenize(text) else {
        return false;
    };
    tokens_define_include_macro(&tokens, 0)
}

fn tokens_define_include_macro(tokens: &[TokenTree], depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    let mut index = 0usize;
    while index < tokens.len() {
        if let Some(name) = macro_rules_name_at(tokens, index) {
            if INCLUDE_MACROS.contains(&ident_name(name).as_str()) {
                return true;
            }
            index += 4;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
            if tokens_define_include_macro(&inner, depth + 1) {
                return true;
            }
        }
        index += 1;
    }
    false
}

fn module_targets_shadow(
    attributes: &[Vec<TokenTree>],
    module_name: &str,
    module_dir: &str,
    source_rel: &str,
    files: Option<&HashMap<&str, &str>>,
) -> bool {
    let Some(files) = files else {
        return true;
    };
    let attribute_values: Vec<(Vec<TokenTree>, bool)> = attributes.iter().map(|tokens| (tokens.clone(), false)).collect();
    let base = path_attribute_base(source_rel, module_dir);
    let mut candidates = path_attribute_targets(&attribute_values, &base);
    if candidates.is_empty() {
        candidates = module_file_candidates(module_dir, module_name);
    }
    candidates
        .iter()
        .any(|candidate| file_defines_include_macro(files, candidate))
}

fn include_fragment_targets_shadow(
    tokens: &[TokenTree],
    group_index: usize,
    source_rel: &str,
    files: Option<&HashMap<&str, &str>>,
) -> bool {
    let Some(files) = files else {
        return true;
    };
    let Some(TokenTree::Group(group)) = tokens.get(group_index) else {
        return false;
    };
    let stream: proc_macro2::TokenStream = group.stream();
    let Ok(literal) = syn::parse2::<syn::LitStr>(stream) else {
        return false;
    };
    let raw = literal.value();
    let parent = parent_dir(source_rel);
    let joined = if parent.is_empty() { raw } else { format!("{parent}/{raw}") };
    let Some(normalized) = super::paths::normalize_components(std::path::Path::new(&joined)) else {
        return false;
    };
    file_defines_include_macro(files, &normalized)
}

fn walk_tokens(
    tokens: &[TokenTree],
    inherited_target: bool,
    item_level: bool,
    module_dir: &str,
    source_rel: &str,
    files: Option<&HashMap<&str, &str>>,
    offsets: &mut Vec<usize>,
) {
    let mut inherited = inherited_target;
    let mut index = 0usize;
    while index < tokens.len() {
        if let Some((group_index, inner, _)) = attribute_start(tokens, index) {
            if inner {
                let inner_tokens = attribute_group_tokens(tokens, group_index);
                if attribute_mentions_target(&inner_tokens) {
                    inherited = true;
                }
                index = group_index + 1;
                continue;
            }
            let mut attributes = Vec::new();
            let mut current = index;
            while let Some((group_index, inner, _)) = attribute_start(tokens, current) {
                if inner {
                    break;
                }
                attributes.push(attribute_group_tokens(tokens, group_index));
                current = group_index + 1;
            }
            let target_gated = attributes.iter().any(|attribute| attribute_mentions_target(attribute));
            let gated = inherited || target_gated;
            let item_start = skip_visibility(tokens, current);
            if macro_rules_name_at(tokens, item_start).is_some() {
                if gated {
                    record_include_macro(tokens, item_start, offsets);
                }
                index = item_start + 4;
                continue;
            }
            let test_gated = attributes.iter().any(|attribute| tokens_contain_ident(attribute, "test"));
            if gated {
                if item_level && !test_gated {
                    if out_of_line_mod_at(tokens, item_start).is_some()
                        && let Some(TokenTree::Ident(name)) = tokens.get(item_start + 1)
                        && module_targets_shadow(&attributes, &ident_name(name), module_dir, source_rel, files)
                    {
                        offsets.push(tokens[current.min(tokens.len().saturating_sub(1))].span().byte_range().start);
                        index = item_start + 3;
                        continue;
                    }
                    if include_macro_invocation_at(tokens, item_start)
                        && include_fragment_targets_shadow(tokens, item_start + 2, source_rel, files)
                    {
                        offsets.push(tokens[item_start].span().byte_range().start);
                        index = item_start + 3;
                        if matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ';') {
                            index += 1;
                        }
                        continue;
                    }
                }
                if let Some(TokenTree::Group(group)) = tokens.get(item_start)
                    && group.delimiter() == Delimiter::Brace
                {
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    walk_tokens(&body, true, item_level, module_dir, source_rel, files, offsets);
                    index = item_start + 1;
                    continue;
                }
                if matches!(tokens.get(item_start), Some(TokenTree::Ident(ident)) if ident_name(ident) == "mod")
                    && let Some(TokenTree::Ident(name)) = tokens.get(item_start + 1)
                    && let Some(TokenTree::Group(group)) = tokens.get(item_start + 2)
                    && group.delimiter() == Delimiter::Brace
                {
                    let body: Vec<TokenTree> = group.stream().into_iter().collect();
                    let inline_name = ident_name(name);
                    let child_dir = if module_dir.is_empty() {
                        inline_name
                    } else {
                        format!("{module_dir}/{inline_name}")
                    };
                    walk_tokens(&body, true, true, &child_dir, source_rel, files, offsets);
                    index = item_start + 3;
                    continue;
                }
                let end = item_end(tokens, current).max(current);
                if end > current {
                    walk_tokens(&tokens[current..end], true, false, module_dir, source_rel, files, offsets);
                    index = end;
                } else {
                    index = current;
                }
                continue;
            }
            index = current;
            continue;
        }
        if macro_rules_name_at(tokens, index).is_some() {
            if inherited {
                record_include_macro(tokens, index, offsets);
            }
            index += 4;
            continue;
        }
        if item_level {
            let item_start = skip_visibility(tokens, index);
            if item_start != index {
                index = item_start;
                continue;
            }
            if inherited {
                if out_of_line_mod_at(tokens, index).is_some()
                    && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
                    && module_targets_shadow(&[], &ident_name(name), module_dir, source_rel, files)
                {
                    offsets.push(tokens[index].span().byte_range().start);
                    index += 3;
                    continue;
                }
                if include_macro_invocation_at(tokens, index)
                    && include_fragment_targets_shadow(tokens, index + 2, source_rel, files)
                {
                    offsets.push(tokens[index].span().byte_range().start);
                    index += 3;
                    if matches!(tokens.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ';') {
                        index += 1;
                    }
                    continue;
                }
            }
            if matches!(tokens.get(index), Some(TokenTree::Ident(ident)) if ident_name(ident) == "mod")
                && let Some(TokenTree::Ident(name)) = tokens.get(index + 1)
                && let Some(TokenTree::Group(group)) = tokens.get(index + 2)
                && group.delimiter() == Delimiter::Brace
            {
                let body: Vec<TokenTree> = group.stream().into_iter().collect();
                let inline_name = ident_name(name);
                let child_dir = if module_dir.is_empty() {
                    inline_name
                } else {
                    format!("{module_dir}/{inline_name}")
                };
                walk_tokens(&body, inherited, true, &child_dir, source_rel, files, offsets);
                index += 3;
                continue;
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let contents: Vec<TokenTree> = group.stream().into_iter().collect();
            walk_tokens(&contents, inherited, false, module_dir, source_rel, files, offsets);
        }
        index += 1;
    }
}
