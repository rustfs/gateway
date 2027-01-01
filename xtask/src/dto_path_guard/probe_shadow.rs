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

//! Narrow-probe overlays for host-target-gated include shadow macros.
//!
//! Responsible for: finding `macro_rules!` definitions of include macros whose own or enclosing
//! cfg/cfg_attr gate mentions a host target atom (`unix`, `windows`, `target_os`, ...) and
//! producing a probe-only source copy where those definitions are dead, so the builtin include
//! macro is exposed in a conservative non-host target world. NOT responsible for: feature,
//! test, debug, or build-script cfg worlds, dependency shadows, or source parsing beyond tokens.
//! Upstream: tracked source text. Downstream: `cfg.rs` narrow probe overlays.

use proc_macro2::{Delimiter, TokenTree};

use super::cfg_scan::{attribute_start, ident_name};
use super::include_aliases::INCLUDE_MACROS;
use super::path_targets::item_end;
use super::probe_gates::attribute_mentions_target;
use super::token_util::{macro_rules_name_at, skip_visibility};

pub(super) fn disable_target_gated_include_shadows(source: &str) -> Result<Option<String>, String> {
    let tokens = super::rust_source::tokenize(source)?;
    let mut offsets = Vec::new();
    walk_tokens(&tokens, false, &mut offsets);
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
    let start = tokens[macro_index].span().byte_range().start;
    offsets.push(start);
}

fn walk_tokens(tokens: &[TokenTree], inherited_target: bool, offsets: &mut Vec<usize>) {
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
            let item_start = skip_visibility(tokens, current);
            if macro_rules_name_at(tokens, item_start).is_some() {
                if inherited || target_gated {
                    record_include_macro(tokens, item_start, offsets);
                }
                index = item_start + 4;
                continue;
            }
            if inherited || target_gated {
                let end = item_end(tokens, current).max(current);
                if end > current {
                    walk_tokens(&tokens[current..end], true, offsets);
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
        if let TokenTree::Group(group) = &tokens[index] {
            let contents: Vec<TokenTree> = group.stream().into_iter().collect();
            walk_tokens(&contents, inherited, offsets);
        }
        index += 1;
    }
}
