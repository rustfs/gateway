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

//! Attribute-payload include scanning for the DTO path guard.
//!
//! Responsible for: recursively walking `cfg_attr` payloads and scanning only `doc` attribute
//! payloads for include macros under their effective emission gate. NOT responsible for: scanning
//! source items, cfg expression parsing, or alias resolution. Upstream: item attribute token
//! streams. Downstream: `build_includes.rs`.

use std::collections::HashMap;
use std::rc::Rc;

use proc_macro2::{Delimiter, TokenTree};

use super::build_includes::{FileIncludes, collect_include_tokens};
use super::cfg_polarity::{GateState, combine_gate_states};
use super::cfg_scan::{ident_is, split_commas};
use super::include_aliases::cfg_gate;
use super::macro_expand::MacroDef;
use super::module_scope::{ModuleEdge, ScanEnv};

#[allow(clippy::too_many_arguments)] // Recursive attribute walk threads scan state explicitly.
pub(super) fn collect_attribute_includes(
    tokens: &[TokenTree],
    item_gate: GateState,
    inherited_emission: GateState,
    aliases: &HashMap<String, String>,
    module_aliases: &HashMap<String, String>,
    module_dir: &str,
    module_path: &str,
    macro_defs: &Rc<HashMap<String, MacroDef>>,
    expansion_depth: usize,
    env: &ScanEnv<'_>,
    edges: &mut Vec<ModuleEdge>,
    source_rel: &str,
    targets: &mut FileIncludes,
) {
    if matches!(tokens.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg_attr"))
        && let Some(TokenTree::Group(group)) = tokens.get(1)
        && group.delimiter() == Delimiter::Parenthesis
    {
        let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
        let parts = split_commas(&arguments);
        let Some(predicate) = parts.first() else {
            return;
        };
        let predicate_state = cfg_gate(predicate, env.mode);
        let emission = combine_gate_states(inherited_emission, predicate_state);
        for attribute in parts.iter().skip(1) {
            if attribute.is_empty() {
                continue;
            }
            collect_attribute_includes(
                attribute,
                item_gate,
                emission,
                aliases,
                module_aliases,
                module_dir,
                module_path,
                macro_defs,
                expansion_depth,
                env,
                edges,
                source_rel,
                targets,
            );
        }
        return;
    }
    if !matches!(tokens.first(), Some(TokenTree::Ident(ident)) if ident_is(ident, "doc")) {
        return;
    }
    let effective = combine_gate_states(item_gate, inherited_emission);
    let blocked = match env.mode {
        super::include_aliases::GateMode::ProbePolarityDebug { .. } => effective == GateState::Dead,
        _ => matches!(effective, GateState::Dead | GateState::Unknown),
    };
    if blocked {
        return;
    }
    collect_include_tokens(
        tokens,
        source_rel,
        module_dir,
        module_path,
        effective,
        aliases,
        Some(module_aliases),
        macro_defs,
        expansion_depth,
        env,
        edges,
        targets,
        None,
    );
}
