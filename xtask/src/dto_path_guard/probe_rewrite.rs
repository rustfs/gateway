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

//! Cfg- and scope-aware source rewriting for the DTO path guard's rustc probes.
//!
//! Responsible for: removing unresolved dependency `extern crate` items and rewriting unresolved
//! dependency `use` items so builtin include macros expand; injecting dependency macro shadows only
//! under definitely-active cfg gates and in their enclosing scope; rewriting re-exported builtin
//! include macros to `::std::include*`; and failing closed when a dependency macro is invoked inside
//! an `include!` argument. NOT responsible for: rustc invocation, dep-info parsing, dependency
//! export collection, or cfg overlay planning. Upstream: probe source tokens and dependency macro
//! facts. Downstream: `probe.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};

use proc_macro2::{Delimiter, Group, Ident, TokenStream, TokenTree};

use super::cfg_scan::attribute_start;
use super::include_aliases::INCLUDE_MACROS;
use super::probe_deps::DependencyFacts;
use super::probe_gates::{CfgWorld, item_attributes};
use super::probe_rewrite_scope::{
    MacroPath, ScopeBindings, UseItem, collect_scope_bindings, detect_use_item, extern_crate_at, extern_crate_is_builtin,
    find_dep_macro_call, macro_path_at, normalize_ident, parse_clause, resolve_dep_root,
};
use super::token_util::{macro_rules_body_at, preceding_attributes, token_ident_name, token_is_punct};

pub(super) struct RewriteWorld<'a> {
    pub(super) features: &'a [String],
    pub(super) extra_cfgs: &'a [String],
    pub(super) test_cfg: bool,
    pub(super) debug_assertions: bool,
}

#[derive(Default)]
pub(super) struct RewriteDeps {
    pub(super) facts: HashMap<String, DependencyFacts>,
}

impl RewriteDeps {
    pub(super) fn facts(&self, root: &str) -> DependencyFacts {
        self.facts.get(&normalize_ident(root)).cloned().unwrap_or_default()
    }

    pub(super) fn has(&self, root: &str) -> bool {
        self.facts.contains_key(&normalize_ident(root))
    }
}

#[derive(Debug)]
pub(super) struct RewriteOutput {
    pub(super) source: Option<String>,
    pub(super) prelude: String,
}

fn include_macro_kind(name: &str) -> Option<&'static str> {
    match name {
        "include" => Some("include"),
        "include_str" => Some("include_str"),
        "include_bytes" => Some("include_bytes"),
        _ => None,
    }
}

fn dependency_export_key(segments: &[String]) -> String {
    if segments.len() <= 2 {
        segments.last().cloned().unwrap_or_default()
    } else {
        segments[1..].join("::")
    }
}

#[derive(Clone)]
struct ShadowMacro {
    name: String,
    kind: String,
}

fn shadow_macro_text(shadow: &ShadowMacro) -> String {
    match shadow.kind.as_str() {
        "include_str" => format!("#[allow(unused_macros)]\nmacro_rules! {} {{ ($($t:tt)*) => {{ \"\" }}; }}\n", shadow.name),
        "include_bytes" => format!(
            "#[allow(unused_macros)]\nmacro_rules! {} {{ ($($t:tt)*) => {{ b\"\" }}; }}\n",
            shadow.name
        ),
        _ => format!("#[allow(unused_macros)]\nmacro_rules! {} {{ ($($t:tt)*) => {{}}; }}\n", shadow.name),
    }
}

fn parse_tokens(text: &str, context: &str) -> Result<Vec<TokenTree>, String> {
    super::rust_source::tokenize(text).map_err(|error| format!("{context}: cannot rebuild probe source tokens: {error}"))
}

fn strip_output_attributes(output: &mut Vec<TokenTree>) {
    while let Some(last) = output.last() {
        match last {
            TokenTree::Group(group) if group.delimiter() == Delimiter::Bracket => {
                if output.len() >= 2 && matches!(&output[output.len() - 2], TokenTree::Punct(punct) if punct.as_char() == '#') {
                    output.truncate(output.len() - 2);
                    continue;
                }
                break;
            }
            TokenTree::Ident(ident) if ident == "pub" => {
                output.pop();
                if matches!(output.last(), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis) {
                    output.pop();
                }
                continue;
            }
            _ => break,
        }
    }
}

fn collect_local_mods(tokens: &[TokenTree], mods: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if macro_rules_body_at(tokens, index).is_some() {
            index += 4;
            continue;
        }
        if token_ident_name(tokens.get(index)).as_deref() == Some("mod")
            && let Some(name) = token_ident_name(tokens.get(index + 1))
        {
            mods.insert(name);
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_local_mods(&group.stream().into_iter().collect::<Vec<_>>(), mods);
        }
        index += 1;
    }
}

fn collect_all_idents(tokens: &[TokenTree], idents: &mut HashSet<String>) {
    for token in tokens {
        match token {
            TokenTree::Ident(ident) => {
                idents.insert(ident.to_string());
            }
            TokenTree::Group(group) => {
                collect_all_idents(&group.stream().into_iter().collect::<Vec<_>>(), idents);
            }
            _ => {}
        }
    }
}

enum UseAction {
    Leave,
    Drop,
    Shadow { binding: String, kind: String },
    Builtin { kind: String, binding: String },
}

struct UsePlan {
    changed: bool,
    tokens: Vec<TokenTree>,
    shadows: Vec<ShadowMacro>,
}

struct Rewriter<'a> {
    source_rel: &'a str,
    world: &'a CfgWorld<'a>,
    deps: &'a RewriteDeps,
    local_mods: &'a HashSet<String>,
    all_idents: &'a HashSet<String>,
    root_shadows: BTreeMap<String, String>,
    changed: bool,
}

pub(super) fn rewrite_source(
    source_rel: &str,
    source: &str,
    world: &RewriteWorld<'_>,
    deps: &RewriteDeps,
) -> Result<RewriteOutput, String> {
    if !source.contains("use")
        && !source.contains("extern")
        && !source.contains("include")
        && !source.contains("::")
        && !source.contains('!')
    {
        return Ok(RewriteOutput {
            source: None,
            prelude: String::new(),
        });
    }
    let tokens =
        super::rust_source::tokenize(source).map_err(|error| format!("{source_rel}: cannot tokenize Rust source: {error}"))?;
    let cfg_world = CfgWorld::for_probe(world.features, world.extra_cfgs, world.test_cfg, world.debug_assertions);
    let mut local_mods = HashSet::new();
    collect_local_mods(&tokens, &mut local_mods);
    let mut all_idents = HashSet::new();
    collect_all_idents(&tokens, &mut all_idents);
    let mut rewriter = Rewriter {
        source_rel,
        world: &cfg_world,
        deps,
        local_mods: &local_mods,
        all_idents: &all_idents,
        root_shadows: BTreeMap::new(),
        changed: false,
    };
    let inherited_aliases = HashMap::new();
    let inherited_macro_use = Vec::new();
    let (output, local_shadows) = rewriter.rewrite_tokens(&tokens, &inherited_aliases, &inherited_macro_use, true)?;
    for shadow in local_shadows {
        rewriter.add_root_shadow(&shadow.name, &shadow.kind);
    }
    let prelude = rewriter
        .root_shadows
        .iter()
        .map(|(name, kind)| {
            shadow_macro_text(&ShadowMacro {
                name: name.clone(),
                kind: kind.clone(),
            })
        })
        .collect::<String>();

    let source = if rewriter.changed {
        let stream = TokenStream::from_iter(output);
        Some(stream.to_string())
    } else {
        None
    };
    Ok(RewriteOutput { source, prelude })
}

impl<'a> Rewriter<'a> {
    pub(super) fn facts(&self, root: &str) -> DependencyFacts {
        self.deps.facts(root)
    }

    fn add_root_shadow(&mut self, name: &str, kind: &str) {
        self.root_shadows.entry(name.to_string()).or_insert_with(|| kind.to_string());
    }

    fn unique_shadow_name(&mut self, name: &str) -> String {
        let base = format!("__dto_guard_extern_{name}");
        let mut candidate = base.clone();
        let mut suffix = 0usize;
        while self.all_idents.contains(&candidate) || self.root_shadows.contains_key(&candidate) {
            suffix += 1;
            candidate = format!("{base}_{suffix}");
        }
        candidate
    }

    fn classify_use_entry(&self, path: &[String], binding: &str, scope: &ScopeBindings) -> UseAction {
        let Some(root) = path.first() else {
            return UseAction::Leave;
        };
        if matches!(root.as_str(), "std" | "core" | "alloc" | "crate" | "self" | "super") || self.local_mods.contains(root) {
            return UseAction::Leave;
        }
        if path.len() == 1 && !scope.aliases.contains_key(root) && !self.deps.has(&normalize_ident(root)) {
            return UseAction::Leave;
        }
        let Some(dep_root) = resolve_dep_root(root, scope, self.deps, self.local_mods) else {
            return UseAction::Leave;
        };
        if path.len() == 1 {
            return if INCLUDE_MACROS.contains(&binding) {
                UseAction::Builtin {
                    kind: binding.to_string(),
                    binding: binding.to_string(),
                }
            } else {
                UseAction::Drop
            };
        }
        let facts = self.facts(&dep_root);
        let path_name = path.last().cloned().unwrap_or_default();
        let export_key = dependency_export_key(path);
        let binding_inc = INCLUDE_MACROS.contains(&binding);
        let path_inc = INCLUDE_MACROS.contains(&path_name.as_str());
        let builtin_reexport = facts.builtin_reexports.get(&export_key).cloned();
        let shadow_name =
            facts.shadow_macros.contains(&path_name) && (path.len() == 2 || facts.exported_names.contains(&export_key));
        let exported_shadow =
            shadow_name || (facts.exported_names.contains(&export_key) && binding_inc && !path_inc && builtin_reexport.is_none());
        if exported_shadow {
            let kind = if let Some(kind) = include_macro_kind(&path_name) {
                kind.to_string()
            } else if binding_inc {
                binding.to_string()
            } else {
                "include".to_string()
            };
            return UseAction::Shadow {
                binding: binding.to_string(),
                kind,
            };
        }
        let builtin_kind = builtin_reexport.or_else(|| {
            if let Some(kind) = include_macro_kind(&path_name) {
                Some(kind.to_string())
            } else if binding_inc {
                Some(binding.to_string())
            } else {
                None
            }
        });
        if let Some(kind) = builtin_kind {
            return UseAction::Builtin {
                kind,
                binding: binding.to_string(),
            };
        }
        if facts.exported_names.contains(&export_key) {
            return UseAction::Drop;
        }
        UseAction::Leave
    }

    fn render_use(&self, vis_prefix: &str, path: &[String], binding: &str) -> String {
        let tail = if path.len() == 1 { path[0].clone() } else { path.join("::") };
        let last = path.last().map(String::as_str).unwrap_or("");
        let rendered = if binding == last && last != "self" {
            tail
        } else {
            format!("{tail} as {binding}")
        };
        format!("{vis_prefix}use {rendered};")
    }

    fn plan_use(
        &self,
        item: &UseItem,
        vis_prefix: &str,
        scope: &ScopeBindings,
        gate_active: bool,
        is_root: bool,
    ) -> Result<UsePlan, String> {
        let (entries, globs) = parse_clause(&item.clause);
        let mut changed = false;
        let mut statements = Vec::new();
        let mut shadows = Vec::new();
        for (path, binding) in entries {
            match self.classify_use_entry(&path, &binding, scope) {
                UseAction::Leave => statements.push(self.render_use(vis_prefix, &path, &binding)),
                UseAction::Drop => changed = true,
                UseAction::Shadow { binding, kind } => {
                    changed = true;
                    if gate_active {
                        shadows.push(ShadowMacro {
                            name: binding.clone(),
                            kind,
                        });
                        if !is_root && !vis_prefix.trim().is_empty() {
                            statements.push(format!("pub(crate) use {binding};"));
                        }
                    }
                }
                UseAction::Builtin { kind, binding } => {
                    changed = true;
                    let tail = if binding == kind {
                        kind
                    } else {
                        format!("{kind} as {binding}")
                    };
                    statements.push(format!("{vis_prefix}use ::std::{tail};"));
                }
            }
        }
        for glob in globs {
            let Some(root) = glob.first() else {
                continue;
            };
            if matches!(root.as_str(), "std" | "core" | "alloc" | "crate" | "self" | "super") || self.local_mods.contains(root) {
                statements.push(format!("{vis_prefix}use {}::*;", glob.join("::")));
                continue;
            }
            let Some(dep_root) = resolve_dep_root(root, scope, self.deps, self.local_mods) else {
                statements.push(format!("{vis_prefix}use {}::*;", glob.join("::")));
                continue;
            };
            changed = true;
            let facts = self.facts(&dep_root);
            if glob.len() == 1 {
                for (name, kind) in &facts.builtin_reexports {
                    if name.contains("::") {
                        continue;
                    }
                    let tail = if name == kind {
                        kind.clone()
                    } else {
                        format!("{kind} as {name}")
                    };
                    statements.push(format!("{vis_prefix}use ::std::{tail};"));
                }
            }
        }
        let tokens = if changed {
            let text = statements.join("\n");
            parse_tokens(&text, self.source_rel)?
        } else {
            Vec::new()
        };
        Ok(UsePlan {
            changed,
            tokens,
            shadows,
        })
    }

    fn check_include_args(&self, group: &TokenTree, scope: &ScopeBindings) -> Result<(), String> {
        let TokenTree::Group(group) = group else {
            return Ok(());
        };
        let tokens: Vec<TokenTree> = group.stream().into_iter().collect();
        if let Some(found) = find_dep_macro_call(&tokens, scope, self.deps, self.local_mods, 0) {
            return Err(format!(
                "{}: rustc probe cannot resolve dependency macro `{found}` inside an include! argument; use a literal or crate-local include path",
                self.source_rel
            ));
        }
        Ok(())
    }

    fn handle_macro_path(
        &mut self,
        tokens: &[TokenTree],
        path: &MacroPath,
        scope: &ScopeBindings,
        out: &mut Vec<TokenTree>,
    ) -> Result<Option<usize>, String> {
        let root = path.segments[0].clone();
        let last = path.segments.last().cloned().unwrap_or_default();
        if path.segments.len() >= 2 && matches!(root.as_str(), "std" | "core") && !scope.aliases.contains_key(&root) {
            if INCLUDE_MACROS.contains(&last.as_str()) {
                self.check_include_args(&tokens[path.group], scope)?;
                out.extend(tokens[path.start..=path.group].iter().cloned());
                return Ok(Some(path.group + 1));
            }
            return Ok(None);
        }
        let dep_root = if let Some(target) = scope.aliases.get(&root) {
            Some(target.clone())
        } else if path.segments.len() >= 2 {
            resolve_dep_root(&root, scope, self.deps, self.local_mods)
        } else {
            None
        };
        let Some(dep_root) = dep_root else {
            if path.segments.len() == 1
                && (INCLUDE_MACROS.contains(&root.as_str()) || scope.include_names.contains(&root))
                && !scope.local_macros.contains(&root)
            {
                self.check_include_args(&tokens[path.group], scope)?;
                out.extend(tokens[path.start..=path.group].iter().cloned());
                return Ok(Some(path.group + 1));
            }
            return Ok(None);
        };
        if path.segments.len() < 2 {
            return Ok(None);
        }
        let facts = self.facts(&dep_root);
        let export_key = dependency_export_key(&path.segments);
        let shadow_export =
            facts.shadow_macros.contains(&last) && (path.segments.len() == 2 || facts.exported_names.contains(&export_key));
        if shadow_export {
            let unique = self.unique_shadow_name(&last);
            let kind = include_macro_kind(&last).unwrap_or("include").to_string();
            self.add_root_shadow(&unique, &kind);
            self.changed = true;
            let span = tokens[path.start].span();
            out.push(TokenTree::Ident(Ident::new(&unique, span)));
            out.extend(tokens[path.bang..=path.group].iter().cloned());
            return Ok(Some(path.group + 1));
        }
        let kind = facts
            .builtin_reexports
            .get(&export_key)
            .cloned()
            .or_else(|| include_macro_kind(&last).map(str::to_string));
        if let Some(kind) = kind {
            self.check_include_args(&tokens[path.group], scope)?;
            self.changed = true;
            let span = tokens[path.start].span();
            push_std_path(out, &kind, span);
            out.extend(tokens[path.bang..=path.group].iter().cloned());
            return Ok(Some(path.group + 1));
        }
        Ok(None)
    }

    fn rewrite_tokens(
        &mut self,
        tokens: &[TokenTree],
        parent_aliases: &HashMap<String, String>,
        parent_macro_use: &[String],
        is_root: bool,
    ) -> Result<(Vec<TokenTree>, Vec<ShadowMacro>), String> {
        let scope = collect_scope_bindings(tokens, parent_aliases, parent_macro_use, self.deps, self.local_mods);
        let mut out = Vec::new();
        let mut local_shadows = Vec::new();
        let mut index = 0usize;
        while index < tokens.len() {
            if let Some((group_index, inner, _)) = attribute_start(tokens, index) {
                out.push(tokens[index].clone());
                if inner {
                    out.push(tokens[index + 1].clone());
                }
                out.push(tokens[group_index].clone());
                index = group_index + 1;
                continue;
            }
            if macro_rules_body_at(tokens, index).is_some() {
                out.extend(tokens[index..index + 4].iter().cloned());
                index += 4;
                continue;
            }
            if let Some(item) = detect_use_item(tokens, index) {
                let attributes: Vec<Vec<TokenTree>> = preceding_attributes(tokens, item.vis_start, false)
                    .into_iter()
                    .map(|group| group.stream().into_iter().collect())
                    .collect();
                let gate = item_attributes(&attributes, self.world);
                let vis_prefix = if item.vis_start < item.use_index {
                    let vis: TokenStream = tokens[item.vis_start..item.use_index].iter().cloned().collect();
                    format!("{} ", vis)
                } else {
                    String::new()
                };
                let plan = self.plan_use(&item, &vis_prefix, &scope, gate.active, is_root)?;
                if plan.changed {
                    strip_output_attributes(&mut out);
                    self.changed = true;
                    out.extend(plan.tokens);
                    local_shadows.extend(plan.shadows);
                } else {
                    out.extend(tokens[item.vis_start..item.next_index].iter().cloned());
                }
                index = item.next_index;
                continue;
            }
            if extern_crate_at(tokens, index) && !extern_crate_is_builtin(tokens, index) {
                strip_output_attributes(&mut out);
                self.changed = true;
                let attributes: Vec<Vec<TokenTree>> = preceding_attributes(tokens, index, false)
                    .into_iter()
                    .map(|group| group.stream().into_iter().collect())
                    .collect();
                let gate = item_attributes(&attributes, self.world);
                if gate.active
                    && gate.macro_use
                    && let Some(root) = token_ident_name(tokens.get(index + 2))
                {
                    let facts = self.facts(&normalize_ident(&root));
                    for name in facts.shadow_macros {
                        let kind = include_macro_kind(&name).unwrap_or("include").to_string();
                        self.add_root_shadow(&name, &kind);
                    }
                }
                while index < tokens.len() && !token_is_punct(tokens.get(index), ';') {
                    index += 1;
                }
                index += 1;
                continue;
            }
            if let Some(path) = macro_path_at(tokens, index)
                && let Some(next) = self.handle_macro_path(tokens, &path, &scope, &mut out)?
            {
                index = next;
                continue;
            }
            match &tokens[index] {
                TokenTree::Group(group) => {
                    let contents: Vec<TokenTree> = group.stream().into_iter().collect();
                    let (mut child_out, child_shadows) =
                        self.rewrite_tokens(&contents, &scope.aliases, &scope.macro_use_roots, false)?;
                    if !child_shadows.is_empty() {
                        prepend_shadow_macros(&mut child_out, &child_shadows)?;
                        self.changed = true;
                    }
                    out.push(TokenTree::Group(Group::new(group.delimiter(), TokenStream::from_iter(child_out))));
                }
                token => out.push(token.clone()),
            }
            index += 1;
        }
        Ok((out, local_shadows))
    }
}

fn prepend_shadow_macros(tokens: &mut Vec<TokenTree>, shadows: &[ShadowMacro]) -> Result<(), String> {
    let mut insert_at = 0usize;
    while insert_at + 2 < tokens.len()
        && token_is_punct(tokens.get(insert_at), '#')
        && token_is_punct(tokens.get(insert_at + 1), '!')
        && matches!(tokens.get(insert_at + 2), Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket)
    {
        insert_at += 3;
    }
    let mut prefix = Vec::new();
    for shadow in shadows {
        prefix.extend(parse_tokens(&shadow_macro_text(shadow), "probe shadow")?);
    }
    if insert_at == 0 {
        let mut combined = prefix;
        combined.append(tokens);
        *tokens = combined;
    } else {
        let tail = tokens.split_off(insert_at);
        tokens.extend(prefix);
        tokens.extend(tail);
    }
    Ok(())
}

fn push_std_path(out: &mut Vec<TokenTree>, kind: &str, span: proc_macro2::Span) {
    let colon_joint = proc_macro2::Punct::new(':', proc_macro2::Spacing::Joint);
    let colon_alone = proc_macro2::Punct::new(':', proc_macro2::Spacing::Alone);
    let mut joint = colon_joint;
    joint.set_span(span);
    let mut alone = colon_alone;
    alone.set_span(span);
    let mut colon_joint2 = proc_macro2::Punct::new(':', proc_macro2::Spacing::Joint);
    colon_joint2.set_span(span);
    let mut colon_alone2 = proc_macro2::Punct::new(':', proc_macro2::Spacing::Alone);
    colon_alone2.set_span(span);
    out.push(TokenTree::Punct(joint));
    out.push(TokenTree::Punct(alone));
    out.push(TokenTree::Ident(Ident::new("std", span)));
    out.push(TokenTree::Punct(colon_joint2));
    out.push(TokenTree::Punct(colon_alone2));
    out.push(TokenTree::Ident(Ident::new(kind, span)));
}
