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

//! Include and path-attribute target scanners for DTO boundary audits.
//!
//! Responsible for: evaluating include!/include_str!/include_bytes! targets behind cfg gates,
//! mapping include targets to owning crates (propagating generated-file ownership through the
//! include graph), and walking probe include/path targets for static and real-build audits.
//! NOT responsible for: Cargo dep-info auditing, path classification, or rustc probes. Upstream:
//! tracked source files and rustc dep-info dependency lists. Downstream: `build_depinfo.rs` and
//! `dto_path_guard.rs`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::cfg_polarity::{GateState, combine_gate_states, gate_state};
use super::cfg_scan::{
    attribute_start, collect_include_aliases, ident_is, ident_name, is_preceded_by_double_colon, parse_cfg_expr,
};
use super::path_targets::{
    canonical_or_lexical, collect_path_attribute_targets_with_bases, compute_include_bases, evaluate_include_path, item_end,
    split_commas,
};
use super::paths::{crate_dir_for, normalize_dependency_path};

#[derive(Clone, Copy, Default)]
struct OwnerFlags {
    normal: bool,
    test_source: bool,
    test_gate: bool,
}

impl OwnerFlags {
    fn merge(&mut self, other: OwnerFlags) -> bool {
        let (normal, test_source, test_gate) = (self.normal, self.test_source, self.test_gate);
        self.normal |= other.normal;
        self.test_source |= other.test_source;
        self.test_gate |= other.test_gate;
        (normal, test_source, test_gate) != (self.normal, self.test_source, self.test_gate)
    }

    fn from_edge(test_only: bool, test_source: bool) -> Self {
        Self {
            normal: !test_only,
            test_source,
            test_gate: test_only && !test_source,
        }
    }

    fn combine_edge(self, edge: OwnerFlags) -> Self {
        let normal = self.normal && edge.normal;
        let test_source = self.test_source || edge.test_source;
        let test_gate = !normal && !test_source && (self.test_gate || edge.test_gate);
        Self {
            normal,
            test_source,
            test_gate,
        }
    }
}

#[derive(Default)]
pub(super) struct IncludeOwners {
    crates: HashMap<String, OwnerFlags>,
}

impl IncludeOwners {
    fn allows(&self, crate_rel: &str, test_unit: bool) -> bool {
        self.crates.get(crate_rel).is_some_and(|flags| flags.normal || test_unit)
    }

    fn allows_data(&self, crate_rel: &str, test_unit: bool, rust_source: bool) -> bool {
        self.crates.get(crate_rel).is_some_and(|flags| {
            if rust_source {
                test_unit && flags.test_source
            } else if test_unit {
                flags.normal || flags.test_source || flags.test_gate
            } else {
                flags.normal
            }
        })
    }

    fn merge(&mut self, crate_rel: &str, flags: OwnerFlags) {
        self.crates.entry(crate_rel.to_string()).or_default().merge(flags);
    }
}

#[derive(Default)]
pub(super) struct IncludeTargets {
    pub(super) data: HashMap<String, IncludeOwners>,
    pub(super) code: HashMap<String, IncludeOwners>,
    pub(super) blocked_code_targets: HashSet<String>,
}

pub(super) fn is_include_target(
    targets: &HashMap<String, IncludeOwners>,
    lexical: &str,
    actual_rel: &str,
    crate_rel: &str,
    test_unit: bool,
) -> bool {
    [lexical, actual_rel]
        .iter()
        .any(|target| targets.get(*target).is_some_and(|owners| owners.allows(crate_rel, test_unit)))
}

#[derive(Clone, Copy)]
struct IncludeEdge {
    test_only: bool,
    test_source: bool,
}

impl IncludeEdge {
    fn flags(self) -> OwnerFlags {
        OwnerFlags::from_edge(self.test_only, self.test_source)
    }
}

#[derive(Default)]
struct FileIncludes {
    code: Vec<(String, IncludeEdge)>,
    data: Vec<(String, IncludeEdge)>,
}

pub(super) fn is_include_data_candidate(targets: &HashMap<String, IncludeOwners>, lexical: &str, actual_rel: &str) -> bool {
    [lexical, actual_rel].iter().any(|target| targets.contains_key(*target))
}

pub(super) fn is_include_data_target(
    targets: &HashMap<String, IncludeOwners>,
    lexical: &str,
    actual_rel: &str,
    crate_rel: &str,
    test_unit: bool,
    rust_source: bool,
) -> bool {
    [lexical, actual_rel].iter().any(|target| {
        targets
            .get(*target)
            .is_some_and(|owners| owners.allows_data(crate_rel, test_unit, rust_source))
    })
}

pub(super) fn collect_include_targets<'a>(
    root: &Path,
    sources: impl Iterator<Item = &'a String>,
) -> Result<IncludeTargets, String> {
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut files = Vec::new();
    for relative in sources {
        if !relative.ends_with(".rs") {
            continue;
        }
        if let Ok(source) = fs::read_to_string(root.join(relative)) {
            files.push((relative.clone(), source));
        }
    }
    let bases = compute_include_bases(root, &root_canon, &files);
    let mut blocked_code_targets = HashSet::new();
    for (relative, source) in &files {
        let file_bases = bases.get(relative).cloned().unwrap_or_default();
        for target in collect_path_attribute_targets_with_bases(source, relative, &file_bases) {
            blocked_code_targets.insert(target);
        }
    }
    let mut per_file: HashMap<String, FileIncludes> = HashMap::new();
    for (relative, source) in &files {
        let test_source = source_is_test_only(relative);
        per_file.insert(relative.clone(), collect_file_includes(source, relative, test_source, test_source));
    }
    let mut targets = IncludeTargets {
        blocked_code_targets,
        ..Default::default()
    };
    let mut generated_owners: HashMap<String, HashMap<String, OwnerFlags>> = HashMap::new();
    let mut queue: Vec<String> = Vec::new();
    for (relative, includes) in &per_file {
        if relative.starts_with("generated/") {
            continue;
        }
        let Some(owner) = crate_dir_for(relative) else {
            continue;
        };
        for (target, edge) in &includes.code {
            let flags = edge.flags();
            record_owner(&mut targets.code, root, &root_canon, target, &owner, flags);
            let canonical = canonical_or_lexical(root, &root_canon, target);
            if per_file.contains_key(&canonical) && canonical.starts_with("generated/") {
                merge_generated_owner(&mut generated_owners, &mut queue, &canonical, &owner, flags);
            }
        }
        for (target, edge) in &includes.data {
            if target.ends_with(".rs") && !edge.test_only {
                continue;
            }
            record_owner(&mut targets.data, root, &root_canon, target, &owner, edge.flags());
        }
    }
    let mut cursor = 0usize;
    while cursor < queue.len() {
        let generated = queue[cursor].clone();
        cursor += 1;
        let Some(owners) = generated_owners.get(&generated).cloned() else {
            continue;
        };
        let Some(includes) = per_file.get(&generated) else {
            continue;
        };
        for (owner, owner_flags) in owners {
            for (target, edge) in &includes.code {
                let flags = owner_flags.combine_edge(edge.flags());
                record_owner(&mut targets.code, root, &root_canon, target, &owner, flags);
                let canonical = canonical_or_lexical(root, &root_canon, target);
                if per_file.contains_key(&canonical) && canonical.starts_with("generated/") {
                    merge_generated_owner(&mut generated_owners, &mut queue, &canonical, &owner, flags);
                }
            }
            for (target, edge) in &includes.data {
                let flags = owner_flags.combine_edge(edge.flags());
                if target.ends_with(".rs") && flags.normal {
                    continue;
                }
                record_owner(&mut targets.data, root, &root_canon, target, &owner, flags);
            }
        }
    }
    Ok(targets)
}

fn merge_generated_owner(
    generated_owners: &mut HashMap<String, HashMap<String, OwnerFlags>>,
    queue: &mut Vec<String>,
    generated: &str,
    owner: &str,
    flags: OwnerFlags,
) {
    let owners = generated_owners.entry(generated.to_string()).or_default();
    let changed = match owners.get_mut(owner) {
        Some(existing) => existing.merge(flags),
        None => {
            owners.insert(owner.to_string(), flags);
            true
        }
    };
    if changed && !queue.iter().any(|queued| queued == generated) {
        queue.push(generated.to_string());
    }
}

fn record_owner(
    map: &mut HashMap<String, IncludeOwners>,
    root: &Path,
    root_canon: &Path,
    target: &str,
    owner: &str,
    flags: OwnerFlags,
) {
    let canonical = canonical_or_lexical(root, root_canon, target);
    for key in [target, canonical.as_str()] {
        map.entry(key.to_string()).or_default().merge(owner, flags);
    }
}

pub(super) fn collect_probe_include_targets(
    root: &Path,
    root_canon: &Path,
    mirror: &Path,
    source_rel: &str,
    dependencies: &[String],
) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    let mut pending = vec![source_rel.to_string()];
    for dependency in dependencies {
        if let Ok(relative) = normalize_dependency_path(dependency, mirror, root_canon)
            && root.join(&relative).is_file()
        {
            pending.push(relative);
        }
    }
    let mut scanned = HashSet::new();
    while let Some(relative) = pending.pop() {
        if !scanned.insert(relative.clone()) {
            continue;
        }
        let Ok(source) = fs::read_to_string(root.join(&relative)) else {
            continue;
        };
        for target in collect_code_include_targets(&source, &relative) {
            if targets.insert(target.clone()) {
                pending.push(target);
            }
        }
    }
    targets
}

pub(super) fn collect_code_include_targets(source: &str, source_rel: &str) -> Vec<String> {
    let includes = collect_file_includes(source, source_rel, false, false);
    let mut targets: Vec<String> = includes.code.into_iter().map(|(target, _)| target).collect();
    targets.sort();
    targets.dedup();
    targets
}

fn source_is_test_only(relative: &str) -> bool {
    relative
        .split('/')
        .any(|part| matches!(part, "tests" | "benches" | "examples"))
        || relative.ends_with("tests.rs")
}

fn collect_file_includes(source: &str, source_rel: &str, baseline_test_only: bool, source_test_only: bool) -> FileIncludes {
    let mut includes = FileIncludes::default();
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let Ok(stream) = source.parse::<TokenStream>() else {
        return includes;
    };
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    collect_include_tokens(&tokens, source_rel, baseline_test_only, source_test_only, &HashMap::new(), &mut includes);
    includes
}

fn attribute_tokens_gate_state(tokens: &[TokenTree]) -> GateState {
    match tokens.first() {
        Some(TokenTree::Punct(punct)) if punct.as_char() == '$' => GateState::Unknown,
        Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg") => {
            let Some(TokenTree::Group(group)) = tokens.get(1) else {
                return GateState::Unknown;
            };
            if group.delimiter() != Delimiter::Parenthesis {
                return GateState::Unknown;
            }
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            parse_cfg_expr(&arguments).map_or(GateState::Unknown, |expression| gate_state(&expression))
        }
        Some(TokenTree::Ident(ident)) if ident_is(ident, "cfg_attr") => {
            let Some(TokenTree::Group(group)) = tokens.get(1) else {
                return GateState::Unknown;
            };
            if group.delimiter() != Delimiter::Parenthesis {
                return GateState::Unknown;
            }
            let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
            let parts = split_commas(&arguments);
            let Some(predicate) = parts.first() else {
                return GateState::Unknown;
            };
            let mut state = parse_cfg_expr(predicate).map_or(GateState::Unknown, |expression| gate_state(&expression));
            for attribute in parts.iter().skip(1) {
                if attribute.is_empty() {
                    continue;
                }
                state = combine_gate_states(state, attribute_tokens_gate_state(attribute));
            }
            state
        }
        _ => GateState::Normal,
    }
}

fn collect_include_tokens(
    tokens: &[TokenTree],
    source_rel: &str,
    test_only: bool,
    source_test_only: bool,
    inherited_aliases: &HashMap<String, String>,
    targets: &mut FileIncludes,
) {
    let mut aliases = inherited_aliases.clone();
    collect_include_aliases(tokens, &mut aliases);
    let mut inner_gate = GateState::Normal;
    let mut effective_test_only = test_only;
    let mut index = 0usize;
    while index < tokens.len() {
        if attribute_start(tokens, index).is_some() {
            let mut current = index;
            let mut item_state = GateState::Normal;
            while let Some((group_index, inner, _)) = attribute_start(tokens, current) {
                let Some(TokenTree::Group(group)) = tokens.get(group_index) else {
                    break;
                };
                let inner_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
                let state = attribute_tokens_gate_state(&inner_tokens);
                if inner {
                    inner_gate = combine_gate_states(inner_gate, state);
                }
                item_state = combine_gate_states(item_state, state);
                let payload_test_only =
                    effective_test_only || matches!(state, GateState::TestOnly) || matches!(inner_gate, GateState::TestOnly);
                if !matches!(state, GateState::Dead | GateState::Unknown) {
                    collect_include_tokens(&inner_tokens, source_rel, payload_test_only, source_test_only, &aliases, targets);
                }
                current = group_index + 1;
            }
            if matches!(inner_gate, GateState::Dead | GateState::Unknown) {
                return;
            }
            if inner_gate == GateState::TestOnly {
                effective_test_only = true;
            }
            let effective = combine_gate_states(inner_gate, item_state);
            let end = item_end(tokens, current);
            match effective {
                GateState::Dead | GateState::Unknown => {}
                GateState::Normal => {
                    collect_include_tokens(
                        &tokens[current..end],
                        source_rel,
                        effective_test_only,
                        source_test_only,
                        &aliases,
                        targets,
                    );
                }
                GateState::TestOnly => {
                    collect_include_tokens(&tokens[current..end], source_rel, true, source_test_only, &aliases, targets);
                }
            }
            index = end;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index] {
            let name = ident_name(ident);
            if name == "macro_rules"
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Ident(macro_name)) = tokens.get(index + 2)
            {
                aliases.remove(&ident_name(macro_name));
            }
            let mut resolved_name = name;
            let mut macro_offset = 0usize;
            let mut qualified = false;
            if matches!(resolved_name.as_str(), "std" | "core")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && let Some(TokenTree::Ident(macro_name)) = tokens.get(index + 3)
            {
                resolved_name = ident_name(macro_name);
                macro_offset = 3;
                qualified = true;
            } else if let Some(original) = aliases.get(&resolved_name)
                && !is_preceded_by_double_colon(tokens, index)
            {
                resolved_name = original.clone();
            }
            if matches!(resolved_name.as_str(), "include" | "include_str" | "include_bytes")
                && matches!(tokens.get(index + macro_offset + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + macro_offset + 2)
                && group.delimiter() == Delimiter::Parenthesis
            {
                let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                if let Some(normalized) = evaluate_include_path(&arguments, source_rel) {
                    let edge = IncludeEdge {
                        test_only: effective_test_only,
                        test_source: source_test_only,
                    };
                    if resolved_name == "include" {
                        targets.code.push((normalized, edge));
                    } else {
                        targets.data.push((normalized, edge));
                    }
                }
                if qualified {
                    index += macro_offset;
                }
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            let module_body = index >= 2
                && matches!(&tokens[index - 2], TokenTree::Ident(ident) if ident == "mod")
                && matches!(&tokens[index - 1], TokenTree::Ident(_));
            let child_aliases = if module_body { HashMap::new() } else { aliases.clone() };
            collect_include_tokens(
                &group.stream().into_iter().collect::<Vec<_>>(),
                source_rel,
                effective_test_only,
                source_test_only,
                &child_aliases,
                targets,
            );
        }
        index += 1;
    }
}

pub(super) fn collect_probe_path_targets(
    root: &Path,
    root_canon: &Path,
    mirror: &Path,
    source_rel: &str,
    dependencies: &[String],
) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    let mut pending = vec![source_rel.to_string()];
    for dependency in dependencies {
        if let Ok(relative) = normalize_dependency_path(dependency, mirror, root_canon) {
            pending.push(relative);
        }
    }
    let mut scanned = HashSet::new();
    let mut files = Vec::new();
    while let Some(relative) = pending.pop() {
        if !scanned.insert(relative.clone()) {
            continue;
        }
        if let Ok(source) = fs::read_to_string(root.join(&relative)) {
            files.push((relative, source));
        }
    }
    let bases = compute_include_bases(root, root_canon, &files);
    for (relative, source) in &files {
        let file_bases = bases.get(relative).cloned().unwrap_or_default();
        for target in collect_path_attribute_targets_with_bases(source, relative, &file_bases) {
            targets.insert(target);
        }
    }
    targets
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use proc_macro2::TokenStream;

    use super::super::path_targets::{collect_path_attribute_targets, evaluate_include_path};
    use super::collect_include_targets;

    fn evaluate(expression: &str, source: &str) -> Option<String> {
        let stream: TokenStream = expression.parse().ok()?;
        evaluate_include_path(&stream.into_iter().collect::<Vec<_>>(), source)
    }

    #[test]
    fn evaluates_literal_concat_env_and_chained_include_paths() {
        assert_eq!(
            evaluate(r#""../../../conformance/case.schema.json""#, "crates/conformance/src/schema.rs").as_deref(),
            Some("conformance/case.schema.json")
        );
        assert_eq!(
            evaluate(
                r#"concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/case.schema.json")"#,
                "crates/conformance/src/schema.rs"
            )
            .as_deref(),
            Some("conformance/case.schema.json")
        );
        assert_eq!(
            evaluate(
                r#"concat!(env!("CARGO_MANIFEST_DIR"), "/../../generated/contract.rs")"#,
                "crates/types/src/lib.rs"
            )
            .as_deref(),
            Some("generated/contract.rs")
        );
        assert_eq!(
            evaluate(r#""nested.rs""#, "generated/contract.rs").as_deref(),
            Some("generated/nested.rs")
        );
        assert!(evaluate(r#"concat!(env!("UNKNOWN_VAR"), "/../x.rs")"#, "crates/types/src/lib.rs").is_none());
        assert!(evaluate(r#"concat!("a", "b")"#, "crates/types/src/lib.rs").is_some());
    }

    #[test]
    fn excludes_dead_cfg_and_test_only_include_targets() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let root = std::env::temp_dir().join(format!("dto-build-depinfo-includes-{}-{nonce}", std::process::id()));
        let source = root.join("crates/consumer/src/lib.rs");
        let tests = root.join("crates/consumer/tests/clean.rs");
        fs::create_dir_all(source.parent().expect("source parent")).expect("create source directory");
        fs::create_dir_all(tests.parent().expect("tests parent")).expect("create tests directory");
        fs::write(
            &source,
            "#[cfg(any())] const _: &str = include_str!(\"../../../dead.txt\");\n".to_string()
                + "const _: &str = include_str!(\"../../../active.txt\");\n",
        )
        .expect("write source fixture");
        fs::write(&tests, "const _: &str = include_str!(\"../../../test_only.txt\");\n").expect("write test fixture");
        let relative = "crates/consumer/src/lib.rs".to_string();
        let targets = collect_include_targets(&root, std::iter::once(&relative)).expect("collect includes");
        assert!(!targets.data.contains_key("dead.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
        assert!(targets.data.contains_key("active.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
        let active = targets.data.get("active.txt").expect("active target");
        assert!(active.allows("crates/consumer", false));
        assert!(!active.allows("crates/types", false));

        let test_relative = "crates/consumer/tests/clean.rs".to_string();
        let test_targets = collect_include_targets(&root, std::iter::once(&test_relative)).expect("collect test includes");
        let test_only = test_targets.data.get("test_only.txt").expect("test target");
        assert!(!test_only.allows("crates/consumer", false));
        assert!(test_only.allows("crates/consumer", true));
        fs::remove_dir_all(&root).expect("remove include fixture");
    }

    #[test]
    fn skips_pub_dead_items_without_swallowing_following_includes() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let root = std::env::temp_dir().join(format!("dto-build-depinfo-deadpub-{}-{nonce}", std::process::id()));
        let source = root.join("crates/consumer/src/lib.rs");
        fs::create_dir_all(source.parent().expect("source parent")).expect("create source directory");
        fs::write(
            &source,
            "#[cfg(any())] pub fn dead() {}\n#[cfg(any())] pub const fn dead_const() -> u8 { 0 }\nconst _: &str = include_str!(\"../../../active.txt\");\n",
        )
        .expect("write dead pub fixture");
        let relative = "crates/consumer/src/lib.rs".to_string();
        let targets = collect_include_targets(&root, std::iter::once(&relative)).expect("collect includes");
        assert!(targets.data.contains_key("active.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
        fs::remove_dir_all(&root).expect("remove dead pub fixture");
    }

    #[test]
    fn collects_literal_path_attribute_targets() {
        let targets = collect_path_attribute_targets(
            "#[path = \"../outside.rs\"] mod pwn;\n#[cfg_attr(unix, path = \"../../gen.rs\")] mod gen;\n",
            "crates/types/src/lib.rs",
        );
        assert!(targets.contains(&"crates/types/outside.rs".to_string()), "{targets:?}");
        assert!(targets.contains(&"crates/gen.rs".to_string()), "{targets:?}");
    }

    #[test]
    fn inline_module_path_bases_are_directory_prefixes() {
        let targets = collect_path_attribute_targets(
            "#[path = \"../../../generated\"] mod g { pub mod contract; }\n",
            "crates/consumer/src/indirect.rs",
        );
        assert!(targets.contains(&"generated/".to_string()), "{targets:?}");
        assert!(!targets.contains(&"generated".to_string()), "{targets:?}");
    }

    #[test]
    fn root_inline_module_path_base_matches_any_target() {
        let targets = collect_path_attribute_targets(
            "#[path = \"../../..\"] mod g { pub mod contract; }\n",
            "crates/consumer/src/indirect.rs",
        );
        assert!(targets.contains(&"/".to_string()), "{targets:?}");
        let set: std::collections::BTreeSet<String> = targets.into_iter().collect();
        assert!(super::super::paths::sorted_target_matches(&set, "outside.rs"));
    }

    #[test]
    fn rejects_dead_test_only_and_unknown_gated_include_targets() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let root = std::env::temp_dir().join(format!("dto-build-depinfo-gates-{}-{nonce}", std::process::id()));
        let source = root.join("crates/consumer/src/lib.rs");
        let dead = root.join("crates/consumer/src/dead.rs");
        let inner_test = root.join("crates/consumer/src/inner_test.rs");
        fs::create_dir_all(source.parent().expect("source parent")).expect("create source directory");
        fs::write(
            &source,
            "#[cfg(false)] const _: &str = include_str!(\"../../../false.txt\");\n".to_string()
                + "#[cfg(test)] const _: &str = include_str!(\"../../../test_only.txt\");\n"
                + "#[cfg(windows)] const _: &str = include_str!(\"../../../windows.txt\");\n"
                + "#[cfg_attr(all(), cfg(any()))] const _: &str = include_str!(\"../../../dead_attr.txt\");\n"
                + "const _: &str = include_str!(\"../../../live.txt\");\n"
                + "const _: &str = include_str!(\"../../../data.rs\");\n",
        )
        .expect("write source fixture");
        fs::write(
            &dead,
            "#![cfg(any())]\nconst _: () = ();\nconst _: &str = include_str!(\"../../../inner_dead.txt\");\n",
        )
        .expect("write dead fixture");
        fs::write(
            &inner_test,
            "#![cfg(test)]\nconst _: () = ();\nconst _: &str = include_str!(\"../../../inner_test.txt\");\n",
        )
        .expect("write inner test fixture");
        let files = [
            "crates/consumer/src/lib.rs".to_string(),
            "crates/consumer/src/dead.rs".to_string(),
            "crates/consumer/src/inner_test.rs".to_string(),
        ];
        let targets = collect_include_targets(&root, files.iter()).expect("collect includes");
        for rejected in ["false.txt", "windows.txt", "dead_attr.txt", "inner_dead.txt", "data.rs"] {
            assert!(
                !targets.data.contains_key(rejected),
                "{rejected} in {:?}",
                targets.data.keys().collect::<Vec<_>>()
            );
        }
        let test_only = targets.data.get("test_only.txt").expect("test-only target");
        assert!(!test_only.allows("crates/consumer", false));
        assert!(test_only.allows("crates/consumer", true));
        let inner_test = targets.data.get("inner_test.txt").expect("inner cfg(test) target");
        assert!(!inner_test.allows("crates/consumer", false));
        assert!(inner_test.allows("crates/consumer", true));
        assert!(
            targets
                .data
                .get("live.txt")
                .expect("live target")
                .allows("crates/consumer", false)
        );
        fs::remove_dir_all(&root).expect("remove gate fixture");
    }

    #[test]
    fn propagates_generated_file_include_ownership() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let root = std::env::temp_dir().join(format!("dto-build-depinfo-generated-{}-{nonce}", std::process::id()));
        let source = root.join("crates/consumer/src/lib.rs");
        let outer = root.join("generated/outer.rs");
        let inner = root.join("generated/inner.rs");
        fs::create_dir_all(source.parent().expect("source parent")).expect("create source directory");
        fs::create_dir_all(outer.parent().expect("generated parent")).expect("create generated directory");
        fs::write(&source, "include!(\"../../../generated/outer.rs\");\n").expect("write source fixture");
        fs::write(&outer, "include!(\"inner.rs\");\n").expect("write outer fixture");
        fs::write(&inner, "pub fn inner() {}\n").expect("write inner fixture");
        let files = [
            "crates/consumer/src/lib.rs".to_string(),
            "generated/outer.rs".to_string(),
            "generated/inner.rs".to_string(),
        ];
        let targets = collect_include_targets(&root, files.iter()).expect("collect includes");
        let inner = targets.code.get("generated/inner.rs").expect("generated inner target");
        assert!(inner.allows("crates/consumer", false));
        assert!(!inner.allows("crates/types", false));
        fs::remove_dir_all(&root).expect("remove generated fixture");
    }

    #[test]
    fn tracks_test_source_provenance_for_rust_data_targets() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let root = std::env::temp_dir().join(format!("dto-build-depinfo-provenance-{}-{nonce}", std::process::id()));
        let source = root.join("crates/consumer/src/lib.rs");
        let helper = root.join("crates/consumer/tests/helper.rs");
        fs::create_dir_all(source.parent().expect("source parent")).expect("create source directory");
        fs::create_dir_all(helper.parent().expect("tests parent")).expect("create tests directory");
        fs::write(&source, "#[cfg(test)] const _: &str = include_str!(\"../../../cfg_test.rs\");\n")
            .expect("write source fixture");
        fs::write(&helper, "const _: &str = include_str!(\"../../../test_source.rs\");\n").expect("write helper fixture");
        let files = [
            "crates/consumer/src/lib.rs".to_string(),
            "crates/consumer/tests/helper.rs".to_string(),
        ];
        let targets = collect_include_targets(&root, files.iter()).expect("collect includes");
        let cfg_test = targets.data.get("cfg_test.rs").expect("cfg(test) target");
        assert!(cfg_test.allows_data("crates/consumer", true, false));
        assert!(!cfg_test.allows_data("crates/consumer", true, true));
        assert!(!cfg_test.allows_data("crates/consumer", false, true));
        let test_source = targets.data.get("test_source.rs").expect("test-source target");
        assert!(test_source.allows_data("crates/consumer", true, true));
        assert!(!test_source.allows_data("crates/consumer", false, true));
        fs::remove_dir_all(&root).expect("remove provenance fixture");
    }
}
