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
//! Responsible for: evaluating include!/include_str!/include_bytes! targets, path attribute targets,
//! mapping include targets to owning crates and test-only status, and walking probe include/path
//! targets for static and real-build audits. NOT responsible for: Cargo dep-info auditing, path
//! classification, or rustc probes. Upstream: tracked source files and rustc dep-info dependency
//! lists. Downstream: `build_depinfo.rs` and `dto_path_guard.rs`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::cfg_scan::{
    CfgAttributeGate, attribute_start, cfg_attribute_gate, collect_include_aliases, ident_is, is_preceded_by_double_colon,
};
use super::paths::{crate_dir_for, normalize_components, normalize_dependency_path};

#[derive(Default)]
pub(super) struct IncludeOwners {
    generated: bool,
    crates: HashMap<String, bool>,
}

impl IncludeOwners {
    fn allows(&self, crate_rel: &str, test_unit: bool) -> bool {
        self.generated || self.crates.get(crate_rel).is_some_and(|has_normal| *has_normal || test_unit)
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

pub(super) fn collect_include_targets<'a>(
    root: &Path,
    sources: impl Iterator<Item = &'a String>,
) -> Result<IncludeTargets, String> {
    let mut targets = IncludeTargets::default();
    for relative in sources {
        let Ok(source) = fs::read_to_string(root.join(relative)) else {
            continue;
        };
        let Ok(stream) = source.parse::<TokenStream>() else {
            continue;
        };
        let owner = crate_dir_for(relative);
        let test_only = source_is_test_only(relative);
        collect_include_tokens(
            &stream.into_iter().collect::<Vec<_>>(),
            relative,
            owner.as_deref(),
            test_only,
            &HashMap::new(),
            &mut targets,
        );
    }
    Ok(targets)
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
    let mut targets = IncludeTargets::default();
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let Ok(stream) = source.parse::<TokenStream>() else {
        return Vec::new();
    };
    collect_include_tokens(
        &stream.into_iter().collect::<Vec<_>>(),
        source_rel,
        None,
        false,
        &HashMap::new(),
        &mut targets,
    );
    targets.code.into_keys().collect()
}

fn source_is_test_only(relative: &str) -> bool {
    relative
        .split('/')
        .any(|part| matches!(part, "tests" | "benches" | "examples"))
        || relative.ends_with("tests.rs")
}

fn record_include_target(owners: &mut HashMap<String, IncludeOwners>, target: String, owner: Option<&str>, test_only: bool) {
    let entry = owners.entry(target).or_default();
    match owner {
        Some(crate_rel) => {
            let has_normal = entry.crates.entry(crate_rel.to_string()).or_insert(false);
            if !test_only {
                *has_normal = true;
            }
        }
        None => entry.generated = true,
    }
}

fn skip_gated_item(tokens: &[TokenTree], start: usize) -> usize {
    let mut brace_item = false;
    let mut index = start;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Ident(ident) => {
                let name = ident.to_string();
                if matches!(
                    name.as_str(),
                    "pub" | "crate" | "self" | "super" | "default" | "unsafe" | "async" | "extern" | "const"
                ) {
                    index += 1;
                    continue;
                }
                brace_item = matches!(name.as_str(), "mod" | "fn" | "impl" | "trait" | "struct" | "enum" | "union");
                break;
            }
            TokenTree::Group(group) if group.delimiter() != Delimiter::Brace => {
                index += 1;
                continue;
            }
            TokenTree::Literal(_) => {
                index += 1;
                continue;
            }
            _ => break,
        }
    }
    let mut index = start;
    while index < tokens.len() {
        match &tokens[index] {
            TokenTree::Punct(punct) if punct.as_char() == ';' => return index + 1,
            TokenTree::Group(group) if brace_item && group.delimiter() == Delimiter::Brace => return index + 1,
            _ => {}
        }
        index += 1;
    }
    tokens.len()
}

fn record_path_attribute_target(inner_tokens: &[TokenTree], source_rel: &str, blocked: &mut HashSet<String>) {
    if let Some(TokenTree::Ident(ident)) = inner_tokens.first()
        && ident_is(ident, "path")
        && matches!(inner_tokens.get(1), Some(TokenTree::Punct(punct)) if punct.as_char() == '=')
        && let Some(TokenTree::Literal(literal)) = inner_tokens.get(2)
        && let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
    {
        let parent = source_rel.rsplit_once('/').map_or("", |(parent, _)| parent);
        let joined = if parent.is_empty() {
            value.value()
        } else {
            format!("{parent}/{}", value.value())
        };
        if let Some(target) = normalize_components(Path::new(&joined)) {
            blocked.insert(target);
        }
    }
    if let Some(TokenTree::Ident(ident)) = inner_tokens.first()
        && ident_is(ident, "cfg_attr")
        && let Some(TokenTree::Group(group)) = inner_tokens.get(1)
        && group.delimiter() == Delimiter::Parenthesis
    {
        let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
        for attribute in split_commas(&arguments).iter().skip(1) {
            record_path_attribute_target(attribute, source_rel, blocked);
        }
    }
}

pub(super) fn collect_path_attribute_targets(source: &str, source_rel: &str) -> Vec<String> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let Ok(stream) = source.parse::<TokenStream>() else {
        return Vec::new();
    };
    let mut blocked = HashSet::new();
    collect_path_attribute_targets_tokens(&stream.into_iter().collect::<Vec<_>>(), source_rel, &mut blocked);
    blocked.into_iter().collect()
}

fn collect_path_attribute_targets_tokens(tokens: &[TokenTree], source_rel: &str, blocked: &mut HashSet<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if attribute_start(tokens, index).is_some() {
            let mut current = index;
            while let Some((group_index, _, _)) = attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let inner_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
                    record_path_attribute_target(&inner_tokens, source_rel, blocked);
                }
                current = group_index + 1;
            }
            index = current;
            continue;
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_path_attribute_targets_tokens(&group.stream().into_iter().collect::<Vec<_>>(), source_rel, blocked);
        }
        index += 1;
    }
}

fn collect_include_tokens(
    tokens: &[TokenTree],
    source_rel: &str,
    owner: Option<&str>,
    test_only: bool,
    inherited_aliases: &HashMap<String, String>,
    targets: &mut IncludeTargets,
) {
    let mut aliases = inherited_aliases.clone();
    collect_include_aliases(tokens, &mut aliases);
    let mut index = 0usize;
    while index < tokens.len() {
        if attribute_start(tokens, index).is_some() {
            let mut current = index;
            let mut dead_item = false;
            while let Some((group_index, _, _)) = attribute_start(tokens, current) {
                if let Some(TokenTree::Group(group)) = tokens.get(group_index) {
                    let inner_tokens: Vec<TokenTree> = group.stream().into_iter().collect();
                    record_path_attribute_target(&inner_tokens, source_rel, &mut targets.blocked_code_targets);
                    let (skip_content, dead_cfg) = match cfg_attribute_gate(&inner_tokens) {
                        Some((CfgAttributeGate::Cfg, true)) => (true, true),
                        Some((CfgAttributeGate::CfgAttr, true)) => (true, false),
                        _ => (false, false),
                    };
                    if dead_cfg {
                        dead_item = true;
                    }
                    if !skip_content {
                        collect_include_tokens(&inner_tokens, source_rel, owner, test_only, &aliases, targets);
                    }
                }
                current = group_index + 1;
            }
            if dead_item {
                index = skip_gated_item(tokens, current);
            } else {
                index = current;
            }
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index] {
            let mut name = ident.to_string();
            let mut macro_offset = 0usize;
            let mut qualified = false;
            if matches!(name.as_str(), "std" | "core")
                && matches!(tokens.get(index + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && matches!(tokens.get(index + 2), Some(TokenTree::Punct(punct)) if punct.as_char() == ':')
                && let Some(TokenTree::Ident(macro_name)) = tokens.get(index + 3)
            {
                name = macro_name.to_string();
                macro_offset = 3;
                qualified = true;
            } else if let Some(original) = aliases.get(&name)
                && !is_preceded_by_double_colon(tokens, index)
            {
                name = original.clone();
            }
            if matches!(name.as_str(), "include" | "include_str" | "include_bytes")
                && matches!(tokens.get(index + macro_offset + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                && let Some(TokenTree::Group(group)) = tokens.get(index + macro_offset + 2)
                && group.delimiter() == Delimiter::Parenthesis
            {
                let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
                if let Some(normalized) = evaluate_include_path(&arguments, source_rel) {
                    if name == "include" {
                        record_include_target(&mut targets.code, normalized, owner, test_only);
                    } else {
                        record_include_target(&mut targets.data, normalized, owner, test_only);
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
                owner,
                test_only,
                &child_aliases,
                targets,
            );
        }
        index += 1;
    }
}

pub(super) fn evaluate_include_path(arguments: &[TokenTree], source_rel: &str) -> Option<String> {
    let (value, anchored) = evaluate_string_tokens(arguments, source_rel)?;
    if anchored {
        if value.starts_with('/') {
            return None;
        }
        return normalize_components(Path::new(&value));
    }
    let parent = source_rel.rsplit_once('/').map_or("", |(parent, _)| parent);
    let joined = if parent.is_empty() {
        value
    } else {
        format!("{parent}/{value}")
    };
    normalize_components(Path::new(&joined))
}

fn evaluate_string_tokens(tokens: &[TokenTree], source_rel: &str) -> Option<(String, bool)> {
    if tokens.len() == 1
        && let TokenTree::Literal(literal) = &tokens[0]
        && let Ok(path) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
    {
        return Some((path.value(), false));
    }
    let (ident, group) = match tokens {
        [TokenTree::Ident(ident), TokenTree::Punct(punct), TokenTree::Group(group)] if punct.as_char() == '!' => (ident, group),
        [TokenTree::Ident(ident), TokenTree::Group(group)] => (ident, group),
        _ => return None,
    };
    if group.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    let arguments: Vec<TokenTree> = group.stream().into_iter().collect();
    if ident == "env" {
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
        return None;
    }
    if ident == "concat" {
        let mut value = String::new();
        let mut anchored = false;
        for part in split_commas(&arguments) {
            if part.is_empty() {
                continue;
            }
            let (part_value, part_anchored) = evaluate_string_tokens(&part, source_rel)?;
            value.push_str(&part_value);
            anchored |= part_anchored;
        }
        return Some((value, anchored));
    }
    None
}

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
    while let Some(relative) = pending.pop() {
        if !scanned.insert(relative.clone()) {
            continue;
        }
        let Ok(source) = fs::read_to_string(root.join(&relative)) else {
            continue;
        };
        for target in collect_path_attribute_targets(&source, &relative) {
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

    use super::{collect_include_targets, collect_path_attribute_targets, evaluate_include_path};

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
}
