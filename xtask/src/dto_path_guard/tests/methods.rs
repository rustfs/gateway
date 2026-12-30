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

//! Cross-cutting guard methods added after the round-2 review.
//!
//! Responsible for: architecture bans on raw token/source parsing, normalizer equivalence
//! corpora, no-prefilter planner differentials, cfg/attribute payload matrices, exhaustive
//! GateState tables, and mutation controls for the new gates. NOT responsible for: end-to-end
//! rustc probes or git enumeration. Upstream: all production modules under `dto_path_guard`.
//! Downstream: `cargo test -p xtask`.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use proc_macro2::{TokenStream, TokenTree};

use super::super::build_includes::{IncludeTargets, collect_include_targets_for_target};
use super::super::cfg::{plan_for_sources, plan_for_sources_forced};
use super::super::cfg_polarity::{
    GateState, TargetCfg, apply_gate_test_context, combine_gate_states, gate_state_with_crate, gate_state_with_target,
    probe_gate_state,
};
use super::super::cfg_scan::{CfgExpr, parse_cfg_expr};
use super::super::rust_source::{is_rust_source, mask_bom_and_shebang, prefix_offset, strip_bom_and_shebang, tokenize};
use super::super::source_scan::SourceHints;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-methods-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create methods temp root");
    root
}

fn collect_targets_with_target(files: &[(&str, &str)], target: &TargetCfg) -> IncludeTargets {
    let root = temp_root("includes");
    let mut sources = Vec::new();
    for (relative, content) in files {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("fixture parent")).expect("create fixture parent");
        fs::write(&path, content).expect("write fixture source");
        sources.push((*relative).to_string());
    }
    let targets = collect_include_targets_for_target(&root, sources.iter(), target).expect("collect include targets");
    fs::remove_dir_all(&root).expect("remove methods temp root");
    targets
}

fn collect_targets(files: &[(&str, &str)]) -> IncludeTargets {
    let target = TargetCfg::default();
    collect_targets_with_target(files, &target)
}

fn token_ident(token: &TokenTree) -> Option<String> {
    match token {
        TokenTree::Ident(ident) => {
            let raw = ident.to_string();
            Some(raw.strip_prefix("r#").unwrap_or(&raw).to_string())
        }
        _ => None,
    }
}

fn token_punct(token: &TokenTree, expected: char) -> bool {
    matches!(token, TokenTree::Punct(punct) if punct.as_char() == expected)
}

fn double_colon(tokens: &[TokenTree], index: usize) -> bool {
    matches!(tokens.get(index), Some(token) if token_punct(token, ':'))
        && matches!(tokens.get(index + 1), Some(token) if token_punct(token, ':'))
}

fn scan_forbidden_parse_tokens(tokens: &[TokenTree], findings: &mut Vec<String>) {
    for index in 0..tokens.len() {
        let ident = token_ident(&tokens[index]);
        if ident.as_deref() == Some("TokenStream")
            && double_colon(tokens, index + 1)
            && tokens.get(index + 3).and_then(token_ident).as_deref() == Some("from_str")
        {
            findings.push("TokenStream::from_str".to_string());
        }
        if ident.as_deref() == Some("syn")
            && double_colon(tokens, index + 1)
            && matches!(tokens.get(index + 3).and_then(token_ident).as_deref(), Some("parse_file" | "parse_str"))
        {
            findings.push(format!("syn::{}", tokens.get(index + 3).and_then(token_ident).unwrap_or_default()));
        }
        if matches!(tokens.get(index), Some(token) if token_punct(token, '.'))
            && tokens.get(index + 1).and_then(token_ident).as_deref() == Some("parse")
            && double_colon(tokens, index + 2)
            && matches!(tokens.get(index + 4), Some(token) if token_punct(token, '<'))
        {
            let mut cursor = index + 5;
            if tokens.get(cursor).and_then(token_ident).as_deref() == Some("proc_macro2") && double_colon(tokens, cursor + 1) {
                cursor += 3;
            }
            if tokens.get(cursor).and_then(token_ident).as_deref() == Some("TokenStream") {
                findings.push(".parse::<TokenStream>".to_string());
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            scan_forbidden_parse_tokens(&group.stream().into_iter().collect::<Vec<_>>(), findings);
        }
    }
}

fn forbidden_parse_findings(source: &str) -> Result<Vec<String>, String> {
    let tokens = tokenize(source)?;
    let mut findings = Vec::new();
    scan_forbidden_parse_tokens(&tokens, &mut findings);
    findings.sort();
    findings.dedup();
    Ok(findings)
}

fn production_guard_sources() -> Vec<(String, String)> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let directory = manifest.join("src/dto_path_guard");
    let mut paths = vec![manifest.join("src/dto_path_guard.rs")];
    for entry in fs::read_dir(&directory).expect("read dto_path_guard directory") {
        let path = entry.expect("read dto_path_guard entry").path();
        if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
            paths.push(path);
        }
    }
    paths.sort();
    let mut sources = Vec::new();
    for path in paths {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_string();
        if name == "rust_source.rs" || name == "tests.rs" {
            continue;
        }
        let mut source = fs::read_to_string(&path).expect("read production guard source");
        if let Some(test_module) = source.find("\n#[cfg(test)]\n") {
            source.truncate(test_module);
        }
        sources.push((name, source));
    }
    sources
}

#[test]
fn architecture_forbids_raw_source_and_token_parsing_outside_rust_source() {
    let sources = production_guard_sources();
    assert!(
        sources.len() >= 16,
        "architecture scan found too few production files: {:?}",
        sources.iter().map(|(name, _)| name).collect::<Vec<_>>()
    );
    for (name, source) in &sources {
        let findings = forbidden_parse_findings(source).unwrap_or_else(|error| panic!("{name} does not tokenize: {error}"));
        assert!(findings.is_empty(), "{name} bypasses rust_source normalization: {findings:?}");
    }
    for snippet in [
        "let _ = source.parse::<TokenStream>();",
        "let _ = source.parse::<proc_macro2::TokenStream>();",
        "let _ = TokenStream::from_str(source);",
        "let _ = syn::parse_file(source);",
        "let _ = syn::parse_str::<syn::File>(source);",
    ] {
        let findings = forbidden_parse_findings(snippet).expect("forbidden snippet tokenizes");
        assert!(!findings.is_empty(), "architecture detector missed {snippet:?}");
    }
    for benign in [
        "let _ = syn::parse2::<syn::LitStr>(tokens);",
        "let _ = value.parse::<u32>();",
        "fn parse_file() {}",
        "// source.parse::<TokenStream>() syn::parse_file(x)",
        "let _ = \"TokenStream::from_str\";",
    ] {
        let findings = forbidden_parse_findings(benign).expect("benign snippet tokenizes");
        assert!(findings.is_empty(), "architecture detector false positive for {benign:?}: {findings:?}");
    }
}

#[test]
fn normalizer_matches_direct_parsing_across_prefix_corpus() {
    let corpus = [
        ("plain", "fn f() {}\n", "fn f() {}\n"),
        ("bom", "\u{feff}fn f() {}\n", "fn f() {}\n"),
        ("bom_shebang", "\u{feff}#!/usr/bin/env rust\nfn f() {}\n", "fn f() {}\n"),
        (
            "shebang_ws_comment",
            "#! /* c */\u{200e}/bin/rust\n#[path = \"x.rs\"]\nmod x;\n",
            "#[path = \"x.rs\"]\nmod x;\n",
        ),
        (
            "shebang_block_comment_newline",
            "#! /* a\nb */ /bin/rust\nfn f() {}\n",
            "b */ /bin/rust\nfn f() {}\n",
        ),
        (
            "shebang_empty_before_path",
            "#!\n#[path = \"x.rs\"]\nmod x;\n",
            "#[path = \"x.rs\"]\nmod x;\n",
        ),
        (
            "shebang_space_before_path",
            "#!   \n#[path = \"x.rs\"]\nmod x;\n",
            "#[path = \"x.rs\"]\nmod x;\n",
        ),
        (
            "shebang_line_comment_before_path",
            "#! // hi\n#[path = \"x.rs\"]\nmod x;\n",
            "#[path = \"x.rs\"]\nmod x;\n",
        ),
        (
            "shebang_block_comment_before_path",
            "#! /* hi */\n#[path = \"x.rs\"]\nmod x;\n",
            "#[path = \"x.rs\"]\nmod x;\n",
        ),
        ("shebang_single_line_block_comment", "#! /* hi */ /bin/rust\nfn f() {}\n", "fn f() {}\n"),
        (
            "shebang_space_bracket_inner_attr",
            "#! [allow(dead_code)]\nfn f() {}\n",
            "#! [allow(dead_code)]\nfn f() {}\n",
        ),
        (
            "shebang_newline_bracket_inner_attr",
            "#!\n[allow(dead_code)]\nfn f() {}\n",
            "#!\n[allow(dead_code)]\nfn f() {}\n",
        ),
        (
            "shebang_block_comment_newline_bracket_inner_attr",
            "#! /* a\nb */ [allow(dead_code)]\nfn f() {}\n",
            "#! /* a\nb */ [allow(dead_code)]\nfn f() {}\n",
        ),
        ("shebang_nbsp", "#!\u{00a0}/bin/rust\nfn f() {}\n", "fn f() {}\n"),
        (
            "frontmatter_hidden",
            "---\n\"unterminated\n#[path = \"outside.rs\"]\nquote!(# foo);\n---\nfn f() {}\n",
            "fn f() {}\n",
        ),
        ("frontmatter_crlf", "---\r\nkey: \"unterminated\r\n---\r\nfn f() {}\r\n", "fn f() {}\r\n"),
        ("frontmatter_preblank", "\u{200f}\n--- rust\nfoo\n---\nfn f() {}\n", "fn f() {}\n"),
        (
            "bom_shebang_frontmatter",
            "\u{feff}#!/usr/bin/env rust\n---\nfoo\n---\nfn f() {}\n",
            "fn f() {}\n",
        ),
        (
            "inner_attr_not_shebang",
            "#![allow(dead_code)]\nfn f() {}\n",
            "#![allow(dead_code)]\nfn f() {}\n",
        ),
        (
            "line_comment_hash",
            "// #! not a shebang\nfn f() {}\n",
            "// #! not a shebang\nfn f() {}\n",
        ),
        ("string_hash", "const S: &str = \"#! fake\\n\";\n", "const S: &str = \"#! fake\\n\";\n"),
        ("lex_error_after_shebang", "#!/bin/rust\n\"unterminated\n", "\"unterminated\n"),
        ("data_expression_frontmatter", "---\nfoo\n---\n\"data\\n\"\n", "\"data\\n\"\n"),
        ("data_expression_no_prefix", "\"data\\n\"\n", "\"data\\n\"\n"),
    ];
    for (name, source, expected_body) in corpus {
        let body = strip_bom_and_shebang(source);
        assert_eq!(body, expected_body, "{name}: body");
        assert_eq!(strip_bom_and_shebang(body), body, "{name}: body already normalized");
        let offset = prefix_offset(source);
        assert_eq!(offset, source.len() - body.len(), "{name}: prefix offset");
        assert_eq!(&source[offset..], body, "{name}: sliced body");
        let masked = mask_bom_and_shebang(source);
        assert_eq!(masked.len(), source.len(), "{name}: masked byte length");
        assert_eq!(masked.matches('\n').count(), source.matches('\n').count(), "{name}: masked newline count");
        let bom_len = source.strip_prefix('\u{feff}').map_or(0, |_| '\u{feff}'.len_utf8());
        assert_eq!(&masked[..bom_len], &source[..bom_len], "{name}: BOM prefix changed");
        assert!(
            masked[bom_len..offset].bytes().all(|byte| byte == b' ' || byte == b'\n'),
            "{name}: masked prefix is not whitespace"
        );
        assert_eq!(&masked[offset..], &source[offset..], "{name}: masked suffix changed");
        assert_eq!(SourceHints::scan(source), SourceHints::scan(body), "{name}: SourceHints parity");
        assert_eq!(is_rust_source(source), is_rust_source(body), "{name}: is_rust_source parity");
        match (tokenize(source), body.parse::<TokenStream>()) {
            (Ok(tokens), Ok(stream)) => {
                assert_eq!(TokenStream::from_iter(tokens).to_string(), stream.to_string(), "{name}: token parity")
            }
            (Err(_), Err(_)) => {}
            (Ok(_), Err(error)) => panic!("{name}: tokenize accepted but direct parse failed: {error}"),
            (Err(error), Ok(_)) => panic!("{name}: tokenize failed but direct parse succeeded: {error}"),
        }
    }
}

#[test]
fn planner_forced_all_hints_matches_prefilter_path_across_adversarial_corpus() {
    let features = vec!["extra".to_string(), "other".to_string()];
    let single_sources = [
        (
            "shebang_cfg",
            "#!/usr/bin/env \"\n#[cfg(not(debug_assertions))]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n",
        ),
        (
            "frontmatter_cfg",
            "---\n\"unterminated\n---\n#[cfg(test)]\n#[path = \"../outside.rs\"]\nmod pwn;\n",
        ),
        ("lex_error_with_cfg", "#[cfg(unix)]\n\"unterminated\n"),
        (
            "comment_decoys",
            "// cfg(test) #[path = \"x\"]\nconst S: &str = \"#[cfg(windows)] include!(\\\"x\\\")\";\n",
        ),
        (
            "raw_string_decoys",
            "const S: &str = r#\"#[path = \"outside.rs\"] cfg(test) quote!(# foo)\"#;\n",
        ),
        (
            "nested_cfg_attr",
            "#[cfg_attr(all(), cfg_attr(test, doc = \"x\"), cfg(all(not(test), not(debug_assertions))))]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n",
        ),
        ("macro_quote", "#[macro_use]\nmod helper;\nquote!(# foo);\n"),
        (
            "metavar_gate",
            "macro_rules! gate { ($m:ident, $p:literal) => { $m!($p); }; }\ngate!(include, \"../../../outside.rs\");\n",
        ),
        ("hash_repeat", "macro_rules! forge { ($($a:tt)#*) => { $($a)#* }; }\n"),
        (
            "metavariable_attr_risk",
            "macro_rules! apply { ($a:meta) => { #[$a(unix)] struct S; }; }\napply!(not(windows));\nconst _: () = { #[cfg(not(debug_assertions))] let _ = 1; };\n",
        ),
        (
            "cfg_macro_use",
            "#[cfg(not(debug_assertions))]\n#[macro_use]\nmod release { macro_rules! gate { ($m:ident, $p:literal) => { $m!($p); }; } }\n#[cfg(debug_assertions)]\n#[macro_use]\nmod debug { macro_rules! gate { ($m:ident, $p:literal) => {}; } }\ngate!(include, \"../../../outside.rs\");\n",
        ),
        ("alias_include", "use std::include_str as load;\nconst S: &str = load!(\"data.txt\");\n"),
        (
            "block_alias_shadow",
            "use std::include_str as load;\nmod m { pub(crate) use std::include as load; }\nfn f() -> i32 { use crate::m::load; load!(\"../../../outside.rs\") }\n",
        ),
        (
            "feature_path",
            "#[cfg(feature = \"extra\")]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n",
        ),
        ("windows_path", "#[cfg(windows)]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n"),
        (
            "debug_assertions",
            "#[cfg(not(debug_assertions))]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n",
        ),
        ("inner_attr", "#![allow(dead_code)]\nfn f() {}\n"),
        (
            "bom_shebang_include",
            "\u{feff}#!/usr/bin/env rust\nuse std::include_str as load;\nconst S: &str = load!(\"data.txt\");\n",
        ),
        ("bare_hash_tokens", "quote!(# foo);\n"),
        ("unicode_trivia", "fn f() {}\u{200e}\n"),
        (
            "lifetime_raw_string_desync",
            "'r: loop { break 'r\"a\\\"b\"; }\n#[cfg(not(debug_assertions))]\n#[path = \"../../../outside.rs\"]\npub mod pwn;\n",
        ),
        (
            "shebang_empty_before_path",
            "#!\n#[cfg(not(debug_assertions))]\n#[path = \"../../../outside.rs\"]\npub mod pwn;\n",
        ),
    ];
    let mut saw_errors = false;
    let mut saw_normal = false;
    let mut saw_overrides = false;
    let mut saw_multi_variant = false;
    let mut check = |label: &str, sources: &[(String, String)]| {
        for active_features in [Vec::new(), features.clone()] {
            let hinted = plan_for_sources(&active_features, sources);
            let forced = plan_for_sources_forced(&active_features, sources);
            assert_eq!(hinted, forced, "planner prefilter differential for {label}");
            saw_errors |= !hinted.errors.is_empty();
            saw_normal |= hinted.needs_normal;
            saw_overrides |= !hinted.overrides_for(false).is_empty() || !hinted.overrides_for(true).is_empty();
            saw_multi_variant |=
                hinted.extra_cfg_sets.len() > 1 || hinted.feature_sets.len() > 1 || hinted.debug_variants.len() > 1;
        }
    };
    for (label, source) in single_sources {
        check(label, &[("crates/types/src/lib.rs".to_string(), source.to_string())]);
    }
    let combined: Vec<(String, String)> = single_sources
        .iter()
        .enumerate()
        .map(|(index, (_, source))| (format!("crates/types/src/source_{index}.rs"), (*source).to_string()))
        .collect();
    check("combined", &combined);
    check(
        "cross_file_quote_shadow",
        &[
            (
                "crates/types/src/lib.rs".to_string(),
                "#[macro_use]\nmod helper;\nquote!(# foo);\n".to_string(),
            ),
            (
                "crates/types/src/helper.rs".to_string(),
                "macro_rules! quote { ($($t:tt)*) => { $($t)* }; }\n".to_string(),
            ),
        ],
    );
    check(
        "cross_file_cfg_attr",
        &[
            (
                "crates/types/src/lib.rs".to_string(),
                "#[macro_use]\nmod helper;\nwrap!(#[cfg_attr(windows, path = \"../../../outside.rs\")] mod platform;);\n"
                    .to_string(),
            ),
            (
                "crates/types/src/helper.rs".to_string(),
                "macro_rules! wrap { ($($t:tt)*) => { $($t)* }; }\n".to_string(),
            ),
        ],
    );
    assert!(saw_errors, "differential corpus produced no planner errors");
    assert!(saw_normal, "differential corpus never set needs_normal");
    assert!(saw_overrides, "differential corpus produced no overrides");
    assert!(saw_multi_variant, "differential corpus produced only single-variant plans");
}

#[test]
fn cfg_attribute_payload_matrix_controls_allowlist_membership() {
    let unix = TargetCfg::parse("unix\ntarget_os=\"macos\"\ntarget_family=\"unix\"\n");
    let source = "\
const _: &str = include_str!(\"../../../baseline.txt\");
#[cfg(test)] const _: &str = include_str!(\"../../../test_only.txt\");
#[cfg(not(test))] const _: &str = include_str!(\"../../../normal_only.txt\");
#[cfg(any())] const _: &str = include_str!(\"../../../dead_any.txt\");
#[cfg(false)] const _: &str = include_str!(\"../../../dead_false.txt\");
#[cfg(unix)] const _: &str = include_str!(\"../../../unix.txt\");
#[cfg(windows)] const _: &str = include_str!(\"../../../windows.txt\");
#[cfg(target_os = \"macos\")] const _: &str = include_str!(\"../../../macos.txt\");
#[cfg(target_os = \"linux\")] const _: &str = include_str!(\"../../../linux.txt\");
#[cfg(feature = \"extra\")] const _: &str = include_str!(\"../../../feature.txt\");
#[cfg_attr(any(), doc = include_str!(\"../../../attr_dead_pred.txt\"))] pub const A1: &str = \"\";
#[cfg_attr(test, doc = include_str!(\"../../../attr_test_doc.txt\"))] pub const A2: &str = \"\";
#[cfg_attr(not(test), doc = include_str!(\"../../../attr_normal_doc.txt\"))] pub const A3: &str = \"\";
#[cfg_attr(all(), doc = include_str!(\"../../../attr_always.txt\"))] pub const A4: &str = \"\";
#[cfg_attr(all(), cfg(any()))] const _: &str = include_str!(\"../../../attr_dead_payload.txt\");
#[cfg_attr(any(), cfg(not(test)))] const _: &str = include_str!(\"../../../attr_inactive_pred_item.txt\");
#[cfg(any())] #[doc = include_str!(\"../../../sibling_dead_first.txt\")] pub const S1: &str = \"\";
#[doc = include_str!(\"../../../sibling_dead_second.txt\")] #[cfg(any())] pub const S2: &str = \"\";
#[cfg_attr(all(), cfg_attr(not(test), doc = include_str!(\"../../../nested_normal_doc.txt\")))] pub const N1: &str = \"\";
#[cfg_attr(any(), cfg_attr(all(), doc = include_str!(\"../../../nested_dead.txt\")))] pub const N2: &str = \"\";
#[cfg_attr(test, cfg_attr(not(test), cfg(any())))] const _: &str = include_str!(\"../../../nested_inverted_item.txt\");
#[cfg_attr(test, cfg(not(test)))] const _: &str = include_str!(\"../../../attr_test_not_test_item.txt\");
#[cfg_attr(test, cfg(any()))] const _: &str = include_str!(\"../../../attr_test_pred_dead_item.txt\");
#[cfg_attr(not(test), cfg(any()))] const _: &str = include_str!(\"../../../attr_normal_pred_dead_item.txt\");
#[cfg_attr(all(), cfg(any()), doc = include_str!(\"../../../attr_dead_and_doc.txt\"))] pub const A5: &str = \"\";
#[cfg(not(test))] mod normal_only_outer {
#[cfg(test)] const _: &str = include_str!(\"../../../matrix_normal_outer_test_inner.txt\");
#[cfg(not(test))] const _: &str = include_str!(\"../../../matrix_normal_outer_normal_inner.txt\");
#[cfg(test)] include!(\"../../../generated/matrix_dead_code.rs\");
}
#[cfg(test)] mod test_only_outer {
#[cfg(not(test))] const _: &str = include_str!(\"../../../matrix_test_outer_normal_inner.txt\");
#[cfg(test)] const _: &str = include_str!(\"../../../matrix_test_outer_test_inner.txt\");
}
#[cfg(not(test))]
#[cfg_attr(test, doc = include_str!(\"../../../matrix_normal_outer_cfg_attr_test_doc.txt\"))]
const _: &str = \"\";
#[cfg(not(test))]
#[cfg_attr(not(test), doc = include_str!(\"../../../matrix_normal_outer_cfg_attr_normal_doc.txt\"))]
const _: &str = \"\";
#[cfg(test)]
#[cfg_attr(not(test), doc = include_str!(\"../../../matrix_test_outer_cfg_attr_normal_doc.txt\"))]
const _: &str = \"\";
#[cfg(test)]
#[cfg_attr(test, doc = include_str!(\"../../../matrix_test_outer_cfg_attr_test_doc.txt\"))]
const _: &str = \"\";
#[cfg(not(test))]
#[cfg_attr(all(), cfg_attr(test, doc = include_str!(\"../../../matrix_normal_outer_nested_cfg_attr_test_doc.txt\")))]
const _: &str = \"\";
";
    let targets = collect_targets_with_target(&[("crates/types/src/lib.rs", source)], &unix);
    let data: BTreeSet<&str> = targets.data.keys().map(String::as_str).collect();
    let expected_active = [
        "baseline.txt",
        "test_only.txt",
        "normal_only.txt",
        "unix.txt",
        "macos.txt",
        "attr_test_doc.txt",
        "attr_normal_doc.txt",
        "attr_always.txt",
        "attr_inactive_pred_item.txt",
        "nested_normal_doc.txt",
        "nested_inverted_item.txt",
        "attr_test_not_test_item.txt",
        "attr_test_pred_dead_item.txt",
        "attr_normal_pred_dead_item.txt",
        "matrix_normal_outer_normal_inner.txt",
        "matrix_test_outer_test_inner.txt",
        "matrix_normal_outer_cfg_attr_normal_doc.txt",
        "matrix_test_outer_cfg_attr_test_doc.txt",
    ];
    let expected_inactive = [
        "dead_any.txt",
        "dead_false.txt",
        "windows.txt",
        "linux.txt",
        "feature.txt",
        "attr_dead_pred.txt",
        "attr_dead_payload.txt",
        "sibling_dead_first.txt",
        "sibling_dead_second.txt",
        "nested_dead.txt",
        "attr_dead_and_doc.txt",
        "matrix_normal_outer_test_inner.txt",
        "matrix_test_outer_normal_inner.txt",
        "matrix_normal_outer_cfg_attr_test_doc.txt",
        "matrix_test_outer_cfg_attr_normal_doc.txt",
        "matrix_normal_outer_nested_cfg_attr_test_doc.txt",
    ];
    for active in expected_active {
        assert!(data.contains(active), "{active} missing from matrix allowlist: {data:?}");
    }
    for inactive in expected_inactive {
        assert!(!data.contains(inactive), "{inactive} leaked into matrix allowlist: {data:?}");
    }
    let test_only = targets.data.get("test_only.txt").expect("test-only target");
    assert!(!test_only.allows("crates/types", false));
    assert!(test_only.allows("crates/types", true));
    let attr_test_doc = targets.data.get("attr_test_doc.txt").expect("test doc target");
    assert!(!attr_test_doc.allows("crates/types", false));
    assert!(attr_test_doc.allows("crates/types", true));
    let attr_normal = targets.data.get("attr_normal_doc.txt").expect("normal doc target");
    assert!(attr_normal.allows("crates/types", false));
    assert!(
        targets
            .data
            .get("attr_test_pred_dead_item.txt")
            .expect("normal-only dead-pred item target")
            .allows("crates/types", false)
    );
    let test_pred_dead = targets
        .data
        .get("attr_normal_pred_dead_item.txt")
        .expect("test-only dead-pred item target");
    assert!(!test_pred_dead.allows("crates/types", false));
    assert!(test_pred_dead.allows("crates/types", true));
    assert!(
        !targets.code.contains_key("generated/matrix_dead_code.rs"),
        "dead nested code include leaked: {:?}",
        targets.code.keys().collect::<Vec<_>>()
    );
    assert!(
        targets
            .data
            .get("matrix_normal_outer_normal_inner.txt")
            .expect("normal-only outer normal inner")
            .allows("crates/types", false)
    );
    let matrix_test_inner = targets
        .data
        .get("matrix_test_outer_test_inner.txt")
        .expect("test-only outer test inner");
    assert!(!matrix_test_inner.allows("crates/types", false));
    assert!(matrix_test_inner.allows("crates/types", true));
    let matrix_test_attr = targets
        .data
        .get("matrix_test_outer_cfg_attr_test_doc.txt")
        .expect("test-only outer cfg_attr test doc");
    assert!(!matrix_test_attr.allows("crates/types", false));
    assert!(matrix_test_attr.allows("crates/types", true));

    let unknown_targets = collect_targets(&[("crates/types/src/lib.rs", source)]);
    let unknown_data: BTreeSet<&str> = unknown_targets.data.keys().map(String::as_str).collect();
    assert!(unknown_data.contains("baseline.txt"));
    assert!(!unknown_data.contains("unix.txt"));
    assert!(!unknown_data.contains("macos.txt"));
    assert!(!unknown_data.contains("feature.txt"));
}

#[test]
fn gate_state_combination_and_context_tables_are_exhaustive() {
    let states = [
        GateState::Dead,
        GateState::Normal,
        GateState::NormalOnly,
        GateState::TestOnly,
        GateState::Unknown,
    ];
    for left in states {
        for right in states {
            use GateState::{Dead, Normal, NormalOnly, TestOnly, Unknown};
            let expected = match (left, right) {
                (Dead, _) | (_, Dead) => Dead,
                (Normal, state) | (state, Normal) => state,
                (NormalOnly, NormalOnly) => NormalOnly,
                (NormalOnly, TestOnly) | (TestOnly, NormalOnly) => Dead,
                (TestOnly, TestOnly) => TestOnly,
                _ => Unknown,
            };
            assert_eq!(combine_gate_states(left, right), expected, "combine({left:?}, {right:?})");
            assert_eq!(
                combine_gate_states(left, right),
                combine_gate_states(right, left),
                "combine is commutative"
            );
        }
        assert_eq!(apply_gate_test_context(states[0], false), states[0], "normal context is identity");
        for (state, expected) in [
            (GateState::Dead, GateState::Dead),
            (GateState::Normal, GateState::TestOnly),
            (GateState::NormalOnly, GateState::Dead),
            (GateState::TestOnly, GateState::TestOnly),
            (GateState::Unknown, GateState::Unknown),
        ] {
            assert_eq!(apply_gate_test_context(state, true), expected, "test context for {state:?}");
        }
    }
}

fn parse_cfg(expression: &str) -> CfgExpr {
    let stream: TokenStream = expression.parse().expect("cfg expression tokens");
    parse_cfg_expr(&stream.into_iter().collect::<Vec<_>>()).expect("parsed cfg expression")
}

#[test]
fn target_and_probe_gate_state_tables_match_cfg_expressions() {
    let unix = TargetCfg::parse("unix\ntarget_os=\"macos\"\ntarget_family=\"unix\"\ntarget_arch=\"aarch64\"\ntarget_env=\"\"\n");
    for (expression, expected) in [
        ("unix", GateState::Normal),
        ("windows", GateState::Dead),
        ("not(unix)", GateState::Dead),
        ("not(windows)", GateState::Normal),
        ("test", GateState::TestOnly),
        ("not(test)", GateState::NormalOnly),
        ("any()", GateState::Dead),
        ("all()", GateState::Normal),
        ("all(unix, test)", GateState::TestOnly),
        ("any(unix, test)", GateState::Normal),
        ("all(unix, not(test))", GateState::NormalOnly),
        ("feature = \"x\"", GateState::Unknown),
        ("debug_assertions", GateState::Dead),
        ("target_os = \"macos\"", GateState::Normal),
        ("target_os = \"linux\"", GateState::Dead),
        ("target_arch = \"aarch64\"", GateState::Normal),
        ("target_env = \"\"", GateState::Normal),
        ("all(unix, target_os = \"linux\")", GateState::Dead),
        ("any(windows, target_os = \"macos\")", GateState::Normal),
        ("not(feature = \"x\")", GateState::Unknown),
    ] {
        assert_eq!(
            gate_state_with_target(&parse_cfg(expression), &unix),
            expected,
            "target gate state for {expression}"
        );
    }
    let mut with_features = unix.clone();
    with_features.set_crate_features("crates/consumer", Some(HashSet::from(["extra".to_string()])));
    for (expression, expected) in [
        ("feature = \"extra\"", GateState::Normal),
        ("feature = \"other\"", GateState::Dead),
        ("not(feature = \"other\")", GateState::Normal),
        ("all(unix, feature = \"extra\")", GateState::Normal),
        ("all(windows, feature = \"extra\")", GateState::Dead),
    ] {
        assert_eq!(
            gate_state_with_crate(&parse_cfg(expression), &with_features, Some("crates/consumer")),
            expected,
            "feature gate state for {expression}"
        );
    }
    assert_eq!(
        gate_state_with_crate(&parse_cfg("feature = \"extra\""), &with_features, Some("crates/types")),
        GateState::Unknown
    );
    assert_eq!(
        gate_state_with_crate(&parse_cfg("feature = \"extra\""), &with_features, None),
        GateState::Unknown
    );
    let mut ambiguous = unix.clone();
    ambiguous.set_crate_features("crates/consumer", None);
    assert_eq!(
        gate_state_with_crate(&parse_cfg("feature = \"extra\""), &ambiguous, Some("crates/consumer")),
        GateState::Unknown
    );
    for (expression, expected) in [
        ("unix", GateState::Normal),
        ("windows", GateState::Normal),
        ("feature = \"x\"", GateState::Normal),
        ("test", GateState::TestOnly),
        ("not(test)", GateState::NormalOnly),
        ("any()", GateState::Normal),
        ("false", GateState::Normal),
        ("all(test, any())", GateState::TestOnly),
        ("all(not(test), any())", GateState::NormalOnly),
        ("any(test, not(test))", GateState::Normal),
    ] {
        assert_eq!(probe_gate_state(&parse_cfg(expression)), expected, "probe gate state for {expression}");
    }
}

#[test]
fn mutation_controls_pin_each_round2_and_method_gate() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod shadow {\n\
         macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n\
         pub const FAKE: &str = include_str!(\"../../../outside.txt\");\n\
         }\n",
    )]);
    assert!(!targets.data.contains_key("outside.txt"), "local-shadow gate disabled");

    let targets = collect_targets(&[(
        "crates/consumer/tests/clean.rs",
        "#[cfg(not(test))] const _: &str = include_str!(\"../../../outside.txt\");\n",
    )]);
    assert!(!targets.data.contains_key("outside.txt"), "test-context intersection gate disabled");

    let targets = collect_targets(&[("crates/consumer/src/lib.rs", "const A: &str = include_str!{\"../../../brace.txt\"};\n")]);
    assert!(targets.data.contains_key("brace.txt"), "include delimiter gate disabled");

    let unix = TargetCfg::parse("unix\ntarget_os=\"macos\"\n");
    let targets = collect_targets_with_target(
        &[(
            "crates/consumer/src/lib.rs",
            "#[cfg(unix)] const A: &str = include_str!(\"../../../unix.txt\");\n\
             #[cfg(windows)] const B: &str = include_str!(\"../../../windows.txt\");\n",
        )],
        &unix,
    );
    assert!(targets.data.contains_key("unix.txt"), "target-cfg positive gate disabled");
    assert!(!targets.data.contains_key("windows.txt"), "target-cfg negative gate disabled");

    assert!(
        is_rust_source("foo::<{ #[path = \"outside.rs\"] mod pwn; 0 }>"),
        "generic path classification gate disabled"
    );
    let frontmatter = "\u{000b}\n---\nfoo\n---\nfn f() {}\n";
    assert_eq!(strip_bom_and_shebang(frontmatter), "fn f() {}\n", "frontmatter whitespace gate disabled");
    assert!(
        !forbidden_parse_findings("let _ = source.parse::<TokenStream>();")
            .expect("forbidden snippet tokenizes")
            .is_empty(),
        "architecture detector disabled"
    );
    let sample = [("crates/types/src/lib.rs".to_string(), "quote!(# foo);\n".to_string())];
    assert_eq!(
        plan_for_sources(&[], &sample),
        plan_for_sources_forced(&[], &sample),
        "planner forced differential must agree on corpus samples",
    );
}
