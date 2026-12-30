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

//! Include-target scanner unit tests for the DTO path guard.
//!
//! Responsible for: literal include path evaluation, cfg/test gating, dead-item boundaries,
//! generated-file ownership propagation, and path-attribute target collection. NOT responsible
//! for: end-to-end rustc probes or git enumeration. Upstream: `build_includes.rs` and
//! `path_targets.rs`. Downstream: `cargo test -p xtask`.

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use proc_macro2::TokenStream;

use super::super::build_includes::collect_include_targets;
use super::super::path_targets::{collect_path_attribute_targets, evaluate_include_path};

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
    )
    .expect("path targets");
    assert!(targets.contains(&"crates/types/outside.rs".to_string()), "{targets:?}");
    assert!(targets.contains(&"crates/gen.rs".to_string()), "{targets:?}");
}

#[test]
fn collects_implicit_out_of_line_module_targets() {
    let targets = collect_path_attribute_targets("mod child;\nmod outer {\n    mod nested;\n}\n", "crates/types/src/lib.rs")
        .expect("path targets");
    assert!(targets.contains(&"crates/types/src/child.rs".to_string()), "{targets:?}");
    assert!(targets.contains(&"crates/types/src/outer/nested.rs".to_string()), "{targets:?}");
}

#[test]
fn inline_module_path_bases_are_directory_prefixes() {
    let targets = collect_path_attribute_targets(
        "#[path = \"../../../generated\"] mod g { pub mod contract; }\n",
        "crates/consumer/src/indirect.rs",
    )
    .expect("path targets");
    assert!(targets.contains(&"generated/".to_string()), "{targets:?}");
    assert!(!targets.contains(&"generated".to_string()), "{targets:?}");
}

#[test]
fn inner_path_attribute_in_inline_module_blocks_directory_and_child() {
    let targets = collect_path_attribute_targets(
        "mod g { #![path = \"../../../generated\"] pub mod contract; }\n",
        "crates/consumer/src/indirect.rs",
    )
    .expect("path targets");
    assert!(targets.contains(&"generated/".to_string()), "{targets:?}");
    assert!(targets.contains(&"generated/contract.rs".to_string()), "{targets:?}");
}

#[test]
fn root_inline_module_path_base_matches_any_target() {
    let targets =
        collect_path_attribute_targets("#[path = \"../../..\"] mod g { pub mod contract; }\n", "crates/consumer/src/indirect.rs")
            .expect("path targets");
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
fn does_not_record_rust_source_data_targets() {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let root = std::env::temp_dir().join(format!("dto-build-depinfo-rust-data-{}-{nonce}", std::process::id()));
    let source = root.join("crates/consumer/src/lib.rs");
    let helper = root.join("crates/consumer/tests/helper.rs");
    fs::create_dir_all(source.parent().expect("source parent")).expect("create source directory");
    fs::create_dir_all(helper.parent().expect("tests parent")).expect("create tests directory");
    fs::write(&source, "#[cfg(test)] const _: &str = include_str!(\"../../../cfg_test.rs\");\n").expect("write source fixture");
    fs::write(&helper, "const _: &str = include_str!(\"../../../test_source.rs\");\n").expect("write helper fixture");
    let files = [
        "crates/consumer/src/lib.rs".to_string(),
        "crates/consumer/tests/helper.rs".to_string(),
    ];
    let targets = collect_include_targets(&root, files.iter()).expect("collect includes");
    assert!(!targets.data.contains_key("cfg_test.rs"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    assert!(
        !targets.data.contains_key("test_source.rs"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
    fs::remove_dir_all(&root).expect("remove rust data fixture");
}
