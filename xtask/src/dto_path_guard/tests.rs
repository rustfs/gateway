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

//! Unit tests for the compiler-observed DTO path guard helpers.
//!
//! Responsible for: dep-info parsing, path classification, and macro-shadow injection fixtures.
//! NOT responsible for: end-to-end rustc probes, package checks, or git enumeration.
//! Upstream: `dto_path_guard.rs`, `paths.rs`, and `probe.rs`. Downstream: `cargo test -p xtask`.

use std::path::Path;

use super::contains_cfg_not_test;
use super::paths::{dependency_allowed, normalize_components, normalize_dependency_path};
use super::probe::{inject_include_shadows, parse_dep_info};

#[test]
fn parses_dep_info_escapes_and_continuations() {
    let deps = parse_dep_info(
        "/tmp/out/probe.d: crates/types/src/lib.rs crates/types/src/nested\\ space/probe.rs \\\n  crates/types/src/next.rs\n",
    )
    .expect("dep-info parses");
    assert_eq!(
        deps,
        vec![
            "crates/types/src/lib.rs",
            "crates/types/src/nested space/probe.rs",
            "crates/types/src/next.rs",
        ]
    );
}

#[test]
fn normalizes_relative_and_absolute_dep_paths() {
    let root = Path::new("/repo");
    let mirror = Path::new("/tmp/mirror");
    assert_eq!(
        normalize_components(Path::new("crates/types/src/../generated/flat.rs")).as_deref(),
        Some("crates/types/generated/flat.rs")
    );
    assert!(normalize_components(Path::new("../../outside.rs")).is_none());
    assert_eq!(
        normalize_dependency_path("crates/types/src/../generated/flat.rs", mirror, root).as_deref(),
        Ok("crates/types/generated/flat.rs")
    );
    assert_eq!(
        normalize_dependency_path("/tmp/mirror/crates/types/src/lib.rs", mirror, root).as_deref(),
        Ok("crates/types/src/lib.rs")
    );
    assert!(normalize_dependency_path("/tmp/outside.rs", mirror, root).is_err());
}

#[test]
fn classifies_crate_mount_and_generated_dependencies() {
    assert!(dependency_allowed(
        "crates/types",
        "crates/types/src/generated_tests.rs",
        "crates/types/src/generated_tests.rs"
    ));
    assert!(!dependency_allowed("crates/types", "crates/types/src/pwn", "outside.rs"));
    assert!(dependency_allowed(
        "crates/types",
        "crates/types/generated/flat.rs",
        "generated/dto/flat.rs"
    ));
    assert!(!dependency_allowed(
        "crates/core",
        "crates/core/generated/dto/flat.rs",
        "generated/dto/flat.rs"
    ));
    assert!(dependency_allowed(
        "crates/core",
        "crates/core/generated/contracts.rs",
        "generated/contracts.rs"
    ));
    assert!(!dependency_allowed(
        "crates/types",
        "generated/upload_id_contracts.rs",
        "generated/upload_id_contracts.rs"
    ));
    assert!(!dependency_allowed("crates/types", "generated/dto/flat.rs", "generated/dto/flat.rs"));
}

#[test]
fn injects_include_shadows_after_inner_docs_and_attributes() {
    let source = "#![allow(dead_code)]\n//! Module docs.\nfn f() {}\n";
    let injected = inject_include_shadows(source, "crates/types/src/lib.rs", false).expect("fixture parses");
    let macros = injected.find("macro_rules! include_str").expect("shadow macro present");
    let docs = injected.find("//! Module docs.").expect("module docs present");
    assert!(macros > docs, "shadow macros must follow inner doc comments:\n{injected}");
    assert!(injected.contains("macro_rules! include_bytes"));
    syn::parse_file(&injected).expect("injected source remains valid Rust");
}

#[test]
fn detects_not_test_cfg_tokens_without_matching_comments_or_lint_attrs() {
    assert!(contains_cfg_not_test("#[cfg(not(test))] mod only;"));
    assert!(contains_cfg_not_test("#[cfg(all(not(/*comment*/ test), unix))] mod only;"));
    assert!(contains_cfg_not_test("#[cfg_attr(not(test), path = \"local.rs\")] mod only;"));
    assert!(!contains_cfg_not_test("#![cfg_attr(not(test), deny(clippy::print_stdout))]\nfn f() {}"));
    assert!(!contains_cfg_not_test("// #[cfg(not(test))]\nfn f() {}"));
}
