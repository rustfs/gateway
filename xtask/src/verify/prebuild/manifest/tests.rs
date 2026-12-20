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

//! Unit contracts for Cargo manifest custom-harness parsing.
//!
//! Responsible for: verifying TOML syntax handling, target-kind isolation, and fail-closed
//! rejection of malformed or ambiguous harness declarations.
//! NOT responsible for: spawning Cargo or warming compiled test binaries.
//! Upstream: `super`. Downstream: the xtask unit-test runner.

use super::*;

#[test]
fn parses_all_target_sections_and_isolates_kinds() {
    let manifest = r#"
[package]
name = "demo-crate"
edition.workspace = true

[lib]
harness = false

[[bin]]
name = "demo-cli"
harness = false

[[bin]]
name = "standard-cli"

[[test]]
name = "alloc_probe"
harness = false # custom allocator main

[[test]]
name = "shared_name"

[[bench]]
name = "shared_name"
harness = false

[[example]]
name = "custom_example"
harness = false

[target.'cfg(unix)'.dev-dependencies]
nix = { workspace = true, features = ["time"] }
"#;
    let harnesses = parse_custom_harnesses(manifest).expect("manifest must parse");
    assert!(harnesses.is_custom_harness(TargetKind::Lib, "demo_crate"));
    assert!(harnesses.is_custom_harness(TargetKind::Lib, "custom_lib_name"));
    assert!(harnesses.is_custom_harness(TargetKind::Bin, "demo-cli"));
    assert!(!harnesses.is_custom_harness(TargetKind::Bin, "standard-cli"));
    assert!(harnesses.is_custom_harness(TargetKind::Test, "alloc_probe"));
    assert!(!harnesses.is_custom_harness(TargetKind::Test, "shared_name"));
    assert!(harnesses.is_custom_harness(TargetKind::Bench, "shared_name"));
    assert!(harnesses.is_custom_harness(TargetKind::Example, "custom_example"));
}

#[test]
fn supports_dotted_keys_inline_tables_quoted_keys_bom_and_crlf() {
    let manifest = "\u{feff}lib.harness = false\r\ntest = [\r\n  { 'name' = 'inline_custom', \"harness\" = false },\r\n  { name = \"inline_std\", harness = true },\r\n]\r\n[package.metadata]\r\ncreated = 2026-12-19 15:00:00Z\r\nratio = 1.5e-2\r\nescaped = \"\\u0061\\U00000062\"\r\n";
    let harnesses = parse_custom_harnesses(manifest).expect("manifest must parse");
    assert!(harnesses.is_custom_harness(TargetKind::Lib, "any_lib"));
    assert!(harnesses.is_custom_harness(TargetKind::Test, "inline_custom"));
    assert!(!harnesses.is_custom_harness(TargetKind::Test, "inline_std"));
}

#[test]
fn n_multiline_strings_comments_and_subtables_never_create_false_custom_harnesses() {
    let manifest = r#"
[package]
name = "demo"
description = """
[[test]]
name = "integration"
harness = false
line-join \
  continues ""
trailing""""
double_trailing = """hello"""""
notes = '''
[lib]
harness = false
quoted''''
double_literal = '''hello'''''

[package.metadata.test]
harness = false

[lib]
path = "src/lib.rs"

[lib.extra]
harness = false

# [[test]]
# name = "integration"
# harness = false

[[test]]
name = "integration"
"#;
    let harnesses = parse_custom_harnesses(manifest).expect("manifest must parse");
    assert!(!harnesses.is_custom_harness(TargetKind::Lib, "demo"));
    assert!(!harnesses.is_custom_harness(TargetKind::Test, "integration"));
}

#[test]
fn n_malformed_or_ambiguous_harness_declarations_fail_closed() {
    for invalid in [
        "[[test]]\nharness = false\n",
        "[[test]]\nname = \"x\"\nharness = \"false\"\n",
        "[[test]]\nname = \"x\"\nharness = true\nharness = false\n",
        "[lib]\nharness = false garbage\n",
        "lib = true\n",
        "test = \"not-an-array\"\n",
        "[package\nname = \"broken\"\n",
        "[[test]]\nname = \"x\"\n[test]\nharness = false\n",
    ] {
        assert!(parse_custom_harnesses(invalid).is_err(), "must reject:\n{invalid}");
    }
}

#[test]
fn cargo_target_kind_classification_handles_library_variants_and_rejects_unknowns() {
    let owned = |items: &[&str]| items.iter().map(|item| (*item).to_owned()).collect::<Vec<_>>();
    assert_eq!(TargetKind::from_cargo_kinds(&owned(&["lib"])), Some(TargetKind::Lib));
    assert_eq!(TargetKind::from_cargo_kinds(&owned(&["proc-macro"])), Some(TargetKind::Lib));
    assert_eq!(TargetKind::from_cargo_kinds(&owned(&["lib", "cdylib"])), Some(TargetKind::Lib));
    assert_eq!(TargetKind::from_cargo_kinds(&owned(&["bin"])), Some(TargetKind::Bin));
    assert_eq!(TargetKind::from_cargo_kinds(&owned(&["test"])), Some(TargetKind::Test));
    assert_eq!(TargetKind::from_cargo_kinds(&owned(&["bench"])), Some(TargetKind::Bench));
    assert_eq!(TargetKind::from_cargo_kinds(&owned(&["example"])), Some(TargetKind::Example));
    assert_eq!(TargetKind::from_cargo_kinds(&owned(&[])), None);
    assert_eq!(TargetKind::from_cargo_kinds(&owned(&["custom-build"])), None);
    assert_eq!(TargetKind::from_cargo_kinds(&owned(&["bin", "test"])), None);
}
