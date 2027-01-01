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

//! Regression tests for the fifth adversarial review round.
//!
//! Responsible for: template root aliases and proc-macro exports, extra/support template scan
//! inputs, crate-root module directories, cfg(test) macro_export polarity, rustc-faithful macro
//! fragments, repetition and fragment size caps, grouped use aliases, and dotted TOML profile
//! keys. NOT responsible for: end-to-end Cargo fixtures (covered by
//! scripts/test_dto_packaged_guard_round7_cases.py). Upstream: `macro_template.rs`,
//! `module_scope.rs`, `macro_expand.rs`, `static_targets.rs`, `macro_invocations.rs`, and
//! `profile_cfgs.rs`. Downstream: `cargo test -p xtask`.

use std::collections::HashSet;
use std::fs;

use super::super::macro_guard::{collect_macro_guard_facts, macro_path_synthesis_error};
use super::super::macro_template::workspace_template_shadows;
use super::super::module_scope::{file_module_dir, is_crate_root_file};
use super::super::profile_cfgs::profile_debug_assertions;
use super::super::rust_source::tokenize;
use super::super::source_scan::SourceHints;
use super::support::{collect_targets, temp_root};

#[test]
fn template_root_aliases_and_proc_macro_exports_lose_trust() {
    let root = temp_root("proc");
    let proc_source = root.join("crates/proc/src/lib.rs");
    fs::create_dir_all(proc_source.parent().expect("proc parent")).expect("create proc source");
    fs::write(
        &proc_source,
        "#[proc_macro]\npub fn parse_quote(_input: TokenStream) -> TokenStream { TokenStream::new() }\n",
    )
    .expect("write proc source");
    let shadows = workspace_template_shadows(&root, &[], &["crates/proc/src/lib.rs".to_string()]);
    assert!(shadows.contains("parse_quote"), "{shadows:?}");
    fs::remove_dir_all(&root).expect("remove round7 proc root");

    let consumer = "use fixture_proc as syn;\nsyn::parse_quote!(# foo);\n";
    let tokens = tokenize(consumer).expect("tokenize consumer");
    let facts = collect_macro_guard_facts(&[], &HashSet::new());
    let error = macro_path_synthesis_error(&tokens, SourceHints::scan(consumer), &facts);
    assert!(error.is_some_and(|detail| detail.contains("token-split attribute marker")), "{error:?}");
}

#[test]
fn workspace_template_scan_includes_extra_and_support_sources() {
    let root = temp_root("scan");
    for relative in ["crates/helper/src/macros.inc", "fuzz/support/helper.rs"] {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("source parent")).expect("create source parent");
        fs::write(&path, "#[macro_export]\nmacro_rules! stringify { ($($t:tt)*) => { $($t)* }; }\n")
            .expect("write shadow source");
    }
    let shadows = workspace_template_shadows(
        &root,
        &[],
        &[
            "crates/helper/src/macros.inc".to_string(),
            "fuzz/support/helper.rs".to_string(),
        ],
    );
    assert!(shadows.contains("stringify"), "{shadows:?}");
    fs::remove_dir_all(&root).expect("remove round7 scan root");
}

#[test]
fn crate_root_module_directories_cover_tests_examples_bins_and_build_scripts() {
    for (path, expected) in [
        ("crates/consumer/tests/foo.rs", "crates/consumer/tests"),
        ("crates/consumer/tests/common/mod.rs", "crates/consumer/tests/common"),
        ("crates/consumer/examples/foo.rs", "crates/consumer/examples"),
        ("crates/consumer/benches/foo.rs", "crates/consumer/benches"),
        ("crates/consumer/src/bin/foo.rs", "crates/consumer/src/bin"),
        ("crates/consumer/src/bin/foo/main.rs", "crates/consumer/src/bin/foo"),
        ("crates/consumer/build.rs", "crates/consumer"),
    ] {
        assert_eq!(file_module_dir(path), expected, "{path}");
    }
    for path in [
        "crates/consumer/tests/foo.rs",
        "crates/consumer/examples/foo.rs",
        "crates/consumer/benches/foo.rs",
        "crates/consumer/src/bin/foo.rs",
        "crates/consumer/build.rs",
        "crates/consumer/src/lib.rs",
    ] {
        assert!(is_crate_root_file(path), "{path}");
    }
}

#[test]
fn rustc_faithful_macro_fragments_and_large_repetitions() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! pick { ($l:literal) => { include_str!(\"../../../outside.txt\") }; ($($t:tt)*) => { include_str!(\"../../../data.txt\") }; }\npub const D: &str = pick!(true);\n",
    )]);
    assert!(targets.data.contains_key("outside.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    for (name, arms) in [
        (
            "ident underscore",
            "($i:ident) => { include_str!(\"../../../outside.txt\") }; ($($t:tt)*) => { include_str!(\"../../../data.txt\") };",
        ),
        (
            "lifetime bare ident",
            "($l:lifetime) => { include_str!(\"../../../outside.txt\") }; ($($t:tt)*) => { include_str!(\"../../../data.txt\") };",
        ),
        (
            "expr underscore",
            "($x:expr) => { include_str!(\"../../../outside.txt\") }; ($($t:tt)*) => { include_str!(\"../../../data.txt\") };",
        ),
        (
            "empty vis",
            "($x:vis) => { include_str!(\"../../../outside.txt\") }; ($($t:tt)*) => { include_str!(\"../../../data.txt\") };",
        ),
        (
            "let with semicolon",
            "($x:stmt) => { include_str!(\"../../../outside.txt\") }; ($($t:tt)*) => { include_str!(\"../../../data.txt\") };",
        ),
    ] {
        let invocation = match name {
            "empty vis" => "pick!()",
            "let with semicolon" => "pick!(let x = 1;)",
            "lifetime bare ident" => "pick!(foo)",
            _ => "pick!(_)",
        };
        let source = format!("macro_rules! pick {{ {arms} }}\npub const D: &str = {invocation};\n");
        let targets = collect_targets(&[("crates/consumer/src/lib.rs", source.as_str())]);
        assert!(
            targets.data.contains_key("data.txt"),
            "{name}: {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
        assert!(
            !targets.data.contains_key("outside.txt"),
            "{name}: {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
    }

    let items = (0..40)
        .map(|index| format!("pub const C{index}: i32 = {index};"))
        .collect::<Vec<_>>()
        .join(" ");
    let source = format!(
        "macro_rules! wrap {{ ($($t:tt)*) => {{ $($t)* }}; }}\nwrap!({items} pub const D: &str = include_str!(\"../../../outside.txt\"););\n"
    );
    let targets = collect_targets(&[("crates/consumer/src/lib.rs", source.as_str())]);
    assert!(targets.data.contains_key("outside.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    let chain = (0..300).map(|_| "true").collect::<Vec<_>>().join(" && ");
    let source = format!(
        "macro_rules! wrap {{ ($e:expr) => {{ $e }}; }}\npub const D: bool = wrap!({chain} && include_str!(\"../../../outside.txt\").is_empty());\n"
    );
    let targets = collect_targets(&[("crates/consumer/src/lib.rs", source.as_str())]);
    assert!(targets.data.contains_key("outside.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
}

#[test]
fn grouped_use_alias_resolves_local_macros_and_cfg_test_macro_export_is_polarity_aware() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod m {\n    macro_rules! load { ($p:literal) => { include_str!($p) }; }\n    pub(crate) use load;\n}\n\
         use m::{load as l};\npub const D: &str = l!(\"../../../data.txt\");\n",
    )]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "mod helper;\ninclude!(\"../../../generated/contract.rs\");\n",
        ),
        (
            "crates/consumer/src/helper.rs",
            "#[cfg(test)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
        ),
    ]);
    assert!(
        targets.code.contains_key("generated/contract.rs"),
        "{:?}",
        targets.code.keys().collect::<Vec<_>>()
    );
}

#[test]
fn dotted_profile_keys_parse_debug_assertions() {
    let root = temp_root("dotted-profile");
    let deps = root.join("target/custom/deps");
    fs::create_dir_all(&deps).expect("create profile deps");
    fs::write(root.join("Cargo.toml"), "profile.custom.inherits = 'release'\n").expect("write dotted profile manifest");
    assert!(!profile_debug_assertions(&root, &deps));
    fs::remove_dir_all(&root).expect("remove round7 dotted profile root");
}
