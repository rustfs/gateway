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
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::{IncludeTargets, collect_include_targets_for_target};
use super::super::cfg_polarity::TargetCfg;
use super::super::macro_guard::{collect_macro_guard_facts, macro_path_synthesis_error};
use super::super::macro_template::workspace_template_shadows;
use super::super::module_scope::{file_module_dir, is_crate_root_file};
use super::super::profile_cfgs::profile_debug_assertions;
use super::super::rust_source::tokenize;
use super::super::source_scan::SourceHints;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round7-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round7 temp root");
    root
}

fn collect_targets(files: &[(&str, &str)]) -> IncludeTargets {
    let root = temp_root("includes");
    let mut sources = Vec::new();
    for (relative, content) in files {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("fixture parent")).expect("create fixture parent");
        fs::write(&path, content).expect("write fixture source");
        sources.push((*relative).to_string());
    }
    let targets =
        collect_include_targets_for_target(&root, sources.iter(), &TargetCfg::default()).expect("collect include targets");
    fs::remove_dir_all(&root).expect("remove round7 temp root");
    targets
}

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
    assert_eq!(file_module_dir("crates/consumer/tests/foo.rs"), "crates/consumer/tests");
    assert_eq!(file_module_dir("crates/consumer/tests/common/mod.rs"), "crates/consumer/tests/common");
    assert_eq!(file_module_dir("crates/consumer/examples/foo.rs"), "crates/consumer/examples");
    assert_eq!(file_module_dir("crates/consumer/benches/foo.rs"), "crates/consumer/benches");
    assert_eq!(file_module_dir("crates/consumer/src/bin/foo.rs"), "crates/consumer/src/bin");
    assert_eq!(file_module_dir("crates/consumer/src/bin/foo/main.rs"), "crates/consumer/src/bin/foo");
    assert_eq!(file_module_dir("crates/consumer/build.rs"), "crates/consumer");
    assert!(is_crate_root_file("crates/consumer/tests/foo.rs"));
    assert!(is_crate_root_file("crates/consumer/examples/foo.rs"));
    assert!(is_crate_root_file("crates/consumer/benches/foo.rs"));
    assert!(is_crate_root_file("crates/consumer/src/bin/foo.rs"));
    assert!(is_crate_root_file("crates/consumer/build.rs"));
    assert!(is_crate_root_file("crates/consumer/src/lib.rs"));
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
