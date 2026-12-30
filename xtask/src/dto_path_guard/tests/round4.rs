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

//! Regression tests for the second adversarial review round.
//!
//! Responsible for: cfg_attr macro_export/macro_use emission, blocked std aliases, transitive module
//! alias environments, cross-file module reexports/globs/crate aliases, gate-aware macro_use names,
//! multi-token macro fragments, deferred invocation alias checks, literal attributed modules,
//! stringify bare hashes, and custom cfg/debug-assertions target facts. NOT responsible for:
//! end-to-end rustc probes or Cargo fingerprint integration. Upstream: `include_aliases.rs`,
//! `build_includes.rs`, `macro_expand.rs`, `macro_guard.rs`, `cfg.rs`, `cfg_polarity.rs`, and
//! `source_scan.rs`. Downstream: `cargo test -p xtask`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::{IncludeTargets, collect_include_targets_for_target};
use super::super::cfg::plan_for_sources;
use super::super::cfg_polarity::TargetCfg;
use super::super::module_scope::module_alias_environments;
use super::super::source_scan::SourceHints;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round4-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round4 temp root");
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
    fs::remove_dir_all(&root).expect("remove round4 temp root");
    targets
}

fn collect_targets(files: &[(&str, &str)]) -> IncludeTargets {
    collect_targets_with_target(files, &TargetCfg::default())
}

#[test]
fn cfg_attr_dead_payload_does_not_export_macro_or_macro_use() {
    let unix = TargetCfg::parse("unix\ntarget_os=\"macos\"\ntarget_family=\"unix\"\n");
    let export = collect_targets_with_target(
        &[(
            "crates/consumer/src/lib.rs",
            "pub const D: &str = include_str!(\"../../../data.txt\");\n\
             #[cfg_attr(windows, macro_export)]\nmacro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n",
        )],
        &unix,
    );
    assert!(export.data.contains_key("data.txt"), "{:?}", export.data.keys().collect::<Vec<_>>());

    let dead_any = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "pub const D: &str = include_str!(\"../../../dead_any.txt\");\n\
         #[cfg_attr(any(), macro_export)]\nmacro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n",
    )]);
    assert!(
        dead_any.data.contains_key("dead_any.txt"),
        "{:?}",
        dead_any.data.keys().collect::<Vec<_>>()
    );

    let macro_use = collect_targets_with_target(
        &[
            (
                "crates/consumer/src/lib.rs",
                "#[cfg_attr(windows, macro_use)]\nmod helper;\n\
                 pub const D: &str = include_str!(\"../../../helper_data.txt\");\n",
            ),
            ("crates/consumer/src/helper.rs", "macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n"),
        ],
        &unix,
    );
    assert!(
        macro_use.data.contains_key("helper_data.txt"),
        "{:?}",
        macro_use.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn blocked_std_root_alias_is_not_trusted() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod foo {\n\
         macro_rules! fake_str { ($p:literal) => { include_str!(\"../../../data2.txt\") }; }\n\
         pub(crate) use fake_str;\n\
         pub(crate) use fake_str as include_str;\n\
         }\n\
         use crate::foo as std;\n\
         pub const D: &str = std::include_str!(\"../../../data.txt\");\n",
    )]);
    assert!(!targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
}

#[test]
fn module_alias_environments_propagate_transitively() {
    let files = vec![
        (
            "crates/consumer/src/lib.rs".to_string(),
            "pub use std::include_str as load;\nmod child;\n".to_string(),
        ),
        ("crates/consumer/src/child.rs".to_string(), "pub mod grandchild;\n".to_string()),
        (
            "crates/consumer/src/child/grandchild.rs".to_string(),
            "pub const X: &str = super::super::load!(\"../../../../data.txt\");\n".to_string(),
        ),
    ];
    let envs = module_alias_environments(&files);
    let grandchild = envs.get("crates/consumer/src/child/grandchild.rs").expect("grandchild env");
    assert_eq!(
        grandchild.get("super::super::load").map(String::as_str),
        Some("include_str"),
        "{grandchild:?}"
    );
}

#[test]
fn cross_file_module_reexports_globs_and_crate_aliases_resolve() {
    let reexport = collect_targets(&[
        (
            "crates/types/src/lib.rs",
            "mod helpers;\npub const D: &str = helpers::load!(\"../../../data.txt\");\n",
        ),
        ("crates/types/src/helpers.rs", "pub use std::include_str as load;\n"),
    ]);
    assert!(reexport.data.contains_key("data.txt"), "{:?}", reexport.data.keys().collect::<Vec<_>>());

    let crate_alias = collect_targets(&[
        ("crates/types/src/lib.rs", "pub use std::include_str as load;\nmod child;\n"),
        (
            "crates/types/src/child.rs",
            "pub const D: &str = crate::load!(\"../../../crate_data.txt\");\n",
        ),
    ]);
    assert!(
        crate_alias.data.contains_key("crate_data.txt"),
        "{:?}",
        crate_alias.data.keys().collect::<Vec<_>>()
    );

    let glob = collect_targets(&[(
        "crates/types/src/lib.rs",
        "mod m { pub(crate) use std::include_str as load; }\n\
         use crate::m::*;\npub const D: &str = load!(\"../../../glob_data.txt\");\n",
    )]);
    assert!(glob.data.contains_key("glob_data.txt"), "{:?}", glob.data.keys().collect::<Vec<_>>());

    let chain = collect_targets(&[(
        "crates/types/src/lib.rs",
        "pub use std::include_str as load;\nuse crate::load as l2;\n\
         pub const D: &str = l2!(\"../../../chain_data.txt\");\n",
    )]);
    assert!(chain.data.contains_key("chain_data.txt"), "{:?}", chain.data.keys().collect::<Vec<_>>());

    let child_glob = collect_targets(&[
        ("crates/types/src/lib.rs", "pub use std::include_str as load;\nmod child;\n"),
        (
            "crates/types/src/child.rs",
            "use super::*;\npub const D: &str = load!(\"../../../child_glob.txt\");\n",
        ),
    ]);
    assert!(
        child_glob.data.contains_key("child_glob.txt"),
        "{:?}",
        child_glob.data.keys().collect::<Vec<_>>()
    );

    let super_root = collect_targets(&[
        ("crates/types/src/lib.rs", "pub use std as s;\nmod child;\n"),
        (
            "crates/types/src/child.rs",
            "pub const D: &str = super::s::include_str!(\"../../../super_data.txt\");\n",
        ),
    ]);
    assert!(
        super_root.data.contains_key("super_data.txt"),
        "{:?}",
        super_root.data.keys().collect::<Vec<_>>()
    );

    assert!(
        SourceHints::scan("super::\u{85}load!(\"x\");\n").qualified_macro_invocation,
        "Unicode whitespace must not hide a qualified macro invocation"
    );
}

#[test]
fn macro_use_names_ignore_dead_and_function_local_definitions() {
    let dead = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "#[macro_use]\nmod helper;\npub const D: &str = include_str!(\"../../../dead_helper.txt\");\n",
        ),
        (
            "crates/consumer/src/helper.rs",
            "#[cfg(any())]\nmacro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n",
        ),
    ]);
    assert!(dead.data.contains_key("dead_helper.txt"), "{:?}", dead.data.keys().collect::<Vec<_>>());

    let local = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "#[macro_use]\nmod helper;\npub const D: &str = include_str!(\"../../../local_helper.txt\");\n",
        ),
        (
            "crates/consumer/src/helper.rs",
            "pub fn f() {\n    macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n}\n",
        ),
    ]);
    assert!(local.data.contains_key("local_helper.txt"), "{:?}", local.data.keys().collect::<Vec<_>>());
}

#[test]
fn macro_expansion_matches_multitoken_expr_fragments() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! load { ($e:expr) => { include_str!($e) }; }\n\
         pub const D: &str = load!(concat!(\"../../../data.\", \"txt\"));\n",
    )]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
}

#[test]
fn deferred_macro_checks_resolve_aliases_and_metavariable_invocations() {
    let alias = "macro_rules! load { ($p:literal) => { include_str!($p) }; }\n\
                 use load as l;\npub const D: &str = l!(\"../../../data.txt\");\n";
    let plan = plan_for_sources(&[], &[("crates/types/src/lib.rs".to_string(), alias.to_string())]);
    assert!(!plan.errors.iter().any(|error| error.contains("is never invoked")), "{:?}", plan.errors);
    let targets = collect_targets(&[("crates/consumer/src/lib.rs", alias)]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    let meta = "macro_rules! emit { ($m:ident, $p:literal) => { $m!($p) }; }\n\
                macro_rules! load { ($p:literal) => { include_str!($p) }; }\n\
                emit!(load, \"../../../meta_data.txt\");\n";
    let plan = plan_for_sources(&[], &[("crates/types/src/lib.rs".to_string(), meta.to_string())]);
    assert!(!plan.errors.iter().any(|error| error.contains("is never invoked")), "{:?}", plan.errors);
}

#[test]
fn literal_attributed_module_and_stringify_hash_are_allowed() {
    let module = "macro_rules! helpers { () => { #[allow(dead_code)] mod inner { pub fn f() {} } }; }\n\
                  pub fn ok() {}\n";
    let plan = plan_for_sources(&[], &[("crates/types/src/lib.rs".to_string(), module.to_string())]);
    assert!(
        !plan.errors.iter().any(|error| error.contains("metavariable-built attribute")),
        "{:?}",
        plan.errors
    );

    let stringify = "pub const S: &str = stringify!(#foo);\n";
    let plan = plan_for_sources(&[], &[("crates/types/src/lib.rs".to_string(), stringify.to_string())]);
    assert!(
        !plan.errors.iter().any(|error| error.contains("token-split attribute marker")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn custom_cfg_and_release_debug_assertions_resolve_includes() {
    let mut no_debug = TargetCfg::parse("unix\ntarget_os=\"macos\"\n");
    no_debug.set_debug_assertions(false);
    let release = collect_targets_with_target(
        &[(
            "crates/consumer/src/lib.rs",
            "#[cfg(not(debug_assertions))] pub const D: &str = include_str!(\"../../../release.txt\");\n",
        )],
        &no_debug,
    );
    assert!(release.data.contains_key("release.txt"), "{:?}", release.data.keys().collect::<Vec<_>>());

    let mut custom = TargetCfg::parse("unix\ntarget_os=\"macos\"\n");
    custom.set_crate_extra_cfgs("crates/consumer", ["custom_cfg".to_string()].into_iter().collect(), Default::default());
    let custom_targets = collect_targets_with_target(
        &[(
            "crates/consumer/src/lib.rs",
            "#[cfg(custom_cfg)] pub const D: &str = include_str!(\"../../../custom.txt\");\n",
        )],
        &custom,
    );
    assert!(
        custom_targets.data.contains_key("custom.txt"),
        "{:?}",
        custom_targets.data.keys().collect::<Vec<_>>()
    );
}
