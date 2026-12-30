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

//! Regression tests for the sixth adversarial review round.
//!
//! Responsible for: support-source macro guard errors, rustc-faithful empty `vis` and negative
//! boolean literal fragments, template macro alias trust, cfg_attr proc-macro export detection,
//! qualified/imported local macro resolution, and package-specific TOML profile table isolation.
//! NOT responsible for: end-to-end Cargo fixtures (covered by
//! scripts/test_dto_packaged_guard_round8_cases.py). Upstream: `cfg.rs`, `macro_guard.rs`,
//! `macro_expand.rs`, `macro_template.rs`, `build_includes.rs`, and `profile_cfgs.rs`.
//! Downstream: `cargo test -p xtask`.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::{IncludeTargets, collect_include_targets_for_target};
use super::super::cfg::plan_for_sources;
use super::super::cfg_polarity::TargetCfg;
use super::super::macro_guard::{collect_macro_guard_facts, macro_path_synthesis_error};
use super::super::macro_template::workspace_template_shadows;
use super::super::profile_cfgs::profile_debug_assertions;
use super::super::rust_source::tokenize;
use super::super::source_scan::SourceHints;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round8-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round8 temp root");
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
    fs::remove_dir_all(&root).expect("remove round8 temp root");
    targets
}

#[test]
fn support_macro_rules_bodies_fail_closed() {
    let sources = vec![(
        "fuzz/support/shared.rs".to_string(),
        "macro_rules! load { ($p:literal) => { include!($p); }; }\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.errors
            .iter()
            .any(|error| error.contains("include! inside a macro_rules! body")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn empty_vis_only_matches_before_following_patterns_and_negative_bools_are_literals() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! load { ($v:vis $x:ident) => { include_str!(\"../../../data.txt\") }; }\n\
         pub const D: &str = load!(foo);\n",
    )]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! load {\n\
         ($l:literal) => { include_str!(\"../../../outside.txt\") };\n\
         ($($t:tt)*) => { include_str!(\"../../../data.txt\") };\n\
         }\npub const D: &str = load!(-true);\n",
    )]);
    assert!(targets.data.contains_key("outside.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
}

#[test]
fn trusted_template_aliases_and_cfg_attr_proc_macro_exports() {
    let source = "use quote::quote as q;\nfn f() { let x = 1; let _ = q!(#x); }\n";
    let tokens = tokenize(source).expect("tokenize alias source");
    let facts = collect_macro_guard_facts(&[], &HashSet::new());
    assert!(macro_path_synthesis_error(&tokens, SourceHints::scan(source), &facts).is_none());

    let untrusted = "use evil::quote as q;\nfn f() { let _ = q!(#x); }\n";
    let tokens = tokenize(untrusted).expect("tokenize untrusted alias");
    assert!(
        macro_path_synthesis_error(&tokens, SourceHints::scan(untrusted), &facts)
            .is_some_and(|detail| detail.contains("token-split attribute marker"))
    );

    let root = temp_root("proc");
    let proc_source = root.join("crates/proc/src/lib.rs");
    fs::create_dir_all(proc_source.parent().expect("proc parent")).expect("create proc source");
    fs::write(
        &proc_source,
        "#[cfg_attr(unix, proc_macro)]\npub fn parse_quote(_input: TokenStream) -> TokenStream { TokenStream::new() }\n",
    )
    .expect("write proc source");
    let shadows = workspace_template_shadows(&root, &[], &["crates/proc/src/lib.rs".to_string()]);
    assert!(shadows.contains("parse_quote"), "{shadows:?}");
    fs::remove_dir_all(&root).expect("remove round8 proc root");
}

#[test]
fn imported_and_qualified_local_macros_resolve_in_static_scan() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod m {\n    macro_rules! load { ($p:literal) => { include_str!($p) }; }\n    pub(crate) use load;\n}\n\
         use m::load;\npub const D: &str = load!(\"../../../data.txt\");\n",
    )]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod m {\n    macro_rules! load { ($p:literal) => { include_str!($p) }; }\n    pub(crate) use load;\n}\n\
         pub const D: &str = crate::m::load!(\"../../../data.txt\");\n",
    )]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
}

#[test]
fn package_specific_profile_tables_do_not_override_workspace_profiles() {
    let root = temp_root("profile");
    let deps = root.join("target/debug/deps");
    fs::create_dir_all(&deps).expect("create profile deps");
    fs::write(
        root.join("Cargo.toml"),
        "[profile.dev]\ndebug-assertions = true\n[profile.dev.package.\"*\"]\ndebug-assertions = false\n",
    )
    .expect("write package profile manifest");
    assert!(profile_debug_assertions(&root, &deps));
    fs::remove_dir_all(&root).expect("remove round8 profile root");
}
