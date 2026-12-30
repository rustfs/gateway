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

//! Regression tests for the fourth adversarial review round.
//!
//! Responsible for: syn-backed macro fragment matching and rule selection, non-root #[path]
//! module bases, inline-module #[macro_use] resolution, unselected macro arm invocation tracking,
//! cross-crate template macro shadows, cfg(test) polarity reachability, and single-quoted TOML
//! profile inheritance. NOT responsible for: end-to-end rustc/Cargo fixtures (covered by
//! scripts/test_dto_packaged_guard_round6_cases.py). Upstream: `macro_expand.rs`,
//! `build_includes.rs`, `macro_guard.rs`, `macro_template.rs`, and `profile_cfgs.rs`. Downstream:
//! `cargo test -p xtask`.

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
    let root = std::env::temp_dir().join(format!("dto-round6-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round6 temp root");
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
    fs::remove_dir_all(&root).expect("remove round6 temp root");
    targets
}

fn collect_targets(files: &[(&str, &str)]) -> IncludeTargets {
    collect_targets_with_target(files, &TargetCfg::default())
}

#[test]
fn macro_fragments_match_generics_and_reject_invalid_exprs() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! pick { ($p:path) => { include_str!(\"../../../data.txt\") }; }\n\
         pub const D: &str = pick!(Foo<A, B>);\n",
    )]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! pick {\n\
         ($e:expr) => { include_str!(\"../../../wrong.txt\") };\n\
         ($($t:tt)*) => { include_str!(\"../../../right.txt\") };\n\
         }\n\
         pub const D: &str = pick!(a b);\n",
    )]);
    assert!(targets.data.contains_key("right.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    assert!(!targets.data.contains_key("wrong.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
}

#[test]
fn non_root_path_attributes_use_the_file_directory_and_inline_module_bases() {
    let targets = collect_targets(&[
        ("crates/consumer/src/lib.rs", "pub use std::include_str as load;\nmod a;\n"),
        ("crates/consumer/src/a.rs", "#[path = \"other.rs\"]\nmod child;\n"),
        (
            "crates/consumer/src/other.rs",
            "pub const D: &str = crate::load!(\"../../../data.txt\");\n",
        ),
    ]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    let targets = super::super::path_targets::collect_path_attribute_targets(
        "mod inline { #[path = \"deep.rs\"] mod child; }\n",
        "crates/consumer/src/lib.rs",
    )
    .expect("collect inline path targets");
    assert!(targets.contains(&"crates/consumer/src/inline/deep.rs".to_string()), "{targets:?}");
}

#[test]
fn inline_module_macro_use_resolves_out_of_line_macros() {
    let sources = vec![
        (
            "crates/consumer/src/lib.rs".to_string(),
            "mod outer {\n    #[macro_use]\n    mod macros;\n    pub const D: &str = emit!(load, \"../../../data.txt\");\n}\n"
                .to_string(),
        ),
        (
            "crates/consumer/src/outer/macros.rs".to_string(),
            "macro_rules! load { ($p:literal) => { include_str!($p) }; }\n\
             macro_rules! emit { ($m:ident, $p:literal) => { $m!($p) }; }\n"
                .to_string(),
        ),
    ];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.errors.is_empty(), "{:?}", plan.errors);

    let targets = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "mod outer { #[macro_use] mod macros; pub const D: &str = emit!(load, \"../../../data.txt\"); }\n",
        ),
        (
            "crates/consumer/src/outer/macros.rs",
            "macro_rules! load { ($p:literal) => { include_str!($p) }; }\n\
             macro_rules! emit { ($m:ident, $p:literal) => { $m!($p) }; }\n",
        ),
    ]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
}

#[test]
fn unselected_macro_arms_do_not_mark_direct_invocations() {
    let sources = vec![(
        "crates/consumer/src/lib.rs".to_string(),
        "macro_rules! gate { (yes) => {}; (no $a:ident) => { load!(\"x\"); }; }\n\
         macro_rules! load { ($p:literal) => { include_str!($p) }; }\n\
         gate!(yes);\n"
            .to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.errors
            .iter()
            .any(|error| error.contains("macro_rules! load is never invoked")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn qualified_cross_crate_template_macros_and_package_names_lose_trust() {
    let root = temp_root("workspace");
    let helper = root.join("crates/helper/src/lib.rs");
    fs::create_dir_all(helper.parent().expect("helper parent")).expect("create helper source");
    fs::write(&helper, "#[macro_export]\nmacro_rules! stringify { ($($t:tt)*) => { $($t)* }; }\n").expect("write helper source");
    let shadows = workspace_template_shadows(&root, &["quote".to_string()], &["crates/helper/src/lib.rs".to_string()]);
    assert!(shadows.contains("stringify"), "{shadows:?}");
    assert!(shadows.contains("quote"), "{shadows:?}");
    assert!(shadows.contains("quote_spanned"), "{shadows:?}");

    let consumer = "fixture_helper::stringify!(# foo);\n";
    let tokens = tokenize(consumer).expect("tokenize consumer");
    let facts = collect_macro_guard_facts(&[], &shadows);
    let error = macro_path_synthesis_error(&tokens, SourceHints::scan(consumer), &facts);
    assert!(error.is_some_and(|detail| detail.contains("token-split attribute marker")), "{error:?}");
    fs::remove_dir_all(&root).expect("remove round6 workspace root");
}

#[test]
fn cfg_test_shadows_and_reachability_follow_build_polarity() {
    let targets = collect_targets(&[
        ("crates/consumer/src/lib.rs", "mod tests;\n"),
        (
            "crates/consumer/src/tests.rs",
            "#[cfg(test)]\nmacro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n\
             pub const D: &str = include_str!(\"../../../data.txt\");\n",
        ),
    ]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[
        ("crates/consumer/src/lib.rs", "#[cfg(test)]\nmod tests;\n"),
        (
            "crates/consumer/src/tests.rs",
            "#[cfg(not(test))] pub const D: &str = include_str!(\"../../../outside.txt\");\n",
        ),
    ]);
    assert!(!targets.data.contains_key("outside.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "#[cfg(test)]\n#[macro_use]\nmod helper;\n\
             #[cfg(test)]\ninclude!(\"../../../generated/evil.rs\");\n",
        ),
        ("crates/consumer/src/helper.rs", "macro_rules! include { ($($t:tt)*) => {}; }\n"),
    ]);
    assert!(
        !targets.code.contains_key("generated/evil.rs"),
        "{:?}",
        targets.code.keys().collect::<Vec<_>>()
    );
}

#[test]
fn profile_inheritance_accepts_single_quoted_toml_strings() {
    let root = temp_root("profile");
    let deps = root.join("target/custom/deps");
    fs::create_dir_all(&deps).expect("create profile deps");
    fs::write(root.join("Cargo.toml"), "[profile.custom]\ninherits = 'release'\n").expect("write profile manifest");
    assert!(!profile_debug_assertions(&root, &deps));
    fs::write(root.join("Cargo.toml"), "[profile.custom]\ninherits = 'dev'\n").expect("rewrite profile manifest");
    assert!(profile_debug_assertions(&root, &deps));
    fs::remove_dir_all(&root).expect("remove round6 profile root");
}
