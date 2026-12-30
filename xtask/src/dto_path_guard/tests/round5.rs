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

//! Regression tests for the third adversarial review round.
//!
//! Responsible for: fake stringify shadow detection, cross-file metavariable macro invocation
//! expansion, exact macro arm selection for multi-token fragments, blocked local root aliases,
//! unknown glob preservation of crate aliases, crate-qualified multi-segment aliases, #[path]
//! module alias propagation, and cfg(test) macro shadow polarity. NOT responsible for: end-to-end
//! rustc/ Cargo fixtures (covered by scripts/test_dto_packaged_guard_round4_cases.py). Upstream:
//! `macro_guard.rs`, `macro_invocations.rs`, `macro_expand.rs`, `include_aliases.rs`,
//! `module_scope.rs`, and `build_includes.rs`. Downstream: `cargo test -p xtask`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::{IncludeTargets, collect_include_targets_for_target};
use super::super::cfg::plan_for_sources;
use super::super::cfg_polarity::TargetCfg;
use super::super::module_scope::module_alias_environments;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round5-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round5 temp root");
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
    fs::remove_dir_all(&root).expect("remove round5 temp root");
    targets
}

fn collect_targets(files: &[(&str, &str)]) -> IncludeTargets {
    collect_targets_with_target(files, &TargetCfg::default())
}

#[test]
fn fake_stringify_shadow_loses_bare_hash_exemption() {
    let import = vec![
        (
            "crates/types/src/lib.rs".to_string(),
            "use macros::stringify;\nstringify!(# foo);\n".to_string(),
        ),
        (
            "crates/types/src/macros.rs".to_string(),
            "macro_rules! stringify { ($($t:tt)*) => { $($t)* }; }\n".to_string(),
        ),
    ];
    let plan = plan_for_sources(&[], &import);
    assert!(
        plan.errors.iter().any(|error| error.contains("token-split attribute marker")),
        "{:?}",
        plan.errors
    );

    let exported = vec![
        ("crates/types/src/lib.rs".to_string(), "stringify!(# foo);\n".to_string()),
        (
            "crates/types/src/macros.rs".to_string(),
            "#[macro_export]\nmacro_rules! stringify { ($($t:tt)*) => { $($t)* }; }\n".to_string(),
        ),
    ];
    let plan = plan_for_sources(&[], &exported);
    assert!(
        plan.errors.iter().any(|error| error.contains("token-split attribute marker")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn cross_file_macro_use_metavariable_invocation_is_understood() {
    let sources = vec![
        (
            "crates/types/src/lib.rs".to_string(),
            "#[macro_use]\nmod macros;\nmacro_rules! load { ($p:literal) => { include_str!($p) }; }\n\
             pub const D: &str = emit!(load, \"../../../data.txt\");\n"
                .to_string(),
        ),
        (
            "crates/types/src/macros.rs".to_string(),
            "macro_rules! emit { ($m:ident, $p:literal) => { $m!($p) }; }\n".to_string(),
        ),
    ];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.errors.iter().all(|error| !error.contains("is never invoked")), "{:?}", plan.errors);
    assert!(
        plan.errors
            .iter()
            .all(|error| !error.contains("metavariable macro expansion")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn unselected_metavariable_arm_does_not_mark_macro_invoked() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! gate { (noop $a:ident) => {}; ($m:ident, $p:literal) => { $m!($p) }; }\n\
         macro_rules! load { ($p:literal) => { include_str!($p) }; }\n\
         gate!(noop load);\n"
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
fn macro_expr_fragment_respects_top_level_comma_rule_order() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! pick { ($e:expr) => { include_str!(\"../../../data_wrong.txt\") }; \
         ($a:literal, $b:literal) => { include_str!(\"../../../data_right.txt\") }; }\n\
         pub const D: &str = pick!(\"a\", \"b\");\n",
    )]);
    assert!(
        targets.data.contains_key("data_right.txt"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
    assert!(
        !targets.data.contains_key("data_wrong.txt"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn root_alias_to_blocked_local_module_resolves_local_macro() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod core {\n\
         macro_rules! fake { ($p:literal) => { include_str!(\"../../../data2.txt\") }; }\n\
         pub(crate) use fake as include_str;\n\
         }\n\
         use core as std;\n\
         pub const D: &str = std::include_str!(\"x\");\n",
    )]);
    assert!(targets.data.contains_key("data2.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    assert!(!targets.data.contains_key("x"), "{:?}", targets.data.keys().collect::<Vec<_>>());
}

#[test]
fn unknown_glob_preserves_crate_qualified_alias() {
    let files = [
        ("crates/consumer/src/lib.rs", "pub use std::include_str as load;\nmod child;\n"),
        (
            "crates/consumer/src/child.rs",
            "use std::collections::*;\npub const D: &str = crate::load!(\"../../../data.txt\");\n",
        ),
    ];
    let targets = collect_targets(&files);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    let env_files = vec![
        (files[0].0.to_string(), files[0].1.to_string()),
        (files[1].0.to_string(), files[1].1.to_string()),
    ];
    let envs = module_alias_environments(&env_files);
    assert_eq!(
        envs.get("crates/consumer/src/child.rs")
            .and_then(|env| env.get("crate::load"))
            .map(String::as_str),
        Some("include_str")
    );
}

#[test]
fn crate_qualified_inline_module_alias_reaches_children() {
    let files = [
        ("crates/consumer/src/lib.rs", "mod m { pub use std::include_str as load; }\nmod child;\n"),
        (
            "crates/consumer/src/child.rs",
            "pub const D: &str = crate::m::load!(\"../../../data.txt\");\n",
        ),
    ];
    let targets = collect_targets(&files);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    let env_files = vec![
        (files[0].0.to_string(), files[0].1.to_string()),
        (files[1].0.to_string(), files[1].1.to_string()),
    ];
    let envs = module_alias_environments(&env_files);
    assert_eq!(
        envs.get("crates/consumer/src/child.rs")
            .and_then(|env| env.get("crate::m::load"))
            .map(String::as_str),
        Some("include_str")
    );
}

#[test]
fn path_attribute_module_receives_crate_alias_environment() {
    let files = [
        (
            "crates/consumer/src/lib.rs",
            "pub use std::include_str as load;\n#[path = \"other.rs\"]\nmod child;\n",
        ),
        (
            "crates/consumer/src/other.rs",
            "pub const D: &str = crate::load!(\"../../../data.txt\");\n",
        ),
    ];
    let targets = collect_targets(&files);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    let env_files = vec![
        (files[0].0.to_string(), files[0].1.to_string()),
        (files[1].0.to_string(), files[1].1.to_string()),
    ];
    let envs = module_alias_environments(&env_files);
    assert_eq!(
        envs.get("crates/consumer/src/other.rs")
            .and_then(|env| env.get("crate::load"))
            .map(String::as_str),
        Some("include_str")
    );
}

#[test]
fn cfg_test_macro_shadows_do_not_suppress_normal_includes() {
    let unix = TargetCfg::parse("unix\ntarget_os=\"macos\"\n");
    let local = collect_targets_with_target(
        &[(
            "crates/consumer/src/lib.rs",
            "#[cfg(test)]\nmacro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n\
             pub const D: &str = include_str!(\"../../../data.txt\");\n",
        )],
        &unix,
    );
    assert!(local.data.contains_key("data.txt"), "{:?}", local.data.keys().collect::<Vec<_>>());

    let macro_use = collect_targets_with_target(
        &[
            (
                "crates/consumer/src/lib.rs",
                "#[cfg(test)]\n#[macro_use]\nmod helper;\n\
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
