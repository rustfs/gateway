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

//! Regression tests for the restart-cycle adversarial review round.
//!
//! Responsible for: cross-file textual macro scope, out-of-line macro_use names, cfg-aware use
//! aliases, module-qualified include macro paths, macro_export crate scoping and dead gates,
//! builtin target cfgs, and qualified include path macros. NOT responsible for: end-to-end rustc
//! fixtures or Cargo fingerprint integration. Upstream: `build_includes.rs`,
//! `include_aliases.rs`, `cfg_polarity.rs`, and `path_targets.rs`. Downstream: `cargo test -p
//! xtask`.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::{IncludeTargets, collect_include_targets_for_target};
use super::super::cfg_polarity::TargetCfg;
use super::super::path_targets::evaluate_include_path;
use super::super::rust_source::tokenize;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round3-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round3 temp root");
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
    fs::remove_dir_all(&root).expect("remove round3 temp root");
    targets
}

fn collect_targets(files: &[(&str, &str)]) -> IncludeTargets {
    collect_targets_with_target(files, &TargetCfg::default())
}

#[test]
fn parent_macro_shadows_propagate_to_out_of_line_children() {
    let data = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\nmod child;\n",
        ),
        (
            "crates/consumer/src/child.rs",
            "pub const FAKE: &str = include_str!(\"../../../outside.txt\");\n",
        ),
    ]);
    assert!(!data.data.contains_key("outside.txt"), "{:?}", data.data.keys().collect::<Vec<_>>());

    let code = collect_targets(&[
        ("crates/consumer/src/lib.rs", "macro_rules! include { ($($t:tt)*) => {}; }\nmod child;\n"),
        ("crates/consumer/src/child.rs", "include!(\"../../../generated/evil.rs\");\n"),
    ]);
    assert!(!code.code.contains_key("generated/evil.rs"), "{:?}", code.code.keys().collect::<Vec<_>>());

    let early = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "mod early;\nmacro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n\
             pub const ROOT_AFTER: &str = include_str!(\"../../../root_after.txt\");\n",
        ),
        (
            "crates/consumer/src/early.rs",
            "pub const EARLY: &str = include_str!(\"../../../early.txt\");\n",
        ),
    ]);
    assert!(early.data.contains_key("early.txt"), "{:?}", early.data.keys().collect::<Vec<_>>());
    assert!(!early.data.contains_key("root_after.txt"), "{:?}", early.data.keys().collect::<Vec<_>>());
}

#[test]
fn parent_macro_named_std_and_mod_std_do_not_shadow_child_stdlib_paths() {
    let macro_named = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "macro_rules! std { () => {}; }\nmod child;\n\
             pub const ROOT: &str = std::include_str!(\"../../../root.txt\");\n",
        ),
        (
            "crates/consumer/src/child.rs",
            "pub const CHILD: &str = std::include_str!(\"../../../child.txt\");\n",
        ),
    ]);
    for present in ["root.txt", "child.txt"] {
        assert!(
            macro_named.data.contains_key(present),
            "{present} missing from {:?}",
            macro_named.data.keys().collect::<Vec<_>>()
        );
    }

    let local_mod = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "mod std { macro_rules! include_str { ($($t:tt)*) => { \"\" }; } pub(crate) use include_str; }\n\
             mod child;\n",
        ),
        (
            "crates/consumer/src/child.rs",
            "pub const CHILD: &str = std::include_str!(\"../../../child_std.txt\");\n",
        ),
    ]);
    assert!(
        local_mod.data.contains_key("child_std.txt"),
        "{:?}",
        local_mod.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn super_alias_resolves_in_out_of_line_children() {
    let targets = collect_targets(&[
        ("crates/consumer/src/lib.rs", "pub use std::include_str as load;\nmod child;\n"),
        (
            "crates/consumer/src/child.rs",
            "pub const X: &str = super::load!(\"../../../outside.txt\");\n",
        ),
    ]);
    assert!(targets.data.contains_key("outside.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
}

#[test]
fn out_of_line_macro_use_only_shadows_exported_macro_names() {
    let unrelated = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "#[macro_use]\nmod helper;\npub const DATA: &str = include_str!(\"../../../data.txt\");\n",
        ),
        ("crates/consumer/src/helper.rs", "macro_rules! unrelated { () => {}; }\n"),
    ]);
    assert!(unrelated.data.contains_key("data.txt"), "{:?}", unrelated.data.keys().collect::<Vec<_>>());

    let shadowing = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "#[macro_use]\nmod helper;\npub const FAKE: &str = include_str!(\"../../../fake.txt\");\n",
        ),
        ("crates/consumer/src/helper.rs", "macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n"),
    ]);
    assert!(
        !shadowing.data.contains_key("fake.txt"),
        "{:?}",
        shadowing.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn cfg_and_non_cfg_attributes_on_use_aliases_are_evaluated() {
    let allow = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "#[allow(unused_imports)]\nuse std::include_str as load;\n\
         pub const X: &str = load!(\"../../../allowed.txt\");\n",
    )]);
    assert!(allow.data.contains_key("allowed.txt"), "{:?}", allow.data.keys().collect::<Vec<_>>());

    let unix = TargetCfg::parse("unix\ntarget_os=\"macos\"\ntarget_family=\"unix\"\n");
    for attribute in ["#[cfg(unix)]", "#[cfg(not(windows))]"] {
        let targets = collect_targets_with_target(
            &[(
                "crates/consumer/src/lib.rs",
                &format!(
                    "{attribute}\nuse std::include_str as load;\n\
                     pub const X: &str = load!(\"../../../unix_alias.txt\");\n"
                ),
            )],
            &unix,
        );
        assert!(
            targets.data.contains_key("unix_alias.txt"),
            "{attribute}: {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
    }

    let dead = collect_targets_with_target(
        &[(
            "crates/consumer/src/lib.rs",
            "#[cfg(any())]\nuse crate::evil::load;\n\
             pub const X: &str = include_str!(\"../../../dead_alias.txt\");\n",
        )],
        &unix,
    );
    assert!(dead.data.contains_key("dead_alias.txt"), "{:?}", dead.data.keys().collect::<Vec<_>>());
}

#[test]
fn module_qualified_include_macro_paths_resolve() {
    let cases: Vec<(&str, &str, &str)> = vec![
        (
            "crates/consumer/src/lib.rs",
            "use std as s;\npub const X: &str = s::include_str!(\"../../../root_alias.txt\");\n",
            "root_alias.txt",
        ),
        (
            "crates/consumer/src/lib.rs",
            "mod m { pub(crate) use std::include_str as load; }\n\
             pub const X: &str = crate::m::load!(\"../../../crate_module.txt\");\n",
            "crate_module.txt",
        ),
        (
            "crates/consumer/src/lib.rs",
            "mod m { pub(crate) use std::include_str as load; }\n\
             pub const X: &str = m::load!(\"../../../relative_module.txt\");\n",
            "relative_module.txt",
        ),
        (
            "crates/consumer/src/lib.rs",
            "pub use std::include_str as load;\n\
             mod child { use super::*; pub const X: &str = load!(\"../../../super_glob.txt\"); }\n",
            "super_glob.txt",
        ),
        (
            "crates/consumer/src/lib.rs",
            "use std::include_str as load;\nuse self::load as l2;\n\
             pub const X: &str = l2!(\"../../../self_chain.txt\");\n",
            "self_chain.txt",
        ),
    ];
    for (relative, source, expected) in cases {
        let targets = collect_targets(&[(relative, source)]);
        assert!(
            targets.data.contains_key(expected),
            "{expected} missing from {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
    }
    let code = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod m { pub(crate) use std::include as inc; }\nm::inc!(\"../../../generated/contract.rs\");\n",
    )]);
    assert!(
        code.code.contains_key("generated/contract.rs"),
        "{:?}",
        code.code.keys().collect::<Vec<_>>()
    );
}

#[test]
fn macro_export_shadows_are_crate_scoped_and_gate_aware() {
    let cross = collect_targets(&[
        (
            "crates/types/src/macros.rs",
            "#[macro_export]\nmacro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n",
        ),
        (
            "crates/core/src/lib.rs",
            "pub const X: &str = include_str!(\"../../../core_data.txt\");\n",
        ),
    ]);
    assert!(cross.data.contains_key("core_data.txt"), "{:?}", cross.data.keys().collect::<Vec<_>>());

    let dead = collect_targets(&[(
        "crates/core/src/lib.rs",
        "#[cfg(any())]\n#[macro_export]\nmacro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n\
         pub const X: &str = include_str!(\"../../../dead_export.txt\");\n",
    )]);
    assert!(dead.data.contains_key("dead_export.txt"), "{:?}", dead.data.keys().collect::<Vec<_>>());
}

#[test]
fn builtin_rustc_cfgs_evaluate_from_target_output() {
    let target = TargetCfg::parse(
        "unix\ndebug_assertions\npanic=\"unwind\"\ntarget_has_atomic=\"64\"\ntarget_feature=\"aes\"\n\
         target_os=\"macos\"\n",
    );
    let source = "cfg_assert!(unix);\n\
        #[cfg(debug_assertions)] pub const A: &str = include_str!(\"../../../debug.txt\");\n\
        #[cfg(target_has_atomic = \"64\")] pub const B: &str = include_str!(\"../../../atomic64.txt\");\n\
        #[cfg(target_has_atomic = \"32\")] pub const C: &str = include_str!(\"../../../atomic32.txt\");\n\
        #[cfg(panic = \"unwind\")] pub const D: &str = include_str!(\"../../../panic_unwind.txt\");\n\
        #[cfg(target_feature = \"aes\")] pub const E: &str = include_str!(\"../../../aes.txt\");\n";
    let targets = collect_targets_with_target(&[("crates/consumer/src/lib.rs", source)], &target);
    for present in ["debug.txt", "atomic64.txt", "panic_unwind.txt", "aes.txt"] {
        assert!(
            targets.data.contains_key(present),
            "{present} missing: {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
    }
    assert!(
        !targets.data.contains_key("atomic32.txt"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn dead_mod_std_does_not_block_real_std_include_path() {
    let targets = collect_targets_with_target(
        &[(
            "crates/consumer/src/lib.rs",
            "#[cfg(any())]\nmod std {}\npub const X: &str = std::include_str!(\"../../../live_std.txt\");\n",
        )],
        &TargetCfg::parse("unix\ntarget_os=\"macos\"\n"),
    );
    assert!(targets.data.contains_key("live_std.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
}

#[test]
fn qualified_std_concat_and_env_include_paths_evaluate() {
    let concat = "std::concat!(\"../../../data.\", \"txt\")";
    let tokens = tokenize(&format!("const X: &str = include_str!({concat});\n")).expect("tokenize");
    let mut found = None;
    for index in 0..tokens.len() {
        if matches!(&tokens[index], proc_macro2::TokenTree::Ident(ident) if ident == "include_str")
            && let Some(proc_macro2::TokenTree::Group(group)) = tokens.get(index + 2)
        {
            let args: Vec<_> = group.stream().into_iter().collect();
            found = evaluate_include_path(&args, "crates/consumer/src/lib.rs");
        }
    }
    assert_eq!(found.as_deref(), Some("data.txt"));
    let env_tokens = tokenize("const X: &str = include_str!(std::env!(\"CARGO_MANIFEST_DIR\"));\n").expect("tokenize");
    for index in 0..env_tokens.len() {
        if matches!(&env_tokens[index], proc_macro2::TokenTree::Ident(ident) if ident == "include_str")
            && let Some(proc_macro2::TokenTree::Group(group)) = env_tokens.get(index + 2)
        {
            let args: Vec<_> = group.stream().into_iter().collect();
            assert_eq!(
                evaluate_include_path(&args, "crates/consumer/src/lib.rs").as_deref(),
                Some("crates/consumer")
            );
        }
    }
}

#[test]
fn invoked_local_macro_rules_bodies_are_expanded_for_include_targets() {
    let empty_arg = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! load_data { () => { include_str!(\"../../../body_data.txt\") }; }\n\
         pub const DATA: &str = load_data!();\n",
    )]);
    assert!(
        empty_arg.data.contains_key("body_data.txt"),
        "{:?}",
        empty_arg.data.keys().collect::<Vec<_>>()
    );

    let literal_arg = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! load { ($path:literal) => { include_str!($path) }; }\n\
         pub const DATA: &str = load!(\"../../../arg_data.txt\");\n",
    )]);
    assert!(
        literal_arg.data.contains_key("arg_data.txt"),
        "{:?}",
        literal_arg.data.keys().collect::<Vec<_>>()
    );

    let repetition = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! load { ($($t:tt)*) => { include_str!($($t)*) }; }\n\
         pub const DATA: &str = load!(\"../../../repeated_data.txt\");\n",
    )]);
    assert!(
        repetition.data.contains_key("repeated_data.txt"),
        "{:?}",
        repetition.data.keys().collect::<Vec<_>>()
    );

    let selected = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! choose { (a) => { include_str!(\"../../../arm_a.txt\") }; (b) => {}; }\n\
         pub const DATA: &str = choose!(b);\n",
    )]);
    assert!(
        !selected.data.contains_key("arm_a.txt"),
        "unselected macro arm leaked: {:?}",
        selected.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn cross_file_macro_definitions_expand_when_invoked() {
    let parent_child = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "macro_rules! load_data { () => { include_str!(\"../../../child_data.txt\") }; }\nmod child;\n",
        ),
        ("crates/consumer/src/child.rs", "pub const DATA: &str = load_data!();\n"),
    ]);
    assert!(
        parent_child.data.contains_key("child_data.txt"),
        "{:?}",
        parent_child.data.keys().collect::<Vec<_>>()
    );

    let macro_use = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "#[macro_use]\nmod helper;\npub const DATA: &str = load_data!();\n",
        ),
        (
            "crates/consumer/src/helper.rs",
            "macro_rules! load_data { () => { include_str!(\"../../../helper_data.txt\") }; }\n",
        ),
    ]);
    assert!(
        macro_use.data.contains_key("helper_data.txt"),
        "{:?}",
        macro_use.data.keys().collect::<Vec<_>>()
    );
}
