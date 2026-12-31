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

//! Regression tests for overtrue's 18:23 review round and the restarted guard audit.
//!
//! Responsible for: lifetime-aware SourceHints scanning, inner metavariable attribute synthesis,
//! raw/prelude/super include aliases, cross-file attributed feature mentions, nested cfg context
//! intersections, glob/local macro shadowing, cfg_attr macro_use, conditional use bindings,
//! parenthesized macro_rules item boundaries, and frontmatter Unicode infostrings. NOT
//! responsible for: end-to-end rustc probes or git enumeration. Upstream: `source_scan.rs`,
//! `macro_guard.rs`, `cfg_risk.rs`, `cfg_scan.rs`, `include_aliases.rs`, `build_includes.rs`,
//! `path_targets.rs`, and `rust_source.rs`. Downstream: `cargo test -p xtask`.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::{IncludeTargets, collect_include_targets_for_target};
use super::super::cfg::plan_for_sources;
use super::super::cfg_polarity::TargetCfg;
use super::super::rust_source::{prefix_offset, strip_bom_and_shebang, tokenize};
use super::super::source_scan::SourceHints;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-feedback-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create feedback temp root");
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
    let target = TargetCfg::default();
    let targets = collect_include_targets_for_target(&root, sources.iter(), &target).expect("collect include targets");
    fs::remove_dir_all(&root).expect("remove feedback temp root");
    targets
}

#[test]
fn source_hints_consume_lifetimes_and_labels_before_strings() {
    for source in [
        "'r: loop { break 'r\"a\\\"b\"; }\n#[cfg(not(debug_assertions))]\n#[path = \"../../../outside.rs\"]\npub mod pwn;\n",
        "fn f<'br>() { let _ = 'x; }\n#[cfg(not(debug_assertions))]\n#[path = \"../../../outside.rs\"]\npub mod pwn;\n",
        "fn f<'cr>(value: &'cr str) { let _ = value; }\n#[cfg(not(debug_assertions))]\n#[path = \"../../../outside.rs\"]\npub mod pwn;\n",
    ] {
        let hints = SourceHints::scan(source);
        assert!(hints.cfg && hints.path && hints.needs_plan(), "{source:?}: {hints:?}");
    }
    for shebang in [
        "#!/usr/bin/env \"\n#[cfg(not(debug_assertions))]\n#[path = \"../../../outside.rs\"]\npub mod pwn;\n",
        "#!/usr/bin/env /*\n#[cfg(not(debug_assertions))]\n#[path = \"../../../outside.rs\"]\npub mod pwn;\n",
    ] {
        let hints = SourceHints::scan(shebang);
        assert!(hints.cfg && hints.path && hints.needs_plan(), "{shebang:?}: {hints:?}");
    }
}

#[test]
fn inner_metavariable_attributes_fail_closed_in_macro_transcribers() {
    for source in [
        "macro_rules! gate {\n($m:ident, $p:meta => $($body:tt)*) => {\npub mod holder {\n#![$m($p)]\nconst _GUARD: () = ();\n$($body)*\n}\n};\n}\ngate!(cfg, not(debug_assertions) => super::load!(\"../../../outside.rs\"););\n",
        "macro_rules! gate {\n($k:ident = $v:meta => $($body:tt)*) => {\npub mod holder {\n#![$k = $v]\nconst _GUARD: () = ();\n$($body)*\n}\n};\n}\n",
    ] {
        let sources = vec![("crates/types/src/lib.rs".to_string(), source.to_string())];
        let plan = plan_for_sources(&[], &sources);
        assert!(
            plan.errors.iter().any(|error| error.contains("metavariable-built attribute")),
            "inner metavariable attribute was not rejected: {:?}",
            plan.errors
        );
    }
}

#[test]
fn raw_debug_assertions_enables_both_probe_variants() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! gate {\n($m:ident, $p:meta => $($body:tt)*) => {\npub mod holder {\n#![$m($p)]\n$($body)*\n}\n};\n}\ngate!(cfg, not(r#debug_assertions) => pub const X: &str = include_str!(\"x.txt\"););\n"
            .to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.debug_variants.contains(&false), "{:?}", plan.debug_variants);
    assert!(plan.debug_variants.contains(&true), "{:?}", plan.debug_variants);
}

#[test]
fn attributed_macro_cfg_feature_collects_caller_feature_mentions() {
    let sources = vec![
        (
            "crates/types/src/helper.rs".to_string(),
            "macro_rules! gate { ($f:literal) => { #![cfg(not(feature = $f))] pub mod hidden { pub const X: &str = \"\"; } }; }\n"
                .to_string(),
        ),
        ("crates/types/src/lib.rs".to_string(), "gate!(\"extra\");\n".to_string()),
    ];
    let features = vec!["extra".to_string(), "default".to_string()];
    let plan = plan_for_sources(&features, &sources);
    assert!(
        plan.feature_sets.iter().any(|set| !set.contains(&"extra".to_string())),
        "{:?}",
        plan.feature_sets
    );
    assert!(
        plan.feature_sets.iter().any(|set| set.contains(&"extra".to_string())),
        "{:?}",
        plan.feature_sets
    );
}

#[test]
fn include_aliases_handle_raw_std_prelude_and_super_paths() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "use std::r#include as raw_code;\n\
         use std::prelude::v1::include as prelude_code;\n\
         use std::prelude::rust_2024::include_str as prelude_data;\n\
         mod child {\n\
         use super::prelude_code;\n\
         pub fn f() { prelude_code!(\"../../../generated/child_use.rs\"); }\n\
         pub fn g() { super::prelude_code!(\"../../../generated/child.rs\"); }\n\
         }\n\
         raw_code!(\"../../../generated/raw.rs\");\n\
         const _: &str = prelude_data!(\"../../../prelude.txt\");\n\
         const _: &str = ::std::include_str!(\"../../../root.txt\");\n",
    )]);
    for code in ["generated/child.rs", "generated/child_use.rs", "generated/raw.rs"] {
        assert!(
            targets.code.contains_key(code),
            "{code} missing from {:?}",
            targets.code.keys().collect::<Vec<_>>()
        );
    }
    for data in ["prelude.txt", "root.txt"] {
        assert!(
            targets.data.contains_key(data),
            "{data} missing from {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
    }

    let spoofed = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod evil {\n\
         macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n\
         pub(crate) use include_str;\n\
         macro_rules! include { ($($t:tt)*) => {}; }\n\
         pub(crate) use include;\n\
         }\n\
         mod std {\n\
         macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n\
         pub(crate) use include_str;\n\
         }\n\
         const A: &str = evil::include_str!(\"../../../spoof.txt\");\n\
         evil::include!(\"../../../generated/spoof.rs\");\n\
         const B: &str = crate::std::include_str!(\"../../../crate_std.txt\");\n\
         const C: &str = std::include_str!(\"../../../stdspoof.txt\");\n\
         use std::r#include as local_std;\n\
         const D: &str = local_std!(\"../../../local_stdspoof.txt\");\n",
    )]);
    assert!(!spoofed.data.contains_key("spoof.txt"), "{:?}", spoofed.data.keys().collect::<Vec<_>>());
    assert!(
        !spoofed.data.contains_key("crate_std.txt"),
        "{:?}",
        spoofed.data.keys().collect::<Vec<_>>()
    );
    assert!(
        !spoofed.data.contains_key("stdspoof.txt"),
        "{:?}",
        spoofed.data.keys().collect::<Vec<_>>()
    );
    assert!(
        !spoofed.code.contains_key("generated/spoof.rs"),
        "{:?}",
        spoofed.code.keys().collect::<Vec<_>>()
    );
}

#[test]
fn qualified_alias_rewrites_are_generated_for_probes() {
    for (source, expected) in [
        (
            "use std::prelude::v1::include as load;\nmod child { pub fn f() { super::load!(\"../../../generated/contract.rs\"); } }\n",
            "include!(\"../../../generated/contract.rs\")",
        ),
        (
            "use std::r#include as load;\nmod child { pub fn f() { super::load!(\"../../../generated/contract.rs\"); } }\n",
            "include!(\"../../../generated/contract.rs\")",
        ),
        ("const _: &str = ::std::include_str!(\"x.txt\");\n", "include_str!(\"x.txt\")"),
    ] {
        let sources = vec![("crates/types/src/lib.rs".to_string(), source.to_string())];
        let plan = plan_for_sources(&[], &sources);
        let overrides = plan.overrides_for(false);
        let rewritten = overrides.iter().find_map(|map| map.get("crates/types/src/lib.rs"));
        let rewritten = rewritten.map_or(source, String::as_str);
        assert!(rewritten.contains(expected), "missing {expected:?} in {rewritten:?}");
    }
}

#[test]
fn nested_cfg_contexts_remove_impossible_targets() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "#[cfg(not(test))] mod only_normal {\n\
         #[cfg(test)] const _: &str = include_str!(\"../../../dead.txt\");\n\
         #[cfg(test)] include!(\"../../../generated/dead.rs\");\n\
         #[cfg(not(test))] const _: &str = include_str!(\"../../../live.txt\");\n\
         }\n\
         #[cfg(test)] mod only_test {\n\
         #[cfg(not(test))] const _: &str = include_str!(\"../../../dead2.txt\");\n\
         #[cfg(test)] const _: &str = include_str!(\"../../../live_test.txt\");\n\
         }\n",
    )]);
    for absent in ["dead.txt", "dead2.txt"] {
        assert!(
            !targets.data.contains_key(absent),
            "{absent} leaked: {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
    }
    assert!(
        !targets.code.contains_key("generated/dead.rs"),
        "{:?}",
        targets.code.keys().collect::<Vec<_>>()
    );
    assert!(
        targets
            .data
            .get("live.txt")
            .expect("live normal target")
            .allows("crates/consumer", false)
    );
    let live_test = targets.data.get("live_test.txt").expect("live test target");
    assert!(!live_test.allows("crates/consumer", false));
    assert!(live_test.allows("crates/consumer", true));
}

#[test]
fn glob_import_preserves_inherited_local_macro_shadow() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod m {\n\
         macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n\
         pub fn f() {\n\
         use super::*;\n\
         const FAKE: &str = include_str!(\"../../../outside.txt\");\n\
         }\n\
         }\n",
    )]);
    assert!(
        !targets.data.contains_key("outside.txt"),
        "glob cleared local macro shadow: {:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn nested_module_super_alias_uses_module_scope_not_block_aliases() {
    let poisoned = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod evil {\n\
         macro_rules! load { ($($t:tt)*) => { \"\" }; }\n\
         pub(crate) use load;\n\
         }\n\
         use crate::evil::load;\n\
         fn f() {\n\
         use std::prelude::v1::include as load;\n\
         mod m {\n\
         pub fn g() { super::load!(\"../../../outside.txt\"); }\n\
         }\n\
         let _ = self::load!(\"../../../outside_self.txt\");\n\
         }\n",
    )]);
    assert!(
        !poisoned.data.contains_key("outside_self.txt"),
        "block-local alias leaked into self path: {:?}",
        poisoned.data.keys().collect::<Vec<_>>()
    );
    assert!(
        !poisoned.data.contains_key("outside.txt"),
        "block-local alias leaked into nested module super scope: {:?}",
        poisoned.data.keys().collect::<Vec<_>>()
    );

    let positive = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod evil {\n\
         macro_rules! load { ($($t:tt)*) => { \"\" }; }\n\
         pub(crate) use load;\n\
         }\n\
         use std::prelude::v1::include as load;\n\
         fn f() {\n\
         use crate::evil::load;\n\
         mod m {\n\
         pub fn g() { super::load!(\"../../../generated/contract.rs\"); }\n\
         }\n\
         let _ = self::load!(\"../../../generated/self_contract.rs\");\n\
         }\n",
    )]);
    assert!(
        positive.code.contains_key("generated/self_contract.rs"),
        "module-scope self alias lost: {:?}",
        positive.code.keys().collect::<Vec<_>>()
    );
    assert!(
        positive.code.contains_key("generated/contract.rs"),
        "module-scope super alias lost to block-local alias: {:?}",
        positive.code.keys().collect::<Vec<_>>()
    );

    let source = "mod evil { macro_rules! load { ($($t:tt)*) => { \"\" }; } pub(crate) use load; }\n\
                  use crate::evil::load;\n\
                  fn f() { use std::prelude::v1::include as load; mod m { pub fn g() { super::load!(\"../../../generated/contract.rs\"); } } }\n";
    let sources = vec![("crates/types/src/lib.rs".to_string(), source.to_string())];
    let plan = plan_for_sources(&[], &sources);
    let rewritten = plan
        .overrides_for(false)
        .iter()
        .find_map(|overrides| overrides.get("crates/types/src/lib.rs"))
        .map_or(source, String::as_str);
    assert!(rewritten.contains("super::load!"), "{rewritten}");
    assert!(!rewritten.contains("include!(\"../../../generated/contract.rs\")"), "{rewritten}");
}

#[test]
fn cfg_attr_macro_use_and_conditional_use_aliases_do_not_poison() {
    let macro_use = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "#[cfg_attr(unix, macro_use)]\n\
         mod helper {\n\
         macro_rules! include { ($($t:tt)*) => {}; }\n\
         }\n\
         include!(\"../../../generated/evil.rs\");\n",
    )]);
    assert!(
        !macro_use.code.contains_key("generated/evil.rs"),
        "cfg_attr macro_use did not shadow include: {:?}",
        macro_use.code.keys().collect::<Vec<_>>()
    );

    let conditional = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod evil {\n\
         macro_rules! load { ($($t:tt)*) => { \"\" }; }\n\
         pub(crate) use load;\n\
         }\n\
         #[cfg(not(test))]\n\
         use crate::evil::load;\n\
         #[cfg(test)]\n\
         use std::prelude::v1::include_str as load;\n\
         pub const FAKE: &str = load!(\"../../../outside.txt\");\n",
    )]);
    assert!(
        !conditional.data.contains_key("outside.txt"),
        "conditional use alias poisoned allowlist: {:?}",
        conditional.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn evaluating_builtin_macro_arguments_are_scanned_unless_shadowed() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "const A: &str = concat!(include_str!(\"../../../concat.txt\"), \"\");\n\
         assert!(include_bytes!(\"../../../assert.bin\").is_empty());\n\
         fn f() {\n\
         macro_rules! concat { ($($t:tt)*) => { \"\" }; }\n\
         const B: &str = concat!(include_str!(\"../../../shadowed.txt\"), \"\");\n\
         }\n",
    )]);
    for present in ["concat.txt", "assert.bin"] {
        assert!(
            targets.data.contains_key(present),
            "{present} missing from {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
    }
    assert!(
        !targets.data.contains_key("shadowed.txt"),
        "shadowed concat scanned: {:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn macro_export_shadows_builtin_and_evaluating_macros_across_files() {
    let targets = collect_targets(&[
        (
            "crates/consumer/src/helper.rs",
            "mod inner {\n\
             #[macro_export]\n\
             macro_rules! concat { ($($t:tt)*) => { \"\" }; }\n\
             #[macro_export]\n\
             macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n\
             #[macro_export]\n\
             macro_rules! include { ($($t:tt)*) => {}; }\n\
             }\n",
        ),
        (
            "crates/consumer/src/lib.rs",
            "mod helper;\n\
             pub const A: &str = concat!(include_str!(\"../../../in_concat.txt\"), \"\");\n\
             pub const B: &str = include_str!(\"../../../exported.txt\");\n\
             include!(\"../../../generated/exported.rs\");\n",
        ),
    ]);
    assert!(
        !targets.data.contains_key("in_concat.txt"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
    assert!(
        !targets.data.contains_key("exported.txt"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
    assert!(
        !targets.code.contains_key("generated/exported.rs"),
        "{:?}",
        targets.code.keys().collect::<Vec<_>>()
    );
}

#[test]
fn attributed_parenthesized_macro_rules_does_not_swallow_following_includes() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "#[cfg(test)]\n\
         macro_rules! m ( () => {} );\n\
         const _: &str = include_str!(\"../../../after.txt\");\n",
    )]);
    assert!(
        targets
            .data
            .get("after.txt")
            .is_some_and(|owner| owner.allows("crates/consumer", false)),
        "following include was swallowed or mis-gated: {:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn frontmatter_accepts_rustc_unicode_infostrings() {
    for info in [
        "foo\u{0301}",
        "a\u{0301}b",
        "foo\u{00b7}bar",
        "foo\u{200d}bar",
        "foo\u{200c}bar",
        "éfoo",
        "日本",
    ] {
        let source = format!("--- {info}\nfoo: bar\n---\nfn f() {{}}\n");
        assert_eq!(strip_bom_and_shebang(&source), "fn f() {}\n", "{info:?}");
        assert!(tokenize(&source).is_ok(), "{info:?}");
        assert_eq!(prefix_offset(&source), source.len() - "fn f() {}\n".len(), "{info:?}");
    }
}
