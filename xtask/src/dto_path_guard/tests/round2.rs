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

//! Regression tests for the round-2 adversarial review findings on the DTO path guard.
//!
//! Responsible for: local macro shadowing, test-source gate intersection, brace/bracket include
//! delimiters, target-cfg include resolution, generic path data classification, and frontmatter
//! whitespace parity. NOT responsible for: end-to-end rustc probes or git enumeration. Upstream:
//! `build_includes.rs`, `cfg_polarity.rs`, and `rust_source.rs`. Downstream: `cargo test -p xtask`.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::{IncludeTargets, collect_include_targets_for_target};
use super::super::cfg_polarity::TargetCfg;
use super::super::probe_targets::collect_code_include_targets;
use super::super::rust_source::{is_rust_source, prefix_offset, strip_bom_and_shebang, tokenize};

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round2-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round2 temp root");
    root
}

fn collect_targets(files: &[(&str, &str)]) -> IncludeTargets {
    let target = TargetCfg::default();
    collect_targets_with_target(files, &target)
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
    fs::remove_dir_all(&root).expect("remove round2 temp root");
    targets
}

#[test]
fn local_macro_shadows_suppress_builtin_include_targets() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod shadow {\n\
         macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n\
         pub const FAKE: &str = include_str!(\"../../../outside.txt\");\n\
         macro_rules! include { ($($t:tt)*) => {}; }\n\
         include!(\"../../../generated/evil.rs\");\n\
         }\n",
    )]);
    assert!(
        !targets.data.contains_key("outside.txt"),
        "shadowed include_str must not enter the data allowlist: {:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
    assert!(
        !targets.code.contains_key("generated/evil.rs"),
        "shadowed include must not enter the code allowlist: {:?}",
        targets.code.keys().collect::<Vec<_>>()
    );
}

#[test]
fn local_macro_shadow_is_textual_and_inherited_by_child_modules() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "const BEFORE: &str = include_str!(\"../../../before.txt\");\n\
         macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n\
         mod child { pub const AFTER: &str = include_str!(\"../../../child.txt\"); }\n\
         const AFTER: &str = include_str!(\"../../../after.txt\");\n",
    )]);
    assert!(targets.data.contains_key("before.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    for suppressed in ["child.txt", "after.txt"] {
        assert!(
            !targets.data.contains_key(suppressed),
            "{suppressed} should be suppressed: {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
    }
}

#[test]
fn macro_use_modules_and_explicit_use_bindings_shadow_include_macros() {
    let inline = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "#[macro_use]\n\
         mod helper { macro_rules! include_str { ($($t:tt)*) => { \"\" }; } }\n\
         const FAKE: &str = include_str!(\"../../../inline.txt\");\n",
    )]);
    assert!(!inline.data.contains_key("inline.txt"), "{:?}", inline.data.keys().collect::<Vec<_>>());

    let out_of_line = collect_targets(&[
        (
            "crates/consumer/src/lib.rs",
            "#[macro_use]\nmod helper;\nconst FAKE: &str = include_str!(\"../../../outline.txt\");\n",
        ),
        ("crates/consumer/src/helper.rs", "macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n"),
    ]);
    assert!(
        !out_of_line.data.contains_key("outline.txt"),
        "{:?}",
        out_of_line.data.keys().collect::<Vec<_>>()
    );

    let explicit = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "use crate::other::include_str;\nconst FAKE: &str = include_str!(\"../../../explicit.txt\");\n",
    )]);
    assert!(
        !explicit.data.contains_key("explicit.txt"),
        "{:?}",
        explicit.data.keys().collect::<Vec<_>>()
    );

    let trusted = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "use std::include_str as include_str;\nconst LIVE: &str = include_str!(\"../../../trusted.txt\");\n",
    )]);
    assert!(trusted.data.contains_key("trusted.txt"), "{:?}", trusted.data.keys().collect::<Vec<_>>());
}

#[test]
fn glob_import_does_not_shadow_builtin_include_without_conflict() {
    let targets = collect_targets(&[(
        "crates/conformance/src/schema.rs",
        "#[cfg(test)]\nmod tests {\nuse super::*;\nconst S: &str = include_str!(\"../../../conformance/case.schema.json\");\n}\n",
    )]);
    assert!(
        targets.data.contains_key("conformance/case.schema.json"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn uninvoked_macro_rules_bodies_do_not_contribute_include_targets() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! unused {\n\
         () => {\n\
         const DATA: &str = include_str!(\"../../../uninvoked.txt\");\n\
         include!(\"../../../generated/uninvoked.rs\");\n\
         };\n\
         }\n",
    )]);
    assert!(
        !targets.data.contains_key("uninvoked.txt"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
    assert!(
        !targets.code.contains_key("generated/uninvoked.rs"),
        "{:?}",
        targets.code.keys().collect::<Vec<_>>()
    );
}

#[test]
fn discarded_macro_invocation_arguments_do_not_poison_include_allowlists() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! discard { ($($t:tt)*) => {}; }\n\
         discard! { const X: &str = include_str!(\"../../../outside.txt\"); }\n\
         quote!(include!(\"../../../generated/evil.rs\"));\n",
    )]);
    assert!(
        !targets.data.contains_key("outside.txt"),
        "macro invocation argument poisoned data allowlist: {:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
    assert!(
        !targets.code.contains_key("generated/evil.rs"),
        "macro invocation argument poisoned code allowlist: {:?}",
        targets.code.keys().collect::<Vec<_>>()
    );
}

#[test]
fn test_only_sources_intersect_normal_only_gates() {
    let targets = collect_targets(&[(
        "crates/consumer/tests/clean.rs",
        "#[cfg(not(test))] include!(\"../../../generated/evil.rs\");\n\
         #[cfg(not(test))] const _: &str = include_str!(\"../../../outside.txt\");\n\
         #[cfg_attr(test, cfg(not(test)))] const _: &str = include_str!(\"../../../attr.txt\");\n\
         #[cfg(test)] pub const LIVE: &str = include_str!(\"../../../test.txt\");\n",
    )]);
    assert!(
        !targets.code.contains_key("generated/evil.rs"),
        "{:?}",
        targets.code.keys().collect::<Vec<_>>()
    );
    for suppressed in ["outside.txt", "attr.txt"] {
        assert!(
            !targets.data.contains_key(suppressed),
            "{suppressed} should be dead in test sources: {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
    }
    let live = targets.data.get("test.txt").expect("test-only live include");
    assert!(!live.allows("crates/consumer", false));
    assert!(live.allows("crates/consumer", true));

    let normal = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "#[cfg(not(test))] const _: &str = include_str!(\"../../../normal.txt\");\n\
         #[cfg(test)] mod tests {\n\
         #[cfg(not(test))] const _: &str = include_str!(\"../../../nested.txt\");\n\
         }\n",
    )]);
    let normal_target = normal.data.get("normal.txt").expect("normal-only include");
    assert!(normal_target.allows("crates/consumer", false));
    assert!(!normal.data.contains_key("nested.txt"), "{:?}", normal.data.keys().collect::<Vec<_>>());
    assert!(
        collect_targets(&[("crates/consumer/src/lib.rs", "const _: &str = include_str!(\"../../../plain.txt\");\n")])
            .data
            .contains_key("plain.txt")
    );
}

#[test]
fn include_macros_accept_brace_and_bracket_delimiters() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "include!{\"../../../generated/contract.rs\"}\n\
         include![\"../../../generated/other.rs\"];\n\
         const A: &str = include_str!{\"../../../a.txt\"};\n\
         const B: &[u8] = include_bytes![\"../../../b.bin\"];\n\
         include!(concat!{\"../../..\", \"/generated/chained.rs\"});\n",
    )]);
    for code in ["generated/contract.rs", "generated/other.rs", "generated/chained.rs"] {
        assert!(
            targets.code.contains_key(code),
            "{code} missing from {:?}",
            targets.code.keys().collect::<Vec<_>>()
        );
    }
    for data in ["a.txt", "b.bin"] {
        assert!(
            targets.data.contains_key(data),
            "{data} missing from {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
    }
}

#[test]
fn target_cfg_resolves_active_platform_includes_and_keeps_features_unknown() {
    let unix = TargetCfg::parse(
        "unix\n\
         debug_assertions\n\
         panic=\"unwind\"\n\
         target_abi=\"\"\n\
         target_arch=\"aarch64\"\n\
         target_endian=\"little\"\n\
         target_env=\"\"\n\
         target_family=\"unix\"\n\
         target_os=\"macos\"\n\
         target_pointer_width=\"64\"\n\
         target_vendor=\"apple\"\n",
    );
    let source = "#[cfg(unix)] pub const A: &str = include_str!(\"../../../unix.txt\");\n\
                  #[cfg(windows)] pub const B: &str = include_str!(\"../../../windows.txt\");\n\
                  #[cfg(target_os = \"macos\")] pub const C: &str = include_str!(\"../../../macos.txt\");\n\
                  #[cfg(target_os = \"linux\")] pub const D: &str = include_str!(\"../../../linux.txt\");\n\
                  #[cfg(not(unix))] pub const E: &str = include_str!(\"../../../not_unix.txt\");\n\
                  #[cfg(feature = \"extra\")] pub const F: &str = include_str!(\"../../../feature.txt\");\n\
                  #[cfg(debug_assertions)] pub const G: &str = include_str!(\"../../../debug.txt\");\n";
    let targets = collect_targets_with_target(&[("crates/consumer/src/lib.rs", source)], &unix);
    for active in ["unix.txt", "macos.txt", "debug.txt"] {
        let owner = targets
            .data
            .get(active)
            .unwrap_or_else(|| panic!("{active} missing from {:?}", targets.data.keys().collect::<Vec<_>>()));
        assert!(owner.allows("crates/consumer", false));
    }
    for inactive in ["windows.txt", "linux.txt", "not_unix.txt", "feature.txt"] {
        assert!(
            !targets.data.contains_key(inactive),
            "{inactive} leaked into {:?}",
            targets.data.keys().collect::<Vec<_>>()
        );
    }

    let mut with_features = unix.clone();
    with_features.set_crate_features("crates/consumer", Some(["extra".to_string()].into_iter().collect()));
    let feature_targets = collect_targets_with_target(&[("crates/consumer/src/lib.rs", source)], &with_features);
    let feature_owner = feature_targets.data.get("feature.txt").expect("active crate feature include");
    assert!(feature_owner.allows("crates/consumer", false));
    assert!(feature_targets.data.contains_key("debug.txt"));

    let windows = TargetCfg::parse("windows\ntarget_os=\"windows\"\ntarget_family=\"windows\"\n");
    let windows_targets = collect_targets_with_target(&[("crates/consumer/src/lib.rs", source)], &windows);
    assert!(windows_targets.data.contains_key("windows.txt"));
    assert!(!windows_targets.data.contains_key("unix.txt"));
    assert!(!windows_targets.data.contains_key("macos.txt"));

    let unknown = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "#[cfg(unix)] pub const A: &str = include_str!(\"../../../unix.txt\");\n",
    )]);
    assert!(!unknown.data.contains_key("unix.txt"));
}

#[test]
fn probe_include_targets_follow_widened_cfg_overlays() {
    let targets = collect_code_include_targets(
        "#[cfg(windows)] include!(\"../../../generated/evil.rs\");\n\
         #[cfg(feature = \"extra\")] include!(\"../../../generated/feature.rs\");\n\
         #[cfg(test)] include!(\"../../../generated/test.rs\");\n",
        "crates/consumer/src/lib.rs",
    )
    .expect("collect probe code includes");
    for expected in ["generated/evil.rs", "generated/feature.rs", "generated/test.rs"] {
        assert!(targets.iter().any(|target| target == expected), "{expected} missing from {targets:?}");
    }
}

#[test]
fn generic_path_expression_with_nested_item_is_rust_source() {
    assert!(is_rust_source("foo::<{ #[path = \"outside.rs\"] mod pwn; 0 }>"));
    assert!(!is_rust_source("Foo::<u8>"));
    assert!(is_rust_source("#[cfg(unix)] 1"));
    assert!(!is_rust_source("\"data\\n\""));
    assert!(!is_rust_source("foo::bar"));
    assert!(!is_rust_source("[1, foo::bar]"));
}

#[test]
fn frontmatter_prefence_accepts_rustc_pattern_whitespace() {
    for ch in [
        '\u{000b}', '\u{000c}', '\u{0085}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}',
    ] {
        let source = format!("{ch}\n---\nfoo: bar\n---\nfn f() {{}}\n");
        assert_eq!(strip_bom_and_shebang(&source), "fn f() {}\n", "{ch:?}");
        assert_eq!(prefix_offset(&source), source.len() - "fn f() {}\n".len(), "{ch:?}");
        assert!(tokenize(&source).is_ok(), "{ch:?}");
    }
    for ch in ['\u{00a0}', '\u{202f}', '\u{3000}'] {
        let source = format!("{ch}\n---\nfoo: bar\n---\nfn f() {{}}\n");
        assert_eq!(strip_bom_and_shebang(&source), source, "{ch:?}");
    }
}

#[test]
fn frontmatter_validates_infostring_and_closing_fence_whitespace() {
    for source in [
        "--- 123\nfoo: bar\n---\nfn f() {}\n",
        "--- foo bar\nfoo: bar\n---\nfn f() {}\n",
        "---\nfoo: bar\n---\u{000b}\nfn f() {}\n",
    ] {
        assert_eq!(strip_bom_and_shebang(source), source, "{source:?}");
    }
    for (source, body) in [
        ("--- rust\nfoo: bar\n---\nfn f() {}\n", "fn f() {}\n"),
        ("---\tfoo_bar\nfoo: bar\n---  \nfn f() {}\n", "fn f() {}\n"),
        ("----\nfoo: bar\n----\nfn f() {}\n", "fn f() {}\n"),
    ] {
        assert_eq!(strip_bom_and_shebang(source), body, "{source:?}");
    }
}
