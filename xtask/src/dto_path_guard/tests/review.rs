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

//! Regression tests for the adversarial review findings on the DTO path guard.
//!
//! Responsible for: shebang tokenization, nested cfg_attr activity, macro template/alias
//! shadowing, metavariable include synthesis, inner path attributes, and const-generic item
//! boundaries. NOT responsible for: end-to-end rustc probes or git enumeration. Upstream:
//! `cfg.rs`, `macro_guard.rs`, `rust_source.rs`, `path_targets.rs`, `build_includes.rs`.
//! Downstream: `cargo test -p xtask`.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::collect_include_targets;
use super::super::cfg::plan_for_sources;
use super::super::probe::inject_include_shadows;
use super::super::rust_source::is_rust_source;
use super::super::rust_source::tokenize;

fn temp_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let root = std::env::temp_dir().join(format!("dto-review-{label}-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&root).expect("create review temp root");
    root
}

#[test]
fn strips_rust_shebang_before_tokenizing_and_widens_cfg() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#!/usr/bin/env \"\n#[cfg(not(debug_assertions))]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.errors.is_empty(), "{:?}", plan.errors);
    let test_overlay = plan
        .overrides_for(true)
        .first()
        .and_then(|overrides| overrides.get("crates/types/src/lib.rs"))
        .expect("shebang source produces a test overlay");
    assert!(test_overlay.contains("#[cfg(all())]"), "{test_overlay}");
}

#[test]
fn strips_rust_frontmatter_before_tokenizing() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "---\n\"unterminated\n---\n#[cfg(not(debug_assertions))]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.errors.is_empty(), "{:?}", plan.errors);
    let test_overlay = plan
        .overrides_for(true)
        .first()
        .and_then(|overrides| overrides.get("crates/types/src/lib.rs"))
        .expect("frontmatter source produces a test overlay");
    assert!(test_overlay.contains("#[cfg(all())]"), "{test_overlay}");
    assert!(test_overlay.starts_with("---\n"), "{test_overlay}");
    let with_crlf = " \n---\r\nfoo: bar\r\n---\r\npub fn f() {}\n";
    assert!(is_rust_source(with_crlf));
    let injected = inject_include_shadows(with_crlf, "crates/types/src/lib.rs", false).expect("inject shadows");
    let shadows = injected.find("macro_rules! include_str").expect("shadow macro present");
    assert!(shadows >= with_crlf.find("---\r\npub").expect("closing fence"), "{injected}");
}

#[test]
fn lex_errors_fail_closed_instead_of_skipping_overlays() {
    let sources = vec![("crates/types/src/lib.rs".to_string(), "#[cfg(any())]\nfn broken( {\n".to_string())];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.errors.iter().any(|error| error.contains("cannot tokenize Rust source")),
        "{:?}",
        plan.errors
    );
    assert!(tokenize("#!/usr/bin/env \"\n#[cfg(any())]\n").is_ok());
}

#[test]
fn nested_inactive_cfg_attr_does_not_disable_item() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg_attr(all(), cfg_attr(test, doc = \"x\"), cfg(all(not(test), not(debug_assertions))))]\n\
         #[path = \"../../../outside.rs\"]\nmod pwn;\n"
            .to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.needs_normal, "nested cfg_attr must trigger the normal probe: {:?}", plan.errors);
}

#[test]
fn nested_cfg_attr_normal_only_path_payload_triggers_normal_probe() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg_attr(unix, cfg_attr(not(test), path = \"../../../outside.rs\"))]\nmod pwn;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.errors.is_empty(), "{:?}", plan.errors);
    assert!(plan.needs_normal, "normal-only nested cfg_attr path payload must probe normal builds");
}

#[test]
fn inactive_cfg_attr_predicate_leaves_item_active() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg_attr(test, cfg(not(test)))]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.needs_normal, "cfg_attr with an inactive predicate must trigger the normal probe");
}

#[test]
fn cross_file_template_shadow_loses_quote_exemption() {
    let sources = vec![
        (
            "crates/types/src/lib.rs".to_string(),
            "#[macro_use]\nmod helper;\nquote!(# foo);\n".to_string(),
        ),
        (
            "crates/types/src/helper.rs".to_string(),
            "macro_rules! quote { ($($t:tt)*) => { $($t)* }; }\n".to_string(),
        ),
    ];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.errors
            .iter()
            .any(|error| error.contains("token-split attribute marker inside a macro_rules! body or macro invocation")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn hash_repetition_separator_is_not_a_token_split_exemption() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! forge { ($($a:tt)#*) => { $($a)#* }; }\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.errors
            .iter()
            .any(|error| error.contains("token-split attribute marker inside a macro_rules! body or macro invocation")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn metavariable_macro_include_synthesis_fails_closed() {
    let direct = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! gate { ($m:ident, $p:literal) => { $m!($p); }; }\ngate!(include, \"../../../outside.rs\");\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &direct);
    assert!(
        plan.errors
            .iter()
            .any(|error| error.contains("include! inside a macro_rules! body or macro invocation is not supported")),
        "{:?}",
        plan.errors
    );

    let cross_file = vec![
        (
            "crates/types/src/lib.rs".to_string(),
            "gate!(include, \"../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/types/src/gate.rs".to_string(),
            "macro_rules! gate { ($m:ident, $p:literal) => { $m!($p); }; }\n".to_string(),
        ),
    ];
    let plan = plan_for_sources(&[], &cross_file);
    assert!(
        plan.errors
            .iter()
            .any(|error| error.contains("include! inside a macro_rules! body or macro invocation is not supported")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn metavariable_macro_with_local_macro_argument_is_allowed() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! reference_operations { ($visitor:ident) => { $visitor! { x } }; }\n\
         macro_rules! capability_names { ($($t:tt)*) => {}; }\n\
         reference_operations!(capability_names);\n"
            .to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.errors.is_empty(), "{:?}", plan.errors);
}

#[test]
fn macro_defined_after_risky_invocation_cannot_sanitize_its_argument() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! gate { ($m:ident, $p:literal) => { $m!($p); }; }\n\
         gate!(include, \"../../../outside.rs\");\n\
         macro_rules! include { () => {}; }\n"
            .to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.errors
            .iter()
            .any(|error| error.contains("include! inside a macro_rules! body or macro invocation is not supported")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn block_use_shadow_prevents_include_alias_rewrite() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "use std::include_str as load;\n\
         mod m { pub(crate) use crate::load as load; }\n\
         macro_rules! load { () => {}; }\n\
         fn f() { use m::load; load!(); }\n"
            .to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.errors.is_empty(), "{:?}", plan.errors);
    assert!(
        plan.overrides_for(false)
            .iter()
            .all(|overrides| !overrides.contains_key("crates/types/src/lib.rs")),
        "shadowed alias must not be rewritten into the overlay"
    );
}

#[test]
fn macro_use_module_shadow_prevents_include_alias_rewrite() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "use std::include_str as load;\n\
         #[macro_use]\nmod m { macro_rules! load { () => {}; } }\n\
         fn f() { load!(); }\n"
            .to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.errors.is_empty(), "{:?}", plan.errors);
    assert!(
        plan.overrides_for(false)
            .iter()
            .all(|overrides| !overrides.contains_key("crates/types/src/lib.rs")),
        "macro_use export must not be rewritten as an include alias"
    );
}

#[test]
fn raw_macro_names_share_cfg_conflict_groups() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg(windows)]\nmacro_rules! r#pm { () => {}; }\n\
         #[cfg(not(windows))]\nmacro_rules! pm { () => {}; }\npm!();\n"
            .to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert_eq!(plan.overrides_for(false).len(), 2, "{:?}", plan.errors);
}

#[test]
fn cfg_gated_macro_use_module_macro_definitions_are_grouped() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg(not(debug_assertions))]\n#[macro_use]\nmod release {\n\
             macro_rules! gate { ($m:ident, $p:literal) => { $m!($p); }; }\n}\n\
         #[cfg(debug_assertions)]\n#[macro_use]\nmod debug {\n\
             macro_rules! gate { ($m:ident, $p:literal) => {}; }\n}\n\
         gate!(include, \"../../../outside.rs\");\n"
            .to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.overrides_for(false).len() >= 2, "{:?}", plan.errors);
}

#[test]
fn inject_include_shadows_preserves_bom_shebang_and_inner_attribute_offsets() {
    let with_bom = "\u{feff}#![allow(dead_code)]\nfn f() {}\n";
    let injected = inject_include_shadows(with_bom, "crates/types/src/lib.rs", false).expect("inject shadows");
    let shadows = injected.find("macro_rules! include_str").expect("shadow macro present");
    assert!(shadows > with_bom.find("]\n").expect("attribute end"), "{injected}");
    assert!(injected.starts_with("\u{feff}#![allow(dead_code)]\n"), "{injected}");

    let with_shebang = "#!/usr/bin/env \"\n#![allow(dead_code)]\nfn f() {}\n";
    let injected = inject_include_shadows(with_shebang, "crates/types/src/lib.rs", false).expect("inject shadows");
    assert!(injected.starts_with(with_shebang.split("fn f").next().expect("prefix")), "{injected}");
    syn::parse_file(injected.strip_prefix('\u{feff}').unwrap_or(&injected)).expect("injected source parses");
}

#[test]
fn is_rust_source_detects_block_items_and_nbsp_shebang_sources() {
    assert!(is_rust_source("{ fn secret() -> i32 { 42 } secret() }"));
    assert!(!is_rust_source("secret()"));
    assert!(is_rust_source("#!\u{00a0}[a]\npub fn pwn() {}"));
    assert!(!is_rust_source("data\n"));
    assert!(!is_rust_source("[1, \"two\", three]\n"));
}

#[test]
fn const_generic_braces_do_not_truncate_item_end() {
    let root = temp_root("const-generic");
    let source = root.join("crates/consumer/src/lib.rs");
    fs::create_dir_all(source.parent().expect("source parent")).expect("create source dir");
    fs::write(
        &source,
        "#[cfg(any())] impl Foo<{ 1 }> { fn _dead() { include_str!(\"../../../dead_const.txt\"); } }\n\
         const _: &str = include_str!(\"../../../live.txt\");\n",
    )
    .expect("write const generic fixture");
    let relative = "crates/consumer/src/lib.rs".to_string();
    let targets = collect_include_targets(&root, std::iter::once(&relative)).expect("collect includes");
    assert!(
        !targets.data.contains_key("dead_const.txt"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
    assert!(targets.data.contains_key("live.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    fs::remove_dir_all(&root).expect("remove fixture");
}

#[test]
fn inactive_nested_cfg_attr_does_not_skip_live_include() {
    let root = temp_root("nested-cfg-attr");
    let source = root.join("crates/consumer/src/lib.rs");
    fs::create_dir_all(source.parent().expect("source parent")).expect("create source dir");
    fs::write(
        &source,
        "#[cfg_attr(all(), cfg_attr(any(), cfg(any())))] const _: &str = include_str!(\"../../../nested_live.txt\");\n\
         #[cfg_attr(not(test), cfg(any()))] const _: &str = include_str!(\"../../../normal_only.txt\");\n",
    )
    .expect("write nested cfg_attr fixture");
    let relative = "crates/consumer/src/lib.rs".to_string();
    let targets = collect_include_targets(&root, std::iter::once(&relative)).expect("collect includes");
    assert!(
        targets.data.contains_key("nested_live.txt"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
    let normal_only = targets.data.get("normal_only.txt").expect("normal-only target");
    assert!(!normal_only.allows("crates/consumer", false));
    assert!(normal_only.allows("crates/consumer", true));
    fs::remove_dir_all(&root).expect("remove fixture");
}

#[test]
fn attribute_payload_includes_follow_item_and_emission_gates() {
    let root = temp_root("attr-payload-gates");
    let source = root.join("crates/consumer/src/lib.rs");
    fs::create_dir_all(source.parent().expect("source parent")).expect("create source dir");
    fs::write(
        &source,
        "#[cfg_attr(any(), doc = include_str!(\"../../../dead_attr.txt\"))] pub const A: &str = \"\";\n\
         #[cfg_attr(test, doc = include_str!(\"../../../test_attr.txt\"))] pub const B: &str = \"\";\n\
         #[cfg(any())]\n#[doc = include_str!(\"../../../dead_sibling.txt\")]\npub const C: &str = \"\";\n\
         #[doc = include_str!(\"../../../live_attr.txt\")]\npub const D: &str = \"\";\n",
    )
    .expect("write attribute payload fixture");
    let relative = "crates/consumer/src/lib.rs".to_string();
    let targets = collect_include_targets(&root, std::iter::once(&relative)).expect("collect includes");
    assert!(
        !targets.data.contains_key("dead_attr.txt"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
    assert!(
        !targets.data.contains_key("dead_sibling.txt"),
        "{:?}",
        targets.data.keys().collect::<Vec<_>>()
    );
    let test_attr = targets.data.get("test_attr.txt").expect("test cfg_attr payload target");
    assert!(!test_attr.allows("crates/consumer", false));
    assert!(test_attr.allows("crates/consumer", true));
    let live_attr = targets.data.get("live_attr.txt").expect("live attribute payload target");
    assert!(live_attr.allows("crates/consumer", false));
    fs::remove_dir_all(&root).expect("remove fixture");
}

#[test]
fn non_rs_rust_extra_source_is_scanned_for_includes_and_paths() {
    let root = temp_root("extra-source");
    let helper = root.join("crates/consumer/src/helper.txt");
    fs::create_dir_all(helper.parent().expect("helper parent")).expect("create source dir");
    fs::write(
        &helper,
        "#[path = \"../../outside.rs\"] mod pwn;\nconst _: &str = include_str!(\"../../../outside.txt\");\n",
    )
    .expect("write helper fixture");
    let relative = "crates/consumer/src/helper.txt".to_string();
    let targets = collect_include_targets(&root, std::iter::once(&relative)).expect("collect includes");
    assert!(targets.data.contains_key("outside.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    assert!(
        targets.blocked_code_targets.contains("crates/outside.rs"),
        "{:?}",
        targets.blocked_code_targets
    );
    fs::remove_dir_all(&root).expect("remove fixture");
}
