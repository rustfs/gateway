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

//! Regression tests for the tenth adversarial review round.
//!
//! Responsible for: cfg-aware and reachability-aware `macro_export` aggregation (including
//! `#[path]` modules and target features), proc-macro synthesis through spaced attribute markers,
//! local `let` bindings, and named/captured format arguments, intra-crate and aliased reexports,
//! `super` and `cfg_attr` invocation polarity, `extern crate std/core as` include aliases, and
//! context-aware nested out-of-line module alias propagation. NOT responsible for: end-to-end
//! fixtures (covered by `scripts/test_dto_packaged_guard_round12_cases.py`). Upstream:
//! `macro_exports.rs`, `proc_macro_scan.rs`, `proc_macro_risk.rs`, `proc_macro_reexport.rs`,
//! `include_aliases.rs`, and `module_scope.rs`. Downstream: `cargo test -p xtask`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use super::super::include_aliases::{GateMode, collect_macro_export_names_with_features};
use super::super::module_scope::{aggregate_macro_exports_with_features, module_alias_analysis};
use super::super::proc_macro_risk::{
    collect_proc_macro_risks, proc_macro_synthesis_error, proc_macro_synthesis_error_with_polarity,
};
use super::super::rust_source::tokenize;
use super::support::{SYNTH_PROC_SOURCE, collect_targets, package, proc_helper_packages, temp_root, write_workspace};

fn write_proc_workspace(root: &Path, proc_source: &str, helper_source: &str, helper_module: Option<&str>) -> Vec<String> {
    match helper_module {
        Some(module) => write_workspace(root, proc_source, helper_source, &[("crates/helper/src/m.rs", module)]),
        None => write_workspace(root, proc_source, helper_source, &[]),
    }
}

#[test]
fn macro_exports_honor_cfg_gates_path_modules_and_target_features() {
    let mode = GateMode::ProbePolarity { test_build: true };
    let dead_inline = "#[cfg(any())]\nmod dead { #[macro_export] macro_rules! include { ($($t:tt)*) => {}; } }\n";
    let mut names = HashSet::new();
    collect_macro_export_names_with_features(&tokenize(dead_inline).expect("tokenize dead inline"), &mut names, mode, None);
    assert!(!names.contains("include"), "{names:?}");

    let feature_inline = "#[cfg(feature = \"x\")]\nmod common { #[macro_export] macro_rules! include { ($($t:tt)*) => {}; } }\n";
    let mut names = HashSet::new();
    collect_macro_export_names_with_features(&tokenize(feature_inline).expect("tokenize feature inline"), &mut names, mode, None);
    assert!(!names.contains("include"), "{names:?}");
    let enabled: HashSet<String> = HashSet::from(["x".to_string()]);
    let mut names = HashSet::new();
    collect_macro_export_names_with_features(
        &tokenize(feature_inline).expect("tokenize feature inline"),
        &mut names,
        mode,
        Some(&enabled),
    );
    assert!(names.contains("include"), "{names:?}");

    let dead_out_of_line = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "#[cfg(any())]\nmod common;\ninclude!(\"../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/tests/common.rs".to_string(),
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let mut raw = HashMap::new();
    raw.insert("crates/consumer/tests/common.rs".to_string(), HashSet::from(["include".to_string()]));
    let aggregated = aggregate_macro_exports_with_features(&dead_out_of_line, &raw, None);
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_none_or(|names| !names.contains("include")),
        "{aggregated:?}"
    );

    let feature_out_of_line = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "#[cfg(feature = \"x\")]\nmod common;\ninclude!(\"../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/tests/common.rs".to_string(),
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let mut disabled_features = HashMap::new();
    disabled_features.insert("crates/consumer/tests/t.rs".to_string(), Some(HashSet::new()));
    let aggregated = aggregate_macro_exports_with_features(&feature_out_of_line, &raw, Some(&disabled_features));
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_none_or(|names| !names.contains("include")),
        "{aggregated:?}"
    );
    let mut enabled_features = HashMap::new();
    enabled_features.insert("crates/consumer/tests/t.rs".to_string(), Some(enabled));
    let aggregated = aggregate_macro_exports_with_features(&feature_out_of_line, &raw, Some(&enabled_features));
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_some_and(|names| names.contains("include")),
        "{aggregated:?}"
    );

    let path_module = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "#[path = \"shared/inc.rs\"]\nmod common;\ninclude!(\"../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/tests/shared/inc.rs".to_string(),
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let mut raw = HashMap::new();
    raw.insert("crates/consumer/tests/shared/inc.rs".to_string(), HashSet::from(["include".to_string()]));
    let aggregated = aggregate_macro_exports_with_features(&path_module, &raw, None);
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_some_and(|names| names.contains("include")),
        "{aggregated:?}"
    );
}

#[test]
fn proc_macro_synthesis_detects_spaced_attrs_locals_and_named_arguments() {
    let root = temp_root("proc-scan");
    let packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let sources = write_proc_workspace(&root, "", "", None);
    let roots = vec![("fixture_proc".to_string(), "fixture-proc".to_string())];
    let invokes = |proc_source: &str| {
        fs::write(root.join("crates/proc/src/lib.rs"), proc_source).expect("write proc source");
        let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect proc risks");
        let tokens = tokenize("fixture_proc::inject!();\n").expect("tokenize invocation");
        proc_macro_synthesis_error(&tokens, &risks, &roots).is_some()
    };

    let spaced_path = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        r#\"# [path = \"../../../outside.rs\"] mod pwn;\"#.parse().expect(\"ok\")\n}\n";
    assert!(invokes(spaced_path), "spaced path attribute");

    let commented_cfg_attr = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        r#\"# /* comment */ [cfg_attr(all(), path = \"../../../outside.rs\")] mod pwn;\"#.parse().expect(\"ok\")\n}\n";
    assert!(invokes(commented_cfg_attr), "commented spaced cfg_attr");

    let local_bindings = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        let name = \"incl\";\n    let warn = \"ude!\";\n    let path = \"../../../outside.rs\";\n\
        format!(\"{}{}(\\\"{path}\\\");\", name, warn).parse().expect(\"ok\")\n}\n";
    assert!(invokes(local_bindings), "local let format arguments");

    let named_arguments = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        let path = \"../../../outside.rs\";\n\
        format!(\"{a}{b}(\\\"{path}\\\");\", a = \"incl\", b = \"ude!\").parse().expect(\"ok\")\n}\n";
    assert!(invokes(named_arguments), "named format arguments");

    let local_scope = "use proc_macro::TokenStream;\n\
        #[proc_macro]\npub fn safe(_input: TokenStream) -> TokenStream {\n\
        let name = \"safe\";\n    format!(\"{name}\").parse().expect(\"ok\")\n}\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        let name = \"incl\";\n    let warn = \"ude!\";\n\
        format!(\"{}{}\", name, warn).parse().expect(\"ok\")\n}\n";
    assert!(invokes(local_scope), "risky function after safe function with same local name");

    let benign_locals = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        let name = \"safe\";\n    format!(\"{name}\").parse().expect(\"ok\")\n}\n";
    assert!(!invokes(benign_locals), "safe local format argument");
    fs::remove_dir_all(&root).expect("remove round12 proc-scan root");
}

#[test]
fn proc_macro_reexports_resolve_intra_crate_paths_and_aliases() {
    let root = temp_root("proc-reexport");
    let packages = proc_helper_packages();
    let proc_source = SYNTH_PROC_SOURCE;
    for (helper_source, helper_module, invocation) in [
        (
            "pub mod m { pub use fixture_proc::inject; }\npub use crate::m::inject;\n",
            None,
            "fixture_helper::inject!();\n",
        ),
        (
            "mod m { pub use fixture_proc::inject; }\npub use self::m::inject;\n",
            None,
            "fixture_helper::inject!();\n",
        ),
        (
            "pub mod m { pub use fixture_proc::inject; }\npub use m::*;\n",
            None,
            "fixture_helper::inject!();\n",
        ),
        (
            "mod m { pub use fixture_proc::inject; }\npub use crate::m::*;\n",
            None,
            "fixture_helper::inject!();\n",
        ),
        ("use fixture_proc as fp;\npub use fp::inject;\n", None, "fixture_helper::inject!();\n"),
        (
            "extern crate fixture_proc as fp;\npub use fp::inject;\n",
            None,
            "fixture_helper::inject!();\n",
        ),
        (
            "pub mod m;\npub use m::inject;\n",
            Some("pub use fixture_proc::inject;\n"),
            "fixture_helper::inject!();\n",
        ),
        (
            "pub mod m;\npub use m::*;\n",
            Some("pub use fixture_proc::inject;\n"),
            "fixture_helper::inject!();\n",
        ),
        ("pub mod m;\n", Some("pub use fixture_proc::inject;\n"), "fixture_helper::m::inject!();\n"),
    ] {
        let sources = write_proc_workspace(&root, proc_source, helper_source, helper_module);
        let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect reexport risks");
        let roots = vec![("fixture_helper".to_string(), "fixture-helper".to_string())];
        let tokens = tokenize(invocation).expect("tokenize reexport invocation");
        assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some(), "{helper_source}");
    }
    fs::remove_dir_all(&root).expect("remove round12 reexport root");
}

#[test]
fn proc_macro_invocations_handle_super_cfg_attr_and_inner_gates() {
    let root = temp_root("proc-forms");
    let proc_source = "use proc_macro::TokenStream;\n\
        const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n\
        #[proc_macro_attribute]\npub fn my_attr(_attr: TokenStream, _item: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n";
    let packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let sources = write_proc_workspace(&root, proc_source, "", None);
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect proc forms risks");
    let roots = vec![("fixture_proc".to_string(), "fixture-proc".to_string())];

    let super_use = tokenize("use super::fixture_proc::inject;\ninject!();\n").expect("tokenize super use");
    assert!(proc_macro_synthesis_error(&super_use, &risks, &roots).is_some());
    let super_direct = tokenize("super::fixture_proc::inject!();\n").expect("tokenize super direct");
    assert!(proc_macro_synthesis_error(&super_direct, &risks, &roots).is_some());

    let cfg_attr_test = tokenize("#[cfg_attr(test, fixture_proc::my_attr)]\nfn item() {}\n").expect("tokenize cfg_attr");
    assert!(proc_macro_synthesis_error_with_polarity(&cfg_attr_test, &risks, &roots, Some(false)).is_none());
    assert!(proc_macro_synthesis_error_with_polarity(&cfg_attr_test, &risks, &roots, Some(true)).is_some());
    let cfg_attr_any = tokenize("#[cfg_attr(any(), fixture_proc::my_attr)]\nfn item() {}\n").expect("tokenize cfg_attr any");
    assert!(proc_macro_synthesis_error(&cfg_attr_any, &risks, &roots).is_none());

    let inner_dead = tokenize("#![cfg(not(test))]\nfn helper() {}\nfixture_proc::inject!();\n").expect("tokenize inner");
    assert!(proc_macro_synthesis_error_with_polarity(&inner_dead, &risks, &roots, Some(true)).is_none());
    assert!(proc_macro_synthesis_error_with_polarity(&inner_dead, &risks, &roots, Some(false)).is_some());
    let module_inner = tokenize("mod m { #![cfg(not(test))]\nfixture_proc::inject!(); }\n").expect("tokenize module inner");
    assert!(proc_macro_synthesis_error_with_polarity(&module_inner, &risks, &roots, Some(true)).is_none());
    assert!(proc_macro_synthesis_error_with_polarity(&module_inner, &risks, &roots, Some(false)).is_some());
    fs::remove_dir_all(&root).expect("remove round12 proc-forms root");
}

#[test]
fn include_aliases_and_module_contexts_cover_extern_std_and_nested_modules() {
    let targets = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "extern crate std as s;\nuse s::include as inc;\ninc!(\"../../../outside.txt\");\n",
    )]);
    assert!(targets.code.contains_key("outside.txt"), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "extern crate core as c;\nc::include!(\"../../../outside.txt\");\n",
    )]);
    assert!(targets.code.contains_key("outside.txt"), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "extern crate std as s;\nuse s::include_str as inc;\npub const D: &str = inc!(\"../../../data.txt\");\n",
    )]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    assert!(targets.code.is_empty(), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let files = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "mod a;\nuse a::b::inc;\ninc!(\"../../../outside.txt\");\n".to_string(),
        ),
        ("crates/consumer/tests/a.rs".to_string(), "pub mod b;\n".to_string()),
        ("crates/consumer/tests/a/b.rs".to_string(), "pub use std::include as inc;\n".to_string()),
    ];
    let analysis = module_alias_analysis(&files, None, None, None);
    assert_eq!(
        analysis
            .inherited
            .get("crates/consumer/tests/t.rs")
            .and_then(|env| env.get("a::b::inc")),
        Some(&"include".to_string()),
        "{:?}",
        analysis.inherited
    );

    let files = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "mod a { pub mod b; }\nuse a::b::inc;\ninc!(\"../../../outside.txt\");\n".to_string(),
        ),
        ("crates/consumer/tests/a/b.rs".to_string(), "pub use std::include as inc;\n".to_string()),
    ];
    let analysis = module_alias_analysis(&files, None, None, None);
    assert_eq!(
        analysis
            .inherited
            .get("crates/consumer/tests/t.rs")
            .and_then(|env| env.get("a::b::inc")),
        Some(&"include".to_string()),
        "{:?}",
        analysis.inherited
    );
}
