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

//! Regression tests for the twelfth adversarial review round.
//!
//! Responsible for: root-scoped `macro_export` shadow assignment (no cross-root leakage or submodule
//! crate-root shadowing), per-root feature/polarity export evaluation, custom target roots,
//! path-mounted submodule directories, cfg_attr path reexport candidates, module-relative use
//! resolution, String-builder proc-macro synthesis, string-literal-aware benign heuristics, and
//! own-package scoping for crate-relative proc-macro invocations. NOT responsible for: end-to-end
//! fixtures (covered by `scripts/test_dto_packaged_guard_round14_cases.py`). Upstream:
//! `macro_exports.rs`, `proc_macro_scan.rs`, `proc_macro_reexport.rs`, `proc_macro_risk.rs`, and
//! `excluded_audit.rs`. Downstream: `cargo test -p xtask`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::module_scope::{aggregate_macro_exports_for_polarity, reachable_module_files, root_shadow_exports};
use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::proc_macro_risk::{
    collect_proc_macro_risks, proc_macro_synthesis_error, proc_macro_synthesis_error_with_context,
};
use super::super::rust_source::tokenize;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round14-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round14 temp root");
    root
}

fn package(crate_rel: &str, name: &str, src_rel: &str, crate_type: &str, dependencies: Vec<&str>) -> PackageInfo {
    let dependency_roots = dependencies
        .into_iter()
        .map(|dependency| (dependency.replace('-', "_"), dependency.to_string()))
        .collect();
    PackageInfo {
        crate_rel: crate_rel.to_string(),
        name: name.to_string(),
        version: "0.1.0".to_string(),
        edition: "2021".to_string(),
        features: Vec::new(),
        default_features: Vec::new(),
        targets: vec![TargetInfo {
            src_rel: src_rel.to_string(),
            crate_type: crate_type.to_string(),
            test_target: false,
            example_target: false,
            name: name.replace('-', "_"),
            kinds: Vec::new(),
            required_features: Vec::new(),
        }],
        dependency_roots,
    }
}

fn write_workspace(root: &Path, proc_source: &str, helper_source: &str, extra: &[(&str, &str)]) -> Vec<String> {
    for relative in ["crates/proc/src/lib.rs", "crates/helper/src/lib.rs"] {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("workspace parent")).expect("create workspace parent");
    }
    fs::write(root.join("crates/proc/src/lib.rs"), proc_source).expect("write proc source");
    fs::write(root.join("crates/helper/src/lib.rs"), helper_source).expect("write helper source");
    let mut sources = vec!["crates/proc/src/lib.rs".to_string(), "crates/helper/src/lib.rs".to_string()];
    for (relative, source) in extra {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("extra parent")).expect("create extra parent");
        fs::write(path, source).expect("write extra source");
        sources.push((*relative).to_string());
    }
    sources
}

#[test]
fn macro_exports_assign_shadows_only_to_root_units() {
    let files = vec![
        (
            "crates/consumer/tests/a.rs".to_string(),
            "#[path = \"b.rs\"]\nmod b;\n#[path = \"g.rs\"]\nmod g;\n".to_string(),
        ),
        (
            "crates/consumer/tests/b.rs".to_string(),
            "include!(\"../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/tests/g.rs".to_string(),
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let mut raw = HashMap::new();
    raw.insert("crates/consumer/tests/g.rs".to_string(), HashSet::from(["include".to_string()]));
    let aggregated = aggregate_macro_exports_for_polarity(&files, &raw, None, None, false);
    assert!(
        aggregated
            .get("crates/consumer/tests/a.rs")
            .is_some_and(|names| names.contains("include")),
        "{aggregated:?}"
    );
    assert!(
        aggregated
            .get("crates/consumer/tests/b.rs")
            .is_none_or(|names| !names.contains("include")),
        "{aggregated:?}"
    );

    let submodule_files = vec![
        ("crates/consumer/tests/t.rs".to_string(), "mod common;\nmod sub;\n".to_string()),
        (
            "crates/consumer/tests/common.rs".to_string(),
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
        (
            "crates/consumer/tests/sub.rs".to_string(),
            "include!(\"../../../outside.rs\");\n".to_string(),
        ),
    ];
    let mut submodule_raw = HashMap::new();
    submodule_raw.insert("crates/consumer/tests/common.rs".to_string(), HashSet::from(["include".to_string()]));
    let aggregated = aggregate_macro_exports_for_polarity(&submodule_files, &submodule_raw, None, None, false);
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_some_and(|names| names.contains("include")),
        "{aggregated:?}"
    );
    assert!(
        aggregated
            .get("crates/consumer/tests/sub.rs")
            .is_none_or(|names| !names.contains("include")),
        "{aggregated:?}"
    );
}

#[test]
fn root_shadow_exports_use_root_features_polarity_and_custom_roots() {
    let feature_files = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "#[cfg(feature = \"a\")]\nmod common;\n#[cfg(feature = \"a\")]\ninclude!(\"../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/tests/common.rs".to_string(),
            "#[cfg(feature = \"a\")]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let features_a: HashSet<String> = HashSet::from(["a".to_string()]);
    let features_b: HashSet<String> = HashSet::from(["b".to_string()]);
    assert!(root_shadow_exports(&feature_files, "crates/consumer/tests/t.rs", true, Some(&features_a), None).contains("include"));
    assert!(
        !root_shadow_exports(&feature_files, "crates/consumer/tests/t.rs", true, Some(&features_b), None).contains("include")
    );

    let cfg_test_files = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "#[path = \"../src/common.rs\"]\nmod common;\n#[cfg(test)]\ninclude!(\"../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/src/common.rs".to_string(),
            "#[cfg(test)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    assert!(
        root_shadow_exports(&cfg_test_files, "crates/consumer/tests/t.rs", true, Some(&HashSet::new()), None).contains("include")
    );
    assert!(
        !root_shadow_exports(&cfg_test_files, "crates/consumer/tests/t.rs", false, Some(&HashSet::new()), None)
            .contains("include")
    );

    let custom_root_files = vec![
        (
            "crates/consumer/tests/foo/bar.rs".to_string(),
            "mod common;\ninclude!(\"../../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/tests/foo/common.rs".to_string(),
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let reachable =
        reachable_module_files(&custom_root_files, "crates/consumer/tests/foo/bar.rs", true, Some(&HashSet::new()), None);
    assert!(reachable.contains("crates/consumer/tests/foo/common.rs"), "{reachable:?}");
    assert!(
        root_shadow_exports(&custom_root_files, "crates/consumer/tests/foo/bar.rs", true, Some(&HashSet::new()), None)
            .contains("include")
    );
}

#[test]
fn path_mounted_modules_use_containing_dir_for_submodules() {
    let files = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "#[path = \"../src/shared/m.rs\"]\nmod m;\ninclude!(\"../../../outside.rs\");\n".to_string(),
        ),
        ("crates/consumer/src/shared/m.rs".to_string(), "mod inner;\n".to_string()),
        (
            "crates/consumer/src/shared/inner.rs".to_string(),
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let reachable = reachable_module_files(&files, "crates/consumer/tests/t.rs", true, Some(&HashSet::new()), None);
    assert!(reachable.contains("crates/consumer/src/shared/inner.rs"), "{reachable:?}");
    assert!(root_shadow_exports(&files, "crates/consumer/tests/t.rs", true, Some(&HashSet::new()), None).contains("include"));
}

#[test]
fn proc_macro_scan_models_string_builders_and_ignores_benign_messages() {
    let root = temp_root("proc-scan");
    let packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let sources = write_workspace(&root, "", "", &[]);
    let roots = vec![("fixture_proc".to_string(), "fixture-proc".to_string())];
    let invokes = |proc_source: &str| {
        fs::write(root.join("crates/proc/src/lib.rs"), proc_source).expect("write proc source");
        let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect proc risks");
        let tokens = tokenize("fixture_proc::inject!();\n").expect("tokenize invocation");
        proc_macro_synthesis_error(&tokens, &risks, &roots).is_some()
    };

    let push_str = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        let mut s = String::from(\"#\");\n\
        s.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n\
        s.parse().expect(\"ok\")\n}\n";
    assert!(invokes(push_str), "push_str builder");

    let char_push = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        let mut s = String::new();\n    s.push('#');\n    s.push('[');\n\
        s.push_str(\"path = \\\"../../../outside.rs\\\"] mod pwn;\");\n    s.parse().expect(\"ok\")\n}\n";
    assert!(invokes(char_push), "char push builder");

    let append_assign = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        let mut s = String::from(\"#[path = \\\"../../../outside.rs\\\"] \");\n\
        s += \"mod pwn;\";\n    s.parse().expect(\"ok\")\n}\n";
    assert!(invokes(append_assign), "append assignment builder");

    let benign_message = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        r#\"compile_error!(\"expected #[inject] on an item, not a mod block {}\");\"#.parse().expect(\"ok\")\n}\n";
    assert!(!invokes(benign_message), "benign message with bracketed marker words");

    let format_sink = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n\
        let name = input.to_string();\n\
        format!(\"compile_error!(\\\"unknown option #[{}]\\\");\", name).parse().expect(\"ok\")\n}\n";
    assert!(
        invokes(format_sink),
        "format message with bracketed placeholder at parse sink fails closed"
    );
    fs::remove_dir_all(&root).expect("remove round14 proc-scan root");
}

#[test]
fn proc_macro_reexports_handle_path_subdirs_and_relative_module_uses() {
    let root = temp_root("proc-reexport");
    let packages = vec![
        package("crates/proc", "fixture-proc", "crates/proc/src/lib.rs", "proc-macro", Vec::new()),
        package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", vec!["fixture-proc"]),
    ];
    let proc_source = "use proc_macro::TokenStream;\n\
        const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n";
    type ReexportCase<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);
    let cases: Vec<ReexportCase<'_>> = vec![
        (
            "#[path = \"shared/m.rs\"]\npub mod m;\npub use m::inner::inject;\n",
            vec![
                ("crates/helper/src/shared/m.rs", "pub mod inner;\n"),
                ("crates/helper/src/shared/inner.rs", "pub use fixture_proc::inject;\n"),
            ],
            "fixture_helper::inject!();\n",
        ),
        (
            "#[cfg_attr(test, path = \"other.rs\")]\npub mod m;\n",
            vec![
                ("crates/helper/src/m.rs", "pub use fixture_proc::inject;\n"),
                ("crates/helper/src/other.rs", "pub fn other() {}\n"),
            ],
            "fixture_helper::m::inject!();\n",
        ),
        (
            "pub mod m;\n",
            vec![
                ("crates/helper/src/m.rs", "mod inner;\npub use inner::inject;\n"),
                ("crates/helper/src/m/inner.rs", "pub use fixture_proc::inject;\n"),
            ],
            "fixture_helper::m::inject!();\n",
        ),
    ];
    for (helper_source, extra, invocation) in cases {
        let sources = write_workspace(&root, proc_source, helper_source, &extra);
        let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect reexport risks");
        let roots = vec![("fixture_helper".to_string(), "fixture-helper".to_string())];
        let tokens = tokenize(invocation).expect("tokenize reexport invocation");
        assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some(), "{helper_source}");
    }
    fs::remove_dir_all(&root).expect("remove round14 reexport root");
}

#[test]
fn proc_macro_root_relative_invocations_respect_own_package() {
    let root = temp_root("proc-own");
    let packages = vec![
        package("crates/proc", "fixture-proc", "crates/proc/src/lib.rs", "proc-macro", Vec::new()),
        package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", vec!["fixture-proc"]),
    ];
    let proc_source = "use proc_macro::TokenStream;\n\
        const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n";
    let sources = write_workspace(&root, proc_source, "pub use fixture_proc::inject;\n", &[]);
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect own risks");
    let roots = vec![
        ("fixture_proc".to_string(), "fixture-proc".to_string()),
        ("fixture_helper".to_string(), "fixture-helper".to_string()),
    ];
    let tokens = tokenize("crate::inject!();\n").expect("tokenize crate invoke");
    assert!(proc_macro_synthesis_error_with_context(&tokens, &risks, &roots, Some(false), Some("fixture-consumer")).is_none());
    assert!(proc_macro_synthesis_error_with_context(&tokens, &risks, &roots, Some(false), Some("fixture-helper")).is_some());
    fs::remove_dir_all(&root).expect("remove round14 proc-own root");
}
