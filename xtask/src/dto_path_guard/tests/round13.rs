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

//! Regression tests for the eleventh adversarial review round.
//!
//! Responsible for: nested block-comment and unresolved-format attribute markers, crate/super-relative
//! proc-macro invocation and reexport resolution, `#[path]`-mounted reexport prefixes, uninvoked
//! `macro_rules!` bodies and unreachable sibling files in `macro_export` aggregation, target-atom
//! cfg truth, `cfg_attr` path module candidates, and module-file feature propagation. NOT
//! responsible for: end-to-end fixtures (covered by
//! `scripts/test_dto_packaged_guard_round13_cases.py`). Upstream: `proc_macro_scan.rs`,
//! `proc_macro_risk.rs`, `proc_macro_reexport.rs`, `macro_exports.rs`, and `excluded_audit.rs`.
//! Downstream: `cargo test -p xtask`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::cfg_polarity::TargetCfg;
use super::super::include_aliases::{GateMode, collect_macro_export_names_with_context};
use super::super::module_scope::{aggregate_macro_exports, aggregate_macro_exports_for_polarity, reachable_module_files};
use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::proc_macro_risk::{collect_proc_macro_risks, package_proc_macro_roots, proc_macro_synthesis_error};
use super::super::rust_source::tokenize;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round13-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round13 temp root");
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
            name: name.replace('-', "_"),
            example_target: false,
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
fn proc_macro_synthesis_handles_nested_comments_and_unresolved_format_placeholders() {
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

    let nested_comment = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        r#\"# /* a /* b */ c */ [path = \"../../../outside.rs\"] mod pwn;\"#.parse().expect(\"ok\")\n}\n";
    assert!(invokes(nested_comment), "nested block comment marker");

    let unresolved_format = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n\
        let attr = input.to_string();\n    let kw = input.to_string();\n\
        format!(\"#[{} = \\\"../../../outside.rs\\\"] {} pwn;\", attr, kw).parse().expect(\"ok\")\n}\n";
    assert!(invokes(unresolved_format), "unresolved attribute placeholder");

    let unresolved_marker = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n\
        let marker = input.to_string();\n\
        format!(\"#{}[path = \\\"../../../outside.rs\\\"] mod pwn;\", marker).parse().expect(\"ok\")\n}\n";
    assert!(invokes(unresolved_marker), "unresolved marker before attribute words");
    fs::remove_dir_all(&root).expect("remove round13 proc-scan root");
}

#[test]
fn proc_macro_crate_and_super_invocations_resolve_own_reexports() {
    let root = temp_root("proc-own");
    let packages = vec![
        package("crates/proc", "fixture-proc", "crates/proc/src/lib.rs", "proc-macro", Vec::new()),
        package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", vec!["fixture-proc"]),
    ];
    let proc_source = "use proc_macro::TokenStream;\n\
        const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n";
    let helper_source = "pub use fixture_proc::inject;\nmod m;\n";
    let sources = write_workspace(&root, proc_source, helper_source, &[("crates/helper/src/m.rs", "pub fn check() {}\n")]);
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect own risks");
    let roots = package_proc_macro_roots(&packages[1]);
    for source in [
        "crate::inject!();\n",
        "super::inject!();\n",
        "use super::inject;\ninject!();\n",
    ] {
        let tokens = tokenize(source).expect("tokenize relative invocation");
        assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some(), "{source}");
    }
    fs::remove_dir_all(&root).expect("remove round13 proc-own root");
}

#[test]
fn proc_macro_reexports_resolve_nested_super_and_path_mounted_modules() {
    let root = temp_root("proc-reexport");
    let packages = vec![
        package("crates/proc", "fixture-proc", "crates/proc/src/lib.rs", "proc-macro", Vec::new()),
        package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", vec!["fixture-proc"]),
    ];
    let proc_source = "use proc_macro::TokenStream;\n\
        const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n";
    let nested_super = "pub mod a { pub mod b { pub use super::m::inject; } pub mod m { pub use fixture_proc::inject; } }\n\
        pub use a::b::inject;\n";
    let sources = write_workspace(&root, proc_source, nested_super, &[]);
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect nested super risks");
    let roots = vec![("fixture_helper".to_string(), "fixture-helper".to_string())];
    let tokens = tokenize("fixture_helper::inject!();\n").expect("tokenize nested super invocation");
    assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some());

    let path_mounted = "#[path = \"shared/m.rs\"] mod m;\npub use m::inner::inject;\n";
    let sources = write_workspace(
        &root,
        proc_source,
        path_mounted,
        &[("crates/helper/src/shared/m.rs", "pub mod inner { pub use fixture_proc::inject; }\n")],
    );
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect path reexport risks");
    let tokens = tokenize("fixture_helper::inject!();\n").expect("tokenize path reexport invocation");
    assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some());
    fs::remove_dir_all(&root).expect("remove round13 reexport root");
}

#[test]
fn macro_exports_skip_uninvoked_bodies_and_unreachable_siblings() {
    let mode = GateMode::ProbePolarity { test_build: true };
    let tokens = tokenize("macro_rules! unused { () => { #[macro_export] macro_rules! include { ($($t:tt)*) => {}; } }; }\n")
        .expect("tokenize unused macro");
    let mut names = HashSet::new();
    collect_macro_export_names_with_context(&tokens, &mut names, mode, None, None);
    assert!(names.is_empty(), "{names:?}");

    let files = vec![
        (
            "crates/consumer/tests/foo/main.rs".to_string(),
            "include!(\"../../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/tests/foo/unused.rs".to_string(),
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let mut raw = HashMap::new();
    raw.insert("crates/consumer/tests/foo/unused.rs".to_string(), HashSet::from(["include".to_string()]));
    let aggregated = aggregate_macro_exports_for_polarity(&files, &raw, None, None, false);
    assert!(
        aggregated
            .get("crates/consumer/tests/foo/main.rs")
            .is_none_or(|names| !names.contains("include")),
        "{aggregated:?}"
    );

    let files = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "macro_rules! unused { () => { mod common; }; }\ninclude!(\"../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/tests/common.rs".to_string(),
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let aggregated = aggregate_macro_exports_for_polarity(&files, &raw, None, None, false);
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_none_or(|names| !names.contains("include")),
        "{aggregated:?}"
    );
}

#[test]
fn macro_exports_use_target_atoms_cfg_attr_paths_and_module_features() {
    let target = TargetCfg::parse("unix\ntarget_os=\"macos\"\ndebug_assertions\n");
    let mode = GateMode::ProbePolarity { test_build: true };
    let unix_export = "#[cfg(unix)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n";
    let mut names = HashSet::new();
    collect_macro_export_names_with_context(
        &tokenize(unix_export).expect("tokenize unix export"),
        &mut names,
        mode,
        Some(&HashSet::new()),
        Some(&target),
    );
    assert!(names.contains("include"), "{names:?}");
    let windows_export = unix_export.replace("unix", "windows");
    let mut names = HashSet::new();
    collect_macro_export_names_with_context(
        &tokenize(&windows_export).expect("tokenize windows export"),
        &mut names,
        mode,
        Some(&HashSet::new()),
        Some(&target),
    );
    assert!(!names.contains("include"), "{names:?}");

    let unix_files = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "#[cfg(unix)]\nmod common;\ninclude!(\"../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/tests/common.rs".to_string(),
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let mut raw = HashMap::new();
    raw.insert("crates/consumer/tests/common.rs".to_string(), HashSet::from(["include".to_string()]));
    let features = HashMap::new();
    let aggregated = aggregate_macro_exports_for_polarity(&unix_files, &raw, Some(&features), Some(&target), false);
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_some_and(|names| names.contains("include")),
        "{aggregated:?}"
    );

    let path_files = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "#[cfg_attr(test, path = \"shared/inc.rs\")]\nmod common;\ninclude!(\"../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/tests/shared/inc.rs".to_string(),
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let mut raw = HashMap::new();
    raw.insert("crates/consumer/tests/shared/inc.rs".to_string(), HashSet::from(["include".to_string()]));
    let aggregated = aggregate_macro_exports_for_polarity(&path_files, &raw, Some(&features), Some(&target), false);
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_some_and(|names| names.contains("include")),
        "{aggregated:?}"
    );

    let module_files = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "#[cfg(feature = \"x\")]\nmod common;\ninclude!(\"../../../outside.rs\");\n".to_string(),
        ),
        (
            "crates/consumer/tests/common/mod.rs".to_string(),
            "#[cfg(feature = \"x\")]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n".to_string(),
        ),
    ];
    let features: HashSet<String> = HashSet::from(["x".to_string()]);
    let reachable = reachable_module_files(&module_files, "crates/consumer/tests/t.rs", true, Some(&features), Some(&target));
    assert!(reachable.contains("crates/consumer/tests/common/mod.rs"), "{reachable:?}");
    let mut names = HashSet::new();
    collect_macro_export_names_with_context(
        &tokenize(&module_files[1].1).expect("tokenize module export"),
        &mut names,
        mode,
        Some(&features),
        Some(&target),
    );
    assert!(names.contains("include"), "{names:?}");
    let mut raw = HashMap::new();
    raw.insert("crates/consumer/tests/common/mod.rs".to_string(), names);
    let mut feature_map: HashMap<String, Option<HashSet<String>>> = HashMap::new();
    feature_map.insert("crates/consumer/tests/t.rs".to_string(), Some(features));
    let aggregated = aggregate_macro_exports(&module_files, &raw);
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_none_or(|names| !names.contains("include")),
        "{aggregated:?}"
    );
    let aggregated = aggregate_macro_exports_for_polarity(&module_files, &raw, Some(&feature_map), Some(&target), false);
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_some_and(|names| names.contains("include")),
        "{aggregated:?}"
    );
}
