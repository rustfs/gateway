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

//! Regression tests for the ninth adversarial review round.
//!
//! Responsible for: reachability-scoped `macro_export` aggregation, proc-macro risk scanning of
//! split/byte/`include_str!` synthesis and file-level cfg gates, reexport globs and module aliases,
//! crate/self/chained `use` invocation resolution, module-renamed include aliases, and source build
//! polarity. NOT responsible for: end-to-end fixtures (covered by
//! `scripts/test_dto_packaged_guard_round11_cases.py`). Upstream: `module_scope.rs`,
//! `proc_macro_risk.rs`, `proc_macro_scan.rs`, and `alias_paths.rs`. Downstream: `cargo test -p xtask`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::{IncludeTargets, collect_include_targets_for_target};
use super::super::cfg_polarity::TargetCfg;
use super::super::module_scope::aggregate_macro_exports;
use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::proc_macro_risk::{
    collect_proc_macro_risks, proc_macro_synthesis_error, proc_macro_synthesis_error_with_polarity, source_proc_macro_polarity,
};
use super::super::rust_source::tokenize;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round11-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round11 temp root");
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
    fs::remove_dir_all(&root).expect("remove round11 temp root");
    targets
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

fn write_workspace(root: &Path, proc_source: &str, helper_source: &str) -> Vec<String> {
    for relative in ["crates/proc/src/lib.rs", "crates/helper/src/lib.rs"] {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("workspace parent")).expect("create workspace parent");
    }
    fs::write(root.join("crates/proc/src/lib.rs"), proc_source).expect("write proc source");
    fs::write(root.join("crates/helper/src/lib.rs"), helper_source).expect("write helper source");
    vec![
        "crates/proc/src/lib.rs".to_string(),
        "crates/proc/src/risky.rs".to_string(),
        "crates/helper/src/lib.rs".to_string(),
    ]
}

#[test]
fn aggregate_macro_exports_follow_test_module_reachability() {
    let files = vec![
        ("crates/consumer/tests/t.rs".to_string(), "mod common;\n".to_string()),
        (
            "crates/consumer/tests/common/mod.rs".to_string(),
            "#[macro_export]\nmacro_rules! shadow { () => {}; }\n".to_string(),
        ),
        ("crates/consumer/tests/other.rs".to_string(), "pub fn other() {}\n".to_string()),
        ("crates/consumer/src/lib.rs".to_string(), "pub fn lib() {}\n".to_string()),
    ];
    let mut raw = HashMap::new();
    raw.insert("crates/consumer/tests/common/mod.rs".to_string(), HashSet::from(["shadow".to_string()]));
    raw.insert("crates/consumer/src/lib.rs".to_string(), HashSet::from(["lib_export".to_string()]));
    let aggregated = aggregate_macro_exports(&files, &raw);
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_some_and(|names| names.contains("shadow")),
        "{aggregated:?}"
    );
    assert!(
        aggregated
            .get("crates/consumer/tests/t.rs")
            .is_none_or(|names| !names.contains("lib_export")),
        "{aggregated:?}"
    );
    assert!(
        aggregated.get("crates/consumer/tests/other.rs").is_none_or(HashSet::is_empty),
        "{aggregated:?}"
    );
    assert_eq!(
        aggregated.get("crates/consumer/src/lib.rs"),
        Some(&HashSet::from(["lib_export".to_string()]))
    );

    let inline_files = vec![
        ("crates/consumer/tests/t.rs".to_string(), "mod common { mod inner; }\n".to_string()),
        (
            "crates/consumer/tests/common/inner.rs".to_string(),
            "#[macro_export]\nmacro_rules! shadow { () => {}; }\n".to_string(),
        ),
    ];
    let mut inline_raw = HashMap::new();
    inline_raw.insert("crates/consumer/tests/common/inner.rs".to_string(), HashSet::from(["shadow".to_string()]));
    let inline_aggregated = aggregate_macro_exports(&inline_files, &inline_raw);
    assert!(
        inline_aggregated
            .get("crates/consumer/tests/t.rs")
            .is_some_and(|names| names.contains("shadow")),
        "{inline_aggregated:?}"
    );
}

#[test]
fn source_proc_macro_polarity_covers_excluded_targets() {
    assert_eq!(source_proc_macro_polarity("crates/consumer/examples/e.rs"), Some(false));
    assert_eq!(source_proc_macro_polarity("crates/consumer/tests/t.rs"), Some(true));
    assert_eq!(source_proc_macro_polarity("crates/consumer/benches/b.rs"), Some(true));
    assert_eq!(source_proc_macro_polarity("fuzz/support/shared.rs"), Some(true));
    assert_eq!(source_proc_macro_polarity("crates/consumer/src/lib.rs"), None);
}

#[test]
fn proc_macro_scan_covers_split_byte_template_and_inner_cfg_sources() {
    let root = temp_root("proc-scan");
    let proc_package = package("crates/proc", "fixture-proc", "crates/proc/src/lib.rs", "proc-macro", Vec::new());
    let packages = [proc_package];
    let sources = write_workspace(&root, "", "");
    let risks_for = |proc_source: &str| {
        fs::write(root.join("crates/proc/src/lib.rs"), proc_source).expect("write proc source");
        collect_proc_macro_risks(&root, &packages, &sources).expect("collect proc risks")
    };
    let roots = vec![("fixture_proc".to_string(), "fixture-proc".to_string())];
    let invokes = |risks: &super::super::proc_macro_risk::ProcMacroRisks| {
        let tokens = tokenize("fixture_proc::inject!();\n").expect("tokenize invocation");
        proc_macro_synthesis_error(&tokens, risks, &roots).is_some()
    };

    let split_format = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        format!(\"{}{}(\\\"{}\\\");\", \"incl\", \"ude!\", \"../../../outside.rs\").parse().expect(\"ok\")\n}\n";
    assert!(invokes(&risks_for(split_format)), "split format include");

    let byte_string = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        std::str::from_utf8(b\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").expect(\"utf8\").parse().expect(\"ok\")\n}\n";
    assert!(invokes(&risks_for(byte_string)), "byte string path");

    fs::write(root.join("crates/proc/src/template.txt"), "#[path = \"__OUT__\"] mod pwn;\n").expect("write template");
    let include_template = "use proc_macro::TokenStream;\n\
        const TEMPLATE: &str = include_str!(\"template.txt\");\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        TEMPLATE.replace(\"__OUT__\", \"../../../outside.rs\").parse().expect(\"ok\")\n}\n";
    assert!(invokes(&risks_for(include_template)), "include_str template");

    let second_module = "use proc_macro::TokenStream;\nmod risky;\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { risky::BODY.parse().expect(\"ok\") }\n";
    fs::write(
        root.join("crates/proc/src/risky.rs"),
        "pub const BODY: &str = r#\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\"#;\n",
    )
    .expect("write risky module");
    assert!(invokes(&risks_for(second_module)), "out-of-line module");

    let inner_test = "#![cfg(test)]\n\
        use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { input }\n\
        const BODY: &str = r#\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\"#;\n";
    assert!(!invokes(&risks_for(inner_test)), "file-level cfg(test) must be dead");

    let inner_not_test = "#![cfg(not(test))]\n\
        use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        const BODY: &str = r#\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\"#;\n\
        BODY.parse().expect(\"ok\")\n}\n";
    assert!(invokes(&risks_for(inner_not_test)), "file-level cfg(not(test)) is live");

    let benign_cross = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n\
        let _name = \"include\";\n    let _warn = \"expected ! or ident\";\n    input\n}\n";
    assert!(!invokes(&risks_for(benign_cross)), "separate literals must not combine");

    let benign_path = "use proc_macro::TokenStream;\nconst MSG: &str = \"set path = value\";\n\
        #[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { let _ = MSG; input }\n";
    assert!(!invokes(&risks_for(benign_path)), "benign path text");
    fs::remove_dir_all(&root).expect("remove round11 proc-scan root");
}

#[test]
fn proc_macro_exports_propagate_globs_inline_modules_and_module_aliases() {
    let root = temp_root("proc-reexport");
    let packages = vec![
        package("crates/proc", "fixture-proc", "crates/proc/src/lib.rs", "proc-macro", Vec::new()),
        package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", vec!["fixture-proc"]),
    ];
    let proc_source = "use proc_macro::TokenStream;\n\
        const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n";
    for (helper_source, invocation) in [
        ("pub use fixture_proc::*;\n", "fixture_helper::inject!();\n"),
        ("pub mod m { pub use fixture_proc::inject; }\n", "fixture_helper::m::inject!();\n"),
        ("pub use fixture_proc as fp;\n", "fixture_helper::fp::inject!();\n"),
    ] {
        let sources = write_workspace(&root, proc_source, helper_source);
        let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect reexport risks");
        let roots = vec![("fixture_helper".to_string(), "fixture-helper".to_string())];
        let tokens = tokenize(invocation).expect("tokenize reexport invocation");
        assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some(), "{helper_source}");
    }
    fs::remove_dir_all(&root).expect("remove round11 reexport root");
}

#[test]
fn proc_macro_invocation_resolution_handles_crate_self_chains_and_polarity() {
    let root = temp_root("proc-use");
    let proc_source = "use proc_macro::TokenStream;\n\
        const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n\
        #[proc_macro_derive(MyDerive)]\npub fn helper(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n";
    let packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let sources = write_workspace(&root, proc_source, "");
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect use risks");
    let roots = vec![
        ("fixture_proc".to_string(), "fixture-proc".to_string()),
        ("syn".to_string(), "fixture-proc".to_string()),
    ];
    for source in [
        "extern crate fixture_proc;\nuse crate::fixture_proc::inject;\ninject!();\n",
        "extern crate fixture_proc;\nuse crate::fixture_proc as fp;\nfp::inject!();\n",
        "use fixture_proc::inject as x;\nuse self::x as y;\ny!();\n",
        "use fixture_proc::inject;\nmod m { use crate::inject; inject!(); }\n",
        "#[fixture_proc::inject]\nstruct S;\n",
        "#[derive(fixture_proc::MyDerive)]\nstruct S;\n",
    ] {
        let tokens = tokenize(source).expect("tokenize use form");
        assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some(), "{source}");
    }
    let cfg_test = tokenize("#[cfg(test)]\nfixture_proc::inject!();\n").expect("tokenize cfg test");
    assert!(proc_macro_synthesis_error_with_polarity(&cfg_test, &risks, &roots, Some(false)).is_none());
    assert!(proc_macro_synthesis_error_with_polarity(&cfg_test, &risks, &roots, Some(true)).is_some());
    let cfg_not_test = tokenize("#[cfg(not(test))]\nfixture_proc::inject!();\n").expect("tokenize cfg not test");
    assert!(proc_macro_synthesis_error_with_polarity(&cfg_not_test, &risks, &roots, Some(true)).is_none());
    assert!(proc_macro_synthesis_error_with_polarity(&cfg_not_test, &risks, &roots, Some(false)).is_some());
    fs::remove_dir_all(&root).expect("remove round11 proc-use root");
}

#[test]
fn include_aliases_follow_crate_and_nested_module_renames() {
    let targets = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "mod m { pub use std::include as myinclude; }\nuse crate::m as n;\nuse n::myinclude;\n\
         myinclude!(\"../../../outside.txt\");\n",
    )]);
    assert!(targets.code.contains_key("outside.txt"), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "mod a { pub mod b { pub use std::include as inc; } }\nuse a::b as c;\nuse c::inc;\n\
         inc!(\"../../../outside.txt\");\n",
    )]);
    assert!(targets.code.contains_key("outside.txt"), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod m { pub use std::include_str as s; }\nuse crate::m as n;\nuse n::s;\n\
         pub const D: &str = s!(\"../../../data.txt\");\n",
    )]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    assert!(targets.code.is_empty(), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod a { pub mod b { pub use std::include_str as s; } }\nuse a::b as c;\nuse c::s;\n\
         pub const D: &str = s!(\"../../../data.txt\");\n",
    )]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    assert!(targets.code.is_empty(), "{:?}", targets.code.keys().collect::<Vec<_>>());
}
