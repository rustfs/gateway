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

//! Regression tests for the eighth adversarial review round.
//!
//! Responsible for: compilation-unit `macro_export` scope separation, empty `#[macro_use]`
//! modules, proc-macro constant/split-string synthesis and invocation prefixes/reexports,
//! `cfg(test)` alias and example polarity handling, and sibling/super/module-renamed include
//! aliases. NOT responsible for: end-to-end fixtures (covered by
//! `scripts/test_dto_packaged_guard_round10_cases.py`). Upstream: `excluded_audit.rs`,
//! `module_scope.rs`, `proc_macro_risk.rs`, `alias_paths.rs`, and `include_aliases.rs`.
//! Downstream: `cargo test -p xtask`.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::{IncludeTargets, collect_file_includes_scan, collect_include_targets_for_target};
use super::super::cfg_polarity::TargetCfg;
use super::super::include_aliases::GateMode;
use super::super::module_scope::{macro_export_scope, module_alias_analysis};
use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::proc_macro_risk::{collect_proc_macro_risks, proc_macro_synthesis_error};
use super::super::rust_source::tokenize;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round10-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round10 temp root");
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
    fs::remove_dir_all(&root).expect("remove round10 temp root");
    targets
}

#[test]
fn macro_export_scope_separates_library_and_integration_test_crates() {
    assert_eq!(macro_export_scope("crates/consumer/src/lib.rs").as_deref(), Some("crates/consumer::lib"));
    assert_eq!(
        macro_export_scope("crates/consumer/src/helper.rs").as_deref(),
        Some("crates/consumer::lib")
    );
    assert_eq!(
        macro_export_scope("crates/consumer/tests/t.rs").as_deref(),
        Some("crates/consumer::tests::t")
    );
    assert_eq!(
        macro_export_scope("crates/consumer/tests/a.rs").as_deref(),
        Some("crates/consumer::tests::a")
    );
    assert_eq!(
        macro_export_scope("crates/consumer/examples/e.rs").as_deref(),
        Some("crates/consumer::examples::e")
    );

    let targets = collect_targets(&[
        ("crates/consumer/src/lib.rs", "#[macro_export]\nmacro_rules! include { () => {}; }\n"),
        ("crates/consumer/tests/t.rs", "include!(\"../../../outside.rs\");\n"),
    ]);
    assert!(targets.code.contains_key("outside.rs"), "{:?}", targets.code.keys().collect::<Vec<_>>());
}

#[test]
fn cfg_test_alias_and_example_polarity_scanned() {
    let scan = |source: &str, test_build: bool| {
        let mut edges = Vec::new();
        collect_file_includes_scan(
            source,
            "crates/consumer/tests/t.rs",
            None,
            test_build,
            GateMode::ProbePolarity { test_build },
            None,
            Some(&HashMap::new()),
            Some(&HashMap::new()),
            HashMap::new(),
            HashMap::new(),
            None,
            &mut edges,
        )
        .expect("scan polar source")
    };
    let includes = scan(
        "#[cfg(test)]\nuse std::include as inc;\n#[cfg(test)]\ninc!(\"../../../outside.txt\");\n",
        true,
    );
    assert!(includes.code.iter().any(|(target, _)| target == "outside.txt"), "{:?}", includes.code);

    let includes = scan("#[cfg(test)]\ninclude!(\"../../../outside.txt\");\nfn main() {}\n", false);
    assert!(includes.code.is_empty(), "{:?}", includes.code);
    let includes = scan("#[cfg(not(test))]\ninclude!(\"../../../outside.txt\");\nfn main() {}\n", false);
    assert!(includes.code.iter().any(|(target, _)| target == "outside.txt"), "{:?}", includes.code);
}

#[test]
fn module_alias_reexports_super_siblings_and_renames() {
    let targets = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "mod m { pub use std::include as myinclude; }\n\
         mod k { pub use super::m::myinclude; pub use crate::m::myinclude as two; }\n\
         use k::two;\ntwo!(\"../../../outside.txt\");\n",
    )]);
    assert!(targets.code.contains_key("outside.txt"), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "mod m { pub use std::include as myinclude; }\n\
         use m as n;\nuse n::myinclude;\nmyinclude!(\"../../../outside.txt\");\n",
    )]);
    assert!(targets.code.contains_key("outside.txt"), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "mod m { pub use std::include as myinclude; }\nmod k { pub use super::m::myinclude; }\n\
         crate::k::myinclude!(\"../../../outside.txt\");\n",
    )]);
    assert!(targets.code.contains_key("outside.txt"), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "mod m { pub use std::include_str as s; }\nmod k { pub use super::m::s; }\n\
         pub const D: &str = k::s!(\"../../../data.txt\");\n",
    )]);
    assert!(targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    let files = vec![(
        "crates/consumer/src/lib.rs".to_string(),
        "mod m { pub use std::include_str as s; }\nmod k { pub use super::m::s; }\n\
             pub const D: &str = k::s!(\"../../../data.txt\");\n"
            .to_string(),
    )];
    let analysis = module_alias_analysis(&files, None, None, None);
    assert!(
        analysis
            .top_aliases
            .get("crates/consumer/src/lib.rs")
            .is_some_and(|aliases| aliases.contains_key("k::s"))
    );
}

#[test]
fn proc_macro_synthesis_scan_covers_constants_split_strings_and_reexports() {
    let root = temp_root("proc");
    let proc_source = root.join("crates/proc/src/lib.rs");
    let helper_source = root.join("crates/helper/src/lib.rs");
    fs::create_dir_all(proc_source.parent().expect("proc parent")).expect("create proc source");
    fs::create_dir_all(helper_source.parent().expect("helper parent")).expect("create helper source");
    fs::write(
        &proc_source,
        "use proc_macro::TokenStream;\n\
         const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n\
         #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n\
         #[proc_macro]\npub fn split(_input: TokenStream) -> TokenStream {\n\
             format!(\"#[{}{} = \\\"{}\\\"] mod pwn;\", \"path\", \"\", \"../../../outside.rs\").parse().expect(\"ok\")\n\
         }\n",
    )
    .expect("write proc source");
    fs::write(&helper_source, "pub use fixture_proc::inject;\n").expect("write helper source");
    let packages = vec![
        PackageInfo {
            crate_rel: "crates/proc".to_string(),
            name: "fixture-proc".to_string(),
            version: "0.1.0".to_string(),
            edition: "2021".to_string(),
            features: Vec::new(),
            default_features: Vec::new(),
            targets: vec![TargetInfo {
                src_rel: "crates/proc/src/lib.rs".to_string(),
                crate_type: "proc-macro".to_string(),
                test_target: false,
                name: "fixture_proc".to_string(),
                example_target: false,
                kinds: Vec::new(),
                required_features: Vec::new(),
            }],
            dependency_roots: Vec::new(),
        },
        PackageInfo {
            crate_rel: "crates/helper".to_string(),
            name: "fixture-helper".to_string(),
            version: "0.1.0".to_string(),
            edition: "2021".to_string(),
            features: Vec::new(),
            default_features: Vec::new(),
            targets: vec![TargetInfo {
                src_rel: "crates/helper/src/lib.rs".to_string(),
                crate_type: "lib".to_string(),
                test_target: false,
                name: "fixture_helper".to_string(),
                example_target: false,
                kinds: Vec::new(),
                required_features: Vec::new(),
            }],
            dependency_roots: vec![("fixture_proc".to_string(), "fixture-proc".to_string())],
        },
    ];
    let sources = vec!["crates/proc/src/lib.rs".to_string(), "crates/helper/src/lib.rs".to_string()];
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect risks");
    let proc_roots = vec![("syn".to_string(), "fixture-proc".to_string())];
    for source in ["::syn::inject!();\n", "syn::split!(hello);\n"] {
        let tokens = tokenize(source).expect("tokenize proc invocation");
        assert!(proc_macro_synthesis_error(&tokens, &risks, &proc_roots).is_some(), "{source}");
    }
    let helper_roots = vec![("fixture_helper".to_string(), "fixture-helper".to_string())];
    let tokens = tokenize("fixture_helper::inject!();\n").expect("tokenize reexport invocation");
    assert!(proc_macro_synthesis_error(&tokens, &risks, &helper_roots).is_some());

    fs::write(
        &proc_source,
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn safe(input: TokenStream) -> TokenStream { input }\n\
         #[cfg(test)]\nmod tests { fn marker() { let _ = r#\"#[path = \"../../outside.rs\"]\"#; } }\n",
    )
    .expect("write safe proc source");
    let safe_risks = collect_proc_macro_risks(&root, &packages[..1], &sources[..1]).expect("collect safe risks");
    let roots = vec![("fixture_proc".to_string(), "fixture-proc".to_string())];
    let tokens = tokenize("fixture_proc::safe!(const _: () = (););\n").expect("tokenize safe invocation");
    assert!(proc_macro_synthesis_error(&tokens, &safe_risks, &roots).is_none());
    fs::remove_dir_all(&root).expect("remove round10 proc root");
}

#[test]
fn proc_macro_invocations_handle_prefixes_ordering_macro_use_and_attributes() {
    let root = temp_root("proc-forms");
    let proc_source = root.join("crates/proc/src/lib.rs");
    fs::create_dir_all(proc_source.parent().expect("proc parent")).expect("create proc source");
    fs::write(
        &proc_source,
        "use proc_macro::TokenStream;\n\
         const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n\
         #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n\
         #[proc_macro_derive(Evil)]\npub fn helper(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n\
         #[proc_macro_attribute]\npub fn my_attr(_a: TokenStream, _b: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n",
    )
    .expect("write proc source");
    let package = PackageInfo {
        crate_rel: "crates/proc".to_string(),
        name: "fixture-proc".to_string(),
        version: "0.1.0".to_string(),
        edition: "2021".to_string(),
        features: Vec::new(),
        default_features: Vec::new(),
        targets: vec![TargetInfo {
            src_rel: "crates/proc/src/lib.rs".to_string(),
            crate_type: "proc-macro".to_string(),
            test_target: false,
            name: "fixture_proc".to_string(),
            example_target: false,
            kinds: Vec::new(),
            required_features: Vec::new(),
        }],
        dependency_roots: Vec::new(),
    };
    let risks = collect_proc_macro_risks(&root, &[package], &["crates/proc/src/lib.rs".to_string()]).expect("collect risks");
    let roots = vec![
        ("syn".to_string(), "fixture-proc".to_string()),
        ("fixture_proc".to_string(), "fixture-proc".to_string()),
    ];
    for source in [
        "::syn::inject!();\n",
        "extern crate syn;\ncrate::syn::inject!();\n",
        "extern crate syn;\nself::syn::inject!();\n",
        "#[macro_use]\nextern crate syn;\ninject!();\n",
        "use fp::inject;\nuse syn as fp;\ninject!();\n",
        "use fp::*;\nuse syn as fp;\ninject!();\n",
        "use syn::Evil;\n#[derive(Evil)]\nstruct S;\n",
        "extern crate syn;\n#[crate::syn::my_attr]\nmod m;\n",
    ] {
        let tokens = tokenize(source).expect("tokenize proc form");
        assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some(), "{source}");
    }
    fs::remove_dir_all(&root).expect("remove round10 proc forms root");
}
