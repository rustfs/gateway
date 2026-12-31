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

//! Regression tests for the seventh adversarial review round.
//!
//! Responsible for: repetition fragment backtracking, Rust 2024 `use<...>` capture skipping,
//! workspace proc-macro path-synthesis detection, crate/module alias export analysis, support
//! macro expansion through path-attributed `#[macro_use]` modules, alias/shadow include path
//! evaluation, `[profile]` dotted/inline tables, and climb-out-of-crate detection. NOT responsible
//! for: end-to-end Cargo fixtures (covered by `scripts/test_dto_packaged_guard_round9_cases.py`).
//! Upstream: `macro_expand.rs`, `macro_guard.rs`, `proc_macro_risk.rs`, `module_scope.rs`,
//! `build_includes.rs`, `path_targets.rs`, `profile_cfgs.rs`, and `paths.rs`. Downstream:
//! `cargo test -p xtask`.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::{IncludeTargets, collect_file_includes_scan, collect_include_targets_for_target};
use super::super::cfg_polarity::TargetCfg;
use super::super::include_aliases::GateMode;
use super::super::macro_guard::{collect_macro_guard_facts, macro_path_synthesis_error};
use super::super::module_scope::module_alias_analysis;
use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::paths::lexical_climbs_above_crate;
use super::super::proc_macro_risk::{collect_proc_macro_risks, proc_macro_synthesis_error};
use super::super::profile_cfgs::profile_debug_assertions;
use super::super::rust_source::tokenize;
use super::super::source_scan::SourceHints;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round9-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round9 temp root");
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
    fs::remove_dir_all(&root).expect("remove round9 temp root");
    targets
}

#[test]
fn repetition_fragments_backtrack_to_longest_valid_parse() {
    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! pick {\n\
         ($($t:ty)?) => { include_str!(\"../../../outside.txt\") };\n\
         ($($t:tt)*) => { include_str!(\"../../../data.txt\") };\n\
         }\npub const D: &str = pick!(Vec<u8>);\n",
    )]);
    assert!(targets.data.contains_key("outside.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
    assert!(!targets.data.contains_key("data.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "macro_rules! pick {\n\
         ($($e:expr)+) => { include_str!(\"../../../outside.txt\") };\n\
         ($($t:tt)*) => { include_str!(\"../../../data.txt\") };\n\
         }\npub const D: &str = pick!(1 + 2);\n",
    )]);
    assert!(targets.data.contains_key("outside.txt"), "{:?}", targets.data.keys().collect::<Vec<_>>());
}

#[test]
fn precise_capture_use_does_not_swallow_aliases_or_root_shadow() {
    let targets = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "fn f<'a>() -> impl Sized + use<'a> {}\nuse std::include as myinclude;\nmyinclude!(\"../../../outside.txt\");\n",
    )]);
    assert!(targets.code.contains_key("outside.txt"), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let source = "trait quote {}\nimpl quote for () {}\n\
                  fn f() -> impl Sized + use<> + quote { () }\n\
                  macro_rules! quote { ($($t:tt)*) => { syn::parse_quote! { $($t)* } }; }\n\
                  quote!(# cfg_attr @ (all()) path \"../../../outside.rs\" mod pwn;);\n";
    let tokens = tokenize(source).expect("tokenize precise capture source");
    let facts = collect_macro_guard_facts(&[], &HashSet::new());
    assert!(
        macro_path_synthesis_error(&tokens, SourceHints::scan(source), &facts)
            .is_some_and(|detail| detail.contains("token-split attribute marker")),
        "precise capture root shadow must not suppress token-split detection"
    );
}

#[test]
fn workspace_proc_macro_path_synthesis_is_detected_through_renames_and_aliases() {
    let root = temp_root("proc");
    let proc_source = root.join("crates/proc/src/lib.rs");
    fs::create_dir_all(proc_source.parent().expect("proc parent")).expect("create proc source");
    fs::write(
        &proc_source,
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
         r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#.parse().expect(\"ok\")\n}\n\
         #[proc_macro_derive(Evil)]\npub fn helper(_input: TokenStream) -> TokenStream {\n\
         r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#.parse().expect(\"ok\")\n}\n\
         #[proc_macro_attribute]\npub fn my_attr(_attr: TokenStream, _item: TokenStream) -> TokenStream {\n\
         r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#.parse().expect(\"ok\")\n}\n",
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
    let roots = vec![("syn".to_string(), "fixture-proc".to_string())];
    let tokens = tokenize("use syn::inject as i;\ni!();\n").expect("tokenize proc alias");
    assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some());
    let tokens = tokenize("syn::inject!(hello);\n").expect("tokenize proc call");
    assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some());
    let tokens = tokenize("use syn::*;\ninject!();\n").expect("tokenize glob proc call");
    assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some());
    let tokens = tokenize("use syn::Evil;\n#[derive(Evil)]\nstruct S;\n").expect("tokenize derive call");
    assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some());
    let tokens = tokenize("#[cfg_attr(all(), syn::my_attr)]\nfn f() {}\n").expect("tokenize attr call");
    assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some());
    fs::remove_dir_all(&root).expect("remove round9 proc root");
}

#[test]
fn module_alias_analysis_resolves_reexports_and_include_fragments() {
    let files = vec![
        (
            "crates/consumer/src/lib.rs".to_string(),
            "pub mod m;\npub use m::myinclude;\n".to_string(),
        ),
        ("crates/consumer/src/m.rs".to_string(), "pub use std::include as myinclude;\n".to_string()),
    ];
    let analysis = module_alias_analysis(&files, None, None, None);
    assert_eq!(
        analysis
            .top_aliases
            .get("crates/consumer/src/lib.rs")
            .and_then(|aliases| aliases.get("myinclude"))
            .map(String::as_str),
        Some("include")
    );

    let files = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "include!(\"inc.rs\");\nmyinclude!(\"../../../outside.txt\");\n".to_string(),
        ),
        ("crates/consumer/tests/inc.rs".to_string(), "use std::include as myinclude;\n".to_string()),
    ];
    let analysis = module_alias_analysis(&files, None, None, None);
    assert_eq!(
        analysis
            .top_aliases
            .get("crates/consumer/tests/t.rs")
            .and_then(|aliases| aliases.get("myinclude"))
            .map(String::as_str),
        Some("include")
    );

    let files = vec![
        (
            "crates/consumer/src/lib.rs".to_string(),
            "mod m;\nmod k;\npub const D: &str = k::s!(\"../../../data.txt\");\n".to_string(),
        ),
        ("crates/consumer/src/m.rs".to_string(), "pub use std::include_str as s;\n".to_string()),
        ("crates/consumer/src/k.rs".to_string(), "pub use super::m::s;\n".to_string()),
    ];
    let analysis = module_alias_analysis(&files, None, None, None);
    assert_eq!(
        analysis
            .inherited
            .get("crates/consumer/src/lib.rs")
            .and_then(|aliases| aliases.get("k::s"))
            .map(String::as_str),
        Some("include_str")
    );
}

#[test]
fn support_macro_bodies_expand_with_call_site_aliases_and_support_data_is_test_only() {
    let root = temp_root("support");
    let shared = root.join("fuzz/support/shared.rs");
    let test = root.join("crates/consumer/tests/t.rs");
    fs::create_dir_all(shared.parent().expect("support parent")).expect("create support dir");
    fs::create_dir_all(test.parent().expect("test parent")).expect("create test dir");
    fs::write(&shared, "macro_rules! load { ($p:literal) => { include!($p); }; }\n").expect("write support");
    fs::write(
        &test,
        "#[macro_use]\n#[path = \"../../../fuzz/support/shared.rs\"]\nmod shared;\nload!(\"../../../outside.rs\");\n",
    )
    .expect("write test");
    let sources = ["fuzz/support/shared.rs".to_string(), "crates/consumer/tests/t.rs".to_string()];
    let targets =
        collect_include_targets_for_target(&root, sources.iter(), &TargetCfg::default()).expect("collect support targets");
    assert!(targets.code.contains_key("outside.rs"), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let shared_data = root.join("fuzz/support/data.rs");
    let test_data = root.join("crates/consumer/tests/data.rs");
    fs::write(&shared_data, "pub const D: &str = include_str!(\"../../data.txt\");\n").expect("write support data");
    fs::write(&test_data, "#[path = \"../../../fuzz/support/data.rs\"]\nmod data;\n").expect("write test data");
    let sources = [
        "fuzz/support/data.rs".to_string(),
        "crates/consumer/tests/data.rs".to_string(),
    ];
    let targets = collect_include_targets_for_target(&root, sources.iter(), &TargetCfg::default()).expect("collect support data");
    let owner = targets.data.get("data.txt").expect("support data target");
    assert!(owner.allows("crates/consumer", true));
    assert!(!owner.allows("crates/consumer", false));
    fs::remove_dir_all(&root).expect("remove round9 support root");
}

#[test]
fn alias_and_shadowed_concat_env_evaluate_in_include_paths() {
    let targets = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "macro_rules! concat { ($($t:tt)*) => { \"../../../outside.txt\" }; }\ninclude!(concat!());\n",
    )]);
    assert!(targets.code.contains_key("outside.txt"), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let targets = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "use std::concat as c;\ninclude!(c!(\"../../../\", \"outside.txt\"));\n",
    )]);
    assert!(targets.code.contains_key("outside.txt"), "{:?}", targets.code.keys().collect::<Vec<_>>());

    let root = temp_root("include_str");
    let path_txt = root.join("crates/consumer/tests/path.txt");
    fs::create_dir_all(path_txt.parent().expect("path parent")).expect("create include_str dir");
    fs::write(&path_txt, "../../../outside.rs").expect("write path.txt");
    let mut edges = Vec::new();
    let includes = collect_file_includes_scan(
        "include!(include_str!(\"path.txt\"));\n",
        "crates/consumer/tests/t.rs",
        None,
        true,
        GateMode::ProbeWidened,
        None,
        None,
        None,
        std::collections::HashMap::new(),
        std::collections::HashMap::new(),
        Some(&root),
        &mut edges,
    )
    .expect("scan include_str nested include");
    assert!(includes.code.iter().any(|(target, _)| target == "outside.rs"), "{:?}", includes.code);
    assert!(
        includes
            .data
            .iter()
            .any(|(target, _)| target == "crates/consumer/tests/path.txt"),
        "{:?}",
        includes.data
    );
    let mut edges = Vec::new();
    let unresolved = collect_file_includes_scan(
        "include!(concat!(env!(\"HOME\"), \"/outside.rs\"));\n",
        "crates/consumer/tests/t.rs",
        None,
        true,
        GateMode::ProbeWidened,
        None,
        None,
        None,
        std::collections::HashMap::new(),
        std::collections::HashMap::new(),
        Some(&root),
        &mut edges,
    )
    .expect("scan unresolved include");
    assert!(unresolved.unresolved.iter().any(|kind| kind == "include"), "{:?}", unresolved.unresolved);
    fs::remove_dir_all(&root).expect("remove round9 include_str root");
}

#[test]
fn profile_section_dotted_and_inline_keys_parse() {
    let root = temp_root("profile");
    let deps = root.join("target/debug/deps");
    fs::create_dir_all(&deps).expect("create profile deps");
    fs::write(root.join("Cargo.toml"), "[profile]\ndev.debug-assertions = false\n").expect("write dotted profile");
    assert!(!profile_debug_assertions(&root, &deps));
    fs::write(root.join("Cargo.toml"), "[profile]\ndev = { debug-assertions = false }\n").expect("write inline profile");
    assert!(!profile_debug_assertions(&root, &deps));
    fs::write(root.join("Cargo.toml"), "[profile]\nrelease = { debug-assertions = false }\n").expect("write unrelated inline");
    assert!(profile_debug_assertions(&root, &deps));
    fs::remove_dir_all(&root).expect("remove round9 profile root");
}

#[test]
fn climb_out_of_crate_detection_keeps_fuzz_support_allowance() {
    assert!(lexical_climbs_above_crate(
        "crates/consumer/src/../../consumer/src/inside.rs",
        "crates/consumer"
    ));
    assert!(!lexical_climbs_above_crate("crates/consumer/src/../lib.rs", "crates/consumer"));
    assert!(lexical_climbs_above_crate(
        "crates/consumer/tests/../../../fuzz/support/shared.rs",
        "crates/consumer"
    ));
}
