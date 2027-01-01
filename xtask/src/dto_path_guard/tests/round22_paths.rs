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

//! Regression tests for the nineteenth adversarial review round path findings.
//!
//! Responsible for: cfg- and scope-aware probe source rewriting, dependency export facts under
//! strict/default feature evaluation, target-gated shadow overlays, build-script/rustflags fact
//! collection, build-script target classification, and mirror shadow file safety. NOT responsible
//! for: end-to-end Cargo oracle fixtures. Upstream: `probe_rewrite.rs`,
//! `probe_rewrite_scope.rs`, `probe_deps.rs`, `probe_gates.rs`, `probe_shadow.rs`, `build_facts.rs`,
//! and `probe.rs`. Downstream: `cargo test -p xtask`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use super::super::build_facts;
use super::super::guard_probes::{TargetProbeKind, classify_target_probe_for_job};
use super::super::probe::{ProbeContext, ProbeInvocation, ProbeMode, probe};
use super::super::probe_deps::{DependencyCatalog, DependencyFacts};
use super::super::probe_gates::{CfgWorld, attribute_mentions_target, is_target_cfg_atom};
use super::super::probe_rewrite::{RewriteDeps, RewriteWorld, rewrite_source};
use super::super::probe_shadow::disable_target_gated_include_shadows;
use super::support::temp_root;

fn write_file(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create fixture parent");
    }
    fs::write(path, content).expect("write fixture source");
}

fn facts(shadow: &[&str], reexports: &[(&str, &str)], exported: &[&str]) -> DependencyFacts {
    DependencyFacts {
        shadow_macros: shadow.iter().map(|name| (*name).to_string()).collect(),
        builtin_reexports: reexports
            .iter()
            .map(|(name, kind)| ((*name).to_string(), (*kind).to_string()))
            .collect(),
        exported_names: exported.iter().map(|name| (*name).to_string()).collect(),
    }
}

fn deps_with(root: &str, fact: DependencyFacts) -> RewriteDeps {
    let mut map = HashMap::new();
    map.insert(root.to_string(), fact);
    RewriteDeps { facts: map }
}

fn world<'a>(features: &'a [String], extra: &'a [String]) -> RewriteWorld<'a> {
    RewriteWorld {
        features,
        extra_cfgs: extra,
        test_cfg: false,
        debug_assertions: true,
    }
}

#[test]
fn probe_rewrite_respects_dependency_shadow_cfg_gates() {
    let fact = facts(&["include"], &[], &["include"]);
    let deps = deps_with("helper", fact);
    let empty: Vec<String> = Vec::new();

    let dead = rewrite_source(
        "crates/consumer/src/lib.rs",
        "#[cfg(any())]\n#[macro_use]\nextern crate helper;\ninclude!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world(&empty, &empty),
        &deps,
    )
    .expect("rewrite dead cfg inline");
    assert!(!dead.prelude.contains("macro_rules! include"), "{}", dead.prelude);
    assert!(!dead.source.expect("extern removed").contains("extern crate"));

    let feature_off = rewrite_source(
        "crates/consumer/src/lib.rs",
        "#[cfg(feature = \"off\")]\n#[macro_use]\nextern crate helper;\ninclude!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world(&empty, &empty),
        &deps,
    )
    .expect("rewrite feature off");
    assert!(!feature_off.prelude.contains("macro_rules! include"), "{}", feature_off.prelude);

    let on = vec!["off".to_string()];
    let feature_on = rewrite_source(
        "crates/consumer/src/lib.rs",
        "#[cfg(feature = \"off\")]\n#[macro_use]\nextern crate helper;\ninclude!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world(&on, &empty),
        &deps,
    )
    .expect("rewrite feature on");
    assert!(feature_on.prelude.contains("macro_rules! include"), "{}", feature_on.prelude);

    let cfg_attr_off = rewrite_source(
        "crates/consumer/src/lib.rs",
        "#[cfg_attr(feature = \"off\", macro_use)]\nextern crate helper;\ninclude!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world(&empty, &empty),
        &deps,
    )
    .expect("rewrite cfg_attr off");
    assert!(!cfg_attr_off.prelude.contains("macro_rules! include"), "{}", cfg_attr_off.prelude);

    let cfg_attr_on = rewrite_source(
        "crates/consumer/src/lib.rs",
        "#[cfg_attr(feature = \"off\", macro_use)]\nextern crate helper;\ninclude!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world(&on, &empty),
        &deps,
    )
    .expect("rewrite cfg_attr on");
    assert!(cfg_attr_on.prelude.contains("macro_rules! include"), "{}", cfg_attr_on.prelude);
}

#[test]
fn probe_rewrite_keeps_module_scoped_use_shadows_local() {
    let fact = facts(&["include"], &[], &["include"]);
    let deps = deps_with("helper", fact);
    let empty: Vec<String> = Vec::new();
    let output = rewrite_source(
        "crates/consumer/src/lib.rs",
        "extern crate helper;\nmod inner { use helper::include; }\ninclude!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world(&empty, &empty),
        &deps,
    )
    .expect("rewrite module use");
    assert!(
        !output.prelude.contains("macro_rules! include"),
        "module use must not reach crate root: {}",
        output.prelude
    );
    let source = output.source.expect("module shadow rewritten");
    assert!(source.contains("macro_rules ! include"), "{source}");
    assert!(source.contains("include !"), "{source}");
}

#[test]
fn probe_rewrite_preserves_local_single_segment_uses() {
    let empty: Vec<String> = Vec::new();
    let source = "mod syn { macro_rules! forge_impl { ($($t:tt)*) => { $($t)* }; } pub(super) use forge_impl; }\nuse syn::forge_impl as quote;\nquote!(#[# #[path = \"../../../outside.rs\"] mod pwn;]);\n";
    let output = rewrite_source("crates/consumer/src/lib.rs", source, &world(&empty, &empty), &RewriteDeps::default())
        .expect("rewrite local macro use");
    assert!(output.prelude.is_empty(), "{}", output.prelude);
    assert!(output.source.is_none(), "local macro imports must not be rewritten");
}

#[test]
fn probe_rewrite_models_builtin_reexports_and_qualified_macros() {
    let fact = facts(&[], &[("inc", "include"), ("include", "include")], &["inc", "include"]);
    let deps = deps_with("helper", fact);
    let empty: Vec<String> = Vec::new();

    let qualified = rewrite_source(
        "crates/consumer/src/lib.rs",
        "helper::inc!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world(&empty, &empty),
        &deps,
    )
    .expect("rewrite qualified alias");
    assert!(qualified.prelude.is_empty(), "{}", qualified.prelude);
    assert!(qualified.source.expect("rewritten").contains(":: std :: include !"));

    let grouped = rewrite_source(
        "crates/consumer/src/lib.rs",
        "use helper::{include as inc};\ninc!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world(&empty, &empty),
        &deps,
    )
    .expect("rewrite grouped use");
    let grouped_source = grouped.source.expect("grouped rewritten");
    assert!(grouped_source.contains(":: std :: include"), "{grouped_source}");
    assert!(grouped_source.contains("as inc"), "{grouped_source}");

    let module_reexport = rewrite_source(
        "crates/consumer/src/lib.rs",
        "mod inner { pub use helper::include; }\nuse inner::include;\ninclude!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world(&empty, &empty),
        &deps,
    )
    .expect("rewrite module reexport");
    let module_source = module_reexport.source.expect("module reexport rewritten");
    assert!(module_source.contains(":: std :: include"), "{module_source}");

    let shadow_fact = facts(&["include"], &[], &["include"]);
    let shadow_deps = deps_with("helper", shadow_fact);
    let shadow = rewrite_source(
        "crates/consumer/src/lib.rs",
        "helper::include!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world(&empty, &empty),
        &shadow_deps,
    )
    .expect("rewrite qualified shadow");
    assert!(shadow.prelude.contains("__dto_guard_extern_include"), "{}", shadow.prelude);
}

#[test]
fn probe_rewrite_fails_closed_on_dependency_macro_in_include_argument() {
    let deps = deps_with("helper", facts(&[], &[], &["dto_path"]));
    let empty: Vec<String> = Vec::new();
    let error = rewrite_source(
        "crates/consumer/src/lib.rs",
        "include!(helper::dto_path!());\npub fn lib() {}\n",
        &world(&empty, &empty),
        &deps,
    )
    .expect_err("dependency macro include argument must fail closed");
    assert!(error.contains("dependency macro") && error.contains("dto_path"), "{error}");

    let imported = rewrite_source(
        "crates/consumer/src/lib.rs",
        "use helper::dto_path;\ninclude!(dto_path!());\npub fn lib() {}\n",
        &world(&empty, &empty),
        &deps,
    )
    .expect_err("imported dependency macro include argument must fail closed");
    assert!(imported.contains("dependency macro"), "{imported}");

    let local = rewrite_source(
        "crates/consumer/src/lib.rs",
        "macro_rules! p { () => { \"frag.rs\" }; }\ninclude!(p!());\npub fn lib() {}\n",
        &world(&empty, &empty),
        &deps,
    )
    .expect("local macro include argument stays supported");
    assert!(local.source.is_none() || !local.source.expect("source").is_empty());
}

#[test]
fn target_cfg_shadow_overlays_disable_only_target_gated_include_macros() {
    assert!(is_target_cfg_atom("unix") && is_target_cfg_atom("target_os") && !is_target_cfg_atom("feature"));
    assert!(attribute_mentions_target(
        &super::super::rust_source::tokenize("cfg(not(windows))").expect("tokenize cfg")
    ));

    let unix = disable_target_gated_include_shadows(
        "#[cfg(unix)]\nmacro_rules! include { ($($t:tt)*) => {}; }\ninclude!(\"../../../outside.rs\");\n",
    )
    .expect("transform unix shadow")
    .expect("target shadow transformed");
    assert!(unix.contains("#[cfg(any())]"), "{unix}");

    let nested = disable_target_gated_include_shadows(
        "#[cfg(target_os = \"macos\")]\nmod inner { macro_rules! include { ($($t:tt)*) => {}; } }\n",
    )
    .expect("transform nested target shadow")
    .expect("nested target shadow transformed");
    assert!(nested.contains("#[cfg(any())]"), "{nested}");

    assert!(
        disable_target_gated_include_shadows("#[cfg(feature = \"x\")]\nmacro_rules! include { ($($t:tt)*) => {}; }\n")
            .expect("transform feature shadow")
            .is_none(),
        "feature gates stay with feature worlds"
    );
    assert!(
        disable_target_gated_include_shadows("#[cfg(debug_assertions)]\nmacro_rules! include { ($($t:tt)*) => {}; }\n")
            .expect("transform debug shadow")
            .is_none(),
        "debug gates stay with debug worlds"
    );
}

#[test]
fn dependency_catalog_filters_target_and_feature_gated_exports() {
    let cases: [(&str, &[&str], bool, bool); 6] = [
        (
            "#[cfg(windows)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
            &[],
            false,
            false,
        ),
        (
            "#[cfg(unix)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
            &[],
            false,
            false,
        ),
        (
            "#[cfg(feature = \"off\")]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
            &[],
            false,
            false,
        ),
        (
            "#[cfg(feature = \"on\")]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
            &["on"],
            true,
            false,
        ),
        ("pub use std::include as inc;\n", &[], false, true),
        ("#[cfg(windows)]\npub use std::include as inc;\n", &[], false, false),
    ];
    for (index, (source, default_features, expect_shadow, expect_reexport)) in cases.into_iter().enumerate() {
        let root = temp_root(&format!("dep-catalog-{index}"));
        write_file(&root, "crates/helper/src/lib.rs", source);
        let mut helper =
            super::support::package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", Vec::new());
        helper.default_features = default_features.iter().map(|name| (*name).to_string()).collect();
        let sources = vec!["crates/helper/src/lib.rs".to_string()];
        let catalog = DependencyCatalog::build(&root, &[helper], &sources);
        let facts = catalog
            .facts_for("crates/helper", "fixture_helper")
            .expect("helper facts present");
        assert_eq!(facts.shadow_macros.contains("include"), expect_shadow, "{source:?}: {facts:?}");
        assert_eq!(facts.builtin_reexports.contains_key("inc"), expect_reexport, "{source:?}: {facts:?}");
        fs::remove_dir_all(&root).expect("remove dependency catalog root");
    }
    let root = temp_root("dep-catalog-module");
    write_file(&root, "crates/helper/src/lib.rs", "pub mod m { pub use std::include as inc; }\n");
    let helper = super::support::package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", Vec::new());
    let catalog = DependencyCatalog::build(&root, &[helper], &["crates/helper/src/lib.rs".to_string()]);
    let facts = catalog
        .facts_for("crates/helper", "fixture_helper")
        .expect("helper module facts present");
    assert_eq!(facts.builtin_reexports.get("m::inc").map(String::as_str), Some("include"), "{facts:?}");
    fs::remove_dir_all(&root).expect("remove dependency module root");
}

#[test]
fn build_script_facts_collect_cfg_and_env_literals() {
    let root = temp_root("build-facts");
    write_file(
        &root,
        "crates/consumer/build.rs",
        "fn main() {\n    println!(\"cargo:rustc-cfg=bs_cfg\");\n    println!(\"cargo::rustc-cfg=extra=\\\"v\\\"\");\n    println!(\"cargo:rustc-env=DTO_PATH=../../../outside.rs\");\n    println!(\"cargo::rustc-env=K2=v2\");\n}\n",
    );
    let cfgs = build_facts::package_cfgs(&root, "crates/consumer");
    assert!(cfgs.contains(&"bs_cfg".to_string()), "{cfgs:?}");
    assert!(cfgs.contains(&"extra=\"v\"".to_string()), "{cfgs:?}");
    let envs = build_facts::package_envs(&root, "crates/consumer");
    assert_eq!(envs.get("DTO_PATH").map(String::as_str), Some("../../../outside.rs"));
    assert_eq!(envs.get("K2").map(String::as_str), Some("v2"));
    fs::remove_dir_all(&root).expect("remove build facts root");
}

#[test]
fn build_script_targets_probe_as_normal_bins_without_test_cfg() {
    let kinds = vec!["custom-build".to_string()];
    let kind = classify_target_probe_for_job(&kinds, false, false);
    assert_eq!(kind, TargetProbeKind::BuildScript);
    let primary = kind.primary_pass();
    assert!(!primary.test_cfg);
    assert!(!primary.test_harness);
    assert!(kind.normal_pass().is_none());
    assert!(!kind.forces_normal_pass());
}

#[test]
fn probe_world_cfg_truth_handles_extra_and_conservative_targets() {
    let features = vec!["on".to_string()];
    let extra = vec!["bs_cfg".to_string(), "key=\"v\"".to_string()];
    let world = CfgWorld::for_probe(&features, &extra, false, false);
    let parse = |text: &str| {
        super::super::cfg_scan::parse_cfg_expr(&super::super::rust_source::tokenize(text).expect("tokenize")).expect("parse cfg")
    };
    assert_eq!(world.truth(&parse("bs_cfg")), Some(true));
    assert_eq!(world.truth(&parse("not(bs_cfg)")), Some(false));
    assert_eq!(world.truth(&parse("feature = \"on\"")), Some(true));
    assert_eq!(world.truth(&parse("feature = \"off\"")), Some(false));
    assert_eq!(world.truth(&parse("key = \"v\"")), Some(true));
    assert_eq!(world.truth(&parse("unix")), None);
    let dependency = CfgWorld::for_dependency(&features, &extra);
    assert_eq!(dependency.truth(&parse("debug_assertions")), None);
    assert_eq!(dependency.truth(&parse("feature = \"on\"")), Some(true));
}

#[test]
fn probe_mirror_shadow_file_never_follows_repo_symlinks_or_reuses_entries() {
    let root = temp_root("mirror-shadow-root");
    let scratch = temp_root("mirror-shadow-scratch");
    let victim_root = temp_root("mirror-shadow-victim");
    let victim = victim_root.join("victim.txt");
    fs::write(&victim, "SECRET CONTENT\n").expect("write victim");
    write_file(&root, "crates/consumer/src/lib.rs", "pub fn lib() {}\n");
    write_file(
        &root,
        "crates/consumer/src/__dto_guard_include_str_shadow.rs",
        "include!(\"../../../outside.rs\");\n",
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&victim, root.join("crates/consumer/src/__dto_guard_include_str_shadow_3_mirror.rs"))
            .expect("create poison symlink");
    }
    fs::create_dir_all(root.join("crates/consumer/src/__dto_guard_include_str_shadow_3_mirror_1.rs"))
        .expect("create colliding directory");
    let features: Vec<String> = Vec::new();
    let extra_cfgs: Vec<String> = Vec::new();
    let dependency_macro_exports: HashMap<String, Vec<String>> = HashMap::new();
    let overrides = HashMap::new();
    let context = ProbeContext {
        source_rel: "crates/consumer/src/lib.rs",
        crate_rel: "crates/consumer",
        edition: "2021",
        crate_type: "lib",
        features: &features,
        package_name: "fixture-consumer",
        package_version: "0.1.0",
        extra_cfgs: &extra_cfgs,
        test_cfg: false,
        allow_excluded: false,
        dependency_macro_exports: &dependency_macro_exports,
        package_bin_names: &[],
    };
    let invocation = ProbeInvocation {
        scratch: &scratch,
        index: 3,
        tag: "mirror",
        overrides: &overrides,
    };
    let outcome = probe(
        &root,
        &context,
        "pub fn lib() {}\n",
        ProbeMode {
            test_cfg: false,
            test_harness: false,
            shadow_include: false,
            debug_assertions: true,
            stub_out_dir: false,
        },
        &invocation,
    )
    .expect("probe mirror prepares a fresh shadow path");
    assert!(
        outcome
            .mirror
            .join("crates/consumer/src/__dto_guard_include_str_shadow_3_mirror_2.rs")
            .is_file()
    );
    assert_eq!(
        fs::read_to_string(root.join("crates/consumer/src/__dto_guard_include_str_shadow.rs")).expect("read repo file"),
        "include!(\"../../../outside.rs\");\n"
    );
    #[cfg(unix)]
    assert_eq!(fs::read_to_string(&victim).expect("read victim"), "SECRET CONTENT\n");
    assert!(
        root.join("crates/consumer/src/__dto_guard_include_str_shadow_3_mirror_1.rs")
            .is_dir()
    );
    fs::remove_dir_all(&root).expect("remove mirror root");
    fs::remove_dir_all(&scratch).expect("remove mirror scratch");
    fs::remove_dir_all(&victim_root).expect("remove mirror victim root");
}
