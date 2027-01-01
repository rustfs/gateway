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

//! Regression tests for round-23 probe, build-fact, dependency-reexport, and diagnostic changes.
//!
//! Responsible for: build-script constant evaluation and dynamic markers, target-selected
//! rustflags, Cargo env facts, probe diagnostic gating, include-closure rewriting, static-vs-probe
//! coverage, dependency feature/reexport resolution, target-gated shadow overlays, nested macro
//! argument fail-closed checks, and `$crate::alias!` macro-body detection. NOT responsible for:
//! end-to-end rustc probes or Cargo oracle fixtures. Upstream: the modules under test. Downstream:
//! `cargo test -p xtask`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use super::super::build_facts;
use super::super::build_script_parse;
use super::super::cargo_env;
use super::super::dep_reexports;
use super::super::macro_guard;
use super::super::package_scan::{DependencySpec, PackageExtras, dependency_feature_set};
use super::super::probe_coverage;
use super::super::probe_deps::DependencyFacts;
use super::super::probe_diag;
use super::super::probe_rewrite::{RewriteDeps, RewriteWorld, rewrite_source};
use super::super::probe_shadow::disable_target_gated_include_shadows;
use super::super::source_scan::SourceHints;
use super::support::{package, temp_root};

fn write_file(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create fixture parent");
    }
    fs::write(path, content).expect("write fixture source");
}

fn empty_world<'a>(features: &'a [String], extra: &'a [String]) -> RewriteWorld<'a> {
    RewriteWorld {
        features,
        extra_cfgs: extra,
        test_cfg: false,
        debug_assertions: true,
    }
}

#[test]
fn build_script_eval_folds_only_stdout_directives() {
    let root = temp_root("r23-bs-eval");
    write_file(
        &root,
        "crates/consumer/build.rs",
        "use std::io::Write;\nmod helper;\n\
         const LINE: &[u8] = b\"cargo:rustc-cfg=from_const\\n\";\n\
         fn main() {\n\
             let note = \"cargo:rustc-cfg=dead\";\n\
             let path = \"../../../outside.rs\";\n\
             println!(\"cargo:rustc-env=DTO_SRC={path}\");\n\
             print!(\"cargo:rustc-cfg=\");\n\
             println!(\"split_cfg\");\n\
             std::io::stdout().write_all(LINE).unwrap();\n\
             let mut out = std::io::stdout();\n\
             writeln!(out, \"cargo:rustc-cfg={}\", \"fmt_cfg\").unwrap();\n\
             helper::emit();\n\
             let _ = note;\n\
         }\n\
         #[allow(dead_code)]\n\
         fn dead() -> &'static str { \"cargo:rustc-cfg=dead_fn\" }\n",
    );
    write_file(
        &root,
        "crates/consumer/helper.rs",
        "pub fn emit() { println!(\"cargo:rustc-cfg=helper_cfg\"); }\n",
    );
    let eval = build_script_parse::evaluate_build_script(&root.join("crates/consumer/build.rs"));
    for cfg in ["split_cfg", "from_const", "fmt_cfg", "helper_cfg"] {
        assert!(eval.cfgs.contains(cfg), "missing {cfg}: {:?}", eval.cfgs);
    }
    assert!(!eval.cfgs.contains("dead"), "{:?}", eval.cfgs);
    assert!(!eval.cfgs.contains("dead_fn"), "{:?}", eval.cfgs);
    assert_eq!(eval.envs.get("DTO_SRC").map(String::as_str), Some("../../../outside.rs"));
    assert!(!eval.dynamic_cfgs, "static script must not be dynamic");
    assert!(eval.dynamic_env_keys.is_empty());
    fs::remove_dir_all(&root).expect("remove root");
}

#[test]
fn build_script_eval_folds_inline_env_args_and_marks_dynamic_outputs() {
    let root = temp_root("r23-bs-dynamic");
    write_file(
        &root,
        "crates/consumer/build.rs",
        "fn main() {\n\
             let key = \"GIT_HASH\";\n\
             let val = \"abc123\";\n\
             println!(\"cargo:rustc-env={}={}\", key, val);\n\
             println!(\"cargo:rustc-cfg={}\", [\"dyn\", \"cfg\"].join(\"_\"));\n\
         }\n",
    );
    let eval = build_script_parse::evaluate_build_script(&root.join("crates/consumer/build.rs"));
    assert_eq!(eval.envs.get("GIT_HASH").map(String::as_str), Some("abc123"));
    assert!(eval.cfgs.contains("dyn_cfg"), "{:?}", eval.cfgs);
    assert!(!eval.dynamic_cfgs);

    write_file(
        &root,
        "crates/consumer/build.rs",
        "fn main() {\n\
             let out = std::env::var(\"OUT_DIR\").unwrap();\n\
             println!(\"cargo:rustc-env=GEN={}\", out);\n\
             println!(\"cargo:rustc-cfg={}\", out);\n\
         }\n",
    );
    let eval = build_script_parse::evaluate_build_script(&root.join("crates/consumer/build.rs"));
    assert!(eval.envs.is_empty(), "{:?}", eval.envs);
    assert!(eval.dynamic_env_keys.contains("GEN"), "{:?}", eval.dynamic_env_keys);
    assert!(eval.dynamic_cfgs);
    assert!(eval.cfgs.is_empty(), "{:?}", eval.cfgs);

    write_file(
        &root,
        "crates/consumer/build.rs",
        "fn main() {\n\
             if std::env::var(\"X\").is_ok() { println!(\"cargo:rustc-cfg=cond_cfg\"); }\n\
         }\n",
    );
    let eval = build_script_parse::evaluate_build_script(&root.join("crates/consumer/build.rs"));
    assert!(eval.dynamic_cfgs);
    assert!(eval.cfgs.is_empty(), "{:?}", eval.cfgs);
    fs::remove_dir_all(&root).expect("remove root");
}

#[test]
fn build_facts_selects_matching_target_rustflags() {
    let root = temp_root("r23-rustflags");
    write_file(&root, "crates/consumer/src/lib.rs", "pub fn lib() {}\n");
    write_file(
        &root,
        ".cargo/config.toml",
        "[build]\nrustflags = [\"--cfg\", \"build_cfg\"]\n\
         [target.'cfg(windows)']\nrustflags = [\"--cfg\", \"win_cfg\"]\n\
         [target.'cfg(unix)']\nrustflags = [\"--cfg\", \"unix_cfg\"]\n",
    );
    let cfgs = build_facts::package_cfgs(&root, "crates/consumer");
    assert!(!cfgs.contains(&"win_cfg".to_string()), "{cfgs:?}");
    if cfg!(unix) {
        assert!(cfgs.contains(&"unix_cfg".to_string()), "{cfgs:?}");
        assert!(
            !cfgs.contains(&"build_cfg".to_string()),
            "matching target rustflags replace build: {cfgs:?}"
        );
    } else {
        assert!(cfgs.contains(&"build_cfg".to_string()), "{cfgs:?}");
    }

    let root2 = temp_root("r23-rustflags-wasm");
    write_file(&root2, "crates/consumer/src/lib.rs", "pub fn lib() {}\n");
    write_file(
        &root2,
        ".cargo/config.toml",
        "[target.wasm32-unknown-unknown]\nrustflags = [\"--cfg\", \"unused_cfg\"]\n",
    );
    let cfgs = build_facts::package_cfgs(&root2, "crates/consumer");
    assert!(
        !cfgs.contains(&"unused_cfg".to_string()),
        "non-host target table must not apply: {cfgs:?}"
    );
    fs::remove_dir_all(&root).expect("remove root");
    fs::remove_dir_all(&root2).expect("remove root");
}

#[test]
fn probe_diag_gate_is_narrow_but_keeps_benign_probe_worlds() {
    let error = |code: &str, message: &str| {
        format!(
            "{{\"$message_type\":\"diagnostic\",\"level\":\"error\",\"code\":{{\"code\":\"{code}\"}},\"message\":\"{message}\",\"rendered\":\"error[{code}]: {message}\\n\",\"spans\":[]}}\n"
        )
    };
    let summary = "{\"$message_type\":\"diagnostic\",\"level\":\"error\",\"code\":null,\"message\":\"aborting due to 1 previous error\",\"rendered\":\"error: aborting due to 1 previous error\\n\",\"spans\":[]}\n";
    let roots = vec!["fixture_helper".to_string()];

    let allowed = probe_diag::parse(&format!("{}{summary}", error("E0432", "unresolved import `fixture_helper::m`")));
    allowed
        .gate(false, &roots, false)
        .expect("declared dependency root import is a probe-mirror artifact");

    let undeclared = probe_diag::parse(&format!("{}{summary}", error("E0432", "unresolved import `nope`")));
    assert!(undeclared.gate(false, &roots, false).is_err(), "undeclared root must fail closed");

    let ambiguous = probe_diag::parse(&error("E0659", "`include` is ambiguous"));
    assert!(ambiguous.gate(false, &roots, false).is_err(), "ambiguity must fail closed");

    let proc_macro_root = probe_diag::parse(&error("E0432", "unresolved import `proc_macro`"));
    assert!(
        proc_macro_root.gate(false, &roots, true).is_ok(),
        "proc-macro crate unresolved roots are probe-mirror artifacts"
    );

    let missing_mod = probe_diag::parse(&error("E0583", "file not found for module `n`"));
    missing_mod
        .gate(false, &roots, false)
        .expect("missing module file keeps complete dep-info");

    let compile_error = "{\"$message_type\":\"diagnostic\",\"level\":\"error\",\"code\":null,\"message\":\"boom\",\"rendered\":\"error: boom\\n\",\"spans\":[{\"text\":[{\"text\":\"compile_error!(\\\"boom\\\");\"}]}]}\n";
    probe_diag::parse(compile_error)
        .gate(false, &roots, false)
        .expect("compile_error diagnostics still emit complete dep-info");
    assert!(
        probe_diag::parse(&error("E0425", "cannot find value `DATA` in this scope"))
            .gate(false, &roots, false)
            .is_ok(),
        "post-expansion name errors keep complete dep-info"
    );
}

#[test]
fn probe_coverage_requires_witness_but_respects_shadows_and_data() {
    let root = temp_root("r23-coverage");
    write_file(&root, "crates/consumer/src/lib.rs", "include!(\"imports.rs\");\n");
    write_file(&root, "crates/consumer/src/imports.rs", "include!(\"../../../outside.inc\");\n");
    write_file(&root, "outside.inc", "pub fn outside() {}\n");
    write_file(&root, "outside.txt", "data\n");
    let root_canon = fs::canonicalize(&root).expect("canonical root");
    let source = "include!(\"imports.rs\");\n";
    let empty_observed = HashSet::new();
    let no_shadows = HashSet::new();
    let empty_features = HashSet::new();
    fn coverage_query<'a>(
        root: &'a Path,
        root_canon: &'a Path,
        source: &'a str,
        features: &'a HashSet<String>,
        dependency_shadows: &'a HashSet<String>,
    ) -> probe_coverage::CoverageQuery<'a> {
        probe_coverage::CoverageQuery {
            root,
            root_canon,
            crate_rel: "crates/consumer",
            source_rel: "crates/consumer/src/lib.rs",
            source,
            dependency_shadows,
            test_build: false,
            features,
        }
    }
    let missing = probe_coverage::unwitnessed_targets(
        &coverage_query(&root, &root_canon, source, &empty_features, &no_shadows),
        &empty_observed,
    )
    .expect("coverage scan");
    assert!(
        missing.iter().any(|target| target.ends_with("outside.inc")),
        "unwitnessed code include must be reported: {missing:?}"
    );
    let mut observed = HashSet::new();
    observed.insert("outside.inc".to_string());
    let witnessed =
        probe_coverage::unwitnessed_targets(&coverage_query(&root, &root_canon, source, &empty_features, &no_shadows), &observed)
            .expect("coverage scan with witness");
    assert!(witnessed.is_empty(), "{witnessed:?}");

    // Data includes are intentionally shadowed by probes.
    write_file(
        &root,
        "crates/consumer/src/lib.rs",
        "const D: &str = include_str!(\"../../../outside.txt\");\n",
    );
    let data_only = probe_coverage::unwitnessed_targets(
        &coverage_query(
            &root,
            &root_canon,
            "const D: &str = include_str!(\"../../../outside.txt\");\n",
            &empty_features,
            &no_shadows,
        ),
        &empty_observed,
    )
    .expect("data coverage scan");
    assert!(data_only.is_empty(), "data includes must not require code witness: {data_only:?}");

    // Dependency macro shadowing `include` makes the source include inert.
    let shadow_source = "#[macro_use]\nextern crate fixture_helper;\ninclude!(\"../../../outside.inc\");\n";
    write_file(&root, "crates/consumer/src/lib.rs", shadow_source);
    let mut shadows = HashSet::new();
    shadows.insert("include".to_string());
    let shadowed = probe_coverage::unwitnessed_targets(
        &coverage_query(&root, &root_canon, shadow_source, &empty_features, &shadows),
        &empty_observed,
    )
    .expect("shadow coverage scan");
    assert!(shadowed.is_empty(), "dependency shadow must make include inert: {shadowed:?}");
    fs::remove_dir_all(&root).expect("remove root");
}

#[test]
fn dep_reexports_resolve_transitive_modules_and_feature_sets() {
    let files = vec![
        (
            "crates/helper/src/lib.rs".to_string(),
            "mod sub;\n\
             mod m;\n\
             pub use sub::inc;\n\
             pub use m::p;\n\
             #[macro_export]\n\
             macro_rules! dto_path { () => { \"../../../outside.rs\" }; }\n\
             pub mod nested { pub use crate::dto_path; pub use crate::include; }\n"
                .to_string(),
        ),
        ("crates/helper/src/sub.rs".to_string(), "pub use std::include as inc;\n".to_string()),
        ("crates/helper/src/m.rs".to_string(), "pub use core::concat as p;\n".to_string()),
    ];
    let mut macro_exports = HashSet::new();
    macro_exports.insert("dto_path".to_string());
    macro_exports.insert("include".to_string());
    let facts = dep_reexports::collect_reexports("crates/helper/src/lib.rs", &files, &HashSet::new(), &[], &macro_exports);
    assert_eq!(facts.builtin_reexports.get("inc").map(String::as_str), Some("include"));
    assert_eq!(facts.builtin_reexports.get("sub::inc").map(String::as_str), Some("include"));
    assert_eq!(facts.builtin_reexports.get("p").map(String::as_str), Some("concat"));
    assert_eq!(facts.builtin_reexports.get("m::p").map(String::as_str), Some("concat"));
    assert!(facts.exported_names.contains("nested::dto_path"), "{:?}", facts.exported_names);
    assert!(facts.exported_names.contains("nested::include"), "{:?}", facts.exported_names);

    let mut feature_map = std::collections::BTreeMap::new();
    feature_map.insert("default".to_string(), vec!["shadow".to_string()]);
    feature_map.insert("shadow".to_string(), Vec::new());
    feature_map.insert("x".to_string(), Vec::new());
    let extras = PackageExtras {
        feature_map,
        ..PackageExtras::default()
    };
    let helper = package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", Vec::new());
    let disabled = DependencySpec {
        root: "fixture_helper".to_string(),
        name: "fixture-helper".to_string(),
        features: Vec::new(),
        uses_default_features: false,
        optional: false,
        target: None,
        kind: None,
    };
    assert!(dependency_feature_set(&helper, &extras, &disabled).is_empty());
    let default_spec = DependencySpec {
        uses_default_features: true,
        ..disabled.clone()
    };
    let default_features = dependency_feature_set(&helper, &extras, &default_spec);
    assert!(default_features.contains(&"shadow".to_string()), "{default_features:?}");
    let enabled = DependencySpec {
        features: vec!["x".to_string()],
        uses_default_features: false,
        ..disabled
    };
    assert_eq!(dependency_feature_set(&helper, &extras, &enabled), vec!["x".to_string()]);
}

#[test]
fn probe_shadow_disables_target_gated_modules_and_fragments_only() {
    let module = disable_target_gated_include_shadows("#[cfg(unix)]\nmod common;\ninclude!(\"../../../outside.rs\");\n")
        .expect("transform module")
        .expect("module gated");
    assert!(module.contains("#[cfg(any())]"), "{module}");
    let path_module = disable_target_gated_include_shadows("#[cfg_attr(unix, path = \"shadow.rs\")]\nmod common;\n")
        .expect("transform path module")
        .expect("path module gated");
    assert!(path_module.contains("#[cfg(any())]"), "{path_module}");
    let fragment = disable_target_gated_include_shadows("#[cfg(unix)]\ninclude!(\"frag.rs\");\n")
        .expect("transform fragment")
        .expect("fragment gated");
    assert!(fragment.contains("#[cfg(any())]"), "{fragment}");
    assert!(
        disable_target_gated_include_shadows("#[cfg_attr(unix, macro_export)]\nmacro_rules! include { ($($t:tt)*) => {}; }\n")
            .expect("transform export attr")
            .is_none(),
        "cfg_attr(unix, macro_export) leaves the local macro in scope on every target"
    );
    assert!(
        disable_target_gated_include_shadows("#[cfg(all(test, not(unix)))]\nmod test_only;\n")
            .expect("transform test-gated module")
            .is_none(),
        "test-conjoined target gates stay with test polarity overlays"
    );
}

fn dep_facts_for_rewrite() -> RewriteDeps {
    let mut exported = std::collections::BTreeSet::new();
    for name in ["dto_path", "m::dto_path", "include", "m::include", "inc", "m::inc"] {
        exported.insert(name.to_string());
    }
    let mut builtin = std::collections::BTreeMap::new();
    builtin.insert("inc".to_string(), "include".to_string());
    builtin.insert("m::inc".to_string(), "include".to_string());
    builtin.insert("p".to_string(), "concat".to_string());
    let mut shadow = std::collections::BTreeSet::new();
    shadow.insert("include".to_string());
    let facts = DependencyFacts {
        shadow_macros: shadow,
        builtin_reexports: builtin,
        exported_names: exported,
    };
    let mut map = HashMap::new();
    map.insert("helper".to_string(), facts);
    RewriteDeps { facts: map }
}

#[test]
fn probe_rewrite_handles_nested_reexports_and_fails_closed_on_nested_args() {
    let deps = dep_facts_for_rewrite();
    let empty: Vec<String> = Vec::new();
    let world = empty_world(&empty, &empty);

    let nested_shadow = rewrite_source(
        "crates/consumer/src/lib.rs",
        "use helper::m::include;\ninclude!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world,
        &deps,
    )
    .expect("rewrite nested shadow");
    assert!(nested_shadow.prelude.contains("macro_rules! include"), "{}", nested_shadow.prelude);
    let source = nested_shadow.source.unwrap_or_default();
    assert!(!source.contains("std"), "must not rewrite nested shadow to std include: {source}");

    let nested_arg = rewrite_source(
        "crates/consumer/src/lib.rs",
        "include!(helper::m::dto_path!());\npub fn lib() {}\n",
        &world,
        &deps,
    )
    .expect_err("nested macro in include! argument must fail closed");
    assert!(nested_arg.contains("dependency macro"), "{nested_arg}");

    let nested_use_arg = rewrite_source(
        "crates/consumer/src/lib.rs",
        "use helper::m::dto_path as p;\ninclude!(p!());\npub fn lib() {}\n",
        &world,
        &deps,
    )
    .expect_err("nested imported macro in include! argument must fail closed");
    assert!(nested_use_arg.contains("dependency macro"), "{nested_use_arg}");

    let concat_reexport = rewrite_source(
        "crates/consumer/src/lib.rs",
        "include!(helper::p!(\"../../../outside.rs\"));\npub fn lib() {}\n",
        &world,
        &deps,
    )
    .expect_err("arbitrary reexported macro in include! argument must fail closed");
    assert!(concat_reexport.contains("dependency macro"), "{concat_reexport}");

    let glob = rewrite_source(
        "crates/consumer/src/lib.rs",
        "use helper::*;\ninc!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world,
        &deps,
    )
    .expect("glob builtin reexport rewrite");
    let glob_source = glob.source.expect("glob rewrite changes source");
    assert!(glob_source.contains("std") && glob_source.contains("inc"), "{glob_source}");

    let qualified = rewrite_source(
        "crates/consumer/src/lib.rs",
        "helper::inc!(\"../../../outside.rs\");\npub fn lib() {}\n",
        &world,
        &deps,
    )
    .expect("qualified builtin reexport rewrite");
    let qualified_source = qualified.source.expect("qualified rewrite changes source");
    assert!(
        qualified_source.contains("std") && qualified_source.contains("include"),
        "{qualified_source}"
    );
}

#[test]
fn macro_guard_rejects_crate_alias_include_in_macro_body() {
    let source = "pub use core::include as i;\n#[macro_export]\nmacro_rules! m { () => { mod inner { $crate::i!(\"../../../outside.rs\"); } } }\npub fn helper() {}\n";
    let tokens = super::super::rust_source::tokenize(source).expect("tokenize");
    let hints = SourceHints::scan(source);
    let facts =
        macro_guard::collect_macro_guard_facts(&[("crates/helper/src/lib.rs".to_string(), source.to_string())], &HashSet::new());
    let error = macro_guard::macro_path_synthesis_error(&tokens, hints, &facts);
    assert!(error.is_some_and(|detail| detail.contains("include!")), "{error:?}");

    let benign = "pub use core::concat as i;\n#[macro_export]\nmacro_rules! m { () => { $crate::i!(\"a\", \"b\"); } }\n";
    let benign_tokens = super::super::rust_source::tokenize(benign).expect("tokenize benign");
    let benign_hints = SourceHints::scan(benign);
    let benign_facts =
        macro_guard::collect_macro_guard_facts(&[("crates/helper/src/lib.rs".to_string(), benign.to_string())], &HashSet::new());
    assert!(macro_guard::macro_path_synthesis_error(&benign_tokens, benign_hints, &benign_facts).is_none());
}

#[test]
fn cargo_env_supplies_cargo_compile_time_variables() {
    let root = temp_root("r23-cargo-env");
    let vars = cargo_env::package_env_vars(
        &root,
        "crates/consumer",
        "fixture-consumer",
        "1.2.3-beta.4+build",
        "crates/consumer/src/lib.rs",
        Path::new("/tmp/mirror-root"),
        &["on".to_string()],
    );
    let map: HashMap<String, String> = vars.into_iter().collect();
    assert_eq!(map.get("CARGO_PKG_VERSION_MAJOR").map(String::as_str), Some("1"));
    assert_eq!(map.get("CARGO_PKG_VERSION_MINOR").map(String::as_str), Some("2"));
    assert_eq!(map.get("CARGO_PKG_VERSION_PATCH").map(String::as_str), Some("3"));
    assert_eq!(map.get("CARGO_PKG_VERSION_PRE").map(String::as_str), Some("beta.4"));
    assert_eq!(map.get("CARGO_PKG_AUTHORS").map(String::as_str), Some(""));
    assert_eq!(map.get("CARGO_CRATE_NAME").map(String::as_str), Some("fixture_consumer"));
    assert_eq!(
        map.get("CARGO_MANIFEST_PATH").map(String::as_str),
        Some("/tmp/mirror-root/crates/consumer/Cargo.toml")
    );
    assert_eq!(map.get("CARGO_FEATURE_ON").map(String::as_str), Some("1"));
    assert!(map.keys().any(|key| key.starts_with("CARGO_CFG_")), "{map:?}");
    assert_eq!(map.get("CARGO_BIN_NAME"), None);
    fs::remove_dir_all(&root).expect("remove root");
}
