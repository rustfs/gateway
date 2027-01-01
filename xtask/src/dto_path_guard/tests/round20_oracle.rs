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

//! Regression tests for the eighteenth adversarial review round oracle and cross findings.
//!
//! Responsible for: safe OUT_DIR stub roots, iterative stub creation and stub failure messages,
//! tail-guided rustc dep-info parsing including uplifted single-rule files, rust_source plain-text
//! and nesting bounds, profile array-of-table parsing, OUT_DIR evidence policy, zero-audited-unit
//! diagnostics, and build-depinfo source-cache helpers. NOT responsible for: end-to-end Cargo
//! fixtures (covered by scripts). Upstream: `probe.rs`, `out_dir_stubs.rs`, `depinfo_scan.rs`,
//! `depinfo_facts.rs`, `profile_cfgs.rs`, `rust_source.rs`, and `build_depinfo.rs`. Downstream:
//! `cargo test -p xtask`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_depinfo::{build_script_out_dir_allowed, candidate_profiles, finish_audit};
use super::super::depinfo_facts::UnitTargetKind;
use super::super::depinfo_scan::{
    DepInfoFormat, generated_sources_inert, is_uplifted_example_duplicate, parse_dep_info_detailed,
};
use super::super::out_dir_stubs::OutDirStubRoot;
use super::super::package_scan::TrackedFiles;
use super::super::probe::{ProbeContext, ProbeInvocation, ProbeMode, parse_dep_info, probe};
use super::super::profile_cfgs::ProfileResolver;
use super::super::rust_source::{is_rust_source, tokenize};

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round20-oracle-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round20 oracle temp root");
    root
}

fn tracked(generated: Vec<&str>) -> TrackedFiles {
    TrackedFiles {
        sources: Vec::new(),
        excluded: Vec::new(),
        generated_sources: generated.into_iter().map(str::to_string).collect(),
        extra_sources: Vec::new(),
        support_sources: Vec::new(),
        symlinks: Vec::new(),
    }
}

#[test]
fn out_dir_stub_root_rejects_existing_entries_symlinks_and_traversal() {
    let root = temp_root("stub-root");
    let mirror = root.join("mirror");
    fs::create_dir_all(mirror.join("crates/consumer")).expect("create mirror crate dir");
    #[cfg(unix)]
    {
        let target = root.join("outside");
        fs::create_dir_all(&target).expect("create outside target");
        std::os::unix::fs::symlink(&target, mirror.join("crates/consumer/__dto_guard_out_dir__")).expect("create stub symlink");
        assert!(OutDirStubRoot::prepare(&mirror, "crates/consumer").is_err());
        assert!(!target.join("gen.rs").exists());
        fs::remove_file(mirror.join("crates/consumer/__dto_guard_out_dir__")).expect("remove stub symlink");
    }
    fs::create_dir(mirror.join("crates/consumer/__dto_guard_out_dir__")).expect("create pre-existing stub dir");
    assert!(OutDirStubRoot::prepare(&mirror, "crates/consumer").is_err());
    fs::remove_dir(mirror.join("crates/consumer/__dto_guard_out_dir__")).expect("remove pre-existing stub dir");
    assert!(OutDirStubRoot::prepare(&mirror, "crates/../consumer").is_err());

    let mut stub_root = OutDirStubRoot::prepare(&mirror, "crates/consumer").expect("prepare safe stub root");
    assert!(stub_root.ensure_stub("nested/gen.rs").expect("create nested stub"));
    assert!(stub_root.root().join("nested/gen.rs").is_file());
    assert!(!stub_root.ensure_stub("nested/gen.rs").expect("existing stub accepted"));
    assert!(stub_root.ensure_stub("../escape.rs").is_err());
    assert!(stub_root.ensure_stub("/abs.rs").is_err());
    assert!(stub_root.ensure_stub("nested/../../escape.rs").is_err());

    #[cfg(unix)]
    {
        let outside = root.join("outside-component");
        fs::create_dir_all(&outside).expect("create outside component");
        std::os::unix::fs::symlink(&outside, stub_root.root().join("sub")).expect("create component symlink");
        assert!(stub_root.ensure_stub("sub/gen.rs").is_err());
        assert!(!outside.join("gen.rs").exists());
    }
    fs::remove_dir_all(&root).expect("remove stub-root temp root");
}

#[cfg(unix)]
#[test]
fn probe_stub_out_dir_fails_closed_on_crate_symlink_without_writing() {
    let root = temp_root("probe-symlink");
    fs::create_dir_all(root.join("crates/consumer/src")).expect("create crate source dir");
    let source = "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\npub fn lib() {}\n";
    fs::write(root.join("crates/consumer/src/lib.rs"), source).expect("write crate source");
    let target = root.join("outside-target");
    fs::create_dir_all(&target).expect("create outside target");
    std::os::unix::fs::symlink(&target, root.join("crates/consumer/__dto_guard_out_dir__")).expect("create crate stub symlink");
    let scratch = temp_root("probe-symlink-scratch");
    let features: Vec<String> = Vec::new();
    let extra_cfgs: Vec<String> = Vec::new();
    let overrides = HashMap::new();
    let dependency_macro_exports: HashMap<String, Vec<String>> = HashMap::new();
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
    };
    let invocation = ProbeInvocation {
        scratch: &scratch,
        index: 0,
        tag: "stub",
        overrides: &overrides,
    };
    assert!(
        probe(
            &root,
            &context,
            source,
            ProbeMode {
                test_cfg: false,
                test_harness: false,
                shadow_include: false,
                debug_assertions: true,
                stub_out_dir: true,
            },
            &invocation,
        )
        .is_err()
    );
    assert!(!target.join("gen.rs").exists());
    assert!(!root.join("crates/consumer/src/gen.rs").exists());
    fs::remove_dir_all(&root).expect("remove probe symlink root");
    fs::remove_dir_all(&scratch).expect("remove probe symlink scratch");
}

#[test]
fn probe_stub_out_dir_synthesizes_submodule_and_split_literals() {
    let root = temp_root("probe-stub-sub");
    fs::create_dir_all(root.join("crates/consumer/src")).expect("create crate source dir");
    let source = "mod nested;\npub fn lib() {}\n";
    fs::write(root.join("crates/consumer/src/lib.rs"), source).expect("write lib");
    fs::write(
        root.join("crates/consumer/src/nested.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/\", \"gen\", \".rs\"));\n",
    )
    .expect("write nested");
    let scratch = temp_root("probe-sub-scratch");
    let features: Vec<String> = Vec::new();
    let extra_cfgs: Vec<String> = Vec::new();
    let overrides = HashMap::new();
    let dependency_macro_exports: HashMap<String, Vec<String>> = HashMap::new();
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
    };
    let invocation = ProbeInvocation {
        scratch: &scratch,
        index: 0,
        tag: "stub",
        overrides: &overrides,
    };
    let outcome = probe(
        &root,
        &context,
        source,
        ProbeMode {
            test_cfg: false,
            test_harness: false,
            shadow_include: false,
            debug_assertions: true,
            stub_out_dir: true,
        },
        &invocation,
    )
    .expect("probe synthesizes nested OUT_DIR stub");
    assert!(
        outcome
            .dependencies
            .iter()
            .any(|dependency| dependency.ends_with("__dto_guard_out_dir__/gen.rs")),
        "{:?}",
        outcome.dependencies
    );

    let traversal = "include!(concat!(env!(\"OUT_DIR\"), \"/../../outside.rs\"));\npub fn lib() {}\n";
    let traversal_invocation = ProbeInvocation {
        scratch: &scratch,
        index: 1,
        tag: "traversal",
        overrides: &overrides,
    };
    let error = probe(
        &root,
        &context,
        traversal,
        ProbeMode {
            test_cfg: false,
            test_harness: false,
            shadow_include: false,
            debug_assertions: true,
            stub_out_dir: true,
        },
        &traversal_invocation,
    )
    .err()
    .expect("stub traversal fails closed");
    assert!(!error.contains("run check-dto-cargo-oracle"), "{error}");
    fs::remove_dir_all(&root).expect("remove submodule root");
    fs::remove_dir_all(&scratch).expect("remove submodule scratch");
}

#[test]
fn dep_info_parser_accepts_uplift_spaces_and_rejects_ambiguous_rules() {
    let uplift = "/private/tmp/x/target/debug/examples/ex: /private/tmp/x/crates/consumer/tests/ex.rs /private/tmp/x/crates/consumer/tests/helper.rs\n";
    let (deps, format) = parse_dep_info_detailed(uplift).expect("uplift dep-info parses");
    assert_eq!(format, DepInfoFormat::Uplifted);
    assert_eq!(
        deps,
        vec![
            "/private/tmp/x/crates/consumer/tests/ex.rs".to_string(),
            "/private/tmp/x/crates/consumer/tests/helper.rs".to_string(),
        ]
    );
    assert!(parse_dep_info("out: a\nb\n").is_err());
    assert!(parse_dep_info("out: a: b\n").is_err());

    let filename = format!("a{}b.rs", " ".repeat(10));
    let escaped = filename.replace(' ', "\\ ");
    let tailed = format!("out.d: crates/consumer/src/lib.rs {escaped}\n\ncrates/consumer/src/lib.rs:\n{escaped}:\n");
    let parsed = parse_dep_info(&tailed).expect("ten-space filename resolves against tail");
    assert_eq!(parsed, vec!["crates/consumer/src/lib.rs".to_string(), filename]);

    let weird = "out/lib.d: src/lib.rs src/a\n\nb.rs src/a\\ b.rs\n\nsrc/lib.rs:\nsrc/a\n\nb.rs:\nsrc/a\\ b.rs:\n";
    let parsed = parse_dep_info(weird).expect("double-newline filename parses");
    assert!(parsed.iter().any(|dependency| dependency == "src/a\n\nb.rs"), "{parsed:?}");
    assert!(parsed.iter().any(|dependency| dependency == "src/a b.rs"), "{parsed:?}");

    let separator_attack = format!("out.d: {}z\n\nz:\n", "x: ".repeat(400));
    let error = parse_dep_info(&separator_attack).expect_err("many separators fail closed");
    assert!(error.contains("too ambiguous"), "{error}");
    assert!(parse_dep_info("").is_err());
    assert!(parse_dep_info("\n\n").is_err());
}

#[test]
fn rust_source_rejects_plain_text_bare_expressions_and_over_nesting() {
    for data in [
        "rustfs-gateway\n",
        "1 + 2\n",
        "secret()\n",
        "Foo::<u8>\n",
        "hello world\n",
        "{}\n",
        "{\"a\": 1}\n",
        "[1, 2, 3]\n",
        "data\n",
    ] {
        assert!(!is_rust_source(data), "data must stay non-Rust: {data:?}");
    }
    for source in [
        "pub fn f() {}\n",
        "const DATA: &str = \"{}\";\n",
        "{ fn secret() -> i32 { 42 } secret() }\n",
        "let x = 1;\n",
        "if true {}\n",
        "#[cfg(unix)] 1\n",
        "foo::<{ #[path = \"outside.rs\"] mod pwn; 0 }>\n",
        "include!(\"fragment.rs\");\n",
    ] {
        assert!(is_rust_source(source), "Rust construct must be recognized: {source:?}");
    }
    let deep = format!("pub fn f() {{ {} }}", "(".repeat(20_000));
    assert!(tokenize(&deep).is_err());
    let deep_comment = format!("// {}\npub fn f() {{}}\n", "(".repeat(1_000));
    assert!(tokenize(&deep_comment).is_ok());
    let deep_string = format!("const S: &str = \"{}\";\n", "(".repeat(1_000));
    assert!(tokenize(&deep_string).is_ok());
    let deep_raw = format!("const S: &str = r#\"{}\"#;\n", "(".repeat(1_000));
    assert!(tokenize(&deep_raw).is_ok());
    assert!(tokenize("pub fn f() { (((1))) }\n").is_ok());
}

#[test]
fn profile_resolver_parses_array_tables_without_truncating_profiles() {
    let root = temp_root("profile-arrays");
    fs::write(
        root.join("Cargo.toml"),
        concat!(
            "[[workspace.metadata.tool]]\nname = \"x\"\n# \"\"\"\n",
            "[profile.dev.package.fixture-consumer]\ndebug-assertions = false\n",
        ),
    )
    .expect("write manifest");
    let resolver = ProfileResolver::load(&root);
    assert!(!resolver.effective_debug_assertions("dev", "fixture-consumer", true));
    assert!(!resolver.effective_debug_assertions("test", "fixture-consumer", true));
    fs::remove_dir_all(&root).expect("remove profile-arrays root");
}

#[test]
fn build_depinfo_candidate_profiles_include_test_for_debug_units() {
    let lib_profiles = candidate_profiles("debug", UnitTargetKind::Lib);
    assert!(lib_profiles.contains(&"test".to_string()), "{lib_profiles:?}");
    assert!(lib_profiles.contains(&"dev".to_string()), "{lib_profiles:?}");
    let other_profiles = candidate_profiles("debug", UnitTargetKind::Other);
    assert!(other_profiles.contains(&"test".to_string()), "{other_profiles:?}");
    let bench_profiles = candidate_profiles("debug", UnitTargetKind::Bench);
    assert!(bench_profiles.contains(&"release".to_string()), "{bench_profiles:?}");
    assert_eq!(candidate_profiles("release", UnitTargetKind::Lib), vec!["release".to_string()]);
}

#[test]
fn build_script_out_dir_allowed_requires_cargo_oracle_directories() {
    let root = temp_root("outdir-allowed");
    let layout = root.join("target");
    let unit = layout.join("debug/build/fixture-consumer-0123456789abcdef");
    let out_dir = unit.join("out");
    fs::create_dir_all(&out_dir).expect("create build out dir");
    let actual = out_dir.join("gen.rs");
    fs::write(&actual, "").expect("write generated file");
    assert!(!build_script_out_dir_allowed(&actual, "fixture-consumer", &layout, Some("debug"), None));
    let allowed: HashSet<PathBuf> = HashSet::from([out_dir.clone()]);
    assert!(build_script_out_dir_allowed(
        &actual,
        "fixture-consumer",
        &layout,
        Some("debug"),
        Some(&allowed)
    ));
    let wrong: HashSet<PathBuf> = HashSet::from([layout.join("debug/build/fixture-consumer-fedcba9876543210/out")]);
    assert!(!build_script_out_dir_allowed(
        &actual,
        "fixture-consumer",
        &layout,
        Some("debug"),
        Some(&wrong)
    ));
    assert!(!build_script_out_dir_allowed(
        &actual,
        "other-package",
        &layout,
        Some("debug"),
        Some(&allowed)
    ));
    fs::remove_dir_all(&root).expect("remove outdir allowed root");
}

#[test]
fn build_depinfo_zero_audited_units_reports_accumulated_issues() {
    let deps_dir = Path::new("/tmp/dto-round20-deps");
    let issue = "fixture_consumer-0123456789abcdef.d: rustc emitted no dependency rules".to_string();
    let reported = finish_audit(0, vec![issue.clone()], deps_dir).expect("accumulated issue returned");
    assert_eq!(reported, vec![issue]);
    let generic = finish_audit(0, Vec::new(), deps_dir).expect_err("empty audit fails");
    assert!(generic.contains("no workspace crate source units found"), "{generic}");
    assert!(finish_audit(1, Vec::new(), deps_dir).expect("audited unit ok").is_empty());
}

#[test]
fn generated_sources_inert_check_detects_include_constructs() {
    let root = temp_root("generated-inert");
    fs::create_dir_all(root.join("generated")).expect("create generated dir");
    fs::write(root.join("generated/plain.rs"), "pub fn plain() {}\n").expect("write plain generated");
    let only_plain = tracked(vec!["generated/plain.rs"]);
    assert!(generated_sources_inert(&root, &only_plain, &["generated/plain.rs".to_string()]));

    fs::write(root.join("generated/path.rs"), "#[path = \"../outside.rs\"]\nmod pwn;\n").expect("write path generated");
    let with_path = tracked(vec!["generated/plain.rs", "generated/path.rs"]);
    assert!(!generated_sources_inert(&root, &with_path, &["generated/path.rs".to_string()]));
    let hidden_rust = tracked(vec!["generated/plain.rs"]);
    assert!(!generated_sources_inert(&root, &hidden_rust, &["generated/data.inc".to_string()]));
    fs::remove_dir_all(&root).expect("remove generated-inert root");
}

#[test]
fn uplifted_example_dep_info_is_skipped_only_with_hashed_companion() {
    let root = temp_root("uplift-companion");
    let examples = root.join("target/debug/examples");
    fs::create_dir_all(&examples).expect("create examples dir");
    let uplift = examples.join("ex.d");
    fs::write(&uplift, "examples/ex: crates/consumer/tests/ex.rs\n").expect("write uplift");
    assert!(!is_uplifted_example_duplicate(&uplift));
    let hashed = examples.join("ex-0123456789abcdef.d");
    fs::write(&hashed, "").expect("write hashed companion");
    assert!(is_uplifted_example_duplicate(&uplift));
    assert!(!is_uplifted_example_duplicate(&hashed));
    let deps = root.join("target/debug/deps");
    fs::create_dir_all(&deps).expect("create deps dir");
    let misplaced = deps.join("ex.d");
    fs::write(&misplaced, "").expect("write misplaced");
    assert!(!is_uplifted_example_duplicate(&misplaced));
    let allowed: HashSet<PathBuf> = HashSet::from([examples.join("ex-0123456789abcdef.d")]);
    assert!(allowed.contains(&hashed));
    fs::remove_dir_all(&root).expect("remove uplift companion root");
}
