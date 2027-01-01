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

//! Regression tests for the seventeenth adversarial review's oracle, profile, and dep-info fixes.
//!
//! Responsible for: toolchain TOML parsing, profile inheritance and package overrides, per-unit
//! fingerprint kinds, excluded-crate fact discovery, build-script cfg worlds, OUT_DIR evidence and
//! stub probes, Rust-source classification, and ctime-based dep-info staleness.
//! NOT responsible for: end-to-end Cargo fixtures (covered by the round-17/18/19 scripts).
//! Upstream: `cargo_oracle.rs`, `profile_cfgs.rs`, `depinfo_facts.rs`, `depinfo_scan.rs`,
//! `build_depinfo.rs`, `probe.rs`, `out_dir_stubs.rs`, and `rust_source.rs`.
//! Downstream: `cargo test -p xtask`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use proc_macro2::TokenStream;

use super::super::build_depinfo::build_script_out_dir_allowed;
use super::super::cargo_oracle::pinned_toolchain;
use super::super::cfg_polarity::{GateState, TargetCfg, gate_state_with_crate};
use super::super::cfg_scan::parse_cfg_expr;
use super::super::depinfo_facts::{UnitTargetKind, package_crate_map, package_feature_facts, unit_target_kind};
use super::super::depinfo_scan::anchored_out_dir;
use super::super::out_dir_stubs::out_dir_stub_paths;
use super::super::probe::{ProbeContext, ProbeInvocation, ProbeMode, probe};
use super::super::profile_cfgs::{ProfileResolver, build_script_cfgs};
use super::super::rust_source::is_rust_source;
use super::support::temp_root;

#[test]
fn pinned_toolchain_parses_every_valid_toml_form() {
    let cases = [
        (
            "multiline",
            "description = \"\"\"\n[toolchain]\nchannel = \"1.101.0\"\n\"\"\"\n[toolchain]\nchannel = \"1.97.1\"\n",
        ),
        ("quoted_table", "[\"toolchain\"]\nchannel = \"1.97.1\"\n"),
        ("quoted_key", "[toolchain]\n\"channel\" = \"1.97.1\"\n"),
        ("inline", "toolchain = { channel = \"1.97.1\" }\n"),
        ("dotted", "toolchain.channel = \"1.97.1\"\n"),
        ("bom", "\u{feff}[toolchain]\nchannel = \"1.97.1\"\n"),
        ("comment", "[toolchain]\nchannel = \"1.97.1\" # pinned for CI\n"),
    ];
    for (name, content) in cases {
        let root = temp_root(name);
        fs::write(root.join("rust-toolchain.toml"), content).expect("write toolchain");
        assert_eq!(pinned_toolchain(&root).as_deref(), Some("1.97.1"), "{name}");
        fs::remove_dir_all(&root).expect("remove toolchain root");
    }
    let root = temp_root("missing");
    assert_eq!(pinned_toolchain(&root), None);
    fs::write(root.join("rust-toolchain.toml"), "[toolchain\nchannel = \"1.97.1\"\n").expect("write invalid toolchain");
    assert_eq!(pinned_toolchain(&root), None);
    fs::remove_dir_all(&root).expect("remove invalid toolchain root");
}

#[test]
fn profile_resolver_honors_implicit_inheritance_and_override_precedence() {
    let root = temp_root("profiles");
    fs::write(
        root.join("Cargo.toml"),
        concat!(
            "[profile.test]\ndebug-assertions = false\n",
            "[profile.dev.package.fixture-consumer]\ndebug-assertions = true\n",
            "[profile.dev.package.other_consumer]\ndebug-assertions = false\n",
        ),
    )
    .expect("write profile manifest");
    let resolver = ProfileResolver::load(&root);
    assert_eq!(resolver.package_debug_assertions("test", "fixture-consumer", true), Some(true));
    assert!(resolver.effective_debug_assertions("test", "fixture-consumer", true));
    assert!(!resolver.effective_debug_assertions("test", "unrelated", true));
    // Cargo package-override specs match package names exactly; underscores are not normalized.
    assert!(resolver.effective_debug_assertions("dev", "other-consumer", true));
    assert!(!resolver.effective_debug_assertions("dev", "other_consumer", true));
    fs::remove_dir_all(&root).expect("remove profile root");
}

#[test]
fn profile_resolver_parses_dotted_inline_and_array_table_manifests() {
    let root = temp_root("dotted");
    fs::write(
        root.join("Cargo.toml"),
        concat!(
            "[[test]]\nname = \"t\"\npath = \"tests/t.rs\"\n",
            "[profile.dev]\npackage.fixture-consumer.debug-assertions = false\n",
        ),
    )
    .expect("write dotted manifest");
    let resolver = ProfileResolver::load(&root);
    assert!(!resolver.effective_debug_assertions("dev", "fixture-consumer", true));
    assert!(!resolver.effective_debug_assertions("test", "fixture-consumer", true));

    fs::write(root.join("Cargo.toml"), "[profile]\ntest = { debug-assertions = false }\n").expect("write inline manifest");
    let resolver = ProfileResolver::load(&root);
    assert!(!resolver.debug_assertions("test"));
    fs::remove_dir_all(&root).expect("remove dotted profile root");
}

#[test]
fn profile_resolver_applies_wildcard_only_to_non_workspace_packages() {
    let root = temp_root("wildcard");
    fs::write(root.join("Cargo.toml"), "[profile.dev.package.\"*\"]\ndebug-assertions = false\n")
        .expect("write wildcard manifest");
    let resolver = ProfileResolver::load(&root);
    assert!(resolver.debug_assertions("dev"));
    assert!(!resolver.effective_debug_assertions("dev", "fixture-helper", false));
    assert!(resolver.effective_debug_assertions("dev", "fixture-helper", true));
    fs::remove_dir_all(&root).expect("remove wildcard root");
}

#[test]
fn excluded_crate_manifests_resolve_fingerprint_facts_and_build_cfgs() {
    let root = temp_root("excluded-facts");
    let deps = root.join("target/debug/deps");
    fs::create_dir_all(&deps).expect("create deps");
    fs::create_dir_all(root.join("crates/helper/src")).expect("create helper dir");
    fs::write(
        root.join("crates/helper/Cargo.toml"),
        "[package]\nname = \"fixture-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write helper manifest");
    assert_eq!(
        package_crate_map(&root, &[]).get("fixture-helper").map(String::as_str),
        Some("crates/helper")
    );

    let fingerprint = root.join("target/debug/.fingerprint/fixture-helper-0123456789abcdef");
    fs::create_dir_all(&fingerprint).expect("create fingerprint");
    fs::write(
        fingerprint.join("lib-fixture_helper.json"),
        "{\"features\":\"[\\\"on\\\"]\",\"rustflags\":[]}",
    )
    .expect("write fingerprint json");
    let facts = package_feature_facts(&root, &deps, &[]);
    assert_eq!(
        facts.by_crate.get("crates/helper").cloned().flatten(),
        Some(HashSet::from(["on".to_string()]))
    );
    let dep_file = deps.join("fixture_helper-0123456789abcdef.d");
    assert_eq!(unit_target_kind(&dep_file), UnitTargetKind::Lib);
    fs::write(fingerprint.join("test-integration-test-t.json"), "{}").expect("write test fingerprint");
    let test_file = deps.join("t-0123456789abcdef.d");
    assert_eq!(unit_target_kind(&test_file), UnitTargetKind::Test);
    fs::write(fingerprint.join("test-bench-b.json"), "{}").expect("write bench fingerprint");
    assert_eq!(unit_target_kind(&dep_file), UnitTargetKind::Bench);

    fs::write(root.join("crates/helper/build.rs"), "fn main() {}\n").expect("write helper build script");
    for hash in ["0123456789abcdef", "fedcba9876543210"] {
        let fingerprint_dir = root.join("target/debug/.fingerprint").join(format!("fixture-helper-{hash}"));
        fs::create_dir_all(&fingerprint_dir).expect("create build script fingerprint");
        fs::write(
            fingerprint_dir.join("run-build-script-build-script-build.json"),
            "{\"local\":[{\"Precalculated\":\"0s (build.rs)\"}]}",
        )
        .expect("write run-build-script fingerprint");
    }
    let build_a = root.join("target/debug/build/fixture-helper-0123456789abcdef");
    let build_b = root.join("target/debug/build/fixture-helper-fedcba9876543210");
    let build_fake = root.join("target/debug/build/fixture-helper-aaaaaaaaaaaaaaaa");
    fs::create_dir_all(&build_a).expect("create build a");
    fs::create_dir_all(&build_b).expect("create build b");
    fs::create_dir_all(&build_fake).expect("create fake build");
    fs::write(build_a.join("output"), "cargo:rustc-cfg=gen_cfg\n").expect("write output a");
    fs::write(build_b.join("output"), "cargo:rustc-cfg=feature=\"on\"\n").expect("write output b");
    fs::write(build_fake.join("output"), "cargo:rustc-cfg=spoof_cfg\n").expect("write unauthenticated output");
    let cfgs = build_script_cfgs(&root, &deps, &[]);
    let worlds = cfgs.get("crates/helper").expect("excluded crate build worlds");
    assert_eq!(worlds.len(), 2, "{worlds:?}");
    assert!(
        worlds
            .iter()
            .any(|(flags, values)| flags.contains("gen_cfg") && values.is_empty())
    );
    assert!(
        worlds
            .iter()
            .any(|(flags, values)| flags.is_empty() && values.contains("feature=on"))
    );
    fs::remove_dir_all(&root).expect("remove excluded facts root");
}

#[test]
fn build_script_out_dir_requires_cargo_oracle_out_dir_evidence() {
    let root = temp_root("outdir-evidence");
    let layout = root.join("target");
    let profile = layout.join("debug");
    let unit = "fixture-consumer-0123456789abcdef";
    let fingerprint = profile.join(".fingerprint").join(unit);
    let build_unit = profile.join("build").join(unit);
    fs::create_dir_all(&fingerprint).expect("create fingerprint");
    fs::create_dir_all(build_unit.join("out")).expect("create out");
    fs::write(fingerprint.join("run-build-script-build-script-build.json"), "{}").expect("write run json");
    fs::write(build_unit.join("output"), "").expect("write output");
    let actual = build_unit.join("out").join("gen.rs");
    fs::write(&actual, "").expect("write gen");
    // Repo-local fingerprint/output files can be committed; only Cargo's build-script-executed
    // out_dir from the oracle command is trustworthy evidence.
    assert!(!build_script_out_dir_allowed(&actual, "fixture-consumer", &layout, Some("debug"), None));

    let allowed: HashSet<PathBuf> = HashSet::from([build_unit.join("out")]);
    assert!(build_script_out_dir_allowed(
        &actual,
        "fixture-consumer",
        &layout,
        Some("debug"),
        Some(&allowed)
    ));
    let wrong_dir: HashSet<PathBuf> = HashSet::from([profile.join("build/fixture-consumer-fedcba9876543210/out")]);
    assert!(!build_script_out_dir_allowed(
        &actual,
        "fixture-consumer",
        &layout,
        Some("debug"),
        Some(&wrong_dir)
    ));

    let fake = profile.join("build/fixture-consumer-fedcba9876543210/out/evil.rs");
    fs::create_dir_all(fake.parent().expect("fake parent")).expect("create fake dir");
    fs::write(&fake, "").expect("write fake");
    assert!(!build_script_out_dir_allowed(&fake, "fixture-consumer", &layout, Some("debug"), None));

    fs::remove_file(build_unit.join("output")).expect("remove output");
    assert!(!build_script_out_dir_allowed(&actual, "fixture-consumer", &layout, Some("debug"), None));
    assert!(build_script_out_dir_allowed(
        &actual,
        "fixture-consumer",
        &layout,
        Some("debug"),
        Some(&allowed)
    ));

    let nested_layout = root.join("build/target");
    let nested_unit = nested_layout.join("debug/build/fixture-consumer-0123456789abcdef");
    fs::create_dir_all(nested_unit.join("out")).expect("create nested out");
    fs::create_dir_all(nested_layout.join("debug/.fingerprint/fixture-consumer-0123456789abcdef"))
        .expect("create nested fingerprint");
    fs::write(
        nested_layout.join("debug/.fingerprint/fixture-consumer-0123456789abcdef/run-build-script-build-script-build.json"),
        "{}",
    )
    .expect("write nested run json");
    fs::write(nested_unit.join("output"), "").expect("write nested output");
    let nested_actual = nested_unit.join("out/gen.rs");
    fs::write(&nested_actual, "").expect("write nested gen");
    assert!(super::super::depinfo_scan::crate_out_dir_dependency(
        "build/target/debug/build/fixture-consumer-0123456789abcdef/out/gen.rs",
        "fixture-consumer"
    ));
    assert!(!build_script_out_dir_allowed(
        &nested_actual,
        "fixture-consumer",
        &nested_layout,
        Some("debug"),
        None
    ));
    let nested_allowed: HashSet<PathBuf> = HashSet::from([nested_unit.join("out")]);
    assert!(build_script_out_dir_allowed(
        &nested_actual,
        "fixture-consumer",
        &nested_layout,
        Some("debug"),
        Some(&nested_allowed)
    ));
    fs::remove_dir_all(&root).expect("remove outdir root");
}

#[test]
fn anchored_out_dir_accepts_triple_and_rejects_unanchored_build() {
    let relative = "aarch64-apple-darwin/debug/build/fixture-consumer-0123456789abcdef/out/gen.rs";
    assert_eq!(
        anchored_out_dir(relative, "fixture-consumer", Some("debug")),
        Some(("fixture-consumer-0123456789abcdef", "aarch64-apple-darwin/debug"))
    );
    assert!(anchored_out_dir(relative, "fixture-consumer", Some("release")).is_none());
    assert!(
        anchored_out_dir(
            "build/target/debug/build/fixture-consumer-0123456789abcdef/out/gen.rs",
            "fixture-consumer",
            Some("debug")
        )
        .is_none()
    );
    assert!(
        anchored_out_dir(
            "debug/build/fixture-consumer-extra-0123456789abcdef/out/gen.rs",
            "fixture-consumer",
            Some("debug")
        )
        .is_none()
    );
}

#[test]
fn out_dir_stubs_strip_roots_reject_escapes_and_cap_paths() {
    let source = concat!(
        "const A: &str = \"plain text\";\n",
        "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n",
        "include!(concat!(env!(\"OUT_DIR\"), \"/../outside.rs\"));\n",
        "include!(concat!(env!(\"OUT_DIR\"), r#\"/raw.rs\"#));\n",
    );
    let paths = out_dir_stub_paths(source);
    assert!(paths.contains(&"gen.rs".to_string()), "{paths:?}");
    assert!(paths.contains(&"raw.rs".to_string()), "{paths:?}");
    assert!(!paths.iter().any(|path| path.contains("outside") || path.contains("..")), "{paths:?}");
    assert!(!paths.contains(&"OUT_DIR".to_string()), "{paths:?}");

    let mut many = String::new();
    for index in 0..320 {
        many.push_str(&format!("include!(concat!(env!(\"OUT_DIR\"), \"/f{index}.rs\"));\n"));
    }
    assert_eq!(out_dir_stub_paths(&many).len(), 256);
}

#[test]
fn probe_stub_out_dir_creates_generated_files_and_strict_probe_fails_closed() {
    let root = temp_root("probe-stub");
    fs::create_dir_all(root.join("crates/consumer/src")).expect("create probe crate");
    let scratch = temp_root("probe-scratch");
    let source = "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\npub fn lib() {}\n";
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
        package_bin_names: &[],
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
    .expect("probe with OUT_DIR stubs succeeds");
    assert!(
        outcome
            .dependencies
            .iter()
            .any(|dependency| dependency.ends_with("__dto_guard_out_dir__/gen.rs")),
        "{:?}",
        outcome.dependencies
    );

    let strict_invocation = ProbeInvocation {
        scratch: &scratch,
        index: 1,
        tag: "strict",
        overrides: &overrides,
    };
    let error = probe(
        &root,
        &context,
        source,
        ProbeMode {
            test_cfg: false,
            test_harness: false,
            shadow_include: false,
            debug_assertions: true,
            stub_out_dir: false,
        },
        &strict_invocation,
    )
    .err()
    .expect("strict probe must fail closed on OUT_DIR");
    assert!(error.contains("requires build-script OUT_DIR; run check-dto-cargo-oracle"), "{error}");
    fs::remove_dir_all(&root).expect("remove probe root");
    fs::remove_dir_all(&scratch).expect("remove probe scratch");
}

#[test]
fn rust_source_requires_real_items_or_statements() {
    for data in [
        "",
        "   \n\t",
        "// comment only\n",
        "/* block comment */",
        "{}",
        "{ }",
        "\"data\\n\"",
        "[1, 2, 3]",
        "{\"a\": 1}",
        "plain text\n",
    ] {
        assert!(!is_rust_source(data), "data must not be Rust source: {data:?}");
    }
    for source in [
        "pub fn f() {}",
        "{ fn secret() -> i32 { 42 } secret() }",
        "const DATA: &str = \"{}\";",
        "#[cfg(unix)] 1",
    ] {
        assert!(is_rust_source(source), "Rust source must be recognized: {source:?}");
    }
}

#[test]
fn build_script_feature_value_cfg_evaluates_true() {
    let mut target = TargetCfg::parse("unix\n");
    target.set_crate_features("crates/consumer", Some(HashSet::new()));
    target.extend_crate_extra_cfgs("crates/consumer", &HashSet::new(), &HashSet::from(["feature=on".to_string()]));
    let stream: TokenStream = "feature = \"on\"".parse().expect("cfg tokens");
    let expression = parse_cfg_expr(&stream.into_iter().collect::<Vec<_>>()).expect("cfg expression");
    assert_eq!(gate_state_with_crate(&expression, &target, Some("crates/consumer")), GateState::Normal);
}

#[cfg(unix)]
#[test]
fn dependency_metadata_ctime_newer_than_dep_info_is_stale() {
    use std::time::Duration;

    let root = temp_root("stale");
    let source = root.join("source.rs");
    fs::write(&source, "pub fn f() {}\n").expect("write source");
    let metadata = fs::metadata(&source).expect("source metadata");
    assert!(super::super::build_depinfo::dependency_stale(&metadata, UNIX_EPOCH));
    let future = SystemTime::now() + Duration::from_secs(3600);
    assert!(!super::super::build_depinfo::dependency_stale(&metadata, future));
    fs::remove_dir_all(&root).expect("remove stale root");
}
