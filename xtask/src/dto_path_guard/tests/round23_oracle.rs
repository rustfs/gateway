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

//! Regression tests for the twentieth adversarial review round oracle findings.
//!
//! Responsible for: target-cpu baseline facts, rustflags argv token boundaries, Cargo package
//! override spec matching and profile opt-level env overrides, authenticated build-script output
//! parsing, per-command Cargo build-script facts, unattributable wrapper records, target-dir and
//! target Cargo config rejection, expected dep-info coverage, static include cross-checks, and
//! authenticated OUT_DIR materialization. NOT responsible for: end-to-end Cargo fixtures (covered
//! by Python fixtures). Upstream: `rustc_flags.rs`, `depinfo_facts.rs`, `cfg_polarity.rs`,
//! `profile_cfgs.rs`, `observed_units.rs`, `cargo_config.rs`, `depinfo_integrity.rs`, and
//! `build_facts.rs`. Downstream: `cargo test -p xtask`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::super::build_facts::{materialize_out_dirs, out_dir_relative_value};
use super::super::build_includes::collect_include_targets_for_target;
use super::super::cargo_config::compiler_override_issues;
use super::super::cfg_polarity::{GateState, TargetCfg, gate_state_with_target};
use super::super::cfg_scan::parse_cfg_expr;
use super::super::depinfo_facts::{ExtraCfgs, package_feature_facts};
use super::super::depinfo_integrity::{StaticIncludeCheck, expected_dep_info_issues, static_code_include_missing_issues};
use super::super::observed_units::{CargoArtifact, CargoBuildScript, WrapperScope, build_observed_units};
use super::super::package_scan::PackageInfo;
use super::super::profile_cfgs::{ProfileResolver, authenticated_build_script_facts};
use super::super::rust_source::tokenize;
use super::super::rustc_flags::{parse_rustc_arguments, shell_split};
use super::super::rustc_wrapper::parse_invocation_target_cpu;
use super::support::temp_root;

fn fingerprint_facts_for(root: &Path, flags: serde_json::Value) -> ExtraCfgs {
    let deps = root.join("target/debug/deps");
    fs::create_dir_all(&deps).expect("create deps");
    fs::create_dir_all(root.join("crates/helper/src")).expect("create helper src");
    fs::write(
        root.join("crates/helper/Cargo.toml"),
        "[package]\nname = \"fixture-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write helper manifest");
    let fingerprint = root.join("target/debug/.fingerprint/fixture-helper-0123456789abcdef");
    fs::create_dir_all(&fingerprint).expect("create fingerprint");
    let body = serde_json::json!({"features": "[]", "rustflags": flags});
    fs::write(fingerprint.join("lib-fixture_helper.json"), body.to_string()).expect("write fingerprint");
    let facts = package_feature_facts(root, &deps, &[]);
    facts
        .by_hash
        .get("0123456789abcdef")
        .and_then(|unit| unit.extra.clone())
        .expect("extra cfg facts")
}

#[test]
fn parses_target_cpu_every_spelling_and_shell_splits_rustflags() {
    for args in [
        vec!["-C", "target-cpu=apple-m2"],
        vec!["-Ctarget-cpu=apple-m2"],
        vec!["--codegen", "target-cpu=apple-m2"],
        vec!["--codegen=target-cpu=apple-m2"],
    ] {
        let owned: Vec<String> = args.into_iter().map(str::to_string).collect();
        assert_eq!(parse_rustc_arguments(&owned).target_cpu.as_deref(), Some("apple-m2"));
    }
    let parsed = parse_rustc_arguments(&[
        "-C".to_string(),
        "target-cpu=apple-m2".to_string(),
        "-C".to_string(),
        "target-cpu=generic".to_string(),
    ]);
    assert_eq!(parsed.target_cpu.as_deref(), Some("generic"));

    let tokens = shell_split("-C opt-level=3 --cfg 'foo=\"a b\"'");
    assert_eq!(tokens, vec!["-C", "opt-level=3", "--cfg", "foo=\"a b\""]);
    assert_eq!(shell_split("--cfg foo=\"a b\""), vec!["--cfg", "foo=a b"]);
    assert!(shell_split("  ").is_empty());
}

#[test]
fn fingerprint_rustflags_preserve_argv_token_boundaries_and_target_cpu() {
    let root = temp_root("r23-rustflags-array");
    let extra = fingerprint_facts_for(&root, serde_json::json!(["--cfg", "foo=\"a b\""]));
    assert!(extra.values.contains("foo=a b"), "{extra:?}");
    fs::remove_dir_all(&root).expect("remove array root");

    let root = temp_root("r23-rustflags-encoded");
    let encoded = "--cfg\u{1f}foo=\"a b\"\u{1f}-C\u{1f}target-cpu=apple-m2".to_string();
    let extra = fingerprint_facts_for(&root, serde_json::Value::String(encoded));
    assert!(extra.values.contains("foo=a b"), "{extra:?}");
    assert_eq!(extra.target_cpu.as_deref(), Some("apple-m2"));
    fs::remove_dir_all(&root).expect("remove encoded root");

    let root = temp_root("r23-rustflags-shell");
    let extra = fingerprint_facts_for(&root, serde_json::Value::String("--cfg 'foo=\"a b\"' -C target-cpu=generic".to_string()));
    assert!(extra.values.contains("foo=a b"), "{extra:?}");
    assert_eq!(extra.target_cpu.as_deref(), Some("generic"));
    fs::remove_dir_all(&root).expect("remove shell root");
}

#[test]
fn target_cpu_replaces_baseline_features_before_explicit_toggles() {
    let mut target = TargetCfg::parse("unix\ntarget_feature=\"aes\"\n");
    let cpu = TargetCfg::parse("unix\ntarget_feature=\"i8mm\"\ntarget_feature=\"bf16\"\n");
    target.apply_target_cpu_from_cfg(&cpu, "apple-m2");
    let parse = |expression: &str| parse_cfg_expr(&tokenize(expression).expect("tokenize")).expect("parse cfg");
    assert_eq!(gate_state_with_target(&parse("target_feature = \"i8mm\""), &target), GateState::Normal);
    assert_eq!(gate_state_with_target(&parse("target_feature = \"bf16\""), &target), GateState::Normal);
    assert_eq!(gate_state_with_target(&parse("target_feature = \"aes\""), &target), GateState::Dead);

    let mut toggles = BTreeMap::new();
    toggles.insert("aes".to_string(), true);
    toggles.insert("i8mm".to_string(), false);
    target.apply_target_features(&toggles);
    assert_eq!(gate_state_with_target(&parse("target_feature = \"aes\""), &target), GateState::Normal);
    assert_eq!(gate_state_with_target(&parse("target_feature = \"i8mm\""), &target), GateState::Dead);
    assert_eq!(gate_state_with_target(&parse("target_feature = \"bf16\""), &target), GateState::Normal);
}

#[test]
fn profile_package_override_specs_match_cargo_exactly_and_versioned_forms() {
    let root = temp_root("r23-package-specs");
    fs::write(
        root.join("Cargo.toml"),
        concat!(
            "[profile.dev.package.fixture_consumer]\ndebug-assertions = false\n",
            "[profile.test.package.\"fixture-consumer@0.1.0\"]\ndebug-assertions = false\n",
            "[profile.release.package.\"fixture-consumer@0.1\"]\ndebug-assertions = true\n",
            "[profile.bench.package.\"fixture-consumer:0.1.0\"]\ndebug-assertions = false\n",
        ),
    )
    .expect("write manifest");
    let resolver = ProfileResolver::load(&root);
    assert_eq!(
        resolver.package_debug_assertions_with_version("dev", "fixture-consumer", "0.1.0", true),
        None,
        "underscore spec must not match hyphenated package name"
    );
    assert_eq!(
        resolver.package_debug_assertions_with_version("dev", "fixture_consumer", "0.1.0", true),
        Some(false)
    );
    assert_eq!(
        resolver.package_debug_assertions_with_version("test", "fixture-consumer", "0.1.0", true),
        Some(false)
    );
    assert_eq!(
        resolver.package_debug_assertions_with_version("test", "fixture-consumer", "0.2.0", true),
        None
    );
    assert_eq!(
        resolver.package_debug_assertions_with_version("release", "fixture-consumer", "0.1.7", true),
        Some(true),
        "partial @0.1 selector matches 0.1.x"
    );
    assert_eq!(
        resolver.package_debug_assertions_with_version("release", "fixture-consumer", "0.2.0", true),
        None
    );
    assert_eq!(
        resolver.package_debug_assertions_with_version("bench", "fixture-consumer", "0.1.0", true),
        Some(false)
    );
    fs::remove_dir_all(&root).expect("remove package specs root");

    let root = temp_root("r23-package-specs-config");
    fs::create_dir_all(root.join(".cargo")).expect("create cargo dir");
    fs::write(
        root.join(".cargo/config.toml"),
        "[profile.dev.package.\"fixture-consumer@0.1.0\"]\ndebug-assertions = false\n",
    )
    .expect("write config");
    let resolver = ProfileResolver::load(&root);
    assert_eq!(
        resolver.package_debug_assertions_with_version("dev", "fixture-consumer", "0.1.0", true),
        Some(false)
    );
    fs::remove_dir_all(&root).expect("remove package specs config root");
}

#[test]
fn profile_opt_level_package_and_env_overrides_feed_debug_assertions() {
    let root = temp_root("r23-package-opt");
    fs::write(root.join("Cargo.toml"), "[profile.dev.package.fixture-consumer]\nopt-level = 3\n").expect("write manifest");
    let resolver = ProfileResolver::load_with_env(&root, BTreeMap::new());
    assert_eq!(
        resolver.effective_opt_level_for_unit("dev", "fixture-consumer", "0.1.0", true, false),
        "3"
    );
    assert!(super::super::rustc_flags::resolve_debug_assertions(true, "3", None, Some("3")));
    assert_eq!(resolver.effective_opt_level_for_unit("dev", "other", "0.1.0", true, false), "0");
    fs::remove_dir_all(&root).expect("remove package opt root");

    let root = temp_root("r23-env-profile");
    fs::write(
        root.join("Cargo.toml"),
        "[profile.dev]\nopt-level = 3\n[profile.dev.build-override]\ndebug-assertions = false\n",
    )
    .expect("write manifest");
    let env = BTreeMap::from([
        ("CARGO_PROFILE_DEV_OPT_LEVEL".to_string(), "1".to_string()),
        ("CARGO_PROFILE_DEV_BUILD_OVERRIDE_DEBUG_ASSERTIONS".to_string(), "true".to_string()),
        ("CARGO_PROFILE_DEV_BUILD_OVERRIDE_OPT_LEVEL".to_string(), "2".to_string()),
    ]);
    let resolver = ProfileResolver::load_with_env(&root, env);
    assert_eq!(resolver.effective_opt_level("dev", false), "1");
    assert_eq!(resolver.effective_opt_level("dev", true), "2");
    assert!(resolver.effective_debug_assertions_for_unit_with_version("dev", "x", "0.1.0", true, true));
    fs::remove_dir_all(&root).expect("remove env profile root");

    let root = temp_root("r23-build-override-inherits");
    fs::write(root.join("Cargo.toml"), "[profile.dev]\nopt-level = 3\n").expect("write manifest");
    let resolver = ProfileResolver::load_with_env(&root, BTreeMap::new());
    assert_eq!(
        resolver.effective_opt_level("dev", true),
        "3",
        "build-override inherits unspecified profile opt-level"
    );
    fs::remove_dir_all(&root).expect("remove inherit root");
}

fn package(crate_rel: &str, name: &str) -> PackageInfo {
    PackageInfo {
        crate_rel: crate_rel.to_string(),
        name: name.to_string(),
        version: "0.1.0".to_string(),
        edition: "2021".to_string(),
        features: Vec::new(),
        default_features: Vec::new(),
        targets: Vec::new(),
        dependency_roots: Vec::new(),
    }
}

#[test]
fn build_script_outputs_require_real_build_script_and_run_fingerprint() {
    let root = temp_root("r23-build-auth");
    let deps = root.join("target/debug/deps");
    fs::create_dir_all(&deps).expect("create deps");
    fs::create_dir_all(root.join("crates/helper/src")).expect("create helper src");
    fs::write(
        root.join("crates/helper/Cargo.toml"),
        "[package]\nname = \"fixture-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write helper manifest");
    let build_dir = root.join("target/debug/build/fixture-helper-0123456789abcdef");
    fs::create_dir_all(build_dir.join("out")).expect("create build out");
    fs::write(build_dir.join("output"), "cargo:rustc-cfg=spoof_cfg\n").expect("write fake output");
    fs::write(build_dir.join("out/gen.rs"), "pub fn generated() {}\n").expect("write generated file");
    let profile_root = root.join("target/debug");
    assert!(
        authenticated_build_script_facts(&profile_root, &root, &[package("crates/helper", "fixture-helper")]).is_empty(),
        "package without a build script must ignore build output"
    );

    fs::write(root.join("crates/helper/build.rs"), "fn main() {}\n").expect("write build script");
    assert!(
        authenticated_build_script_facts(&profile_root, &root, &[]).is_empty(),
        "build output without a run-build-script fingerprint is untrusted"
    );
    let fingerprint = root.join("target/debug/.fingerprint/fixture-helper-0123456789abcdef");
    fs::create_dir_all(&fingerprint).expect("create fingerprint");
    fs::write(
        fingerprint.join("run-build-script-build-script-build.json"),
        "{\"local\":[{\"Precalculated\":\"0s (build.rs)\"}]}",
    )
    .expect("write run fingerprint");
    fs::write(build_dir.join("output"), "cargo:rustc-cfg=gen_cfg\ncargo:rustc-env=GEN=out-value\n")
        .expect("write authenticated output");
    let facts = authenticated_build_script_facts(&profile_root, &root, &[]);
    let helper = facts.get("crates/helper").expect("authenticated build facts");
    assert_eq!(helper.envs.get("GEN").map(String::as_str), Some("out-value"));
    assert!(helper.cfgs.iter().any(|(flags, _)| flags.contains("gen_cfg")));
    assert_eq!(helper.out_dirs.len(), 1);
    fs::remove_dir_all(&root).expect("remove build auth root");
}

fn observed_fixture(label: &str) -> (PathBuf, PathBuf, HashSet<PathBuf>) {
    let root = temp_root(label);
    fs::create_dir_all(root.join("crates/consumer/src")).expect("create crate src");
    fs::write(
        root.join("crates/consumer/Cargo.toml"),
        "[package]\nname = \"fixture-consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write manifest");
    let deps = root.join("target/debug/deps");
    fs::create_dir_all(&deps).expect("create deps");
    fs::create_dir_all(root.join("target/debug/.fingerprint/fixture-consumer-0123456789abcdef")).expect("create fingerprint dir");
    let dep_file = deps.join("fixture_consumer-0123456789abcdef.d");
    fs::write(&dep_file, "x:\n").expect("write dep-info");
    (root, deps, HashSet::from([dep_file]))
}

fn artifact_for(root: &Path, dep_file: PathBuf, kinds: &[&str], command_index: usize) -> CargoArtifact {
    CargoArtifact {
        dep_file,
        manifest_path: root.join("crates/consumer/Cargo.toml").to_string_lossy().to_string(),
        target_kinds: kinds.iter().map(|kind| (*kind).to_string()).collect(),
        test_profile: false,
        debug_assertions: true,
        opt_level: "0".to_string(),
        features: Vec::new(),
        command_index,
        fresh: false,
    }
}

#[test]
fn observed_units_bind_build_script_cfgs_per_command_and_reject_null_records() {
    let (root, deps, owned) = observed_fixture("r23-observed-commands");
    let lib_dep = root.join("target/debug/deps/fixture_consumer-0123456789abcdef.d");
    let bin_dep = root.join("target/debug/deps/req-bbbbbbbbbbbbbbbb.d");
    fs::write(&bin_dep, "x:\n").expect("write bin dep-info");
    let owned = owned.into_iter().chain([bin_dep.clone()]).collect::<HashSet<_>>();
    let packages = [package("crates/consumer", "fixture-consumer")];
    let scripts = [
        CargoBuildScript {
            package_id: format!("path+file://{}#fixture-consumer@0.1.0", root.display()),
            cfgs: Vec::new(),
            env: Vec::new(),
            out_dir: None,
            command_index: 0,
        },
        CargoBuildScript {
            package_id: format!("path+file://{}#fixture-consumer@0.1.0", root.display()),
            cfgs: vec!["when_x".to_string()],
            env: vec![("X".to_string(), "1".to_string())],
            out_dir: None,
            command_index: 1,
        },
    ];
    let artifacts = [
        artifact_for(&root, lib_dep.clone(), &["lib"], 0),
        artifact_for(&root, bin_dep.clone(), &["bin"], 1),
    ];
    let units = build_observed_units(
        &root,
        &deps,
        &packages,
        &artifacts,
        &scripts,
        &WrapperScope {
            observe_dir: &root.join("empty-observe"),
            owned_dep_files: &owned,
            group_dep_files: &owned,
        },
    )
    .expect("build observed units");
    let lib_unit = units.for_dep_file(&lib_dep).expect("lib unit");
    let bin_unit = units.for_dep_file(&bin_dep).expect("bin unit");
    assert!(!lib_unit.extra_flags.contains(&"when_x".to_string()), "{lib_unit:?}");
    assert!(bin_unit.extra_flags.contains(&"when_x".to_string()), "{bin_unit:?}");

    let observe = root.join("observe-null");
    fs::create_dir_all(&observe).expect("create observe");
    fs::write(
        observe.join("unit-null.json"),
        r#"{"dep_file":null,"package_name":"fixture-consumer","cfgs":[],"debug_assertions":true,"test_unit":false,"proc_macro":false}"#,
    )
    .expect("write null record");
    let error = build_observed_units(
        &root,
        &deps,
        &packages,
        &artifacts[..1],
        &scripts[..1],
        &WrapperScope {
            observe_dir: &observe,
            owned_dep_files: &owned,
            group_dep_files: &owned,
        },
    )
    .err()
    .expect("null dep_file record rejected");
    assert!(error.contains("no dep_file"), "{error}");

    let args: Vec<String> = ["--crate-name", "x", "-C", "target-cpu=apple-m2", "src/lib.rs"]
        .into_iter()
        .map(str::to_string)
        .collect();
    assert_eq!(parse_invocation_target_cpu(&args).as_deref(), Some("apple-m2"));
    fs::remove_dir_all(&root).expect("remove observed commands root");
}

#[test]
fn cargo_config_rejects_target_dir_and_non_host_target() {
    let root = temp_root("r23-config-target-dir");
    fs::create_dir_all(root.join(".cargo")).expect("create cargo dir");
    fs::write(root.join(".cargo/config.toml"), "[build]\ntarget-dir = \"alt-target\"\n").expect("write target-dir config");
    let issues = compiler_override_issues(&root);
    assert!(issues.iter().any(|issue| issue.contains("target-dir")), "{issues:?}");
    fs::remove_dir_all(&root).expect("remove target-dir root");

    let root = temp_root("r23-config-target");
    fs::create_dir_all(root.join(".cargo")).expect("create cargo dir");
    fs::write(root.join(".cargo/config.toml"), "[build]\ntarget = \"definitely-not-the-host-triple\"\n")
        .expect("write target config");
    let issues = compiler_override_issues(&root);
    assert!(issues.iter().any(|issue| issue.contains("target")), "{issues:?}");
    fs::remove_dir_all(&root).expect("remove target root");

    let host = super::super::cargo_env::host_target_triple(&root);
    if !host.is_empty() {
        let root = temp_root("r23-config-host-target");
        fs::create_dir_all(root.join(".cargo")).expect("create cargo dir");
        fs::write(root.join(".cargo/config.toml"), format!("[build]\ntarget = \"{host}\"\n")).expect("write host config");
        assert!(compiler_override_issues(&root).is_empty(), "the modeled host target remains accepted");
        fs::remove_dir_all(&root).expect("remove host target root");
    }
}

#[test]
fn expected_dep_info_covers_build_script_bin_test_and_example_units() {
    let root = temp_root("r23-expected-deps");
    let profile_root = root.join("target/debug");
    let deps = profile_root.join("deps");
    fs::create_dir_all(&deps).expect("create deps");
    let fingerprint = profile_root.join(".fingerprint");
    let script_hash = "aaaaaaaaaaaaaaaa";
    let test_hash = "bbbbbbbbbbbbbbbb";
    let example_hash = "cccccccccccccccc";
    let run_hash = "dddddddddddddddd";
    for (dir_name, files) in [
        (format!("fixture-consumer-{script_hash}"), vec!["build-script-build-script-build.json"]),
        (format!("fixture-consumer-{run_hash}"), vec!["run-build-script-build-script-build.json"]),
        (format!("fixture-consumer-{test_hash}"), vec!["test-integration-test-t-one.json"]),
        (format!("fixture-consumer-{example_hash}"), vec!["example-ex-one.json"]),
    ] {
        let dir = fingerprint.join(dir_name);
        fs::create_dir_all(&dir).expect("create fingerprint dir");
        for file in files {
            fs::write(dir.join(file), "{}").expect("write fingerprint json");
        }
    }
    let issues = expected_dep_info_issues(&profile_root, &deps);
    assert_eq!(issues.len(), 3, "{issues:?}");
    assert!(issues.iter().any(|issue| issue.contains("build_script_build")));
    assert!(issues.iter().any(|issue| issue.contains("t_one")));
    assert!(issues.iter().any(|issue| issue.contains("ex_one")));
    assert!(!issues.iter().any(|issue| issue.contains("run-build-script")));

    fs::create_dir_all(profile_root.join(format!("build/fixture-consumer-{script_hash}"))).expect("create build dir");
    fs::write(
        profile_root.join(format!("build/fixture-consumer-{script_hash}/build_script_build-{script_hash}.d")),
        "x:\n",
    )
    .expect("write build script dep-info");
    fs::write(deps.join(format!("t_one-{test_hash}.d")), "x:\n").expect("write test dep-info");
    fs::create_dir_all(profile_root.join("examples")).expect("create examples dir");
    fs::write(profile_root.join(format!("examples/ex_one-{example_hash}.d")), "x:\n").expect("write example dep-info");
    assert!(expected_dep_info_issues(&profile_root, &deps).is_empty());
    fs::remove_dir_all(&root).expect("remove expected deps root");
}

#[test]
fn static_code_include_cross_check_flags_missing_escape_target() {
    let root = temp_root("r23-static-include");
    fs::create_dir_all(root.join("crates/consumer/src")).expect("create crate src");
    fs::write(root.join("outside.rs"), "pub fn outside() {}\n").expect("write outside");
    fs::write(root.join("crates/consumer/src/lib.rs"), "include!(\"../../../outside.rs\");\n").expect("write lib");
    let target = TargetCfg::parse("unix\ntarget_os=\"macos\"\n");
    let targets = collect_include_targets_for_target(&root, ["crates/consumer/src/lib.rs".to_string()].iter(), &target)
        .expect("collect include targets");
    assert!(targets.code.keys().any(|key| key.contains("outside.rs")), "{:?}", targets.code.keys());
    let lib_actual = fs::canonicalize(root.join("crates/consumer/src/lib.rs")).expect("canonical lib");
    let outside_actual = fs::canonicalize(root.join("outside.rs")).expect("canonical outside");
    let present_only_lib: HashSet<PathBuf> = HashSet::from([lib_actual.clone()]);
    let worlds = [Rc::new(targets)];
    let check = StaticIncludeCheck {
        label: "fixture_consumer-0123456789abcdef.d",
        unit_root: "crates/consumer/src/lib.rs",
        root: &root,
        crate_rel: "crates/consumer",
        allow_excluded: false,
        test_context: false,
        worlds: &worlds,
        present_actual: &present_only_lib,
    };
    let issues = static_code_include_missing_issues(&check);
    assert!(issues.iter().any(|issue| issue.contains("static code include target")), "{issues:?}");
    let present_both: HashSet<PathBuf> = HashSet::from([lib_actual, outside_actual]);
    let ok_check = StaticIncludeCheck {
        present_actual: &present_both,
        ..check
    };
    assert!(static_code_include_missing_issues(&ok_check).is_empty());
    fs::remove_dir_all(&root).expect("remove static include root");
}

#[test]
fn out_dir_materialization_copies_content_and_refuses_symlinks() {
    let root = temp_root("r23-materialize");
    let out_dir = root.join("build/pkg-hash/out");
    let stub = root.join("stub");
    fs::create_dir_all(out_dir.join("sub")).expect("create out dirs");
    fs::create_dir_all(&stub).expect("create stub");
    fs::write(out_dir.join("gen.rs"), "pub fn generated() {}\n").expect("write gen");
    fs::write(out_dir.join("sub/data.txt"), "data\n").expect("write data");
    let value = out_dir.join("gen.rs").to_string_lossy().into_owned();
    assert_eq!(
        out_dir_relative_value(&value, &fs::canonicalize(&out_dir).expect("canonical out")),
        Some(PathBuf::from("gen.rs"))
    );
    materialize_out_dirs(&[fs::canonicalize(&out_dir).expect("canonical out")], &stub).expect("materialize");
    assert_eq!(fs::read_to_string(stub.join("gen.rs")).expect("read stub gen"), "pub fn generated() {}\n");
    assert_eq!(fs::read_to_string(stub.join("sub/data.txt")).expect("read stub data"), "data\n");
    fs::remove_dir_all(&root).expect("remove materialize root");

    #[cfg(unix)]
    {
        let root = temp_root("r23-materialize-symlink");
        let out_dir = root.join("out");
        let stub = root.join("stub");
        fs::create_dir_all(&out_dir).expect("create out");
        fs::create_dir_all(&stub).expect("create stub");
        fs::write(root.join("secret.txt"), "secret").expect("write secret");
        std::os::unix::fs::symlink(root.join("secret.txt"), out_dir.join("link.rs")).expect("create symlink");
        let error = materialize_out_dirs(&[fs::canonicalize(&out_dir).expect("canonical out")], &stub)
            .expect_err("symlink OUT_DIR entry rejected");
        assert!(error.contains("symlink"), "{error}");
        fs::remove_dir_all(&root).expect("remove symlink root");
    }
}
