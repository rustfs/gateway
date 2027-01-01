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

//! Regression tests for the nineteenth adversarial review round oracle findings.
//!
//! Responsible for: `--codegen` spelling, opt-level-derived debug assertions, target-feature
//! toggles, build-override profiles, authenticated observed-unit records, repository Cargo config
//! compiler overrides, and cached cfg(test) fallback classification. NOT responsible for:
//! end-to-end Cargo fixtures (covered by the Python review fixtures). Upstream: `rustc_flags.rs`,
//! `rustc_wrapper.rs`, `depinfo_facts.rs`, `profile_cfgs.rs`, `observed_units.rs`,
//! `cargo_config.rs`, and `build_depinfo.rs`. Downstream: `cargo test -p xtask`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::super::build_depinfo::fallback_test_unit;
use super::super::cargo_config::compiler_override_issues;
use super::super::cfg_polarity::{GateState, TargetCfg, gate_state_with_target};
use super::super::cfg_scan::parse_cfg_expr;
use super::super::depinfo_facts::{ExtraCfgs, UnitFacts, UnitTargetKind, package_feature_facts};
use super::super::observed_units::{CargoArtifact, CargoBuildScript, WrapperScope, build_observed_units};
use super::super::profile_cfgs::ProfileResolver;
use super::super::rust_source::tokenize;
use super::super::rustc_flags::{CodegenFacts, parse_rustc_arguments, resolve_debug_assertions};
use super::super::rustc_wrapper::split_cfg;
use super::support::temp_root;

fn fingerprint_facts(root: &Path, rustflags: serde_json::Value) -> ExtraCfgs {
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
    let body = serde_json::json!({"features": "[]", "rustflags": rustflags});
    fs::write(fingerprint.join("lib-fixture_helper.json"), body.to_string()).expect("write fingerprint");
    let facts = package_feature_facts(root, &deps, &[]);
    let unit_facts = facts.by_hash.get("0123456789abcdef").expect("fingerprint hash facts");
    unit_facts.extra.clone().expect("extra cfg facts")
}

#[test]
fn codegen_spellings_and_opt_level_reach_fingerprint_fallback() {
    for rustflags in [
        serde_json::json!(["-C", "debug-assertions=off"]),
        serde_json::json!(["-Cdebug-assertions=off"]),
        serde_json::json!(["--codegen", "debug-assertions=off"]),
        serde_json::json!(["--codegen=debug-assertions=off"]),
    ] {
        let root = temp_root("r22-codegen");
        let extra = fingerprint_facts(&root, rustflags.clone());
        assert_eq!(extra.debug_assertions, Some(false), "{rustflags}");
        assert!(!resolve_debug_assertions(true, "0", extra.debug_assertions, extra.opt_level.as_deref()));
        fs::remove_dir_all(&root).expect("remove codegen root");
    }
    let root = temp_root("r22-codegen-bare");
    let extra = fingerprint_facts(&root, serde_json::json!(["--codegen", "debug-assertions"]));
    assert_eq!(extra.debug_assertions, Some(true), "bare boolean codegen option");
    fs::remove_dir_all(&root).expect("remove codegen bare root");
    let root = temp_root("r22-opt-level");
    let extra = fingerprint_facts(&root, serde_json::json!(["-C", "opt-level=3"]));
    assert_eq!(extra.opt_level.as_deref(), Some("3"));
    assert!(
        !resolve_debug_assertions(true, "0", extra.debug_assertions, extra.opt_level.as_deref()),
        "opt-level=3 must flip rustc's default debug_assertions"
    );
    fs::remove_dir_all(&root).expect("remove opt-level root");
    let flags = parse_rustc_arguments(&["-O".to_string()]);
    assert_eq!(flags.opt_level.as_deref(), Some("2"));
    assert!(
        !CodegenFacts {
            opt_level: flags.opt_level,
            ..CodegenFacts::default()
        }
        .effective_debug_assertions()
    );
    assert!(resolve_debug_assertions(true, "0", None, None), "default dev stays debug");
}

#[test]
fn target_feature_toggles_override_baseline_target_cfg() {
    let root = temp_root("r22-target-feature");
    let extra = fingerprint_facts(&root, serde_json::json!(["-C", "target-feature=+i8mm,-aes"]));
    assert_eq!(extra.target_features.get("i8mm"), Some(&true));
    assert_eq!(extra.target_features.get("aes"), Some(&false));
    fs::remove_dir_all(&root).expect("remove target feature root");

    let mut target = TargetCfg::parse("unix\ntarget_feature=\"aes\"\n");
    let mut toggles = BTreeMap::new();
    toggles.insert("i8mm".to_string(), true);
    toggles.insert("aes".to_string(), false);
    target.apply_target_features(&toggles);
    let parse = |expression: &str| parse_cfg_expr(&tokenize(expression).expect("tokenize")).expect("parse cfg");
    assert_eq!(gate_state_with_target(&parse("target_feature = \"i8mm\""), &target), GateState::Normal);
    assert_eq!(gate_state_with_target(&parse("target_feature = \"aes\""), &target), GateState::Dead);
    assert_eq!(gate_state_with_target(&parse("not(target_feature = \"i8mm\")"), &target), GateState::Dead);
    let repeated = parse_rustc_arguments(&[
        "-C".to_string(),
        "target-feature=+i8mm".to_string(),
        "--codegen".to_string(),
        "target-feature=-i8mm".to_string(),
    ]);
    assert_eq!(repeated.target_features.get("i8mm"), Some(&false), "last toggle wins");
}

#[test]
fn build_override_profiles_apply_only_to_build_units_with_package_precedence() {
    let root = temp_root("r22-build-override");
    fs::write(
        root.join("Cargo.toml"),
        concat!(
            "[profile.dev]\ndebug-assertions = true\n",
            "[profile.dev.build-override]\ndebug-assertions = false\nopt-level = 2\n",
            "[profile.dev.package.fixture-consumer]\ndebug-assertions = true\n",
        ),
    )
    .expect("write manifest");
    let resolver = ProfileResolver::load(&root);
    assert!(resolver.effective_debug_assertions_for_unit("dev", "other-package", true, false));
    assert!(!resolver.effective_debug_assertions_for_unit("dev", "other-package", true, true));
    assert!(
        resolver.effective_debug_assertions_for_unit("dev", "fixture-consumer", true, true),
        "package override beats build-override"
    );
    assert_eq!(resolver.effective_opt_level("dev", false), "0");
    assert_eq!(resolver.effective_opt_level("dev", true), "2");
    assert!(!resolver.effective_debug_assertions_for_unit("dev", "fixture-proc", true, true));
    assert!(resolver.effective_debug_assertions_for_unit("dev", "fixture-proc", true, false));
    fs::remove_dir_all(&root).expect("remove build override root");

    let root = temp_root("r22-build-override-config");
    fs::create_dir_all(root.join(".cargo")).expect("create cargo dir");
    fs::write(
        root.join(".cargo/config.toml"),
        "[profile.test.build-override]\ndebug-assertions = false\n",
    )
    .expect("write config");
    let resolver = ProfileResolver::load(&root);
    assert!(!resolver.effective_debug_assertions_for_unit("test", "fixture-consumer", true, true));
    assert!(resolver.effective_debug_assertions_for_unit("test", "fixture-consumer", true, false));
    assert_eq!(resolver.effective_opt_level("test", true), "0");
    fs::remove_dir_all(&root).expect("remove build override config root");
}

fn observed_fixture(label: &str) -> (PathBuf, PathBuf, CargoArtifact, HashSet<PathBuf>) {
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
    fs::write(
        root.join("target/debug/.fingerprint/fixture-consumer-0123456789abcdef/lib-fixture_consumer.json"),
        "{\"features\":\"[\\\"on\\\"]\",\"rustflags\":[]}",
    )
    .expect("write fingerprint");
    let dep_file = deps.join("fixture_consumer-0123456789abcdef.d");
    fs::write(&dep_file, "x:\n").expect("write dep-info");
    let artifact = CargoArtifact {
        dep_file: dep_file.clone(),
        manifest_path: root.join("crates/consumer/Cargo.toml").to_string_lossy().to_string(),
        target_kinds: vec!["lib".to_string()],
        test_profile: false,
        debug_assertions: true,
        opt_level: "0".to_string(),
        features: vec!["on".to_string()],
        command_index: 0,
        fresh: false,
    };
    (root, deps, artifact, HashSet::from([dep_file]))
}

fn package(crate_rel: &str, name: &str) -> super::super::package_scan::PackageInfo {
    super::super::package_scan::PackageInfo {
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
fn fingerprint_profile_hash_marks_build_override_units() {
    let root = temp_root("r22-profile-hash");
    let deps = root.join("target/debug/deps");
    fs::create_dir_all(&deps).expect("create deps");
    fs::create_dir_all(root.join("crates/helper/src")).expect("create helper src");
    fs::write(
        root.join("crates/helper/Cargo.toml"),
        "[package]\nname = \"fixture-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write helper manifest");
    let fingerprint = root.join("target/debug/.fingerprint");
    let build_dir = fingerprint.join("fixture-helper-aaaaaaaaaaaaaaaa");
    let normal_dir = fingerprint.join("fixture-helper-bbbbbbbbbbbbbbbb");
    let build_dep_dir = fingerprint.join("fixture-helper-cccccccccccccccc");
    for dir in [&build_dir, &normal_dir, &build_dep_dir] {
        fs::create_dir_all(dir).expect("create fingerprint dir");
    }
    fs::write(
        build_dir.join("build-script-build-script-build.json"),
        "{\"features\":\"[]\",\"rustflags\":[],\"profile\":4227038395224582448}",
    )
    .expect("write build script fingerprint");
    fs::write(
        build_dep_dir.join("lib-fixture_helper.json"),
        "{\"features\":\"[]\",\"rustflags\":[],\"profile\":4227038395224582448}",
    )
    .expect("write build dependency fingerprint");
    fs::write(
        normal_dir.join("lib-fixture_helper.json"),
        "{\"features\":\"[]\",\"rustflags\":[],\"profile\":2330448797067240312}",
    )
    .expect("write normal lib fingerprint");
    let facts = package_feature_facts(&root, &deps, &[]);
    assert!(
        facts
            .by_hash
            .get("cccccccccccccccc")
            .expect("build dep hash")
            .build_override_profile
    );
    assert!(
        !facts
            .by_hash
            .get("bbbbbbbbbbbbbbbb")
            .expect("normal hash")
            .build_override_profile
    );
    fs::remove_dir_all(&root).expect("remove profile hash root");
}

#[test]
fn observed_records_conflict_duplicate_and_unmatched_are_rejected() {
    let (root, deps, artifact, owned) = observed_fixture("r22-observed");
    let observe = root.join("observe");
    fs::create_dir_all(&observe).expect("create observe");
    let canonical = fs::canonicalize(&artifact.dep_file).expect("canonical dep");
    let digest = super::super::rustc_wrapper::dep_info_digest(b"x:\n");
    let good = serde_json::json!({
        "dep_file": canonical.to_string_lossy(),
        "dep_digest": digest,
        "package_name": "fixture-consumer",
        "cfgs": ["feature=\"on\"", "bs_cfg"],
        "debug_assertions": true,
        "target_features": {},
        "test_unit": false,
        "proc_macro": false,
    });
    fs::write(observe.join("unit-1.json"), good.to_string()).expect("write record one");
    fs::write(observe.join("unit-2.json"), good.to_string()).expect("write record two");
    let packages = [package("crates/consumer", "fixture-consumer")];
    let scripts = [CargoBuildScript {
        package_id: format!("path+file://{}#fixture-consumer@0.1.0", root.display()),
        cfgs: vec!["bs_cfg".to_string()],
        env: Vec::new(),
        out_dir: None,
        command_index: 0,
    }];
    let units = build_observed_units(
        &root,
        &deps,
        &packages,
        std::slice::from_ref(&artifact),
        &scripts,
        &WrapperScope {
            observe_dir: &observe,
            owned_dep_files: &owned,
            group_dep_files: &owned,
        },
    )
    .expect("matching duplicate records accepted");
    let unit = units.for_dep_file(&artifact.dep_file).expect("observed unit");
    assert_eq!(unit.features, vec!["on".to_string()]);
    assert!(unit.extra_flags.contains(&"bs_cfg".to_string()));

    let forged = serde_json::json!({
        "dep_file": canonical.to_string_lossy(),
        "dep_digest": digest,
        "package_name": "fixture-consumer",
        "cfgs": ["feature=\"on\"", "bs_cfg"],
        "debug_assertions": true,
        "target_features": {},
        "test_unit": true,
        "proc_macro": false,
    });
    fs::write(observe.join("zzz-forged.json"), forged.to_string()).expect("write forged record");
    let error = build_observed_units(
        &root,
        &deps,
        &packages,
        std::slice::from_ref(&artifact),
        &scripts,
        &WrapperScope {
            observe_dir: &observe,
            owned_dep_files: &owned,
            group_dep_files: &owned,
        },
    )
    .err()
    .expect("spoofed test_unit rejected");
    assert!(error.contains("conflicts with Cargo artifact facts"), "{error}");
    fs::remove_file(observe.join("zzz-forged.json")).expect("remove forged record");

    let forged_cfgs = serde_json::json!({
        "dep_file": canonical.to_string_lossy(),
        "dep_digest": digest,
        "package_name": "fixture-consumer",
        "cfgs": ["feature=\"on\"", "bs_cfg", "extra_cfg"],
        "debug_assertions": true,
        "target_features": {},
        "test_unit": false,
        "proc_macro": false,
    });
    fs::write(observe.join("zzz-extra-cfgs.json"), forged_cfgs.to_string()).expect("write forged cfg record");
    let error = build_observed_units(
        &root,
        &deps,
        &packages,
        std::slice::from_ref(&artifact),
        &scripts,
        &WrapperScope {
            observe_dir: &observe,
            owned_dep_files: &owned,
            group_dep_files: &owned,
        },
    )
    .err()
    .expect("forged extra cfg rejected");
    assert!(error.contains("conflicts with Cargo artifact facts"), "{error}");
    fs::remove_file(observe.join("zzz-extra-cfgs.json")).expect("remove forged cfg record");

    fs::write(
        observe.join("zzz-extra.json"),
        r#"{"dep_file":"/tmp/r22-not-a-cargo-artifact.d","package_name":"x","cfgs":[],"debug_assertions":true,"test_unit":true,"proc_macro":false}"#,
    )
    .expect("write unmatched record");
    let error = build_observed_units(
        &root,
        &deps,
        &packages,
        std::slice::from_ref(&artifact),
        &scripts,
        &WrapperScope {
            observe_dir: &observe,
            owned_dep_files: &owned,
            group_dep_files: &owned,
        },
    )
    .err()
    .expect("unmatched record rejected");
    assert!(error.contains("does not match any Cargo-reported artifact"), "{error}");

    let split = split_cfg("feature=\"on\"");
    assert_eq!(split.0.as_deref(), Some("on"));
    fs::remove_dir_all(&root).expect("remove observed root");
}

#[test]
fn observed_facts_survive_without_wrapper_records_and_use_cargo_json_facts() {
    let (root, deps, mut artifact, owned) = observed_fixture("r22-observed-json");
    artifact.test_profile = true;
    artifact.debug_assertions = false;
    let packages = [package("crates/consumer", "fixture-consumer")];
    let units = build_observed_units(
        &root,
        &deps,
        &packages,
        std::slice::from_ref(&artifact),
        &[],
        &WrapperScope {
            observe_dir: &root.join("no-records"),
            owned_dep_files: &owned,
            group_dep_files: &owned,
        },
    )
    .expect("cached unit built from Cargo JSON facts");
    let unit = units.for_dep_file(&artifact.dep_file).expect("observed unit");
    assert!(unit.test_unit, "profile.test marks the test harness unit");
    assert!(!unit.debug_assertions, "Cargo JSON profile debug_assertions wins");
    assert!(!unit.proc_macro);
    fs::remove_dir_all(&root).expect("remove observed json root");
}

#[test]
fn repository_cargo_config_compiler_overrides_fail_closed() {
    let root = temp_root("r22-config-rustc");
    fs::create_dir_all(root.join(".cargo")).expect("create cargo dir");
    fs::write(root.join(".cargo/config.toml"), "[build]\nrustc = \"./crates/consumer/fake-rustc.sh\"\n")
        .expect("write rustc override config");
    let issues = compiler_override_issues(&root);
    assert!(issues.iter().any(|issue| issue.contains("rustc")), "{issues:?}");
    fs::remove_dir_all(&root).expect("remove rustc config root");

    let root = temp_root("r22-config-wrapper");
    fs::create_dir_all(root.join("crates/consumer/.cargo")).expect("create nested cargo dir");
    fs::write(root.join("crates/consumer/.cargo/config"), "[build]\nrustc-wrapper = \"./wrapper.sh\"\n")
        .expect("write nested wrapper config");
    let issues = compiler_override_issues(&root);
    assert!(
        issues
            .iter()
            .any(|issue| issue.contains("crates/consumer/.cargo/config") && issue.contains("rustc-wrapper")),
        "{issues:?}"
    );
    fs::remove_dir_all(&root).expect("remove nested config root");

    let root = temp_root("r22-config-rustflags");
    fs::create_dir_all(root.join(".cargo")).expect("create cargo dir");
    fs::write(
        root.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"-C\", \"target-feature=+i8mm\"]\n",
    )
    .expect("write rustflags config");
    assert!(compiler_override_issues(&root).is_empty(), "rustflags configs remain legitimate");
    fs::remove_dir_all(&root).expect("remove rustflags config root");
}

#[test]
fn cached_fallback_classifies_cfg_test_units_as_test_units() {
    let extra = ExtraCfgs {
        flags: BTreeSet::from(["test".to_string()]),
        ..ExtraCfgs::default()
    };
    let facts = UnitFacts {
        features: None,
        extra: Some(extra),
        build_override_profile: false,
    };
    assert!(fallback_test_unit(UnitTargetKind::Lib, Some(&facts), None));
    assert!(fallback_test_unit(UnitTargetKind::BuildScript, Some(&facts), None));
    let worlds = vec![(HashSet::from(["test".to_string()]), HashSet::new())];
    assert!(fallback_test_unit(UnitTargetKind::Lib, None, Some(&worlds)));
    assert!(!fallback_test_unit(UnitTargetKind::BuildScript, None, Some(&worlds)));
    assert!(!fallback_test_unit(UnitTargetKind::Lib, None, None));
    assert!(fallback_test_unit(UnitTargetKind::Test, None, None));
}
