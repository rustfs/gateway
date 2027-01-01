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

//! Regression tests for compiler-first target probes in the DTO path guard.
//!
//! Responsible for: target kind to probe pass mapping (test, bench, example, standard targets),
//! test-harness rustc argument construction, allow_excluded propagation, required-feature union,
//! and dep-info emission for `--test` probes with unresolved imports. NOT responsible for:
//! end-to-end packaged-path fixtures (covered by scripts). Upstream: `guard_probes.rs` and
//! `probe.rs`. Downstream: `cargo test -p xtask`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use super::super::guard_probes::{
    ProbePassMode, TargetProbeKind, classify_target_probe, target_allows_excluded, with_required_features,
};
use super::super::probe::{ProbeContext, ProbeInvocation, ProbeMode, probe, probe_rustc_args};
use super::support::temp_root;

static EMPTY_DEPENDENCY_EXPORTS: LazyLock<HashMap<String, Vec<String>>> = LazyLock::new(HashMap::new);

fn kinds(values: &[&str]) -> Vec<String> {
    values.iter().map(|kind| (*kind).to_string()).collect()
}

fn harness_context<'a>(crate_type: &'a str) -> ProbeContext<'a> {
    ProbeContext {
        source_rel: "crates/consumer/tests/t.rs",
        crate_rel: "crates/consumer",
        edition: "2021",
        crate_type,
        features: &[],
        package_name: "fixture-consumer",
        package_version: "0.1.0",
        extra_cfgs: &[],
        test_cfg: true,
        allow_excluded: true,
        dependency_macro_exports: &EMPTY_DEPENDENCY_EXPORTS,
        package_bin_names: &[],
    }
}

fn has_pair(args: &[String], flag: &str, value: &str) -> bool {
    args.windows(2).any(|pair| pair[0] == flag && pair[1] == value)
}

#[test]
fn target_kind_classification_covers_cargo_kinds_and_metadata_flags() {
    for kind in ["test", "bench"] {
        assert_eq!(
            classify_target_probe(&kinds(&[kind]), true, false),
            TargetProbeKind::TestHarnessOnly,
            "{kind}"
        );
        assert_eq!(
            classify_target_probe(&kinds(&[kind]), false, false),
            TargetProbeKind::TestHarnessOnly,
            "metadata kinds are authoritative for {kind}"
        );
    }
    assert_eq!(classify_target_probe(&kinds(&["example"]), true, true), TargetProbeKind::Example);
    assert_eq!(classify_target_probe(&kinds(&["example"]), false, false), TargetProbeKind::Example);
    for kind in ["lib", "bin", "proc-macro", "custom-build"] {
        assert_eq!(classify_target_probe(&kinds(&[kind]), false, false), TargetProbeKind::Standard, "{kind}");
    }
    assert_eq!(classify_target_probe(&[], true, false), TargetProbeKind::TestHarnessOnly);
    assert_eq!(classify_target_probe(&[], false, true), TargetProbeKind::Example);
    assert_eq!(classify_target_probe(&[], false, false), TargetProbeKind::Standard);
}

#[test]
fn target_pass_modes_match_cargo_polarities() {
    let standard = TargetProbeKind::Standard;
    assert_eq!(
        standard.primary_pass(),
        ProbePassMode {
            test_cfg: true,
            test_harness: false,
            crate_type_override: None,
        }
    );
    assert_eq!(
        standard.normal_pass(),
        Some(ProbePassMode {
            test_cfg: false,
            test_harness: false,
            crate_type_override: None,
        })
    );
    assert!(!standard.forces_normal_pass());

    let harness = TargetProbeKind::TestHarnessOnly;
    assert_eq!(
        harness.primary_pass(),
        ProbePassMode {
            test_cfg: true,
            test_harness: true,
            crate_type_override: None,
        }
    );
    assert_eq!(harness.normal_pass(), None);
    assert!(!harness.forces_normal_pass());

    let example = TargetProbeKind::Example;
    assert_eq!(
        example.primary_pass(),
        ProbePassMode {
            test_cfg: true,
            test_harness: true,
            crate_type_override: None,
        }
    );
    assert_eq!(
        example.normal_pass(),
        Some(ProbePassMode {
            test_cfg: false,
            test_harness: false,
            crate_type_override: Some("bin"),
        })
    );
    assert!(example.forces_normal_pass());
}

#[test]
fn harness_probe_args_use_test_flag_and_omit_crate_type_and_cfg_test() {
    let features = vec!["x".to_string(), "y".to_string()];
    let extra_cfgs = vec!["windows".to_string()];
    let context = ProbeContext {
        features: &features,
        extra_cfgs: &extra_cfgs,
        ..harness_context("lib")
    };
    let mode = ProbeMode {
        test_cfg: true,
        test_harness: true,
        shadow_include: false,
        debug_assertions: true,
        stub_out_dir: false,
    };
    let args = probe_rustc_args(&context, mode, Path::new("/tmp/probe-out"));
    assert!(has_pair(&args, "--edition", "2021"), "{args:?}");
    assert!(args.iter().any(|arg| arg == "--test"), "{args:?}");
    assert!(!args.iter().any(|arg| arg == "--crate-type"), "{args:?}");
    assert!(!has_pair(&args, "--cfg", "test"), "harness supplies cfg(test): {args:?}");
    assert!(has_pair(&args, "--crate-name", "dto_path_guard_probe"), "{args:?}");
    assert!(args.iter().any(|arg| arg == "-Cdebug-assertions=on"), "{args:?}");
    assert!(args.iter().any(|arg| arg == "--emit=dep-info"), "{args:?}");
    assert!(has_pair(&args, "--out-dir", "/tmp/probe-out"), "{args:?}");
    assert!(args.iter().any(|arg| arg == "crates/consumer/tests/t.rs"), "{args:?}");
    assert!(has_pair(&args, "--cfg", "feature=\"x\""), "{args:?}");
    assert!(has_pair(&args, "--cfg", "feature=\"y\""), "{args:?}");
    assert!(has_pair(&args, "--cfg", "windows"), "{args:?}");
}

#[test]
fn non_harness_probe_args_keep_crate_type_and_explicit_cfg_test() {
    let context = harness_context("bin");
    let mode = ProbeMode {
        test_cfg: true,
        test_harness: false,
        shadow_include: false,
        debug_assertions: false,
        stub_out_dir: false,
    };
    let args = probe_rustc_args(&context, mode, Path::new("/tmp/probe-out"));
    assert!(!args.iter().any(|arg| arg == "--test"), "{args:?}");
    assert!(has_pair(&args, "--crate-type", "bin"), "{args:?}");
    assert!(has_pair(&args, "--cfg", "test"), "{args:?}");
    assert!(args.iter().any(|arg| arg == "-Cdebug-assertions=off"), "{args:?}");
}

#[test]
fn example_normal_pass_args_use_bin_crate_type_without_cfg_test() {
    let normal = TargetProbeKind::Example.normal_pass().expect("example has a normal pass");
    assert!(!normal.test_cfg && !normal.test_harness);
    let crate_type = normal.crate_type_override.unwrap_or("lib");
    let mut context = harness_context(crate_type);
    context.test_cfg = normal.test_cfg;
    let mode = ProbeMode {
        test_cfg: normal.test_cfg,
        test_harness: normal.test_harness,
        shadow_include: false,
        debug_assertions: true,
        stub_out_dir: false,
    };
    let args = probe_rustc_args(&context, mode, Path::new("/tmp/probe-out"));
    assert!(has_pair(&args, "--crate-type", "bin"), "{args:?}");
    assert!(!args.iter().any(|arg| arg == "--test"), "{args:?}");
    assert!(!has_pair(&args, "--cfg", "test"), "{args:?}");
}

#[test]
fn allow_excluded_tracks_target_metadata_flags() {
    for (test_target, example_target, expected) in [
        (true, false, true),
        (false, true, true),
        (true, true, true),
        (false, false, false),
    ] {
        assert_eq!(target_allows_excluded(test_target, example_target), expected);
    }
}

#[test]
fn required_features_union_preserves_existing_feature_sets() {
    let existing = vec!["default".to_string(), "a".to_string()];
    assert_eq!(with_required_features(&existing, &[]), existing);
    assert_eq!(with_required_features(&existing, &["a".to_string()]), existing);
    assert_eq!(
        with_required_features(&existing, &["a".to_string(), "b".to_string()]),
        vec!["default", "a", "b"]
    );
    assert_eq!(
        with_required_features(&["a".to_string()], &["b".to_string(), "a".to_string()]),
        vec!["a", "b"]
    );
}

#[test]
fn probe_sets_cargo_bin_exe_for_package_bin_targets() {
    let root = temp_root("bin-exe-probe");
    let scratch = temp_root("bin-exe-probe-scratch");
    fs::create_dir_all(root.join("crates/consumer/src")).expect("create src dir");
    let source = "const _: &str = env!(\"CARGO_BIN_EXE_corpus-report\");\npub fn lib() {}\n";
    fs::write(root.join("crates/consumer/src/lib.rs"), source).expect("write lib source");
    let features: Vec<String> = Vec::new();
    let extra_cfgs: Vec<String> = Vec::new();
    let dependency_macro_exports: HashMap<String, Vec<String>> = HashMap::new();
    let overrides = HashMap::new();
    let mode = ProbeMode {
        test_cfg: false,
        test_harness: false,
        shadow_include: false,
        debug_assertions: true,
        stub_out_dir: false,
    };
    let bins = vec!["corpus-report".to_string()];
    let with_bin = ProbeContext {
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
        package_bin_names: &bins,
        dependency_macro_exports: &dependency_macro_exports,
    };
    let invocation = ProbeInvocation {
        scratch: &scratch,
        index: 0,
        tag: "bin-env",
        overrides: &overrides,
    };
    probe(&root, &with_bin, source, mode, &invocation).expect("probe defines CARGO_BIN_EXE for package bins");
    let without_bin = ProbeContext {
        package_bin_names: &[],
        ..with_bin
    };
    let invocation = ProbeInvocation {
        scratch: &scratch,
        index: 1,
        tag: "bin-env",
        overrides: &overrides,
    };
    let error = match probe(&root, &without_bin, source, mode, &invocation) {
        Ok(_) => panic!("missing CARGO_BIN_EXE must fail closed"),
        Err(error) => error,
    };
    assert!(error.contains("CARGO_BIN_EXE_corpus-report"), "{error}");
    fs::remove_dir_all(&root).expect("remove bin env root");
    fs::remove_dir_all(&scratch).expect("remove bin env scratch");
}

#[test]
fn harness_probe_emits_dep_info_with_unresolved_imports() {
    let root = temp_root("harness-probe");
    let scratch = temp_root("harness-probe-scratch");
    fs::create_dir_all(root.join("crates/consumer/tests")).expect("create tests dir");
    fs::write(
        root.join("crates/consumer/tests/t.rs"),
        "use missing_crate::Thing;\n#[test]\nfn it() { let _ = std::any::type_name::<Thing>(); }\n",
    )
    .expect("write test target source");
    let features: Vec<String> = Vec::new();
    let extra_cfgs: Vec<String> = Vec::new();
    let mut dependency_macro_exports: HashMap<String, Vec<String>> = HashMap::new();
    dependency_macro_exports.insert("missing_crate".to_string(), Vec::new());
    let overrides = HashMap::new();
    let context = ProbeContext {
        source_rel: "crates/consumer/tests/t.rs",
        crate_rel: "crates/consumer",
        edition: "2021",
        crate_type: "lib",
        features: &features,
        package_name: "fixture-consumer",
        package_version: "0.1.0",
        extra_cfgs: &extra_cfgs,
        test_cfg: true,
        allow_excluded: true,
        dependency_macro_exports: &dependency_macro_exports,
        package_bin_names: &[],
    };
    let invocation = ProbeInvocation {
        scratch: &scratch,
        index: 0,
        tag: "harness",
        overrides: &overrides,
    };
    let outcome = probe(
        &root,
        &context,
        "use missing_crate::Thing;\n#[test]\nfn it() { let _ = std::any::type_name::<Thing>(); }\n",
        ProbeMode {
            test_cfg: true,
            test_harness: true,
            shadow_include: false,
            debug_assertions: true,
            stub_out_dir: false,
        },
        &invocation,
    )
    .expect("--test probe emits dep-info despite unresolved import");
    assert!(
        outcome
            .dependencies
            .iter()
            .any(|dependency| dependency.ends_with("crates/consumer/tests/t.rs")),
        "{:?}",
        outcome.dependencies
    );
    fs::remove_dir_all(&root).expect("remove harness probe root");
    fs::remove_dir_all(&scratch).expect("remove harness probe scratch");
}
