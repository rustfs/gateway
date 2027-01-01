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

//! Regression tests for the eighteenth adversarial review round path findings.
//!
//! Responsible for: shadow macro cfg truth in excluded audits, feature-solver witness coverage
//! and bounds, item_end group boundaries, unresolved/conditional include imports, std-root glob
//! and self reexports, dead cfg overlay handling, nested cfg_attr dead paths, macro_use extern
//! crate shadows, example helper polarity inheritance, and performance-related solver bounds.
//! NOT responsible for: end-to-end Cargo oracle fixtures (covered by scripts). Upstream:
//! `path_targets.rs`, `feature_solver.rs`, `cfg.rs`, `excluded_audit.rs`, `alias_paths.rs`,
//! `include_aliases.rs`, `static_targets.rs`, and `cfg_polarity.rs`. Downstream:
//! `cargo test -p xtask`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::Audit;
use super::super::build_includes::{collect_file_includes_scan, collect_include_targets};
use super::super::cfg::plan_for_sources;
use super::super::cfg_polarity::{TargetCfg, expression_always_true, expression_never_true, expression_world_truth};
use super::super::cfg_scan::parse_cfg_expr;
use super::super::excluded_audit::audit_excluded_sources;
use super::super::feature_solver::{self, FeatureExpr};
use super::super::include_aliases::GateMode;
use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::path_targets::{collect_path_attribute_targets, item_end};
use super::super::proc_macro_risk::ProcMacroRisks;
use super::super::rust_source::tokenize;
use super::super::static_targets::{TargetMetadata, TargetPolarity, collect_include_targets_for_target_with_metadata};

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round20-paths-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round20 paths temp root");
    root
}

fn write_files(root: &std::path::Path, files: &[(&str, &str)]) {
    for (relative, content) in files {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("fixture parent")).expect("create fixture parent");
        fs::write(&path, content).expect("write fixture source");
    }
}

fn collect_targets(files: &[(&str, &str)]) -> super::super::build_includes::IncludeTargets {
    let root = temp_root("collect");
    write_files(&root, files);
    let relatives: Vec<String> = files.iter().map(|(relative, _)| (*relative).to_string()).collect();
    let targets = collect_include_targets(&root, relatives.iter()).expect("collect include targets");
    fs::remove_dir_all(&root).expect("remove temp root");
    targets
}

fn scan_debug(source: &str, test_build: bool, debug_assertions: bool) -> super::super::build_includes::FileIncludes {
    let mut edges = Vec::new();
    collect_file_includes_scan(
        source,
        "crates/consumer/tests/t.rs",
        None,
        false,
        GateMode::ProbePolarityDebug {
            test_build,
            debug_assertions,
        },
        None,
        None,
        None,
        HashMap::new(),
        HashMap::new(),
        None,
        &mut edges,
    )
    .expect("scan debug source")
}

fn feature_expr(source: &str) -> FeatureExpr {
    let tokens = tokenize(source).expect("tokenize cfg expression");
    let expression = parse_cfg_expr(&tokens).expect("parse cfg expression");
    FeatureExpr::from_cfg(&expression)
}

fn parse_cfg(source: &str) -> super::super::cfg_scan::CfgExpr {
    parse_cfg_expr(&tokenize(source).expect("tokenize cfg expression")).expect("parse cfg expression")
}

fn audit_for(root: &std::path::Path) -> Audit {
    let root_canon = fs::canonicalize(root).expect("canonical root");
    Audit {
        root: root_canon.clone(),
        root_canon,
        issues: Vec::new(),
        seen: HashSet::new(),
        loaded: HashSet::new(),
        observed: HashSet::new(),
    }
}

fn lib_package(crate_rel: &str, name: &str, src_rel: &str) -> PackageInfo {
    PackageInfo {
        crate_rel: crate_rel.to_string(),
        name: name.to_string(),
        version: "0.1.0".to_string(),
        edition: "2021".to_string(),
        features: Vec::new(),
        default_features: Vec::new(),
        targets: vec![TargetInfo {
            src_rel: src_rel.to_string(),
            crate_type: "lib".to_string(),
            test_target: false,
            example_target: false,
            name: name.replace('-', "_"),
            kinds: Vec::new(),
            required_features: Vec::new(),
        }],
        dependency_roots: Vec::new(),
    }
}

fn add_test_target(package: &mut PackageInfo, src_rel: &str) {
    package.targets.push(TargetInfo {
        src_rel: src_rel.to_string(),
        crate_type: "test".to_string(),
        test_target: true,
        example_target: false,
        name: "t".to_string(),
        kinds: Vec::new(),
        required_features: Vec::new(),
    });
}

#[test]
fn shadow_macros_suppress_includes_only_when_cfg_is_definitely_active() {
    let feature_shadow = "#[cfg(feature = \"x\")]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n\
                          include!(\"../../../outside.rs\");\n";
    assert!(
        scan_debug(feature_shadow, true, true)
            .code
            .iter()
            .any(|(target, _)| target == "outside.rs"),
        "feature-gated shadow must not suppress the builtin include in the feature-off world"
    );
    let target_shadow = "#[cfg(windows)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n\
                          include!(\"../../../outside.rs\");\n";
    assert!(
        scan_debug(target_shadow, true, true)
            .code
            .iter()
            .any(|(target, _)| target == "outside.rs"),
        "unknown target atom shadow must not suppress include scanning"
    );

    let debug_shadow = "#[cfg_attr(debug_assertions, cfg(any()))]\n#[macro_export]\n\
                        macro_rules! include { ($($t:tt)*) => {}; }\ninclude!(\"../../../outside.rs\");\n";
    assert!(
        scan_debug(debug_shadow, true, true)
            .code
            .iter()
            .any(|(target, _)| target == "outside.rs"),
        "debug_assertions cfg_attr payload must kill the shadow in the debug world"
    );
    assert!(
        !scan_debug(debug_shadow, true, false)
            .code
            .iter()
            .any(|(target, _)| target == "outside.rs"),
        "release world keeps the shadow active"
    );

    let release_shadow = "#[cfg_attr(not(debug_assertions), cfg(any()))]\n#[macro_export]\n\
                          macro_rules! include { ($($t:tt)*) => {}; }\ninclude!(\"../../../outside.rs\");\n";
    assert!(
        !scan_debug(release_shadow, true, true)
            .code
            .iter()
            .any(|(target, _)| target == "outside.rs"),
        "debug world keeps the release-gated shadow active"
    );
    assert!(
        scan_debug(release_shadow, true, false)
            .code
            .iter()
            .any(|(target, _)| target == "outside.rs"),
        "release world kills the shadow and exposes the live include"
    );

    let direct_shadow = "#[cfg(debug_assertions)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n\
                         include!(\"../../../outside.rs\");\n";
    assert!(
        !scan_debug(direct_shadow, true, true)
            .code
            .iter()
            .any(|(target, _)| target == "outside.rs")
    );
    assert!(
        scan_debug(direct_shadow, true, false)
            .code
            .iter()
            .any(|(target, _)| target == "outside.rs")
    );
}

#[test]
fn item_end_never_scans_past_the_items_own_group_or_semicolon() {
    let tokens = tokenize("#[cfg(any())] m! { } include!(\"x\");").expect("tokenize");
    let end = item_end(&tokens, 2);
    assert_eq!(tokens.get(end).map(|token| token.to_string()).as_deref(), Some("include"), "{tokens:?}");

    let dead_macro = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "#[cfg(any())]\nm! { }\ninclude!(\"../../../outside.rs\");\n",
    )]);
    assert!(
        dead_macro.code.contains_key("outside.rs"),
        "{:?}",
        dead_macro.code.keys().collect::<Vec<_>>()
    );

    let dead_dead_body = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "#[cfg(any())]\nm! { include!(\"../../../dead.rs\"); }\ninclude!(\"../../../live.rs\");\n",
    )]);
    assert!(!dead_dead_body.code.contains_key("dead.rs"));
    assert!(dead_dead_body.code.contains_key("live.rs"));

    let dead_if = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "fn helper() {\n    #[cfg(any())]\n    if true { } else { include!(\"../../../dead_else.rs\"); }\n\
         let _ = include!(\"../../../outside_expr.rs\");\n}\n",
    )]);
    assert!(
        !dead_if.code.contains_key("dead_else.rs"),
        "{:?}",
        dead_if.code.keys().collect::<Vec<_>>()
    );
    assert!(
        dead_if.code.contains_key("outside_expr.rs"),
        "{:?}",
        dead_if.code.keys().collect::<Vec<_>>()
    );

    let dead_match = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "fn helper() {\n    #[cfg(any())]\n    match 0u8 { _ => {} }\n    include!(\"../../../after_match.rs\");\n}\n",
    )]);
    assert!(dead_match.code.contains_key("after_match.rs"));

    let dead_unsafe = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "fn helper() {\n    #[cfg(any())]\n    unsafe { }\n    include!(\"../../../after_unsafe.rs\");\n}\n",
    )]);
    assert!(dead_unsafe.code.contains_key("after_unsafe.rs"));

    let dead_attribute_path = collect_path_attribute_targets(
        "#[cfg(any())]\nm! { }\n#[path = \"../../../outside.rs\"]\nmod pwn;\n",
        "crates/consumer/tests/t.rs",
    )
    .expect("collect path after dead macro item");
    assert_eq!(dead_attribute_path, vec!["outside.rs".to_string()], "{dead_attribute_path:?}");
}

#[test]
fn unresolved_and_conditional_include_imports_fall_back_to_builtin_include() {
    for source in [
        "use std::mem::swap as include;\ninclude!(\"../../../outside.rs\");\n",
        "use std::string::String as include;\ninclude!(\"../../../outside.rs\");\n",
        "use fixture_helper::helper as include;\ninclude!(\"../../../outside.rs\");\n",
        "use not_a_crate_xyz::thing as include;\ninclude!(\"../../../outside.rs\");\n",
        "#[cfg(feature = \"x\")]\nuse fixture_helper::noop as include;\ninclude!(\"../../../outside.rs\");\n",
    ] {
        let targets = collect_targets(&[("crates/consumer/tests/t.rs", source)]);
        assert!(
            targets.code.contains_key("outside.rs"),
            "{source:?}: {:?}",
            targets.code.keys().collect::<Vec<_>>()
        );
    }
    let local_unresolved = collect_targets(&[(
        "crates/consumer/src/lib.rs",
        "use crate::other::include_str;\nconst FAKE: &str = include_str!(\"../../../outside.txt\");\n",
    )]);
    assert!(
        !local_unresolved.data.contains_key("outside.txt"),
        "unresolved crate-local include binding keeps suppressing scanning"
    );
    let std_alias = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "use std::include as include;\ninclude!(\"../../../outside.rs\");\n",
    )]);
    assert!(std_alias.code.contains_key("outside.rs"));
}

#[test]
fn std_glob_and_extern_self_reexports_resolve_real_include() {
    for source in [
        "mod std { pub use ::core::*; }\nstd::include!(\"../../../outside.rs\");\n",
        "mod std { pub use ::core::prelude::rust_2021::*; }\nstd::include!(\"../../../outside.rs\");\n",
        "mod std { pub use ::core::*; }\nuse std::include as inc;\ninc!(\"../../../outside.rs\");\n",
        "mod std { pub use ::core::include as include; }\nuse std::include as inc;\ninc!(\"../../../outside.rs\");\n",
        "pub use core::include as include;\nextern crate self as std;\nstd::include!(\"../../../outside.rs\");\n",
        "pub use core::include as include;\nextern crate self as std;\nuse std::include as inc;\ninc!(\"../../../outside.rs\");\n",
        "pub use std::include as include;\nextern crate self as core;\ncore::include!(\"../../../outside.rs\");\n",
    ] {
        let targets = collect_targets(&[("crates/consumer/tests/t.rs", source)]);
        assert!(
            targets.code.contains_key("outside.rs"),
            "{source:?}: {:?}",
            targets.code.keys().collect::<Vec<_>>()
        );
    }
    let blocked = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "extern crate fixture_helper as std;\nstd::include!(\"../../../outside.rs\");\n",
    )]);
    assert!(
        !blocked.code.contains_key("outside.rs"),
        "unrelated crate aliased to std must not be trusted as std/include: {:?}",
        blocked.code.keys().collect::<Vec<_>>()
    );
}

#[test]
fn excluded_audit_models_helper_glob_reexports_and_macro_use_extern_crate() {
    for (label, helper_source, expect_issue) in [
        ("glob", "pub use core::*;\n", true),
        ("prelude", "pub use core::prelude::rust_2021::*;\n", true),
        ("named", "pub use core::include as include;\n", true),
        ("no_include", "pub fn helper() {}\n", false),
    ] {
        let root = temp_root(&format!("helper-glob-{label}"));
        write_files(
            &root,
            &[
                ("crates/consumer/src/lib.rs", "pub fn lib() {}\n"),
                (
                    "crates/consumer/tests/t.rs",
                    "extern crate fixture_helper as std;\nstd::include!(\"../../../outside.rs\");\n",
                ),
                ("crates/helper/src/lib.rs", helper_source),
                ("outside.rs", "pub fn outside() {}\n"),
            ],
        );
        let mut consumer = lib_package("crates/consumer", "fixture-consumer", "crates/consumer/src/lib.rs");
        add_test_target(&mut consumer, "crates/consumer/tests/t.rs");
        consumer
            .dependency_roots
            .push(("fixture_helper".to_string(), "fixture-helper".to_string()));
        let helper = lib_package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs");
        let mut guard = audit_for(&root);
        audit_excluded_sources(
            &mut guard,
            &[
                "crates/consumer/src/lib.rs".to_string(),
                "crates/helper/src/lib.rs".to_string(),
            ],
            &["crates/consumer/tests/t.rs".to_string()],
            &[],
            &[],
            &[consumer, helper],
            &ProcMacroRisks::default(),
        )
        .expect("audit helper glob workspace");
        let flagged = guard
            .issues
            .iter()
            .any(|issue| issue.contains("crates/consumer/tests/t.rs") && issue.contains("outside.rs"));
        assert_eq!(flagged, expect_issue, "{label}: {:?}", guard.issues);
        fs::remove_dir_all(&root).expect("remove helper glob root");
    }

    for (label, helper_source, expect_issue) in [
        ("macro_use", "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n", false),
        ("macro_use_control", "pub fn helper() {}\n", true),
    ] {
        let root = temp_root(&format!("macro-use-{label}"));
        write_files(
            &root,
            &[
                ("crates/consumer/src/lib.rs", "pub fn lib() {}\n"),
                (
                    "crates/consumer/tests/t.rs",
                    "#[macro_use]\nextern crate fixture_helper;\ninclude!(\"../../../outside.rs\");\n",
                ),
                ("crates/helper/src/lib.rs", helper_source),
                ("outside.rs", "pub fn outside() {}\n"),
            ],
        );
        let mut consumer = lib_package("crates/consumer", "fixture-consumer", "crates/consumer/src/lib.rs");
        add_test_target(&mut consumer, "crates/consumer/tests/t.rs");
        let helper = lib_package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs");
        let mut guard = audit_for(&root);
        audit_excluded_sources(
            &mut guard,
            &[
                "crates/consumer/src/lib.rs".to_string(),
                "crates/helper/src/lib.rs".to_string(),
            ],
            &["crates/consumer/tests/t.rs".to_string()],
            &[],
            &[],
            &[consumer, helper],
            &ProcMacroRisks::default(),
        )
        .expect("audit macro_use workspace");
        let flagged = guard
            .issues
            .iter()
            .any(|issue| issue.contains("crates/consumer/tests/t.rs") && issue.contains("outside.rs"));
        assert_eq!(flagged, expect_issue, "{label}: {:?}", guard.issues);
        fs::remove_dir_all(&root).expect("remove macro_use root");
    }
}

#[test]
fn dead_cfg_predicates_stay_dead_while_unknown_cfgs_widen() {
    let source = "#[cfg(any())]\ninclude!(\"../../../dead.rs\");\n\
                  #[cfg(all(feature = \"x\", not(feature = \"x\")))]\ninclude!(\"../../../contradiction.rs\");\n\
                  #[cfg(feature = \"y\")]\ninclude!(\"../../../unknown.rs\");\n\
                  #[cfg_attr(any(), path = \"../../../dead_attr.rs\")]\nmod dead_attr;\n\
                  #[cfg_attr(feature = \"y\", path = \"../../../unknown_attr.rs\")]\nmod unknown_attr;\n";
    let sources = vec![("crates/types/src/lib.rs".to_string(), source.to_string())];
    let plan = plan_for_sources(&[], &sources);
    let overlay = plan
        .overrides_for(false)
        .first()
        .and_then(|overrides| overrides.get("crates/types/src/lib.rs"))
        .expect("normal overlay");
    assert!(
        overlay.contains("#[cfg(not(all()))] #[cfg(all())]\ninclude!(\"../../../dead.rs\")"),
        "{overlay}"
    );
    assert!(
        overlay.contains("#[cfg(not(all()))] #[cfg(all())]\ninclude!(\"../../../contradiction.rs\")"),
        "{overlay}"
    );
    assert!(overlay.contains("#[cfg(all())]\ninclude!(\"../../../unknown.rs\")"), "{overlay}");
    assert!(!overlay.contains("#[cfg_attr(all(), path = \"../../../dead_attr.rs\")]"), "{overlay}");
    assert!(overlay.contains("#[cfg_attr(all(), path = \"../../../unknown_attr.rs\")]"), "{overlay}");

    assert!(expression_never_true(&parse_cfg("any()")));
    assert!(expression_never_true(&parse_cfg("all(feature = \"x\", not(feature = \"x\"))")));
    assert!(!expression_never_true(&parse_cfg("any(feature = \"x\", feature = \"y\")")));
    assert!(expression_always_true(&parse_cfg("all()")));
    assert!(!expression_always_true(&parse_cfg("feature = \"x\"")));
    assert_eq!(
        expression_world_truth(&parse_cfg("all(test, not(debug_assertions))"), true, false),
        Some(true)
    );
    assert_eq!(
        expression_world_truth(&parse_cfg("all(test, not(debug_assertions))"), true, true),
        Some(false)
    );
    assert_eq!(expression_world_truth(&parse_cfg("feature = \"x\""), true, true), None);
}

#[test]
fn nested_cfg_attr_always_false_paths_are_ignored() {
    for source in [
        "#[cfg_attr(all(), cfg(any()))]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n",
        "#[cfg_attr(all(), cfg_attr(all(), cfg(any())))]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n",
        "#[cfg_attr(all(), cfg(all(feature = \"x\", not(feature = \"x\"))))]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n",
    ] {
        let targets = collect_path_attribute_targets(source, "crates/consumer/tests/t.rs").expect("collect dead path");
        assert!(targets.is_empty(), "{source:?}: {targets:?}");
    }
    let conservative = collect_path_attribute_targets(
        "#[cfg_attr(all(feature = \"x\"), cfg(any()))]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n",
        "crates/consumer/tests/t.rs",
    )
    .expect("collect configurable path");
    assert_eq!(conservative, vec!["outside.rs".to_string()], "{conservative:?}");
}

#[test]
fn feature_solver_scales_witness_worlds_past_the_default_cap() {
    let mut package_features = vec!["default".to_string()];
    let mut relevant = Vec::new();
    for index in 0..31 {
        let name = format!("h{index}");
        package_features.push(name.clone());
        relevant.push(name);
    }
    let predicate = "any(not(feature = \"a\"), not(feature = \"b\"), not(feature = \"c\"), feature = \"d\", \
                     feature = \"e\", feature = \"f\")";
    for name in ["a", "b", "c", "d", "e", "f"] {
        package_features.push(name.to_string());
        relevant.push(name.to_string());
    }
    let expressions: Vec<FeatureExpr> = (0..31)
        .map(|index| feature_expr(&format!("not(feature = \"h{index}\")")))
        .chain(std::iter::once(feature_expr(predicate)))
        .collect();
    let worlds = feature_solver::enabled_feature_worlds_checked(
        &package_features,
        &["default".to_string()],
        &[],
        &relevant,
        &expressions,
        feature_solver::MAX_FEATURE_WORLDS,
    )
    .expect("witness worlds solve");
    assert!(worlds.len() > feature_solver::MAX_FEATURE_WORLDS, "{}", worlds.len());
    let predicate_expr = feature_expr(predicate);
    let has_true = worlds.iter().any(|world| {
        let enabled: HashSet<String> = world.iter().cloned().collect();
        feature_solver::evaluate_feature_expr(&predicate_expr, &enabled) == Some(true)
    });
    let has_false = worlds.iter().any(|world| {
        let enabled: HashSet<String> = world.iter().cloned().collect();
        feature_solver::evaluate_feature_expr(&predicate_expr, &enabled) == Some(false)
    });
    assert!(has_true && has_false, "witness polarities must both be present");
    for index in 0..31 {
        let name = format!("h{index}");
        assert!(worlds.iter().any(|world| world.contains(&name)), "missing witness for h{index}");
        assert!(worlds.iter().any(|world| !world.contains(&name)), "missing false witness for h{index}");
    }
}

#[test]
fn feature_solver_fails_closed_beyond_the_hard_world_bound() {
    let mut package_features = vec!["default".to_string()];
    let mut relevant = Vec::new();
    let mut expressions = Vec::new();
    for index in 0..1100 {
        let name = format!("f{index}");
        package_features.push(name.clone());
        relevant.push(name.clone());
        expressions.push(feature_expr(&format!("feature = \"{name}\"")));
    }
    let error = feature_solver::enabled_feature_worlds_checked(
        &package_features,
        &["default".to_string()],
        &[],
        &relevant,
        &expressions,
        feature_solver::MAX_FEATURE_WORLDS,
    )
    .expect_err("hard world bound must fail closed");
    assert!(error.contains("hard bound"), "{error}");
}

#[test]
fn risk_probe_worlds_stay_bounded_for_large_feature_sets() {
    let mut package_features = vec!["default".to_string()];
    let mut relevant = Vec::new();
    for index in 0..300 {
        let name = format!("f{index}");
        package_features.push(name.clone());
        relevant.push(name);
    }
    let worlds = feature_solver::risk_probe_worlds(
        &package_features,
        &["default".to_string()],
        &relevant,
        &[],
        feature_solver::MAX_FEATURE_WORLDS,
    );
    assert!(worlds.len() <= feature_solver::MAX_FEATURE_WORLDS, "{}", worlds.len());
    assert!(worlds.iter().all(|world| world.len() <= package_features.len()));
}

#[test]
fn example_helper_modules_inherit_metadata_normal_polarity() {
    let files = [
        ("crates/consumer/tests/ex.rs", "mod helper;\nfn main() { println!(\"{}\", helper::D); }\n"),
        (
            "crates/consumer/tests/helper.rs",
            "#[cfg(not(test))]\npub const D: &str = include_str!(\"../../../outside.txt\");\n",
        ),
    ];
    let root = temp_root("example-helper");
    write_files(&root, &files);
    let relatives: Vec<String> = files.iter().map(|(relative, _)| (*relative).to_string()).collect();
    let mut metadata = TargetMetadata::new();
    metadata.insert(
        "crates/consumer/tests/ex.rs".to_string(),
        TargetPolarity {
            example_target: true,
            test_target: false,
        },
    );
    let targets = collect_include_targets_for_target_with_metadata(&root, relatives.iter(), &TargetCfg::default(), &metadata)
        .expect("collect example helper targets");
    let owners = targets.data.get("outside.txt").expect("helper data include recorded");
    assert!(
        owners.allows("crates/consumer", false),
        "example helper must compile in normal polarity: {:?}",
        targets.data.keys().collect::<Vec<_>>()
    );

    let mut test_metadata = TargetMetadata::new();
    test_metadata.insert(
        "crates/consumer/tests/ex.rs".to_string(),
        TargetPolarity {
            example_target: false,
            test_target: true,
        },
    );
    let test_targets =
        collect_include_targets_for_target_with_metadata(&root, relatives.iter(), &TargetCfg::default(), &test_metadata)
            .expect("collect test helper targets");
    assert!(
        !test_targets
            .data
            .get("outside.txt")
            .is_some_and(|owners| owners.allows("crates/consumer", false)),
        "test-only helper must not record normal polarity: {:?}",
        test_targets.data.keys().collect::<Vec<_>>()
    );
    fs::remove_dir_all(&root).expect("remove example helper root");
}
