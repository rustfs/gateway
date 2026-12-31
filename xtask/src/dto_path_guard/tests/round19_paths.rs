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

//! Regression tests for the seventeenth adversarial review round path findings.
//!
//! Responsible for: cross-file macro-expanded and aliased include bases, cfg feature-world
//! coverage (intermediate subsets, partial defaults, pair worlds), debug_assertions shadow
//! worlds, inline-module qualified macro reexports, `extern crate ... as std` blocking, example
//! target metadata polarity, unreachable mounted module targets, and dead cfg path attributes.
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
use super::super::build_includes::{IncludeTargets, collect_file_includes_scan, collect_include_targets_for_target};
use super::super::cfg::plan_for_sources;
#[cfg(test)]
use super::super::cfg::plan_for_sources_with_defaults;
use super::super::cfg_polarity::TargetCfg;
use super::super::cfg_scan::parse_cfg_expr;
use super::super::excluded_audit::audit_excluded_sources;
use super::super::feature_solver::{self, FeatureExpr};
use super::super::include_aliases::GateMode;
use super::super::module_scope::module_alias_analysis;
use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::path_targets::{
    collect_path_attribute_targets, collect_path_attribute_targets_with_context, compute_include_bases,
};
use super::super::proc_macro_risk::ProcMacroRisks;
use super::super::rust_source::tokenize;
use super::super::static_targets::{
    TargetMetadata, TargetPolarity, collect_include_targets_for_target_with_metadata, compute_mounted_files,
};

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round19-paths-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round19 paths temp root");
    root
}

fn write_files(root: &std::path::Path, files: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for (relative, content) in files {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("fixture parent")).expect("create fixture parent");
        fs::write(&path, content).expect("write fixture source");
        pairs.push(((*relative).to_string(), (*content).to_string()));
    }
    pairs
}

fn collect_targets(files: &[(&str, &str)]) -> IncludeTargets {
    let root = temp_root("collect");
    let sources = write_files(&root, files);
    let relative_sources: Vec<String> = sources.iter().map(|(relative, _)| relative.clone()).collect();
    let targets = collect_include_targets_for_target(&root, relative_sources.iter(), &TargetCfg::default())
        .expect("collect include targets");
    fs::remove_dir_all(&root).expect("remove temp root");
    targets
}

fn collect_targets_with_metadata(files: &[(&str, &str)], metadata: &TargetMetadata) -> IncludeTargets {
    let root = temp_root("collect-meta");
    let sources = write_files(&root, files);
    let relative_sources: Vec<String> = sources.iter().map(|(relative, _)| relative.clone()).collect();
    let targets =
        collect_include_targets_for_target_with_metadata(&root, relative_sources.iter(), &TargetCfg::default(), metadata)
            .expect("collect include targets");
    fs::remove_dir_all(&root).expect("remove temp root");
    targets
}

fn feature_expr(source: &str) -> FeatureExpr {
    let tokens = tokenize(source).expect("tokenize cfg expression");
    let expression = parse_cfg_expr(&tokens).expect("parse cfg expression");
    FeatureExpr::from_cfg(&expression)
}

fn enabled(target: &[&str]) -> HashSet<String> {
    target.iter().map(|feature| (*feature).to_string()).collect()
}

fn package(crate_rel: &str, name: &str, src_rel: &str, features: Vec<&str>, defaults: Vec<&str>) -> PackageInfo {
    PackageInfo {
        crate_rel: crate_rel.to_string(),
        name: name.to_string(),
        version: "0.1.0".to_string(),
        edition: "2021".to_string(),
        features: features.into_iter().map(str::to_string).collect(),
        default_features: defaults.into_iter().map(str::to_string).collect(),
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

#[test]
fn include_bases_resolve_cross_file_macro_and_file_alias_includes() {
    for (label, t_source, m_source) in [
        (
            "macro",
            "#[macro_use]\n#[path = \"mac/m.rs\"]\nmod mac;\ninclude!(p!());\n",
            "macro_rules! p { () => { \"frag/f.rs\" }; }\n",
        ),
        (
            "alias",
            "use std::concat as c;\nuse std::include as inc;\ninc!(c!(\"frag/\", \"f.rs\"));\n",
            "",
        ),
    ] {
        let root = temp_root(label);
        let mut files = vec![
            ("crates/consumer/tests/t.rs".to_string(), t_source.to_string()),
            (
                "crates/consumer/tests/frag/f.rs".to_string(),
                "mod inline { #[path = \"../../../../outside.rs\"] mod pwn; }\n".to_string(),
            ),
        ];
        if !m_source.is_empty() {
            files.push(("crates/consumer/tests/mac/m.rs".to_string(), m_source.to_string()));
        }
        let root_canon = fs::canonicalize(&root).expect("canonical root");
        let include_bases = compute_include_bases(&root, &root_canon, &files).expect("compute include bases");
        assert!(
            include_bases.included.contains("crates/consumer/tests/frag/f.rs"),
            "{label}: {:?}",
            include_bases.included
        );
        assert!(
            include_bases
                .includes
                .get("crates/consumer/tests/t.rs")
                .is_some_and(|targets| targets.contains("crates/consumer/tests/frag/f.rs")),
            "{label}: {:?}",
            include_bases.includes
        );
        assert!(!include_bases.ambiguous.contains("crates/consumer/tests/t.rs"), "{label}");
        fs::remove_dir_all(&root).expect("remove temp root");
    }
}

#[test]
fn unresolved_include_marks_source_base_ambiguous() {
    let root = temp_root("ambiguous");
    let files = write_files(&root, &[("crates/consumer/tests/t.rs", "include!(missing_path_macro!());\n")]);
    let root_canon = fs::canonicalize(&root).expect("canonical root");
    let include_bases = compute_include_bases(&root, &root_canon, &files).expect("compute include bases");
    assert!(
        include_bases.ambiguous.contains("crates/consumer/tests/t.rs"),
        "{:?}",
        include_bases.ambiguous
    );
    fs::remove_dir_all(&root).expect("remove temp root");
}

#[test]
fn feature_solver_covers_intermediate_subset_worlds_for_many_features() {
    let features: Vec<String> = (1..=9).map(|index| format!("f{index}")).collect();
    let mut package_features = vec!["default".to_string()];
    package_features.extend(features.iter().cloned());
    let expression = feature_expr(
        "any(not(feature = \"f1\"), not(feature = \"f2\"), feature = \"f3\", feature = \"f4\", feature = \"f5\", \
         feature = \"f6\", feature = \"f7\", feature = \"f8\", feature = \"f9\")",
    );
    assert_eq!(feature_solver::evaluate_feature_expr(&expression, &enabled(&["f1", "f2"])), Some(false));
    let worlds = feature_solver::enabled_feature_worlds(
        &package_features,
        &["default".to_string()],
        &[],
        &features,
        std::slice::from_ref(&expression),
        feature_solver::MAX_FEATURE_WORLDS,
    );
    assert!(
        worlds.iter().any(|world| {
            world.contains(&"f1".to_string())
                && world.contains(&"f2".to_string())
                && world
                    .iter()
                    .all(|feature| !matches!(feature.as_str(), "f3" | "f4" | "f5" | "f6" | "f7" | "f8" | "f9"))
        }),
        "{worlds:?}"
    );
    assert!(
        worlds.iter().any(|world| {
            let enabled: HashSet<String> = world.iter().cloned().collect();
            feature_solver::evaluate_feature_expr(&expression, &enabled) == Some(false)
        }),
        "{worlds:?}"
    );
    assert!(worlds.len() <= feature_solver::MAX_FEATURE_WORLDS, "{}", worlds.len());
}

#[test]
fn feature_solver_covers_partial_default_and_pair_probe_worlds() {
    let default_package = vec!["default".to_string(), "x".to_string(), "y".to_string()];
    let default_values = vec!["default".to_string(), "x".to_string(), "y".to_string()];
    let relevant = vec!["x".to_string(), "y".to_string()];
    let expression = feature_expr("not(all(feature = \"x\", not(feature = \"y\")))");
    let worlds = feature_solver::enabled_feature_worlds(
        &default_package,
        &default_values,
        &[],
        &relevant,
        std::slice::from_ref(&expression),
        feature_solver::MAX_FEATURE_WORLDS,
    );
    let partial = enabled(&["x"]);
    assert!(worlds.iter().any(|world| world == &vec!["x".to_string()]), "{worlds:?}");
    assert_eq!(feature_solver::evaluate_feature_expr(&expression, &partial), Some(false));
    assert!(
        worlds.iter().any(|world| {
            world.contains(&"default".to_string()) && world.contains(&"x".to_string()) && world.contains(&"y".to_string())
        }),
        "{worlds:?}"
    );

    let mut pair_features = vec!["default".to_string()];
    pair_features.extend(
        ["a", "b", "c", "d", "e", "f", "g"]
            .iter()
            .map(|feature| (*feature).to_string()),
    );
    let pair_relevant: Vec<String> = pair_features
        .iter()
        .filter(|feature| *feature != "default")
        .cloned()
        .collect();
    let pair_expression = feature_expr("any(not(feature = \"a\"), not(feature = \"b\"), all(feature = \"c\", feature = \"d\"))");
    let probe_worlds = feature_solver::risk_probe_worlds(
        &pair_features,
        &["default".to_string()],
        &pair_relevant,
        std::slice::from_ref(&pair_expression),
        feature_solver::MAX_FEATURE_WORLDS,
    );
    assert!(
        probe_worlds.iter().any(|world| {
            let enabled: HashSet<String> = world.iter().cloned().collect();
            feature_solver::evaluate_feature_expr(&pair_expression, &enabled) == Some(false)
        }),
        "{probe_worlds:?}"
    );
    assert!(probe_worlds.len() <= feature_solver::MAX_FEATURE_WORLDS, "{}", probe_worlds.len());
}

#[test]
fn narrow_probe_plan_contains_partial_default_world() {
    let features = vec!["default".to_string(), "x".to_string(), "y".to_string()];
    let defaults = vec!["default".to_string(), "x".to_string(), "y".to_string()];
    let sources = vec![(
        "crates/consumer/src/lib.rs".to_string(),
        "#[cfg(not(all(feature = \"x\", not(feature = \"y\"))))]\n#[macro_export]\n\
         macro_rules! include { ($($t:tt)*) => {}; }\ninclude!(\"../../../outside.rs\");\n"
            .to_string(),
    )];
    let plan = plan_for_sources_with_defaults(&features, &defaults, &sources);
    assert!(plan.narrow_probe);
    let worlds = plan.narrow_feature_worlds(&[]);
    assert!(worlds.iter().any(|world| world == &vec!["x".to_string()]), "{worlds:?}");
}

#[test]
fn direct_debug_assertions_and_shadow_macros_probe_both_debug_variants() {
    let shadow_sources = vec![(
        "crates/consumer/src/lib.rs".to_string(),
        "#[cfg(debug_assertions)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n\
         include!(\"../../../outside.rs\");\n"
            .to_string(),
    )];
    let plan = plan_for_sources(&[], &shadow_sources);
    assert!(plan.narrow_probe);
    assert_eq!(plan.debug_variants, vec![true, false]);

    let path_sources = vec![(
        "crates/consumer/src/lib.rs".to_string(),
        "#[cfg(debug_assertions)]\n#[path = \"../../../outside.rs\"]\nmod pwn;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &path_sources);
    assert_eq!(plan.debug_variants, vec![true, false]);

    let benign = vec![("crates/consumer/src/lib.rs".to_string(), "pub fn ok() {}\n".to_string())];
    assert_eq!(plan_for_sources(&[], &benign).debug_variants, vec![true]);
}

#[test]
fn excluded_audit_intersects_debug_assertions_shadow_exports() {
    let root = temp_root("debug-excluded");
    write_files(
        &root,
        &[
            (
                "crates/consumer/tests/t.rs",
                "#[cfg(debug_assertions)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n\
                 include!(\"../../../outside.rs\");\n",
            ),
            ("outside.rs", "pub fn outside() {}\n"),
        ],
    );
    let mut guard = audit_for(&root);
    let mut package = package(
        "crates/consumer",
        "fixture-consumer",
        "crates/consumer/src/lib.rs",
        Vec::new(),
        Vec::new(),
    );
    package.targets.push(TargetInfo {
        src_rel: "crates/consumer/tests/t.rs".to_string(),
        crate_type: "test".to_string(),
        test_target: true,
        example_target: false,
        name: "t".to_string(),
        kinds: Vec::new(),
        required_features: Vec::new(),
    });
    audit_excluded_sources(
        &mut guard,
        &["crates/consumer/tests/t.rs".to_string()],
        &["crates/consumer/tests/t.rs".to_string()],
        &[],
        &[],
        &[package],
        &ProcMacroRisks::default(),
    )
    .expect("audit excluded sources");
    assert!(
        guard
            .issues
            .iter()
            .any(|issue| issue.contains("crates/consumer/tests/t.rs") && issue.contains("outside")),
        "{:?}",
        guard.issues
    );
    fs::remove_dir_all(&root).expect("remove temp root");
}

#[test]
fn inline_module_qualified_include_reexports_resolve() {
    let variants: [(&str, &str); 4] = [
        ("qualified", "mod inline { mod sub; sub::include!(\"../../../outside.txt\"); }\n"),
        (
            "inline-use",
            "mod inline { mod sub; use self::sub::include; include!(\"../../../outside.txt\"); }\n",
        ),
        (
            "crate-qualified",
            "mod inline { mod sub; crate::inline::sub::include!(\"../../../outside.txt\"); }\n",
        ),
        (
            "super-qualified",
            "mod inline { mod sub; mod peer { super::sub::include!(\"../../../outside.txt\"); } }\n",
        ),
    ];
    for (label, source) in variants {
        let targets = collect_targets(&[
            ("crates/consumer/tests/t.rs", source),
            ("crates/consumer/tests/inline/sub.rs", "pub use std::include;\n"),
        ]);
        assert!(
            targets.code.contains_key("outside.txt"),
            "{label}: {:?}",
            targets.code.keys().collect::<Vec<_>>()
        );
    }

    let files = vec![
        (
            "crates/consumer/tests/t.rs".to_string(),
            "mod inline { mod sub; sub::include!(\"x\"); }\n".to_string(),
        ),
        ("crates/consumer/tests/inline/sub.rs".to_string(), "pub use std::include;\n".to_string()),
    ];
    let analysis = module_alias_analysis(&files, None, None, None);
    assert_eq!(
        analysis
            .inherited
            .get("crates/consumer/tests/t.rs")
            .and_then(|env| env.get("crate::inline::sub::include")),
        Some(&"include".to_string()),
        "{:?}",
        analysis.inherited
    );
}

#[test]
fn extern_crate_other_as_std_blocks_trusted_std_include() {
    let blocked = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "extern crate fixture_helper as std;\nstd::include!(\"../../../outside.txt\");\n",
    )]);
    assert!(
        !blocked.code.contains_key("outside.txt"),
        "shadowed std root must not be trusted: {:?}",
        blocked.code.keys().collect::<Vec<_>>()
    );
    let blocked_core = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "extern crate fixture_helper as core;\ncore::include!(\"../../../outside.txt\");\n",
    )]);
    assert!(
        !blocked_core.code.contains_key("outside.txt"),
        "shadowed core root must not be trusted: {:?}",
        blocked_core.code.keys().collect::<Vec<_>>()
    );
    let legitimate = collect_targets(&[(
        "crates/consumer/tests/t.rs",
        "extern crate std as s;\nuse s::include as inc;\ninc!(\"../../../outside.txt\");\n",
    )]);
    assert!(
        legitimate.code.contains_key("outside.txt"),
        "legitimate std alias must still resolve: {:?}",
        legitimate.code.keys().collect::<Vec<_>>()
    );
}

#[test]
fn example_target_metadata_uses_normal_polarity() {
    let files = [(
        "crates/consumer/tests/ex.rs",
        "#[cfg(not(test))]\nconst DATA: &str = include_str!(\"../../../outside.txt\");\nfn main() { println!(\"{}\", DATA); }\n",
    )];
    let mut metadata = TargetMetadata::new();
    metadata.insert(
        "crates/consumer/tests/ex.rs".to_string(),
        TargetPolarity {
            example_target: true,
            test_target: false,
        },
    );
    let targets = collect_targets_with_metadata(&files, &metadata);
    let owners = targets.data.get("outside.txt").expect("example include recorded");
    assert!(owners.allows("crates/consumer", false), "example target compiles without cfg(test)");

    let mut test_metadata = TargetMetadata::new();
    test_metadata.insert(
        "crates/consumer/tests/ex.rs".to_string(),
        TargetPolarity {
            example_target: false,
            test_target: true,
        },
    );
    let test_targets = collect_targets_with_metadata(&files, &test_metadata);
    assert!(
        !test_targets.data.contains_key("outside.txt"),
        "test polarity kills not(test): {:?}",
        test_targets.data.keys().collect::<Vec<_>>()
    );
}

#[test]
fn unreachable_mounted_target_does_not_shift_module_base() {
    let root = temp_root("mounted");
    let files = write_files(
        &root,
        &[
            ("crates/consumer/tests/t.rs", "mod helper;\nfn it() { helper::f(); }\n"),
            (
                "crates/consumer/tests/helper.rs",
                "pub fn f() {}\nmod inline { #[path = \"../../../outside.rs\"] mod pwn; }\n",
            ),
            ("crates/consumer/tests/zombie.rs", "#[path = \"helper.rs\"] mod h;\n"),
            ("crates/consumer/tests/helper/inline/.keep", ""),
            ("crates/consumer/outside.rs", "pub fn inside() {}\n"),
            ("crates/outside.rs", "pub fn decoy() {}\n"),
        ],
    );
    let root_canon = fs::canonicalize(&root).expect("canonical root");
    let include_bases = compute_include_bases(&root, &root_canon, &files).expect("compute include bases");
    let mounted = compute_mounted_files(&files, &include_bases, |relative| relative == "crates/consumer/tests/t.rs");
    assert!(
        !mounted.contains("crates/consumer/tests/helper.rs"),
        "unreachable zombie path target must not mount helper: {mounted:?}"
    );

    let mut guard = audit_for(&root);
    let mut package = package(
        "crates/consumer",
        "fixture-consumer",
        "crates/consumer/src/lib.rs",
        Vec::new(),
        Vec::new(),
    );
    package.targets.push(TargetInfo {
        src_rel: "crates/consumer/tests/t.rs".to_string(),
        crate_type: "test".to_string(),
        test_target: true,
        example_target: false,
        name: "t".to_string(),
        kinds: Vec::new(),
        required_features: Vec::new(),
    });
    let tracked: Vec<String> = files.iter().map(|(relative, _)| relative.clone()).collect();
    audit_excluded_sources(&mut guard, &tracked, &tracked, &[], &[], &[package], &ProcMacroRisks::default())
        .expect("audit excluded sources");
    assert!(guard.issues.is_empty(), "{:?}", guard.issues);

    let control = temp_root("mounted-control");
    let control_files = write_files(
        &control,
        &[
            ("crates/consumer/tests/zombie.rs", "#[path = \"helper.rs\"] mod h;\n"),
            ("crates/consumer/tests/helper.rs", "pub fn f() {}\n"),
        ],
    );
    let control_canon = fs::canonicalize(&control).expect("canonical control root");
    let control_bases = compute_include_bases(&control, &control_canon, &control_files).expect("compute control bases");
    let controlled =
        compute_mounted_files(&control_files, &control_bases, |relative| relative == "crates/consumer/tests/zombie.rs");
    assert!(controlled.contains("crates/consumer/tests/helper.rs"), "{controlled:?}");
    fs::remove_dir_all(&root).expect("remove temp root");
    fs::remove_dir_all(&control).expect("remove control root");
}

#[test]
fn dead_cfg_path_attributes_are_ignored() {
    let source_rel = "crates/consumer/tests/t.rs";
    assert!(
        collect_path_attribute_targets("#[cfg(any())]\n#[path = \"../../../outside.rs\"]\nmod m;\n", source_rel)
            .expect("collect dead cfg path")
            .is_empty()
    );
    let dead_attr = collect_path_attribute_targets("#[cfg_attr(any(), path = \"../../../outside.rs\")]\nmod m;\n", source_rel)
        .expect("collect dead cfg_attr path");
    assert!(dead_attr.iter().all(|target| !target.contains("outside")), "{dead_attr:?}");
    assert!(
        collect_path_attribute_targets("mod m { #![cfg(any())] #[path = \"../../../outside.rs\"] mod p; }\n", source_rel)
            .expect("collect dead inner cfg path")
            .is_empty()
    );
    let active = collect_path_attribute_targets("#[cfg_attr(all(), path = \"../../../outside.rs\")]\nmod m;\n", source_rel)
        .expect("collect active cfg_attr path");
    assert_eq!(active, vec!["outside.rs".to_string()], "{active:?}");
    let conservative =
        collect_path_attribute_targets("#[cfg(feature = \"x\")]\n#[path = \"../../../outside.rs\"]\nmod m;\n", source_rel)
            .expect("collect configurable cfg path");
    assert_eq!(conservative, vec!["outside.rs".to_string()], "{conservative:?}");
    let conservative_attr =
        collect_path_attribute_targets("#[cfg_attr(feature = \"x\", path = \"../../../outside.rs\")]\nmod m;\n", source_rel)
            .expect("collect configurable cfg_attr path");
    assert_eq!(conservative_attr, vec!["outside.rs".to_string()], "{conservative_attr:?}");

    let bases: std::collections::BTreeSet<String> = ["crates/consumer/tests".to_string()].into_iter().collect();
    let targets = collect_path_attribute_targets_with_context(
        "#[cfg(any())]\n#[path = \"../../../outside.rs\"]\nmod m;\n",
        source_rel,
        &bases,
        "crates/consumer/tests",
    )
    .expect("collect with context");
    assert!(targets.is_empty(), "{targets:?}");
}

#[test]
fn dead_cfg_include_gate_is_not_scanned_in_probe_polarity() {
    let source = "#[cfg(any())]\ninclude!(\"../../../outside.txt\");\n";
    let mut edges = Vec::new();
    let includes = collect_file_includes_scan(
        source,
        "crates/consumer/tests/t.rs",
        None,
        false,
        GateMode::ProbePolarityDebug {
            test_build: true,
            debug_assertions: true,
        },
        None,
        None,
        None,
        HashMap::new(),
        HashMap::new(),
        None,
        &mut edges,
    )
    .expect("scan dead include");
    assert!(includes.code.is_empty(), "{:?}", includes.code);
}
