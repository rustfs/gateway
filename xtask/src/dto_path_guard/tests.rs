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

//! Unit tests for the compiler-observed DTO path guard helpers.
//!
//! Responsible for: dep-info parsing, path classification, and macro-shadow injection fixtures.
//! NOT responsible for: end-to-end rustc probes, package checks, or git enumeration.
//! Upstream: `dto_path_guard.rs`, `paths.rs`, and `probe.rs`. Downstream: `cargo test -p xtask`.

use std::path::Path;

use super::cfg::plan_for_sources;
use super::paths::{dependency_allowed, is_excluded_crate_subpath, normalize_components, normalize_dependency_path};
use super::probe::{inject_include_shadows, parse_dep_info};

fn overlay<'a>(plan: &'a super::cfg::CrateProbePlan, test_cfg: bool, path: &str) -> Option<&'a str> {
    plan.overrides_for(test_cfg)
        .first()
        .and_then(|overrides| overrides.get(path))
        .map(String::as_str)
}

fn no_overrides(plan: &super::cfg::CrateProbePlan, test_cfg: bool) -> bool {
    plan.overrides_for(test_cfg).iter().all(|overrides| overrides.is_empty())
}

#[test]
fn parses_dep_info_escapes_and_tail_rules() {
    let deps = parse_dep_info(
        "/tmp/out/probe.d: crates/types/src/lib.rs crates/types/src/nested\\ space/probe.rs crates/types/src/next.rs\n\n/tmp/out/probe.rmeta: crates/types/src/lib.rs crates/types/src/nested\\ space/probe.rs crates/types/src/next.rs\n\ncrates/types/src/lib.rs:\ncrates/types/src/nested\\ space/probe.rs:\ncrates/types/src/next.rs:\n",
    )
    .expect("dep-info parses");
    assert_eq!(
        deps,
        vec![
            "crates/types/src/lib.rs",
            "crates/types/src/nested space/probe.rs",
            "crates/types/src/next.rs",
        ]
    );
}

#[test]
fn parses_windows_path_separators_in_dep_info() {
    let parsed = super::probe::parse_dep_info(
        "probe.d: C:\\work\\src\\lib.rs C:\\work\\with\\ space.rs\n\nC:\\work\\src\\lib.rs:\nC:\\work\\with\\ space.rs:\n",
    )
    .unwrap();
    assert_eq!(parsed, vec!["C:\\work\\src\\lib.rs".to_string(), "C:\\work\\with space.rs".to_string()]);
}

#[test]
fn normalizes_relative_and_absolute_dep_paths() {
    let root = Path::new("/repo");
    let mirror = Path::new("/tmp/mirror");
    assert_eq!(
        normalize_components(Path::new("crates/types/src/../generated/flat.rs")).as_deref(),
        Some("crates/types/generated/flat.rs")
    );
    assert!(normalize_components(Path::new("../../outside.rs")).is_none());
    assert_eq!(
        normalize_dependency_path("crates/types/src/../generated/flat.rs", mirror, root).as_deref(),
        Ok("crates/types/generated/flat.rs")
    );
    assert_eq!(
        normalize_dependency_path("/tmp/mirror/crates/types/src/lib.rs", mirror, root).as_deref(),
        Ok("crates/types/src/lib.rs")
    );
    assert!(normalize_dependency_path("/tmp/outside.rs", mirror, root).is_err());
}

#[test]
fn classifies_crate_mount_and_generated_dependencies() {
    assert!(dependency_allowed(
        "crates/types",
        "crates/types/src/generated_tests.rs",
        "crates/types/src/generated_tests.rs",
        false
    ));
    assert!(is_excluded_crate_subpath("crates/types/tests/evil.rs", "crates/types"));
    assert!(!dependency_allowed(
        "crates/types",
        "crates/types/tests/evil.rs",
        "crates/types/tests/evil.rs",
        false
    ));
    assert!(!dependency_allowed(
        "crates/types",
        "crates/types/src/../tests/evil.rs",
        "crates/types/tests/evil.rs",
        false
    ));
    assert!(dependency_allowed(
        "crates/types",
        "crates/types/tests/evil.rs",
        "crates/types/tests/evil.rs",
        true
    ));
    assert!(!dependency_allowed("crates/types", "crates/types/src/pwn", "outside.rs", false));
    assert!(dependency_allowed(
        "crates/types",
        "crates/types/generated/flat.rs",
        "generated/dto/flat.rs",
        false
    ));
    assert!(!dependency_allowed(
        "crates/core",
        "crates/core/generated/dto/flat.rs",
        "generated/dto/flat.rs",
        false
    ));
    assert!(dependency_allowed(
        "crates/core",
        "crates/core/generated/contracts.rs",
        "generated/contracts.rs",
        false
    ));
    assert!(!dependency_allowed(
        "crates/types",
        "generated/upload_id_contracts.rs",
        "generated/upload_id_contracts.rs",
        false
    ));
    assert!(!dependency_allowed(
        "crates/types",
        "generated/dto/flat.rs",
        "generated/dto/flat.rs",
        false
    ));
}

#[test]
fn injects_include_shadows_after_inner_docs_and_attributes() {
    let source = "#![allow(dead_code)]\n//! Module docs.\nfn f() {}\n";
    let injected = inject_include_shadows(source, "crates/types/src/lib.rs", false).expect("fixture parses");
    let macros = injected.find("macro_rules! include_str").expect("shadow macro present");
    let docs = injected.find("//! Module docs.").expect("module docs present");
    assert!(macros > docs, "shadow macros must follow inner doc comments:\n{injected}");
    assert!(injected.contains("macro_rules! include_bytes"));
    syn::parse_file(&injected).expect("injected source remains valid Rust");
}

#[test]
fn widens_all_non_test_cfg_branches_in_test_and_normal_overlays() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg(feature = \"extra\")] mod on;\n#[cfg(not(feature = \"extra\"))] mod off;\n#[cfg(test)] mod tests;\n#[cfg(not(test))] mod normal;\n#[cfg(debug_assertions)] mod dbg;\n#[cfg(any())] mod dead;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.needs_normal);
    let test = overlay(&plan, true, "crates/types/src/lib.rs").expect("test overlay is transformed");
    assert!(!test.contains("feature"), "{test}");
    assert!(!test.contains("debug_assertions"), "{test}");
    assert!(!test.contains("cfg(any())"), "{test}");
    assert!(!test.contains("#[cfg(test)]"), "{test}");
    assert!(test.contains("#[cfg(not(test))]"), "{test}");
    assert_eq!(test.matches("#[cfg(all())]").count(), 5, "{test}");
    let normal = overlay(&plan, false, "crates/types/src/lib.rs").expect("normal overlay is transformed");
    assert!(!normal.contains("not(test)"), "{normal}");
    assert!(normal.contains("#[cfg(test)]"), "{normal}");
    assert_eq!(normal.matches("#[cfg(all())]").count(), 5, "{normal}");
}

#[test]
fn leaves_test_only_branch_out_of_normal_overlay() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg(all(test, not(unix)))] mod test_only;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(!plan.needs_normal);
    let test = overlay(&plan, true, "crates/types/src/lib.rs").expect("test-only predicate widens the test probe");
    assert!(test.contains("#[cfg(all())]"), "{test}");
    assert!(no_overrides(&plan, false));
}

#[test]
fn cfg_attr_predicate_becomes_unconditional_attribute() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg_attr(unix, path = \"../../outside.rs\")] mod pwn;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    for test_cfg in [true, false] {
        let transformed = overlay(&plan, test_cfg, "crates/types/src/lib.rs").expect("cfg_attr widens both probes");
        assert!(transformed.contains("#[cfg_attr(all(), path = \"../../outside.rs\")]"), "{transformed}");
    }
}

#[test]
fn expands_nested_cfg_attr_attributes_recursively() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg_attr(unix, cfg_attr(windows, path = \"../../outside.rs\"))] mod pwn;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    let transformed = overlay(&plan, true, "crates/types/src/lib.rs").expect("nested cfg_attr is expanded");
    assert!(transformed.contains("#[cfg_attr(all(), path = \"../../outside.rs\")]"), "{transformed}");
    assert!(!transformed.contains("windows"), "{transformed}");
    let gated = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg_attr(unix, cfg_attr(test, path = \"../tests/support.rs\"))] mod support;\n".to_string(),
    )];
    let gated_plan = plan_for_sources(&[], &gated);
    assert!(no_overrides(&gated_plan, false));
    let gated_test = overlay(&gated_plan, true, "crates/types/src/lib.rs").expect("test overlay exists");
    assert!(
        gated_test.contains("#[cfg_attr(all(), cfg_attr(test, path = \"../tests/support.rs\"))]"),
        "{gated_test}"
    );
}

#[test]
fn preserves_attribute_shape_inside_macro_tokens_and_inner_attributes() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#![cfg(feature = \"extra\")]\nmacro_rules! make { () => { #[cfg(windows)] mod evil; }; }\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    let transformed = overlay(&plan, true, "crates/types/src/lib.rs").expect("macro tokens are transformed");
    assert!(transformed.contains("#![cfg(all())]"), "{transformed}");
    assert!(transformed.contains("#[cfg(all())] mod evil;"), "{transformed}");
    assert!(!transformed.contains("feature"), "{transformed}");
    assert!(!transformed.contains("windows"), "{transformed}");
}

#[test]
fn ignores_lint_only_cfg_attr() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#![cfg_attr(not(test), deny(clippy::print_stdout))]\nfn f() {}\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(!plan.needs_normal);
    assert!(no_overrides(&plan, true));
    assert!(no_overrides(&plan, false));
}

#[test]
fn splits_conflicting_cfg_attr_path_alternatives_into_variants() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg_attr(unix, path = \"unix.rs\")]\n#[cfg_attr(windows, path = \"../../outside.rs\")]\nmod platform;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    let variants = plan.overrides_for(true);
    assert_eq!(variants.len(), 2, "{variants:?}");
    let first = variants[0].get("crates/types/src/lib.rs").expect("first variant");
    assert!(first.contains("unix.rs"), "{first}");
    assert!(!first.contains("outside.rs"), "{first}");
    let second = variants[1].get("crates/types/src/lib.rs").expect("second variant");
    assert!(second.contains("outside.rs"), "{second}");
    assert!(!second.contains("unix.rs"), "{second}");
}

#[test]
fn widens_cfg_metavariables_and_bare_cfg_attr_metas() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! apply { ($a:meta) => { #[$a] mod pwn; }; }\napply!(cfg(any()));\napply!(cfg(not(unix)));\napply!(cfg_attr(windows, path = \"../../outside.rs\"));\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    let transformed = overlay(&plan, true, "crates/types/src/lib.rs").expect("meta cfg is widened");
    assert!(!transformed.contains("any()"), "{transformed}");
    assert!(!transformed.contains("not(unix)"), "{transformed}");
    assert!(!transformed.contains("windows"), "{transformed}");
    assert!(transformed.contains("apply!(cfg(all()))"), "{transformed}");
    assert!(
        transformed.contains("apply!(cfg_attr(all(), path = \"../../outside.rs\"))"),
        "{transformed}"
    );
}

#[test]
fn macro_risk_features_cover_mixed_negated_combinations() {
    let features: Vec<String> = ["a", "b", "c", "d", "e", "f"].into_iter().map(str::to_string).collect();
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! apply { ($a:meta) => { #[$a] mod pwn; }; }\n".to_string()
            + "apply!(cfg(all(not(feature = \"a\"), not(feature = \"b\"), feature = \"c\")));\n"
            + "apply!(cfg(feature = \"d\"));\napply!(cfg(feature = \"e\"));\napply!(cfg(feature = \"f\"));\n",
    )];
    let plan = plan_for_sources(&features, &sources);
    assert!(
        plan.feature_sets
            .iter()
            .any(|set| !set.contains(&"a".to_string()) && !set.contains(&"b".to_string()) && set.contains(&"c".to_string())),
        "{:?}",
        plan.feature_sets
    );
    let wide_features: Vec<String> = (0..10).map(|index| format!("f{index}")).collect();
    let wide: std::collections::HashSet<String> = wide_features.iter().cloned().collect();
    let sets = super::cfg_risk::risk_feature_sets_with_defaults(&wide_features, &[], &wide, &[]);
    assert!(
        sets.iter()
            .any(|set| !set.contains(&"f0".to_string()) && !set.contains(&"f1".to_string()) && set.contains(&"f2".to_string())),
        "{sets:?}"
    );
    assert!(sets.iter().any(|set| set.len() == wide_features.len()), "{sets:?}");

    let mut wide_sources = String::new();
    for index in 0..10 {
        wide_sources.push_str(&format!("apply!(cfg(feature = \"f{index}\"));\n"));
    }
    wide_sources
        .push_str("apply!(cfg(all(not(feature = \"f0\"), not(feature = \"f1\"), not(feature = \"f2\"), feature = \"f3\")));\n");
    let plan = plan_for_sources(
        &wide_features,
        &[(
            "crates/types/src/lib.rs".to_string(),
            format!("macro_rules! apply {{ ($a:meta) => {{ #[$a] mod pwn; }}; }}\n{wide_sources}"),
        )],
    );
    assert!(
        plan.feature_sets.iter().any(|set| !set.contains(&"f0".to_string())
            && !set.contains(&"f1".to_string())
            && !set.contains(&"f2".to_string())
            && set.contains(&"f3".to_string())),
        "{:?}",
        plan.feature_sets
    );
    assert!(
        plan.feature_sets.iter().any(|set| set.len() == wide_features.len()),
        "{:?}",
        plan.feature_sets
    );
    assert_eq!(plan.debug_variants, vec![true]);
    assert!(plan.feature_sets.len() < 1024, "{:?}", plan.feature_sets);
    let debug_plan = plan_for_sources(
        &[],
        &[(
            "crates/types/src/lib.rs".to_string(),
            "macro_rules! apply { ($a:meta) => { #[$a] mod pwn; }; }\napply!(cfg(not(debug_assertions)));\n".to_string(),
        )],
    );
    assert_eq!(debug_plan.debug_variants, vec![true, false]);
}

#[test]
fn tracks_metavariable_attribute_macros_across_source_files() {
    let sources = vec![
        (
            "crates/types/src/macros.rs".to_string(),
            "macro_rules! make { ($m:ident, $p:meta) => { #[$m($p)] #[path = \"../../../outside.rs\"] mod pwn; }; }\n"
                .to_string()
                + "pub(crate) use make;\n",
        ),
        (
            "crates/types/src/lib.rs".to_string(),
            "mod macros;\nmake!(cfg, windows);\nmake!(cfg, not(unix));\n".to_string(),
        ),
    ];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.extra_cfg_sets.iter().any(|set| set.contains(&"windows".to_string())),
        "{:?}",
        plan.extra_cfg_sets
    );
    let normal = plan.overrides_for(false)[0]
        .get("crates/types/src/lib.rs")
        .cloned()
        .unwrap_or_default();
    assert!(normal.contains("make!(cfg, all())"), "{normal}");
}

#[test]
fn rewrites_nested_metavariable_attributes_inside_cfg_attr() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! any_attr { ($m:ident) => { #[cfg_attr(all(), $m(any()))] #[path = \"../../../outside.rs\"] mod pwn; }; }\n"
            .to_string()
            + "any_attr!(cfg);\n",
    )];
    let plan = plan_for_sources(&[], &sources);
    let normal = plan.overrides_for(false)[0]
        .get("crates/types/src/lib.rs")
        .cloned()
        .unwrap_or_default();
    assert!(normal.contains("cfg_attr(all(), cfg(all()))"), "{normal}");

    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! pred_attr { ($m:ident, $p:meta) => { #[cfg_attr(all(), $m($p))] #[path = \"../../../outside.rs\"] mod pwn; }; }\n"
            .to_string()
            + "pred_attr!(cfg, not(unix));\n",
    )];
    let plan = plan_for_sources(&[], &sources);
    let normal = plan.overrides_for(false)[0]
        .get("crates/types/src/lib.rs")
        .cloned()
        .unwrap_or_default();
    assert!(normal.contains("pred_attr!(cfg, all())"), "{normal}");
}

#[test]
fn probes_cfg_atoms_in_metavariable_headed_attributes() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! make { ($m:ident) => { #[$m(windows)] #[path = \"../../../outside.rs\"] mod pwn; }; }\n".to_string()
            + "make!(cfg);\n",
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.extra_cfg_sets.iter().any(|set| set.contains(&"windows".to_string())),
        "{:?}",
        plan.extra_cfg_sets
    );
}

#[test]
fn ignores_bare_cfg_identifiers_outside_macro_meta_context() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "pub fn cfg(x: i32) -> i32 { x }\n".to_string()
            + "macro_rules! m { (cfg($a:meta)) => { pub fn x() {} }; }\nm!(cfg(test));\n",
    )];
    let plan = plan_for_sources(&[], &sources);
    let test = overlay(&plan, true, "crates/types/src/lib.rs").unwrap_or("");
    let normal = overlay(&plan, false, "crates/types/src/lib.rs");
    assert!(test.contains("pub fn cfg(x: i32)"), "{test}");
    assert!(normal.is_none_or(|normal| normal.contains("pub fn cfg(x: i32)")), "{normal:?}");
}

#[test]
fn widens_any_test_polarity_in_normal_overlay() {
    let sources = vec![
        (
            "crates/types/src/lib.rs".to_string(),
            "#[cfg(any(test, not(debug_assertions)))]\n#[path = \"../tests/clean.rs\"]\nmod sneaky;\n".to_string(),
        ),
        (
            "crates/types/tests/clean.rs".to_string(),
            "#[cfg(not(test))]\n#[path = \"../../../outside.rs\"] mod pwn;\n".to_string(),
        ),
    ];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.needs_normal);
    let normal = overlay(&plan, false, "crates/types/src/lib.rs").expect("normal overlay rewrites outer cfg");
    assert!(normal.contains("#[cfg(all())]"), "{normal}");
    let normal_clean = overlay(&plan, false, "crates/types/tests/clean.rs").expect("normal overlay rewrites inner cfg");
    assert!(normal_clean.contains("#[cfg(all())]"), "{normal_clean}");
}

#[test]
fn recognizes_raw_cfg_and_cfg_attr_attributes() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[r#cfg(windows)]\n#[path = \"../../outside.rs\"] mod pwn;\n#[r#cfg_attr(windows, path = \"../../outside.rs\")] mod pwn2;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    let normal = overlay(&plan, false, "crates/types/src/lib.rs").expect("raw cfg attributes widen");
    assert!(normal.contains("#[cfg(all())]"), "{normal}");
    assert!(normal.contains("#[cfg_attr(all(), path = \"../../outside.rs\")]"), "{normal}");
}

#[test]
fn separates_duplicate_cfg_gated_macro_definitions() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg(feature = \"a\")]\nmacro_rules! pm { () => { #[path = \"../../outside.rs\"] mod pwn; }; }\n".to_string()
            + "#[cfg(not(feature = \"a\"))]\nmacro_rules! pm { () => {}; }\npm!();\n",
    )];
    let plan = plan_for_sources(&[], &sources);
    let variants = plan.overrides_for(false);
    assert_eq!(variants.len(), 2, "{variants:?}");
    assert!(
        variants.iter().any(|map| map
            .get("crates/types/src/lib.rs")
            .is_some_and(|text| text.contains("#[cfg(any())]"))),
        "{variants:?}"
    );
}

#[test]
fn combines_independent_path_conflict_groups() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg_attr(all(), path = \"dir1\")]\n#[cfg_attr(all(), path = \"dir2\")]\nmod outer {\n".to_string()
            + "    #[cfg_attr(all(), path = \"a.rs\")]\n    #[cfg_attr(all(), path = \"b.rs\")]\n    mod inner;\n}\n",
    )];
    let plan = plan_for_sources(&[], &sources);
    let variants = plan.overrides_for(false);
    assert_eq!(variants.len(), 4, "{variants:?}");
    assert!(
        variants
            .iter()
            .any(|map| map.get("crates/types/src/lib.rs").is_some_and(|text| {
                text.contains("dir2") && text.contains("b.rs") && !text.contains("dir1") && !text.contains("a.rs")
            })),
        "{variants:?}"
    );
}

#[test]
fn groups_macro_split_duplicate_path_attributes() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! wrap { ($($t:tt)*) => { #[cfg_attr(unix, path = \"safe.rs\")] $($t)* }; }\n".to_string()
            + "wrap!(#[cfg_attr(windows, path = \"../../../outside.rs\")] mod platform;);\n",
    )];
    let plan = plan_for_sources(&[], &sources);
    let variants = plan.overrides_for(false);
    assert!(variants.len() >= 2, "{variants:?}");
    assert!(
        variants.iter().any(|map| map
            .get("crates/types/src/lib.rs")
            .is_some_and(|text| { text.contains("outside.rs") && !text.contains("safe.rs") })),
        "{variants:?}"
    );
}

#[test]
fn rejects_uninvoked_macro_definition_with_path_attribute() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! unused { () => { #[path = \"../../outside.rs\"] mod pwn; }; }\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.errors
            .iter()
            .any(|error| error.contains("macro_rules! unused is never invoked")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn skips_dead_test_only_branch_in_normal_overlay() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg(all(test, any()))]\n#[path = \"../tests/clean.rs\"]\nmod clean;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(no_overrides(&plan, false), "{:?}", plan.overrides_for(false));
    let test = overlay(&plan, true, "crates/types/src/lib.rs").expect("test branch is widened");
    assert!(test.contains("#[cfg(all())]"), "{test}");
}

#[test]
fn skips_nested_dead_test_branch_in_normal_overlay() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "#[cfg(any(test, all(any())))]\n#[path = \"../tests/clean.rs\"]\nmod clean;\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(no_overrides(&plan, false), "{:?}", plan.overrides_for(false));
    let test = overlay(&plan, true, "crates/types/src/lib.rs").expect("test branch is widened");
    assert!(test.contains("#[cfg(all())]"), "{test}");
}

#[test]
fn nested_cfg_attr_payload_gate_triggers_normal_overlay() {
    let sources = vec![
        (
            "crates/types/src/lib.rs".to_string(),
            "#[cfg_attr(all(), cfg(all(not(test), not(debug_assertions))))]\n#[path = \"../tests/clean.rs\"]\nmod sneaky;\n"
                .to_string(),
        ),
        (
            "crates/types/tests/clean.rs".to_string(),
            "#[path = \"../../../outside.rs\"] mod pwn;\n".to_string(),
        ),
    ];
    let plan = plan_for_sources(&[], &sources);
    assert!(plan.needs_normal);
    let normal = overlay(&plan, false, "crates/types/src/lib.rs").expect("normal overlay rewrites the nested gate");
    assert!(normal.contains("#[cfg_attr(all(), cfg(not(test)))]"), "{normal}");
}

#[test]
fn fails_closed_on_macro_path_synthesis() {
    let cases = [
        "use std::include_str as load;\nfn f() { macro_rules! load { () => { #[path = \"../../../outside.rs\"] mod pwn; }; } load!(); }\n",
        "macro_rules! emit { ($h:tt ($pred:ident) $name:ident $($t:tt)*) => { #[$name($pred)] $($t)* }; }\nemit!(# (windows) cfg #[path = \"../../../outside.rs\"] mod pwn;);\n",
        "macro_rules! wrap { ($($t:tt)*) => { #[cfg_attr(unix, path = \"safe.rs\")] $($t)* }; }\nwrap!(#[cfg_attr(windows, path = \"../../../outside.rs\")] mod platform;);\n",
    ];
    for source in cases {
        let sources = vec![("crates/types/src/lib.rs".to_string(), source.to_string())];
        let plan = plan_for_sources(&[], &sources);
        assert!(
            plan.errors
                .iter()
                .any(|error| error.contains("path-producing attribute inside a macro_rules!")),
            "{source}: {:?}",
            plan.errors
        );
    }
}

#[test]
fn fails_closed_on_macro_code_include_synthesis() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! inc { ($f:literal) => { include!($f); }; }\ninc!(\"../../../outside.rs\");\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.errors
            .iter()
            .any(|error| error.contains("include! inside a macro_rules! body")),
        "{:?}",
        plan.errors
    );

    let suffixed = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! noop { ($($t:tt)*) => {}; }\nnoop!(123r\"a\\\"b\" include!(\"../../../outside.rs\"));\n".to_string(),
    )];
    let plan = plan_for_sources(&[], &suffixed);
    assert!(
        plan.errors
            .iter()
            .any(|error| error.contains("include! inside a macro_rules! body or macro invocation")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn fails_closed_on_metavariable_attributes_attached_to_modules() {
    let cases = [
        "macro_rules! mk { ($m:ident) => { #[$m(not(unix))] #[path = \"../../../outside.rs\"] mod pwn; }; }\nmk!(cfg);\n",
        "macro_rules! emit { ($h:tt [$k:ident = $v:literal] mod $n:ident;) => { $h [$k = $v] mod $n; }; }\nemit!(# [path = \"../../../outside.rs\"] mod pwn;);\n",
    ];
    for source in cases {
        let sources = vec![("crates/types/src/lib.rs".to_string(), source.to_string())];
        let plan = plan_for_sources(&[], &sources);
        assert!(
            plan.errors
                .iter()
                .any(|error| error.contains("metavariable-built attribute in a macro_rules! body can attach to a module")),
            "{source}: {:?}",
            plan.errors
        );
    }
}

#[test]
fn fails_closed_on_token_split_attribute_markers_in_macros() {
    let sources = vec![(
        "crates/types/src/lib.rs".to_string(),
        "macro_rules! m {\n    ($h:tt $name:ident ($p:meta) $k:ident $v:literal $($t:tt)*) => {\n        $h [ $name ($p, $k = $v) ] $($t)*\n    };\n}\nm!(# cfg_attr (not(unix)) path \"../../../outside.rs\" mod pwn;);\n"
            .to_string(),
    )];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.errors
            .iter()
            .any(|error| error.contains("token-split attribute marker inside a macro_rules! body or macro invocation")),
        "{:?}",
        plan.errors
    );
}

#[test]
fn fails_closed_on_token_split_invocations_without_other_hints() {
    for source in [
        "emit!(# foo);\n",
        "try!(# foo);\n",
        "if !(# foo) {}\n",
        "noop!(123r\"a\\\"b\" # foo);\n",
    ] {
        let sources = vec![("crates/types/src/lib.rs".to_string(), source.to_string())];
        let plan = plan_for_sources(&[], &sources);
        assert!(
            plan.errors
                .iter()
                .any(|error| error.contains("token-split attribute marker inside a macro_rules! body or macro invocation")),
            "{source}: {:?}",
            plan.errors
        );
    }
}

#[test]
fn fails_closed_on_cross_file_spliced_hash_module_definition() {
    let sources = vec![
        (
            "crates/types/src/macros.rs".to_string(),
            "macro_rules! emit { ($h:tt [$k:ident = $v:literal] mod $n:ident;) => { $h [$k = $v] mod $n; }; }\n".to_string(),
        ),
        (
            "crates/types/src/lib.rs".to_string(),
            "mod macros;\nemit!(# [path = \"../../../outside.rs\"] mod pwn;);\n".to_string(),
        ),
    ];
    let plan = plan_for_sources(&[], &sources);
    assert!(
        plan.errors.iter().any(|error| {
            error.starts_with("crates/types/src/macros.rs:")
                && error.contains("metavariable-built attribute in a macro_rules! body can attach to a module")
        }),
        "{:?}",
        plan.errors
    );
}

#[test]
fn rewrites_negated_invocations_of_attributed_macros_in_skipped_files() {
    let sources = vec![
        (
            "crates/types/src/macros.rs".to_string(),
            "macro_rules! apply { ($a:meta) => { #[$a(unix)] struct S; }; }\n".to_string(),
        ),
        ("crates/types/src/lib.rs".to_string(), "apply!(not(windows));\n".to_string()),
    ];
    let plan = plan_for_sources(&[], &sources);
    let normal = plan.overrides_for(false)[0]
        .get("crates/types/src/lib.rs")
        .cloned()
        .unwrap_or_default();
    assert!(normal.contains("apply!(all())"), "{normal}");
}

#[test]
fn standalone_probe_filter_keeps_bare_cfg_attribute_sources() {
    assert!(super::cfg::source_requires_standalone_probe("# cfg(test)").expect("tokenize source"));
}

mod build_includes;
mod feedback;
mod methods;
mod review;
mod round10;
mod round11;
mod round12;
mod round13;
mod round14;
mod round15;
mod round16;
mod round17;
mod round18;
mod round19_oracle;
mod round19_paths;
mod round19_proc;
mod round2;
mod round20_oracle;
mod round20_paths;
mod round20_proc;
mod round21_innovation;
mod round22_oracle;
mod round22_paths;
mod round22_proc;
mod round23_oracle;
mod round23_probe;
mod round23_proc;
mod round24_nextgen;
mod round3;
mod round4;
mod round5;
mod round6;
mod round7;
mod round8;
mod round9;
mod support;
