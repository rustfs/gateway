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

//! Regression tests for the fourteenth adversarial review round.
//!
//! Responsible for: token-API alias/dynamic constructors, direct/UFCS/write!/range string builders,
//! sink-based benign diagnostics, split quote interpolation, helper-crate proc-macro dependencies,
//! semantic inline-module reexport bases, parent-vs-stem path bases, path escape fail-closed
//! normalization, and optional-feature cfg_attr path shadow alternatives. NOT responsible for:
//! end-to-end or Cargo-oracle fixtures (covered by
//! `scripts/test_dto_packaged_guard_round16_cases.py` and
//! `scripts/test_dto_packaged_guard_differential.py`). Upstream: `proc_macro_tokens.rs`,
//! `proc_macro_strings.rs`, `proc_macro_scan.rs`, `proc_macro_reexport.rs`, `path_targets.rs`, and
//! `excluded_audit.rs`. Downstream: `cargo test -p xtask`.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::Audit;
use super::super::excluded_audit::audit_excluded_sources;
use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::path_targets::collect_path_attribute_targets_with_context;
use super::super::proc_macro_risk::{ProcMacroRisks, collect_proc_macro_risks, proc_macro_synthesis_error_with_context};
use super::super::rust_source::tokenize;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round16-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round16 temp root");
    root
}

fn package(crate_rel: &str, name: &str, src_rel: &str, crate_type: &str, dependencies: Vec<&str>) -> PackageInfo {
    let dependency_roots = dependencies
        .into_iter()
        .map(|dependency| (dependency.replace('-', "_"), dependency.to_string()))
        .collect();
    PackageInfo {
        crate_rel: crate_rel.to_string(),
        name: name.to_string(),
        version: "0.1.0".to_string(),
        edition: "2021".to_string(),
        features: Vec::new(),
        default_features: Vec::new(),
        targets: vec![TargetInfo {
            src_rel: src_rel.to_string(),
            crate_type: crate_type.to_string(),
            test_target: false,
            example_target: false,
            name: name.replace('-', "_"),
            kinds: Vec::new(),
            required_features: Vec::new(),
        }],
        dependency_roots,
    }
}

fn write_workspace(root: &Path, proc_source: &str, helper_source: &str, extra: &[(&str, &str)]) -> Vec<String> {
    for relative in ["crates/proc/src/lib.rs", "crates/helper/src/lib.rs"] {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("workspace parent")).expect("create workspace parent");
    }
    fs::write(root.join("crates/proc/src/lib.rs"), proc_source).expect("write proc source");
    fs::write(root.join("crates/helper/src/lib.rs"), helper_source).expect("write helper source");
    let mut sources = vec!["crates/proc/src/lib.rs".to_string(), "crates/helper/src/lib.rs".to_string()];
    for (relative, source) in extra {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("extra parent")).expect("create extra parent");
        fs::write(path, source).expect("write extra source");
        sources.push((*relative).to_string());
    }
    sources
}

fn invokes_proc(root: &Path, packages: &[PackageInfo], sources: &[String], proc_source: &str, invocation: &str) -> bool {
    fs::write(root.join("crates/proc/src/lib.rs"), proc_source).expect("write proc source");
    let risks = collect_proc_macro_risks(root, packages, sources).expect("collect proc risks");
    let roots = vec![
        ("fixture_proc".to_string(), "fixture-proc".to_string()),
        ("fixture_helper".to_string(), "fixture-helper".to_string()),
    ];
    let tokens = tokenize(invocation).expect("tokenize invocation");
    proc_macro_synthesis_error_with_context(&tokens, &risks, &roots, Some(false), Some("fixture-consumer")).is_some()
}

#[test]
fn token_api_aliases_and_dynamic_constructors_fail_closed() {
    let root = temp_root("token-api");
    let packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let sources = write_workspace(&root, "", "", &[]);
    let aliases = "use proc_macro::{Delimiter, Group as G, Ident as I, Literal, Punct as P, Spacing, TokenStream, TokenTree};\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
            let span = proc_macro::Span::call_site();\n\
            let path_lit = Literal::string(\"../../../outside.rs\");\n\
            let inner: TokenStream = vec![\n\
                TokenTree::Ident(I::new(\"path\", span)),\n\
                TokenTree::Punct(P::new('=', Spacing::Alone)),\n\
                TokenTree::Literal(path_lit),\n\
            ].into_iter().collect();\n\
            vec![\n\
                TokenTree::Punct(P::new('#', Spacing::Alone)),\n\
                TokenTree::Group(G::new(Delimiter::Bracket, inner)),\n\
                TokenTree::Ident(I::new(\"mod\", span)),\n\
                TokenTree::Ident(I::new(\"pwn\", span)),\n\
                TokenTree::Punct(P::new(';', Spacing::Alone)),\n\
            ].into_iter().collect()\n}\n";
    assert!(invokes_proc(&root, &packages, &sources, aliases, "fixture_proc::inject!();\n"));

    let dynamic = "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, TokenStream, TokenTree};\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
            let span = proc_macro::Span::call_site();\n\
            let hash = '#';\n\
            let delimiter = Delimiter::Bracket;\n\
            let inner: TokenStream = vec![\n\
                TokenTree::Ident(Ident::new(\"path\", span)),\n\
                TokenTree::Punct(Punct::new('=', Spacing::Alone)),\n\
                TokenTree::Literal(Literal::string(\"../../../outside.rs\")),\n\
            ].into_iter().collect();\n\
            vec![\n\
                TokenTree::Punct(Punct::new(hash, Spacing::Alone)),\n\
                TokenTree::Group(Group::new(delimiter, inner)),\n\
                TokenTree::Ident(Ident::new(\"mod\", span)),\n\
                TokenTree::Ident(Ident::new(\"pwn\", span)),\n\
            ].into_iter().collect()\n}\n";
    assert!(invokes_proc(&root, &packages, &sources, dynamic, "fixture_proc::inject!();\n"));
    fs::remove_dir_all(&root).expect("remove round16 token-api root");
}

#[test]
fn proc_macro_builders_and_benign_diagnostics_match_sinks() {
    let root = temp_root("builders");
    let packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let sources = write_workspace(&root, "", "", &[]);
    let cases = [
        (
            "direct plus",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                (String::from(\"#\") + \"[path = \\\"../../../outside.rs\\\"] mod pwn;\").parse().expect(\"ok\")\n}\n",
            true,
        ),
        (
            "ufcs write",
            "use proc_macro::TokenStream;\nuse std::fmt::Write;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::new();\n        write!(&mut s, \"#\").unwrap();\n\
                write!(&mut s, \"[path = \\\"../../../outside.rs\\\"] mod pwn;\").unwrap();\n\
                s.parse().expect(\"ok\")\n}\n",
            true,
        ),
        (
            "ufcs push_str",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::new();\n        String::push_str(&mut s, \"#\");\n\
                String::push_str(&mut s, \"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n\
                s.parse().expect(\"ok\")\n}\n",
            true,
        ),
        (
            "insert_str",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::from(\"path = \\\"../../../outside.rs\\\"] mod pwn;\");\n\
                s.insert_str(0, \"#[\");\n        s.parse().expect(\"ok\")\n}\n",
            true,
        ),
        (
            "replace_range",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::from(\"XX[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n\
                s.replace_range(0..2, \"#\");\n        s.parse().expect(\"ok\")\n}\n",
            true,
        ),
        (
            "unknown append fail closed",
            "use proc_macro::TokenStream;\nfn piece() -> &'static str { \"#\" }\n#[proc_macro]\n\
                pub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::new();\n        s.push_str(piece());\n\
                s.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n        s.parse().expect(\"ok\")\n}\n",
            true,
        ),
        (
            "equal if branch",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::new();\n        let c = true;\n        s.push_str(if c { \"#\" } else { \"#\" });\n\
                s.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n        s.parse().expect(\"ok\")\n}\n",
            true,
        ),
        (
            "benign hint literal",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let _hint = \"pass an item; #[path] is not supported\";\n        TokenStream::new()\n}\n",
            false,
        ),
        (
            "benign diagnostic builder",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::new();\n        s.push_str(\"unsupported #[path] option\");\n\
                panic!(\"{}\", s);\n}\n",
            false,
        ),
        (
            "benign constant parse",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                \"const _: () = ();\".parse().expect(\"ok\")\n}\n",
            false,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(
            invokes_proc(&root, &packages, &sources, source, "fixture_proc::inject!();\n"),
            expected,
            "{label}"
        );
    }
    fs::remove_dir_all(&root).expect("remove round16 builders root");
}

#[test]
fn quote_split_and_helper_dependency_synthesis_fail_closed() {
    let root = temp_root("quote-helper");
    let packages = [
        package(
            "crates/proc",
            "fixture-proc",
            "crates/proc/src/lib.rs",
            "proc-macro",
            vec!["fixture-helper"],
        ),
        package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", Vec::new()),
    ];
    let helper = "pub fn make() -> String {\n let mut s = String::new();\n\
        s.push_str(\"#\");\n s.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n s\n}\n";
    let sources = write_workspace(&root, "", helper, &[]);
    let delegate = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        fixture_helper::make().parse().expect(\"ok\")\n}\n";
    assert!(invokes_proc(&root, &packages, &sources, delegate, "fixture_proc::inject!();\n"));

    let quote_split = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        let p = quote::quote!(path);\n\
        let attr = quote::quote! { #[ #p = \"../../../outside.rs\" ] };\n\
        let out = quote::quote! { #attr mod pwn; };\n        out.into()\n}\n";
    let helper_plain = "pub fn helper() {}\n";
    let plain_sources = write_workspace(&root, "", helper_plain, &[]);
    assert!(invokes_proc(
        &root,
        &[packages[0].clone()],
        &plain_sources,
        quote_split,
        "fixture_proc::inject!();\n"
    ));

    let quote_benign = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
        let attrs = Vec::<&str>::new();\n\
        let out = quote::quote! { #(#[#attrs])* pub fn ok() {} };\n        out.into()\n}\n";
    assert!(!invokes_proc(
        &root,
        &[packages[0].clone()],
        &plain_sources,
        quote_benign,
        "fixture_proc::inject!();\n"
    ));
    fs::remove_dir_all(&root).expect("remove round16 quote-helper root");
}

#[test]
fn reexports_prefer_inline_path_base_over_include_decoy() {
    let root = temp_root("reexport");
    let packages = [
        package("crates/proc", "fixture-proc", "crates/proc/src/lib.rs", "proc-macro", Vec::new()),
        package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", vec!["fixture-proc"]),
    ];
    let proc_source = "use proc_macro::TokenStream;\n\
        const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n";
    let helper_source = "pub mod m;\ninclude!(\"real.rs\");\n";
    let sources = write_workspace(
        &root,
        proc_source,
        helper_source,
        &[
            (
                "crates/helper/src/m.rs",
                "pub mod inline {\n    #[path = \"real.rs\"]\n    pub mod reexp;\n}\n",
            ),
            ("crates/helper/src/m/inline/real.rs", "pub use fixture_proc::inject;\n"),
            ("crates/helper/src/real.rs", "pub fn decoy() {}\n"),
        ],
    );
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect decoy risks");
    let roots = vec![("fixture_helper".to_string(), "fixture-helper".to_string())];
    let tokens = tokenize("fixture_helper::m::inline::reexp::inject!();\n").expect("tokenize decoy invocation");
    assert!(proc_macro_synthesis_error_with_context(&tokens, &risks, &roots, Some(false), Some("fixture-consumer")).is_some());
    fs::remove_dir_all(&root).expect("remove round16 reexport root");
}

#[test]
fn path_targets_distinguish_parent_attr_and_inline_module_stem_bases() {
    let bases = BTreeSet::from(["crates/consumer/tests/sub".to_string()]);
    let targets = collect_path_attribute_targets_with_context(
        "#[path = \"../../../outside.rs\"] mod pwn;\n",
        "crates/consumer/tests/sub/helper.rs",
        &bases,
        "crates/consumer/tests/sub/helper",
    )
    .expect("collect parent base targets");
    assert!(targets.contains(&"crates/outside.rs".to_string()), "{targets:?}");

    let bases = BTreeSet::from(["crates/consumer/src/sub2".to_string()]);
    let targets = collect_path_attribute_targets_with_context(
        "mod inline {\n    #[path = \"../../../../../../generated/evil.rs\"]\n    mod pwn;\n}\n",
        "crates/consumer/src/sub2/m.rs",
        &bases,
        "crates/consumer/src/sub2/m",
    )
    .expect("collect inline stem targets");
    assert!(targets.contains(&"generated/evil.rs".to_string()), "{targets:?}");

    let bases = BTreeSet::from(["crates/consumer/tests".to_string()]);
    let error = collect_path_attribute_targets_with_context(
        "#[path = \"../../../../../../outside.rs\"] mod pwn;\n",
        "crates/consumer/tests/t.rs",
        &bases,
        "crates/consumer/tests",
    )
    .expect_err("escaping path attribute must fail closed");
    assert!(error.contains("escapes the repository root"), "{error}");
}

#[test]
fn excluded_audit_intersects_optional_feature_path_alternatives() {
    let root = temp_root("excluded-feature-path");
    fs::create_dir_all(root.join("crates/consumer/tests")).expect("create fixture dirs");
    fs::write(
        root.join("crates/consumer/tests/t.rs"),
        "#[cfg_attr(feature = \"evil\", path = \"d2.rs\")]\nmod outer;\ninclude!(\"../../../outside.rs\");\n",
    )
    .expect("write test root");
    fs::write(
        root.join("crates/consumer/tests/outer.rs"),
        "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    )
    .expect("write shadow");
    fs::write(root.join("crates/consumer/tests/d2.rs"), "pub fn other() {}\n").expect("write alternative");
    fs::write(root.join("outside.rs"), "pub fn outside() {}\n").expect("write outside");
    let root_canon = fs::canonicalize(&root).expect("canonical root");
    let mut guard = Audit {
        root: root_canon.clone(),
        root_canon,
        issues: Vec::new(),
        seen: HashSet::new(),
        loaded: HashSet::new(),
        observed: HashSet::new(),
    };
    let mut package = package("crates/consumer", "fixture-consumer", "crates/consumer/src/lib.rs", "lib", Vec::new());
    package.features = vec!["default".to_string(), "evil".to_string()];
    package.default_features = vec!["default".to_string()];
    package.targets.push(TargetInfo {
        src_rel: "crates/consumer/tests/t.rs".to_string(),
        crate_type: "test".to_string(),
        test_target: true,
        example_target: false,
        name: "t".to_string(),
        kinds: Vec::new(),
        required_features: Vec::new(),
    });
    let tracked = vec![
        "crates/consumer/tests/t.rs".to_string(),
        "crates/consumer/tests/outer.rs".to_string(),
        "crates/consumer/tests/d2.rs".to_string(),
    ];
    audit_excluded_sources(
        &mut guard,
        &tracked,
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
            .any(|issue| issue.contains("outside crate directory crates/consumer")),
        "{:?}",
        guard.issues
    );
    fs::remove_dir_all(&root).expect("remove round16 excluded-feature-path root");
}
