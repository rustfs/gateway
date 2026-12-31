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

//! Regression tests for the fifteenth adversarial review round.
//!
//! Responsible for: format/tail/taint/builder sink failures, token alias types and cross-file
//! reexports, helper-crate path dependencies, multi-base cfg_attr inline paths, conditional std
//! alias resolution, and multi-rule dep-info parsing with literal-newline names. NOT responsible
//! for: end-to-end Cargo oracle fixtures (covered by `scripts/test_dto_packaged_guard_round17_cases.py`
//! and `scripts/test_dto_packaged_guard_differential.py`). Upstream: `proc_macro_format.rs`,
//! `proc_macro_strings.rs`, `proc_macro_scan.rs`, `proc_macro_risk.rs`, `path_targets.rs`, and
//! `probe.rs`. Downstream: `cargo test -p xtask`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::include_aliases::GateMode as IncludeGateMode;
use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::path_targets::collect_path_attribute_targets_with_context;
use super::super::probe::parse_dep_info;
use super::super::proc_macro_risk::{collect_proc_macro_risks, proc_macro_synthesis_error_with_context};
use super::super::rust_source::tokenize;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round17-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round17 temp root");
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
    let roots: Vec<(String, String)> = packages
        .iter()
        .map(|package| (package.name.replace('-', "_"), package.name.clone()))
        .collect();
    let tokens = tokenize(invocation).expect("tokenize invocation");
    proc_macro_synthesis_error_with_context(&tokens, &risks, &roots, Some(false), Some("fixture-consumer")).is_some()
}

#[test]
fn proc_macro_format_tail_taint_and_builder_sinks_match_expected() {
    let root = temp_root("proc-sinks");
    let packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let sources = write_workspace(&root, "", "", &[]);
    let proc_fn = |body: &str| {
        format!("use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {{\n{body}\n}}\n")
    };
    let cases: Vec<(&str, String, bool)> = vec![
        ("format launder", proc_fn("    format!(\"{}\", body()).parse().expect(\"ok\")"), true),
        (
            "format partial",
            proc_fn("    format!(\"{}{}\", \"#\", tail()).parse().expect(\"ok\")"),
            true,
        ),
        (
            "tail literal helper",
            "fn body() -> &'static str { \"#[path = \\\"../../../outside.rs\\\"] mod pwn;\" }\n".to_string()
                + &proc_fn("    body().parse().expect(\"ok\")"),
            true,
        ),
        (
            "tail String::from helper",
            "fn body() -> String { String::from(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\") }\n".to_string()
                + &proc_fn("    body().parse().expect(\"ok\")"),
            true,
        ),
        (
            "unequal if binding",
            proc_fn(
                "    let c = true;\n    let s = if c { \"#[path = \\\"../../../outside.rs\\\"] mod pwn;\" } else { \"pub fn ok() {}\" };\n    s.parse().expect(\"ok\")",
            ),
            true,
        ),
        (
            "reference alias builder",
            proc_fn(
                "    let mut s = String::new();\n    let p = &mut s;\n    p.push_str(\"#\");\n    p.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n    s.parse().expect(\"ok\")",
            ),
            true,
        ),
        (
            "comma pattern bindings",
            proc_fn(
                "    let (mut s, mut t) = (String::new(), String::new());\n    s.push_str(\"#\");\n    s.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n    t.push_str(\"x\");\n    s.parse().expect(\"ok\")",
            ),
            true,
        ),
        (
            "failed initializer builder",
            "fn make() -> String { String::new() }\n".to_string()
                + &proc_fn(
                    "    let mut s = make();\n    s.push_str(\"#\");\n    s.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n    s.parse().expect(\"ok\")",
                ),
            true,
        ),
        (
            "write alias receiver",
            "use std::fmt::Write;\n".to_string()
                + &proc_fn(
                    "    let mut s = String::new();\n    let out = &mut s;\n    write!(out, \"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").unwrap();\n    s.parse().expect(\"ok\")",
                ),
            true,
        ),
        (
            "ufcs deref receiver",
            proc_fn(
                "    let mut s = String::new();\n    String::push_str(&mut *s, \"#[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n    s.parse().expect(\"ok\")",
            ),
            true,
        ),
        (
            "turbofish parse_str",
            proc_fn("    syn::parse_str::<TokenStream>(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").expect(\"ok\")"),
            true,
        ),
        (
            "macro_rules literal helper",
            "macro_rules! body { () => { \"#[path = \\\"../../../outside.rs\\\"] mod pwn;\" }; }\n".to_string()
                + &proc_fn("    body!().parse().expect(\"ok\")"),
            true,
        ),
        (
            "plus unknown operand",
            "fn tail() -> &'static str { \"[path = \\\"../../../outside.rs\\\"] mod pwn;\" }\n".to_string()
                + &proc_fn("    (String::from(\"#\") + tail()).parse().expect(\"ok\")"),
            true,
        ),
        (
            "hoisted format diagnostic",
            proc_fn("    let msg = format!(\"unsupported #[path] attribute in input: {}\", input);\n    panic!(\"{}\", msg);"),
            false,
        ),
        (
            "benign ident path builder",
            proc_fn(
                "    let span = proc_macro::Span::call_site();\n    let ident = proc_macro::Ident::new(\"path\", span);\n    format!(\"pub fn {}() -> i32 {{ 1 }}\", ident).parse().expect(\"ok\")",
            ),
            false,
        ),
        (
            "benign quote repetition",
            proc_fn(
                "    let attrs = vec![quote::quote! { doc = \"ok\" }];\n    let out = quote::quote! { #( #[#attrs] )* pub fn ok() {} };\n    out.into()",
            ),
            false,
        ),
        (
            "tainted quote repetition",
            proc_fn(
                "    let tokens: proc_macro2::TokenStream = input.into();\n    let items = vec![tokens];\n    let out = quote::quote! { #( #[#items] )* mod pwn; };\n    out.into()",
            ),
            true,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(
            invokes_proc(&root, &packages, &sources, &source, "fixture_proc::inject!();\n"),
            expected,
            "{label}"
        );
    }
    fs::remove_dir_all(&root).expect("remove round17 proc-sinks root");
}

#[test]
fn token_aliases_and_excluded_path_dependencies_are_scanned() {
    let root = temp_root("aliases-helper");
    let proc_packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let sources = write_workspace(
        &root,
        "",
        "",
        &[("crates/proc/src/tok.rs", "pub use proc_macro::{Ident as I, Punct as P, Group as G};\n")],
    );
    let cross_alias = "use proc_macro::{Delimiter, Literal, Spacing, TokenStream, TokenTree};\nmod tok;\nuse tok::{G, I, P};\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
            let span = proc_macro::Span::call_site();\n\
            let inner: TokenStream = vec![\n\
                TokenTree::Ident(I::new(\"path\", span)),\n\
                TokenTree::Punct(P::new('=', Spacing::Alone)),\n\
                TokenTree::Literal(Literal::string(\"../../../outside.rs\")),\n\
            ].into_iter().collect();\n\
            vec![\n\
                TokenTree::Punct(P::new('#', Spacing::Alone)),\n\
                TokenTree::Group(G::new(Delimiter::Bracket, inner)),\n\
                TokenTree::Ident(I::new(\"mod\", span)),\n\
                TokenTree::Ident(I::new(\"pwn\", span)),\n\
            ].into_iter().collect()\n}\n";
    assert!(invokes_proc(&root, &proc_packages, &sources, cross_alias, "fixture_proc::inject!();\n"));

    let type_alias = "use proc_macro::{Delimiter as D, Literal, Spacing, TokenStream, TokenTree};\n\
        type I = proc_macro::Ident;\ntype P = proc_macro::Punct;\ntype G = proc_macro::Group;\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
            let span = proc_macro::Span::call_site();\n\
            let inner: TokenStream = vec![\n\
                TokenTree::Ident(I::new(\"path\", span)),\n\
                TokenTree::Punct(P::new('=', Spacing::Alone)),\n\
                TokenTree::Literal(Literal::string(\"../../../outside.rs\")),\n\
            ].into_iter().collect();\n\
            vec![\n\
                TokenTree::Punct(P::new('#', Spacing::Alone)),\n\
                TokenTree::Group(G::new(D::Bracket, inner)),\n\
                TokenTree::Ident(I::new(\"mod\", span)),\n\
                TokenTree::Ident(I::new(\"pwn\", span)),\n\
            ].into_iter().collect()\n}\n";
    assert!(invokes_proc(&root, &proc_packages, &sources, type_alias, "fixture_proc::inject!();\n"));

    let root_excluded = temp_root("excluded-helper");
    fs::create_dir_all(root_excluded.join("crates/proc/src")).expect("proc dirs");
    fs::create_dir_all(root_excluded.join("crates/helper/src")).expect("helper dirs");
    fs::write(
        root_excluded.join("crates/proc/Cargo.toml"),
        "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n[dependencies]\nfixture-helper = { path = \"../helper\" }\n",
    )
    .expect("proc manifest");
    fs::write(
        root_excluded.join("crates/helper/Cargo.toml"),
        "[package]\nname = \"fixture-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n",
    )
    .expect("helper manifest");
    fs::write(
        root_excluded.join("crates/proc/src/lib.rs"),
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n    fixture_helper::make().parse().expect(\"ok\")\n}\n",
    )
    .expect("proc source");
    fs::write(
        root_excluded.join("crates/helper/src/lib.rs"),
        "pub fn make() -> String {\n let mut s = String::new();\n s.push_str(\"#\");\n s.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n s\n}\n",
    )
    .expect("helper source");
    let sources = vec!["crates/proc/src/lib.rs".to_string(), "crates/helper/src/lib.rs".to_string()];
    let package = package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        vec!["fixture-helper"],
    );
    assert!(invokes_proc(
        &root_excluded,
        &[package],
        &sources,
        &fs::read_to_string(root_excluded.join("crates/proc/src/lib.rs")).expect("proc source"),
        "fixture_proc::inject!();\n"
    ));
    fs::remove_dir_all(&root).expect("remove round17 aliases root");
    fs::remove_dir_all(&root_excluded).expect("remove round17 excluded root");
}

#[test]
fn path_targets_walk_all_cfg_attr_inline_bases_and_depinfo_preserves_newlines() {
    let bases = BTreeSet::from(["crates/consumer/tests".to_string()]);
    let targets = collect_path_attribute_targets_with_context(
        "#[cfg_attr(not(feature=\"a\"), path=\"z\")]\n#[cfg_attr(feature=\"a\", path=\"a/b/c\")]\nmod inline {\n    #[path = \"../../../outside.rs\"]\n    mod pwn;\n}\n",
        "crates/consumer/tests/t.rs",
        &bases,
        "crates/consumer/tests",
    )
    .expect("collect multi-base inline targets");
    assert!(targets.contains(&"crates/outside.rs".to_string()), "{targets:?}");

    let text = "target.d: crates/consumer/src/lib.rs crates/consumer/src/lib.rs\n/../../../../outside.rs\n\ncrates/consumer/src/lib.rs:\ncrates/consumer/src/lib.rs\n/../../../../outside.rs:\n\n# env-dep:OUT_DIR=/tmp/out\n";
    let parsed = parse_dep_info(text).expect("parse multi-rule dep-info");
    assert!(parsed.iter().any(|dependency| dependency.contains('\n')), "{parsed:?}");
    assert!(
        parsed
            .iter()
            .any(|dependency| dependency == "/../../../../outside.rs" || dependency.ends_with("/../../../../outside.rs")),
        "{parsed:?}"
    );
}

#[test]
fn conditional_std_use_alias_does_not_shadow_trusted_include() {
    let root = temp_root("std-alias");
    let source = "#[cfg(feature = \"never\")]\nuse crate::missing as std;\nstd::include!(\"../../../outside.rs\");\n";
    let mut edges = Vec::new();
    let includes = super::super::build_includes::collect_file_includes_scan(
        source,
        "crates/consumer/tests/t.rs",
        None,
        true,
        IncludeGateMode::ProbePolarity { test_build: true },
        None,
        Some(&HashMap::new()),
        Some(&HashMap::new()),
        HashMap::new(),
        HashMap::new(),
        None,
        &mut edges,
    )
    .expect("scan conditional std alias");
    assert!(includes.code.iter().any(|(target, _)| target == "outside.rs"), "{:?}", includes.code);
    let _ = HashSet::<String>::new();
    fs::remove_dir_all(&root).expect("remove round17 root");
}
