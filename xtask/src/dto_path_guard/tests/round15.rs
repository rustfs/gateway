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

//! Regression tests for the thirteenth adversarial review round.
//!
//! Responsible for: String-builder folding and scope propagation, include-target module directories,
//! path-precedence and inline-parent proc-macro reexports, self-qualified invocations, token-API and
//! quote synthesis detection, crate-root macro shadow isolation, and no-default-features excluded
//! auditing. NOT responsible for: end-to-end fixtures (covered by
//! `scripts/test_dto_packaged_guard_round15_cases.py`). Upstream: `proc_macro_strings.rs`,
//! `proc_macro_text.rs`, `proc_macro_tokens.rs`, `proc_macro_scan.rs`, `proc_macro_reexport.rs`,
//! `proc_macro_risk.rs`, `include_aliases.rs`, and `excluded_audit.rs`. Downstream:
//! `cargo test -p xtask`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::Audit;
use super::super::excluded_audit::audit_excluded_sources;
use super::super::include_aliases::{
    CRATE_ROOT_SHADOW, LOCAL_SHADOW, child_module_aliases, shadow_crate_root_macro, shadow_local_macro,
};
use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::proc_macro_risk::{
    ProcMacroRisks, collect_proc_macro_risks, proc_macro_synthesis_error, proc_macro_synthesis_error_with_context,
};
use super::super::rust_source::tokenize;

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round15-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round15 temp root");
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

#[test]
fn proc_macro_builders_fold_initializers_arrays_binary_plus_and_blocks() {
    let root = temp_root("proc-builders");
    let packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let sources = write_workspace(&root, "", "", &[]);
    let roots = vec![("fixture_proc".to_string(), "fixture-proc".to_string())];
    let invokes = |proc_source: &str| {
        fs::write(root.join("crates/proc/src/lib.rs"), proc_source).expect("write proc source");
        let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect proc risks");
        let tokens = tokenize("fixture_proc::inject!();\n").expect("tokenize invocation");
        proc_macro_synthesis_error(&tokens, &risks, &roots).is_some()
    };

    let cases: Vec<(&str, String)> = vec![
        (
            "into",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s: String = \"#\".into();\n\
                s.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n\
                s.parse().expect(\"ok\")\n}\n"
                .to_string(),
        ),
        (
            "default",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::default();\n        s.push('#');\n        s.push('[');\n\
                s.push_str(\"path = \\\"../../../outside.rs\\\"] mod pwn;\");\n\
                s.parse().expect(\"ok\")\n}\n"
                .to_string(),
        ),
        (
            "with_capacity split",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::with_capacity(64);\n        s.push_str(\"#\");\n        s.push_str(\"[\");\n\
                s.push_str(\"path = \\\"../../../outside.rs\\\"] mod pwn;\");\n\
                s.parse().expect(\"ok\")\n}\n"
                .to_string(),
        ),
        (
            "array concat",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let s = [\"#\", \"[path = \\\"../../../outside.rs\\\"] mod pwn;\"].concat();\n\
                s.parse().expect(\"ok\")\n}\n"
                .to_string(),
        ),
        (
            "vec join",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let s = vec![\"#\", \"[path = \\\"../../../outside.rs\\\"] mod pwn;\"].join(\"\");\n\
                s.parse().expect(\"ok\")\n}\n"
                .to_string(),
        ),
        (
            "binary plus",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::from(\"#\");\n        s = s + \"[path = \\\"../../../outside.rs\\\"] mod pwn;\";\n\
                s.parse().expect(\"ok\")\n}\n"
                .to_string(),
        ),
        (
            "parenthesized receiver",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::from(\"#\");\n        (s).push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n\
                s.parse().expect(\"ok\")\n}\n"
                .to_string(),
        ),
        (
            "nested block",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                let mut s = String::new();\n        {\n            s.push_str(\"#\");\n            s.push_str(\"[\");\n        }\n\
                s.push_str(\"path = \\\"../../../outside.rs\\\"] mod pwn;\");\n\
                s.parse().expect(\"ok\")\n}\n"
                .to_string(),
        ),
        (
            "macro_rules body",
            "use proc_macro::TokenStream;\nmacro_rules! build {\n\
                 () => {{ let mut s = String::from(\"#\"); s.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\"); s }};\n}\n\
                 #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
                 build!().parse().expect(\"ok\")\n}\n"
                .to_string(),
        ),
    ];
    for (label, source) in cases {
        assert!(invokes(&source), "{label}");
    }
    fs::remove_dir_all(&root).expect("remove round15 proc-builders root");
}

#[test]
fn proc_macro_include_targets_and_reexports_resolve_declared_locations() {
    let root = temp_root("proc-include");
    let packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let inner = "pub fn build() -> String {\n let mut s = String::from(\"#\");\n\
         s.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\n s\n}\n";
    let subdir = "use proc_macro::TokenStream;\ninclude!(\"sub/inc.rs\");\n\n#[proc_macro]\n\
        pub fn inject(_input: TokenStream) -> TokenStream {\n inner::build().parse().expect(\"ok\")\n}\n";
    let sources = write_workspace(
        &root,
        subdir,
        "",
        &[
            ("crates/proc/src/sub/inc.rs", "mod inner;\n"),
            ("crates/proc/src/sub/inner.rs", inner),
        ],
    );
    let roots = vec![("fixture_proc".to_string(), "fixture-proc".to_string())];
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect include risks");
    let tokens = tokenize("fixture_proc::inject!();\n").expect("tokenize include invocation");
    assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some());
    fs::remove_dir_all(&root).expect("remove round15 proc-include root");
}

#[test]
fn proc_macro_reexports_prefer_paths_and_module_qualified_reexports() {
    let root = temp_root("proc-reexport");
    let packages = vec![
        package("crates/proc", "fixture-proc", "crates/proc/src/lib.rs", "proc-macro", Vec::new()),
        package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", vec!["fixture-proc"]),
    ];
    let proc_source = "use proc_macro::TokenStream;\n\
        const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n";
    type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);
    let cases: Vec<Case<'_>> = vec![
        (
            "#[path = \"other.rs\"]\npub mod m;\n#[path = \"m.rs\"]\npub mod decoy;\n",
            vec![
                ("crates/helper/src/m.rs", "pub use fixture_proc::inject;\n"),
                ("crates/helper/src/other.rs", "pub fn other() {}\n"),
            ],
            "fixture_helper::decoy::inject!();\n",
        ),
        (
            "pub mod a {\n    pub mod b;\n}\n",
            vec![("crates/helper/src/a/b.rs", "pub use fixture_proc::inject;\n")],
            "fixture_helper::a::b::inject!();\n",
        ),
    ];
    for (helper_source, extra, invocation) in cases {
        let sources = write_workspace(&root, proc_source, helper_source, &extra);
        let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect reexport risks");
        let roots = vec![("fixture_helper".to_string(), "fixture-helper".to_string())];
        let tokens = tokenize(invocation).expect("tokenize reexport invocation");
        assert!(proc_macro_synthesis_error(&tokens, &risks, &roots).is_some(), "{helper_source}");
    }
    let sources = write_workspace(&root, proc_source, "", &[]);
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect self risks");
    let roots = vec![
        ("fixture_proc".to_string(), "fixture-proc".to_string()),
        ("fixture_helper".to_string(), "fixture-helper".to_string()),
    ];
    let tokens = tokenize("mod m {\n    pub use fixture_proc::inject;\n}\npub fn f() { self::m::inject!(); }\n")
        .expect("tokenize self invocation");
    let error = proc_macro_synthesis_error_with_context(&tokens, &risks, &roots, Some(false), Some("fixture-consumer"));
    assert!(error.is_some(), "{error:?}");
    fs::remove_dir_all(&root).expect("remove round15 proc-reexport root");
}

#[test]
fn proc_macro_token_api_and_quote_synthesis_fail_closed() {
    let root = temp_root("proc-tokens");
    let packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let sources = write_workspace(&root, "", "", &[]);
    let roots = vec![("fixture_proc".to_string(), "fixture-proc".to_string())];
    let invokes = |proc_source: &str| {
        fs::write(root.join("crates/proc/src/lib.rs"), proc_source).expect("write proc source");
        let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect token risks");
        let tokens = tokenize("fixture_proc::inject!();\n").expect("tokenize invocation");
        proc_macro_synthesis_error(&tokens, &risks, &roots).is_some()
    };
    let token_api = "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, TokenStream, TokenTree};\n\
        #[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
            let span = proc_macro::Span::call_site();\n\
            let path_lit = Literal::string(\"../../../outside.rs\");\n\
            let inner: TokenStream = vec![\n\
                TokenTree::Ident(Ident::new(\"path\", span)),\n\
                TokenTree::Punct(Punct::new('=', Spacing::Alone)),\n\
                TokenTree::Literal(path_lit),\n\
            ].into_iter().collect();\n\
            vec![\n\
                TokenTree::Punct(Punct::new('#', Spacing::Alone)),\n\
                TokenTree::Group(Group::new(Delimiter::Bracket, inner)),\n\
                TokenTree::Ident(Ident::new(\"mod\", span)),\n\
                TokenTree::Ident(Ident::new(\"pwn\", span)),\n\
                TokenTree::Punct(Punct::new(';', Spacing::Alone)),\n\
            ].into_iter().collect()\n}\n";
    assert!(invokes(token_api), "token API path synthesis");
    let quote_interp = "use proc_macro::TokenStream;\n#[proc_macro]\n\
        pub fn inject(_input: TokenStream) -> TokenStream {\n\
            let ident = \"pwn\";\n\
            quote::quote! { #ident [ path = \"../../../outside.rs\" ] mod pwn; }.into()\n}\n";
    assert!(invokes(quote_interp), "quote interpolated attribute");
    let quote_dynamic = "use proc_macro::TokenStream;\n#[proc_macro]\n\
        pub fn inject(input: TokenStream) -> TokenStream {\n\
            let attr = input.to_string();\n\
            quote::quote! { #[#attr] mod pwn; }.into()\n}\n";
    assert!(invokes(quote_dynamic), "quote dynamic attribute with mod");
    let quote_benign = "use proc_macro::TokenStream;\n#[proc_macro]\n\
        pub fn inject(_input: TokenStream) -> TokenStream {\n\
            let methods = Vec::<&str>::new();\n\
            quote::quote! { #(#[#methods])* pub fn ok() {} }.into()\n}\n";
    assert!(!invokes(quote_benign), "benign quote interpolation");
    fs::remove_dir_all(&root).expect("remove round15 proc-tokens root");
}

#[test]
fn crate_root_macro_shadow_does_not_reach_child_module_aliases() {
    let empty = HashMap::new();
    let mut current = HashMap::new();
    current.insert("include".to_string(), CRATE_ROOT_SHADOW.to_string());
    let child = child_module_aliases(&empty, &current);
    assert!(!child.contains_key("include"), "{child:?}");

    let mut parent = HashMap::new();
    shadow_crate_root_macro(&mut parent, "include");
    let child = child_module_aliases(&parent, &empty);
    assert_eq!(child.get("super::include").map(String::as_str), Some(CRATE_ROOT_SHADOW));
    assert!(!child.contains_key("include"));

    let mut locals = HashMap::new();
    shadow_local_macro(&mut locals, "include");
    let child = child_module_aliases(&empty, &locals);
    assert_eq!(child.get("include").map(String::as_str), Some(LOCAL_SHADOW));
    let mut merged: HashMap<String, String> = [("include".to_string(), CRATE_ROOT_SHADOW.to_string())].into_iter().collect();
    super::super::include_aliases::merge_alias_maps(&mut merged, &empty);
    assert_eq!(merged.get("include").map(String::as_str), Some(CRATE_ROOT_SHADOW));
}

#[test]
fn excluded_audit_intersects_feature_shadows_with_no_default_configuration() {
    let root = temp_root("excluded-nodefault");
    fs::create_dir_all(root.join("crates/consumer/tests")).expect("create excluded fixture dirs");
    fs::write(
        root.join("crates/consumer/tests/t.rs"),
        "#[cfg(feature = \"shadow\")]\nmod common;\ninclude!(\"../../../outside.rs\");\n",
    )
    .expect("write excluded test root");
    fs::write(
        root.join("crates/consumer/tests/common.rs"),
        "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    )
    .expect("write excluded shadow");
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
    package.features = vec!["default".to_string(), "shadow".to_string()];
    package.default_features = vec!["default".to_string(), "shadow".to_string()];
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
        "crates/consumer/tests/common.rs".to_string(),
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
    fs::remove_dir_all(&root).expect("remove round15 excluded-nodefault root");
}
