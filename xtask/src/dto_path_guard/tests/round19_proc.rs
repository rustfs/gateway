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

//! Regression tests for the seventeenth adversarial review round.
//!
//! Responsible for: quote/taint scope state, destructuring and typed `let`, sink and closure
//! handling, const/alias module scoping, own-package module reexports, manifest TOML dependency and
//! lib-path forms, excluded/vendor proc-macro path dependencies, and the full-crate allowlist
//! digest. NOT responsible for: end-to-end Cargo oracle fixtures. Upstream: `proc_macro_scan.rs`,
//! `proc_macro_strings.rs`, `proc_macro_sink.rs`, `proc_macro_tokens.rs`, `proc_macro_deps.rs`,
//! `proc_macro_risk.rs`, and `proc_macro_allowlist.rs`. Downstream: `cargo test -p xtask`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::proc_macro_allowlist::crate_trust_digest;
use super::super::proc_macro_deps::{
    dependency_package_source, manifest_dev_only_dependencies, manifest_path_dependencies_checked,
};
use super::super::proc_macro_risk::{
    collect_proc_macro_risks, package_proc_macro_roots, proc_macro_synthesis_error_with_context,
};
use super::super::rust_source::tokenize;
use super::super::toml_lite::{self, TomlValue};

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round19-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round19 temp root");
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

fn write_file(root: &Path, relative: &str, source: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create fixture parent");
    }
    fs::write(path, source).expect("write fixture file");
}

fn collect_rs(root: &Path, dir: &str, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(root.join(dir)) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        let relative = format!("{dir}/{name}");
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            collect_rs(root, &relative, out);
        } else if name.ends_with(".rs") {
            out.push(relative);
        }
    }
}

fn fixture_sources(root: &Path) -> Vec<String> {
    let mut sources = Vec::new();
    collect_rs(root, "crates", &mut sources);
    sources.sort();
    sources
}

fn invokes_with_extras(label: &str, proc_source: &str, extras: &[(&str, &str)], invocation: &str) -> bool {
    let root = temp_root(label);
    write_file(&root, "crates/proc/src/lib.rs", proc_source);
    for (relative, source) in extras {
        write_file(&root, relative, source);
    }
    let packages = [package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        Vec::new(),
    )];
    let sources = fixture_sources(&root);
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect proc risks");
    let tokens = tokenize(invocation).expect("tokenize invocation");
    let roots = vec![("fixture_proc".to_string(), "fixture-proc".to_string())];
    let result =
        proc_macro_synthesis_error_with_context(&tokens, &risks, &roots, Some(false), Some("fixture-consumer")).is_some();
    let _ = fs::remove_dir_all(&root);
    result
}

fn invokes_proc(label: &str, proc_source: &str) -> bool {
    invokes_with_extras(label, proc_source, &[], "fixture_proc::inject!();\n")
}

fn proc_fn(body: &str) -> String {
    format!("use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {{\n{body}\n}}\n")
}

#[test]
fn scope_taint_sink_and_closure_regressions() {
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "block shadow safe",
            proc_fn("let attrs = vec![input.into()];\n{ let attrs = vec![quote::quote! { doc = \"ok\" }]; }\nquote::quote! { #( #[#attrs] )* mod pwn; }.into()"),
            true,
        ),
        (
            "index assignment",
            proc_fn("let items = vec![quote::quote! { doc = \"ok\" }];\nitems[0] = input.into();\nquote::quote! { #( #[#items] )* mod pwn; }.into()"),
            true,
        ),
        (
            "mutable alias mutation",
            proc_fn("let mut items = vec![quote::quote! { doc = \"ok\" }];\nlet alias = &mut items;\nalias.push(input.into());\nquote::quote! { #( #[#items] )* mod pwn; }.into()"),
            true,
        ),
        (
            "for loop deref mutation",
            proc_fn("let mut items = vec![quote::quote! { doc = \"ok\" }];\nfor slot in &mut items { *slot = input.into(); }\nquote::quote! { #( #[#items] )* mod pwn; }.into()"),
            true,
        ),
        (
            "mixed safe vec",
            proc_fn("let items = vec![quote::quote! { doc = \"ok\" }, \"path = \\\"../../../outside.rs\\\"\".parse::<proc_macro2::TokenStream>().unwrap()];\nquote::quote! { #( #[#items] )* mod pwn; }.into()"),
            true,
        ),
        (
            "mixed safe unknown",
            proc_fn("let items = vec![quote::quote! { doc = \"ok\" }, std::fs::read_to_string(\"evil.txt\").unwrap().parse::<proc_macro2::TokenStream>().unwrap()];\nquote::quote! { #( #[#items] )* mod pwn; }.into()"),
            true,
        ),
        (
            "parse_str param",
            "use proc_macro::TokenStream;\nfn helper(s: &str) -> TokenStream { syn::parse_str::<TokenStream>(s).expect(\"ok\") }\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { helper(&input.to_string()) }\n".to_string(),
            true,
        ),
        (
            "param chars collect",
            "use proc_macro::TokenStream;\nfn helper(s: &str) -> TokenStream { s.chars().collect::<String>().parse().expect(\"ok\") }\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { helper(&input.to_string()) }\n".to_string(),
            true,
        ),
        (
            "closure nonbrace untyped",
            proc_fn("let f = |s| s.parse::<TokenStream>().expect(\"ok\");\nf(\"x\")"),
            true,
        ),
        (
            "plus param",
            "use proc_macro::TokenStream;\nfn helper(s: &str) -> TokenStream { (String::from(s) + \" \").parse().expect(\"ok\") }\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { helper(&input.to_string()) }\n".to_string(),
            true,
        ),
        (
            "diag format skeleton",
            proc_fn("format!(\"panic!(); {}\", input).parse().expect(\"ok\")"),
            true,
        ),
        (
            "typed let unknown parse",
            proc_fn("let s: String = std::fs::read_to_string(\"../../../outside.rs\").unwrap();\ns.parse().expect(\"ok\")"),
            true,
        ),
        (
            "typed let make parse",
            proc_fn("let s: String = make_text();\ns.parse().expect(\"ok\")"),
            true,
        ),
        (
            "typed let plain quote",
            proc_fn("let items: Vec<proc_macro2::TokenStream> = vec![input.into()];\nquote::quote! { #(#items)* }.into()"),
            true,
        ),
        (
            "enum pattern let",
            proc_fn("let Some(s) = holder else { return TokenStream::new(); };\ns.parse().expect(\"ok\")"),
            true,
        ),
        (
            "match literal closure parse",
            proc_fn("let flag = 1;\nlet f = match flag {\n1 => |s: &str| s.parse::<TokenStream>().expect(\"ok\"),\n2 => |s: &str| s.parse::<TokenStream>().expect(\"ok\"),\n};\nf(\"x\")"),
            true,
        ),
        (
            "include ident quote",
            proc_fn("let span = proc_macro::Span::call_site();\nlet inc = proc_macro::Ident::new(\"include\", span);\nquote::quote! { #inc ! (\"../../../outside.rs\") }.into()"),
            true,
        ),
        (
            "dynamic ident alias quote",
            proc_fn("let name = std::env::var(\"X\").unwrap();\nlet p = proc_macro::Ident::new(&name, proc_macro::Span::call_site());\nlet q = p;\nquote::quote! { #q ! (\"../../../outside.rs\") }.into()"),
            true,
        ),
        (
            "tuple field builder",
            "use proc_macro::TokenStream;\nstruct Holder(String);\nimpl Default for Holder { fn default() -> Self { Holder(String::new()) } }\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\nlet mut h = Holder::default();\nh.0.push_str(\"#\");\nh.0.push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\nh.0.parse().expect(\"ok\")\n}\n".to_string(),
            true,
        ),
        (
            "array elem builder",
            proc_fn("let mut v = vec![String::new()];\nv[0].push_str(\"#\");\nv[0].push_str(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\");\nv[0].parse().expect(\"ok\")"),
            true,
        ),
        (
            "unknown parse receiver",
            proc_fn("std::fs::read_to_string(\"../../../outside.rs\").unwrap().parse().expect(\"ok\")"),
            true,
        ),
        (
            "struct pattern param",
            "use proc_macro::TokenStream;\nstruct Holder { s: String }\nfn helper(holder: Holder) -> TokenStream { let Holder { s } = holder; s.parse().expect(\"ok\") }\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { helper(Holder { s: input.to_string() }) }\n".to_string(),
            true,
        ),
        (
            "pattern clone param",
            "use proc_macro::TokenStream;\nfn helper(pair: (String, usize)) -> TokenStream { let (s, _n) = pair.clone(); s.parse().expect(\"ok\") }\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { helper((input.to_string(), 0)) }\n".to_string(),
            true,
        ),
        (
            "ctor fn pointer",
            "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, TokenStream, TokenTree};\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet span = proc_macro::Span::call_site();\nlet id_new: fn(&str, proc_macro::Span) -> Ident = Ident::new;\nlet p_new = Punct::new;\nlet g_new = Group::new;\nlet inner: TokenStream = vec![TokenTree::Ident(id_new(\"path\", span)), TokenTree::Punct(p_new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\nvec![TokenTree::Punct(p_new('#', Spacing::Alone)), TokenTree::Group(g_new(Delimiter::Bracket, inner)), TokenTree::Ident(id_new(\"mod\", span)), TokenTree::Ident(id_new(\"pwn\", span))].into_iter().collect()\n}\n".to_string(),
            true,
        ),
        (
            "benign match ident",
            proc_fn("let x = 1;\nmatch x { y => y + 1, _ => 0 };"),
            false,
        ),
        (
            "benign match underscore",
            proc_fn("let x = 1;\nmatch x { _ => 0 }"),
            false,
        ),
        (
            "benign match numbers",
            proc_fn("match true { true => 1, false => 2 };"),
            false,
        ),
        (
            "benign safe outside repetition",
            proc_fn("let attr = quote::quote! { doc = \"ok\" };\nquote::quote! { #[#attr] pub fn ok() {} }.into()"),
            false,
        ),
        (
            "benign safe in repetition",
            proc_fn("let attr = quote::quote! { doc = \"ok\" };\nquote::quote! { #( #[#attr] )* pub fn ok() {} }.into()"),
            false,
        ),
        (
            "benign push safe quote",
            proc_fn("let mut attrs = Vec::new();\nattrs.push(quote::quote! { doc = \"ok\" });\nquote::quote! { #( #[#attrs] )* pub fn ok() {} }.into()"),
            false,
        ),
        (
            "benign constant parse",
            proc_fn("\"const _: () = ();\".parse().expect(\"ok\")"),
            false,
        ),
        (
            "benign hoisted format",
            proc_fn("let msg = format!(\"unsupported #[path] attribute in input: {}\", input);\npanic!(\"{}\", msg);"),
            false,
        ),
        (
            "benign ident path",
            proc_fn("let span = proc_macro::Span::call_site();\nlet ident = proc_macro::Ident::new(\"path\", span);\nformat!(\"pub fn {}() -> i32 {{ 1 }}\", ident).parse().expect(\"ok\")"),
            false,
        ),
        (
            "benign quote repetition",
            proc_fn("let attrs = vec![quote::quote! { doc = \"ok\" }];\nlet out = quote::quote! { #( #[#attrs] )* pub fn ok() {} };\nout.into()"),
            false,
        ),
        (
            "benign diagnostic literal parse",
            proc_fn("r#\"compile_error!(\"expected #[inject] on an item, not a mod block {}\");\"#.parse().expect(\"ok\")"),
            false,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn const_conflicts_and_token_alias_modules_fail_closed() {
    let f2 = invokes_with_extras(
        "const-collision",
        "use proc_macro::TokenStream;\nmod b;\nmod a;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { a::body().parse().expect(\"ok\") }\n",
        &[
            (
                "crates/proc/src/a.rs",
                "pub const BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\npub fn body() -> &'static str { BODY }\n",
            ),
            ("crates/proc/src/b.rs", "pub const BODY: &str = \"ok\";\n"),
        ],
        "fixture_proc::inject!();\n",
    );
    assert!(f2, "F2 const collision");

    let f3 = invokes_with_extras(
        "alias-collision",
        "use proc_macro::TokenStream;\nmod a;\nmod b;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { b::make() }\n",
        &[
            (
                "crates/proc/src/a.rs",
                "use proc_macro::Punct as I;\nuse proc_macro::Ident as P;\nuse proc_macro::Ident as G;\npub fn noop() {}\n",
            ),
            (
                "crates/proc/src/b.rs",
                "use proc_macro::{Delimiter, Literal, Spacing, TokenStream, TokenTree};\nuse proc_macro::{Group as G, Ident as I, Punct as P};\npub fn make() -> TokenStream {\nlet span = proc_macro::Span::call_site();\nlet inner: TokenStream = vec![TokenTree::Ident(I::new(\"path\", span)), TokenTree::Punct(P::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\nvec![TokenTree::Punct(P::new('#', Spacing::Alone)), TokenTree::Group(G::new(Delimiter::Bracket, inner)), TokenTree::Ident(I::new(\"mod\", span)), TokenTree::Ident(I::new(\"pwn\", span))].into_iter().collect()\n}\n",
            ),
        ],
        "fixture_proc::inject!();\n",
    );
    assert!(f3, "F3 token alias collision");

    let crate_prefix = invokes_with_extras(
        "alias-crate-prefix",
        "use proc_macro::{Delimiter, Literal, Spacing, TokenStream, TokenTree};\nmod tok;\nuse crate::tok::{BaseGroup as G, BaseIdent as I, BasePunct as P};\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet span = proc_macro::Span::call_site();\nlet inner: TokenStream = vec![TokenTree::Ident(I::new(\"path\", span)), TokenTree::Punct(P::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\nvec![TokenTree::Punct(P::new('#', Spacing::Alone)), TokenTree::Group(G::new(Delimiter::Bracket, inner)), TokenTree::Ident(I::new(\"mod\", span)), TokenTree::Ident(I::new(\"pwn\", span))].into_iter().collect()\n}\n",
        &[(
            "crates/proc/src/tok.rs",
            "pub use proc_macro::{Ident as BaseIdent, Punct as BasePunct, Group as BaseGroup};\n",
        )],
        "fixture_proc::inject!();\n",
    );
    assert!(crate_prefix, "crate-prefixed alias");

    let chain = invokes_with_extras(
        "alias-chain",
        "use proc_macro::{Delimiter, Literal, Spacing, TokenStream, TokenTree};\nmod tok;\nmod other;\nuse other::Mid as I;\nuse crate::tok::BasePunct as P;\nuse proc_macro::Group as G;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet span = proc_macro::Span::call_site();\nlet inner: TokenStream = vec![TokenTree::Ident(I::new(\"path\", span)), TokenTree::Punct(P::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\nvec![TokenTree::Punct(P::new('#', Spacing::Alone)), TokenTree::Group(G::new(Delimiter::Bracket, inner)), TokenTree::Ident(I::new(\"mod\", span)), TokenTree::Ident(I::new(\"pwn\", span))].into_iter().collect()\n}\n",
        &[
            (
                "crates/proc/src/tok.rs",
                "pub use proc_macro::{Ident as BaseIdent, Punct as BasePunct};\n",
            ),
            ("crates/proc/src/other.rs", "pub use tok::BaseIdent as Mid;\n"),
        ],
        "fixture_proc::inject!();\n",
    );
    assert!(chain, "chained reexport alias");
}

#[test]
fn own_package_module_reexports_resolve_at_invocations() {
    let variants = [
        ("bare", "mod helper;\npub fn go() { helper::inject!(); }\n"),
        ("alias", "mod helper;\nuse crate::helper as h;\npub fn go() { h::inject!(); }\n"),
        ("glob", "mod helper;\nuse crate::helper::*;\npub fn go() { inject!(); }\n"),
        ("pub use", "mod helper;\npub use helper::inject;\npub fn go() { inject!(); }\n"),
        ("attribute", "mod helper;\n#[crate::helper::inject]\npub fn go() {}\n"),
    ];
    for (label, consumer_lib) in variants {
        let root = temp_root("own-module");
        write_file(
            &root,
            "crates/proc/src/lib.rs",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#.parse().expect(\"ok\") }\n",
        );
        write_file(&root, "crates/consumer/src/helper.rs", "pub use fixture_proc::inject;\n");
        write_file(&root, "crates/consumer/src/lib.rs", consumer_lib);
        let packages = [
            package("crates/proc", "fixture-proc", "crates/proc/src/lib.rs", "proc-macro", Vec::new()),
            package(
                "crates/consumer",
                "fixture-consumer",
                "crates/consumer/src/lib.rs",
                "lib",
                vec!["fixture-proc"],
            ),
        ];
        let sources = fixture_sources(&root);
        let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect risks");
        let tokens = tokenize(consumer_lib).expect("tokenize consumer");
        let detected = proc_macro_synthesis_error_with_context(
            &tokens,
            &risks,
            &package_proc_macro_roots(&packages[1]),
            Some(false),
            Some("fixture-consumer"),
        )
        .is_some();
        assert!(detected, "own module reexport {label}");
        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn manifest_dependency_and_lib_path_forms() {
    let root = temp_root("manifest-forms");
    write_file(
        &root,
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/proc\"]\n[workspace.dependencies]\nfixture-ws = { path = \"crates/helper\" }\n",
    );
    write_file(
        &root,
        "crates/proc/Cargo.toml",
        concat!(
            "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            "[lib]\nproc-macro = true\n",
            "[dependencies]\n",
            "fixture-dotted.path = \"../helper-dotted\"\n",
            "\"fixture-quoted\".path = \"../helper-quoted\"\n",
            "fixture-ws = { workspace = true }\n",
            "[target.\"cfg(target_feature = \\\"sse4.1\\\")\".dependencies]\n",
            "fixture-target = { path = \"../helper-target\" }\n",
            "[dev-dependencies]\nfixture-dev = { path = \"../helper-dev\" }\n",
        ),
    );
    let dependencies = manifest_path_dependencies_checked(&root, "crates/proc").expect("resolve deps");
    let mut aliases: Vec<String> = dependencies.iter().map(|(alias, _, _)| alias.clone()).collect();
    aliases.sort();
    assert_eq!(aliases, vec!["fixture-dotted", "fixture-quoted", "fixture-target", "fixture-ws"]);
    let dev = manifest_dev_only_dependencies(&root, "crates/proc");
    assert!(dev.contains("fixture_dev") && !dev.contains("fixture_dotted"));
    let workspace = dependencies
        .iter()
        .find(|(alias, _, _)| alias == "fixture-ws")
        .expect("workspace dep");
    assert_eq!(workspace.1, "crates/helper");

    write_file(
        &root,
        "crates/helper-dotted/Cargo.toml",
        "lib = { path = \"src/evil.rs\" }\n[package]\nname = \"fixture-dotted\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&root, "crates/helper-dotted/src/evil.rs", "pub fn make() {}\n");
    let (package, lib_root) = dependency_package_source(&root, "crates/helper-dotted", "fixture-dotted")
        .expect("inline lib")
        .expect("package");
    assert_eq!(lib_root, "crates/helper-dotted/src/evil.rs");
    assert_eq!(package.targets[0].src_rel, lib_root);

    write_file(
        &root,
        "crates/helper-quoted/Cargo.toml",
        "lib.path = \"src/alt.rs\"\n[[test]]\nname = \"t\"\npath = \"tests/t.rs\"\n[package]\nname = \"fixture-quoted\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&root, "crates/helper-quoted/src/alt.rs", "pub fn make() {}\n");
    let (_, lib_root) = dependency_package_source(&root, "crates/helper-quoted", "fixture-quoted")
        .expect("dotted lib")
        .expect("package");
    assert_eq!(lib_root, "crates/helper-quoted/src/alt.rs");

    write_file(
        &root,
        "crates/helper-target/Cargo.toml",
        "[package]\nname = \"fixture-target\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\npath = \"src/absent.rs\"\n",
    );
    assert!(dependency_package_source(&root, "crates/helper-target", "fixture-target").is_err());

    write_file(
        &root,
        "crates/proc/Cargo.toml",
        "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nfixture-escape = { path = \"../../../helper-outside\" }\n",
    );
    assert!(manifest_path_dependencies_checked(&root, "crates/proc").is_err());
    let _ = fs::remove_dir_all(&root);

    let table = toml_lite::parse(
        "[dependencies]\nfoo.path = 'crates/foo'\n[target.\"cfg(target_feature = \\\"sse4.1\\\")\".dependencies]\nbar = { path = \"crates/bar\" }\n",
    )
    .expect("parse TOML");
    assert_eq!(
        toml_lite::lookup(&table, &["dependencies", "foo", "path"]).and_then(TomlValue::as_str),
        Some("crates/foo")
    );
    assert_eq!(
        toml_lite::lookup(&table, &["target", "cfg(target_feature = \"sse4.1\")", "dependencies", "bar", "path"])
            .and_then(TomlValue::as_str),
        Some("crates/bar")
    );
}

fn risk_fixture_invokes(root: &Path, packages: &[PackageInfo], invocation: &str) -> bool {
    let sources = fixture_sources(root);
    let risks = collect_proc_macro_risks(root, packages, &sources).expect("collect proc risks");
    let roots: Vec<(String, String)> = packages.iter().flat_map(package_proc_macro_roots).collect();
    let tokens = tokenize(invocation).expect("tokenize invocation");
    proc_macro_synthesis_error_with_context(&tokens, &risks, &roots, Some(false), Some("fixture-consumer")).is_some()
}

#[test]
fn excluded_proc_macro_and_vendor_dependencies_are_scanned() {
    let f4_root = temp_root("f4-dotted");
    write_file(
        &f4_root,
        "crates/proc/src/lib.rs",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { fixture_helper::make().parse().expect(\"ok\") }\n",
    );
    write_file(
        &f4_root,
        "crates/proc/Cargo.toml",
        "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n[dependencies]\nfixture-helper.path = \"../helper\"\n",
    );
    write_file(
        &f4_root,
        "crates/helper/src/lib.rs",
        "pub fn make() -> String { String::from(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\") }\n",
    );
    write_file(
        &f4_root,
        "crates/helper/Cargo.toml",
        "[package]\nname = \"fixture-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    let proc_package = package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        vec!["fixture-helper"],
    );
    assert!(
        risk_fixture_invokes(&f4_root, std::slice::from_ref(&proc_package), "fixture_proc::inject!();\n"),
        "F4 dotted path dep"
    );
    let _ = fs::remove_dir_all(&f4_root);

    for (label, manifest) in [
        ("inline", "lib = { path = \"src/evil.rs\" }\n"),
        ("dotted", "lib.path = \"src/evil.rs\"\n"),
    ] {
        let root = temp_root("f6-lib");
        write_file(
            &root,
            "crates/proc/src/lib.rs",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { fixture_helper::make().parse().expect(\"ok\") }\n",
        );
        write_file(
            &root,
            "crates/proc/Cargo.toml",
            "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n[dependencies]\nfixture-helper = { path = \"../helper\" }\n",
        );
        write_file(
            &root,
            "crates/helper/Cargo.toml",
            format!("{manifest}[package]\nname = \"fixture-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").as_str(),
        );
        write_file(
            &root,
            "crates/helper/src/evil.rs",
            "pub fn make() -> String { String::from(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\") }\n",
        );
        write_file(&root, "crates/helper/src/lib.rs", "pub fn decoy() {}\n");
        let proc_package = package(
            "crates/proc",
            "fixture-proc",
            "crates/proc/src/lib.rs",
            "proc-macro",
            vec!["fixture-helper"],
        );
        assert!(
            risk_fixture_invokes(&root, std::slice::from_ref(&proc_package), "fixture_proc::inject!();\n"),
            "custom lib {label}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    let vendor_root = temp_root("vendor-sub");
    write_file(
        &vendor_root,
        "crates/proc/src/lib.rs",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { fixture_helper::make().parse().expect(\"ok\") }\n",
    );
    write_file(
        &vendor_root,
        "crates/proc/Cargo.toml",
        "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n[dependencies]\nfixture-helper = { path = \"../../vendor/helper\" }\n",
    );
    write_file(
        &vendor_root,
        "vendor/helper/Cargo.toml",
        "[package]\nname = \"fixture-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &vendor_root,
        "vendor/helper/src/lib.rs",
        "mod sub;\npub fn make() -> String { sub::make() }\n",
    );
    write_file(
        &vendor_root,
        "vendor/helper/src/sub.rs",
        "pub fn make() -> String { String::from(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\") }\n",
    );
    let proc_package = package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        vec!["fixture-helper"],
    );
    assert!(
        risk_fixture_invokes(&vendor_root, std::slice::from_ref(&proc_package), "fixture_proc::inject!();\n"),
        "vendor submodule"
    );
    let _ = fs::remove_dir_all(&vendor_root);

    let escape_root = temp_root("escape-dep");
    write_file(
        &escape_root,
        "crates/proc/src/lib.rs",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { TokenStream::new() }\n",
    );
    write_file(
        &escape_root,
        "crates/proc/Cargo.toml",
        "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n[dependencies]\nfixture-helper = { path = \"../../../helper-outside\" }\n",
    );
    let proc_package = package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        vec!["fixture-helper"],
    );
    let sources = fixture_sources(&escape_root);
    assert!(collect_proc_macro_risks(&escape_root, std::slice::from_ref(&proc_package), &sources).is_err());
    let _ = fs::remove_dir_all(&escape_root);

    let excluded_root = temp_root("excluded-proc");
    write_file(
        &excluded_root,
        "crates/consumer/src/lib.rs",
        "fixture_proc::inject!();\npub fn lib() {}\n",
    );
    write_file(
        &excluded_root,
        "crates/consumer/Cargo.toml",
        "[package]\nname = \"fixture-consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nfixture-proc = { path = \"../proc\" }\n",
    );
    write_file(
        &excluded_root,
        "crates/proc/src/lib.rs",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#.parse().expect(\"ok\") }\n",
    );
    write_file(
        &excluded_root,
        "crates/proc/Cargo.toml",
        "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n",
    );
    let consumer = package(
        "crates/consumer",
        "fixture-consumer",
        "crates/consumer/src/lib.rs",
        "lib",
        vec!["fixture-proc"],
    );
    assert!(
        risk_fixture_invokes(&excluded_root, std::slice::from_ref(&consumer), "fixture_proc::inject!();\n"),
        "excluded proc-macro dependency"
    );
    let _ = fs::remove_dir_all(&excluded_root);
}

#[test]
fn allowlist_digest_covers_full_crate_surface_and_rejects_build_scripts() {
    let root = temp_root("allowlist-digest");
    write_file(
        &root,
        "crates/macros/Cargo.toml",
        "[package]\nname = \"fixture-macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&root, "crates/macros/src/lib.rs", "pub fn expand() {}\n");
    assert_eq!(crate_trust_digest(&root, "crates/macros").as_deref(), Some("dec8f16ac205e98e"));
    write_file(&root, "crates/macros/build.rs", "fn main() {}\n");
    assert_eq!(crate_trust_digest(&root, "crates/macros"), None);
    fs::remove_file(root.join("crates/macros/build.rs")).expect("remove build script");
    let baseline = crate_trust_digest(&root, "crates/macros").expect("digest");
    write_file(&root, "crates/macros/tests/extra.rs", "fn extra() {}\n");
    let added = crate_trust_digest(&root, "crates/macros").expect("digest");
    assert_ne!(baseline, added);
    fs::remove_file(root.join("crates/macros/tests/extra.rs")).expect("remove extra source");
    write_file(
        &root,
        "crates/macros/Cargo.toml",
        "[package]\nname = \"fixture-macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build-script.rs\"\n",
    );
    write_file(&root, "crates/macros/build-script.rs", "fn main() {}\n");
    assert_eq!(crate_trust_digest(&root, "crates/macros"), None);
    let _ = fs::remove_dir_all(&root);
}
