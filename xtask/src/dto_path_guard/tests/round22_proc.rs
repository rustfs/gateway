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

//! Regression tests for the nineteenth adversarial review round.
//!
//! Responsible for: fragmented token-stream assembly (chain/flat_map/extend/collect/array/vec),
//! constructor fn-item sentinels behind casts and block wrappers, identity passthrough of input
//! parameters, aliased `quote` macro imports with shadow fail-closed, and turbofish collection
//! paths. NOT responsible for: end-to-end Cargo oracle fixtures. Upstream: `proc_macro_*.rs`.
//! Downstream: `cargo test -p xtask`.

use std::fs;
use std::path::Path;

use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::proc_macro_risk::{collect_proc_macro_risks, proc_macro_synthesis_error_with_context};
use super::super::rust_source::tokenize;
use super::support::temp_root;

fn write_file(root: &Path, relative: &str, source: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create fixture parent");
    }
    fs::write(path, source).expect("write fixture file");
}

fn package(crate_rel: &str, name: &str, src_rel: &str, crate_type: &str) -> PackageInfo {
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
        dependency_roots: Vec::new(),
    }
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

fn invokes_proc(label: &str, proc_source: &str) -> bool {
    let root = temp_root(label);
    write_file(&root, "crates/proc/src/lib.rs", proc_source);
    let packages = [package("crates/proc", "fixture-proc", "crates/proc/src/lib.rs", "proc-macro")];
    let sources = fixture_sources(&root);
    let risks = collect_proc_macro_risks(&root, &packages, &sources).expect("collect proc risks");
    let tokens = tokenize("fixture_proc::inject!();\n").expect("tokenize invocation");
    let roots = vec![("fixture_proc".to_string(), "fixture-proc".to_string())];
    let result =
        proc_macro_synthesis_error_with_context(&tokens, &risks, &roots, Some(false), Some("fixture-consumer")).is_some();
    let _ = fs::remove_dir_all(&root);
    result
}

fn proc_fn(body: &str) -> String {
    format!("use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {{\n{body}\n}}\n")
}

fn token_head() -> &'static str {
    "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, TokenStream, TokenTree};\n"
}

#[test]
fn proc_macro_fragmented_token_stream_assembly_fails_closed() {
    let extend_attack = format!(
        "{}fn wrap(ts: TokenStream) -> TokenStream {{ ts }}\nfn assemble() -> TokenStream {{\nlet mut ts = TokenStream::new();\nts.extend(\"#\".parse::<TokenStream>().unwrap());\nts.extend([TokenTree::Group(Group::new(Delimiter::Bracket, \"path = \\\"../../../outside.rs\\\"\".parse::<TokenStream>().unwrap()))]);\nts.extend(\"mod pwn;\".parse::<TokenStream>().unwrap());\nwrap(ts)\n}}\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{ assemble() }}\n",
        token_head()
    );
    let extend_direct = format!(
        "{}#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\nlet mut ts = TokenStream::new();\nts.extend(\"#\".parse::<TokenStream>().unwrap());\nts.extend(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\".parse::<TokenStream>().unwrap());\nTokenStream::from_iter(ts.into_iter())\n}}\n",
        token_head()
    );
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "chain",
            proc_fn(
                "\"#\".parse::<TokenStream>().unwrap().into_iter().chain(\"[path = \\\"../../../outside.rs\\\"] mod pwn;\".parse::<TokenStream>().unwrap()).collect()",
            ),
            true,
        ),
        (
            "flat_map",
            proc_fn(
                "\"#\".parse::<TokenStream>().unwrap().into_iter().flat_map(|_| \"[path = \\\"../../../outside.rs\\\"] mod pwn;\".parse::<TokenStream>().unwrap().into_iter()).collect()",
            ),
            true,
        ),
        ("extend helper", extend_attack, true),
        ("extend direct", extend_direct, true),
        (
            "variable chain",
            proc_fn(
                "let a = \"#\".parse::<TokenStream>().unwrap();\nlet b = \"[path = \\\"../../../outside.rs\\\"] mod pwn;\".parse::<TokenStream>().unwrap();\na.into_iter().chain(b).collect()",
            ),
            true,
        ),
        (
            "reassigned variable chain",
            proc_fn(
                "let mut a = \"pub fn ok() {}\".parse::<TokenStream>().unwrap();\na = \"#\".parse::<TokenStream>().unwrap();\na.into_iter().chain(\"pub fn b() {}\".parse::<TokenStream>().unwrap()).collect()",
            ),
            true,
        ),
        (
            "iterator binding chain",
            proc_fn(
                "let a = \"#\".parse::<TokenStream>().unwrap();\nlet it = a.into_iter();\nlet b = \"pub fn ok() {}\".parse::<TokenStream>().unwrap();\nit.chain(b).collect()",
            ),
            true,
        ),
        (
            "array collect",
            proc_fn(
                "let parts = [\"#\".parse::<TokenStream>().unwrap(), \"[path = \\\"../../../outside.rs\\\"] mod pwn;\".parse::<TokenStream>().unwrap()];\nparts.into_iter().collect()",
            ),
            true,
        ),
        (
            "vec collect",
            proc_fn(
                "let parts = vec![\"#\".parse::<TokenStream>().unwrap(), \"[path = \\\"../../../outside.rs\\\"] mod pwn;\".parse::<TokenStream>().unwrap()];\nparts.into_iter().collect()",
            ),
            true,
        ),
        (
            "tainted input extend",
            proc_fn("let mut ts = TokenStream::new();\nts.extend(input.into_iter());\nTokenStream::new()"),
            true,
        ),
        (
            "single risky literal",
            proc_fn("r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#.parse().expect(\"ok\")"),
            true,
        ),
        ("single benign literal", proc_fn("r#\"pub fn ok() {}\"#.parse().expect(\"ok\")"), false),
        (
            "local benign literal",
            proc_fn("let a = \"pub fn ok() {}\";\na.parse().expect(\"ok\")"),
            false,
        ),
        (
            "benign extend complete item",
            proc_fn(
                "let mut ts = TokenStream::new();\nts.extend(\"pub fn ok() {}\".parse::<TokenStream>().unwrap());\nTokenStream::new()",
            ),
            false,
        ),
        (
            "benign variable chain",
            proc_fn(
                "let a = \"pub fn ok() {}\".parse::<TokenStream>().unwrap();\nlet b = \"pub fn ok2() {}\".parse::<TokenStream>().unwrap();\nlet _out = a.into_iter().chain(b).collect::<TokenStream>();\nTokenStream::new()",
            ),
            false,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn proc_macro_constructor_casts_and_blocks_fail_closed() {
    let builder = "let inner: TokenStream = vec![TokenTree::Ident(Ident::new(\"path\", span)), TokenTree::Punct(Punct::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\nvec![TokenTree::Punct(p_new('#', Spacing::Alone)), TokenTree::Group(Group::new(Delimiter::Bracket, inner)), TokenTree::Ident(Ident::new(\"mod\", span)), TokenTree::Ident(Ident::new(\"pwn\", span)), TokenTree::Punct(Punct::new(';', Spacing::Alone))].into_iter().collect()";
    let body = |binding: &str| -> String {
        format!(
            "{}#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\nlet span = proc_macro::Span::call_site();\n{binding}\n{builder}\n}}\n",
            token_head()
        )
    };
    let all_three = format!(
        "{}#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\nlet span = proc_macro::Span::call_site();\nlet id_new = Ident::new as fn(&str, proc_macro::Span) -> Ident;\nlet p_new = Punct::new as fn(char, Spacing) -> Punct;\nlet g_new = Group::new as fn(Delimiter, TokenStream) -> Group;\nlet inner: TokenStream = vec![TokenTree::Ident(id_new(\"path\", span)), TokenTree::Punct(p_new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\nvec![TokenTree::Punct(p_new('#', Spacing::Alone)), TokenTree::Group(g_new(Delimiter::Bracket, inner)), TokenTree::Ident(id_new(\"mod\", span)), TokenTree::Ident(id_new(\"pwn\", span)), TokenTree::Punct(p_new(';', Spacing::Alone))].into_iter().collect()\n}}\n",
        token_head()
    );
    let cases: Vec<(&str, String, bool)> = vec![
        ("bare constructor", body("let p_new = Punct::new;"), true),
        (
            "fn cast",
            body("let p_new = Punct::new as fn(char, Spacing) -> Punct;"),
            true,
        ),
        (
            "unsafe extern cast",
            body("let p_new = Punct::new as unsafe extern \"C\" fn(char, Spacing) -> Punct;"),
            true,
        ),
        ("block wrapper", body("let p_new = { Punct::new };"), true),
        ("paren wrapper", body("let p_new = (Punct::new);"), true),
        ("unsafe block wrapper", body("let p_new = unsafe { Punct::new };"), true),
        (
            "block with cast",
            body("let p_new = { Punct::new as fn(char, Spacing) -> Punct };"),
            true,
        ),
        (
            "typed bare alias",
            body("let p_new: fn(char, Spacing) -> Punct = Punct::new;"),
            true,
        ),
        ("all three casts", all_three, true),
        (
            "benign safe char",
            "use proc_macro::{Punct, Spacing, TokenStream};\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet eq = Punct::new('=', Spacing::Alone);\nlet _ = eq;\nTokenStream::new()\n}\n"
                .to_string(),
            false,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn proc_macro_input_identity_passthrough_forms_stay_benign() {
    let cases: Vec<(&str, String, bool)> = vec![
        ("return input", proc_fn("return input;"), false),
        ("return input.into", proc_fn("return input.into();"), false),
        ("tail input.into", proc_fn("input.into()"), false),
        ("tail input.clone", proc_fn("input.clone()"), false),
        ("return input.clone", proc_fn("return input.clone();"), false),
        ("return clone into", proc_fn("return input.clone().into();"), false),
        ("return TokenStream from", proc_fn("return TokenStream::from(input);"), false),
        ("tail TokenStream from clone", proc_fn("TokenStream::from(input.clone())"), false),
        ("return deref identity", proc_fn("return *&input;"), false),
        (
            "return to_string parse",
            proc_fn("return input.to_string().parse().expect(\"ok\");"),
            true,
        ),
        ("tail to_string", proc_fn("input.to_string()"), true),
        (
            "return format parse",
            proc_fn("return format!(\"{}\", input).parse().expect(\"ok\");"),
            true,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn proc_macro_quote_macro_aliases_are_tracked_and_shadowing_fails_closed() {
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "direct quote",
            proc_fn("let x = quote::quote! { doc = \"ok\" };\nquote::quote! { #[#x] pub fn ok() {} }.into()"),
            false,
        ),
        (
            "alias",
            proc_fn("use quote::quote as q;\nlet x = q! { doc = \"ok\" };\nquote::quote! { #[#x] pub fn ok() {} }.into()"),
            false,
        ),
        (
            "grouped alias",
            proc_fn(
                "use quote::{quote as q, quote_spanned as qs};\nlet x = q! { doc = \"ok\" };\nquote::quote! { #[#x] pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "crate alias path",
            proc_fn("use quote as q;\nlet x = q::quote! { doc = \"ok\" };\nquote::quote! { #[#x] pub fn ok() {} }.into()"),
            false,
        ),
        (
            "alias item tokens",
            proc_fn("use quote::quote as q;\nlet x = q! { pub fn ok() {} };\nquote::quote! { #[#x] pub fn also() {} }.into()"),
            false,
        ),
        (
            "alias repetition collection",
            proc_fn(
                "use quote::quote as q;\nlet items = vec![q! { doc = \"ok\" }];\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "local macro shadow",
            proc_fn(
                "use quote::quote as q;\nmacro_rules! q { ($($t:tt)*) => { $($t)* }; }\nlet x = q! { y };\nquote::quote! { #[#x] pub fn ok() {} }.into()",
            ),
            true,
        ),
        (
            "non-quote import shadow",
            proc_fn(
                "use quote::quote as q;\nuse other::q;\nlet x = q! { doc = \"ok\" };\nquote::quote! { #[#x] pub fn ok() {} }.into()",
            ),
            true,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn proc_macro_turbofish_collections_are_recognized() {
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "vec from_iter turbofish",
            proc_fn(
                "let items = Vec::<proc_macro2::TokenStream>::from_iter([quote::quote! { doc = \"ok\" }]);\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "std vec from_iter turbofish",
            proc_fn(
                "let items = std::vec::Vec::<proc_macro2::TokenStream>::from_iter([quote::quote! { doc = \"ok\" }]);\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "vec new turbofish",
            proc_fn(
                "let items = Vec::<proc_macro2::TokenStream>::new();\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "vec from_iter turbofish unsafe element",
            proc_fn(
                "let items = Vec::<proc_macro2::TokenStream>::from_iter([input.into()]);\nquote::quote! { #( #[#items] )* mod pwn; }.into()",
            ),
            true,
        ),
        (
            "iterator chain turbofish",
            proc_fn(
                "let items = [quote::quote! { doc = \"ok\" }].into_iter().collect::<Vec<_>>();\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}
