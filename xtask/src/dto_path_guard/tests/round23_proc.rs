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

//! Regression tests for the twentieth adversarial review round (proc-macro synthesis).
//!
//! Responsible for: cross-file sentinel merging, constructor wrapper fn items and `format_ident!`,
//! UFCS parse sinks and tail call analysis, push/loop parsed-stream laundering, parse-sink import
//! aliases, inline-module alias owners, delimiter variant aliases, lexical quote alias scoping,
//! and `quote_spanned!` trust with span-prefix stripping. NOT responsible for: end-to-end Cargo
//! oracle fixtures. Upstream: `proc_macro_*.rs`. Downstream: `cargo test -p xtask`.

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

fn invokes_with_extras(label: &str, proc_source: &str, extras: &[(&str, &str)]) -> bool {
    let root = temp_root(label);
    write_file(&root, "crates/proc/src/lib.rs", proc_source);
    for (relative, source) in extras {
        write_file(&root, relative, source);
    }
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

fn invokes_proc(label: &str, proc_source: &str) -> bool {
    invokes_with_extras(label, proc_source, &[])
}

fn proc_fn(body: &str) -> String {
    format!("use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\n{body}\n}}\n")
}

fn token_head() -> &'static str {
    "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, Span, TokenStream, TokenTree};\n"
}

#[test]
fn proc_macro_cross_file_sentinel_signals_merge() {
    let split_all = "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, TokenStream, TokenTree};\n\
mod a;\nmod b;\nmod c;\n\
#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
let inner = TokenStream::from_iter([\n\
TokenTree::Ident(c::ident(\"path\")),\n\
TokenTree::Punct(Punct::new('=', Spacing::Alone)),\n\
TokenTree::Literal(Literal::string(\"../../../outside.rs\")),\n\
]);\n\
TokenStream::from_iter([\n\
TokenTree::Punct(a::hash()),\n\
TokenTree::Group(b::bracket(inner)),\n\
TokenTree::Ident(c::ident(\"mod\")),\n\
TokenTree::Ident(c::ident(\"pwn\")),\n\
TokenTree::Punct(Punct::new(';', Spacing::Alone)),\n\
])\n}\n";
    let a = "use proc_macro::{Punct, Spacing};\npub fn hash() -> Punct { Punct::new('#', Spacing::Alone) }\n";
    let b = "use proc_macro::{Delimiter, Group, TokenStream};\npub fn bracket(_inner: TokenStream) -> Group { Group::new(Delimiter::Bracket, TokenStream::new()) }\n";
    let c = "use proc_macro::{Ident, Span};\npub fn ident(name: &str) -> Ident { Ident::new(name, Span::call_site()) }\n";
    let extras = [
        ("crates/proc/src/a.rs", a),
        ("crates/proc/src/b.rs", b),
        ("crates/proc/src/c.rs", c),
    ];
    assert!(invokes_with_extras("r23-split-all", split_all, &extras), "split hash/bracket/ident");
    let split_pair = "use proc_macro::{Delimiter, Group, Literal, Punct, Spacing, TokenStream, TokenTree};\n\
mod a;\nmod b;\n\
#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
let inner = TokenStream::from_iter([\n\
TokenTree::Literal(Literal::string(\"path = \\\"../../../outside.rs\\\"\")),\n\
]);\n\
TokenStream::from_iter([TokenTree::Punct(a::hash()), TokenTree::Group(b::bracket(inner)), TokenTree::Punct(Punct::new(';', Spacing::Alone))])\n}\n";
    let hash_only = "use proc_macro::{Punct, Spacing};\npub fn hash() -> Punct { Punct::new('#', Spacing::Alone) }\n";
    let bracket_only = "use proc_macro::{Delimiter, Group, TokenStream};\npub fn bracket(_inner: TokenStream) -> Group { Group::new(Delimiter::Bracket, TokenStream::new()) }\n";
    assert!(
        invokes_with_extras(
            "r23-split-pair",
            split_pair,
            &[("crates/proc/src/a.rs", hash_only), ("crates/proc/src/b.rs", bracket_only)],
        ),
        "split hash/bracket"
    );
    let benign = "use proc_macro::{Group, Ident, Punct, Spacing, Span, TokenStream, TokenTree};\n\
mod a;\nmod b;\n\
#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
TokenStream::from_iter([TokenTree::Punct(a::eq()), TokenTree::Group(b::paren()), TokenTree::Ident(Ident::new(\"ok\", Span::call_site()))])\n}\n";
    let eq_only = "use proc_macro::{Punct, Spacing};\npub fn eq() -> Punct { Punct::new('=', Spacing::Alone) }\n";
    let paren_only = "use proc_macro::{Delimiter, Group, TokenStream};\npub fn paren() -> Group { Group::new(Delimiter::Parenthesis, TokenStream::new()) }\n";
    assert!(
        !invokes_with_extras(
            "r23-split-benign",
            benign,
            &[("crates/proc/src/a.rs", eq_only), ("crates/proc/src/b.rs", paren_only)],
        ),
        "benign split constructors stay benign"
    );
}

#[test]
fn proc_macro_constructor_wrappers_and_format_ident() {
    let builder = "let inner: TokenStream = vec![TokenTree::Ident(Ident::new(\"path\", span)), TokenTree::Punct(Punct::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\nvec![TokenTree::Punct(p_new('#', Spacing::Alone)), TokenTree::Group(Group::new(Delimiter::Bracket, inner)), TokenTree::Ident(Ident::new(\"mod\", span)), TokenTree::Ident(Ident::new(\"pwn\", span)), TokenTree::Punct(Punct::new(';', Spacing::Alone))].into_iter().collect()";
    let body = |binding: &str| -> String {
        format!(
            "{}#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\nlet span = Span::call_site();\n{binding}\n{builder}\n}}\n",
            token_head()
        )
    };
    let cases: Vec<(&str, String, bool)> = vec![
        ("ref wrapper", body("let p_new = &Punct::new;"), true),
        ("ref mut wrapper", body("let p_new = &mut Punct::new;"), true),
        ("tuple wrapper", body("let p_new = (Punct::new,);"), true),
        ("array wrapper", body("let p_new = [Punct::new];"), true),
        ("array repeat wrapper", body("let p_new = [Punct::new; 1];"), true),
        ("some unwrap wrapper", body("let p_new = Some(Punct::new).unwrap();"), true),
        ("some expect wrapper", body("let p_new = Some(Punct::new).expect(\"ok\");"), true),
        ("deref box wrapper", body("let p_new = *Box::new(Punct::new);"), true),
        ("box wrapper", body("let p_new = Box::new(Punct::new);"), true),
        ("nested wrapper", body("let p_new = Some(Box::new(Punct::new)).unwrap();"), true),
        (
            "tuple index call",
            body("let pair = (Punct::new,);\nlet p_new = pair.0;"),
            true,
        ),
        (
            "array index call",
            body("let arr = [Punct::new];\nlet p_new = arr[0];"),
            true,
        ),
        (
            "tuple field expression wrapper",
            body("let p_new = (Punct::new,).0;"),
            true,
        ),
        (
            "array index expression wrapper",
            body("let p_new = [Punct::new][0];"),
            true,
        ),
        ("bare control", body("let p_new = Punct::new;"), true),
        (
            "benign safe char",
            "use proc_macro::{Punct, Spacing, TokenStream};\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet eq = Punct::new('=', Spacing::Alone);\nlet arr = [Punct::new];\nlet _ = (eq, arr);\nTokenStream::new()\n}\n"
                .to_string(),
            false,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }

    let format_cases: Vec<(&str, String, bool)> = vec![
        (
            "format ident path literal",
            format!(
                "{}#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\nlet inner = vec![TokenTree::Punct(Punct::new('#', Spacing::Alone)), TokenTree::Ident(quote::format_ident!(\"path\"))];\nTokenStream::from_iter(inner)\n}}\n",
                token_head()
            ),
            true,
        ),
        (
            "format ident alias",
            "use proc_macro::{Punct, Spacing, TokenStream, TokenTree};\nuse quote::format_ident as fi;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet inner = vec![TokenTree::Punct(Punct::new('#', Spacing::Alone)), TokenTree::Ident(fi!(\"mod\"))];\nTokenStream::from_iter(inner)\n}\n".to_string(),
            true,
        ),
        (
            "format ident dynamic",
            "use proc_macro::{Punct, Spacing, TokenStream, TokenTree};\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\nlet inner = vec![TokenTree::Punct(Punct::new('#', Spacing::Alone)), TokenTree::Ident(quote::format_ident!(\"{}\", input))];\nTokenStream::from_iter(inner)\n}\n".to_string(),
            true,
        ),
        (
            "format ident alias via crate alias",
            "use proc_macro::{Punct, Spacing, TokenStream, TokenTree};\nuse quote as q;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet inner = vec![TokenTree::Punct(Punct::new('#', Spacing::Alone)), TokenTree::Ident(q::format_ident!(\"path\"))];\nTokenStream::from_iter(inner)\n}\n".to_string(),
            true,
        ),
        (
            "benign format ident",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet _ = quote::format_ident!(\"ok\");\nTokenStream::new()\n}\n".to_string(),
            false,
        ),
    ];
    for (label, source, expected) in format_cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn proc_macro_ufcs_parse_sinks_and_tail_calls() {
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "ufcs str parse direct",
            proc_fn("str::parse::<TokenStream>(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").unwrap()"),
            true,
        ),
        (
            "ufcs angle parse",
            proc_fn("<str>::parse::<TokenStream>(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").unwrap()"),
            true,
        ),
        (
            "ufcs string parse",
            proc_fn("String::parse(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").unwrap()"),
            true,
        ),
        (
            "ufcs helper param",
            "use proc_macro::TokenStream;\nfn parse_it(s: &str) -> TokenStream { str::parse::<TokenStream>(s).unwrap() }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { parse_it(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\") }\n".to_string(),
            true,
        ),
        (
            "tail helper literal",
            "use proc_macro::TokenStream;\nfn parse_it(_s: &str) -> TokenStream { TokenStream::new() }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { parse_it(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\") }\n".to_string(),
            true,
        ),
        (
            "tail nested helper literal",
            "use proc_macro::TokenStream;\nfn inner(_s: &str) -> TokenStream { TokenStream::new() }\nfn outer(out: TokenStream) -> TokenStream { out }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { outer(inner(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\")) }\n".to_string(),
            true,
        ),
        (
            "method parse control",
            proc_fn("\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\".parse::<TokenStream>().unwrap()"),
            true,
        ),
        (
            "from_str control",
            proc_fn("TokenStream::from_str(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").unwrap()"),
            true,
        ),
        ("benign ufcs safe literal", proc_fn("str::parse::<TokenStream>(\"pub fn ok() {}\").unwrap()"), false),
        (
            "benign helper safe literal",
            "use proc_macro::TokenStream;\nfn parse_it(s: &str) -> TokenStream { TokenStream::new() }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { parse_it(\"pub fn ok() {}\") }\n".to_string(),
            false,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn proc_macro_push_loops_and_tail_helpers() {
    let push_body = |tail: &str| -> String {
        format!(
            "use proc_macro::{{TokenStream, TokenTree}};\nfn pass(out: TokenStream) -> TokenStream {{ out }}\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\nlet a = \"#\".parse::<TokenStream>().unwrap();\nlet b = \"[path = \\\"../../../outside.rs\\\"]\".parse::<TokenStream>().unwrap();\nlet c = \"mod pwn;\".parse::<TokenStream>().unwrap();\nlet mut items: Vec<TokenTree> = Vec::new();\nfor t in a {{ items.push(t); }}\nfor t in b {{ items.push(t); }}\nfor t in c {{ items.push(t); }}\n{tail}\n}}\n"
        )
    };
    let cases: Vec<(&str, String, bool)> = vec![
        ("push for tail", push_body("items.into_iter().collect()"), true),
        ("push pass tail", push_body("pass(items.into_iter().collect())"), true),
        ("push return pass", push_body("return pass(items.into_iter().collect());"), true),
        (
            "push let out tail",
            push_body("let out = items.into_iter().collect::<TokenStream>();\nout"),
            true,
        ),
        (
            "push direct call",
            "use proc_macro::{TokenStream, TokenTree};\nfn pass(out: TokenStream) -> TokenStream { out }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet a = \"#\".parse::<TokenStream>().unwrap();\nlet mut items: Vec<TokenTree> = Vec::new();\nitems.push(a.into_iter().next().unwrap());\npass(items.into_iter().collect())\n}\n".to_string(),
            true,
        ),
        (
            "insert laundering",
            "use proc_macro::{TokenStream, TokenTree};\nfn pass(out: TokenStream) -> TokenStream { out }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet a = \"[path = \\\"../../../outside.rs\\\"]\".parse::<TokenStream>().unwrap();\nlet mut items: Vec<TokenTree> = Vec::new();\nitems.insert(0, a.into_iter().next().unwrap());\npass(items.into_iter().collect())\n}\n".to_string(),
            true,
        ),
        (
            "append laundering",
            "use proc_macro::{TokenStream, TokenTree};\nfn pass(out: TokenStream) -> TokenStream { out }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet a = \"[path = \\\"../../../outside.rs\\\"]\".parse::<TokenStream>().unwrap();\nlet mut src: Vec<TokenTree> = Vec::new();\nsrc.push(a.into_iter().next().unwrap());\nlet mut items: Vec<TokenTree> = Vec::new();\nitems.append(&mut src);\npass(items.into_iter().collect())\n}\n".to_string(),
            true,
        ),
        (
            "splice laundering",
            "use proc_macro::{TokenStream, TokenTree};\nfn pass(out: TokenStream) -> TokenStream { out }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet a = \"[path = \\\"../../../outside.rs\\\"]\".parse::<TokenStream>().unwrap();\nlet mut items: Vec<TokenTree> = Vec::new();\nitems.splice(0..0, a.into_iter());\npass(items.into_iter().collect())\n}\n".to_string(),
            true,
        ),
        (
            "extend_from_slice laundering",
            "use proc_macro::{TokenStream, TokenTree};\nfn pass(out: TokenStream) -> TokenStream { out }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet a = \"[path = \\\"../../../outside.rs\\\"]\".parse::<TokenStream>().unwrap();\nlet piece: Vec<TokenTree> = a.into_iter().collect();\nlet mut items: Vec<TokenTree> = Vec::new();\nitems.extend_from_slice(&piece);\npass(items.into_iter().collect())\n}\n".to_string(),
            true,
        ),
        (
            "benign push loop",
            push_body("pass(items.into_iter().collect())")
                .replace("\"#\"", "\"pub\"")
                .replace("\"[path = \\\"../../../outside.rs\\\"]\"", "\"fn ok() {}\"")
                .replace("\"mod pwn;\"", "\"fn ok2() {}\""),
            false,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn proc_macro_parse_sink_import_aliases() {
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "parse str alias",
            "use proc_macro::TokenStream;\nuse quote::ToTokens;\nuse syn::parse_str as ps;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { ps::<syn::Item>(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").unwrap().to_token_stream().into() }\n".to_string(),
            true,
        ),
        (
            "parse2 alias",
            "use proc_macro::TokenStream;\nuse syn::parse2 as p2;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { p2::<syn::Item>(input).unwrap().into() }\n".to_string(),
            true,
        ),
        (
            "parse macro input alias",
            "use proc_macro::TokenStream;\nuse syn::parse_macro_input as pmi;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { let item = pmi!(input as syn::Item); quote::quote! { #item }.into() }\n".to_string(),
            true,
        ),
        (
            "direct parse macro input",
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { let item = syn::parse_macro_input!(input as syn::Item); quote::quote! { #item }.into() }\n".to_string(),
            true,
        ),
        (
            "from_str alias",
            "use proc_macro::TokenStream;\nuse std::str::FromStr as Parse;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { Parse::from_str(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").unwrap() }\n".to_string(),
            true,
        ),
        (
            "direct control",
            "use proc_macro::TokenStream;\nuse quote::ToTokens;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { syn::parse_str::<syn::Item>(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").unwrap().to_token_stream().into() }\n".to_string(),
            true,
        ),
        (
            "bound fn item control",
            "use proc_macro::TokenStream;\nuse quote::ToTokens;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { let parse = syn::parse_str::<syn::Item>; parse(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").unwrap().to_token_stream().into() }\n".to_string(),
            true,
        ),
        (
            "benign parse str alias",
            "use proc_macro::TokenStream;\nuse quote::ToTokens;\nuse syn::parse_str as ps;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { ps::<syn::Item>(\"pub fn ok() {}\").unwrap().to_token_stream().into() }\n".to_string(),
            false,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn proc_macro_inline_module_token_aliases_known_owner() {
    let source = "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, Span, TokenStream, TokenTree};\n\
mod m {\n\
use proc_macro::{Punct as Vec, Spacing as S};\n\
pub fn hash() -> proc_macro::Punct { Vec::new('#', S::Alone) }\n\
use proc_macro::Ident as String;\n\
pub fn mk_ident(name: &str) -> proc_macro::Ident { String::new(name, proc_macro::Span::call_site()) }\n\
}\n\
#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
let span = Span::call_site();\n\
let inner: TokenStream = vec![TokenTree::Ident(m::mk_ident(\"path\")), TokenTree::Punct(Punct::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\n\
vec![TokenTree::Punct(m::hash()), TokenTree::Group(Group::new(Delimiter::Bracket, inner)), TokenTree::Ident(m::mk_ident(\"mod\")), TokenTree::Ident(m::mk_ident(\"pwn\")), TokenTree::Punct(Punct::new(';', Spacing::Alone))].into_iter().collect()\n\
}\n";
    assert!(invokes_proc("r23-inline-known", source), "inline alias named Vec/String");
    let unknown_names = source
        .replace("as Vec", "as Px")
        .replace("Vec::new", "Px::new")
        .replace("as String", "as Id")
        .replace("String::new", "Id::new");
    assert!(
        invokes_proc("r23-inline-unknown", &unknown_names),
        "unknown inline alias names fail closed"
    );
    let benign = "use proc_macro::{TokenStream, TokenStream as Other};\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet v: Vec<u8> = Vec::new();\nlet s = String::new();\nlet _ = (v, s, Other::new());\nTokenStream::new()\n}\n";
    assert!(!invokes_proc("r23-inline-benign", benign), "regular Vec/String constructors stay benign");
}

#[test]
fn proc_macro_delimiter_aliases_and_fail_closed() {
    let hash_group = |imports: &str, delimiter: &str, expect_ident: bool| -> String {
        let ident_part = if expect_ident {
            "let ident = Ident::new(\"path\", span);\n"
        } else {
            ""
        };
        let ident_use = if expect_ident {
            "TokenTree::Ident(Ident::new(\"x\", span)), "
        } else {
            ""
        };
        format!(
            "use proc_macro::{{Delimiter, Group, Ident, Literal, Punct, Spacing, Span, TokenStream, TokenTree}};\n{imports}\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\nlet span = Span::call_site();\n{ident_part}let inner = TokenStream::new();\nvec![{ident_use}TokenTree::Punct(Punct::new('#', Spacing::Alone)), TokenTree::Group(Group::new({delimiter}, inner))].into_iter().collect()\n}}\n"
        )
    };
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "proc_macro bracket alias",
            hash_group("use proc_macro::Delimiter::Bracket as Brace;", "Brace", false),
            true,
        ),
        (
            "proc_macro2 bracket alias",
            hash_group("use proc_macro2::Delimiter::Bracket as Brace;", "Brace", false),
            true,
        ),
        ("glob bracket", hash_group("use proc_macro::Delimiter::*;", "Bracket", false), true),
        (
            "const bracket binding",
            hash_group("const BR: Delimiter = Delimiter::Bracket;", "BR", false),
            true,
        ),
        (
            "local let bracket binding",
            hash_group("use proc_macro::Delimiter;", "delimiter", false).replace(
                "let inner = TokenStream::new();",
                "let delimiter = Delimiter::Bracket;\nlet inner = TokenStream::new();",
            ),
            true,
        ),
        (
            "real bracket control",
            hash_group("use proc_macro::Delimiter;", "Delimiter::Bracket", false),
            true,
        ),
        (
            "real brace benign",
            hash_group("use proc_macro::Delimiter;", "Delimiter::Brace", false),
            false,
        ),
        (
            "real parenthesis benign",
            hash_group("use proc_macro::Delimiter;", "Delimiter::Parenthesis", false),
            false,
        ),
        (
            "real none benign",
            hash_group("use proc_macro::Delimiter;", "Delimiter::None", false),
            false,
        ),
        (
            "const brace benign",
            hash_group("const BR: Delimiter = Delimiter::Brace;", "BR", false),
            false,
        ),
        (
            "unknown delimiter fails closed",
            hash_group("fn make() -> Delimiter { Delimiter::Brace }", "make()", false)
                .replace(
                    "let inner = TokenStream::new();",
                    "let delimiter = make();\nlet inner = TokenStream::new();",
                )
                .replace("Group::new(make()", "Group::new(delimiter"),
            true,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn proc_macro_quote_alias_lexical_scoping() {
    let shadow_after = "use proc_macro::TokenStream;\n\
mod b {\n\
macro_rules! q { () => {}; }\n\
pub fn other() { q!(); }\n\
}\n\
mod a {\n\
use quote::quote as q;\n\
pub fn safe() -> proc_macro2::TokenStream {\n\
let x = q! { doc = \"ok\" };\n\
quote::quote! { #[#x] pub fn ok() {} }\n\
}\n\
}\n\
#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { a::safe().into() }\n";
    assert!(
        !invokes_proc("r23-quote-shadow-after", shadow_after),
        "sibling module shadow does not leak"
    );
    let fn_local = "use proc_macro::TokenStream;\n\
fn helper() {\n\
macro_rules! q { () => {}; }\n\
q!();\n\
}\n\
fn safe() -> proc_macro2::TokenStream {\n\
use quote::quote as q;\n\
let x = q! { doc = \"ok\" };\n\
quote::quote! { #[#x] pub fn ok() {} }\n\
}\n\
#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { safe().into() }\n";
    assert!(!invokes_proc("r23-quote-fn-shadow", fn_local), "unrelated fn shadow does not leak");
    let before = "use proc_macro::TokenStream;\n\
mod a {\n\
use quote::quote as q;\n\
pub fn safe() -> proc_macro2::TokenStream {\n\
let x = q! { doc = \"ok\" };\n\
quote::quote! { #[#x] pub fn ok() {} }\n\
}\n\
}\n\
mod b {\n\
macro_rules! q { () => {}; }\n\
pub fn other() { q!(); }\n\
}\n\
#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { a::safe().into() }\n";
    assert!(!invokes_proc("r23-quote-before", before), "alias before sibling shadow stays benign");
    let block_shadow = "use proc_macro::TokenStream;\n\
#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
use quote::quote as q;\n\
{ macro_rules! q { () => {}; } q!(); }\n\
let x = q! { doc = \"ok\" };\n\
quote::quote! { #[#x] pub fn ok() {} }.into()\n\
}\n";
    assert!(!invokes_proc("r23-quote-block-shadow", block_shadow), "nested block shadow restores");
    let same_scope = "use proc_macro::TokenStream;\n\
#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
use quote::quote as q;\n\
macro_rules! q { ($($t:tt)*) => { $($t)* }; }\n\
let x = q! { y };\n\
quote::quote! { #[#x] pub fn ok() {} }.into()\n\
}\n";
    assert!(invokes_proc("r23-quote-same-scope-shadow", same_scope), "same-scope shadow fails closed");
    let import_shadow = "use proc_macro::TokenStream;\n\
#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n\
use quote::quote as q;\n\
use other::q;\n\
let x = q! { doc = \"ok\" };\n\
quote::quote! { #[#x] pub fn ok() {} }.into()\n\
}\n";
    assert!(
        invokes_proc("r23-quote-import-shadow", import_shadow),
        "non-quote import shadow fails closed"
    );
}

#[test]
fn proc_macro_quote_spanned_trust_and_unsafe() {
    let direct = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet span = proc_macro2::Span::call_site();\nlet x = quote::quote_spanned! { span => doc = \"ok\" };\nquote::quote! { #[#x] pub fn ok() {} }.into()\n}\n";
    assert!(!invokes_proc("r23-spanned-direct", direct), "direct quote_spanned benign");
    let alias = "use proc_macro::TokenStream;\nuse quote::quote_spanned as qs;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet span = proc_macro2::Span::call_site();\nlet x = qs! { span => doc = \"ok\" };\nquote::quote! { #[#x] pub fn ok() {} }.into()\n}\n";
    assert!(!invokes_proc("r23-spanned-alias", alias), "aliased quote_spanned benign");
    let path_span = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet path = proc_macro2::Span::call_site();\nlet x = quote::quote_spanned! { path => doc = \"ok\" };\nquote::quote! { #[#x] pub fn ok() {} }.into()\n}\n";
    assert!(
        !invokes_proc("r23-spanned-path-var", path_span),
        "span expression var named path is stripped"
    );
    let unsafe_template = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet span = proc_macro2::Span::call_site();\nlet x = quote::quote_spanned! { span => #[path = \"../../../outside.rs\"] mod pwn; };\nquote::quote! { #x }.into()\n}\n";
    assert!(
        invokes_proc("r23-spanned-unsafe-template", unsafe_template),
        "unsafe quote_spanned template rejected"
    );
    let dynamic = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\nlet span = proc_macro2::Span::call_site();\nlet x = quote::quote_spanned! { span => #input };\nquote::quote! { #[#x] pub fn ok() {} }.into()\n}\n";
    assert!(
        invokes_proc("r23-spanned-dynamic", dynamic),
        "dynamic quote_spanned interpolation rejected"
    );
    let alias_unsafe = "use proc_macro::TokenStream;\nuse quote::quote_spanned as qs;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\nlet span = proc_macro2::Span::call_site();\nlet x = qs! { span => #input };\nquote::quote! { #x }.into()\n}\n";
    assert!(
        invokes_proc("r23-spanned-alias-dynamic", alias_unsafe),
        "aliased dynamic quote_spanned rejected"
    );
    let control = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet x = quote::quote! { doc = \"ok\" };\nquote::quote! { #[#x] pub fn ok() {} }.into()\n}\n";
    assert!(!invokes_proc("r23-quote-direct-control", control), "direct quote control benign");
}
