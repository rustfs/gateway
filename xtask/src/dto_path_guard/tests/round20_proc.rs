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

//! Regression tests for the eighteenth adversarial review round.
//!
//! Responsible for: structural `[[array-of-tables]]` TOML parsing and valid manifest forms,
//! mutator invalidation and benign safe insertions, token aliases through inline/path-renamed
//! modules plus unresolved-owner fail-closed handling, `Punct::new` sentinel chars, macro_rules
//! metavariable and control-flow taint propagation, dev-dependency alias/package keys, return
//! passthrough, benign conditional/iterator/destructuring safety, and read-only out-of-repo
//! proc-macro dependency auditing. NOT responsible for: end-to-end Cargo oracle fixtures. Upstream:
//! `toml_lite.rs`, `proc_macro_*.rs`. Downstream: `cargo test -p xtask`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::package_scan::{PackageInfo, TargetInfo};
use super::super::proc_macro_deps::manifest_dev_only_dependency_pairs;
use super::super::proc_macro_risk::{
    collect_proc_macro_risks, package_proc_macro_roots, proc_macro_synthesis_error_with_context,
};
use super::super::rust_source::tokenize;
use super::super::toml_lite::{self, TomlValue};

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round20-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round20 temp root");
    root
}

fn write_file(root: &Path, relative: &str, source: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create fixture parent");
    }
    fs::write(path, source).expect("write fixture file");
}

fn package(crate_rel: &str, name: &str, src_rel: &str, crate_type: &str, dependency_roots: Vec<(&str, &str)>) -> PackageInfo {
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
        dependency_roots: dependency_roots
            .into_iter()
            .map(|(alias, name)| (alias.to_string(), name.to_string()))
            .collect(),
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
fn toml_lite_array_tables_and_valid_manifest_forms() {
    let text = concat!(
        "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\n",
        "[[test]]\nname = \"t\"\npath = \"tests/t.rs\"\nnote = '\"\"\"'\n",
        "[[bin]]\nname = \"b\"\npath = \"src/main.rs\"\n",
        "[[example]]\nname = \"e\"\n",
        "[[bench]]\nname = \"bench\"\n",
        "[lib]\nproc-macro = true\n",
        "[dependencies]\noutside-evil = { path = \"../../../../escapecrate\" }\n",
        "[[workspace.metadata.tool]]\nname = \"first\"\nnote = '\"\"\"'\n",
        "[[workspace.metadata.tool]]\nname = \"second\"\n",
        "stamp = 2024-01-01 12:00:00Z\n",
        "text = \"\"\"\nline one   \\   \nline two\n\"\"\"\n",
        "[[workspace.metadata.tool.entry]]\nkey = \"nested\"\n",
    );
    let table = toml_lite::parse(text).expect("parse array tables");
    assert_eq!(toml_lite::lookup(&table, &["lib", "proc-macro"]).and_then(TomlValue::as_bool), Some(true));
    assert_eq!(
        toml_lite::lookup(&table, &["dependencies", "outside-evil", "path"]).and_then(TomlValue::as_str),
        Some("../../../../escapecrate")
    );
    assert_eq!(
        toml_lite::lookup(&table, &["package", "name"]).and_then(TomlValue::as_str),
        Some("fixture-proc")
    );
    let tools = table
        .get_table("workspace")
        .and_then(|workspace| workspace.get_table("metadata"))
        .and_then(|metadata| metadata.get("tool"))
        .and_then(|value| match value {
            TomlValue::Array(items) => Some(items),
            _ => None,
        })
        .expect("workspace metadata tool array");
    assert_eq!(tools.len(), 2, "second array table element appended");
    let first = tools[0].as_table().expect("first table");
    assert_eq!(first.get_str("name"), Some("first"));
    assert_eq!(first.get_str("note"), Some("\"\"\""), "literal triple quote stays inside a value");
    let second = tools[1].as_table().expect("second table");
    assert_eq!(second.get_str("name"), Some("second"));
    let entries = second
        .get("entry")
        .and_then(|value| match value {
            TomlValue::Array(items) => Some(items),
            _ => None,
        })
        .expect("nested array table under last element");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].as_table().and_then(|entry| entry.get_str("key")), Some("nested"));
    let stamp = second.get("stamp");
    assert!(matches!(stamp, Some(TomlValue::Other)), "{stamp:?}");
    assert_eq!(second.get_str("text"), Some("line one   line two\n"));
    assert_eq!(
        toml_lite::lookup(&table, &["test", "note"]).and_then(TomlValue::as_str),
        None,
        "array elements are not lookup-table children"
    );
    assert!(
        toml_lite::parse("[[items]]\nname = \"x\"\n[items]\nvalue = 1\n").is_err(),
        "table header conflicting with array table fails"
    );
}

#[test]
fn proc_macro_mutators_invalidate_taint_and_keep_safe_inserts() {
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "write_str",
            proc_fn(
                "use std::fmt::Write;\nlet mut s = String::new();\ns.write_str(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\").unwrap();\ns.parse().expect(\"ok\")",
            ),
            true,
        ),
        (
            "write_char",
            proc_fn(
                "use std::fmt::Write;\nlet mut s = String::new();\nfor c in \"#[path = \\\"../../../outside.rs\\\"] mod pwn;\".chars() { s.write_char(c).unwrap(); }\ns.parse().expect(\"ok\")",
            ),
            true,
        ),
        (
            "as_mut_str",
            proc_fn(
                "let mut s = String::new();\ns.as_mut_str().replace_range(0..0, \"#[path = \\\"../../../outside.rs\\\"] mod pwn;\");\ns.parse().expect(\"ok\")",
            ),
            true,
        ),
        (
            "splice",
            proc_fn(
                "let mut items = vec![quote::quote! { doc = \"ok\" }];\nitems.splice(0..0, [input.into()]);\nquote::quote! { #( #[#items] )* mod pwn; }.into()",
            ),
            true,
        ),
        (
            "iter_mut loop",
            proc_fn(
                "let mut items = vec![quote::quote! { doc = \"ok\" }];\nfor slot in items.iter_mut() { *slot = input.into(); }\nquote::quote! { #( #[#items] )* mod pwn; }.into()",
            ),
            true,
        ),
        (
            "iter_mut alias loop",
            proc_fn(
                "let mut items = vec![quote::quote! { doc = \"ok\" }];\nlet alias = items.iter_mut();\nfor slot in alias { *slot = input.into(); }\nquote::quote! { #( #[#items] )* mod pwn; }.into()",
            ),
            true,
        ),
        (
            "as_mut_slice assignment",
            proc_fn(
                "let mut items = vec![quote::quote! { doc = \"ok\" }];\nitems.as_mut_slice()[0] = input.into();\nquote::quote! { #( #[#items] )* mod pwn; }.into()",
            ),
            true,
        ),
        (
            "clone_from tainted",
            proc_fn(
                "let mut items = vec![quote::quote! { doc = \"ok\" }];\nlet src = vec![input.into()];\nitems.clone_from(&src);\nquote::quote! { #( #[#items] )* mod pwn; }.into()",
            ),
            true,
        ),
        (
            "clone_from element",
            proc_fn(
                "let mut items = vec![quote::quote! { doc = \"ok\" }];\nitems[0].clone_from(&input);\nquote::quote! { #( #[#items] )* mod pwn; }.into()",
            ),
            true,
        ),
        (
            "unknown method on tracked receiver",
            proc_fn(
                "let mut s = String::new();\ns.mystery_mutation(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\");\ns.parse().expect(\"ok\")",
            ),
            true,
        ),
        (
            "benign append safe",
            proc_fn(
                "let mut items = vec![quote::quote! { doc = \"ok\" }];\nlet mut src = vec![quote::quote! { doc = \"ok\" }];\nitems.append(&mut src);\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "benign insert safe",
            proc_fn(
                "let mut items = vec![quote::quote! { doc = \"ok\" }];\nitems.insert(0, quote::quote! { doc = \"ok\" });\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "benign extend once",
            proc_fn(
                "let mut items = vec![quote::quote! { doc = \"ok\" }];\nitems.extend(std::iter::once(quote::quote! { doc = \"ok\" }));\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "benign write_str safe",
            proc_fn(
                "use std::fmt::Write;\nlet mut s = String::new();\ns.write_str(\"pub fn ok() {}\").unwrap();\ns.parse().expect(\"ok\")",
            ),
            false,
        ),
        (
            "benign clone_from safe",
            proc_fn(
                "let mut items = vec![quote::quote! { doc = \"ok\" }];\nlet src = vec![quote::quote! { doc = \"ok\" }];\nitems.clone_from(&src);\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn proc_macro_token_aliases_support_inline_and_path_modules() {
    let token_body = "let span = proc_macro::Span::call_site();\nlet inner: TokenStream = vec![TokenTree::Ident(I::new(\"path\", span)), TokenTree::Punct(P::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\nvec![TokenTree::Punct(P::new('#', Spacing::Alone)), TokenTree::Group(G::new(Delimiter::Bracket, inner)), TokenTree::Ident(I::new(\"mod\", span)), TokenTree::Ident(I::new(\"pwn\", span))].into_iter().collect()";
    let inline = format!(
        "use proc_macro::TokenStream;\nmod pm {{ pub use proc_macro::{{Ident, Punct, Group, Delimiter, Spacing, TokenTree, Literal}}; }}\nuse pm::Ident as I;\nuse pm::Punct as P;\nuse pm::Group as G;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\n{token_body}\n}}\n"
    );
    assert!(invokes_proc("inline-mod-alias", &inline), "inline module aliases");
    let type_alias = format!(
        "use proc_macro::TokenStream;\nmod pm {{ pub use proc_macro::{{Ident, Punct, Group, Delimiter, Spacing, TokenTree, Literal}}; }}\ntype I = pm::Ident;\ntype P = pm::Punct;\ntype G = pm::Group;\nuse proc_macro::Spacing;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\n{token_body}\n}}\n"
    );
    assert!(invokes_proc("type-alias-inline-mod", &type_alias), "type alias through inline module");
    let path_renamed = format!(
        "use proc_macro::TokenStream;\n#[path = \"aliases.rs\"]\nmod tok;\nuse crate::tok::{{BaseGroup as G, BaseIdent as I, BasePunct as P}};\nuse proc_macro::Spacing;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\n{token_body}\n}}\n"
    );
    assert!(
        invokes_with_extras(
            "path-renamed-alias",
            &path_renamed,
            &[(
                "crates/proc/src/aliases.rs",
                "pub use proc_macro::{Ident as BaseIdent, Punct as BasePunct, Group as BaseGroup};\n"
            )],
            "fixture_proc::inject!();\n",
        ),
        "path-renamed module aliases"
    );
    let unresolved_owner = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet _ = Mystery::new(\"value\");\nTokenStream::new()\n}\n";
    assert!(
        invokes_proc("unresolved-owner-new", unresolved_owner),
        "unresolved ::new owner fails closed"
    );
    let safe_owner = "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet s = String::new();\nlet _ = s;\nTokenStream::new()\n}\n";
    assert!(!invokes_proc("known-owner-new", safe_owner), "known standard ::new owner stays benign");
}

#[test]
fn proc_macro_punct_sentinels_fail_closed() {
    let token_head =
        "use proc_macro::TokenStream;\nuse proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, TokenTree};\n";
    let builder = "let inner: TokenStream = vec![TokenTree::Ident(Ident::new(\"path\", span)), TokenTree::Punct(Punct::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\nvec![TokenTree::Punct(hash), TokenTree::Group(Group::new(Delimiter::Bracket, inner)), TokenTree::Ident(Ident::new(\"mod\", span)), TokenTree::Ident(Ident::new(\"pwn\", span))].into_iter().collect()";
    let unknown_char = format!(
        "{token_head}#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\nlet span = proc_macro::Span::call_site();\nlet c = String::from(\"#\").chars().next().unwrap();\nlet hash = Punct::new(c, Spacing::Alone);\n{builder}\n}}\n"
    );
    assert!(invokes_proc("punct-unknown-char", &unknown_char), "unknown char value records punct hash");
    let fn_param = format!(
        "{token_head}fn mk_hash(c: char, s: Spacing) -> Punct {{ Punct::new(c, s) }}\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\nlet span = proc_macro::Span::call_site();\nlet hash = mk_hash('#', Spacing::Alone);\n{builder}\n}}\n"
    );
    assert!(invokes_proc("punct-fn-param", &fn_param), "parameter char records punct hash");
    let known_char = format!(
        "{token_head}#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {{\nlet equals = Punct::new('=', Spacing::Alone);\nlet _ = equals;\nTokenStream::new()\n}}\n"
    );
    assert!(!invokes_proc("punct-known-char", &known_char), "single-char non-hash punct stays benign");
}

#[test]
fn proc_macro_macro_rules_and_control_flow_taint() {
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "macro_rules metavariable interpolation",
            "use proc_macro::TokenStream;\nmacro_rules! q { ($v:ident) => { quote::quote! { #$v } }; }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\nlet t = TokenStream::new();\nq!(t).into()\n}\n".to_string(),
            true,
        ),
        (
            "macro_rules input interpolation",
            "use proc_macro::TokenStream;\nmacro_rules! q { ($v:ident) => { quote::quote! { #$v } }; }\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\nq!(input).into()\n}\n".to_string(),
            true,
        ),
        (
            "let if unknown builder",
            "fn make() -> proc_macro::TokenStream { proc_macro::TokenStream::new() }\n".to_string()
                + &proc_fn("let t = if true { make() } else { make() };\nquote::quote! { #t }.into()"),
            true,
        ),
        (
            "let match unknown builder",
            "fn make() -> proc_macro::TokenStream { proc_macro::TokenStream::new() }\n".to_string()
                + &proc_fn("let t = match true { true => make(), false => make() };\nquote::quote! { #t }.into()"),
            true,
        ),
        (
            "let closure interpolation",
            proc_fn("let t = |s: &str| s.parse::<TokenStream>().unwrap();\nquote::quote! { #t }.into()"),
            true,
        ),
        (
            "let quote rhs unknown interpolation",
            "fn make() -> proc_macro::TokenStream { proc_macro::TokenStream::new() }\n".to_string()
                + &proc_fn("let t = make();\nlet q = quote::quote! { #t };\nq.into()"),
            true,
        ),
        (
            "while let input taint",
            proc_fn("let mut it = input.into_iter();\nwhile let Some(x) = it.next() { return quote::quote! { #x }.into(); }\nTokenStream::new()"),
            true,
        ),
        (
            "if let input taint",
            proc_fn("let mut it = input.into_iter();\nif let Some(x) = it.next() { return quote::quote! { #x }.into(); }\nTokenStream::new()"),
            true,
        ),
        (
            "for input taint",
            proc_fn("for x in input.into_iter() {\nreturn quote::quote! { #x }.into();\n}\nTokenStream::new()"),
            true,
        ),
        (
            "benign while let diagnostics",
            proc_fn("let v = vec![1];\nlet mut it = v.iter();\nwhile let Some(n) = it.next() { let _ = n; }\nTokenStream::new()"),
            false,
        ),
        (
            "benign for over safe attrs",
            proc_fn("let items = vec![quote::quote! { doc = \"ok\" }];\nfor x in items.iter() { let _ = quote::quote! { #x }; }\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()"),
            false,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

#[test]
fn proc_macro_return_and_benign_collection_forms() {
    let cases: Vec<(&str, String, bool)> = vec![
        ("return input", proc_fn("return input;"), false),
        ("let then return input", proc_fn("let out = input;\nreturn out;"), false),
        (
            "return branch",
            proc_fn("if input.is_empty() { return TokenStream::new(); }\nreturn input;"),
            false,
        ),
        (
            "return transformed input",
            proc_fn("return input.to_string().parse().expect(\"ok\");"),
            true,
        ),
        (
            "if attrs",
            proc_fn(
                "let items = if true { vec![quote::quote! { doc = \"ok\" }] } else { vec![quote::quote! { doc = \"ok\" }] };\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "match attrs",
            proc_fn(
                "let items = match true { true => vec![quote::quote! { doc = \"ok\" }], false => vec![quote::quote! { doc = \"ok\" }] };\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "if unsafe branch",
            proc_fn(
                "let items = if true { vec![quote::quote! { doc = \"ok\" }] } else { vec![input.into()] };\nquote::quote! { #( #[#items] )* mod pwn; }.into()",
            ),
            true,
        ),
        (
            "from_iter attrs",
            proc_fn(
                "let items = Vec::from_iter([quote::quote! { doc = \"ok\" }]);\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "iterator chain attrs",
            proc_fn(
                "let items: Vec<_> = [quote::quote! { doc = \"ok\" }].into_iter().collect();\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "iterator chain turbofish attrs",
            proc_fn(
                "let items = [quote::quote! { doc = \"ok\" }].into_iter().collect::<Vec<_>>();\nquote::quote! { #( #[#items] )* pub fn ok() {} }.into()",
            ),
            false,
        ),
        (
            "from_iter unsafe element",
            proc_fn("let items = Vec::from_iter([input.into()]);\nquote::quote! { #( #[#items] )* mod pwn; }.into()"),
            true,
        ),
        (
            "tuple pattern safe parse",
            proc_fn("let (a, _b) = (String::from(\"pub fn ok() {}\"), 1);\na.parse().expect(\"ok\")"),
            false,
        ),
        (
            "slice pattern safe parse",
            proc_fn("let items = [String::from(\"pub fn ok() {}\")];\nlet [a] = items;\na.parse().expect(\"ok\")"),
            false,
        ),
        (
            "struct pattern safe parse",
            proc_fn(
                "struct Holder { a: String }\nlet holder = Holder { a: String::from(\"pub fn ok() {}\") };\nlet Holder { a } = holder;\na.parse().expect(\"ok\")",
            ),
            false,
        ),
        (
            "struct pattern safe field with tainted sibling",
            proc_fn(
                "struct Holder { a: String, b: String }\nlet holder = Holder { a: String::from(\"pub fn ok() {}\"), b: input.to_string() };\nlet Holder { a, b: _ } = holder;\na.parse().expect(\"ok\")",
            ),
            false,
        ),
        (
            "tuple pattern tainted binding",
            proc_fn("let (a, _b) = (input.to_string(), 0);\na.parse().expect(\"ok\")"),
            true,
        ),
        (
            "nested tuple pattern safe parse",
            proc_fn(
                "let (a, (b, _c)) = (String::from(\"pub fn ok() {}\"), (String::from(\"pub fn ok2() {}\"), 1));\nb.parse().expect(\"ok\")",
            ),
            false,
        ),
        (
            "struct pattern tainted bound field",
            proc_fn(
                "struct Holder { a: String, b: String }\nlet holder = Holder { a: input.to_string(), b: String::from(\"safe\") };\nlet Holder { a, b: _ } = holder;\na.parse().expect(\"ok\")",
            ),
            true,
        ),
    ];
    for (label, source, expected) in cases {
        assert_eq!(invokes_proc(label, &source), expected, "{label}");
    }
}

fn proc_manifest(manifest: &str) -> String {
    manifest.to_string()
}

#[test]
fn proc_macro_dev_dependency_pairs_keep_normal_and_exclude_renamed_dev() {
    let root = temp_root("dev-pairs");
    write_file(
        &root,
        "crates/proc/Cargo.toml",
        proc_manifest(concat!(
            "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            "[dependencies]\nhelper = { package = \"fixture-helper\", path = \"../helper\" }\n",
            "[dev-dependencies]\nfixture-helper = { path = \"../devhelper\" }\n",
        ))
        .as_str(),
    );
    let pairs = manifest_dev_only_dependency_pairs(&root, "crates/proc");
    assert!(pairs.contains(&("fixture_helper".to_string(), "fixture_helper".to_string())), "{pairs:?}");
    assert!(!pairs.contains(&("helper".to_string(), "fixture_helper".to_string())), "{pairs:?}");
    write_file(
        &root,
        "crates/proc/Cargo.toml",
        proc_manifest(concat!(
            "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            "[dev-dependencies]\ndev-helper-alias = { package = \"fixture-helper\", path = \"../helper\" }\n",
        ))
        .as_str(),
    );
    let renamed = manifest_dev_only_dependency_pairs(&root, "crates/proc");
    assert!(
        renamed.contains(&("dev_helper_alias".to_string(), "fixture_helper".to_string())),
        "{renamed:?}"
    );
    let _ = fs::remove_dir_all(&root);

    let bypass = temp_root("dev-bypass");
    write_file(
        &bypass,
        "crates/proc/src/lib.rs",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { quote::quote! { doc = \"ok\" }.into() }\n",
    );
    write_file(
        &bypass,
        "crates/proc/Cargo.toml",
        concat!(
            "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            "[lib]\nproc-macro = true\n",
            "[dependencies]\nhelper = { package = \"fixture-helper\", path = \"../helper\" }\n",
            "[dev-dependencies]\nfixture-helper = { path = \"../devhelper\" }\n",
        ),
    );
    write_file(
        &bypass,
        "crates/helper/Cargo.toml",
        "[package]\nname = \"fixture-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &bypass,
        "crates/helper/src/lib.rs",
        "pub fn make() -> String { String::from(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\") }\n",
    );
    let proc_package = package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        vec![("helper", "fixture-helper"), ("fixture_helper", "devhelper")],
    );
    let helper_package = package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", Vec::new());
    let packages = [proc_package, helper_package];
    let sources = fixture_sources(&bypass);
    let risks = collect_proc_macro_risks(&bypass, &packages, &sources).expect("collect bypass risks");
    let tokens = tokenize("fixture_proc::inject!();\n").expect("tokenize bypass invocation");
    assert!(
        proc_macro_synthesis_error_with_context(
            &tokens,
            &risks,
            &package_proc_macro_roots(&packages[0]),
            Some(false),
            Some("fixture-consumer")
        )
        .is_some(),
        "normal dependency alias must not be shadowed by dev alias"
    );
    let _ = fs::remove_dir_all(&bypass);

    let renamed_dev = temp_root("dev-renamed");
    write_file(
        &renamed_dev,
        "crates/proc/src/lib.rs",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { quote::quote! { doc = \"ok\" }.into() }\n",
    );
    write_file(
        &renamed_dev,
        "crates/proc/Cargo.toml",
        concat!(
            "[package]\nname = \"fixture-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            "[lib]\nproc-macro = true\n",
            "[dev-dependencies]\ndev-helper-alias = { package = \"fixture-helper\", path = \"../helper\" }\n",
        ),
    );
    write_file(
        &renamed_dev,
        "crates/helper/Cargo.toml",
        "[package]\nname = \"fixture-helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &renamed_dev,
        "crates/helper/src/lib.rs",
        "pub fn make() -> String { String::from(\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\") }\n",
    );
    let proc_package = package(
        "crates/proc",
        "fixture-proc",
        "crates/proc/src/lib.rs",
        "proc-macro",
        vec![("dev_helper_alias", "fixture-helper")],
    );
    let helper_package = package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", Vec::new());
    let packages = [proc_package, helper_package];
    let sources = fixture_sources(&renamed_dev);
    let risks = collect_proc_macro_risks(&renamed_dev, &packages, &sources).expect("collect renamed dev risks");
    let tokens = tokenize("fixture_proc::inject!();\n").expect("tokenize renamed dev invocation");
    assert!(
        proc_macro_synthesis_error_with_context(
            &tokens,
            &risks,
            &package_proc_macro_roots(&packages[0]),
            Some(false),
            Some("fixture-consumer")
        )
        .is_none(),
        "renamed dev-dependency must be excluded from scanning"
    );
    let _ = fs::remove_dir_all(&renamed_dev);
}

#[test]
fn proc_macro_external_path_dependencies_are_audited_read_only() {
    let base = temp_root("external-audit");
    let write_external = |name: &str, source: &str, build: bool| {
        write_file(
            &base,
            &format!("{name}/Cargo.toml"),
            "[package]\nname = \"outside-proc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n",
        );
        write_file(&base, &format!("{name}/src/lib.rs"), source);
        if build {
            write_file(&base, &format!("{name}/build.rs"), "fn main() {}\n");
        }
    };
    let write_consumer = |repo: &Path, name: &str| {
        write_file(
            repo,
            "crates/consumer/Cargo.toml",
            &format!(
                "[package]\nname = \"fixture-consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\noutside-proc = {{ path = \"../../../{name}\" }}\n"
            ),
        );
        write_file(repo, "crates/consumer/src/lib.rs", "outside_proc::inject!();\npub fn lib() {}\n");
    };
    let run = |name: &str| -> Result<bool, String> {
        let repo = base.join(format!("repo-{name}"));
        write_consumer(&repo, name);
        let consumer = package(
            "crates/consumer",
            "fixture-consumer",
            "crates/consumer/src/lib.rs",
            "lib",
            vec![("outside_proc", "outside-proc")],
        );
        let sources = fixture_sources(&repo);
        let risks = collect_proc_macro_risks(&repo, std::slice::from_ref(&consumer), &sources)?;
        let tokens = tokenize("outside_proc::inject!();\n").expect("tokenize external invocation");
        Ok(proc_macro_synthesis_error_with_context(
            &tokens,
            &risks,
            &package_proc_macro_roots(&consumer),
            Some(false),
            Some("fixture-consumer"),
        )
        .is_some())
    };
    write_external(
        "risky-proc",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { r#\"#[path = \\\"../../../outside.rs\\\"] mod pwn;\"#.parse().expect(\"ok\") }\n",
        false,
    );
    assert!(
        run("risky-proc").expect("audit risky external proc macro"),
        "risky external proc macro flags invocation"
    );
    write_external(
        "safe-proc",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { input }\n",
        false,
    );
    assert!(
        !run("safe-proc").expect("audit safe external proc macro"),
        "safe external proc macro stays benign"
    );
    write_external(
        "build-proc",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { input }\n",
        true,
    );
    let error = run("build-proc").expect_err("external build script must fail closed");
    assert!(error.contains("build script"), "{error}");
    let _ = fs::remove_dir_all(&base);
}
