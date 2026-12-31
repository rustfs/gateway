#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-18 regression fixtures for the DTO package-boundary guard.

Covers the sixteenth adversarial review round and the next-generation fail-closed pivot:
proc-macro taint/quote/closure/param/field/alias/dependency fixes, path-mounted module fixpoints,
feature-world enumeration, optional/cfg(test) shadow probes, std/core include aliases, example
polarity, include-base precision, and Cargo oracle/built-in profile/dep-info/OUT_DIR hardening.
"""

from dto_guard_fixture_lib import assert_excluded_package, build_env, build_xtask, manifest, run_xtask, with_repo

xtask = build_xtask()
OUTSIDE = "outside crate directory crates/consumer"
PROC_MSG = "invokes workspace proc macro"
WORKSPACE = '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types", "crates/helper"]\nresolver = "2"\n'
EXCLUDED_WORKSPACE = '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types"]\nexclude = ["crates/helper"]\nresolver = "2"\n'


def check(
    name,
    consumer_lib,
    expected,
    manifest_text=None,
    extra=None,
    proc_lib=None,
    helper_lib=None,
    proc_deps="",
    helper_deps='fixture-proc = { path = "../proc" }\n',
):
    directory, repo = with_repo(
        consumer_lib,
        manifest_text=manifest_text or manifest(),
        extra=extra,
        proc_lib=proc_lib,
        helper_lib=helper_lib,
        prefix="gateway-dto-r18-",
        proc_deps=proc_deps,
        helper_deps=helper_deps,
    )
    try:
        if 'exclude = ["crates/helper"]' in (repo / "Cargo.toml").read_text():
            assert_excluded_package(repo, "fixture-helper")
        result = run_xtask(xtask, "check-dto-packaged-paths", repo)
        output = result.stdout + result.stderr
        if expected is None:
            assert result.returncode == 0, f"{name}: guard failed\n{output}"
        else:
            assert result.returncode != 0, f"{name}: guard unexpectedly passed\n{output}"
            assert expected in output, f"{name}: missing {expected!r} in\n{output}"
    finally:
        directory.cleanup()


def proc_fn(body):
    return (
        "use proc_macro::TokenStream;\n#[proc_macro]\n"
        "pub fn inject(input: TokenStream) -> TokenStream {\n"
        f"{body}\n}}\n"
    )


# Proc-macro taint, quote, closure, parameter, and helper fail-closed cases.
proc_cases = [
    (
        "untainted quote attribute content",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    let items = vec![quote::quote!(path = "../../../outside.rs")];\n'
        "    let out = quote::quote! { #( #[#items] )* mod pwn; };\n    out.into()\n}\n",
        True,
    ),
    (
        "benign quote doc attribute",
        proc_fn(
            '    let attrs = vec![quote::quote! { doc = "ok" }];\n'
            "    let out = quote::quote! { #( #[#attrs] )* pub fn ok() {} };\n    out.into()"
        ),
        False,
    ),
    (
        "dynamic ident from environment",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n"
        '    let name = std::env::var("ATTRIBUTE").expect("attr");\n'
        "    let span = proc_macro::Span::call_site();\n"
        "    let ident = proc_macro::Ident::new(&name, span);\n"
        '    let items = vec![quote::quote!(#ident = "../../../outside.rs")];\n'
        "    let out = quote::quote! { #( #[#items] )* mod pwn; };\n    out.into()\n}\n",
        True,
    ),
    (
        "closure parameter quote interpolation",
        proc_fn(
            '    let build = |items: Vec<proc_macro2::TokenStream>| quote::quote! { #( #[#items] )* mod pwn; };\n'
            "    build(vec![input.into()]).into()"
        ),
        True,
    ),
    ("parameter string conversion parse", proc_fn('    let s = input.to_string();\n    s.parse().expect("ok")'), True),
    ("direct parameter string conversion parse", proc_fn('    input.to_string().parse().expect("ok")'), True),
    (
        "tuple pattern parameter taint",
        "use proc_macro::TokenStream;\n"
        "fn helper((items,): (Vec<proc_macro2::TokenStream>,)) -> TokenStream {\n"
        "    quote::quote! { #( #[#items] )* mod pwn; }.into()\n}\n"
        "#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { helper((vec![input.into()],)) }\n",
        True,
    ),
    (
        "container push taint",
        proc_fn(
            "    let mut items = Vec::new();\n    items.push(input.into());\n"
            "    let out = quote::quote! { #( #[#items] )* mod pwn; };\n    out.into()"
        ),
        True,
    ),
    (
        "struct literal field taint",
        "use proc_macro::TokenStream;\nstruct Holder { items: proc_macro2::TokenStream }\n"
        "fn helper(input: TokenStream) -> TokenStream {\n"
        "    let raw = Holder { items: input }.items;\n    let items = vec![raw];\n"
        "    quote::quote! { #( #[#items] )* mod pwn; }.into()\n}\n"
        "#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { helper(input) }\n",
        True,
    ),
    (
        "inner attribute interpolation",
        proc_fn(
            "    let tokens: proc_macro2::TokenStream = input.into();\n    let items = vec![tokens];\n"
            "    let out = quote::quote! { mod m { #( #![#items] )* } };\n    out.into()"
        ),
        True,
    ),
    (
        "plus unknown sentinel propagation",
        "use proc_macro::TokenStream;\nfn suffix() -> &'static str { \" \" }\n#[proc_macro]\n"
        "pub fn inject(input: TokenStream) -> TokenStream {\n    let tail = suffix();\n"
        '    let s = (String::from("#") + input.to_string().as_str()) + tail;\n    s.parse().expect("ok")\n}\n',
        True,
    ),
    (
        "helper tail method call",
        "use proc_macro::TokenStream;\nfn body() -> String {\n"
        '    let s = String::from("#[path = \\"../../../outside.rs\\"] mod pwn;");\n'
        "    s.trim_start_matches('x').to_string()\n}\n"
        "#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream { body().parse().expect(\"ok\") }\n",
        True,
    ),
    (
        "struct pattern field rename",
        "use proc_macro::TokenStream;\nstruct W { items: String }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    let W { items: s } = W { items: String::from("#[path = \\"../../../outside.rs\\"] mod pwn;") };\n'
        '    s.parse().expect("ok")\n}\n',
        True,
    ),
    (
        "field receiver builder",
        "use proc_macro::TokenStream;\nstruct B { out: String }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    let mut b = B { out: String::new() };\n    b.out.push_str("#");\n'
        '    b.out.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n    b.out.parse().expect("ok")\n}\n',
        True,
    ),
    (
        "format quoted sentinel",
        proc_fn('    format!("\\"{}\\"", input).parse().expect("ok")'),
        True,
    ),
    (
        "format comment sentinel",
        proc_fn('    format!("/* {} */", input).parse().expect("ok")'),
        True,
    ),
    (
        "shadowed safe parameter repetition",
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(items: TokenStream) -> TokenStream {\n"
        '    let items = vec![quote::quote! { doc = "ok" }];\n'
        "    quote::quote! { #( #[#items] )* pub fn ok() {} }.into()\n}\n",
        False,
    ),
    (
        "benign struct literal diagnostic",
        "use proc_macro::TokenStream;\nstruct Report { msg: String }\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    let msg = String::from("unsupported #[path] option");\n    let report = Report { msg };\n'
        '    panic!("{}", report.msg);\n}\n',
        False,
    ),
    (
        "diagnostic-looking quoted format at parse sink",
        proc_fn(
            '    let name = input.to_string();\n'
            '    format!("compile_error!(\\"unknown option #[{}]\\");", name).parse().expect("ok")'
        ),
        True,
    ),
]
for label, source, failed in proc_cases:
    check("proc " + label, "fixture_proc::inject!();\npub fn lib() {}\n", PROC_MSG if failed else None, proc_lib=source)

# Token alias chains and cross-file reexports.
for label, proc_lib, extra in [
    (
        "type alias chain",
        "use proc_macro::{Delimiter, Literal, Spacing, TokenStream, TokenTree};\n"
        "type I0 = proc_macro::Ident;\ntype I = I0;\ntype P0 = proc_macro::Punct;\ntype P = P0;\ntype G0 = proc_macro::Group;\ntype G = G0;\n"
        "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        "    let span = proc_macro::Span::call_site();\n"
        "    let inner: TokenStream = vec![TokenTree::Ident(I::new(\"path\", span)), TokenTree::Punct(P::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\n"
        "    vec![TokenTree::Punct(P::new('#', Spacing::Alone)), TokenTree::Group(G::new(Delimiter::Bracket, inner)), TokenTree::Ident(I::new(\"mod\", span)), TokenTree::Ident(I::new(\"pwn\", span))].into_iter().collect()\n}\n",
        None,
    ),
    (
        "use alias chain",
        "use proc_macro::{Delimiter, Literal, Spacing, TokenStream, TokenTree};\n"
        "use proc_macro::Ident as I0;\nuse I0 as I;\nuse proc_macro::Punct as P0;\nuse P0 as P;\nuse proc_macro::Group as G0;\nuse G0 as G;\n"
        "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        "    let span = proc_macro::Span::call_site();\n"
        "    let inner: TokenStream = vec![TokenTree::Ident(I::new(\"path\", span)), TokenTree::Punct(P::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\n"
        "    vec![TokenTree::Punct(P::new('#', Spacing::Alone)), TokenTree::Group(G::new(Delimiter::Bracket, inner)), TokenTree::Ident(I::new(\"mod\", span)), TokenTree::Ident(I::new(\"pwn\", span))].into_iter().collect()\n}\n",
        None,
    ),
    (
        "cross-file reexport rename",
        "mod tok;\nuse proc_macro::{Delimiter, Literal, Spacing, TokenStream, TokenTree};\nuse tok::{Group as G, Ident as I, Punct as P};\n"
        "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        "    let span = proc_macro::Span::call_site();\n"
        "    let inner: TokenStream = vec![TokenTree::Ident(I::new(\"path\", span)), TokenTree::Punct(P::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))].into_iter().collect();\n"
        "    vec![TokenTree::Punct(P::new('#', Spacing::Alone)), TokenTree::Group(G::new(Delimiter::Bracket, inner)), TokenTree::Ident(I::new(\"mod\", span)), TokenTree::Ident(I::new(\"pwn\", span))].into_iter().collect()\n}\n",
        {"crates/proc/src/tok.rs": "pub use proc_macro::{Group, Ident, Punct};\n"},
    ),
]:
    check("proc " + label, "fixture_proc::inject!();\npub fn lib() {}\n", PROC_MSG, proc_lib=proc_lib, extra=extra)

# Dependency manifest parsing variants and module-scoped use.
check(
    "proc target-specific excluded helper",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    extra={
        "Cargo.toml": EXCLUDED_WORKSPACE,
        "crates/helper/Cargo.toml": '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n',
        "crates/proc/Cargo.toml": (
            '[package]\nname = "fixture-proc"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
            "[target.'cfg(unix)'.dependencies]\nfixture-helper = { path = '../helper' }\n"
        ),
    },
    proc_lib=proc_fn('    fixture_helper::make().parse().expect("ok")'),
    helper_lib='pub fn make() -> String { String::from("#[path = \\"../../../outside.rs\\"] mod pwn;") }\n',
    helper_deps="",
)
check(
    "proc custom helper lib path",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    extra={
        "Cargo.toml": EXCLUDED_WORKSPACE,
        "crates/helper/Cargo.toml": (
            '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n'
            '[lib]\npath = "src/alt.rs"\n'
        ),
        "crates/helper/src/alt.rs": 'pub fn make() -> String { String::from("#[path = \\"../../../outside.rs\\"] mod pwn;") }\n',
    },
    proc_lib=proc_fn('    fixture_helper::make().parse().expect("ok")'),
    proc_deps='fixture-helper = { path = "../helper" }\n',
    helper_deps="",
)
check(
    "proc module-scoped use invocation",
    "mod m { use fixture_proc::inject; inject!(); }\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=proc_fn('    r#"#[path = "../../../../outside.rs"] mod pwn;"#.parse().expect("ok")'),
)

# Path, feature-world, shadow, alias, and polarity regressions.
check(
    "path transitive nested mounted module",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": '#[path = "a/x.rs"] mod m;\n',
        "crates/consumer/tests/a/x.rs": 'mod inline { #[path = "child.rs"] mod c; }\n',
        "crates/consumer/tests/a/inline/child.rs": 'mod inner { #[path = "../../../../../outside.rs"] mod pwn; }\n',
        "crates/consumer/tests/a/inline/inner/.keep": "",
        "crates/outside.rs": "pub fn outside() {}\n",
    },
)
check(
    "path five-feature intermediate world shadow",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(
        features="default = []\na = []\nb = []\nc = []\nd = []\ne = []\n",
        extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n',
    ),
    extra={
        "crates/consumer/tests/t.rs": 'mod shadow;\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/shadow.rs": (
            '#[cfg(any(not(all(feature = "a", feature = "b", feature = "c")), all(feature = "d", feature = "e")))]\n'
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"
        ),
        "crates/outside.rs": "pub fn outside() {}\n",
    },
)
check(
    "path optional feature shadow disabled",
    'pub fn lib() {}\n',
    "outside crate directory crates/consumer",
    manifest_text=manifest(features="default = []\na = []\n"),
    extra={
        "crates/consumer/src/lib.rs": (
            '#[cfg(not(feature = "a"))]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n'
            'include!("../../../outside.rs");\n'
        ),
    },
)
check(
    "path cfg test shadow normal build",
    "pub fn lib() {}\n",
    "outside crate directory crates/consumer",
    extra={
        "crates/consumer/src/lib.rs": (
            "#[cfg(test)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"
            'include!("../../../outside.rs");\n'
        ),
    },
)
check(
    "path example target under tests directory",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[example]]\nname = "ex"\npath = "tests/ex.rs"\n'),
    extra={
        "crates/consumer/tests/ex.rs": '#[cfg(not(test))]\ninclude!("../../../outside.rs");\nfn main() { outside(); }\n',
    },
)
check(
    "path inactive cfg_attr outer inner path base",
    "pub fn lib() {}\n",
    "outside crate directory crates/consumer",
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": (
            '#[cfg_attr(feature = "never_enabled", path = "a/b")]\n'
            'mod inline { #![path = "c"] #[path = "../../../../outside.rs"] mod pwn; }\n'
        ),
        "crates/consumer/tests/c/.keep": "",
        "crates/outside.rs": "pub fn outside() {}\n",
    },
)
check(
    "path macro expanded include base",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": 'macro_rules! p { () => { "frag/f.rs" }; }\ninclude!(p!());\n',
        "crates/consumer/tests/frag/f.rs": 'mod inline { #[path = "../../../../outside.rs"] mod pwn; }\n',
        "crates/consumer/tests/frag/inline/.keep": "",
        "crates/outside.rs": "pub fn outside() {}\n",
    },
)
check(
    "path std include macro alias",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": 'use std::include as std;\nstd!("../../../outside.rs");\n',
    },
)
check(
    "path nested include does not poison module base",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(autotests="false", extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": 'include!("frag/f.rs");\nmod g;\n',
        "crates/consumer/tests/frag/f.rs": 'include!("g.rs");\n',
        "crates/consumer/tests/frag/g.rs": "pub fn fg() {}\n",
        "crates/consumer/tests/g.rs": 'mod inline { #[path = "../../../outside.rs"] mod pwn; }\n',
        "crates/consumer/tests/g/inline/.keep": "",
        "crates/consumer/outside.rs": "pub fn inside_crate() {}\n",
    },
)
print("round18 static proc/path fixtures passed")

# ---------------------------------------------------------------------------
# Cargo oracle, profile, dep-info, and OUT_DIR round-16 fixtures.
# ---------------------------------------------------------------------------


def oracle_repo(
    name,
    consumer_lib,
    manifest_text,
    extra,
    expected_rc,
    *,
    args=(),
    target_subdir=None,
    witness=None,
    proc_lib=None,
    helper_lib=None,
    proc_deps="",
    helper_deps='fixture-proc = { path = "../proc" }\n',
):
    directory, repo = with_repo(
        consumer_lib,
        manifest_text=manifest_text,
        extra=extra,
        prefix="gateway-dto-r18-oracle-",
        proc_lib=proc_lib,
        helper_lib=helper_lib,
        proc_deps=proc_deps,
        helper_deps=helper_deps,
    )
    try:
        target = repo / target_subdir if target_subdir else None
        run_args = tuple(args) + ((str(target),) if target else ())
        result = run_xtask(xtask, "check-dto-cargo-oracle", repo, *run_args, timeout=180)
        output = result.stdout + result.stderr
        assert (result.returncode != 0) == (expected_rc != 0), (
            f"{name}: oracle rc={result.returncode}, expected {expected_rc}\n{output}"
        )
        if witness is not None:
            dep_texts = "\n".join(path.read_text(errors="replace") for path in (repo / "target").rglob("*.d"))
            assert witness in dep_texts, f"{name}: dep-info did not witness {witness!r}\n{output}"
    finally:
        directory.cleanup()


OUT_DIR_VALID = (
    "use std::{env, fs, path::Path};\nfn main() {\n"
    "    let out = env::var(\"OUT_DIR\").expect(\"OUT_DIR\");\n"
    "    fs::write(Path::new(&out).join(\"gen.rs\"), \"pub fn generated() {}\\n\").expect(\"write\");\n}\n"
)
oracle_repo(
    "oracle external target dir OUT_DIR codegen",
    'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\npub fn lib() {}\n',
    manifest(),
    {"crates/consumer/build.rs": OUT_DIR_VALID},
    0,
    target_subdir="ext-target",
)
oracle_repo(
    "oracle default target OUT_DIR codegen",
    'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\npub fn lib() {}\n',
    manifest(),
    {"crates/consumer/build.rs": OUT_DIR_VALID},
    0,
)

EXTRA_CRATE_BUILD = (
    "use std::{env, fs, path::Path};\nfn main() {\n"
    "    let out = env::var(\"OUT_DIR\").expect(\"OUT_DIR\");\n"
    "    fs::write(Path::new(&out).join(\"gen.rs\"), \"pub fn from_other() {}\\n\").expect(\"write\");\n}\n"
)
BRIDGE_BUILD = '''use std::{env, fs, path::Path};
fn main() {
    let out = Path::new(&env::var("OUT_DIR").expect("OUT_DIR")).to_path_buf();
    let base = out.parent().and_then(Path::parent).expect("build base");
    let mut target = None;
    for entry in fs::read_dir(base).expect("build dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("fixture-consumer-extra-") && entry.path().join("out").join("gen.rs").is_file() {
            target = Some(entry.path().join("out").join("gen.rs"));
        }
    }
    let target = target.expect("extra build dir");
    let a: Vec<_> = out.components().collect();
    let b: Vec<_> = target.components().collect();
    let mut index = 0usize;
    while index < a.len() && index < b.len() && a[index] == b[index] {
        index += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    for _ in index..a.len() {
        parts.push("..".to_string());
    }
    for component in &b[index..] {
        parts.push(component.as_os_str().to_string_lossy().into_owned());
    }
    fs::write(out.join("bridge.rs"), format!("include!({:?});\\n", parts.join("/"))).expect("write");
}
'''
oracle_repo(
    "oracle cross-package OUT_DIR prefix rejected",
    'include!(concat!(env!("OUT_DIR"), "/bridge.rs"));\npub fn lib() {}\n',
    manifest(),
    {
        "Cargo.toml": '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types", "crates/helper", "crates/extra"]\nresolver = "2"\n',
        "crates/extra/Cargo.toml": '[package]\nname = "fixture-consumer-extra"\nversion = "0.1.0"\nedition = "2021"\n',
        "crates/extra/build.rs": EXTRA_CRATE_BUILD,
        "crates/extra/src/lib.rs": "pub fn extra() {}\n",
        "crates/consumer/build.rs": BRIDGE_BUILD,
    },
    1,
)

oracle_repo(
    "oracle proc macro cfg data include",
    "pub fn lib() {}\n",
    manifest(),
    {},
    0,
    proc_lib=(
        "use proc_macro::TokenStream;\n#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    #[cfg(proc_macro)]\n    let _d: &str = include_str!("../../../outside.txt");\n'
        "    TokenStream::new()\n}\n"
    ),
)

oracle_repo(
    "oracle unknown cfg defaults false",
    '#[cfg(not(gen_cfg))]\npub const D: &str = include_str!("../../../outside.txt");\npub fn lib() {}\n',
    manifest(),
    {},
    0,
)

oracle_repo(
    "oracle package profile override",
    '#[cfg(not(debug_assertions))]\npub const D: &str = include_str!("../../../outside.txt");\npub fn lib() {}\n',
    manifest(),
    {
        "Cargo.toml": WORKSPACE + "[profile.dev.package.fixture-consumer]\ndebug-assertions = false\n",
    },
    0,
    witness="outside.txt",
)

TOOLCHAIN_MISREAD = (
    "[other]\nchannel = \"1.101.0\"\n"
    "[toolchain]\nchannel = \"1.97.1\"\n"
)
TOOLCHAIN_BUILD = '''use std::process::Command;
fn main() {
    let rustc = std::env::var("RUSTC").expect("RUSTC");
    let out = Command::new(rustc).arg("--version").output().expect("rustc -V");
    if String::from_utf8_lossy(&out.stdout).contains("1.101") {
        println!("cargo:rustc-cfg=newer_tc");
    }
}
'''
oracle_repo(
    "oracle pinned toolchain table only",
    '#[cfg(newer_tc)]\ncompile_error!("oracle used a non-pinned toolchain");\npub fn lib() {}\n',
    manifest(),
    {
        "rust-toolchain.toml": TOOLCHAIN_MISREAD,
        "crates/consumer/build.rs": TOOLCHAIN_BUILD,
    },
    0,
)

NS_MANIFEST = manifest(
    deps='fixture-helper = { path = "../helper" }\n',
    extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\nrequired-features = ["fixture-helper/sub"]\n',
)
oracle_repo(
    "oracle namespaced required feature",
    "pub fn lib() {}\n",
    NS_MANIFEST,
    {
        "crates/helper/Cargo.toml": (
            '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n'
            "[features]\nsub = []\n[dependencies]\nfixture-proc = { path = \"../proc\" }\n"
        ),
        "crates/consumer/tests/t.rs": "pub fn x() {}\n",
    },
    0,
)

NEWLINE_LIB = '#[path = "li\\nne.rs"]\nmod m;\npub fn lib() {}\n'
oracle_repo(
    "oracle dep-info newline filename",
    NEWLINE_LIB,
    manifest(),
    {"crates/consumer/src/li\nne.rs": "pub fn inner() {}\n"},
    0,
)

COLON_NEWLINE_LIB = (
    'pub const D: &str = include_str!("../../../outside.txt:");\n'
    'include!("../../../outside.txt:\\n#pwn.rs");\npub fn lib() {}\n'
)
oracle_repo(
    "oracle dep-info colon newline path fail closed",
    COLON_NEWLINE_LIB,
    manifest(),
    {
        "outside.txt:": "data\n",
        "outside.txt:\n#pwn.rs": "pub fn outside() {}\n",
    },
    1,
)

INCLUDE_CODE_DATA_BUILD = (
    "use std::{env, fs, path::Path};\nfn main() {\n"
    "    println!(\"cargo:rustc-cfg=gen_cfg\");\n"
    "    let _ = (env::var(\"OUT_DIR\"), Path::new(\".\"), fs::metadata(\".\"));\n}\n"
)
oracle_repo(
    "oracle include code target not hidden by data target",
    'pub fn lib() {}\n',
    manifest(),
    {
        "crates/consumer/build.rs": INCLUDE_CODE_DATA_BUILD,
        "crates/consumer/src/lib.rs": (
            '#[cfg(gen_cfg)]\npub const D: &str = include_str!("../../../outside.inc");\n'
            '#[cfg(gen_cfg)]\ninclude!("../../../outside.inc");\n'
        ),
        "outside.inc": "0\n",
    },
    1,
)

print("round18 oracle and dep-info fixtures passed")
