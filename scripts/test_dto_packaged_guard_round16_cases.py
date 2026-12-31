#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-16 regression fixtures for the DTO package-boundary guard.

Covers the fourteenth adversarial review round plus the compiler-oracle pivot additions: aliased and
dynamic token-API constructors, direct/UFCS/write!/insert/range string builders, sink-based benign
diagnostic controls, split quote interpolation, workspace helper-crate proc-macro synthesis,
semantic inline-module reexport path bases, top-level non-mod-rs `#[path]` bases, inline-module
path stems, escaping path attributes failing closed, and optional-feature cfg_attr path shadows.
"""

from dto_guard_fixture_lib import build_xtask, manifest, run_xtask, with_repo

xtask = build_xtask()
OUTSIDE = "outside crate directory crates/consumer"
PROC_MSG = "invokes workspace proc macro `fixture_proc::inject`"
PROC_REEXPORT = (
    "use proc_macro::TokenStream;\n#[proc_macro]\n"
    "pub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"#[path = \"../../../outside.rs\"] mod pwn;"#.parse().expect("ok")\n}\n'
)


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
        prefix="gateway-dto-r16-",
        proc_deps=proc_deps,
        helper_deps=helper_deps,
    )
    try:
        result = run_xtask(xtask, "check-dto-packaged-paths", repo)
        output = result.stdout + result.stderr
        if expected is None:
            assert result.returncode == 0, f"{name}: guard failed\n{output}"
        else:
            assert result.returncode != 0, f"{name}: guard unexpectedly passed\n{output}"
            assert expected in output, f"{name}: missing {expected!r} in\n{output}"
    finally:
        directory.cleanup()


def proc_source(body):
    return (
        "use proc_macro::TokenStream;\n#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n"
        f"{body}\n}}\n"
    )


# P1-1: token-API aliases and dynamic constructor arguments fail closed.
check(
    "token api alias constructors",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=(
        "use proc_macro::{Delimiter, Group as G, Ident as I, Literal, Punct as P, Spacing, TokenStream, TokenTree};\n"
        "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        "    let span = proc_macro::Span::call_site();\n"
        '    let path_lit = Literal::string("../../../outside.rs");\n'
        "    let inner: TokenStream = vec![\n"
        '        TokenTree::Ident(I::new("path", span)),\n'
        "        TokenTree::Punct(P::new('=', Spacing::Alone)),\n"
        "        TokenTree::Literal(path_lit),\n"
        "    ].into_iter().collect();\n"
        "    vec![\n"
        "        TokenTree::Punct(P::new('#', Spacing::Alone)),\n"
        "        TokenTree::Group(G::new(Delimiter::Bracket, inner)),\n"
        '        TokenTree::Ident(I::new("mod", span)),\n'
        '        TokenTree::Ident(I::new("pwn", span)),\n'
        "    ].into_iter().collect()\n}\n"
    ),
)
check(
    "token api dynamic hash and delimiter",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=proc_source(
        "    let span = proc_macro::Span::call_site();\n"
        "    let hash = '#';\n"
        "    let delimiter = proc_macro::Delimiter::Bracket;\n"
        "    let inner: TokenStream = vec![\n"
        '        TokenTree::Ident(Ident::new("path", span)),\n'
        "        TokenTree::Punct(Punct::new('=', Spacing::Alone)),\n"
        '        TokenTree::Literal(Literal::string("../../../outside.rs")),\n'
        "    ].into_iter().collect();\n"
        "    vec![\n"
        "        TokenTree::Punct(Punct::new(hash, Spacing::Alone)),\n"
        "        TokenTree::Group(Group::new(delimiter, inner)),\n"
        '        TokenTree::Ident(Ident::new("mod", span)),\n'
        '        TokenTree::Ident(Ident::new("pwn", span)),\n'
        "    ].into_iter().collect()"
    ).replace(
        "use proc_macro::TokenStream;",
        "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, TokenStream, TokenTree};",
    ),
)

# P1-2: direct, UFCS, write!, insertion, and range builders; benign diagnostics stay accepted.
builder_cases = [
    (
        "direct plus builder",
        '(String::from("#") + "[path = \\"../../../outside.rs\\"] mod pwn;").parse().expect("ok")',
        PROC_MSG,
    ),
    (
        "ufcs write builder",
        'let mut s = String::new();\n    write!(&mut s, "#").unwrap();\n'
        '    write!(&mut s, "[path = \\"../../../outside.rs\\"] mod pwn;").unwrap();\n'
        '    s.parse().expect("ok")',
        PROC_MSG,
    ),
    (
        "ufcs push_str builder",
        'let mut s = String::new();\n    String::push_str(&mut s, "#");\n'
        '    String::push_str(&mut s, "[path = \\"../../../outside.rs\\"] mod pwn;");\n'
        '    s.parse().expect("ok")',
        PROC_MSG,
    ),
    (
        "insert_str builder",
        'let mut s = String::from("path = \\"../../../outside.rs\\"] mod pwn;");\n'
        '    s.insert_str(0, "#[");\n    s.parse().expect("ok")',
        PROC_MSG,
    ),
    (
        "replace_range builder",
        'let mut s = String::from("XX[path = \\"../../../outside.rs\\"] mod pwn;");\n'
        '    s.replace_range(0..2, "#");\n    s.parse().expect("ok")',
        PROC_MSG,
    ),
    (
        "piece function append fails closed",
        'let mut s = String::new();\n    s.push_str(piece());\n'
        '    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n    s.parse().expect("ok")',
        PROC_MSG,
    ),
    (
        "equal if branch append",
        'let mut s = String::new();\n    let c = true;\n    s.push_str(if c { "#" } else { "#" });\n'
        '    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n    s.parse().expect("ok")',
        PROC_MSG,
    ),
    (
        "benign hint literal",
        'let _hint = "pass an item; #[path] is not supported";\n    TokenStream::new()',
        None,
    ),
    (
        "benign diagnostic builder",
        'let mut s = String::new();\n    s.push_str("unsupported #[path] option");\n    panic!("{}", s)',
        None,
    ),
]
for name, body, expected in builder_cases:
    source = (
        "use proc_macro::TokenStream;\nuse std::fmt::Write;\nfn piece() -> &'static str { \"#\" }\n"
        "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        f"    {body}\n}}\n"
    )
    check(name, "fixture_proc::inject!();\npub fn lib() {}\n", expected, proc_lib=source)

# P1-3: split and dynamic quote interpolation; repetition form remains accepted.
check(
    "split quote attribute interpolation",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=(
        "use proc_macro::TokenStream;\n#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n"
        "    let p = quote::quote!(path);\n"
        '    let attr = quote::quote! { #[ #p = "../../../outside.rs" ] };\n'
        "    let out = quote::quote! { #attr mod pwn; };\n    out.into()\n}\n"
    ),
)
check(
    "dynamic quote attribute name",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=(
        "use proc_macro::TokenStream;\n#[proc_macro]\n"
        "pub fn inject(input: TokenStream) -> TokenStream {\n"
        "    let name = input.to_string();\n"
        "    let out = quote::quote! { #[#name] };\n    out.into()\n}\n"
    ),
)
check(
    "benign quote repetition interpolation",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    None,
    proc_lib=(
        "use proc_macro::TokenStream;\n#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n"
        "    let attrs = Vec::<&str>::new();\n"
        "    let out = quote::quote! { #(#[#attrs])* pub fn ok() {} };\n    out.into()\n}\n"
    ),
)

# P1-4: workspace helper crate called by the proc macro is scanned.
check(
    "helper crate proc macro synthesis",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=proc_source('fixture_helper::make().parse().expect("ok")'),
    helper_lib=(
        "pub fn make() -> String {\n    let mut s = String::new();\n"
        '    s.push_str("#");\n    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n    s\n}\n'
    ),
    proc_deps='fixture-helper = { path = "../helper" }\n',
    helper_deps="",
)

# P1-5/P1-6/P1-8: semantic reexport base, top-level non-mod-rs base, inline stem, escaping path.
check(
    "reexport inline path shadows include decoy",
    "fixture_helper::m::inline::reexp::inject!();\npub fn lib() {}\n",
    "invokes workspace proc macro `fixture_helper::m::inline::reexp::inject`",
    manifest_text=manifest(deps='fixture-helper = { path = "../helper" }\n'),
    proc_lib=PROC_REEXPORT,
    helper_lib='pub mod m;\ninclude!("real.rs");\n',
    extra={
        "crates/helper/src/m.rs": 'pub mod inline {\n    #[path = "real.rs"]\n    pub mod reexp;\n}\n',
        "crates/helper/src/m/inline/real.rs": "pub use fixture_proc::inject;\n",
        "crates/helper/src/real.rs": "pub fn decoy() {}\n",
    },
)
check(
    "top level path in non mod rs uses parent dir",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\nrequired-features = ["never_enabled"]\n'),
    extra={
        "crates/consumer/tests/t.rs": "mod sub;\n#[test]\nfn t() { sub::helper::pwn::outside(); }\n",
        "crates/consumer/tests/sub/mod.rs": "pub mod helper;\n",
        "crates/consumer/tests/sub/helper.rs": '#[path = "../../../outside.rs"]\npub mod pwn;\n',
        "crates/outside.rs": "pub fn outside() {}\n",
    },
)
check(
    "inline module path uses module stem",
    'include!("sub2/wrapper.rs");\npub fn lib() {}\n',
    "generated/evil.rs",
    extra={
        "crates/consumer/src/sub2/wrapper.rs": "mod m;\npub fn w() {}\n",
        "crates/consumer/src/sub2/m.rs": 'mod inline {\n    #[path = "../../../../../../generated/evil.rs"]\n    mod pwn;\n}\n',
        "crates/consumer/src/sub2/m/inline/.keep": "",
        "generated/evil.rs": "pub fn evil() {}\n",
    },
)
check(
    "escaping path attribute fails closed",
    "pub fn lib() {}\n",
    "escapes the repository root",
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\nrequired-features = ["never_enabled"]\n'),
    extra={
        "crates/consumer/tests/t.rs": '#[path = "../../../../outside.rs"]\nmod pwn;\n',
        "crates/outside.rs": "pub fn outside() {}\n",
    },
)

# Finding 7 + feature-world matrix: cfg_attr path alternatives must not hide include! in any world.
check(
    "optional feature cfg_attr path shadow alternative",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(features='default = []\nevil = []\n', extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": '#[cfg_attr(feature = "evil", path = "d2.rs")]\nmod outer;\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/outer.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
        "crates/consumer/tests/d2.rs": "pub fn other() {}\n",
    },
)
check(
    "cfg_attr path alternatives both shadowed",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(features='default = []\nevil = []\n', extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": '#[cfg_attr(feature = "evil", path = "d2.rs")]\nmod outer;\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/outer.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
        "crates/consumer/tests/d2.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)

print("round16 adversarial review fixtures passed")
