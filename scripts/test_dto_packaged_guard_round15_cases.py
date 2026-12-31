#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-15 regression fixtures for the DTO package-boundary guard.

Covers the thirteenth adversarial review round: String-builder folding (`.into()`, `String::default`,
`with_capacity`, array `.concat()`, Vec `.join()`, binary `+`, parenthesized receivers), scope
propagation through nested blocks and `macro_rules!` bodies, proc-macro include target module dirs,
reexport path precedence and inline-parent out-of-line modules, module-qualified own-package reexports,
inline-module `#[path]` directories, path-target base precision, `#[macro_use] extern crate`
exemption, crate-root vs inline-child macro shadow visibility, excluded-target no-default-features
shadow intersection, token-API/`quote!` synthesis detection, and the round-13 controls.
"""

import os
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent.parent
workspace_manifest = root / "xtask/Cargo.toml"
target_dir = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")).resolve()
build_env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
subprocess.run(
    ["cargo", "build", "--quiet", "--locked", "--manifest-path", str(workspace_manifest)],
    env=build_env,
    cwd=root,
    check=True,
)
xtask = target_dir / "debug/xtask"
assert xtask.is_file(), f"prebuild did not produce {xtask}"


def run_guard(command, repo, *extra):
    return subprocess.run(
        [str(xtask), command, str(repo), *extra],
        env=build_env,
        capture_output=True,
        text=True,
        timeout=180,
    )


PROC_SYNTH = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
)
PROC_PUSHSTR = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let mut s = String::from("#");\n'
    '    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n'
    '    s.parse().expect("ok")\n}\n'
)
PROC_BENIGN_MSG = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"compile_error!("expected #[inject] on an item, not a mod block {}");"#.parse().expect("ok")\n}\n'
)
PROC_FORMAT_PARSE_SINK = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n"
    "    let name = input.to_string();\n"
    '    format!("compile_error!(\\"unknown option #[{}]\\");", name).parse().expect("ok")\n}\n'
)


def manifest(edition="2021", deps="", extra_targets="", features="never_enabled = []\n", lib_name=None):
    text = (
        f'[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "{edition}"\n'
        f"[features]\n{features}"
        f"[dependencies]\nfixture-proc = {{ path = \"../proc\" }}\n{deps}"
    )
    if lib_name:
        text += f'[lib]\nname = "{lib_name}"\n'
    return text + extra_targets


def rf_manifest(edition="2021", deps="", extra_targets="", required=False):
    test = '[[test]]\nname = "t"\npath = "tests/t.rs"\n'
    if required:
        test += 'required-features = ["never_enabled"]\n'
    return manifest(edition, deps, test + extra_targets)


def write_repo(base: Path, consumer_lib: str, manifest_text: str, extra=None, proc_lib=None, helper_lib=None):
    repo = base / "repo"
    for directory in ("crates/proc/src", "crates/consumer/src", "crates/types/src", "crates/helper/src", "generated/dto"):
        (repo / directory).mkdir(parents=True, exist_ok=True)
    (repo / "outside.txt").write_text("hello data\n")
    (repo / "outside.rs").write_text("pub fn outside() {}\n")
    (repo / "data.txt").write_text("d\n")
    (repo / "generated/contract.rs").write_text("pub fn contract() {}\n")
    (repo / "generated/dto/flat.rs").write_text("pub struct Flat;\n")
    (repo / "crates/types/generated").symlink_to("../../generated/dto")
    (repo / "crates/types/Cargo.toml").write_text(
        '[package]\nname = "rustfs-gateway-types"\nversion = "0.1.0"\nedition = "2024"\n'
        "publish = false\ndescription = \"DTO guard fixture\"\nlicense = \"Apache-2.0\"\n"
    )
    (repo / "crates/types/src/lib.rs").write_text(
        '#[path = "../generated/flat.rs"]\nmod flat;\npub use flat::Flat;\n'
    )
    (repo / "crates/helper/Cargo.toml").write_text(
        '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n'
        '[dependencies]\nfixture-proc = { path = "../proc" }\n'
    )
    (repo / "crates/helper/src/lib.rs").write_text(helper_lib or "pub fn helper() {}\n")
    (repo / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types", "crates/helper"]\nresolver = "2"\n'
    )
    (repo / "crates/proc/Cargo.toml").write_text(
        '[package]\nname = "fixture-proc"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    )
    (repo / "crates/proc/src/lib.rs").write_text(proc_lib or PROC_SYNTH)
    (repo / "crates/consumer/Cargo.toml").write_text(manifest_text)
    (repo / "crates/consumer/src/lib.rs").write_text(consumer_lib)
    if extra:
        for relative, content in extra.items():
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    return repo


def check(name, consumer_lib, expected, manifest_text=None, extra=None, proc_lib=None, helper_lib=None):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r15-") as directory:
        repo = write_repo(
            Path(directory), consumer_lib, manifest_text or manifest(), extra, proc_lib, helper_lib
        )
        result = run_guard("check-dto-packaged-paths", repo)
        output = result.stdout + result.stderr
        if expected is None:
            assert result.returncode == 0, f"{name}: guard failed\n{output}"
        else:
            assert result.returncode != 0, f"{name}: guard unexpectedly passed\n{output}"
            assert expected in output, f"{name}: missing {expected!r} in\n{output}"


def rf_check(
    name,
    test_source,
    expected,
    extra=None,
    proc_lib=None,
    deps="",
    edition="2021",
    helper_lib=None,
    required=False,
    features="never_enabled = []\n",
):
    files = {"crates/consumer/tests/t.rs": test_source}
    if extra:
        files.update(extra)
    check(
        name,
        "pub fn lib() {}\n",
        expected,
        rf_manifest(edition, deps, required=required),
        files,
        proc_lib,
        helper_lib,
    )



OUTSIDE = "outside crate directory crates/consumer"
PROC_MSG = "invokes workspace proc macro"
RF_HELPER = 'fixture-helper = { path = "../helper" }\n'

PROC_BASE = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
)

# P1-1/P1-2/P1-3: String-expression folding for proc-macro synthesis.
PROC_INTO = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let mut s: String = "#".into();\n'
    '    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n'
    '    s.parse().expect("ok")\n}\n'
)
PROC_DEFAULT = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let mut s = String::default();\n    s.push(\'#\');\n    s.push(\'[\');\n'
    '    s.push_str("path = \\"../../../outside.rs\\"] mod pwn;");\n'
    '    s.parse().expect("ok")\n}\n'
)
PROC_WITH_CAPACITY_SPLIT = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let mut s = String::with_capacity(64);\n'
    '    s.push_str("#");\n    s.push_str("[");\n'
    '    s.push_str("path = \\"../../../outside.rs\\"] mod pwn;");\n'
    '    s.parse().expect("ok")\n}\n'
)
PROC_ARRAY_CONCAT = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let s = ["#[", "path = \\"../../../outside.rs\\"] mod pwn;"].concat();\n'
    '    s.parse().expect("ok")\n}\n'
)
PROC_VEC_JOIN = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let s = vec!["#", "[path = \\"../../../outside.rs\\"] mod pwn;"].join("");\n'
    '    s.parse().expect("ok")\n}\n'
)
PROC_BINARY_PLUS = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let mut s = String::from("#");\n'
    '    s = s + "[path = \\"../../../outside.rs\\"] mod pwn;";\n'
    '    s.parse().expect("ok")\n}\n'
)
PROC_PAREN_RECEIVER = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let mut s = String::from("#");\n'
    '    (s).push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n'
    '    s.parse().expect("ok")\n}\n'
)
PROC_NESTED_BLOCK = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let mut s = String::new();\n    {\n        s.push_str("#");\n        s.push_str("[");\n    }\n'
    '    s.push_str("path = \\"../../../outside.rs\\"] mod pwn;");\n'
    '    s.parse().expect("ok")\n}\n'
)
PROC_MACRO_RULES = (
    "use proc_macro::TokenStream;\n"
    'macro_rules! build {\n    () => {{ let mut s = String::from("#"); s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;"); s }};\n}\n'
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    build!().parse().expect("ok")\n}\n'
)

for name, proc_lib in [
    ("proc into builder", PROC_INTO),
    ("proc String default builder", PROC_DEFAULT),
    ("proc with_capacity split builder", PROC_WITH_CAPACITY_SPLIT),
    ("proc array concat builder", PROC_ARRAY_CONCAT),
    ("proc vec join builder", PROC_VEC_JOIN),
    ("proc binary plus builder", PROC_BINARY_PLUS),
    ("proc parenthesized receiver builder", PROC_PAREN_RECEIVER),
]:
    rf_check(name, "fixture_proc::inject!();\n", f"{PROC_MSG} `fixture_proc::inject`", proc_lib=proc_lib)

rf_check(
    "proc into builder in lib target",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib=PROC_INTO,
)

# P1-2/P1-3: Builder state across nested blocks and macro_rules! bodies.
rf_check(
    "proc nested block builder state",
    "fixture_proc::inject!();\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib=PROC_NESTED_BLOCK,
)
rf_check(
    "proc macro_rules builder state",
    "fixture_proc::inject!();\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib=PROC_MACRO_RULES,
)

# P1-4/P1-5: Path precedence for reexport module candidates and inline-parent out-of-line modules.
rf_check(
    "reexport path module shadows default candidate",
    "fixture_helper::decoy::inject!();\n",
    f"{PROC_MSG} `fixture_helper::decoy::inject`",
    deps=RF_HELPER,
    helper_lib='#[path = "other.rs"]\npub mod m;\n#[path = "m.rs"]\npub mod decoy;\n',
    extra={
        "crates/helper/src/m.rs": "pub use fixture_proc::inject;\n",
        "crates/helper/src/other.rs": "pub fn other() {}\n",
    },
)
rf_check(
    "reexport out-of-line child inside inline module",
    "fixture_helper::a::b::inject!();\n",
    f"{PROC_MSG} `fixture_helper::a::b::inject`",
    deps=RF_HELPER,
    helper_lib="pub mod a {\n    pub mod b;\n}\n",
    extra={"crates/helper/src/a/b.rs": "pub use fixture_proc::inject;\n"},
)

# P1-6: include! target child modules resolve from the included file directory.
PROC_INCLUDE_SUBDIR = (
    "use proc_macro::TokenStream;\ninclude!(\"sub/inc.rs\");\n\n#[proc_macro]\n"
    "pub fn inject(_input: TokenStream) -> TokenStream {\n    inner::build().parse().expect(\"ok\")\n}\n"
)
rf_check(
    "proc include subdir child module",
    "fixture_proc::inject!();\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib=PROC_INCLUDE_SUBDIR,
    extra={
        "crates/proc/src/sub/inc.rs": "mod inner;\n",
        "crates/proc/src/sub/inner.rs": "pub fn build() -> String {\n"
        ' let mut s = String::from("#");\n'
        ' s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n s\n}\n',
    },
)
rf_check(
    "proc include same-dir child module control",
    "fixture_proc::inject!();\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib='use proc_macro::TokenStream;\ninclude!("inc.rs");\n\n#[proc_macro]\n'
    "pub fn inject(_input: TokenStream) -> TokenStream {\n    inner::build().parse().expect(\"ok\")\n}\n",
    extra={
        "crates/proc/src/inc.rs": "mod inner;\n",
        "crates/proc/src/inner.rs": "pub fn build() -> String {\n"
        ' let mut s = String::from("#");\n'
        ' s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n s\n}\n',
    },
)

# P1-7: Module-qualified self:: reexports of workspace proc macros.
rf_check(
    "self module-qualified reexport",
    "mod m {\n    pub use fixture_proc::inject;\n}\npub fn f() { self::m::inject!(); }\n",
    f"{PROC_MSG} `m::inject`",
)

# P1-8/P1-9: Inline module #[path] directories and path-target bases.
rf_check(
    "inline path dir shadow bypass",
    '#[path = "shared"]\nmod outer {\n    mod common;\n}\ninclude!("../../../outside.rs");\n',
    OUTSIDE,
    extra={
        "crates/consumer/tests/outer/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
        "crates/consumer/tests/shared/common.rs": "pub fn real() {}\n",
    },
)
rf_check(
    "inline path dir shadow control",
    '#[path = "shared"]\nmod outer {\n    mod common;\n}\ninclude!("../../../outside.rs");\n',
    None,
    extra={
        "crates/consumer/tests/shared/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"
    },
)
check(
    "inline module path target no extra base",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": 'mod outer {\n    #[path = "../../src/lib.rs"]\n    mod m;\n}\n',
        "crates/consumer/tests/outer/placeholder.rs": "",
    },
)
check(
    "inline path target inside submodule no extra base",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(extra_targets='[[test]]\nname = "bar"\npath = "tests/foo/bar.rs"\n'),
    extra={
        "crates/consumer/tests/foo/bar.rs": "mod helper;\n",
        "crates/consumer/tests/foo/helper.rs": 'mod outer {\n    #[path = "../../../../src/lib.rs"]\n    mod m;\n}\n',
        "crates/consumer/tests/foo/helper/outer/placeholder.rs": "",
    },
)

# P1-10: #[macro_use] extern crate must not shadow standard include macros.
rf_check(
    "macro_use extern crate std keeps include",
    '#[macro_use]\nextern crate std;\ninclude!("../../../outside.rs");\n',
    OUTSIDE,
)
rf_check(
    "macro_use extern crate proc keeps include",
    '#[macro_use]\nextern crate fixture_proc;\ninclude!("../../../outside.rs");\n',
    OUTSIDE,
)

# P1-11: crate-root #[macro_export] shadow must not reach inline child modules.
rf_check(
    "crate root macro export shadow stays out of inline child",
    'mod common;\nmod outer {\n    include!("../../../outside.rs");\n}\n',
    OUTSIDE,
    extra={
        "crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"
    },
)
check(
    "crate include shadow valid through crate path",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(
        extra_targets='[[test]]\nname = "a"\npath = "tests/a.rs"\n'
        '[[test]]\nname = "b"\npath = "tests/b.rs"\n'
    ),
    extra={
        "crates/consumer/tests/a.rs": '#[path = "b.rs"]\nmod b;\n',
        "crates/consumer/tests/b.rs": 'mod common;\ncrate::include!("../../../outside.rs");\n',
        "crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)

# P2-12: excluded targets must audit no-default-features configurations too.
check(
    "no-default features exposes excluded test include",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(
        features='default = ["shadow"]\nshadow = []\n',
        extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n',
    ),
    extra={
        "crates/consumer/tests/t.rs": '#[cfg(feature = "shadow")]\nmod common;\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)
check(
    "required feature shadow excluded test passes",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(
        features='default = ["shadow"]\nshadow = []\n',
        extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\nrequired-features = ["shadow"]\n',
    ),
    extra={
        "crates/consumer/tests/t.rs": '#[cfg(feature = "shadow")]\nmod common;\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)

# P2-13: token-API and quote! synthesis is detected; benign quote patterns stay safe.
PROC_TOKEN_API = (
    "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, TokenStream, TokenTree};\n\n"
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    "    let span = proc_macro::Span::call_site();\n"
    '    let path_lit = Literal::string("../../../outside.rs");\n'
    "    let inner: TokenStream = vec![\n"
    '        TokenTree::Ident(Ident::new("path", span)),\n'
    "        TokenTree::Punct(Punct::new('=', Spacing::Alone)),\n"
    "        TokenTree::Literal(path_lit),\n"
    "    ]\n    .into_iter()\n    .collect();\n"
    "    vec![\n"
    "        TokenTree::Punct(Punct::new('#', Spacing::Alone)),\n"
    "        TokenTree::Group(Group::new(Delimiter::Bracket, inner)),\n"
    '        TokenTree::Ident(Ident::new("mod", span)),\n'
    '        TokenTree::Ident(Ident::new("pwn", span)),\n'
    "        TokenTree::Punct(Punct::new(';', Spacing::Alone)),\n"
    "    ]\n    .into_iter()\n    .collect()\n}\n"
)
rf_check(
    "token api path synthesis",
    "fixture_proc::inject!();\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib=PROC_TOKEN_API,
)
PROC_QUOTE_INTERP = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    "    let ident = \"pwn\";\n"
    '    let out = quote::quote! { #ident [ path = "../../../outside.rs" ] mod pwn; };\n'
    "    out.into()\n}\n"
)
rf_check(
    "quote interpolated attribute synthesis",
    "fixture_proc::inject!();\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib=PROC_QUOTE_INTERP,
)
PROC_QUOTE_DYNAMIC_ATTR = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n"
    "    let attr = input.to_string();\n"
    '    let out = quote::quote! { #[#attr] mod pwn; };\n'
    "    out.into()\n}\n"
)
rf_check(
    "quote dynamic attribute with mod synthesis",
    "fixture_proc::inject!();\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib=PROC_QUOTE_DYNAMIC_ATTR,
)
PROC_QUOTE_BENIGN = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    "    let methods = Vec::<&str>::new();\n"
    '    let out = quote::quote! { #(#[#methods])* pub fn ok() {} };\n'
    "    out.into()\n}\n"
)
rf_check(
    "quote benign interpolation control",
    "fixture_proc::inject!();\n",
    None,
    proc_lib=PROC_QUOTE_BENIGN,
)

# Controls retained from earlier rounds.
rf_check(
    "benign proc macro invocation in lib",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    None,
    proc_lib='use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { r#"pub fn ok() {}"#.parse().expect("ok") }\n',
)
rf_check(
    "benign bracketed compile_error message",
    "fixture_proc::inject!();\n",
    None,
    proc_lib='use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n'
    '    r#"compile_error!("expected #[inject] on an item, not a mod block {}");"#.parse().expect("ok")\n}\n',
)
rf_check(
    "formatted placeholder at parse sink fails closed",
    "fixture_proc::inject!();\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib="use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n"
    "    let name = input.to_string();\n"
    '    format!("compile_error!(\\"unknown option #[{}]\\");", name).parse().expect("ok")\n}\n',
)
rf_check(
    "round14 push_str control",
    "fixture_proc::inject!();\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib='use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n'
    '    let mut s = String::from("#");\n'
    '    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n'
    '    s.parse().expect("ok")\n}\n',
)

print("round15 adversarial review fixtures passed")
