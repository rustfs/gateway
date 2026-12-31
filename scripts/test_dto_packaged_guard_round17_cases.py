#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-17 regression fixtures for the DTO package-boundary guard.

Covers the fifteenth adversarial review round: proc-macro format/tail/taint/builder sink
equivalents, token alias types and cross-file reexports, excluded path-dependency helper crates,
non-Rust proc-macro include sources, module-alias reexports, multi-rule dep-info parsing, include!
spliced excluded module bases, intermediate feature subsets, inline inner `#![path]`, multiple
cfg_attr inline bases, conditional std aliases, path-mounted module stems, and Cargo-oracle/
dep-info edge cases.
"""

from dto_guard_fixture_lib import assert_excluded_package, build_env, build_xtask, manifest, run_xtask, with_repo

xtask = build_xtask()
OUTSIDE = "outside crate directory crates/consumer"
PROC_MSG = "invokes workspace proc macro"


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
        prefix="gateway-dto-r17-",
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


# P1 proc-macro sink equivalences.
proc_cases = [
    ("format unknown argument", 'fn body() -> String { String::new() }\n' + proc_fn('    format!("{}", body()).parse().expect("ok")'), True),
    ("format partial unknown", 'fn tail() -> String { String::new() }\n' + proc_fn('    format!("{}{}", "#", tail()).parse().expect("ok")'), True),
    ("tail literal helper", 'fn body() -> &\'static str { "#[path = \\"../../../outside.rs\\"] mod pwn;" }\n' + proc_fn('    body().parse().expect("ok")'), True),
    ("tail string from helper", 'fn body() -> String { String::from("#[path = \\"../../../outside.rs\\"] mod pwn;") }\n' + proc_fn('    body().parse().expect("ok")'), True),
    ("unequal if binding", proc_fn('    let c = true;\n    let s = if c { "#[path = \\"../../../outside.rs\\"] mod pwn;" } else { "pub fn ok() {}" };\n    s.parse().expect("ok")'), True),
    ("reference alias builder", proc_fn('    let mut s = String::new();\n    let p = &mut s;\n    p.push_str("#");\n    p.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n    s.parse().expect("ok")'), True),
    ("comma pattern builder", proc_fn('    let (mut s, mut t) = (String::new(), String::new());\n    s.push_str("#");\n    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n    t.push_str("x");\n    s.parse().expect("ok")'), True),
    ("failed initializer builder", 'fn make() -> String { String::new() }\n' + proc_fn('    let mut s = make();\n    s.push_str("#");\n    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n    s.parse().expect("ok")'), True),
    ("write alias receiver", 'use std::fmt::Write;\n' + proc_fn('    let mut s = String::new();\n    let out = &mut s;\n    write!(out, "#[path = \\"../../../outside.rs\\"] mod pwn;").unwrap();\n    s.parse().expect("ok")'), True),
    ("ufcs deref receiver", proc_fn('    let mut s = String::new();\n    String::push_str(&mut *s, "#[path = \\"../../../outside.rs\\"] mod pwn;");\n    s.parse().expect("ok")'), True),
    ("turbofish parse_str", proc_fn('    syn::parse_str::<TokenStream>("#[path = \\"../../../outside.rs\\"] mod pwn;").expect("ok")'), True),
    ("macro_rules literal helper", 'macro_rules! body { () => { "#[path = \\"../../../outside.rs\\"] mod pwn;" }; }\n' + proc_fn('    body!().parse().expect("ok")'), True),
    ("plus unknown operand", 'fn tail() -> &\'static str { "[path = \\"../../../outside.rs\\"] mod pwn;" }\n' + proc_fn('    (String::from("#") + tail()).parse().expect("ok")'), True),
    ("hoisted format diagnostic", proc_fn('    let msg = format!("unsupported #[path] attribute in input: {}", input);\n    panic!("{}", msg);'), False),
    ("benign ident path", proc_fn('    let span = proc_macro::Span::call_site();\n    let ident = proc_macro::Ident::new("path", span);\n    format!("pub fn {}() -> i32 {{ 1 }}", ident).parse().expect("ok")'), False),
    ("quote benign repetition", proc_fn('    let attrs = vec![quote::quote! { doc = "ok" }];\n    let out = quote::quote! { #( #[#attrs] )* pub fn ok() {} };\n    out.into()'), False),
    ("quote tainted repetition", proc_fn('    let tokens: proc_macro2::TokenStream = input.into();\n    let items = vec![tokens];\n    let out = quote::quote! { #( #[#items] )* mod pwn; };\n    out.into()'), True),
]
for name, source, failed in proc_cases:
    check(
        name,
        "fixture_proc::inject!();\npub fn lib() {}\n",
        PROC_MSG if failed else None,
        proc_lib=source.replace("use proc_macro::TokenStream;\n", "use proc_macro::TokenStream;\n", 1),
    )

check(
    "benign parameter name collision across functions",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    None,
    proc_lib=(
        "use proc_macro::TokenStream;\n"
        "fn take_skip_markers(attrs: &mut Vec<u32>) -> bool { attrs.is_empty() }\n"
        "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    let attrs = vec![quote::quote! { doc = "ok" }];\n'
        "    let out = quote::quote! { #( #[#attrs] )* pub fn ok() {} };\n"
        "    out.into()\n}\n"
    ),
)

# Token aliases via type aliases and cross-file reexports.
check(
    "token type alias constructors",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=(
        "use proc_macro::{Delimiter as D, Literal, Spacing, TokenStream, TokenTree};\n"
        "type I = proc_macro::Ident;\ntype P = proc_macro::Punct;\ntype G = proc_macro::Group;\n"
        "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        "    let span = proc_macro::Span::call_site();\n"
        '    let inner: TokenStream = vec![TokenTree::Ident(I::new("path", span)), '
        "TokenTree::Punct(P::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))]"
        ".into_iter().collect();\n"
        "    vec![TokenTree::Punct(P::new('#', Spacing::Alone)), TokenTree::Group(G::new(D::Bracket, inner)), "
        'TokenTree::Ident(I::new("mod", span)), TokenTree::Ident(I::new("pwn", span))].into_iter().collect()\n}\n'
    ),
)
check(
    "token cross-file alias constructors",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=(
        "use proc_macro::{Delimiter, Literal, Spacing, TokenStream, TokenTree};\n"
        "mod tok;\nuse tok::{G, I, P};\n"
        "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        "    let span = proc_macro::Span::call_site();\n"
        '    let inner: TokenStream = vec![TokenTree::Ident(I::new("path", span)), '
        "TokenTree::Punct(P::new('=', Spacing::Alone)), TokenTree::Literal(Literal::string(\"../../../outside.rs\"))]"
        ".into_iter().collect();\n"
        "    vec![TokenTree::Punct(P::new('#', Spacing::Alone)), TokenTree::Group(G::new(Delimiter::Bracket, inner)), "
        'TokenTree::Ident(I::new("mod", span)), TokenTree::Ident(I::new("pwn", span))].into_iter().collect()\n}\n'
    ),
    extra={"crates/proc/src/tok.rs": "pub use proc_macro::{Group as G, Ident as I, Punct as P};\n"},
)

# Excluded path-dependency helper crate and non-Rust include source.
check(
    "excluded path dependency helper synthesis",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    manifest_text=manifest(),
    extra={
        "Cargo.toml": '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types"]\nexclude = ["crates/helper"]\nresolver = "2"\n',
        "crates/helper/Cargo.toml": '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n',
    },
    proc_lib=proc_fn('    fixture_helper::make().parse().expect("ok")'),
    helper_lib='pub fn make() -> String {\n    let mut s = String::new();\n    s.push_str("#");\n    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n    s\n}\n',
    proc_deps='fixture-helper = { path = "../helper" }\n',
    helper_deps="",
)
check(
    "proc macro non rust include source",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib='include!("evil.inc");\n',
    extra={
        "crates/proc/src/evil.inc": proc_fn('    let mut s = String::new();\n    s.push_str("#");\n    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n    s.parse().expect("ok")'),
    },
)

# Module-alias reexport plus use.
check(
    "module alias reexport use",
    "use fixture_helper::fp;\nfp::inject!();\npub fn lib() {}\n",
    "invokes workspace proc macro `fp::inject`",
    manifest_text=manifest(deps='fixture-helper = { path = "../helper" }\n'),
    extra={"Cargo.toml": '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types", "crates/helper"]\nresolver = "2"\n'},
    proc_lib=(
        "use proc_macro::TokenStream;\nconst BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n"
        "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n"
    ),
    helper_lib="pub use fixture_proc as fp;\n",
)

# Path/feature/cfg findings.
check(
    "include spliced excluded inline path escape",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": 'include!("frag/f.rs");\n',
        "crates/consumer/tests/frag/f.rs": 'mod inline {\n    #[path = "../../../../outside.rs"]\n    mod m;\n}\n',
        "crates/consumer/tests/frag/inline/.keep": "",
        "crates/outside.rs": "pub fn outside() {}\n",
    },
)
check(
    "intermediate feature subset cfg_attr path",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(features='default = []\na = []\nb = []\n', extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": '#[cfg_attr(all(feature = "a", not(feature = "b")), path = "evil.rs")]\n#[cfg_attr(not(all(feature = "a", not(feature = "b"))), path = "safe.rs")]\nmod outer;\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/safe.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
        "crates/consumer/tests/evil.rs": "pub fn other() {}\n",
    },
)
check(
    "inline module inner path attribute",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(features='default = []\nnever_enabled = []\n', extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": 'mod g {\n    #![path = "../gen"]\n    mod common;\n}\ninclude!("../../../outside.rs");\n',
        "crates/consumer/gen/common.rs": "pub fn real_common() {}\n",
        "crates/consumer/tests/g/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)
check(
    "multiple cfg_attr inline path bases",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(features='default = []\na = []\n', extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": '#[cfg_attr(not(feature = "a"), path = "z")]\n#[cfg_attr(feature = "a", path = "a/b/c")]\nmod inline {\n    #[path = "../../../outside.rs"]\n    mod pwn;\n}\n',
        "crates/consumer/tests/z/.keep": "",
        "crates/consumer/tests/a/b/c/.keep": "",
        "crates/outside.rs": "pub fn outside() {}\n",
    },
)
check(
    "cfg gated std use alias",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(features='default = []\nnever = []\n', extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": '#[cfg(feature = "never")]\nuse crate::missing as std;\nstd::include!("../../../outside.rs");\n',
    },
)
check(
    "path mounted module stem path target",
    'include!("inc/frag.rs");\ninclude!("../../../generated/evil.rs");\npub fn lib() {}\n',
    "generated/evil.rs",
    extra={
        "crates/consumer/src/inc/frag.rs": '#[path = "deep/m.rs"]\nmod m;\n',
        "crates/consumer/src/inc/deep/m.rs": 'mod inline {\n    #[path = "../../../../../../generated/evil.rs"]\n    mod pwn;\n}\n',
        "crates/consumer/src/inc/deep/inline/.keep": "",
        "generated/evil.rs": "pub fn evil() {}\n",
    },
)

print("round17 adversarial review fixtures passed")

# ---------------------------------------------------------------------------
# Cargo-oracle and build-dep-info edge cases from round 15.
# ---------------------------------------------------------------------------
import subprocess  # noqa: E402


def oracle_repo(
    name,
    consumer_lib,
    manifest_text,
    extra,
    expect_rc,
    *,
    args=(),
    witness=None,
    runner=None,
    check_build_depinfo=False,
):
    directory, repo = with_repo(
        consumer_lib,
        manifest_text=manifest_text,
        extra=extra,
        prefix="gateway-dto-r17-oracle-",
    )
    try:
        result = run_xtask(xtask, "check-dto-cargo-oracle", repo, *args, timeout=180)
        output = result.stdout + result.stderr
        assert result.returncode == expect_rc, f"{name}: oracle rc={result.returncode}, expected {expect_rc}\n{output}"
        if witness is not None:
            dep_texts = "\n".join(path.read_text(errors="replace") for path in (repo / "target").rglob("*.d"))
            assert witness in dep_texts, f"{name}: dep-info did not witness {witness!r}\n{output}"
        if runner is not None:
            runner(repo)
        if check_build_depinfo:
            audit = run_xtask(xtask, "check-dto-build-depinfo", repo, repo / "target/debug/deps")
            audit_out = audit.stdout + audit.stderr
            assert audit.returncode == 0, f"{name}: build-depinfo failed\n{audit_out}"
    finally:
        directory.cleanup()


BUILD_OUT_D = (
    "use std::{env, fs, path::Path};\nfn main() {\n"
    "    let out = env::var(\"OUT_DIR\").expect(\"OUT_DIR\");\n"
    "    fs::write(Path::new(&out).join(\"native_deps.d\"), \"hello world\\n\").expect(\"write\");\n}\n"
)

oracle_repo(
    "build script out dir native .d",
    "pub fn lib() {}\n",
    manifest(),
    {"crates/consumer/build.rs": BUILD_OUT_D},
    0,
    check_build_depinfo=True,
)

for kind_name, manifest_text, path, witness in [
    (
        "bench target outside benches dir",
        manifest(extra_targets='[[bench]]\nname = "b"\npath = "spec/b.rs"\nharness = false\nrequired-features = ["never_enabled"]\n'),
        "spec/b.rs",
        "spec/b.rs",
    ),
    (
        "test target inside benches dir",
        manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/benches/t.rs"\nrequired-features = ["never_enabled"]\n'),
        "tests/benches/t.rs",
        "tests/benches/t.rs",
    ),
]:
    oracle_repo(
        kind_name,
        "pub fn lib() {}\n",
        manifest_text,
        {"crates/consumer/" + path: ("fn main() {}\n" if path.startswith("spec/") else "pub fn x() {}\n")},
        0,
        args=("--all-features",),
        witness=witness,
    )

PROFILE_INCLUDE_LIB = (
    "#[cfg(not(debug_assertions))]\n"
    'pub const D: &str = include_str!("../../../outside.txt");\n'
    "pub fn lib() {}\n"
)
oracle_repo(
    "config profile debug assertions data include",
    PROFILE_INCLUDE_LIB,
    manifest(),
    {".cargo/config.toml": "[profile.dev]\ndebug-assertions = false\n"},
    0,
    witness="outside.txt",
    check_build_depinfo=True,
)
oracle_repo(
    "root profile debug assertions data include",
    PROFILE_INCLUDE_LIB,
    manifest(),
    {"Cargo.toml": '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types", "crates/helper"]\nresolver = "2"\n[profile.dev]\ndebug-assertions = false\n'},
    0,
    witness="outside.txt",
)
oracle_repo(
    "test profile debug assertions oracle uses dev profile for cargo check",
    "pub fn lib() {}\n",
    manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    {
        "Cargo.toml": '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types", "crates/helper"]\nresolver = "2"\n[profile.test]\ndebug-assertions = false\n',
        "crates/consumer/tests/t.rs": (
            '#[cfg(debug_assertions)]\n'
            'pub const D: &str = include_str!("../../../outside.txt");\n'
            '#[cfg(not(debug_assertions))]\n'
            'compile_error!("cargo check must use dev debug assertions");\n'
            "pub fn t() {}\n"
        ),
    },
    0,
    witness="outside.txt",
)

# Stale dep-info from a prior build or feature set must not poison the current oracle run.
def _stale_build_runner(repo, target_dir):
    deps_dir = target_dir / "debug" / "deps"
    assert any(deps_dir.glob("fixture_consumer-*.d")), "stale fixture did not seed its own target dir"
    lib = repo / "crates/consumer/src/lib.rs"
    lib.write_text("pub fn lib() { /* rebuilt */ }\n")
    second = run_xtask(xtask, "check-dto-cargo-oracle", repo, target_dir, timeout=180)
    out = second.stdout + second.stderr
    assert second.returncode == 0, f"stale build artifact failed oracle\n{out}"


directory, repo = with_repo("pub fn lib() {}\n", manifest_text=manifest(), prefix="gateway-dto-r17-stale-")
try:
    fixture_target = repo / "target"
    first = subprocess.run(
        ["cargo", "build", "--offline", "--quiet"],
        cwd=repo,
        env=dict(build_env, CARGO_TARGET_DIR=str(fixture_target)),
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert first.returncode == 0, f"stale fixture build failed\n{first.stdout}{first.stderr}"
    _stale_build_runner(repo, fixture_target)
finally:
    directory.cleanup()


def _stale_feature_runner(repo):
    lib = repo / "crates/consumer/src/lib.rs"
    lib.write_text("pub fn lib() { /* edited */ }\n")
    second = run_xtask(xtask, "check-dto-cargo-oracle", repo, timeout=180)
    out = second.stdout + second.stderr
    assert second.returncode == 0, f"stale feature artifact failed oracle\n{out}"


directory, repo = with_repo(
    "pub fn lib() {}\n",
    manifest_text=manifest(features="default = []\non = []\n"),
    prefix="gateway-dto-r17-stale-feature-",
)
try:
    first = run_xtask(xtask, "check-dto-cargo-oracle", repo, "--all-features", timeout=180)
    assert first.returncode == 0, f"stale feature seed failed\n{first.stdout}{first.stderr}"
    _stale_feature_runner(repo)
finally:
    directory.cleanup()

# Cross-target layout: setting build.target moves every normal unit under target/<triple>/debug.
host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True).stdout
host_triple = next(line.split(": ", 1)[1] for line in host.splitlines() if line.startswith("host: "))
oracle_repo(
    "cross target build layout",
    "pub fn lib() {}\n",
    manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\nrequired-features = ["never_enabled"]\n'),
    {
        ".cargo/config.toml": f'[build]\ntarget = "{host_triple}"\n',
        "crates/consumer/tests/t.rs": "pub fn x() {}\n",
    },
    0,
)

oracle_repo(
    "toolchain channel trailing comment",
    "pub fn lib() {}\n",
    manifest(),
    {"rust-toolchain.toml": '[toolchain]\nchannel = "1.97.1" # pinned for CI\n'},
    0,
)

OUT_DIR_VALID_BUILD = (
    "use std::{env, fs, path::Path};\nfn main() {\n"
    "    let out = env::var(\"OUT_DIR\").expect(\"OUT_DIR\");\n"
    "    fs::write(Path::new(&out).join(\"gen.rs\"), \"pub fn generated() {}\\n\").expect(\"write\");\n}\n"
)
OUT_DIR_ESCAPE_BUILD = (
    "use std::{env, fs, path::Path};\nfn main() {\n"
    "    let out = env::var(\"OUT_DIR\").expect(\"OUT_DIR\");\n"
    '    fs::write(Path::new(&out).join("bootstrap.rs"), "#[path = \\"../../../../../outside.rs\\"] mod pwn;\\n").expect("write");\n}\n'
)


def check_out_dir_guard_fails_closed(repo):
    guard = run_xtask(xtask, "check-dto-packaged-paths", repo)
    output = guard.stdout + guard.stderr
    assert guard.returncode != 0, f"OUT_DIR fixture guard unexpectedly passed\n{output}"
    assert "requires build-script OUT_DIR; run check-dto-cargo-oracle" in output, f"OUT_DIR guard message missing\n{output}"


oracle_repo(
    "valid build script OUT_DIR include",
    'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\npub fn lib() {}\n',
    manifest(),
    {"crates/consumer/build.rs": OUT_DIR_VALID_BUILD},
    0,
    runner=check_out_dir_guard_fails_closed,
)
oracle_repo(
    "escaping build script OUT_DIR include",
    'include!(concat!(env!("OUT_DIR"), "/bootstrap.rs"));\npub fn lib() {}\n',
    manifest(),
    {"crates/consumer/build.rs": OUT_DIR_ESCAPE_BUILD},
    1,
)

# Missing dependency after a completed build must fail the build-dep-info audit closed.
directory, repo = with_repo(
    'pub const D: &str = include_str!("../../../outside.txt");\npub fn lib() {}\n',
    manifest_text=manifest(),
    prefix="gateway-dto-r17-missing-dep-",
)
try:
    first = run_xtask(xtask, "check-dto-cargo-oracle", repo, timeout=180)
    assert first.returncode == 0, f"missing-dep seed failed\n{first.stdout}{first.stderr}"
    (repo / "outside.txt").unlink()
    audit = run_xtask(xtask, "check-dto-build-depinfo", repo, repo / "target/debug/deps")
    audit_out = audit.stdout + audit.stderr
    assert audit.returncode != 0, f"missing dependency audit unexpectedly passed\n{audit_out}"
    assert "is missing; rebuild before auditing" in audit_out, f"missing dependency message missing\n{audit_out}"
finally:
    directory.cleanup()

print("round17 oracle and dep-info fixtures passed")
