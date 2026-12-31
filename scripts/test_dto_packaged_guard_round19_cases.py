#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-19 regression fixtures for the DTO package-boundary guard.

Covers the seventeenth adversarial review round: rustc-grammar dep-info parsing, full-crate
proc-macro trust surface, per-file const/token-alias scoping, toml_lite manifest profile and
dependency parsing, cross-file macro and alias include bases, solved feature worlds including
partial defaults and pair combinations, debug_assertions worlds, inline-module qualified
reexports, extern-crate std shadowing, example polarity, dead cfg path attributes, excluded
path-dependency scanning, and Cargo oracle/dep-info/profile facts.
"""

import subprocess

from dto_guard_fixture_lib import build_env, build_xtask, manifest, run_xtask, with_repo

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
        prefix="gateway-dto-r19-",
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


def oracle_check(name, consumer_lib, manifest_text, extra, expect_rc, *, check_build_depinfo=False, runner=None):
    directory, repo = with_repo(
        consumer_lib,
        manifest_text=manifest_text,
        extra=extra,
        prefix="gateway-dto-r19-oracle-",
    )
    try:
        result = run_xtask(xtask, "check-dto-cargo-oracle", repo, timeout=240)
        output = result.stdout + result.stderr
        assert result.returncode == expect_rc, f"{name}: oracle rc={result.returncode}, expected {expect_rc}\n{output}"
        if runner is not None:
            runner(repo)
        if check_build_depinfo:
            audit = run_xtask(xtask, "check-dto-build-depinfo", repo, repo / "target/debug/deps")
            audit_out = audit.stdout + audit.stderr
            assert audit.returncode == 0, f"{name}: build-depinfo failed\n{audit_out}"
    finally:
        directory.cleanup()


def proc_fn(body):
    return (
        "use proc_macro::TokenStream;\n#[proc_macro]\n"
        "pub fn inject(input: TokenStream) -> TokenStream {\n"
        f"{body}\n}}\n"
    )


# Paths and include-base regressions.
check(
    "benign exact path attribute inside crate",
    '#[path = "inner/mod_alt.rs"]\nmod inner;\npub fn lib() {}\n',
    None,
    extra={"crates/consumer/src/inner/mod_alt.rs": "pub fn ok() {}\n"},
)
check(
    "cross-file macro_use include base escape",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": '#[macro_use]\n#[path = "mac/m.rs"]\nmod mac;\ninclude!(p!());\n',
        "crates/consumer/tests/mac/m.rs": 'macro_rules! p { () => { "frag/f.rs" }; }\n',
        "crates/consumer/tests/frag/f.rs": 'mod inline {\n    #[path = "../../../../outside.rs"]\n    mod pwn;\n}\n',
    },
)
check(
    "aliased include argument marks fragment included",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": 'use std::concat as c;\nuse std::include as inc;\ninc!(c!("frag/", "f.rs"));\n',
        "crates/consumer/tests/frag/f.rs": 'mod inline {\n    #[path = "../../../../outside.rs"]\n    mod pwn;\n}\n',
    },
)
check(
    "feature world intermediate subset above eight features",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(
        features="default = []\nf1 = []\nf2 = []\nf3 = []\nf4 = []\nf5 = []\nf6 = []\nf7 = []\nf8 = []\nf9 = []\n",
        extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n',
    ),
    extra={
        "crates/consumer/tests/t.rs": 'mod shadow;\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/shadow.rs": (
            '#[cfg(any(not(feature = "f1"), not(feature = "f2"), all(feature = "f3", feature = "f4", '
            'feature = "f5", feature = "f6", feature = "f7", feature = "f8", feature = "f9")))]\n'
            "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"
        ),
    },
)
check(
    "partial default feature world shadow escape",
    "#[cfg(not(all(feature = \"x\", not(feature = \"y\"))))]\n"
    "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"
    'include!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    manifest_text=manifest(features='default = ["x", "y"]\nx = []\ny = []\n'),
)
check(
    "more than six optional feature pair combination escape",
    '#[cfg(any(not(feature = "a"), not(feature = "b"), all(feature = "c", feature = "d")))]\n'
    "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"
    'include!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    manifest_text=manifest(features="default = []\na = []\nb = []\nc = []\nd = []\ne = []\nf = []\ng = []\n"),
)
check(
    "debug assertions false shadow world escape",
    "#[cfg(debug_assertions)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"
    'include!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
)
check(
    "inline module qualified reexport include",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": 'mod inline {\n    mod sub;\n    sub::include!("../../../outside.rs");\n}\n',
        "crates/consumer/tests/inline/sub.rs": "pub use std::include;\n",
    },
)
check(
    "extern crate helper as std shadows include",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(
        deps='fixture-helper = { path = "../helper" }\n',
        extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n',
    ),
    extra={
        "crates/consumer/tests/t.rs": 'extern crate fixture_helper as std;\nstd::include!("../../../outside.rs");\n',
    },
    helper_lib="#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\npub fn helper() {}\n",
)
check(
    "dead cfg any path attributes are inactive",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": (
            '#[cfg(any())]\n#[path = "../../../outside.rs"]\nmod m;\n'
            '#[cfg_attr(any(), path = "../../../outside.rs")]\nmod n;\n'
        ),
    },
)

# Proc-macro, manifest, and scanner regressions.
check(
    "benign push safe quote preserves provenance",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    None,
    proc_lib=proc_fn(
        '    let mut attrs = Vec::new();\n'
        '    attrs.push(quote::quote! { doc = "ok" });\n'
        '    let out = quote::quote! { #( #[#attrs] )* pub fn ok() {} };\n'
        "    out.into()"
    ),
)
check(
    "per-module const collision does not hide risky body",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=(
        "use proc_macro::TokenStream;\nmod b;\nmod a;\n#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n    a::body().parse().expect(\"ok\")\n}\n"
    ),
    extra={
        "crates/proc/src/a.rs": (
            'const BODY: &str = r#"#[path = "../../../outside.rs"] mod pwn;"#;\n'
            "pub fn body() -> &'static str { BODY }\n"
        ),
        "crates/proc/src/b.rs": 'const BODY: &str = "ok";\n',
    },
)
check(
    "dotted dependency key path helper synthesis",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=proc_fn('    fixture_helper::make().parse().expect("ok")'),
    proc_deps='fixture-helper.path = "../helper"\n',
    helper_deps="",
    helper_lib='pub fn make() -> String { String::from("#[path = \\"../../../outside.rs\\"] mod pwn;") }\n',
)
check(
    "own module bare reexport invocation",
    "mod helper;\nhelper::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    extra={"crates/consumer/src/helper.rs": "pub use fixture_proc::inject;\n"},
    proc_lib=proc_fn('    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")'),
)

# Cargo oracle, profile, build-script, and data-source regressions.
OUT_DIR_GEN_BUILD = (
    "use std::{env, fs, path::Path};\nfn main() {\n"
    "    let out = env::var(\"OUT_DIR\").expect(\"OUT_DIR\");\n"
    "    fs::write(Path::new(&out).join(\"gen.rs\"), \"pub fn generated() {}\\n\").expect(\"write\");\n}\n"
)
oracle_check(
    "oracle static cross-check catches cfg gated path escape with OUT_DIR",
    'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\n'
    '#[cfg(feature = "never_enabled")]\n#[path = "../../../outside.rs"]\nmod pwn;\npub fn lib() {}\n',
    manifest(features="default = []\nnever_enabled = []\n"),
    {"crates/consumer/build.rs": OUT_DIR_GEN_BUILD},
    1,
)
oracle_check(
    "oracle accepts valid build script OUT_DIR include",
    'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\npub fn lib() {}\n',
    manifest(),
    {"crates/consumer/build.rs": OUT_DIR_GEN_BUILD},
    0,
)
oracle_check(
    "oracle honors build script feature cfg value",
    '#[cfg(feature = "on")]\npub const D: &str = include_str!("../../../outside.txt");\npub fn lib() {}\n',
    manifest(features="on = []\n"),
    {
        "crates/consumer/build.rs": (
            "fn main() {\n    println!(\"cargo:rustc-cfg=feature=\\\"on\\\"\");\n}\n"
        ),
    },
    0,
)
oracle_check(
    "oracle wildcard profile override applies to excluded path dependency",
    "pub fn lib() {}\n",
    manifest(deps='fixture-helper = { path = "../helper" }\n'),
    {
        "Cargo.toml": (
            '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types"]\n'
            'exclude = ["crates/helper"]\nresolver = "2"\n'
            '[profile.dev.package."*"]\ndebug-assertions = false\n'
        ),
        "crates/helper/src/lib.rs": (
            '#[cfg(not(debug_assertions))]\npub const D: &str = include_str!("../../../outside.txt");\n'
            "pub fn helper() {}\n"
        ),
    },
    0,
)
oracle_check(
    "oracle example target under tests directory uses normal polarity",
    "pub fn lib() {}\n",
    manifest(autotests="false", extra_targets='[[example]]\nname = "ex"\npath = "tests/ex.rs"\n'),
    {
        "crates/consumer/tests/ex.rs": (
            '#[cfg(not(test))]\nconst DATA: &str = include_str!("../../../outside.txt");\n'
            'fn main() { println!("{}", DATA); }\n'
        ),
    },
    0,
)
oracle_check(
    "empty and object data includes are not Rust sources",
    'pub const A: &str = include_str!("../../../empty.json");\n'
    'pub const B: &str = include_str!("../../../blank.txt");\npub fn lib() {}\n',
    manifest(),
    {"empty.json": "{}\n", "blank.txt": ""},
    0,
    check_build_depinfo=True,
)

# Package profile override inheritance through implicit test -> dev.
directory, repo = with_repo(
    "pub fn lib() {}\n",
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "Cargo.toml": (
            '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types", "crates/helper"]\n'
            'resolver = "2"\n[profile.dev.package.fixture-consumer]\ndebug-assertions = false\n'
        ),
        "crates/consumer/tests/t.rs": (
            '#[cfg(not(debug_assertions))]\npub const D: &str = include_str!("../../../outside.txt");\n'
            '#[cfg(debug_assertions)]\ncompile_error!("wrong profile");\n'
            "#[test]\nfn t() {}\n"
        ),
    },
    prefix="gateway-dto-r19-profile-",
)
try:
    fixture_env = {key: value for key, value in build_env.items() if key != "CARGO_TARGET_DIR"}
    build = subprocess.run(
        ["cargo", "test", "--offline", "--no-run"],
        env=fixture_env,
        cwd=repo,
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert build.returncode == 0, f"profile inheritance cargo test failed\n{build.stdout}{build.stderr}"
    audit = run_xtask(xtask, "check-dto-build-depinfo", repo, repo / "target/debug/deps")
    audit_out = audit.stdout + audit.stderr
    assert audit.returncode == 0, f"profile inheritance build-depinfo failed\n{audit_out}"
finally:
    directory.cleanup()

print("round19 adversarial review fixtures passed")
