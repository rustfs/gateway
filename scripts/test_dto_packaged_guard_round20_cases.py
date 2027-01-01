#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-20 regression fixtures for the DTO package-boundary guard.

Covers the eighteenth adversarial review round: proc-macro mutator/token-alias/sentinel/taint
and dev-dependency alias fixes, structural toml_lite array-of-tables parsing, shadow-gate cfg
truth and feature-solver witness coverage, item_end stopping, unresolved import fallback, std
glob/self reexports, dead cfg narrowing, macro_use extern crate shadows, example helper polarity,
OUT_DIR stub safety and submodule stubs, cargo-test profile worlds, standalone OUT_DIR fail-closed
ownership, plain-text data classification, deep-nesting fail-closed, dep-info uplifted rules, and
build-depinfo diagnostics.
"""

import os
import subprocess

from dto_guard_fixture_lib import build_env, build_xtask, manifest, run_xtask, with_repo

xtask = build_xtask()
OUTSIDE = "outside crate directory crates/consumer"
PROC_MSG = "invokes workspace proc macro"


def check(name, consumer_lib, expected, manifest_text=None, extra=None, proc_lib=None, helper_lib=None):
    directory, repo = with_repo(
        consumer_lib,
        manifest_text=manifest_text or manifest(),
        extra=extra,
        proc_lib=proc_lib,
        helper_lib=helper_lib,
        prefix="gateway-dto-r20-",
    )
    try:
        result = run_xtask(xtask, "check-dto-packaged-paths", repo, timeout=240)
        output = result.stdout + result.stderr
        if expected is None:
            assert result.returncode == 0, f"{name}: guard failed\n{output}"
        else:
            assert result.returncode != 0, f"{name}: guard unexpectedly passed\n{output}"
            assert expected in output, f"{name}: missing {expected!r} in\n{output}"
    finally:
        directory.cleanup()


def oracle_check(name, consumer_lib, manifest_text, extra, expect_rc):
    directory, repo = with_repo(
        consumer_lib,
        manifest_text=manifest_text,
        extra=extra,
        prefix="gateway-dto-r20-oracle-",
    )
    try:
        result = run_xtask(xtask, "check-dto-cargo-oracle", repo, timeout=240)
        output = result.stdout + result.stderr
        assert result.returncode == expect_rc, f"{name}: oracle rc={result.returncode}, expected {expect_rc}\n{output}"
    finally:
        directory.cleanup()


def proc_fn(body):
    return (
        "use proc_macro::TokenStream;\n#[proc_macro]\n"
        "pub fn inject(input: TokenStream) -> TokenStream {\n"
        f"{body}\n}}\n"
    )


TEST_TARGET = '[[test]]\nname = "t"\npath = "tests/t.rs"\n'

# Library cfg(test) modules may live under the crate's tests/ subpath in test probes.
check(
    "lib cfg test module under tests subpath is allowed",
    '#[cfg(test)]\n#[path = "../tests/support.rs"]\nmod support;\npub fn lib() {}\n',
    None,
    extra={"crates/consumer/tests/support.rs": "pub fn support() {}\n"},
)

# Proc-macro round-18 regressions.
check(
    "write_str mutator does not leave stale safe value",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=proc_fn(
        '    use std::fmt::Write;\n    let mut s = String::new();\n'
        '    s.write_str("#[path = \\"../../../outside.rs\\"] mod pwn;").unwrap();\n'
        '    s.parse().expect("ok")'
    ),
)
check(
    "inline module token alias constructors are tracked",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=(
        "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, TokenStream, TokenTree};\n"
        "mod pm {\n    pub use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, TokenTree};\n}\n"
        "use pm::Ident as I;\nuse pm::Punct as P;\nuse pm::Group as G;\n#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n"
        "    let span = proc_macro::Span::call_site();\n"
        "    let inner: TokenStream = vec![\n"
        '        TokenTree::Ident(I::new("path", span)),\n'
        "        TokenTree::Punct(P::new('=', Spacing::Alone)),\n"
        '        TokenTree::Literal(Literal::string("../../../outside.rs")),\n'
        "    ].into_iter().collect();\n"
        "    vec![\n        TokenTree::Punct(P::new('#', Spacing::Alone)),\n"
        "        TokenTree::Group(G::new(Delimiter::Bracket, inner)),\n"
        '        TokenTree::Ident(I::new("mod", span)),\n        TokenTree::Ident(I::new("pwn", span)),\n'
        "    ].into_iter().collect()\n}\n"
    ),
)
check(
    "unknown Punct char value fails closed",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=proc_fn(
        '    let span = proc_macro::Span::call_site();\n'
        '    let c = String::from("#").chars().next().unwrap();\n'
        "    let hash = proc_macro::Punct::new(c, proc_macro::Spacing::Alone);\n"
        "    let inner: TokenStream = vec![\n"
        '        proc_macro::TokenTree::Ident(proc_macro::Ident::new("path", span)),\n'
        "        proc_macro::TokenTree::Punct(proc_macro::Punct::new('=', proc_macro::Spacing::Alone)),\n"
        '        proc_macro::TokenTree::Literal(proc_macro::Literal::string("../../../outside.rs")),\n'
        "    ].into_iter().collect();\n"
        "    vec![\n        proc_macro::TokenTree::Punct(hash),\n"
        "        proc_macro::TokenTree::Group(proc_macro::Group::new(proc_macro::Delimiter::Bracket, inner)),\n"
        '        proc_macro::TokenTree::Ident(proc_macro::Ident::new("mod", span)),\n'
        '        proc_macro::TokenTree::Ident(proc_macro::Ident::new("pwn", span)),\n'
        "    ].into_iter().collect()"
    ),
)
check(
    "benign return input passthrough stays accepted",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    None,
    proc_lib=proc_fn("    return input;"),
)

# Paths/cfg round-18 regressions.
check(
    "feature gated shadow macro in excluded test hides nothing",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(features="default = []\nx = []\n", extra_targets=TEST_TARGET),
    extra={
        "crates/consumer/tests/t.rs": (
            '#[cfg(feature = "x")]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n'
            'include!("../../../outside.rs");\n#[test]\nfn it() {}\n'
        ),
    },
)
check(
    "dead attributed brace item does not swallow following include",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets=TEST_TARGET),
    extra={
        "crates/consumer/tests/t.rs": '#[cfg(any())]\nm! { }\ninclude!("../../../outside.rs");\n#[test]\nfn it() {}\n',
    },
)
check(
    "local std glob reexport resolves real include macro",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets=TEST_TARGET),
    extra={
        "crates/consumer/tests/t.rs": 'mod std { pub use ::core::*; }\nstd::include!("../../../outside.rs");\npub fn f() {}\n',
    },
)
check(
    "dead cfg any include in normal lib stays dead",
    '#[cfg(any())]\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    None,
)
check(
    "nested cfg_attr dead path attribute stays dead",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(extra_targets=TEST_TARGET),
    extra={
        "crates/consumer/tests/t.rs": (
            '#[cfg_attr(all(), cfg(any()))]\n#[path = "../../../outside.rs"]\nmod pwn;\n#[test]\nfn it() {}\n'
        ),
    },
)
check(
    "macro_use extern crate helper shadow is modeled",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(
        deps='fixture-helper = { path = "../helper" }\n',
        extra_targets=TEST_TARGET,
    ),
    extra={
        "crates/consumer/tests/t.rs": (
            "#[macro_use]\nextern crate fixture_helper;\ninclude!(\"../../../outside.rs\");\npub fn f() {}\n"
        ),
    },
    helper_lib="#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\npub fn helper() {}\n",
)
check(
    "toml array table single quoted triple quote does not truncate manifest",
    "pub fn lib() {}\n",
    "outside-evil",
    manifest_text=(
        '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n'
        '[features]\nnever_enabled = []\n'
        "[[test]]\nname = \"t\"\npath = \"tests/t.rs\"\nnote = '\"\"\"'\n"
        '[dependencies]\nfixture-proc = { path = "../proc" }\n'
        'outside-evil = { path = "../../../../escapecrate" }\n'
    ),
)
check(
    "deep token nesting fails closed without crashing",
    "pub fn lib() {}\npub fn f() { " + "(" * 20000 + ")" * 20000 + " }\n",
    "nesting",
)

# Oracle/dep-info round-18 regressions.
ORACLE_OUT_DIR_BUILD = (
    "use std::{env, fs, path::Path};\nfn main() {\n"
    "    let out = env::var(\"OUT_DIR\").expect(\"OUT_DIR\");\n"
    "    fs::write(Path::new(&out).join(\"gen.rs\"), \"pub fn generated() {}\\n\").expect(\"write\");\n}\n"
)
oracle_check(
    "oracle accepts OUT_DIR include in submodule",
    "mod nested;\npub fn lib() {}\n",
    manifest(),
    {
        "crates/consumer/build.rs": ORACLE_OUT_DIR_BUILD,
        "crates/consumer/src/nested.rs": 'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\n',
    },
    0,
)
oracle_check(
    "plain text data include with hyphen is not Rust source",
    'pub const D: &str = include_str!("../../../outside.txt");\npub fn lib() {}\n',
    manifest(),
    {"outside.txt": "rustfs-gateway\n"},
    0,
)
oracle_check(
    "toml datetime metadata manifest parses",
    "pub fn lib() {}\n",
    manifest() + "\n[package.metadata.review]\nstamp = 2024-01-01 12:00:00Z\n",
    {},
    0,
)
oracle_check(
    "uplifted example dep-info does not break build audit",
    "pub fn lib() {}\n",
    manifest(autotests="false", extra_targets='[[example]]\nname = "ex"\npath = "tests/ex.rs"\n'),
    {"crates/consumer/tests/ex.rs": "fn main() {}\n"},
    0,
)

# Cargo-test lib unit uses the test profile; standalone build-depinfo must pass.
directory, repo = with_repo(
    '#[cfg(debug_assertions)]\npub const A: &str = include_str!("../../../outside.txt");\n'
    '#[cfg(not(debug_assertions))]\npub const B: &str = include_str!("../../../data.txt");\npub fn lib() {}\n',
    manifest_text=manifest(),
    extra={
        "Cargo.toml": (
            '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types", "crates/helper"]\n'
            'resolver = "2"\n[profile.test]\ndebug-assertions = false\n'
        ),
    },
    prefix="gateway-dto-r20-profile-",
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
    assert build.returncode == 0, f"profile test cargo test failed\n{build.stdout}{build.stderr}"
    audit = run_xtask(xtask, "check-dto-build-depinfo", repo, repo / "target/debug/deps")
    audit_out = audit.stdout + audit.stderr
    assert audit.returncode == 0, f"cargo test profile build-depinfo failed\n{audit_out}"
finally:
    directory.cleanup()

# RUSTC_WRAPPER observed unit facts override profile inference for the oracle.
directory, repo = with_repo(
    '#[cfg(debug_assertions)]\npub const A: &str = include_str!("../../../data.txt");\n'
    '#[cfg(not(debug_assertions))]\npub const B: &str = include_str!("../../../outside.txt");\npub fn lib() {}\n',
    manifest_text=manifest(),
    extra={},
    prefix="gateway-dto-r20-observed-",
)
try:
    observed_env = dict(build_env, RUSTFLAGS="-C debug-assertions=off")
    result = subprocess.run(
        [str(xtask), "check-dto-cargo-oracle", str(repo)],
        env=observed_env,
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert result.returncode == 0, f"observed debug-assertions oracle failed\n{result.stdout}{result.stderr}"
    second = run_xtask(xtask, "check-dto-cargo-oracle", repo, timeout=240)
    assert second.returncode == 0, f"cached-unit oracle fallback failed\n{second.stdout}{second.stderr}"
finally:
    directory.cleanup()

# OUT_DIR stub mode must never follow a tracked symlink or write outside scratch.
directory, repo = with_repo(
    'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\npub fn lib() {}\n',
    manifest_text=manifest(),
    extra={"crates/consumer/build.rs": ORACLE_OUT_DIR_BUILD},
    prefix="gateway-dto-r20-stub-",
)
try:
    (repo / "crates/consumer/__dto_guard_out_dir__").symlink_to("src")
    def source_paths():
        return sorted(
            str(path.relative_to(repo))
            for path in repo.rglob("*")
            if ".git" not in path.parts and "target" not in path.parts and path.name != "Cargo.lock"
        )

    before = source_paths()
    result = run_xtask(xtask, "check-dto-cargo-oracle", repo, timeout=240)
    assert result.returncode != 0, f"stub symlink fixture unexpectedly passed\n{result.stdout}{result.stderr}"
    after = source_paths()
    assert before == after, f"stub symlink fixture wrote into repo: {set(after) - set(before)}"
finally:
    directory.cleanup()

# Compiler-first target probes (round 21 innovation step 2).
check(
    "test target cfg-widened path attribute outside is caught by probe",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets=TEST_TARGET),
    extra={
        "crates/consumer/tests/t.rs": (
            '#[cfg(windows)]\n#[path = "../../../outside.rs"]\nmod pwn;\n#[test]\nfn it() {}\n'
        ),
    },
)
check(
    "example target helper data include is exempt in normal polarity",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(
        autotests="false",
        extra_targets='[[example]]\nname = "ex"\npath = "tests/ex.rs"\n',
    ),
    extra={
        "crates/consumer/tests/ex.rs": 'mod helper;\nfn main() { println!("{}", helper::D); }\n',
        "crates/consumer/tests/helper.rs": '#[cfg(not(test))]\npub const D: &str = include_str!("../../../outside.txt");\n',
    },
)
check(
    "test target helper data include is exempt under harness",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(autotests="false", extra_targets=TEST_TARGET),
    extra={
        "crates/consumer/tests/t.rs": 'mod helper;\n#[test]\nfn it() { let _ = helper::D; }\n',
        "crates/consumer/tests/helper.rs": 'pub const D: &str = include_str!("../../../outside.txt");\n',
    },
)

print("round20 adversarial review fixtures passed")
