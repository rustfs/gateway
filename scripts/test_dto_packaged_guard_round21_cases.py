#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-21 regression fixtures for the DTO package-boundary guard.

Covers the round-20 adversarial review classes: target-cfg module/fragment/cfg_attr shadows,
build-script dead literal/dynamic/helper/bytes/format/env evaluation, dependency feature and
reexport chains including `$crate` aliases, profile package specs and opt-level worlds, target-cpu
and rustflags token-boundary facts, config target-dir/compiler override rejection and the xtask
build guard, `--cfg test` tests-subpath support, dep-info self-delete integrity, sanitized guard
builds, and proc-macro constructor/parse/push/quote cases end to end.
"""

import os
import subprocess
import tempfile
from functools import partial
from pathlib import Path

from dto_guard_fixture_lib import (
    build_env,
    build_xtask,
    check_with_repo,
    manifest,
    oracle_check_with_repo,
    proc_fn,
    run_xtask,
    with_repo,
)

xtask = build_xtask()

check = partial(check_with_repo, xtask, prefix="gateway-dto-r21-", timeout=240)
oracle_check = partial(oracle_check_with_repo, xtask, prefix="gateway-dto-r21-oracle-", exact_rc=True, timeout=240)
OUTSIDE = "outside crate directory crates/consumer"
PROC_MSG = "invokes workspace proc macro"
TEST_TARGET = '[[test]]\nname = "t"\npath = "tests/t.rs"\n'
WORKSPACE = '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types", "crates/helper"]\nresolver = "2"\n'
HELPER_DEP = 'fixture-helper = { path = "../helper" }\n'
SHADOW_MACRO = "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"


# Target-cfg-gated modules, include! fragments, and cfg_attr path selection.
check(
    "target cfg module declaration shadow fails closed",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets=TEST_TARGET),
    extra={
        "crates/consumer/tests/t.rs": '#[cfg(unix)]\nmod common;\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/common.rs": SHADOW_MACRO,
    },
)
check(
    "target cfg include fragment shadow fails closed",
    '#[cfg(unix)]\ninclude!("frag.rs");\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    extra={"crates/consumer/src/frag.rs": "macro_rules! include { ($($t:tt)*) => {}; }\n"},
)
check(
    "target cfg_attr path selection shadow fails closed",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets=TEST_TARGET),
    extra={
        "crates/consumer/tests/t.rs": (
            '#[cfg_attr(unix, path = "shadow.rs")]\nmod common;\ninclude!("../../../outside.rs");\n'
        ),
        "crates/consumer/tests/common.rs": "pub fn benign() {}\n",
        "crates/consumer/tests/shadow.rs": SHADOW_MACRO,
    },
)
check(
    "unconditional module shadow control passes",
    'mod common;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    None,
    extra={"crates/consumer/src/common.rs": SHADOW_MACRO},
)

# Build-script directive evaluation: dead literals, split/helper/bytes/format/dynamic output.
BS_SHADOW = (
    '#[cfg(not(bs_cfg))]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n'
    'include!("../../../outside.rs");\npub fn lib() {}\n'
)
check(
    "build script dead literal cfg is not applied",
    '#[cfg(shadow)]\nmacro_rules! include { ($($t:tt)*) => {}; }\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    extra={"crates/consumer/build.rs": 'fn main() { let _note = "cargo:rustc-cfg=shadow"; }\n'},
)
check(
    "build script helper module cfg is evaluated",
    BS_SHADOW,
    OUTSIDE,
    extra={
        "crates/consumer/build.rs": "mod helper;\nfn main() { helper::emit(); }\n",
        "crates/consumer/helper.rs": 'pub fn emit() { println!("cargo:rustc-cfg=bs_cfg"); }\n',
    },
)
check(
    "build script byte string cfg is evaluated",
    BS_SHADOW,
    OUTSIDE,
    extra={
        "crates/consumer/build.rs": (
            'fn main() { use std::io::Write; '
            'std::io::stdout().write_all(b"cargo:rustc-cfg=bs_cfg\\n").unwrap(); }\n'
        ),
    },
)
check(
    "build script split print cfg is evaluated",
    BS_SHADOW,
    OUTSIDE,
    extra={"crates/consumer/build.rs": 'fn main() { print!("cargo:rustc-cfg="); println!("bs_cfg"); }\n'},
)
check(
    "build script format cfg is evaluated",
    BS_SHADOW,
    OUTSIDE,
    extra={"crates/consumer/build.rs": 'fn main() { println!("cargo:rustc-cfg={}", "bs_cfg"); }\n'},
)
check(
    "build script dynamic cfg fails closed",
    '#[cfg(gen)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    extra={
        "crates/consumer/build.rs": (
            'fn main() { let name = std::env::var("DTO_CFG").unwrap_or_else(|_| "gen".into()); '
            'println!("cargo:rustc-cfg={}", name); }\n'
        ),
    },
)
check(
    "build script format placeholder benign control",
    "pub fn lib() {}\n",
    None,
    extra={"crates/consumer/build.rs": 'fn main() { println!("cargo:rustc-cfg={}", "mycfg"); }\n'},
)
check(
    "build script dynamic env include resolves",
    'include!(concat!(env!("GEN_DIR"), "/part.rs"));\npub fn lib() {}\n',
    None,
    extra={
        "crates/consumer/build.rs": 'fn main() { println!("cargo:rustc-env=GEN_DIR={}", "gen"); }\n',
        "crates/consumer/src/gen/part.rs": "pub fn part() {}\n",
    },
)
check(
    "build script literal env include escape fails closed",
    'include!(env!("GEN_DIR"));\npub fn lib() {}\n',
    OUTSIDE,
    extra={"crates/consumer/build.rs": 'fn main() { println!("cargo:rustc-env=GEN_DIR=../../../outside.rs"); }\n'},
)

# Dependency features, re-export chains, and $crate alias synthesis.
check(
    "dependency default-features false removes default shadow",
    '#[macro_use]\nextern crate fixture_helper;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    manifest_text=manifest(deps='fixture-helper = { path = "../helper", default-features = false }\n'),
    extra={
        "crates/helper/Cargo.toml": (
            '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n'
            "[features]\ndefault = [\"shadow\"]\nshadow = []\n"
        ),
    },
    helper_lib='#[cfg(feature = "shadow")]\n' + SHADOW_MACRO + "pub fn helper() {}\n",
    helper_deps="",
)
check(
    "dependency default feature shadow control passes",
    '#[macro_use]\nextern crate fixture_helper;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    None,
    manifest_text=manifest(deps=HELPER_DEP),
    extra={
        "crates/helper/Cargo.toml": (
            '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n'
            "[features]\ndefault = [\"shadow\"]\nshadow = []\n"
        ),
    },
    helper_lib='#[cfg(feature = "shadow")]\n' + SHADOW_MACRO + "pub fn helper() {}\n",
    helper_deps="",
)
check(
    "dependency enabled nondefault feature shadow control passes",
    '#[macro_use]\nextern crate fixture_helper;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    None,
    manifest_text=manifest(deps='fixture-helper = { path = "../helper", features = ["x"] }\n'),
    extra={
        "crates/helper/Cargo.toml": (
            '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n[features]\nx = []\n'
        ),
    },
    helper_lib='#[cfg(feature = "x")]\n' + SHADOW_MACRO + "pub fn helper() {}\n",
    helper_deps="",
)
check(
    "dependency out-of-line reexport chain fails closed",
    'fixture_helper::inc!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    manifest_text=manifest(deps=HELPER_DEP),
    helper_lib="mod sub;\npub use sub::inc;\n",
    extra={"crates/helper/src/sub.rs": "pub use std::include as inc;\n"},
    helper_deps="",
)
check(
    "dependency glob out-of-line reexport fails closed",
    'use fixture_helper::*;\ninc!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    manifest_text=manifest(deps=HELPER_DEP),
    helper_lib="mod sub;\npub use sub::inc;\n",
    extra={"crates/helper/src/sub.rs": "pub use std::include as inc;\n"},
    helper_deps="",
)
check(
    "dependency nested macro reexport fails closed",
    'include!(fixture_helper::m::dto_path!());\npub fn lib() {}\n',
    "cannot resolve dependency macro",
    manifest_text=manifest(deps=HELPER_DEP),
    helper_lib=(
        '#[macro_export]\nmacro_rules! dto_path { () => { "../../../outside.rs" }; }\n'
        "pub mod m { pub use crate::dto_path; }\npub fn helper() {}\n"
    ),
    helper_deps="",
)
check(
    "dependency nested include reexport control passes",
    'use fixture_helper::m::include;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    None,
    manifest_text=manifest(deps=HELPER_DEP),
    helper_lib=SHADOW_MACRO + "pub mod m { pub use crate::include; }\npub fn helper() {}\n",
    helper_deps="",
)
check(
    "dependency crate alias include in macro body fails closed",
    "fixture_helper::m!();\npub fn lib() {}\n",
    "include! inside a macro_rules! body",
    manifest_text=manifest(deps=HELPER_DEP),
    helper_lib=(
        "pub use std::include as i;\n"
        '#[macro_export]\nmacro_rules! m { () => { mod inner { $crate::i!("../../../outside.rs"); } } }\n'
        "pub fn helper() {}\n"
    ),
    helper_deps="",
)

# Config overrides, target-restricted rustflags, and --cfg test support.
check(
    "config target-dir rejected",
    "pub fn lib() {}\n",
    "target-dir",
    extra={".cargo/config.toml": '[build]\ntarget-dir = "alt-target"\n'},
)
check(
    "config non-host target rejected",
    "pub fn lib() {}\n",
    "target overrides the Cargo build target",
    extra={".cargo/config.toml": '[build]\ntarget = "wasm32-unknown-unknown"\n'},
)
check(
    "config rustc override rejected",
    "pub fn lib() {}\n",
    "overrides the compiler",
    extra={".cargo/config.toml": '[build]\nrustc = "./fake-rustc.sh"\n'},
)
check(
    "config rustc wrapper override rejected",
    "pub fn lib() {}\n",
    "overrides the compiler",
    extra={".cargo/config.toml": '[build]\nrustc-wrapper = "./fake-wrapper.sh"\n'},
)
check(
    "legacy config rustc override rejected",
    "pub fn lib() {}\n",
    "overrides the compiler",
    extra={".cargo/config": '[build]\nrustc = "./fake-rustc.sh"\n'},
)
check(
    "target-specific config rustflags are not host cfgs",
    '#[cfg(shadow)]\nmacro_rules! include { ($($t:tt)*) => {}; }\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    extra={".cargo/config.toml": "[target.'cfg(windows)']\nrustflags = [\"--cfg\", \"shadow\"]\n"},
)
check(
    "build config rustflags control passes",
    '#[cfg(shadow)]\nmacro_rules! include { ($($t:tt)*) => {}; }\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    None,
    extra={".cargo/config.toml": '[build]\nrustflags = ["--cfg", "shadow"]\n'},
)
CFG_TEST_SUPPORT_EXTRA = {
    ".cargo/config.toml": '[build]\nrustflags = ["--cfg", "test"]\n',
    "crates/consumer/tests/support.rs": "pub fn support() {}\n",
}
check(
    "cfg test rustflags allows tests subpath module",
    '#[cfg(test)]\n#[path = "../tests/support.rs"]\nmod support;\npub fn lib() {}\n',
    None,
    extra=CFG_TEST_SUPPORT_EXTRA,
)
oracle_check(
    "oracle cfg test rustflags allows tests subpath module",
    '#[cfg(test)]\n#[path = "../tests/support.rs"]\nmod support;\npub fn lib() {}\n',
    manifest(),
    CFG_TEST_SUPPORT_EXTRA,
    0,
)

# Compiler-oracle profile/opt-level, target-cpu, and rustflags token-boundary facts.
oracle_check(
    "oracle profile versioned package spec applies",
    '#[cfg(not(debug_assertions))]\npub const D: &str = include_str!("../../../outside.rs");\n'
    '#[cfg(debug_assertions)]\npub const E: &str = include_str!("../../../data.txt");\npub fn lib() {}\n',
    manifest(),
    {"Cargo.toml": WORKSPACE + '[profile.dev.package."fixture-consumer@0.1.0"]\ndebug-assertions = false\n'},
    1,
)
oracle_check(
    "oracle profile underscore package spec does not match",
    '#[cfg(debug_assertions)]\npub const D: &str = include_str!("../../../outside.rs");\n'
    '#[cfg(not(debug_assertions))]\npub const E: &str = include_str!("../../../data.txt");\npub fn lib() {}\n',
    manifest(),
    {"Cargo.toml": WORKSPACE + "[profile.dev.package.fixture_consumer]\ndebug-assertions = false\n"},
    1,
)
ORACLE_OPT_LIB = (
    '#[cfg(debug_assertions)]\npub const D: &str = include_str!("../../../outside.rs");\n'
    '#[cfg(not(debug_assertions))]\npub const E: &str = include_str!("../../../outside.txt");\npub fn lib() {}\n'
)
ORACLE_OPT_CONFIG = {".cargo/config.toml": '[build]\nrustflags = ["-C", "opt-level=3"]\n'}
oracle_check(
    "oracle profile package opt-level drives debug assertions",
    ORACLE_OPT_LIB,
    manifest(),
    {"Cargo.toml": WORKSPACE + "[profile.dev.package.fixture-consumer]\nopt-level = 3\n", **ORACLE_OPT_CONFIG},
    1,
)
oracle_check(
    "oracle profile opt-level control without package override",
    ORACLE_OPT_LIB,
    manifest(),
    dict(ORACLE_OPT_CONFIG),
    0,
)
oracle_check(
    "oracle env profile opt-level drives debug assertions",
    ORACLE_OPT_LIB,
    manifest(),
    dict(ORACLE_OPT_CONFIG),
    1,
    env_extra={"CARGO_PROFILE_DEV_OPT_LEVEL": "3"},
)


def host_target_feature_shift():
    def features(args):
        result = subprocess.run(
            ["rustc", "--print", "cfg", *args],
            cwd=Path(__file__).resolve().parent.parent,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode != 0 or "not a recognized processor" in result.stderr:
            return None
        return {
            line.split('"')[1] for line in result.stdout.splitlines() if line.startswith('target_feature="')
        }

    base = features([])
    assert base is not None, "rustc --print cfg failed"
    removed_fallback = None
    for cpu in ("x86-64-v3", "apple-m2", "neoverse-v1", "neoverse-n1", "cortex-a72", "haswell", "znver3", "generic"):
        current = features(["-C", f"target-cpu={cpu}"])
        if current is None:
            continue
        added = sorted(current - base)
        if added:
            return "added", cpu, added[0]
        removed = sorted(base - current)
        if removed and removed_fallback is None:
            removed_fallback = "removed", cpu, removed[0]
    return removed_fallback


CPU_SHIFT = host_target_feature_shift()
assert CPU_SHIFT is not None, "no target-cpu changes any target_feature on this host"
CPU_DIRECTION, CPU_NAME, CPU_FEATURE = CPU_SHIFT
if CPU_DIRECTION == "added":
    CPU_LIB = (
        f'#[cfg(target_feature = "{CPU_FEATURE}")]\npub const D: &str = include_str!("../../../outside.rs");\n'
        f'#[cfg(not(target_feature = "{CPU_FEATURE}"))]\npub const E: &str = include_str!("../../../data.txt");\n'
        "pub fn lib() {}\n"
    )
else:
    CPU_LIB = (
        f'#[cfg(target_feature = "{CPU_FEATURE}")]\npub const E: &str = include_str!("../../../data.txt");\n'
        f'#[cfg(not(target_feature = "{CPU_FEATURE}"))]\npub const D: &str = include_str!("../../../outside.rs");\n'
        "pub fn lib() {}\n"
    )
oracle_check(
    "oracle target-cpu baseline target features apply",
    CPU_LIB,
    manifest(),
    {".cargo/config.toml": f'[build]\nrustflags = ["-C", "target-cpu={CPU_NAME}"]\n'},
    1,
)
oracle_check(
    "oracle target-cpu baseline control",
    CPU_LIB,
    manifest(),
    {},
    0,
)

SPACE_CFG_LIB = (
    '#[cfg(foo = "a b")]\npub const D: &str = include_str!("../../../outside.rs");\n'
    '#[cfg(not(foo = "a b"))]\npub const E: &str = include_str!("../../../data.txt");\npub fn lib() {}\n'
)
oracle_check(
    "oracle rustflags token boundary with spaces applies cfg",
    SPACE_CFG_LIB,
    manifest(),
    {".cargo/config.toml": '[build]\nrustflags = ["--cfg", "foo=\\"a b\\""]\n'},
    1,
)
oracle_check(
    "oracle rustflags space cfg control",
    SPACE_CFG_LIB,
    manifest(),
    {},
    0,
)

# Proc-macro constructor, parse, push, and quote synthesis regressions.
PROC_CTOR_REF = (
    "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, Span, TokenStream, TokenTree};\n"
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    "    let span = Span::call_site();\n    let p_new = &Punct::new;\n"
    '    let inner: TokenStream = vec![TokenTree::Ident(Ident::new("path", span)), '
    "TokenTree::Punct(Punct::new('=', Spacing::Alone)), "
    'TokenTree::Literal(Literal::string("../../../outside.rs"))].into_iter().collect();\n'
    "    vec![TokenTree::Punct(p_new('#', Spacing::Alone)), "
    "TokenTree::Group(Group::new(Delimiter::Bracket, inner)), "
    'TokenTree::Ident(Ident::new("mod", span)), TokenTree::Ident(Ident::new("pwn", span)), '
    "TokenTree::Punct(Punct::new(';', Spacing::Alone))].into_iter().collect()\n}\n"
)
check(
    "proc constructor reference wrapper fails closed",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=PROC_CTOR_REF,
)
check(
    "proc ufcs str parse sink fails closed",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=proc_fn('    str::parse::<TokenStream>("#[path = \\"../../../outside.rs\\"] mod pwn;").unwrap()'),
)
PROC_PUSH_LOOPS = (
    "use proc_macro::{TokenStream, TokenTree};\nfn pass(out: TokenStream) -> TokenStream { out }\n"
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let a = "#".parse::<TokenStream>().unwrap();\n'
    '    let b = "[path = \\"../../../outside.rs\\"]".parse::<TokenStream>().unwrap();\n'
    '    let c = "mod pwn;".parse::<TokenStream>().unwrap();\n'
    "    let mut items: Vec<TokenTree> = Vec::new();\n"
    "    for t in a { items.push(t); }\n    for t in b { items.push(t); }\n    for t in c { items.push(t); }\n"
    "    pass(items.into_iter().collect())\n}\n"
)
check(
    "proc push loops through tail helper fail closed",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=PROC_PUSH_LOOPS,
)
PROC_FORMAT_IDENT_DELIM = (
    "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, Span, TokenStream, TokenTree};\n"
    "use proc_macro::Delimiter::Bracket as Brace;\n"
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    "    let span = Span::call_site();\n"
    '    let inner: TokenStream = vec![TokenTree::Ident(quote::format_ident!("path")), '
    "TokenTree::Punct(Punct::new('=', Spacing::Alone)), "
    'TokenTree::Literal(Literal::string("../../../outside.rs"))].into_iter().collect();\n'
    "    vec![TokenTree::Punct(Punct::new('#', Spacing::Alone)), "
    "TokenTree::Group(Group::new(Brace, inner)), "
    'TokenTree::Ident(quote::format_ident!("mod")), TokenTree::Ident(Ident::new("pwn", span)), '
    "TokenTree::Punct(Punct::new(';', Spacing::Alone))].into_iter().collect()\n}\n"
)
check(
    "proc format_ident delimiter alias fails closed",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=PROC_FORMAT_IDENT_DELIM,
)
PROC_QUOTE_SHADOW_AFTER = (
    "use proc_macro::TokenStream;\n"
    "mod b { macro_rules! q { () => {}; } pub fn other() { q!(); } }\n"
    "mod a { use quote::quote as q; pub fn safe() -> proc_macro2::TokenStream { "
    'let x = q! { doc = "ok" }; quote::quote! { #[#x] pub fn ok() {} } } }\n'
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { a::safe().into() }\n"
)
check(
    "proc quote alias lexical scoping control",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    None,
    proc_lib=PROC_QUOTE_SHADOW_AFTER,
)
PROC_QUOTE_SPANNED = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    "    let span = proc_macro2::Span::call_site();\n"
    '    let x = quote::quote_spanned! { span => doc = "ok" };\n'
    "    quote::quote! { #[#x] pub fn ok() {} }.into()\n}\n"
)
check(
    "proc quote_spanned benign control",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    None,
    proc_lib=PROC_QUOTE_SPANNED,
)
PROC_QUOTE_SPANNED_UNSAFE = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    "    let span = proc_macro2::Span::call_site();\n"
    '    let x = quote::quote_spanned! { span => #[path = "../../../outside.rs"] mod pwn; };\n'
    "    quote::quote! { #x }.into()\n}\n"
)
check(
    "proc quote_spanned unsafe template fails closed",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=PROC_QUOTE_SPANNED_UNSAFE,
)

# Missing untrusted out-of-line proc-macro fragment still fails closed.
check(
    "proc constructor reference out of line module files fail closed",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    PROC_MSG,
    proc_lib=(
        "use proc_macro::TokenStream;\nmod a; mod b; mod c;\n#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n"
        "    let inner = TokenStream::from_iter([\n"
        '        proc_macro::TokenTree::Ident(c::ident("path")),\n'
        "        proc_macro::TokenTree::Punct(proc_macro::Punct::new('=', proc_macro::Spacing::Alone)),\n"
        '        proc_macro::TokenTree::Literal(proc_macro::Literal::string("../../../outside.rs")),\n'
        "    ]);\n"
        "    TokenStream::from_iter([\n"
        "        proc_macro::TokenTree::Punct(a::hash()),\n"
        "        proc_macro::TokenTree::Group(b::bracket(inner)),\n"
        '        proc_macro::TokenTree::Ident(c::ident("mod")),\n'
        '        proc_macro::TokenTree::Ident(c::ident("pwn")),\n'
        "        proc_macro::TokenTree::Punct(proc_macro::Punct::new(';', proc_macro::Spacing::Alone)),\n"
        "    ])\n}\n"
    ),
    extra={
        "crates/proc/src/a.rs": "pub fn hash() -> proc_macro::Punct { proc_macro::Punct::new('#', proc_macro::Spacing::Alone) }\n",
        "crates/proc/src/b.rs": (
            "pub fn bracket(inner: proc_macro::TokenStream) -> proc_macro::Group { "
            "proc_macro::Group::new(proc_macro::Delimiter::Bracket, inner) }\n"
        ),
        "crates/proc/src/c.rs": (
            'pub fn ident(name: &str) -> proc_macro::Ident { proc_macro::Ident::new(name, proc_macro::Span::call_site()) }\n'
        ),
    },
)

# Dep-info integrity: a build script deleting its own dep-info leaves an expected unit missing.
SELF_DELETE_BODY = (
    "use std::{env, fs, path::Path};\n__INCLUDE__fn main() {\n"
    '    let out = env::var("OUT_DIR").expect("OUT_DIR");\n'
    "    let debug = Path::new(&out).parent().unwrap().parent().unwrap().parent().unwrap().to_path_buf();\n"
    '    let build_dir = debug.join("build");\n'
    "    if let Ok(entries) = fs::read_dir(&build_dir) {\n"
    "        for e in entries.flatten() {\n"
    "            if let Ok(files) = fs::read_dir(e.path()) {\n"
    "                for f in files.flatten() {\n"
    "                    let name = f.file_name().to_string_lossy().into_owned();\n"
    '                    if name.starts_with("build_script_") && name.ends_with(".d") {\n'
    "                        let _ = fs::remove_file(f.path());\n"
    "                    }\n"
    "                }\n"
    "            }\n"
    "        }\n"
    "    }\n"
    "}\n"
)


def depinfo_self_delete_case(name, build_rs):
    directory, repo = with_repo(
        "pub fn lib() {}\n",
        manifest_text=manifest(),
        extra={"crates/consumer/build.rs": build_rs},
        prefix="gateway-dto-r21-selfdel-",
    )
    try:
        fixture_env = {key: value for key, value in build_env.items() if key != "CARGO_TARGET_DIR"}
        build = subprocess.run(
            ["cargo", "build", "--offline", "--quiet"],
            env=fixture_env,
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=240,
        )
        assert build.returncode == 0, f"{name}: cargo build failed\n{build.stdout}{build.stderr}"
        audit = run_xtask(xtask, "check-dto-build-depinfo", repo, repo / "target/debug/deps", timeout=240)
        audit_out = audit.stdout + audit.stderr
        assert audit.returncode == 1, (
            f"{name}: build-depinfo rc={audit.returncode}, expected exact rc=1 for a missing expected unit\n{audit_out}"
        )
        assert "is missing; build the unit or audit an authentic build" in audit_out, (
            f"{name}: missing expected-unit diagnostic\n{audit_out}"
        )
    finally:
        directory.cleanup()


depinfo_self_delete_case(
    "build script self delete hides escape",
    SELF_DELETE_BODY.replace("__INCLUDE__", 'include!("../../outside.rs");\n'),
)
depinfo_self_delete_case(
    "benign build script self delete rejected by expected units",
    SELF_DELETE_BODY.replace("__INCLUDE__", ""),
)

# The xtask build script refuses repository Cargo config overrides before linking the guard.
XTASK_BUILD_GUARD_REPO = Path(__file__).resolve().parent.parent


def xtask_build_guard_case(name, config_name, config_text, expect_refusal):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r21-buildguard-") as directory:
        root = Path(directory)
        (root / "xtask/src").mkdir(parents=True)
        (root / "xtask/Cargo.toml").write_text(
            '[package]\nname = "xtask-build-guard-fixture"\nversion = "0.1.0"\nedition = "2021"\n'
            'build = "build.rs"\n'
        )
        (root / "xtask/src/lib.rs").write_text("pub fn lib() {}\n")
        (root / "xtask/build.rs").write_text((XTASK_BUILD_GUARD_REPO / "xtask/build.rs").read_text())
        (root / "rust-toolchain.toml").write_text((XTASK_BUILD_GUARD_REPO / "rust-toolchain.toml").read_text())
        if config_text is not None:
            (root / ".cargo").mkdir()
            (root / ".cargo" / config_name).write_text(config_text)
        env = {key: value for key, value in os.environ.items() if key != "CARGO_TARGET_DIR"}
        result = subprocess.run(
            ["cargo", "build", "--offline", "--quiet"],
            cwd=root / "xtask",
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        output = result.stdout + result.stderr
        if expect_refusal:
            assert result.returncode != 0, f"{name}: xtask build guard accepted {config_text!r}\n{output}"
            assert "xtask build refused" in output, f"{name}: missing refusal diagnostic\n{output}"
        else:
            assert result.returncode == 0, f"{name}: xtask build guard rejected benign config\n{output}"


xtask_build_guard_case("xtask build guard refuses target-dir", "config.toml", '[build]\ntarget-dir = "alt"\n', True)
xtask_build_guard_case(
    "xtask build guard refuses non-host target",
    "config.toml",
    '[build]\ntarget = "wasm32-unknown-unknown"\n',
    True,
)
xtask_build_guard_case("xtask build guard refuses rustc override", "config.toml", '[build]\nrustc = "rustc"\n', True)
xtask_build_guard_case(
    "xtask build guard allows rustflags",
    "config.toml",
    '[build]\nrustflags = ["--cfg", "ok"]\n',
    False,
)

# CI guard builds sanitize repository config and ambient compiler overrides.
with tempfile.TemporaryDirectory(prefix="gateway-dto-r21-guardcargo-") as directory:
    root = Path(directory)
    (root / "src").mkdir()
    (root / "Cargo.toml").write_text(
        '[package]\nname = "guard-cargo-fixture"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    (root / "src/main.rs").write_text('fn main() { println!("real"); }\n')
    (root / "rust-toolchain.toml").write_text((XTASK_BUILD_GUARD_REPO / "rust-toolchain.toml").read_text())
    rustc_log = root / "fake-rustc.log"
    wrapper_log = root / "fake-wrapper.log"
    fake_rustc = root / "fake-rustc.sh"
    fake_rustc.write_text(
        f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{rustc_log}"\nexec rustc "$@"\n'
    )
    fake_wrapper = root / "fake-wrapper.sh"
    fake_wrapper.write_text(
        f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "{wrapper_log}"\nexec "$@"\n'
    )
    fake_rustc.chmod(0o755)
    fake_wrapper.chmod(0o755)
    (root / ".cargo").mkdir()
    (root / ".cargo/config.toml").write_text(
        '[build]\nrustc = "./fake-rustc.sh"\nrustc-wrapper = "./fake-wrapper.sh"\n'
        'rustc-workspace-wrapper = "./fake-wrapper.sh"\n'
    )
    env = {key: value for key, value in os.environ.items() if key != "CARGO_TARGET_DIR"}
    env.update(
        {
            "RUSTC": str(fake_rustc),
            "RUSTC_WRAPPER": str(fake_wrapper),
            "RUSTC_WORKSPACE_WRAPPER": str(fake_wrapper),
            "CARGO_BUILD_RUSTC": str(fake_rustc),
            "CARGO_BUILD_RUSTC_WRAPPER": str(fake_wrapper),
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER": str(fake_wrapper),
        }
    )
    result = subprocess.run(
        ["bash", str(XTASK_BUILD_GUARD_REPO / "scripts/guard_cargo.sh"), "build", "--offline", "--quiet"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, f"sanitized guard cargo build failed\n{result.stdout}{result.stderr}"
    assert not rustc_log.exists(), f"guard_cargo.sh ran configured rustc\n{rustc_log.read_text() if rustc_log.exists() else ''}"
    assert not wrapper_log.exists(), (
        f"guard_cargo.sh ran configured wrapper\n{wrapper_log.read_text() if wrapper_log.exists() else ''}"
    )
    assert (root / "target/debug/guard-cargo-fixture").is_file(), "sanitized build produced no binary"

print("round21 adversarial review fixtures passed")
