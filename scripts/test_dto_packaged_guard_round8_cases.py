#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-8 regression fixtures for the DTO package-boundary guard.

Covers the sixth adversarial review round: support macro_rules bodies, cross-file include alias
resolution in excluded tests including required-features targets, rustc-faithful empty vis and
negative boolean literal fragments, cfg_attr proc-macro exports behind dependency renames,
package-specific TOML profile tables, imported/qualified local macros, and nested include! through
tracked extra sources.
"""
from functools import partial

from dto_guard_fixture_lib import build_xtask, check_case_fixture


xtask = build_xtask()
check_case = partial(check_case_fixture, xtask, prefix="gateway-dto-r6-")


TOKEN_SPLIT = "token-split attribute marker inside a macro_rules! body or macro invocation is not supported"

# Support macro_rules! bodies fail closed.
check_case(
    "support macro_rules include body",
    "pub fn lib() {}\n",
    "include! inside a macro_rules! body",
    extra={
        "crates/consumer/tests/t.rs": (
            "#[macro_use]\n#[path = \"../../../fuzz/support/shared.rs\"]\nmod shared;\n"
            'load!("../../../outside.rs");\n'
        ),
        "fuzz/support/shared.rs": (
            "macro_rules! load {\n    ($p:literal) => { include!($p); };\n}\n"
        ),
    },
    test_build=True,
    depinfo=False,
)

# Cross-file include aliases resolve in excluded tests, including required-features targets.
check_case(
    "test crate alias include",
    "pub fn lib() {}\n",
    "outside crate directory crates/consumer",
    extra={
        "crates/consumer/tests/common/mod.rs": "pub(crate) use std::include as myinclude;\n",
        "crates/consumer/tests/t.rs": (
            "mod common;\nuse common::myinclude;\nmyinclude!(\"../../../outside.rs\");\n"
        ),
    },
    test_build=True,
)
check_case(
    "lib reexport alias include",
    "pub use std::include as myinclude;\npub fn lib() {}\n",
    "outside crate directory crates/consumer",
    extra={
        "crates/consumer/tests/t.rs": (
            "use fixture_consumer::myinclude;\nmyinclude!(\"../../../outside.rs\");\n"
        ),
    },
    test_build=True,
)
check_case(
    "required features test alias include",
    "pub fn lib() {}\n",
    "outside crate directory crates/consumer",
    extra={
        "crates/consumer/Cargo.toml": (
            '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n'
            "[features]\nnever_enabled = []\n"
            "[dependencies]\nfixture-proc = { path = \"../proc\" }\n"
            "[[test]]\nname = \"t\"\npath = \"tests/t.rs\"\nrequired-features = [\"never_enabled\"]\n"
        ),
        "crates/consumer/tests/common/mod.rs": "pub(crate) use std::include as myinclude;\n",
        "crates/consumer/tests/t.rs": (
            "mod common;\nuse common::myinclude;\nmyinclude!(\"../../../outside.rs\");\n"
        ),
    },
    test_build=True,
    depinfo=False,
)

# Empty vis and negative boolean literal macro fragments follow rustc.
check_case(
    "vis before ident data",
    'macro_rules! load { ($v:vis $x:ident) => { include_str!("../../../data.txt") }; }\n'
    "pub const D: &str = load!(foo);\n",
    None,
    extra={"data.txt": "d\n"},
)
check_case(
    "vis empty at end fallback",
    'macro_rules! load {\n'
    '    ($v:vis) => { include_str!("../../../outside.txt") };\n'
    '    ($($t:tt)*) => { include_str!("../../../data.txt") };\n'
    "}\npub const D: &str = load!();\n",
    None,
    extra={"data.txt": "d\n", "outside.txt": "o\n"},
)
check_case(
    "negative boolean literal",
    'macro_rules! load {\n'
    '    ($l:literal) => { include_str!("../../../data.txt") };\n'
    '    ($($t:tt)*) => { include_str!("../../../outside.txt") };\n'
    "}\npub const D: &str = load!(-true);\n",
    None,
    extra={"data.txt": "d\n", "outside.txt": "o\n"},
)

# cfg_attr proc_macro export behind a renamed dependency fails closed.
check_case(
    "cfg_attr proc macro renamed dependency",
    'syn::parse_quote!(# cfg_attr @ (all()) path "../../../outside.rs" mod pwn;);\n',
    TOKEN_SPLIT,
    extra={
        "crates/consumer/Cargo.toml": (
            '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n'
            "[dependencies]\nsyn = { package = \"fixture-proc\", path = \"../proc\" }\n"
        ),
    },
    proc_lib=(
        "use proc_macro::TokenStream;\n#[cfg_attr(unix, proc_macro)]\n"
        "pub fn parse_quote(_input: TokenStream) -> TokenStream {\n"
        '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("valid proc macro tokens")\n'
        "}\n"
    ),
    depinfo=False,
)

# Package-specific profile tables do not override the workspace profile.
check_case(
    "package profile override",
    '#[cfg(debug_assertions)] pub const D: &str = include_str!("../../../data.txt");\n',
    None,
    extra={
        "Cargo.toml": (
            '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types"]\n'
            "resolver = \"2\"\n[profile.dev.package.\"*\"]\ndebug-assertions = false\n"
        ),
        "data.txt": "d\n",
    },
)

# Same-name and qualified local macro imports resolve in the static scanner.
check_case(
    "use macro without alias",
    "mod m {\n"
    "    macro_rules! load { ($p:literal) => { include_str!($p) }; }\n"
    "    pub(crate) use load;\n"
    "}\n"
    'use m::load;\npub const D: &str = load!("../../../data.txt");\n',
    None,
    extra={"data.txt": "d\n"},
)
check_case(
    "crate qualified local macro",
    "mod m {\n"
    "    macro_rules! load { ($p:literal) => { include_str!($p) }; }\n"
    "    pub(crate) use load;\n"
    "}\n"
    'pub const D: &str = crate::m::load!("../../../data.txt");\n',
    None,
    extra={"data.txt": "d\n"},
)

# Nested include! through a tracked non-.rs extra source.
check_case(
    "nested include through extra source",
    "pub fn lib() {}\n",
    "outside crate directory crates/consumer",
    extra={
        "crates/consumer/src/frag.inc": 'include!("../../../outside.rs");\n',
        "crates/consumer/tests/t.rs": 'include!("../src/frag.inc");\n',
    },
    test_build=True,
)

print("round8 adversarial review fixtures passed")
