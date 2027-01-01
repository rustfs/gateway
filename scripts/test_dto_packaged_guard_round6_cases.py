#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-6 regression fixtures for the DTO package-boundary guard.

Covers the fourth adversarial review round: cross-crate template macro shadows, syn-backed macro
fragment rule selection, non-root #[path] module bases, inline-module #[macro_use] resolution,
unselected macro arm invocation tracking, cfg(test) shadow polarity reachability, integration
test source audits, and single-quoted TOML profile inheritance.
"""
from functools import partial

from dto_guard_fixture_lib import build_xtask, check_case_fixture


xtask = build_xtask()
check_case = partial(check_case_fixture, xtask, prefix="gateway-dto-r6-")


STRINGIFY_HELPER = '''
#[macro_export]
macro_rules! stringify {
    ($h:tt $name:ident @ ($p:meta) $k:ident $v:literal $($t:tt)*) => {
        $h [ $name ($p, $k = $v) ] $($t)*
    };
}
pub fn helper() {}
'''

TOKEN_SPLIT = "token-split attribute marker inside a macro_rules! body or macro invocation is not supported"
NEVER_INVOKED = "macro_rules! load is never invoked"

# Cross-crate path-qualified and package-named template macro shadows fail closed.
check_case(
    "cross-crate qualified stringify",
    'fixture_helper::stringify!(# cfg_attr @ (all()) path "../../../outside.rs" mod pwn;);\n',
    TOKEN_SPLIT,
    extra={"crates/consumer/src/pwn.rs": "pub fn safe_local() {}\n"},
    third_crate=STRINGIFY_HELPER,
    depinfo=False,
)
check_case(
    "workspace package named quote",
    'use quote::quote;\nquote!(# cfg_attr @ (all()) path "../../../outside.rs" mod pwn;);\n',
    TOKEN_SPLIT,
    extra={"crates/consumer/src/pwn.rs": "pub fn safe_local() {}\n"},
    third_crate=STRINGIFY_HELPER.replace("stringify", "quote"),
    third_name="quote",
    depinfo=False,
)

# syn-backed fragment matching keeps valid generic paths and rustc rule selection.
check_case(
    "macro path fragment generic comma",
    'macro_rules! pick { ($p:path) => { include_str!("../../../data.txt") }; }\n'
    "pub const D: &str = pick!(Foo<A, B>);\n",
    None,
    extra={"data.txt": "d\n"},
)
check_case(
    "macro expr fallback rule",
    "macro_rules! pick {\n"
    '    ($e:expr) => { include_str!("../../../wrong.txt") };\n'
    '    ($($t:tt)*) => { include_str!("../../../right.txt") };\n'
    "}\n"
    "pub const D: &str = pick!(a b);\n",
    None,
    extra={"wrong.txt": "w\n", "right.txt": "r\n"},
)

# #[path] in a non-root module file resolves against the file directory.
check_case(
    "non-root path attribute base",
    "pub use std::include_str as load;\nmod a;\n",
    None,
    extra={
        "crates/consumer/src/a.rs": '#[path = "other.rs"]\nmod child;\n',
        "crates/consumer/src/other.rs": 'pub const D: &str = crate::load!("../../../data.txt");\n',
        "data.txt": "d\n",
    },
)

# #[macro_use] mod inside an inline module resolves its macros.
check_case(
    "inline module macro_use",
    "mod outer {\n"
    "    #[macro_use]\n"
    "    mod macros;\n"
    '    pub const D: &str = emit!(load, "../../../data.txt");\n'
    "}\n",
    None,
    extra={
        "crates/consumer/src/outer/macros.rs": (
            "macro_rules! load { ($p:literal) => { include_str!($p) }; }\n"
            "macro_rules! emit { ($m:ident, $p:literal) => { $m!($p) }; }\n"
        ),
        "data.txt": "d\n",
    },
)

# Unselected macro arms do not count as invocations.
check_case(
    "unselected direct macro arm",
    "macro_rules! gate { (yes) => {}; (no $a:ident) => { load!(\"x\"); }; }\n"
    "macro_rules! load { ($p:literal) => { include_str!($p) }; }\n"
    "gate!(yes);\n",
    NEVER_INVOKED,
    packaged=True,
    depinfo=False,
)

# cfg(test) shadow polarity and src/tests.rs reachability.
check_case(
    "cfg(test) shadow code owner",
    "#[cfg(test)]\n#[macro_use]\nmod helper;\n"
    "#[cfg(test)]\nuse fixture_proc::inject;\n"
    "#[cfg(test)]\ninject!();\n"
    "#[cfg(test)]\ninclude!(\"../../../generated/evil.rs\");\n",
    "generated/evil.rs",
    extra={
        "generated/evil.rs": "pub fn evil() {}\n",
        "crates/consumer/src/helper.rs": "macro_rules! include { ($($t:tt)*) => {}; }\n",
    },
    proc_lib=(
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    r#"#[path = "../../../generated/evil.rs"] mod pwn;"#.parse().expect("valid")\n}\n'
    ),
    test_build=True,
    packaged=False,
)
check_case(
    "src tests.rs normal polarity",
    "mod tests;\n",
    None,
    extra={
        "crates/consumer/src/tests.rs": (
            "#[cfg(test)]\nmacro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n"
            'pub const D: &str = include_str!("../../../data.txt");\n'
        ),
        "data.txt": "d\n",
    },
)

# Integration test sources are audited statically and through real Cargo dep-info.
check_case(
    "integration test path escape",
    "pub fn lib() {}\n",
    "outside crate directory crates/consumer",
    extra={"crates/consumer/tests/sneaky.rs": '#[path = "../../../outside.rs"]\nmod pwn;\n'},
    test_build=True,
)
check_case(
    "integration test fuzz support allowed",
    "pub fn lib() {}\n",
    None,
    extra={
        "crates/consumer/tests/clean.rs": '#[path = "../../../fuzz/support/shared.rs"]\nmod shared;\n',
        "fuzz/support/shared.rs": "pub fn shared() {}\n",
    },
    test_build=True,
)

# Single-quoted TOML profile inheritance.
check_case(
    "single quoted profile inherits",
    '#[cfg(not(debug_assertions))] pub const D: &str = include_str!("../../../data.txt");\n',
    None,
    extra={
        "Cargo.toml": (
            '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types"]\n'
            "resolver = \"2\"\n[profile.custom]\ninherits = 'release'\n"
        ),
        "data.txt": "r\n",
    },
    build_args=["--profile", "custom"],
)

print("round6 adversarial review fixtures passed")
