#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-5 regression fixtures for the DTO package-boundary guard.

Covers the third adversarial review round: fake stringify shadow escapes, cross-file macro_use
metavariable invocations, unselected metavariable arm overapprox, multi-token expr rule order,
blocked root alias target fallback, unknown glob crate alias retention, crate-qualified inline
module aliases, #[path] module alias propagation, cfg(test) macro shadow polarity, custom profile
inheritance, and build-script rustc-cfg custom cfgs.
"""
from functools import partial

from dto_guard_fixture_lib import build_xtask, build_proc_inject_repo as build_repo, build_offline_repo_once as build_repo_once, check_fails_fixture, check_passes_fixture, run_guard as _run_guard


import tempfile
from pathlib import Path

xtask = build_xtask()


run_guard = partial(_run_guard, xtask)
check_fails = partial(check_fails_fixture, xtask, prefix="gateway-dto-r3-")
INJECT_EMPTY = "const _: () = ();"
check_passes = partial(check_passes_fixture, xtask, prefix="gateway-dto-r3-", inject_empty=INJECT_EMPTY)


def check_packaged_fails(name, consumer_lib, diagnostic, extra=None, build_args=None):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r3-") as directory:
        base = Path(directory)
        repo = build_repo(base, consumer_lib, INJECT_EMPTY, extra, features=["extra", "other"])
        build_repo_once(repo, base, build_args)
        result = run_guard("check-dto-packaged-paths", repo)
        output = result.stdout + result.stderr
        assert result.returncode == 1, f"{name}: expected exact rc=1 failure, got rc={result.returncode}\n{output}"
        assert diagnostic in output, f"{name}: missing {diagnostic!r}\n{output}"


STRINGIFY_BODY = (
    "macro_rules! stringify {\n"
    "    ($h:tt $name:ident @ ($p:meta) $k:ident $v:literal $($t:tt)*) => {\n"
    "        $h [ $name ($p, $k = $v) ] $($t)*\n"
    "    };\n"
    "}\n"
)

# 1. Fake stringify shadow must fail closed on token-split attribute synthesis.
check_packaged_fails(
    "fake stringify use import escape",
    'mod macros;\nuse macros::stringify;\nstringify!(# cfg_attr @ (windows) path "../../../outside.rs" mod pwn;);\n',
    "token-split attribute marker inside a macro_rules! body or macro invocation is not supported",
    extra={
        "crates/consumer/src/macros.rs": STRINGIFY_BODY + "pub(crate) use stringify;\n",
        "crates/consumer/src/pwn.rs": "pub fn safe_local() {}\n",
    },
)
check_packaged_fails(
    "fake stringify macro_export escape",
    'mod macros;\nstringify!(# cfg_attr @ (windows) path "../../../outside.rs" mod pwn;);\n',
    "token-split attribute marker inside a macro_rules! body or macro invocation is not supported",
    extra={
        "crates/consumer/src/macros.rs": "#[macro_export]\n" + STRINGIFY_BODY,
        "crates/consumer/src/pwn.rs": "pub fn safe_local() {}\n",
    },
)

# 2. Cross-file macro_use metavariable invocation.
check_passes(
    "cross-file macro_use metavariable invocation",
    '#[macro_use]\nmod macros;\nmacro_rules! load { ($p:literal) => { include_str!($p) }; }\n'
    'pub const D: &str = emit!(load, "../../../data.txt");\n',
    extra={
        "crates/consumer/src/macros.rs": (
            "macro_rules! emit { ($m:ident, $p:literal) => { $m!($p) }; }\n"
        ),
        "data.txt": "d\n",
    },
)
check_passes(
    "cross-file macro_use both macros imported",
    '#[macro_use]\nmod macros;\n'
    'pub const D: &str = emit!(load, "../../../data.txt");\n',
    extra={
        "crates/consumer/src/macros.rs": (
            "macro_rules! load { ($p:literal) => { include_str!($p) }; }\n"
            "macro_rules! emit { ($m:ident, $p:literal) => { $m!($p) }; }\n"
        ),
        "data.txt": "d\n",
    },
)

# 3. Unselected metavariable arm must not suppress the never-invoked safety error.
check_packaged_fails(
    "unselected metavariable arm never invoked",
    'macro_rules! noop { () => {}; }\n'
    'macro_rules! gate { (noop $a:ident) => {}; ($m:ident, $p:literal) => { $m!($p) }; }\n'
    'macro_rules! load { ($p:literal) => { include_str!($p) }; }\n'
    'pub fn f() { gate!(noop load); }\n',
    "macro_rules! load is never invoked",
)

# 4. Multi-token expr fragment rule-order divergence.
check_passes(
    "macro expr rule order",
    'macro_rules! pick {\n'
    '    ($e:expr) => { include_str!("../../../data_wrong.txt") };\n'
    '    ($a:literal, $b:literal) => { include_str!("../../../data_right.txt") };\n'
    '}\n'
    'pub const D: &str = pick!("a", "b");\n',
    extra={"data_wrong.txt": "w\n", "data_right.txt": "r\n"},
)

# 5. Root alias to blocked local core resolves local macro.
check_passes(
    "blocked root alias target",
    'mod core {\n'
    '    macro_rules! fake { ($p:literal) => { include_str!("../../../data2.txt") }; }\n'
    '    pub(crate) use fake as include_str;\n'
    '}\n'
    'use core as std;\n'
    'pub const D: &str = std::include_str!("x");\n',
    extra={"data2.txt": "d\n"},
)

# 6. Unknown glob preserves crate:: alias.
check_passes(
    "unknown glob keeps crate alias",
    'pub use std::include_str as load;\nmod child;\n',
    extra={
        "crates/consumer/src/child.rs": (
            'use std::collections::*;\n'
            'pub const D: &str = crate::load!("../../../data.txt");\n'
        ),
        "data.txt": "d\n",
    },
)

# 7. crate::m::load multi-segment inline module alias reaches child.
check_passes(
    "crate inline module alias child",
    'mod m { pub use std::include_str as load; }\nmod child;\n',
    extra={
        "crates/consumer/src/child.rs": 'pub const D: &str = crate::m::load!("../../../data.txt");\n',
        "data.txt": "d\n",
    },
)

# 8. #[path] out-of-line modules receive crate alias environment.
check_passes(
    "path module crate alias",
    'pub use std::include_str as load;\n#[path = "other.rs"]\nmod child;\n',
    extra={
        "crates/consumer/src/other.rs": 'pub const D: &str = crate::load!("../../../data.txt");\n',
        "data.txt": "d\n",
    },
)

# 9. cfg(test) macro shadow and macro_use shadow do not leak into normal scan.
check_passes(
    "cfg(test) local macro shadow",
    '#[cfg(test)]\nmacro_rules! include_str { ($($t:tt)*) => { "" }; }\n'
    'pub const D: &str = include_str!("../../../data.txt");\n',
    extra={"data.txt": "d\n"},
)
check_passes(
    "cfg(test) macro_use shadow",
    '#[cfg(test)]\n#[macro_use]\nmod helper;\npub const D: &str = include_str!("../../../data.txt");\n',
    extra={
        "crates/consumer/src/helper.rs": "macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n",
        "data.txt": "d\n",
    },
)

# 10. Custom profile inherits = "release".
check_passes(
    "custom profile inherits release",
    '#[cfg(not(debug_assertions))] pub const D: &str = include_str!("../../../data.txt");\n',
    extra={
        "Cargo.toml": (
            '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types"]\n'
            'resolver = "2"\n[profile.custom]\ninherits = "release"\n'
        ),
        "data.txt": "r\n",
    },
    build_args=["--profile", "custom"],
)

# 11. Build script cargo:rustc-cfg custom cfg.
check_passes(
    "build script rustc cfg",
    '#[cfg(my_custom_cfg)] pub const D: &str = include_str!("../../../data_custom.txt");\n',
    extra={
        "crates/consumer/build.rs": 'fn main() { println!("cargo:rustc-cfg=my_custom_cfg"); }\n',
        "data_custom.txt": "c\n",
    },
)

print("round5 adversarial review fixtures passed")
