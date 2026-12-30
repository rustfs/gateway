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


def build_repo(base: Path, consumer_lib: str, proc_inject: str, extra=None, features=None):
    repo = base / "proc-repo"
    (repo / "crates/proc/src").mkdir(parents=True)
    (repo / "crates/consumer/src").mkdir(parents=True)
    (repo / "crates/types/src").mkdir(parents=True)
    (repo / "generated/dto").mkdir(parents=True)
    (repo / "outside.txt").write_text("hello data\n")
    (repo / "outside.rs").write_text("pub fn outside() {}\n")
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
    (repo / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types"]\nresolver = "2"\n'
    )
    (repo / "crates/proc/Cargo.toml").write_text(
        '[package]\nname = "fixture-proc"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    )
    feature_section = ""
    if features:
        lines = ["[features]"] + [f"{name} = []" for name in features]
        feature_section = "\n".join(lines) + "\n"
    (repo / "crates/consumer/Cargo.toml").write_text(
        '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n'
        + feature_section
        + '[dependencies]\nfixture-proc = { path = "../proc" }\n'
    )
    (repo / "crates/consumer/src/lib.rs").write_text(consumer_lib)
    (repo / "crates/proc/src/lib.rs").write_text(
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        f'    r#"{proc_inject}"#.parse().expect("valid proc macro tokens")\n}}\n'
    )
    if extra:
        for relative, content in extra.items():
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    return repo


def build_repo_once(repo: Path, base: Path, extra_args=None, env_extra=None):
    target = base / "proc-target"
    result = subprocess.run(
        [
            "cargo",
            "build",
            "--offline",
            "--manifest-path",
            str(repo / "Cargo.toml"),
            "--target-dir",
            str(target),
            *(extra_args or []),
        ],
        env={**build_env, **(env_extra or {})},
        cwd=root,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    args = extra_args or []
    profile = "debug"
    if "--release" in args:
        profile = "release"
    if "--profile" in args:
        index = args.index("--profile")
        profile = args[index + 1]
    return target / profile / "deps"


INJECT_EMPTY = "const _: () = ();"


def check_fails(name, consumer_lib, proc_inject, diagnostic, extra=None, build_args=None):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r3-") as directory:
        base = Path(directory)
        repo = build_repo(base, consumer_lib, proc_inject, extra)
        deps = build_repo_once(repo, base, build_args)
        result = run_guard("check-dto-build-depinfo", repo, deps)
        output = result.stdout + result.stderr
        assert result.returncode != 0, f"{name}: expected failure, got rc=0\n{output}"
        assert diagnostic in output, f"{name}: missing {diagnostic!r}\n{output}"


def check_packaged_fails(name, consumer_lib, diagnostic, extra=None, build_args=None):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r3-") as directory:
        base = Path(directory)
        repo = build_repo(base, consumer_lib, INJECT_EMPTY, extra, features=["extra", "other"])
        build_repo_once(repo, base, build_args)
        result = run_guard("check-dto-packaged-paths", repo)
        output = result.stdout + result.stderr
        assert result.returncode != 0, f"{name}: expected failure, got rc=0\n{output}"
        assert diagnostic in output, f"{name}: missing {diagnostic!r}\n{output}"


def check_passes(name, consumer_lib, extra=None, build_args=None, depinfo=True, env_extra=None):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r3-") as directory:
        base = Path(directory)
        repo = build_repo(base, consumer_lib, INJECT_EMPTY, extra, features=["extra", "other"])
        deps = build_repo_once(repo, base, build_args, env_extra=env_extra)
        for command, args in (
            ("check-dto-packaged-paths", ()),
            ("check-dto-build-depinfo", (deps,) if depinfo else ()),
        ):
            result = run_guard(command, repo, *args)
            output = result.stdout + result.stderr
            assert result.returncode == 0, f"{name}: {command} failed\n{output}"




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
