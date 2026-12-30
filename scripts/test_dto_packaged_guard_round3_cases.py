#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-3 regression fixtures for the DTO package-boundary guard.

Covers the restart-cycle adversarial review findings: cross-file macro_rules shadow poisoning,
out-of-line macro_use name precision, cfg/allow-gated use aliases, module-qualified include macro
paths, crate-scoped and cfg-gated macro_export shadows, builtin rustc target cfgs, per-unit
feature fingerprints, invoked macro_rules expansion, qualified concat include paths, and dead
mod std shadows.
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


def build_repo_once(repo: Path, base: Path, extra_args=None):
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
        env=build_env,
        cwd=root,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return target / "debug/deps"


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


def check_passes(name, consumer_lib, extra=None, build_args=None, depinfo=True):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r3-") as directory:
        base = Path(directory)
        repo = build_repo(base, consumer_lib, INJECT_EMPTY, extra, features=["extra", "other"])
        deps = build_repo_once(repo, base, build_args)
        for command, args in (
            ("check-dto-packaged-paths", ()),
            ("check-dto-build-depinfo", (deps,) if depinfo else ()),
        ):
            result = run_guard(command, repo, *args)
            output = result.stdout + result.stderr
            assert result.returncode == 0, f"{name}: {command} failed\n{output}"


# Finding 1 (P1): parent macro_rules shadows must not poison the child module's include allowlist.
check_fails(
    "parent include_str shadow cross-file data poisoning",
    'macro_rules! include_str { ($($t:tt)*) => { "" }; }\nmod child;\n'
    'use fixture_proc::inject;\ninject!();\n',
    'pub const PWN: &str = std::include_str!("../../../outside.txt");',
    "loads outside.txt",
    extra={
        "crates/consumer/src/child.rs": (
            'pub const FAKE: &str = include_str!("../../../outside.txt");\n'
        )
    },
)
check_fails(
    "parent include shadow cross-file code poisoning",
    'macro_rules! include { ($($t:tt)*) => {}; }\nmod child;\n'
    'use fixture_proc::inject;\ninject!();\n',
    '#[path = "../../../generated/evil.rs"] mod pwn;',
    "loads generated/evil.rs",
    extra={
        "generated/evil.rs": "pub fn evil() {}\n",
        "crates/consumer/src/child.rs": 'include!("../../../generated/evil.rs");\n',
    },
)

# Finding 2: unrelated #[macro_use] helper must not shadow include macros.
check_passes(
    "out-of-line macro_use unrelated helper",
    '#[macro_use]\nmod helper;\npub const DATA: &str = include_str!("../../../data.txt");\n',
    extra={
        "data.txt": "hello data\n",
        "crates/consumer/src/helper.rs": "macro_rules! unrelated { () => {}; }\n",
    },
)

# Finding 3: allow/cfg-attributed use aliases resolve when active.
check_passes(
    "attributed use aliases active",
    '#[allow(unused_imports)]\nuse std::include_str as data_load;\n'
    '#[cfg(unix)]\nuse std::include_str as unix_load;\n'
    'pub const A: &str = data_load!("../../../data_a.txt");\n'
    'pub const B: &str = unix_load!("../../../data_b.txt");\n',
    extra={"data_a.txt": "a\n", "data_b.txt": "b\n"},
)

# Finding 4: module-qualified, root-aliased, glob, and out-of-line super include macro paths.
check_passes(
    "module-qualified include macro aliases",
    'use std as s;\n'
    'mod m { pub(crate) use std::include_str as load; pub(crate) use std::include as inc; }\n'
    'pub use std::include_str as parent_load;\n'
    'mod child { use super::*; pub const X: &str = parent_load!("../../../data_glob.txt"); }\n'
    'use std::include_str as chain;\nuse self::chain as l2;\n'
    'pub const A: &str = s::include_str!("../../../data_root.txt");\n'
    'pub const B: &str = crate::m::load!("../../../data_crate.txt");\n'
    'pub const C: &str = m::load!("../../../data_rel.txt");\n'
    'pub const D: &str = l2!("../../../data_chain.txt");\n'
    'm::inc!("../../../generated/contract.rs");\n',
    extra={
        "data_glob.txt": "g\n",
        "data_root.txt": "r\n",
        "data_crate.txt": "c\n",
        "data_rel.txt": "m\n",
        "data_chain.txt": "l\n",
    },
)
check_passes(
    "out-of-line super include alias",
    "pub use std::include_str as load;\nmod child;\n",
    extra={
        "data_super.txt": "s\n",
        "crates/consumer/src/child.rs": (
            'pub const X: &str = super::load!("../../../data_super.txt");\n'
        ),
    },
)

# Finding 5: cfg-dead macro_export must not shadow the builtin include macro.
check_passes(
    "dead macro_export does not shadow",
    '#[cfg(any())]\n#[macro_export]\nmacro_rules! include_str { ($($t:tt)*) => { "" }; }\n'
    'pub const DATA: &str = include_str!("../../../data.txt");\n',
    extra={"data.txt": "hello data\n"},
)

# Finding 6: builtin rustc cfgs are evaluated from rustc --print cfg.
check_passes(
    "builtin target cfg include",
    '#[cfg(debug_assertions)] pub const D: &str = include_str!("../../../data_debug.txt");\n'
    '#[cfg(target_has_atomic = "64")] pub const A: &str = include_str!("../../../data_atomic.txt");\n'
    '#[cfg(panic = "unwind")] pub const P: &str = include_str!("../../../data_panic.txt");\n',
    extra={
        "data_debug.txt": "d\n",
        "data_atomic.txt": "a\n",
        "data_panic.txt": "p\n",
    },
)

# Finding 7: multiple feature fingerprints in one target dir remain per-unit exact.
with tempfile.TemporaryDirectory(prefix="gateway-dto-r3-") as directory:
    base = Path(directory)
    repo = build_repo(
        base,
        '#[cfg(feature = "extra")] pub const DATA: &str = include_str!("../../../data.txt");\n'
        'use fixture_proc::inject;\ninject!();\n',
        INJECT_EMPTY,
        extra={"data.txt": "hello data\n"},
        features=["extra", "other"],
    )
    deps = build_repo_once(repo, base, ["-p", "fixture-consumer", "--features", "extra"])
    build_repo_once(repo, base, ["-p", "fixture-consumer", "--features", "extra,other"])
    for command, args in (("check-dto-packaged-paths", ()), ("check-dto-build-depinfo", (deps,))):
        result = run_guard(command, repo, *args)
        output = result.stdout + result.stderr
        assert result.returncode == 0, f"multi feature fingerprints: {command} failed\n{output}"

# Finding 8: invoked local macro_rules body include targets are recorded.
check_passes(
    "invoked macro_rules include body",
    'macro_rules! load_data { () => { include_str!("../../../data.txt") }; }\n'
    "pub const DATA: &str = load_data!();\n",
    extra={"data.txt": "hello data\n"},
)

# Finding 9: qualified std::concat! include paths evaluate.
check_passes(
    "qualified std concat include path",
    'pub const DATA: &str = include_str!(std::concat!("../../../data.", "txt"));\n',
    extra={"data.txt": "hello data\n"},
)

# Finding 10: cfg-dead mod std must not block stdlib include paths.
check_passes(
    "dead mod std does not block std include",
    '#[cfg(any())]\nmod std {}\npub const DATA: &str = std::include_str!("../../../data.txt");\n',
    extra={"data.txt": "hello data\n"},
)

print("round3 adversarial review fixtures passed")
