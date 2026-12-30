#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-4 regression fixtures for the DTO package-boundary guard.

Covers the second adversarial review round: cfg_attr macro_export/macro_use emission, blocked std
module aliases, transitive out-of-line module alias environments, cross-file reexports/globs/crate
aliases/Unicode whitespace, gate-aware macro_use names, multi-token macro fragments, deferred
macro alias and metavariable invocation checks, literal attributed modules, stringify bare hashes,
and custom cfg / release debug assertions.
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
    profile = "release" if "--release" in (extra_args or []) else "debug"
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



# 1. cfg_attr dead macro_export / macro_use payload.
check_passes(
    "cfg_attr dead macro_export and macro_use",
    'pub const D: &str = include_str!("../../../data_dead_export.txt");\n'
    '#[cfg_attr(any(), macro_export)]\nmacro_rules! include_str { ($($t:tt)*) => { "" }; }\n'
    'pub const E: &str = include_str!("../../../data_windows_export.txt");\n'
    '#[cfg_attr(windows, macro_export)]\nmacro_rules! dead_export { ($($t:tt)*) => { "" }; }\n'
    '#[cfg_attr(windows, macro_use)]\nmod unused_helper;\n'
    'pub const F: &str = include_str!("../../../data_helper.txt");\n',
    extra={
        "data_dead_export.txt": "a\n",
        "data_windows_export.txt": "b\n",
        "data_helper.txt": "c\n",
        "crates/consumer/src/unused_helper.rs": (
            "macro_rules! include_str { ($($t:tt)*) => { \"\" }; }\n"
        ),
    },
)

# 2. blocked std module alias must not resolve as builtin.
check_passes(
    "blocked std alias resolves local macro",
    'mod foo {\n'
    '    macro_rules! fake_str { ($p:literal) => { include_str!("../../../data2.txt") }; }\n'
    '    pub(crate) use fake_str;\n'
    '    pub(crate) use fake_str as include_str;\n'
    '}\n'
    'use crate::foo as std;\n'
    'pub const D: &str = std::include_str!("x");\n',
    extra={"data2.txt": "d\n"},
)

# 3. transitive module alias environment through out-of-line modules.
check_passes(
    "transitive out-of-line alias environment",
    'pub use std::include_str as load;\nmod child;\n',
    extra={
        "crates/consumer/src/child.rs": "pub mod grandchild;\n",
        "crates/consumer/src/child/grandchild.rs": (
            'pub const X: &str = super::super::load!("../../../../data_grand.txt");\n'
        ),
        "data_grand.txt": "g\n",
    },
)

# 4. cross-file qualified aliases, globs, crate aliases, unicode whitespace, code include alias.
check_passes(
    "cross-file qualified aliases",
    'mod helpers;\n'
    'pub use std::include_str as load;\n'
    'mod m { pub(crate) use std::include_str as mload; }\n'
    'use crate::m::*;\n'
    'use crate::load as l2;\n'
    'pub use std::include as inc;\n'
    'mod child;\n'
    'mod code_child;\n'
    'pub const A: &str = helpers::load!("../../../data_helper_mod.txt");\n'
    'pub const B: &str = crate::load!("../../../data_crate.txt");\n'
    'pub const C: &str = mload!("../../../data_glob.txt");\n'
    'pub const D: &str = l2!("../../../data_chain.txt");\n',
    extra={
        "crates/consumer/src/helpers.rs": "pub use std::include_str as load;\n",
        "crates/consumer/src/child.rs": (
            'use super::*;\n'
            'pub const E: &str = load!("../../../data_child_glob.txt");\n'
            'pub const F: &str = super::load!("../../../data_super.txt");\n'
            'pub const G: &str = super::\u0085load!("../../../data_unicode.txt");\n'
        ),
        "crates/consumer/src/code_child.rs": (
            'use super::load as l;\n'
            'pub const H: &str = l!("../../../data_super_use.txt");\n'
            'super::inc!("../../../generated/contract.rs");\n'
        ),
        "data_helper_mod.txt": "h\n",
        "data_crate.txt": "c\n",
        "data_glob.txt": "m\n",
        "data_chain.txt": "l\n",
        "data_child_glob.txt": "g\n",
        "data_super.txt": "s\n",
        "data_unicode.txt": "u\n",
        "data_super_use.txt": "q\n",
    },
)

# 5. macro_use names ignore dead and function-local definitions.
check_passes(
    "macro_use gate and function scope",
    '#[macro_use]\nmod helper;\npub const D: &str = include_str!("../../../data_dead.txt");\n',
    extra={
        "data_dead.txt": "d\n",
        "crates/consumer/src/helper.rs": (
            '#[cfg(any())]\nmacro_rules! include_str { ($($t:tt)*) => { "" }; }\n'
            'pub fn f() { macro_rules! include_str { ($($t:tt)*) => { "" }; } }\n'
        ),
    },
)

# 6. multi-token expr macro fragment.
check_passes(
    "macro expr fragment",
    'macro_rules! load { ($e:expr) => { include_str!($e) }; }\n'
    'pub const D: &str = load!(concat!("../../../data.", "txt"));\n',
    extra={"data.txt": "d\n"},
)

# 7. macro alias and metavariable invocation deferred checks.
check_passes(
    "macro alias and metavariable invocation",
    'macro_rules! load { ($p:literal) => { include_str!($p) }; }\n'
    'use load as l;\n'
    'pub const D: &str = l!("../../../data_alias.txt");\n'
    'macro_rules! emit { ($m:ident, $p:literal) => { $m!($p) }; }\n'
    'macro_rules! load2 { ($p:literal) => { include_str!($p) }; }\n'
    'pub const E: &str = emit!(load2, "../../../data_meta.txt");\n',
    extra={"data_alias.txt": "a\n", "data_meta.txt": "m\n"},
)

# 8. literal attributed module inside an uninvoked macro body.
check_passes(
    "literal attributed module macro",
    'macro_rules! helpers { () => { #[allow(dead_code)] mod inner { pub fn f() {} } }; }\n'
    'pub fn ok() {}\n',
)

# 9. bare hash in stringify macro arguments.
check_passes(
    "stringify bare hash",
    'pub const S: &str = stringify!(#foo);\n',
)

# 10. custom cfg via RUSTFLAGS and release debug_assertions.
check_passes(
    "custom cfg via rustflags",
    '#[cfg(custom_cfg)] pub const D: &str = include_str!("../../../data_custom.txt");\n',
    extra={"data_custom.txt": "c\n"},
    env_extra={"RUSTFLAGS": "--cfg custom_cfg"},
)
check_passes(
    "release debug assertions",
    '#[cfg(not(debug_assertions))] pub const D: &str = include_str!("../../../data_release.txt");\n',
    extra={"data_release.txt": "r\n"},
    build_args=["--release"],
)

print("round4 adversarial review fixtures passed")
