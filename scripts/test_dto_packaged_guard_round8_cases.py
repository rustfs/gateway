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


def write_repo(repo: Path, consumer_lib: str, extra=None, third_crate=None, third_name="fixture-helper", proc_lib=None):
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
    (repo / "crates/types/src/lib.rs").write_text('#[path = "../generated/flat.rs"]\nmod flat;\npub use flat::Flat;\n')
    members = '["crates/proc", "crates/consumer", "crates/types"]'
    deps = '[dependencies]\nfixture-proc = { path = "../proc" }\n'
    if third_crate:
        (repo / "crates/helper/src").mkdir(parents=True)
        (repo / "crates/helper/Cargo.toml").write_text(
            f'[package]\nname = "{third_name}"\nversion = "0.1.0"\nedition = "2021"\n'
        )
        (repo / "crates/helper/src/lib.rs").write_text(third_crate)
        members = '["crates/proc", "crates/consumer", "crates/types", "crates/helper"]'
        deps += f'{third_name} = {{ path = "../helper" }}\n'
    (repo / "Cargo.toml").write_text(f'[workspace]\nmembers = {members}\nresolver = "2"\n')
    (repo / "crates/proc/Cargo.toml").write_text(
        '[package]\nname = "fixture-proc"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    )
    (repo / "crates/consumer/Cargo.toml").write_text(
        '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n' + deps
    )
    (repo / "crates/consumer/src/lib.rs").write_text(consumer_lib)
    (repo / "crates/proc/src/lib.rs").write_text(
        proc_lib
        or (
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
            '    r#"const _: () = ();"#.parse().expect("valid proc macro tokens")\n}\n'
        )
    )
    if extra:
        for relative, content in extra.items():
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    return repo


def build_repo(repo: Path, base: Path, extra_args=None, test_build=False):
    target = base / "proc-target"
    command = ["cargo", "test" if test_build else "build", "--offline"]
    if test_build:
        command.append("--no-run")
    command += ["--manifest-path", str(repo / "Cargo.toml"), "--target-dir", str(target), *(extra_args or [])]
    result = subprocess.run(command, env=build_env, cwd=root, capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stdout + result.stderr
    args = extra_args or []
    profile = "debug"
    if "--profile" in args:
        profile = args[args.index("--profile") + 1]
    return target / profile / "deps"


def check_case(name, consumer_lib, expected, extra=None, third_crate=None, third_name="fixture-helper",
               build_args=None, test_build=False, packaged=True, depinfo=True, proc_lib=None):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r6-") as directory:
        base = Path(directory)
        repo = write_repo(base / "repo", consumer_lib, extra, third_crate, third_name, proc_lib)
        deps = build_repo(repo, base, build_args, test_build)
        commands = []
        if packaged:
            commands.append(("check-dto-packaged-paths", ()))
        if depinfo:
            commands.append(("check-dto-build-depinfo", (deps,)))
        for command, args in commands:
            result = run_guard(command, repo, *args)
            output = result.stdout + result.stderr
            if expected is None:
                assert result.returncode == 0, f"{name}: {command} failed\n{output}"
            else:
                assert result.returncode != 0, f"{name}: {command} should fail\n{output}"
                assert expected in output, f"{name}: missing {expected!r}\n{output}"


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
