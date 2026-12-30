#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-6 regression fixtures for the DTO package-boundary guard.

Covers the fourth adversarial review round: cross-crate template macro shadows, syn-backed macro
fragment rule selection, non-root #[path] module bases, inline-module #[macro_use] resolution,
unselected macro arm invocation tracking, cfg(test) shadow polarity reachability, integration
test source audits, and single-quoted TOML profile inheritance.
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
