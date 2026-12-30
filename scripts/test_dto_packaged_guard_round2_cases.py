#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-2 regression fixtures for the DTO package-boundary guard.

Covers local macro shadow allowlist poisoning, normal-only gates inside test-only sources,
brace/bracket include delimiters, target-cfg data includes, and rustc-pattern-whitespace
frontmatter normalization.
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


def assert_fails(result, diagnostic, context):
    output = result.stdout + result.stderr
    assert result.returncode != 0, f"{context}: expected failure, got rc=0\n{output}"
    assert diagnostic in output, f"{context}: missing {diagnostic!r}\n{output}"


def make_fixture(base: Path) -> Path:
    repo = base / "repo"
    crate = repo / "crates/types"
    core = repo / "crates/core"
    (crate / "src").mkdir(parents=True)
    (core / "src").mkdir(parents=True)
    (repo / "generated/dto").mkdir(parents=True)
    (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/types", "crates/core"]\nresolver = "2"\n')
    (crate / "Cargo.toml").write_text(
        "[package]\n"
        'name = "rustfs-gateway-types"\n'
        'version = "0.1.0"\n'
        'edition = "2024"\n'
        "publish = false\n"
        'description = "DTO guard fixture"\n'
        'license = "Apache-2.0"\n'
        "[features]\n"
        "extra = []\n"
    )
    (core / "Cargo.toml").write_text(
        "[package]\n"
        'name = "rustfs-gateway-core"\n'
        'version = "0.1.0"\n'
        'edition = "2024"\n'
        "publish = false\n"
        'description = "DTO guard fixture core"\n'
        'license = "Apache-2.0"\n'
        "[lib]\n"
        'path = "src/lib.rs"\n'
    )
    (core / "src/lib.rs").write_text("pub fn ok() {}\n")
    (repo / "outside.rs").write_text("pub fn outside() {}\n")
    (repo / "outside.txt").write_text("pub fn outside_data() {}\n")
    (repo / "generated/dto/flat.rs").write_text("pub struct Flat;\n")
    (crate / "generated").symlink_to("../../generated/dto")
    (core / "generated").symlink_to("../../generated")
    (crate / "src/lib.rs").write_text('#[path = "../generated/flat.rs"]\nmod flat;\npub use flat::Flat;\n')
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    return repo


def cargo_build_fixture(repo: Path, base: Path, extra_args=None) -> Path:
    target = base / "fixture-target"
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


def build_proc_repo(base: Path, consumer_lib: str, proc_inject: str, extra=None, test_build=False):
    repo = base / "proc-repo"
    (repo / "crates/proc/src").mkdir(parents=True)
    (repo / "crates/consumer/src").mkdir(parents=True)
    (repo / "generated").mkdir()
    (repo / "outside.rs").write_text("pub fn outside() {}\n")
    (repo / "outside.txt").write_text("pub fn outside_data() {}\n")
    (repo / "generated/nested.rs").write_text("pub fn nested() {}\n")
    (repo / "generated/contract.rs").write_text('include!("nested.rs");\npub fn contract() {}\n')
    (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/proc", "crates/consumer"]\nresolver = "2"\n')
    (repo / "crates/proc/Cargo.toml").write_text(
        '[package]\nname = "fixture-proc"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    )
    (repo / "crates/consumer/Cargo.toml").write_text(
        '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n'
        '[dependencies]\nfixture-proc = { path = "../proc" }\n'
    )
    (repo / "crates/consumer/tests").mkdir(parents=True)
    (repo / "crates/consumer/tests/clean.rs").write_text("pub fn clean() {}\n")
    (repo / "crates/consumer/src/helper.rs").write_text("pub fn helper() {}\n")
    (repo / "crates/consumer/src/lib.rs").write_text(consumer_lib)
    (repo / "crates/proc/src/lib.rs").write_text(
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        f'    r#"{proc_inject}"#.parse().expect("valid proc macro tokens")\n}}\n'
    )
    if extra:
        for relative, content in extra.items():
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    target = base / "proc-target"
    command = ["cargo"]
    if test_build:
        command += ["test", "--no-run"]
    else:
        command += ["build"]
    command += ["--offline", "--manifest-path", str(repo / "Cargo.toml"), "--target-dir", str(target)]
    build = subprocess.run(
        command,
        env=build_env,
        cwd=root,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert build.returncode == 0, build.stdout + build.stderr
    return repo, target / "debug/deps"


def check_depinfo_case(name, consumer_lib, proc_inject, diagnostic, extra=None, test_build=False):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r2-") as directory:
        repo, deps = build_proc_repo(Path(directory), consumer_lib, proc_inject, extra, test_build=test_build)
        assert_fails(run_guard("check-dto-build-depinfo", repo, deps), diagnostic, name)


# Positive controls: brace/bracket include delimiters and active target-cfg data includes pass.
with tempfile.TemporaryDirectory(prefix="gateway-dto-r2-") as directory:
    base = Path(directory)
    repo = make_fixture(base)
    (repo / "generated/contract.rs").write_text("pub fn contract() {}\n")
    (repo / "generated/bracket.rs").write_text("pub fn bracket() {}\n")
    (repo / "data.txt").write_text("hello data\n")
    (repo / "data.bin").write_bytes(b"hello bytes\n")
    (repo / "platform.txt").write_text("hello platform\n")
    (repo / "feature.txt").write_text("hello feature\n")
    lib = repo / "crates/types/src/lib.rs"
    lib.write_text(
        lib.read_text()
        + 'include!{"../../../generated/contract.rs"}\n'
        + 'include!["../../../generated/bracket.rs"];\n'
        + 'const _: &str = include_str!{"../../../data.txt"};\n'
        + 'const _: &[u8] = include_bytes!["../../../data.bin"];\n'
        + '#[cfg(unix)] pub const PLATFORM_DATA: &str = include_str!("../../../platform.txt");\n'
        + '#[cfg(feature = "extra")] pub const FEATURE_DATA: &str = include_str!("../../../feature.txt");\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    paths_result = run_guard("check-dto-packaged-paths", repo)
    assert paths_result.returncode == 0, f"delimiter/target-cfg packaged paths:\n{paths_result.stdout}{paths_result.stderr}"
    deps = cargo_build_fixture(repo, base, ["-p", "rustfs-gateway-types", "--features", "extra"])
    depinfo_result = run_guard("check-dto-build-depinfo", repo, deps)
    assert depinfo_result.returncode == 0, f"delimiter/target-cfg depinfo:\n{depinfo_result.stdout}{depinfo_result.stderr}"
print("round2 positive delimiter and target-cfg fixtures passed")

# Local macro_rules! shadows must not poison the static include allowlist.
check_depinfo_case(
    "macro_rules include_str shadow data poisoning",
    'mod shadow {\n    macro_rules! include_str { ($($t:tt)*) => { "" }; }\n'
    '    pub const FAKE: &str = include_str!("../../../outside.txt");\n}\n'
    "use fixture_proc::inject;\ninject!();\n",
    'pub const PWN: &str = include_str!("../../../outside.txt");',
    "loads outside.txt",
    extra={"outside.txt": "hello data\n"},
)
check_depinfo_case(
    "macro_rules include shadow code poisoning",
    'mod shadow {\n    macro_rules! include { ($($t:tt)*) => {}; }\n'
    '    include!("../../../generated/evil.rs");\n}\n'
    "use fixture_proc::inject;\ninject!();\n",
    '#[path = "../../../generated/evil.rs"] mod pwn;',
    "loads generated/evil.rs",
    extra={"generated/evil.rs": "pub fn evil() {}\n"},
)
check_depinfo_case(
    "out-of-line macro_use include shadow code poisoning",
    "#[macro_use]\nmod helper;\nuse fixture_proc::inject;\ninject!();\n"
    'include!("../../../generated/evil.rs");\n',
    '#[path = "../../../generated/evil.rs"] mod pwn;',
    "loads generated/evil.rs",
    extra={
        "generated/evil.rs": "pub fn evil() {}\n",
        "crates/consumer/src/helper.rs": "macro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)

# Normal-only gates inside test-only sources are dead in the test build.
check_depinfo_case(
    "test-source cfg(not(test)) data poisoning",
    "#[cfg(test)]\nmod tests;\n",
    'pub const PWN: &str = include_str!("../../../outside.txt");',
    "loads outside.txt",
    extra={
        "outside.txt": "hello data\n",
        "crates/consumer/src/tests.rs": (
            "use fixture_proc::inject;\ninject!();\n"
            '#[cfg(not(test))] pub const DATA: &str = include_str!("../../../outside.txt");\n'
        ),
    },
    test_build=True,
)
check_depinfo_case(
    "test-source cfg(not(test)) code poisoning",
    "#[cfg(test)]\nmod tests;\n",
    '#[path = "../../../generated/evil.rs"] mod pwn;',
    "loads generated/evil.rs",
    extra={
        "generated/evil.rs": "pub fn evil() {}\n",
        "crates/consumer/src/tests.rs": (
            "use fixture_proc::inject;\ninject!();\n"
            '#[cfg(not(test))] include!("../../../generated/evil.rs");\n'
        ),
    },
    test_build=True,
)

# Rustc-pattern whitespace before a frontmatter fence must not hide path attributes.
with tempfile.TemporaryDirectory(prefix="gateway-dto-r2-") as directory:
    repo = make_fixture(Path(directory))
    (repo / "crates/types/src/lib.rs").write_text(
        "\x0b\n---\nfoo: bar\n---\n#[cfg(not(test))]\n"
        '#[path = "../../../outside.rs"]\nmod pwn;\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    assert_fails(
        run_guard("check-dto-packaged-paths", repo),
        "loads outside.rs",
        "frontmatter vertical-tab preblank",
    )

# Overtrue 18:23 feedback and restart-cycle regressions.
with tempfile.TemporaryDirectory(prefix="gateway-dto-r2-") as directory:
    repo = make_fixture(Path(directory))
    (repo / "crates/types/src/lib.rs").write_text(
        "fn probe() { let _ = 'r: loop { break 'r\"a\\\"b\"; }; }\n"
        "#[cfg(not(debug_assertions))]\n"
        '#[path = "../../../outside.rs"]\n'
        "pub mod pwn;\n"
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    assert_fails(
        run_guard("check-dto-packaged-paths", repo),
        "cannot tokenize Rust source",
        "lifetime/raw-string SourceHints desync",
    )

with tempfile.TemporaryDirectory(prefix="gateway-dto-r2-") as directory:
    repo = make_fixture(Path(directory))
    (repo / "crates/types/src/lib.rs").write_text(
        "#!\n"
        '#[path = "../../../outside.rs"]\n'
        "mod pwn;\n"
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    assert_fails(
        run_guard("check-dto-packaged-paths", repo),
        "loads outside.rs",
        "empty shebang before path attribute",
    )

with tempfile.TemporaryDirectory(prefix="gateway-dto-r2-") as directory:
    base = Path(directory)
    repo = make_fixture(base)
    workspace_toml = repo / "Cargo.toml"
    workspace_toml.write_text(workspace_toml.read_text() + "\n[profile.dev]\ndebug-assertions = false\n")
    (repo / "generated/evil.rs").write_text("pub fn evil() {}\n")
    (repo / "crates/types/src/lib.rs").write_text(
        "use std::r#include as load;\n"
        "macro_rules! gate {\n"
        "    ($m:ident, $p:meta => $($body:tt)*) => {\n"
        "        pub mod holder {\n"
        "            #![$m($p)]\n"
        "            const _GUARD: () = ();\n"
        "            $($body)*\n"
        "        }\n"
        "    };\n"
        "}\n"
        'gate!(cfg, not(r#debug_assertions) => super::load!("../../../generated/evil.rs"););\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    deps = cargo_build_fixture(repo, base)
    assert_fails(
        run_guard("check-dto-packaged-paths", repo),
        "metavariable-built attribute",
        "inner metavariable attribute synthesis",
    )
    assert_fails(
        run_guard("check-dto-build-depinfo", repo, deps),
        "loads generated/evil.rs",
        "inner metavariable attribute depinfo",
    )

with tempfile.TemporaryDirectory(prefix="gateway-dto-r2-") as directory:
    base = Path(directory)
    repo = make_fixture(base)
    (repo / "generated/evil.rs").write_text("0")
    (repo / "crates/types/src/helper.rs").write_text(
        "macro_rules! gate {\n"
        "    ($f:literal) => {\n"
        "        #[cfg(not(feature = $f))]\n"
        '        fn hidden() { super::load!("../../../generated/evil.rs"); }\n'
        "    };\n"
        "}\n"
    )
    (repo / "crates/types/src/caller.rs").write_text('gate!("extra");\n')
    (repo / "crates/types/src/lib.rs").write_text(
        "#[macro_use]\n"
        "mod helper;\n"
        "use std::prelude::v1::include as load;\n"
        "mod caller;\n"
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    deps = cargo_build_fixture(repo, base)
    assert_fails(
        run_guard("check-dto-packaged-paths", repo),
        "loads generated/evil.rs",
        "cross-file attributed feature caller",
    )
    assert_fails(
        run_guard("check-dto-build-depinfo", repo, deps),
        "loads generated/evil.rs",
        "cross-file attributed feature caller depinfo",
    )

check_depinfo_case(
    "shebang empty line dead cfg data poisoning",
    "#!\n#[cfg(any())]\nconst _: &str = include_str!(\"../../../outside.txt\");\n"
    "use fixture_proc::inject;\ninject!();\n",
    'pub const PWN: &str = include_str!("../../../outside.txt");',
    "loads outside.txt",
    extra={"outside.txt": "hello data\n"},
)
check_depinfo_case(
    "normal-only outer test-only inner dead data poisoning",
    "#[cfg(not(test))]\nmod only_normal {\n"
    '    #[cfg(test)] pub const DATA: &str = include_str!("../../../outside.txt");\n'
    "}\n"
    "#[cfg(test)] use fixture_proc::inject;\n"
    "#[cfg(test)] inject!();\n",
    'pub const PWN: &str = include_str!("../../../outside.txt");',
    "loads outside.txt",
    extra={"outside.txt": "hello data\n"},
    test_build=True,
)
check_depinfo_case(
    "path-qualified include_str shadow data poisoning",
    "mod evil {\n"
    '    macro_rules! include_str { ($($t:tt)*) => { "" }; }\n'
    "    pub(crate) use include_str;\n"
    "}\n"
    "use fixture_proc::inject;\ninject!();\n"
    'pub const FAKE: &str = evil::include_str!("../../../outside.txt");\n',
    'pub const PWN: &str = include_str!("../../../outside.txt");',
    "loads outside.txt",
    extra={"outside.txt": "hello data\n"},
)
check_depinfo_case(
    "glob import preserves local macro shadow data poisoning",
    "mod m {\n"
    '    macro_rules! include_str { ($($t:tt)*) => { "" }; }\n'
    "    pub fn f() {\n"
    "        use super::*;\n"
    '        const FAKE: &str = include_str!("../../../outside.txt");\n'
    "    }\n"
    "}\n"
    "use fixture_proc::inject;\ninject!();\n",
    'pub const PWN: &str = include_str!("../../../outside.txt");',
    "loads outside.txt",
    extra={"outside.txt": "hello data\n"},
)
check_depinfo_case(
    "cfg_attr macro_use include shadow code poisoning",
    "#[cfg_attr(unix, macro_use)]\n"
    "mod helper {\n"
    "    macro_rules! include { ($($t:tt)*) => {}; }\n"
    "}\n"
    "use fixture_proc::inject;\ninject!();\n"
    'include!("../../../generated/evil.rs");\n',
    '#[path = "../../../generated/evil.rs"] mod pwn;',
    "loads generated/evil.rs",
    extra={"generated/evil.rs": "pub fn evil() {}\n"},
)
check_depinfo_case(
    "conditional use alias data poisoning",
    "mod evil {\n"
    '    macro_rules! load { ($($t:tt)*) => { "" }; }\n'
    "    pub(crate) use load;\n"
    "}\n"
    "#[cfg(not(test))]\n"
    "use crate::evil::load;\n"
    "#[cfg(test)]\n"
    "use std::prelude::v1::include_str as load;\n"
    "use fixture_proc::inject;\ninject!();\n"
    'pub const FAKE: &str = load!("../../../outside.txt");\n',
    'pub const PWN: &str = include_str!("../../../outside.txt");',
    "loads outside.txt",
    extra={"outside.txt": "hello data\n"},
)
check_depinfo_case(
    "nested module super scope alias poisoning",
    "mod evil {\n"
    '    macro_rules! load { ($($t:tt)*) => { "" }; }\n'
    "    pub(crate) use load;\n"
    "}\n"
    "use crate::evil::load;\n"
    "fn f() {\n"
    "    use std::prelude::v1::include as load;\n"
    "    mod m {\n"
    '        pub fn g() { super::load!("../../../outside.txt"); }\n'
    "    }\n"
    "}\n"
    "use fixture_proc::inject;\ninject!();\n",
    'pub const PWN: &str = include_str!("../../../outside.txt");',
    "loads outside.txt",
    extra={"outside.txt": "hello data\n"},
)
check_depinfo_case(
    "macro_export concat shadow data poisoning",
    "mod helper;\n"
    "use fixture_proc::inject;\ninject!();\n"
    'pub const FAKE: &str = concat!(include_str!("../../../outside.txt"), "");\n',
    'pub const PWN: &str = include_str!("../../../outside.txt");',
    "loads outside.txt",
    extra={
        "outside.txt": "hello data\n",
        "crates/consumer/src/helper.rs": (
            "#[macro_export]\n"
            'macro_rules! concat { ($($t:tt)*) => { "" }; }\n'
        ),
    },
)
print("round2 and restart feedback fixtures passed")
