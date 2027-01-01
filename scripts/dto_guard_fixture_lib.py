#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Shared fixture helpers for DTO package-boundary guard regression and oracle scripts."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent.parent
workspace_manifest = root / "xtask/Cargo.toml"
target_dir = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")).resolve()
build_env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
toolchain_manifest = (root / "rust-toolchain.toml").read_text()


def build_xtask():
    subprocess.run(
        [
            "bash",
            str(root / "scripts/guard_cargo.sh"),
            "build",
            "--quiet",
            "--locked",
            "--manifest-path",
            str(workspace_manifest),
        ],
        env=build_env,
        cwd=root,
        check=True,
    )
    xtask = target_dir / "debug/xtask"
    assert xtask.is_file(), f"prebuild did not produce {xtask}"
    return xtask


def assert_excluded_package(repo, package_name):
    result = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--offline", "--format-version", "1"],
        env=build_env,
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    metadata = json.loads(result.stdout)
    names = {package["name"] for package in metadata["packages"]}
    assert package_name not in names, f"fixture {package_name} is not excluded: {sorted(names)}"


def run_xtask(xtask, command, repo, *extra, timeout=180, env_extra=None):
    env = build_env if not env_extra else {**build_env, **env_extra}
    return subprocess.run(
        [str(xtask), command, str(repo), *extra],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def manifest(edition="2021", deps="", extra_targets="", features="never_enabled = []\n", lib_name=None, autotests=None):
    text = (
        f'[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "{edition}"\n'
        + (f"autotests = {autotests}\n" if autotests is not None else "")
        + f"[features]\n{features}"
        + f"[dependencies]\nfixture-proc = {{ path = \"../proc\" }}\n{deps}"
    )
    if lib_name:
        text += f'[lib]\nname = "{lib_name}"\n'
    return text + extra_targets


def write_repo(
    base: Path,
    consumer_lib: str,
    manifest_text: str,
    extra=None,
    proc_lib=None,
    helper_lib=None,
    proc_deps="",
    helper_deps='fixture-proc = { path = "../proc" }\n',
    *,
    default_proc_lib=None,
    with_toolchain=True,
    proc_dependencies=True,
):
    repo = base / "repo"
    for directory in ("crates/proc/src", "crates/consumer/src", "crates/types/src", "crates/helper/src", "generated/dto"):
        (repo / directory).mkdir(parents=True, exist_ok=True)
    if with_toolchain:
        (repo / "rust-toolchain.toml").write_text(toolchain_manifest)
    (repo / "outside.txt").write_text("hello data\n")
    (repo / "outside.rs").write_text("pub fn outside() {}\n")
    (repo / "data.txt").write_text("d\n")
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
    (repo / "crates/helper/Cargo.toml").write_text(
        '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n'
        f"[dependencies]\n{helper_deps}"
    )
    (repo / "crates/helper/src/lib.rs").write_text(helper_lib or "pub fn helper() {}\n")
    (repo / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types", "crates/helper"]\nresolver = "2"\n'
    )
    (repo / "crates/proc/Cargo.toml").write_text(
        '[package]\nname = "fixture-proc"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
        + (f"[dependencies]\n{proc_deps}" if proc_dependencies else "")
    )
    (repo / "crates/proc/src/lib.rs").write_text(proc_lib or default_proc_lib or (
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    r#"pub fn ok() {}"#.parse().expect("ok")\n}\n'
    ))
    (repo / "crates/consumer/Cargo.toml").write_text(manifest_text)
    (repo / "crates/consumer/src/lib.rs").write_text(consumer_lib)
    if extra:
        for relative, content in extra.items():
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    return repo


def with_repo(
    consumer_lib,
    manifest_text=None,
    extra=None,
    proc_lib=None,
    helper_lib=None,
    prefix="gateway-dto-fixture-",
    proc_deps="",
    helper_deps='fixture-proc = { path = "../proc" }\n',
):
    directory = tempfile.TemporaryDirectory(prefix=prefix)
    repo = write_repo(
        Path(directory.name),
        consumer_lib,
        manifest_text or manifest(),
        extra,
        proc_lib,
        helper_lib,
        proc_deps,
        helper_deps,
    )
    return directory, repo


PROC_SYNTH = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
)


def run_guard(xtask, command, repo, *extra):
    return run_xtask(xtask, command, repo, *extra, timeout=180)


def assert_guard_returncode(name, returncode, expected, output=""):
    """Exact verdict contract: success is rc 0, a guard finding is rc 1 (never 2/101)."""
    if expected is None:
        assert returncode == 0, f"{name}: guard failed (rc={returncode})\n{output}"
    else:
        assert returncode == 1, (
            f"{name}: guard rc={returncode}, expected exact rc=1 (a crash or usage error is not a verdict)"
            f"\n{output}"
        )


def _assert_guard_result(name, result, expected):
    output = result.stdout + result.stderr
    assert_guard_returncode(name, result.returncode, expected, output)
    if expected is not None:
        assert expected in output, f"{name}: missing {expected!r} in\n{output}"


def assert_oracle_returncode(name, returncode, expect_rc, output="", exact_rc=True):
    """Exact oracle verdict contract; non-exact mode exists only for legacy callers."""
    if exact_rc:
        assert returncode == expect_rc, f"{name}: oracle rc={returncode}, expected {expect_rc}\n{output}"
    else:
        assert (returncode != 0) == (expect_rc != 0), (
            f"{name}: oracle rc={returncode}, expected {expect_rc}\n{output}"
        )


def rf_manifest(edition="2021", deps="", extra_targets="", required=False, features="never_enabled = []\n"):
    test = '[[test]]\nname = "t"\npath = "tests/t.rs"\n'
    if required:
        test += 'required-features = ["never_enabled"]\n'
    return manifest(edition, deps, test + extra_targets, features)


def rf_check_fixture(
    check_fn,
    manifest_fn,
    name,
    test_source,
    expected,
    extra=None,
    proc_lib=None,
    deps="",
    edition="2021",
    helper_lib=None,
    **manifest_kwargs,
):
    files = {"crates/consumer/tests/t.rs": test_source}
    if extra:
        files.update(extra)
    check_fn(
        name,
        "pub fn lib() {}\n",
        expected,
        manifest_fn(edition, deps, **manifest_kwargs),
        files,
        proc_lib,
        helper_lib,
    )


def check_packaged_plain(
    xtask,
    name,
    consumer_lib,
    expected,
    manifest_text=None,
    extra=None,
    proc_lib=None,
    helper_lib=None,
    *,
    prefix,
    default_proc_lib=None,
):
    with tempfile.TemporaryDirectory(prefix=prefix) as directory:
        repo = write_repo(
            Path(directory),
            consumer_lib,
            manifest_text or manifest(),
            extra,
            proc_lib,
            helper_lib,
            default_proc_lib=default_proc_lib,
            with_toolchain=False,
            proc_dependencies=False,
        )
        result = run_guard(xtask, "check-dto-packaged-paths", repo)
        _assert_guard_result(name, result, expected)


def check_with_repo(
    xtask,
    name,
    consumer_lib,
    expected,
    manifest_text=None,
    extra=None,
    proc_lib=None,
    helper_lib=None,
    proc_deps="",
    helper_deps='fixture-proc = { path = "../proc" }\n',
    *,
    prefix,
    assert_excluded=False,
    timeout=180,
):
    directory, repo = with_repo(
        consumer_lib,
        manifest_text=manifest_text or manifest(),
        extra=extra,
        proc_lib=proc_lib,
        helper_lib=helper_lib,
        prefix=prefix,
        proc_deps=proc_deps,
        helper_deps=helper_deps,
    )
    try:
        if assert_excluded and 'exclude = ["crates/helper"]' in (repo / "Cargo.toml").read_text():
            assert_excluded_package(repo, "fixture-helper")
        result = run_xtask(xtask, "check-dto-packaged-paths", repo, timeout=timeout)
        _assert_guard_result(name, result, expected)
    finally:
        directory.cleanup()


def oracle_check_with_repo(
    xtask,
    name,
    consumer_lib,
    manifest_text,
    extra,
    expect_rc,
    *,
    prefix,
    check_build_depinfo=False,
    runner=None,
    args=(),
    target_subdir=None,
    witness=None,
    exact_rc=True,
    timeout=240,
    env_extra=None,
    proc_lib=None,
    helper_lib=None,
    proc_deps="",
    helper_deps='fixture-proc = { path = "../proc" }\n',
):
    directory, repo = with_repo(
        consumer_lib,
        manifest_text=manifest_text,
        extra=extra,
        prefix=prefix,
        proc_lib=proc_lib,
        helper_lib=helper_lib,
        proc_deps=proc_deps,
        helper_deps=helper_deps,
    )
    try:
        target = repo / target_subdir if target_subdir else None
        run_args = tuple(args) + ((str(target),) if target else ())
        result = run_xtask(
            xtask, "check-dto-cargo-oracle", repo, *run_args, timeout=timeout, env_extra=env_extra
        )
        output = result.stdout + result.stderr
        assert_oracle_returncode(name, result.returncode, expect_rc, output, exact_rc=exact_rc)
        if witness is not None:
            dep_texts = "\n".join(path.read_text(errors="replace") for path in (repo / "target").rglob("*.d"))
            assert witness in dep_texts, f"{name}: dep-info did not witness {witness!r}\n{output}"
        if runner is not None:
            runner(repo)
        if check_build_depinfo:
            audit = run_xtask(xtask, "check-dto-build-depinfo", repo, repo / "target/debug/deps")
            audit_out = audit.stdout + audit.stderr
            assert audit.returncode == 0, f"{name}: build-depinfo failed\n{audit_out}"
    finally:
        directory.cleanup()


def proc_fn(body, input_name="input"):
    return (
        "use proc_macro::TokenStream;\n#[proc_macro]\n"
        f"pub fn inject({input_name}: TokenStream) -> TokenStream {{\n"
        f"{body}\n}}\n"
    )


def write_third_crate_repo(repo: Path, consumer_lib: str, extra=None, third_crate=None, third_name="fixture-helper", proc_lib=None):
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


def build_offline_repo(repo: Path, base: Path, extra_args=None, test_build=False):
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


def check_case_fixture(
    xtask,
    name,
    consumer_lib,
    expected,
    extra=None,
    third_crate=None,
    third_name="fixture-helper",
    build_args=None,
    test_build=False,
    packaged=True,
    depinfo=True,
    proc_lib=None,
    *,
    prefix,
):
    with tempfile.TemporaryDirectory(prefix=prefix) as directory:
        base = Path(directory)
        repo = write_third_crate_repo(base / "repo", consumer_lib, extra, third_crate, third_name, proc_lib)
        deps = build_offline_repo(repo, base, build_args, test_build)
        commands = []
        if packaged:
            commands.append(("check-dto-packaged-paths", ()))
        if depinfo:
            commands.append(("check-dto-build-depinfo", (deps,)))
        for command, args in commands:
            result = run_guard(xtask, command, repo, *args)
            output = result.stdout + result.stderr
            assert_guard_returncode(f"{name}: {command}", result.returncode, expected, output)
            if expected is not None:
                assert expected in output, f"{name}: missing {expected!r}\n{output}"


def build_proc_inject_repo(base: Path, consumer_lib: str, proc_inject: str, extra=None, features=None):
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


def build_offline_repo_once(repo: Path, base: Path, extra_args=None, env_extra=None):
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


def check_fails_fixture(
    xtask,
    name,
    consumer_lib,
    proc_inject,
    diagnostic,
    extra=None,
    build_args=None,
    *,
    prefix,
):
    with tempfile.TemporaryDirectory(prefix=prefix) as directory:
        base = Path(directory)
        repo = build_proc_inject_repo(base, consumer_lib, proc_inject, extra)
        deps = build_offline_repo_once(repo, base, build_args)
        result = run_guard(xtask, "check-dto-build-depinfo", repo, deps)
        output = result.stdout + result.stderr
        assert result.returncode == 1, (
            f"{name}: expected exact rc=1 failure, got rc={result.returncode}\n{output}"
        )
        assert diagnostic in output, f"{name}: missing {diagnostic!r}\n{output}"


def check_passes_fixture(
    xtask,
    name,
    consumer_lib,
    extra=None,
    build_args=None,
    depinfo=True,
    env_extra=None,
    *,
    prefix,
    inject_empty="const _: () = ();",
):
    with tempfile.TemporaryDirectory(prefix=prefix) as directory:
        base = Path(directory)
        repo = build_proc_inject_repo(base, consumer_lib, inject_empty, extra, features=["extra", "other"])
        deps = build_offline_repo_once(repo, base, build_args, env_extra=env_extra)
        for command, args in (
            ("check-dto-packaged-paths", ()),
            ("check-dto-build-depinfo", (deps,) if depinfo else ()),
        ):
            result = run_guard(xtask, command, repo, *args)
            output = result.stdout + result.stderr
            assert result.returncode == 0, f"{name}: {command} failed\n{output}"
