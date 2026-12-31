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
        ["cargo", "build", "--quiet", "--locked", "--manifest-path", str(workspace_manifest)],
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


def run_xtask(xtask, command, repo, *extra, timeout=180):
    return subprocess.run(
        [str(xtask), command, str(repo), *extra],
        env=build_env,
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
):
    repo = base / "repo"
    for directory in ("crates/proc/src", "crates/consumer/src", "crates/types/src", "crates/helper/src", "generated/dto"):
        (repo / directory).mkdir(parents=True, exist_ok=True)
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
        f"[dependencies]\n{proc_deps}"
    )
    (repo / "crates/proc/src/lib.rs").write_text(proc_lib or (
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
