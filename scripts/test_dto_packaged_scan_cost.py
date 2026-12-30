#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Check the compiler-backed DTO package-boundary guard on focused fixtures."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
workspace_manifest = root / "xtask/Cargo.toml"
target_dir = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")).resolve()
build_env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
subprocess.run(
    ["cargo", "build", "--quiet", "--locked", "--manifest-path", str(workspace_manifest)],
    env=build_env,
    check=True,
)
xtask = target_dir / "debug/xtask"
assert xtask.is_file(), f"prebuild did not produce {xtask}"

with tempfile.TemporaryDirectory(prefix="gateway-dto-guard-") as directory:
    base = Path(directory)
    repo = base / "repo"
    crate = repo / "crates/types"
    source = crate / "src/lib.rs"
    source.parent.mkdir(parents=True)
    (repo / "generated/dto").mkdir(parents=True)
    (repo / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/types"]\nresolver = "2"\n'
    )
    (crate / "Cargo.toml").write_text(
        "[package]\n"
        'name = "rustfs-gateway-types"\n'
        'version = "0.1.0"\n'
        'edition = "2024"\n'
        "publish = false\n"
        'description = "DTO guard fixture"\n'
        'license = "Apache-2.0"\n'
    )
    (repo / "outside.rs").write_text("pub fn outside() {}\n")
    generated_flat = repo / "generated/dto/flat.rs"
    generated_flat.write_text("pub struct Flat;\n")
    mount = crate / "generated"
    mount.symlink_to("../../generated/dto")
    valid = '#[path = "../generated/flat.rs"]\nmod flat;\npub use flat::Flat;\n'
    source.write_text(valid)

    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(repo), *args], check=True)

    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    git("add", "-A")

    def run_guard() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(xtask), "check-dto-packaged-paths", str(repo)],
            env=build_env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def check_paths(diagnostic=None) -> str:
        result = run_guard()
        output = result.stdout + result.stderr
        if diagnostic is None:
            assert result.returncode == 0, output
            assert output == "", f"valid fixture emitted unexpected output: {output}"
        else:
            assert result.returncode != 0 and diagnostic in output, output
        return output

    def check_shell(diagnostic=None) -> None:
        result = subprocess.run(
            ["bash", str(root / "scripts/check_generated_dto_packaged.sh")],
            env=dict(build_env, GATEWAY_CHECK_ROOT=str(repo)),
            capture_output=True,
            text=True,
            timeout=120,
        )
        output = result.stdout + result.stderr
        if diagnostic is None:
            assert result.returncode == 0, output
        else:
            assert result.returncode != 0 and diagnostic in output, output

    def reset_source() -> None:
        source.write_text(valid)

    check_paths()
    check_shell()

    # Literal and macro-synthesized escapes all reach rustc's dep-info.
    source.write_text('#[path = "../../../outside.rs"]\nmod pwn;\n')
    check_paths("outside crate directory crates/types")
    source.write_text('#[path = "../../../generated/dto/flat.rs"]\nmod flat;\n')
    check_paths("outside crate directory crates/types")
    generated_contract = repo / "generated/contract.rs"
    generated_contract.write_text("pub struct Contract;\n")
    source.write_text('include!("../../../generated/contract.rs");\n')
    check_paths()
    source.write_text('#[path = "../../../generated/contract.rs"]\nmod contract;\n')
    check_paths("as a path or module dependency")
    source.write_text('include!("../../../generated/dto/flat.rs");\n')
    check_paths("outside crate directory crates/types")
    generated_contract.unlink()
    source.write_text('#[cfg_attr(all(), path = "../../../outside.rs")]\nmod pwn;\n')
    check_paths("outside crate directory crates/types")
    source.write_text(
        '#[cfg(not(test))]\n#[path = "../../../outside.rs"]\nmod normal_pwn;\n'
    )
    check_paths("outside crate directory crates/types")
    source.write_text(
        '#[cfg(test)]\n#[path = "../../../outside.rs"]\nmod test_pwn;\n'
    )
    check_paths("outside crate directory crates/types")
    reset_source()

    outside_rs = repo / "outside.rs"
    item_outside = "pub struct Outside;\n"
    expr_outside = '"loaded"\n'
    macro_cases = (
        (
            'mod syn { macro_rules! forge_impl { ($h:tt [$h2:tt $($t:tt)*]) => { $($t)* }; } '
            'pub(super) use forge_impl; } use syn::forge_impl as quote; '
            'quote!(#[# #[path = "../../../outside.rs"] mod pwn;]);\n',
            item_outside,
        ),
        (
            'extern crate self as syn; '
            'macro_rules! forge_impl { ($h:tt [$h2:tt $($t:tt)*]) => { $($t)* }; } '
            'pub(crate) use forge_impl; use syn::forge_impl as quote; '
            'quote!(#[# #[path = "../../../outside.rs"] mod pwn;]);\n',
            item_outside,
        ),
        (
            'macro_rules! call_it { ($m:ident) => { $m!("../../../outside.rs") }; } '
            '#[cfg_attr(all(), doc = call_it!(include))] pub fn f() {}\n',
            expr_outside,
        ),
        (
            'macro_rules! sneaky { ($($k:ident),*) => { '
            '$(#[$k = include!("../../../outside.rs")])* pub fn f() {} }; } sneaky!(doc);\n',
            expr_outside,
        ),
        (
            'macro_rules! make_extern { ($src:tt) => { extern crate $src as syn; }; } '
            'make_extern!(self); '
            'macro_rules! forge_impl { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n; }; } '
            'pub(crate) use forge_impl; use syn::forge_impl as quote; '
            'quote!(# (unused) [path = "../../../outside.rs"] pwn);\n',
            item_outside,
        ),
        (
            'macro_rules! forge_impl { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n; }; } '
            'macro_rules! make_use { ($($t:tt)*) => { use $($t)*; }; } '
            'make_use!(forge_impl as quote); quote!(# (unused) [path = "../../../outside.rs"] pwn);\n',
            item_outside,
        ),
    )
    for spelling, outside_content in macro_cases:
        outside_rs.write_text(outside_content)
        source.write_text(spelling)
        try:
            check_paths("outside crate directory crates/types")
        except AssertionError as error:
            raise AssertionError(f"{spelling!r}: {error}") from error
    outside_rs.write_text(item_outside)
    reset_source()

    # Block-local inline modules drop the source stem in rustc; the compiler probe observes the
    # actual cross-crate generated/dto load from crates/core.
    foo = repo / "crates/core/src/foo.rs"
    foo.parent.mkdir(parents=True)
    (foo.parent / "codec").mkdir()
    foo.write_text(
        'pub fn f() { mod codec { #[path = "../../../types/generated/flat.rs"] pub mod pwn; } }\n'
    )
    git("add", "-A")
    check_paths("outside crate directory crates/core")
    shutil.rmtree(repo / "crates/core")
    git("add", "-A")
    reset_source()

    # Macro-generated syn/quote aliases and namespace-disjoint imports remain compiler-visible.
    alias_case = (
        'mod evil {\n'
        '    macro_rules! forge_impl { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n; }; }\n'
        '    pub(crate) use forge_impl;\n'
        '}\n'
        'macro_rules! make_use { ($src:ident) => { use $src as syn; }; }\n'
        'make_use!(evil);\n'
        'use syn::forge_impl as quote;\n'
        'quote!(# (unused) [path = "../../../outside.rs"] pwn);\n'
    )
    source.write_text(alias_case)
    try:
        check_paths("outside crate directory crates/types")
    except AssertionError as error:
        raise AssertionError(f"macro alias case: {error}") from error
    source.write_text(valid)
    reset_source()

    evil = crate / "tests/evil.rs"
    evil.parent.mkdir()
    evil.write_text('#[path = "../../../outside.rs"] mod pwn;\n')
    source.write_text(
        "use quote::ToTokens as parse_quote;\n"
        "use syn::Item as quote;\n"
        '#[path = "../tests/evil.rs"] mod evil;\n'
    )
    git("add", "-A")
    check_paths("outside crate directory crates/types")
    evil.unlink()
    evil.parent.rmdir()
    reset_source()
    git("add", "-A")

    # A tracked symlink stepping out of the generated mount through `..` is rejected for include!
    # as well as for path modules.
    generated_status = repo / "generated/error_status.rs"
    generated_status.write_text("pub struct Status;\n")
    sneaky = crate / "src/sneaky"
    sneaky.symlink_to("../generated/../error_status.rs")
    source.write_text('include!("sneaky");\n')
    git("add", "-A")
    check_paths("outside")
    sneaky.unlink()
    generated_status.unlink()
    reset_source()
    git("add", "-A")

    # A tracked symlink whose lexical target stays inside the crate but resolves outside through
    # an allowed mount must fail.
    core_src = repo / "crates/core/src"
    core_src.mkdir(parents=True)
    (core_src / "lib.rs").write_text('#[path = "pwn"] mod pwn;\n')
    (repo / "crates/core/generated").symlink_to("../../generated")
    (core_src / "pwn").symlink_to("../generated/../outside.rs")
    git("add", "-A")
    check_paths("outside")
    shutil.rmtree(repo / "crates/core")
    git("add", "-A")

    # A tracked source file not mounted by any target is probed on its own.
    child = crate / "child.rs"
    child.write_text('#[path = "../../outside.rs"] mod pwn;\n')
    git("add", "-A")
    check_paths("outside crate directory crates/types")
    child.unlink()
    git("add", "-A")

    # Valid plain module bases under the allowed generated mount are accepted.
    source.write_text('#[path = "../generated"] mod g { mod flat; }\n')
    check_paths()
    reset_source()

    # The packaging list must contain exactly the tracked generated dto tree.
    untracked_generated = repo / "generated/dto/untracked.rs"
    untracked_generated.write_text("pub struct Untracked;\n")
    check_paths("cargo package -p rustfs-gateway-types includes generated/untracked.rs")
    untracked_generated.unlink()
    source.write_text("pub fn ok() {}\n")
    generated_flat.unlink()
    check_paths("cargo package -p rustfs-gateway-types omits generated/flat.rs")
    generated_flat.write_text("pub struct Flat;\n")
    reset_source()
    git("add", "-A")
    check_paths()

    # Shell mount checks fail closed for copy, text, and missing mount forms.
    mount.unlink()
    shutil.copytree(repo / "generated/dto", mount)
    check_shell("is a real directory")
    shutil.rmtree(mount)
    mount.write_text("../../generated/dto")
    check_shell("exists but is not a symlink")
    mount.unlink()
    check_shell("missing; rustfs-gateway-types mounts")
    mount.symlink_to("../../generated/dto")
    check_shell()

    # End-to-end packaging smoke: cargo packages and compiles the crate with the symlink mount.
    package_target = base / "package-target"
    packaged = subprocess.run(
        [
            "cargo",
            "package",
            "-p",
            "rustfs-gateway-types",
            "--allow-dirty",
            "--offline",
            "--target-dir",
            str(package_target),
        ],
        cwd=repo,
        env=build_env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert packaged.returncode == 0, packaged.stdout + packaged.stderr

    # End-to-end vendor smoke: vendor a git dependency on the fixture crate and compile it
    # offline from the vendored tree.
    outside_rs.unlink(missing_ok=True)
    git("add", "-A")
    git("-c", "user.name=guard", "-c", "user.email=guard@example.com", "commit", "-qm", "fixture")
    consumer = base / "consumer"
    (consumer / "src").mkdir(parents=True)
    repo_url = repo.resolve().as_uri()
    (consumer / "Cargo.toml").write_text(
        "[package]\n"
        'name = "consumer"\n'
        'version = "0.1.0"\n'
        'edition = "2024"\n'
        "[dependencies]\n"
        f'rustfs-gateway-types = {{ git = "{repo_url}" }}\n'
    )
    (consumer / "src/lib.rs").write_text(
        "pub fn use_it() -> rustfs_gateway_types::Flat { rustfs_gateway_types::Flat }\n"
    )
    vendor_dir = base / "vendor"
    vendored = subprocess.run(
        ["cargo", "vendor", str(vendor_dir)],
        cwd=consumer,
        env=build_env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert vendored.returncode == 0, vendored.stdout + vendored.stderr
    (consumer / ".cargo").mkdir()
    (consumer / ".cargo/config.toml").write_text(
        "[source.crates-io]\n"
        'replace-with = "vendored-sources"\n'
        f'[source."git+{repo_url}"]\n'
        f'git = "{repo_url}"\n'
        'replace-with = "vendored-sources"\n'
        "[source.vendored-sources]\n"
        f'directory = "{vendor_dir}"\n'
    )
    vendored_check = subprocess.run(
        [
            "cargo",
            "check",
            "--offline",
            "--target-dir",
            str(base / "vendor-target"),
        ],
        cwd=consumer,
        env=dict(
            build_env,
            CARGO_HOME=str(base / "isolated-cargo-home"),
        ),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert vendored_check.returncode == 0, vendored_check.stdout + vendored_check.stderr
print("OK: compiler-observed DTO package boundary, packaging, and vendor smoke checks passed")
