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
        "[features]\n"
        "extra = []\n"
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
            assert result.returncode == 1, f"guard rc={result.returncode}, expected exact rc=1\n{output}"
            assert diagnostic in output, output
        return output

    def run_invariants():
        return subprocess.run(
            [str(xtask), "check-dto-packaged-invariants", str(repo)],
            env=build_env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def check_invariants(diagnostic=None) -> None:
        result = run_invariants()
        output = result.stdout + result.stderr
        if diagnostic is None:
            assert result.returncode == 0, output
            assert output == "", f"valid invariants emitted unexpected output: {output}"
        else:
            assert result.returncode == 1, f"invariants rc={result.returncode}, expected exact rc=1\n{output}"
            assert diagnostic in output, output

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
            assert result.returncode == 1, f"shell guard rc={result.returncode}, expected exact rc=1\n{output}"
            assert diagnostic in output, output

    def reset_source() -> None:
        source.write_text(valid)

    check_paths()
    check_invariants()
    check_shell()
    # Non-.rs module files loaded through #[path] are cfg-widened.
    data_module = crate / "src/data_module.txt"
    data_module.write_text('#[cfg(windows)]\n#[path = "../../../outside.rs"] mod pwn;\npub fn data() {}\n')
    git("add", "-A"); source.write_text('#[path = "data_module.txt"] mod data_module;\n')
    check_paths("outside crate directory crates/types")
    data_module.unlink(); reset_source(); git("add", "-A")
    # Unreferenced generated dto sources that can load code are probed.
    unused_dto = repo / "generated/dto/unused.rs"
    unused_dto.write_text('#[cfg(windows)]\n#[path = "../../outside.rs"] mod pwn;\n'); git("add", "-A")
    check_paths("outside crate directory generated/dto")
    unused_dto.unlink(); git("add", "-A")
    # Generated/mounted sources are cfg-widened through the allowed mount as well.
    generated_flat.write_text('#[cfg(not(test))]\n#[path = "../../outside.rs"] mod pwn;\npub struct Flat;\n')
    check_paths("outside crate directory crates/types")
    generated_flat.write_text("pub struct Flat;\n")

    # Literal and macro-synthesized escapes all reach rustc's dep-info.
    source.write_text('#[path = "../../../outside.rs"]\nmod pwn;\n')
    check_paths("outside crate directory crates/types")
    source.write_text('#[path = "../../../generated/dto/flat.rs"]\nmod flat;\n')
    check_paths("outside crate directory crates/types")
    absolute_mount = crate / "generated/flat.rs"
    source.write_text(f'#[path = "{absolute_mount}"]\nmod flat;\n')
    check_paths("absolute dependency path")
    generated_contract = repo / "generated/contract.rs"
    generated_contract.write_text("pub struct Contract;\n")
    git("add", "-A")
    source.write_text('include!("../../../generated/contract.rs");\n')
    check_paths()
    generated_contract.write_text(
        '#[cfg(not(test))]\n#[path = "../outside.rs"] mod hidden;\n'
        "pub struct Contract;\n"
    )
    check_paths("outside crate directory crates/types")
    generated_contract.write_text("pub struct Contract;\n")
    source.write_text('core::include!("../../../generated/contract.rs");\n')
    check_paths()
    source.write_text('use std::include as inc;\ninc!("../../../generated/contract.rs");\n'); check_paths()
    source.write_text('use std::{include as inc};\ninc!("../../../generated/contract.rs");\n'); check_paths()
    outside_txt = repo / "outside.txt"
    outside_txt.write_text("outside data\n")
    source.write_text('pub const DATA: &str = std::include_str!("../../../outside.txt");\n')
    check_paths()
    source.write_text('pub const DATA: &str = core::include_bytes!("../../../outside.txt");\n')
    check_paths()
    source.write_text('use std::include_str as data;\npub const DATA: &str = data!("../../../outside.txt");\n'); check_paths()
    source.write_text('use core::include_bytes as data;\npub const DATA: &[u8] = data!("../../../outside.txt");\n'); check_paths()
    source.write_text('use std::{include_str as data};\npub const DATA: &str = data!("../../../outside.txt");\n'); check_paths()
    outside_txt.unlink()
    source.write_text('#[path = "../../../generated/contract.rs"]\nmod contract;\n')
    check_paths("as a path or module dependency")
    source.write_text('include!("../../../generated/dto/flat.rs");\n')
    check_paths("outside crate directory crates/types")
    generated_contract.unlink()
    git("add", "-A")
    source.write_text(
        '#[cfg(any())]\n#[path = "../../../outside.rs"] mod dead_cfg;\n'
    )
    check_paths()
    source.write_text(
        '#[cfg(windows)]\n#[path = "../../../outside.rs"] mod windows_cfg;\n'
    )
    check_paths("outside crate directory crates/types")
    source.write_text(
        '#[cfg(not(unix))]\n#[path = "../../../outside.rs"] mod non_unix_cfg;\n'
    )
    check_paths("outside crate directory crates/types")
    source.write_text(
        'macro_rules! make { () => { #[cfg(any())] #[path = "../../../outside.rs"] mod hidden; }; }\n'
        'make!();\n'
    )
    check_paths("path-producing attribute inside a macro_rules! body")
    source.write_text(
        'macro_rules! apply { ($a:meta) => { #[$a] #[path = "../../../outside.rs"] mod pwn; }; }\n'
        'apply!(cfg(not(feature = "extra")));\n'
    )
    check_paths("outside crate directory crates/types")
    source.write_text(
        'macro_rules! apply { ($a:meta) => { #[$a] #[path = "../../../outside.rs"] mod pwn; }; }\n'
        'apply!(cfg(not(test)));\n'
    )
    check_paths("outside crate directory crates/types")
    source.write_text(
        'macro_rules! apply { ($a:meta) => { #[$a] #[path = "../../../outside.rs"] mod pwn; }; }\n'
        'apply!(cfg(windows));\n'
    )
    check_paths("outside crate directory crates/types")
    source.write_text(
        'macro_rules! apply { ($a:meta) => { #[$a] #[path = "../../../outside.rs"] mod pwn; }; }\n'
        'apply!(cfg(not(debug_assertions)));\n'
    )
    check_paths("outside crate directory crates/types")
    for meta in ("cfg(any())", "cfg(not(unix))", "cfg_attr(windows, path = \"../../../outside.rs\")"):
        source.write_text(
            'macro_rules! apply { ($a:meta) => { #[$a] #[path = "../../../outside.rs"] mod pwn; }; }\n'
            f'apply!({meta});\n'
        )
        check_paths("outside crate directory crates/types")
    source.write_text('macro_rules! make { ($m:ident) => { #[$m(windows)] #[path = "../../../outside.rs"] mod pwn; }; }\nmake!(cfg);\n'); check_paths("outside crate directory crates/types")
    source.write_text('macro_rules! make { ($m:ident) => { #[$m(any())] #[path = "../../../outside.rs"] mod pwn; }; }\nmake!(cfg);\n'); check_paths("path-producing attribute inside a macro_rules! body")
    source.write_text('macro_rules! make { ($m:ident, $p:meta) => { #[$m($p)] #[path = "../../../outside.rs"] mod pwn; }; }\nmake!(cfg, not(unix));\n'); check_paths("outside crate directory crates/types")
    source.write_text("pub fn cfg(x: i32) -> i32 { x }\n")
    check_paths()
    source.write_text(
        'macro_rules! m { (cfg($a:meta)) => { pub fn x() {} }; }\n'
        'm!(cfg(test));\n'
    )
    check_paths()
    source.write_text(
        'macro_rules! m { (cfg(any())) => { pub fn x() {} }; }\n'
        'm!(cfg(any()));\n'
    )
    check_paths()
    source.write_text(
        '#[cfg_attr(any(), path = "unix.rs", path = "../../../outside.rs")]\nmod pwn;\n'
    )
    check_paths("cfg_attr applies multiple path attributes")
    source.write_text(
        '#[cfg_attr(any(), cfg_attr(all(), path = "unix.rs"), path = "../../../outside.rs")]\nmod pwn;\n'
    )
    check_paths("cfg_attr applies multiple path attributes")
    source.write_text(
        '#[cfg_attr(any(), cfg_attr(all(), path = "unix.rs", path = "../../../outside.rs"))]\nmod pwn;\n'
    )
    check_paths("cfg_attr applies multiple path attributes")
    source.write_text(
        'macro_rules! choose {\n'
        '    (#[cfg(all())] $($t:tt)*) => {};\n'
        '    (#[cfg(windows)] $($t:tt)*) => { $($t)* };\n'
        '}\n'
        'choose!(#[cfg(windows)] #[path = "../../../outside.rs"] mod pwn;);\n'
    )
    check_paths("outside crate directory crates/types")
    unix_rs = crate / "src/unix.rs"
    unix_rs.write_text("pub fn u() {}\n")
    source.write_text(
        '#[cfg_attr(unix, path = "unix.rs")]\n'
        '#[cfg_attr(windows, path = "../../../outside.rs")]\n'
        'mod platform;\n'
    )
    check_paths("outside crate directory crates/types")
    unix_rs.unlink()
    source.write_text(
        '#[cfg_attr(unix, cfg_attr(any(), path = "../../../outside.rs"))]\nmod nested_cfg_attr;\n'
    )
    check_paths()
    source.write_text(
        '#[cfg(not(feature = "extra"))]\n#[path = "../../../outside.rs"] mod neg_feature;\n'
    )
    check_paths("outside crate directory crates/types")
    source.write_text(
        '#[cfg(debug_assertions)]\n#[path = "../../../outside.rs"] mod dbg_on;\n'
    )
    check_paths("outside crate directory crates/types")
    source.write_text(
        '#[cfg(not(debug_assertions))]\n#[path = "../../../outside.rs"] mod dbg_off;\n'
    )
    check_paths("outside crate directory crates/types")
    reset_source()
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
    clean = crate / "tests/clean.rs"
    clean.parent.mkdir()
    clean.write_text("pub struct Clean;\n")
    source.write_text('#[path = "../tests/clean.rs"] mod clean;\n')
    git("add", "-A")
    check_paths("outside crate directory crates/types")
    source.write_text('include!("../tests/clean.rs");\n')
    check_paths("outside crate directory crates/types")
    clean.unlink()
    clean.parent.rmdir()
    reset_source()
    git("add", "-A")

    # A tracked symlink inside generated/dto is not a regular generated source and is rejected.
    generated_link = repo / "generated/dto/link.rs"
    generated_link.symlink_to("../../outside.rs")
    git("add", "-A")
    check_paths("generated/dto/link.rs: tracked Rust source is a symlink")
    generated_link.unlink()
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

    # A tracked crate directory outside the workspace is still probed, with cfg widening.
    orphan = repo / "crates/orphan/src/lib.rs"
    orphan.parent.mkdir(parents=True)
    orphan.write_text('#[cfg(windows)]\n#[path = "../../../outside.rs"] mod pwn;\n')
    git("add", "-A")
    check_paths("outside crate directory crates/orphan")
    shutil.rmtree(repo / "crates/orphan")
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
    check_invariants("is a real directory")
    shutil.rmtree(mount)
    mount.write_text("../../generated/dto")
    check_shell("exists but is not a symlink")
    check_invariants("exists but is not a symlink")
    mount.unlink()
    check_shell("missing; rustfs-gateway-types mounts")
    check_invariants("missing; rustfs-gateway-types mounts")
    mount.symlink_to("../../generated/dto")
    check_shell()
    check_invariants()

    outside_dto = repo / "outside-dto"
    outside_dto.mkdir()
    dto_real = repo / "generated/dto-real"
    shutil.move(str(repo / "generated/dto"), str(dto_real))
    (repo / "generated/dto").symlink_to("../outside-dto")
    check_invariants("mount symlink resolves to")
    (repo / "generated/dto").unlink()
    shutil.move(str(dto_real), str(repo / "generated/dto"))
    outside_dto.rmdir()
    check_invariants()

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
    # Real Cargo-build dep-info smoke: a proc macro expanding to an escaping #[path] is
    # invisible to standalone probes (which cannot link workspace extern crates) and visible
    # only in Cargo's actual dependency graph. Data includes outside the crate and generated
    # non-dto include! targets stay allowed.
    proc_repo = base / "proc-repo"
    (proc_repo / "crates/proc/src").mkdir(parents=True)
    (proc_repo / "crates/consumer/src").mkdir(parents=True)
    (proc_repo / "generated").mkdir()
    (proc_repo / "outside.rs").write_text("pub fn outside() {}\n")
    (proc_repo / "outside.txt").write_text("data\n")
    (proc_repo / "generated/nested.rs").write_text("pub fn nested() {}\n")
    (proc_repo / "generated/contract.rs").write_text(
        'include!("nested.rs");\npub fn contract() {}\n'
    )
    (proc_repo / "generated/computed.rs").write_text("pub fn computed() {}\n")
    (proc_repo / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/proc", "crates/consumer"]\nresolver = "2"\n'
    )
    (proc_repo / "crates/proc/Cargo.toml").write_text(
        "[package]\n"
        'name = "fixture-proc"\n'
        'version = "0.1.0"\n'
        'edition = "2021"\n'
        "[lib]\n"
        "proc-macro = true\n"
    )
    (proc_repo / "crates/consumer/Cargo.toml").write_text(
        "[package]\n"
        'name = "fixture-consumer"\n'
        'version = "0.1.0"\n'
        'edition = "2021"\n'
        "[dependencies]\n"
        'fixture-proc = { path = "../proc" }\n'
    )
    (proc_repo / "crates/consumer/tests").mkdir(parents=True)
    (proc_repo / "crates/consumer/tests/clean.rs").write_text("pub fn clean() {}\n")
    (proc_repo / "crates/consumer/src/helper.rs").write_text("pub fn helper() {}\n")
    (proc_repo / "crates/consumer/src/computed_data.txt").write_text("data\n")
    (proc_repo / "crates/consumer/src/lib.rs").write_text(
        "use fixture_proc::inject;\n"
        "inject!();\n"
        "use std::{include_str as data_str};\n"
        'pub const DATA: &str = data_str!("../../../outside.txt");\n'
        'pub const COMPUTED_DATA: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/computed_data.txt"));\n'
        'include!("../../../generated/contract.rs");\n'
        'include!("../../../generated/computed.rs");\n'
    )
    proc_source = proc_repo / "crates/proc/src/lib.rs"
    proc_source.write_text(
        "use proc_macro::TokenStream;\n"
        "#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    "pub fn injected() {}".parse().expect("valid proc macro tokens")\n'
        "}\n"
    )
    proc_git = ["git", "-C", str(proc_repo)]
    subprocess.run([*proc_git, "init", "-q"], check=True)
    subprocess.run([*proc_git, "add", "-A"], check=True)
    proc_target = base / "proc-target"
    proc_build = subprocess.run(
        [
            "cargo",
            "build",
            "--offline",
            "--manifest-path",
            str(proc_repo / "Cargo.toml"),
            "--target-dir",
            str(proc_target),
        ],
        env=build_env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc_build.returncode == 0, proc_build.stdout + proc_build.stderr
    deps_dir = proc_target / "debug/deps"

    def run_build_depinfo(directory=None) -> subprocess.CompletedProcess[str]:
        target_deps = deps_dir if directory is None else directory
        return subprocess.run(
            [str(xtask), "check-dto-build-depinfo", str(proc_repo), str(target_deps)],
            env=build_env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    valid_build_audit = run_build_depinfo()
    assert valid_build_audit.returncode == 0, valid_build_audit.stdout + valid_build_audit.stderr
    assert (valid_build_audit.stdout + valid_build_audit.stderr) == ""
    # A dead cfg(any()) data include must not add an exemption for a proc-macro path load of it.
    (proc_repo / "crates/consumer/src/lib.rs").write_text(
        "use fixture_proc::inject;\ninject!();\n#[cfg(any())] const _: &str = include_str!(\"../../../outside.txt\");\n"
    )
    (proc_repo / "outside.txt").write_text("pub fn outside_data() {}\n")
    proc_source.write_text(
        "use proc_macro::TokenStream;\n#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    "#[path = \\"../../../outside.txt\\"] mod pwn;".parse().expect("valid proc macro")\n}\n'
    )
    data_build = subprocess.run(
        ["cargo", "build", "--offline", "--manifest-path", str(proc_repo / "Cargo.toml"), "--target-dir", str(proc_target)],
        env=build_env, capture_output=True, text=True, timeout=120,
    )
    assert data_build.returncode == 0, data_build.stdout + data_build.stderr
    data_audit = run_build_depinfo()
    data_out = data_audit.stdout + data_audit.stderr
    assert data_audit.returncode == 1 and "loads outside.txt" in data_out, data_out
    assert "outside crate directory crates/consumer" in data_out, data_out
    empty_deps = base / "empty-deps"
    empty_deps.mkdir()
    missing_units = run_build_depinfo(empty_deps)
    assert missing_units.returncode == 1 and "no Cargo dep-info files found" in (missing_units.stdout + missing_units.stderr)

    proc_source.write_text(
        "use proc_macro::TokenStream;\n"
        "#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    "#[path = \\\"../../../outside.rs\\\"] mod outside;".parse().expect("valid proc macro tokens")\n'
        "}\n"
    )
    malicious_build = subprocess.run(
        [
            "cargo",
            "build",
            "--offline",
            "--manifest-path",
            str(proc_repo / "Cargo.toml"),
            "--target-dir",
            str(proc_target),
        ],
        env=build_env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert malicious_build.returncode == 0, malicious_build.stdout + malicious_build.stderr
    malicious_audit = run_build_depinfo()
    malicious_output = malicious_audit.stdout + malicious_audit.stderr
    assert malicious_audit.returncode == 1, malicious_output
    assert "crates/consumer/src/lib.rs: loads outside.rs" in malicious_output, malicious_output
    assert "outside crate directory crates/consumer" in malicious_output, malicious_output

    proc_source.write_text(
        "use proc_macro::TokenStream;\n"
        "#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    "#[path = \\"../tests/clean.rs\\"] mod clean;".parse().expect("valid proc macro tokens")\n'
        "}\n"
    )
    tests_build = subprocess.run(
        [
            "cargo",
            "build",
            "--offline",
            "--manifest-path",
            str(proc_repo / "Cargo.toml"),
            "--target-dir",
            str(proc_target),
        ],
        env=build_env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert tests_build.returncode == 0, tests_build.stdout + tests_build.stderr
    tests_audit = run_build_depinfo()
    tests_output = tests_audit.stdout + tests_audit.stderr
    assert tests_audit.returncode == 1, tests_output
    assert "crates/consumer/src/lib.rs: loads crates/consumer/tests/clean.rs" in tests_output, tests_output
    assert "outside crate directory crates/consumer" in tests_output, tests_output

    helper_abs = (proc_repo / "crates/consumer/src/helper.rs").resolve()
    proc_source.write_text(
        "use proc_macro::TokenStream;\n"
        "#[proc_macro]\n"
        "pub fn inject(_input: TokenStream) -> TokenStream {\n"
        f'    r#"#[path = "{helper_abs}"] mod helper;"#.parse().expect("valid proc macro tokens")\n'
        "}\n"
    )
    absolute_build = subprocess.run(
        [
            "cargo",
            "build",
            "--offline",
            "--manifest-path",
            str(proc_repo / "Cargo.toml"),
            "--target-dir",
            str(proc_target),
        ],
        env=build_env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert absolute_build.returncode == 0, absolute_build.stdout + absolute_build.stderr
    absolute_audit = run_build_depinfo()
    absolute_output = absolute_audit.stdout + absolute_audit.stderr
    assert absolute_audit.returncode == 1, absolute_output
    assert "absolute dependency path" in absolute_output, absolute_output
    assert "helper.rs" in absolute_output, absolute_output

    # Real-crate packaging smoke for workspace crates whose dependencies are all external:
    # Cargo packages, extracts, and compiles the real crate in isolation, so a missing packaged
    # source cannot hide behind the fixture workspace.
    real_package_target = base / "real-package-target"
    for package in ("rustfs-gateway-model", "rustfs-gateway-corpus"):
        real_packaged = subprocess.run(
            [
                "cargo",
                "package",
                "-p",
                package,
                "--allow-dirty",
                "--offline",
                "--locked",
                "--target-dir",
                str(real_package_target),
            ],
            cwd=root,
            env=build_env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert real_packaged.returncode == 0, real_packaged.stdout + real_packaged.stderr

print("OK: compiler-observed DTO package boundary, packaging, and vendor smoke checks passed")
