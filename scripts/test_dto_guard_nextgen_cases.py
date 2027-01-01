#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""End-to-end fixtures for the next-generation compiler-observation guard commands.

Covers `check-dto-all` (single isolated fresh observation plus graph/invariants audits),
`check-dto-graph-oracle` (lockfile-gated resolved metadata and unit graph), and
`check-dto-expansion-oracle` (real `-Zunpretty=expanded` escape detection).
"""

import subprocess

from dto_guard_fixture_lib import build_env, build_xtask, manifest, run_xtask, with_repo

xtask = build_xtask()
OUTSIDE = "outside crate directory crates/consumer"
PROC_SYNTH = (
    "use proc_macro::TokenStream;\n"
    "#[proc_macro]\n"
    "pub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n'
    "}\n"
)


def assert_rc(name, result, expected, contains=None):
    output = result.stdout + result.stderr
    assert result.returncode == expected, (
        f"{name}: rc={result.returncode}, expected {expected}\n{output}"
    )
    if contains is not None:
        assert contains in output, f"{name}: missing {contains!r} in\n{output}"


directory, repo = with_repo("pub fn lib() {}\n", prefix="gateway-dto-nextgen-all-")
try:
    result = run_xtask(xtask, "check-dto-all", repo, timeout=240)
    assert_rc("check-dto-all safe fixture", result, 0)
    assert not (repo / "target").exists(), "check-dto-all must use its isolated fresh target directory"
finally:
    directory.cleanup()

directory, repo = with_repo(
    'include!("../../../outside.rs");\npub fn lib() {}\n', prefix="gateway-dto-nextgen-all-escape-"
)
try:
    result = run_xtask(xtask, "check-dto-all", repo, timeout=240)
    assert_rc("check-dto-all escape fixture", result, 1, OUTSIDE)
    assert not (repo / "target").exists(), "check-dto-all escape run must stay isolated"
finally:
    directory.cleanup()

directory, repo = with_repo("pub fn lib() {}\n", prefix="gateway-dto-nextgen-graph-")
try:
    result = run_xtask(xtask, "check-dto-graph-oracle", repo, timeout=120)
    assert_rc("graph oracle requires lockfile", result, 1, "requires Cargo.lock")
    lock = subprocess.run(
        ["cargo", "generate-lockfile", "--offline"],
        cwd=repo,
        env=build_env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert lock.returncode == 0, f"generate-lockfile failed\n{lock.stdout}{lock.stderr}"
    result = run_xtask(xtask, "check-dto-graph-oracle", repo, timeout=120)
    assert_rc("graph oracle safe fixture", result, 0)
finally:
    directory.cleanup()

directory, repo = with_repo("pub fn lib() {}\n", prefix="gateway-dto-nextgen-graph-config-")
try:
    (repo / ".cargo").mkdir()
    (repo / ".cargo/config.toml").write_text('[build]\nrustc = "./fake-rustc.sh"\n')
    result = run_xtask(xtask, "check-dto-graph-oracle", repo, timeout=120)
    assert_rc("graph oracle rejects Cargo config override", result, 1, "overrides the Cargo compiler")
finally:
    directory.cleanup()

directory, repo = with_repo("pub fn lib() {}\n", prefix="gateway-dto-nextgen-fresh-")
try:
    result = run_xtask(xtask, "check-dto-cargo-oracle", repo, "--fresh", timeout=240)
    assert_rc("fresh cargo oracle safe fixture", result, 0)
    assert not (repo / "target").exists(), "fresh cargo oracle without target dir must use a temporary target"
finally:
    directory.cleanup()

directory, repo = with_repo("pub fn lib() {}\n", prefix="gateway-dto-nextgen-exp-")
try:
    result = run_xtask(xtask, "check-dto-expansion-oracle", repo, timeout=240)
    assert_rc("expansion oracle safe fixture", result, 0)
finally:
    directory.cleanup()

directory, repo = with_repo(
    "fixture_proc::inject!();\npub fn lib() {}\n",
    proc_lib=PROC_SYNTH,
    prefix="gateway-dto-nextgen-exp-attack-",
)
try:
    result = run_xtask(xtask, "check-dto-expansion-oracle", repo, timeout=240)
    assert_rc("expansion oracle synthesized path fixture", result, 1, "expanded token stream contains a path attribute escaping")
finally:
    directory.cleanup()

print("next-generation DTO guard fixtures passed")
