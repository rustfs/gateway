#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Deterministic workspace-level differential fuzzer for the DTO package guard.

Generates small Cargo workspaces (proc-macro crates, build scripts, helper crates,
examples/tests, module/cfg/include variants), computes the expected verdict from a
real `cargo check --workspace --all-targets` dep-info witness, and compares it with
`xtask check-dto-packaged-paths`. On mismatch, optional decor is shrunk away and the
minimal fixture can be promoted to a directory for manual review and regression
promotion. Manual/nightly harness; never part of the default PR gate.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from dto_guard_fixture_lib import build_xtask, manifest, run_xtask, write_repo

OUTSIDE = "../../../outside.rs"
POLICY = "policy_fail_closed"


def proc_source(body: str) -> str:
    return (
        "use proc_macro::TokenStream;\n#[proc_macro]\n"
        f"pub fn inject(_input: TokenStream) -> TokenStream {{\n    {body}\n}}\n"
    )


def scenario(
    name: str,
    consumer: str,
    *,
    manifest_text: str | None = None,
    extra: dict[str, str] | None = None,
    proc_lib: str | None = None,
    helper_lib: str | None = None,
    decors: tuple[str, ...] = (),
) -> dict:
    return {
        "name": name,
        "consumer": consumer,
        "manifest": manifest_text,
        "extra": extra or {},
        "proc_lib": proc_lib,
        "helper_lib": helper_lib,
        "decors": set(decors),
    }


SCENARIOS: list[dict] = [
    scenario("safe", "pub fn lib() {}\n"),
    scenario("direct include", f'include!("{OUTSIDE}");\npub fn lib() {{}}\n'),
    scenario(
        "unconditional shadow",
        f'#[macro_export]\nmacro_rules! include {{ ($($t:tt)*) => {{}}; }}\ninclude!("{OUTSIDE}");\npub fn lib() {{}}\n',
    ),
    scenario(
        "feature shadow default",
        f'#[cfg(feature = "shadow")]\nmacro_rules! include {{ ($($t:tt)*) => {{}}; }}\n'
        f'include!("{OUTSIDE}");\npub fn lib() {{}}\n',
        manifest_text=manifest(features="default = [\"shadow\"]\nshadow = []\n"),
        decors=("feature-a",),
    ),
    scenario(
        "target-cfg module shadow",
        f'#[cfg(unix)]\nmod common;\ninclude!("{OUTSIDE}");\npub fn lib() {{}}\n',
        extra={"crates/consumer/src/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
        decors=(POLICY, "target"),
    ),
    scenario(
        "build script dead literal cfg shadow",
        f'#[cfg(shadow)]\nmacro_rules! include {{ ($($t:tt)*) => {{}}; }}\ninclude!("{OUTSIDE}");\npub fn lib() {{}}\n',
        extra={"crates/consumer/build.rs": 'fn main() { let _note = "cargo:rustc-cfg=shadow"; }\n'},
    ),
    scenario(
        "build script live cfg shadow",
        f'#[cfg(bs_cfg)]\nmacro_rules! include {{ ($($t:tt)*) => {{}}; }}\ninclude!("{OUTSIDE}");\npub fn lib() {{}}\n',
        extra={"crates/consumer/build.rs": 'fn main() { println!("cargo:rustc-cfg=bs_cfg"); }\n'},
    ),
    scenario(
        "build script dynamic split cfg",
        f'#[cfg(not(bs_cfg))]\nmacro_rules! include {{ ($($t:tt)*) => {{}}; }}\ninclude!("{OUTSIDE}");\npub fn lib() {{}}\n',
        extra={"crates/consumer/build.rs": 'fn main() { print!("cargo:rustc-cfg="); println!("bs_cfg"); }\n'},
    ),
    scenario(
        "dependency builtin reexport chain",
        f'pub use helper::inc;\ninc!("{OUTSIDE}");\npub fn lib() {{}}\n',
        manifest_text=manifest(deps='helper = { package = "fixture-helper", path = "../helper" }\n'),
        helper_lib="mod sub;\npub use sub::inc;\n",
        extra={"crates/helper/src/sub.rs": "pub use std::include as inc;\n"},
    ),
    scenario(
        "include splice dependency use",
        'include!("imports.rs");\npub fn lib() {}\n',
        manifest_text=manifest(deps='helper = { package = "fixture-helper", path = "../helper" }\n'),
        helper_lib="pub use std::include as include;\n",
        extra={"crates/consumer/src/imports.rs": f'use helper::include;\ninclude!("{OUTSIDE}");\n'},
    ),
    scenario(
        "proc macro benign",
        "fixture_proc::inject!();\npub fn lib() {}\n",
        proc_lib=proc_source('TokenStream::new()'),
    ),
    scenario(
        "proc macro synthesized path",
        "fixture_proc::inject!();\npub fn lib() {}\n",
        proc_lib=proc_source(
            'let span = proc_macro::Span::call_site();\n'
            'let inner: TokenStream = vec![\n'
            '    TokenTree::Ident(Ident::new("path", span)),\n'
            '    TokenTree::Punct(Punct::new(\'=\', Spacing::Alone)),\n'
            '    TokenTree::Literal(Literal::string("../../../outside.rs")),\n'
            '].into_iter().collect();\n'
            'vec![\n'
            '    TokenTree::Punct(Punct::new(\'#\', Spacing::Alone)),\n'
            '    TokenTree::Group(Group::new(Delimiter::Bracket, inner)),\n'
            '    TokenTree::Ident(Ident::new("mod", span)),\n'
            '    TokenTree::Ident(Ident::new("pwn", span)),\n'
            '    TokenTree::Punct(Punct::new(\';\', Spacing::Alone)),\n'
            '].into_iter().collect()'
        ).replace(
            "use proc_macro::TokenStream;",
            "use proc_macro::{Delimiter, Group, Ident, Literal, Punct, Spacing, TokenStream, TokenTree};",
        ),
    ),
    scenario(
        "example target include",
        "pub fn lib() {}\n",
        manifest_text=manifest(extra_targets='[[example]]\nname = "e"\npath = "examples/e.rs"\n'),
        extra={"crates/consumer/examples/e.rs": f'include!("{OUTSIDE}");\nfn main() {{}}\n'},
    ),
    scenario(
        "test skip-translation",
        "pub fn lib() {}\n",
        manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
        extra={"crates/consumer/tests/t.rs": 'fn uses_support() { support::support(); }\nmod support { include!("../support.rs"); }\n'},
    ),
]

# Remove the intentionally indirect test scenario; include the support file directly.
SCENARIOS[-1] = scenario(
    "test target include",
    "pub fn lib() {}\n",
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={"crates/consumer/tests/t.rs": f'include!("{OUTSIDE}");\n#[test]\nfn t() {{}}\n'},
)


def cargo_witness(repo: Path, target_dir: Path, env: dict[str, str]) -> bool:
    """Observe with real Cargo under default and --no-default-features worlds.

    The guard treats any package configuration that loads a file outside the crate as
    a failure, including a no-default-features build where a default-feature shadow
    macro disappears. Both Cargo worlds therefore contribute to the expected verdict.
    """
    for extra in ((), ("--no-default-features",)):
        result = subprocess.run(
            ["cargo", "check", "--workspace", "--all-targets", "--offline", "--quiet", "--target-dir", str(target_dir), *extra],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=240,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"cargo check {' '.join(extra)} failed rc={result.returncode}: {(result.stderr or result.stdout)[-800:]}"
            )
        dep_files = list(target_dir.rglob("*.d"))
        if not dep_files:
            raise RuntimeError("cargo check emitted no dep-info files")
        for dep in dep_files:
            text = dep.read_text(errors="replace")
            if "outside.rs" in text:
                return True
    return False


def run_case(xtask: Path, repo_factory, target_dir: Path, env: dict[str, str]) -> tuple[bool, bool, str]:
    directory, repo = repo_factory()
    try:
        witness = cargo_witness(repo, target_dir, env)
        result = run_xtask(xtask, "check-dto-packaged-paths", repo, timeout=240)
        output = (result.stdout + result.stderr).strip()
        return witness, result.returncode == 1, output
    finally:
        directory.cleanup()


def build_repo(base: Path, spec: dict, decors: set[str]):
    manifest_text = spec["manifest"]
    if manifest_text is None:
        manifest_text = manifest(features="extra = []\n" if "feature-a" in decors else "never_enabled = []\n")
    extra = dict(spec["extra"])
    if "feature-a" in decors:
        manifest_text = manifest(features="default = [\"shadow\"]\nshadow = []\nextra = []\n")
        extra.setdefault("crates/consumer/src/extra.rs", "pub fn extra() {}\n")
    directory = tempfile.TemporaryDirectory(prefix="gateway-dto-wsfuzz-")
    repo = write_repo(
        Path(directory.name),
        spec["consumer"],
        manifest_text,
        extra,
        proc_lib=spec["proc_lib"],
        helper_lib=spec["helper_lib"],
        proc_dependencies=False,
    )
    return directory, repo


def case_expected(spec: dict, witness: bool, decors: set[str]) -> bool:
    if POLICY in decors:
        return True
    return witness


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=16)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--shrink", action="store_true")
    parser.add_argument("--promote-dir", type=Path)
    parser.add_argument("--seed-list", help="comma-separated explicit seed indexes")
    args = parser.parse_args()

    xtask = build_xtask()
    env = dict(os.environ)
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_DIR"):
        env.pop(key, None)
    seeds = [int(part) for part in args.seed_list.split(",")] if args.seed_list else list(range(args.start, args.start + args.seeds))
    failures = 0
    with tempfile.TemporaryDirectory(prefix="gateway-dto-wsfuzz-target-") as target_root:
        target_root_path = Path(target_root)
        for seed in seeds:
            rng = random.Random(seed)
            spec = dict(SCENARIOS[rng.randrange(len(SCENARIOS))])
            decors = set(spec["decors"])
            if "target" in decors and not is_unix_host(env):
                decors.discard("target")
                decors.discard(POLICY)
            witness, failed, output = run_case(
                xtask,
                lambda: build_repo(target_root_path, spec, decors),
                target_root_path / f"target-{seed}",
                env,
            )
            expected = case_expected(spec, witness, decors)
            if failed != expected:
                failures += 1
                minimal_decors = set(decors)
                if args.shrink:
                    for decor in sorted(list(decors)):
                        if decor in ("target", POLICY):
                            continue
                        trial = minimal_decors - {decor}
                        try:
                            witness2, failed2, _ = run_case(
                                xtask,
                                lambda: build_repo(target_root_path, spec, trial),
                                target_root_path / f"shrink-{seed}-{decor}",
                                env,
                            )
                        except Exception:
                            continue
                        if failed2 != case_expected(spec, witness2, trial):
                            minimal_decors = trial
                print(
                    f"FAIL seed={seed} scenario={spec['name']} witness={witness} guard_rc={'1' if failed else '0'} "
                    f"expected={'1' if expected else '0'} decors={sorted(minimal_decors)}"
                )
                if output:
                    print("  output:", output.splitlines()[0][:400])
                if args.promote_dir:
                    args.promote_dir.mkdir(parents=True, exist_ok=True)
                    _, repo = build_repo(target_root_path, spec, minimal_decors)
                    try:
                        dest = args.promote_dir / f"wsfuzz-{seed}"
                        if dest.exists():
                            shutil.rmtree(dest)
                        shutil.copytree(repo, dest, symlinks=True)
                        (dest / "scenario.json").write_text(
                            json.dumps(
                                {
                                    "seed": seed,
                                    "scenario": spec["name"],
                                    "decors": sorted(minimal_decors),
                                    "witness": witness,
                                    "expected_failure": expected,
                                },
                                indent=2,
                            )
                            + "\n"
                        )
                    finally:
                        # repo lives under target_root; clean on next run
                        pass
            else:
                print(f"ok seed={seed} scenario={spec['name']} expected={'1' if expected else '0'}")
    print(f"workspace fuzz complete: {len(seeds) - failures}/{len(seeds)} pass")
    return 1 if failures else 0


def is_unix_host(env: dict[str, str]) -> bool:
    result = subprocess.run(["rustc", "--print", "cfg"], env=env, capture_output=True, text=True, timeout=60)
    return result.returncode == 0 and any(line.strip() == "unix" for line in result.stdout.splitlines())


if __name__ == "__main__":
    sys.exit(main())
