#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Randomized differential fuzz harness for the DTO package-boundary guard.

Generates deterministic seeded fixtures with feature/debug/test cfg combinations, macro_export
include shadows, cfg-gated module paths and include! escapes, computes the expected verdict by
running real rustc dep-info across every feature subset x cfg(test) x debug-assertions world, and
asserts `check-dto-packaged-paths` agrees. Also exercises real rustc dep-info parsing with weird
filenames. Run manually or periodically: `python3 scripts/test_dto_guard_fuzz.py [--seeds N]`.
"""

import argparse
import random
import subprocess
from pathlib import Path

from dto_guard_fixture_lib import build_env, build_xtask, with_repo, run_xtask, manifest

xtask = build_xtask()
RUSTC_TIMEOUT = 120


def closure_features(selected, default_features, declared):
    enabled = set(selected)
    changed = True
    while changed:
        changed = False
        if "default" in enabled:
            for feature in default_features:
                if feature not in enabled:
                    enabled.add(feature)
                    changed = True
    return sorted(feature for feature in enabled if feature in declared or feature == "default")


def build_predicate(rng, depth, features):
    atoms = [f'feature = "{name}"' for name in features] + ["debug_assertions", "test"]
    if depth <= 0 or rng.random() < 0.35:
        return rng.choice(atoms)
    kind = rng.choice(["not", "any", "all"])
    if kind == "not":
        return f"not({build_predicate(rng, depth - 1, features)})"
    children = [build_predicate(rng, depth - 1, features) for _ in range(rng.randint(2, 3))]
    return f"{kind}({', '.join(children)})"


def rustc_world_escapes(repo, declared_features, default_features):
    consumer = repo / "crates/consumer"
    source = consumer / "src/lib.rs"
    out_root = repo / "worlds"
    out_root.mkdir(exist_ok=True)
    features = list(declared_features) + ["default"]
    world_index = 0
    for mask in range(1 << len(features)):
        selected = [features[i] for i in range(len(features)) if mask & (1 << i)]
        enabled = closure_features(selected, default_features, declared_features)
        for test_cfg in (False, True):
            for debug_assertions in (True, False):
                out_dir = out_root / f"w{world_index}"
                world_index += 1
                out_dir.mkdir(exist_ok=True)
                command = [
                    "rustc",
                    "--edition",
                    "2021",
                    "--crate-type",
                    "lib",
                    "--crate-name",
                    "fuzz_probe",
                    "--emit=dep-info",
                    f"-Cdebug-assertions={'on' if debug_assertions else 'off'}",
                    "--out-dir",
                    str(out_dir),
                ]
                if test_cfg:
                    command.extend(["--cfg", "test"])
                for feature in enabled:
                    command.extend(["--cfg", f'feature="{feature}"'])
                command.append(str(source.relative_to(repo)))
                result = subprocess.run(
                    command,
                    cwd=repo,
                    env=build_env,
                    capture_output=True,
                    text=True,
                    timeout=RUSTC_TIMEOUT,
                )
                dep_file = out_dir / "fuzz_probe.d"
                if not dep_file.is_file():
                    raise AssertionError(
                        f"rustc did not emit dep-info for feature mask {mask} test={test_cfg} "
                        f"debug={debug_assertions}: {result.stderr[-500:]}"
                    )
                if "outside.rs" in dep_file.read_text(errors="replace"):
                    return True, (mask, test_cfg, debug_assertions, result.stderr[-300:])
    return False, None


def fuzz_seed(seed, cases):
    rng = random.Random(seed)
    feature_count = rng.randint(0, 3)
    declared = [f"f{index}" for index in range(feature_count)]
    default_features = [name for name in declared if rng.random() < 0.4]
    default_line = f"default = [{', '.join(repr(name).replace(chr(39), chr(34)) for name in default_features)}]\n"
    feature_lines = "".join(f"{name} = []\n" for name in declared)
    features_text = default_line + feature_lines
    manifest_text = manifest(features=features_text)
    predicate = build_predicate(rng, 2, declared) if declared else build_predicate(rng, 2, [])
    true_predicate = rng.choice(["any(debug_assertions, not(debug_assertions))", "all()", "not(any())"])
    shadow_predicate = true_predicate if rng.random() < 0.25 else predicate
    path_predicate = build_predicate(rng, 1, declared) if declared else "any()"
    lines = [
        f"#[cfg({shadow_predicate})]",
        "#[macro_export]",
        "macro_rules! include { ($($t:tt)*) => {}; }",
        'include!("../../../outside.rs");',
    ]
    if rng.random() < 0.6:
        lines.extend([f"#[cfg({path_predicate})]", '#[path = "../../../outside.rs"]', "mod pwn;"])
    source = "\n".join(lines) + "\npub fn lib() {}\n"
    directory, repo = with_repo(source, manifest_text=manifest_text, extra={}, prefix=f"gateway-dto-fuzz-{seed}-")
    try:
        expected_failure, witness = rustc_world_escapes(repo, declared, default_features)
        result = run_xtask(xtask, "check-dto-packaged-paths", repo, timeout=180)
        output = result.stdout + result.stderr
        actual_failure = result.returncode != 0
        if actual_failure != expected_failure:
            raise AssertionError(
                f"seed {seed} mismatch: expected_failure={expected_failure} actual={actual_failure}\n"
                f"features:\n{features_text}\nshadow cfg: {shadow_predicate}\npath cfg: {path_predicate}\n"
                f"source:\n{source}\nwitness: {witness}\noutput:\n{output}"
            )
        cases.append((seed, expected_failure))
    finally:
        directory.cleanup()


def weird_filename_cases():
    names = [
        "weird space.txt",
        "weird\\slash.txt",
        "weird#hash.txt",
        "weird\nline.txt",
        "weird\n\ndouble.txt",
        "weird trailing\\",
        "weird: colon.txt",
    ]
    for index, name in enumerate(names):
        source = f'pub const DATA: &str = include_str!(r#"../../../{name}"#);\npub fn lib() {{}}\n'
        directory, repo = with_repo(source, manifest_text=manifest(), extra={}, prefix=f"gateway-dto-fuzz-name-{index}-")
        try:
            (repo / name).write_text("data\n")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            result = run_xtask(xtask, "check-dto-packaged-paths", repo, timeout=180)
            assert result.returncode == 0, f"weird filename {name!r} failed:\n{result.stdout}{result.stderr}"
        finally:
            directory.cleanup()


def extra_semantic_cases():
    cases = [
        (
            "dependency std include reexport",
            'fixture_helper::include!("../../../outside.rs");\npub fn lib() {}\n',
            manifest(deps='fixture-helper = { path = "../helper" }\n'),
            None,
            "pub use std::include as include;\n",
            True,
        ),
        (
            "custom build cfg disables shadow",
            '#[cfg(not(bs_cfg))]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n'
            'include!("../../../outside.rs");\npub fn lib() {}\n',
            manifest(),
            "fn main() { println!(\"cargo:rustc-cfg=bs_cfg\"); }\n",
            None,
            True,
        ),
        (
            "host true target cfg shadow",
            '#[cfg(unix)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n'
            'include!("../../../outside.rs");\npub fn lib() {}\n',
            manifest(),
            None,
            None,
            True,
        ),
        (
            "dependency windows cfg export",
            '#[macro_use]\nextern crate fixture_helper;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
            manifest(deps='fixture-helper = { path = "../helper" }\n'),
            None,
            '#[cfg(windows)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\npub fn helper() {}\n',
            True,
        ),
        (
            "build script cfg test branch is dead",
            "pub fn lib() {}\n",
            manifest(),
            '#[cfg(test)]\ninclude!("../../outside.rs");\nfn main() {}\n',
            None,
            False,
        ),
        (
            "build script custom cfg activates shadow",
            '#[cfg(mycfg)]\nmacro_rules! include { ($($t:tt)*) => {}; }\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
            manifest(),
            "fn main() { println!(\"cargo:rustc-cfg=mycfg\"); }\n",
            None,
            False,
        ),
    ]
    for name, lib, manifest_text, build_rs, helper_lib, expected_failure in cases:
        extra = {}
        if build_rs is not None:
            extra["crates/consumer/build.rs"] = build_rs
        directory, repo = with_repo(lib, manifest_text=manifest_text, extra=extra, helper_lib=helper_lib, prefix="gateway-dto-fuzz-extra-")
        try:
            result = run_xtask(xtask, "check-dto-packaged-paths", repo, timeout=180)
            actual_failure = result.returncode != 0
            assert actual_failure == expected_failure, (
                f"{name}: expected_failure={expected_failure} actual={actual_failure}\n{result.stdout}{result.stderr}"
            )
        finally:
            directory.cleanup()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=8)
    parser.add_argument("--start", type=int, default=1)
    args = parser.parse_args()
    cases = []
    for seed in range(args.start, args.start + args.seeds):
        fuzz_seed(seed, cases)
    weird_filename_cases()
    extra_semantic_cases()
    failures = sum(1 for _, failure in cases if failure)
    print(f"OK: DTO guard differential fuzz passed ({len(cases)} seeds, {failures} escape cases, weird filenames, extra semantics)")


if __name__ == "__main__":
    main()
