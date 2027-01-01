#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Randomized differential fuzz harness for the DTO package-boundary guard.

Generates deterministic seeded fixtures with feature, debug-assertions, test, and target-cfg
predicates across inline and out-of-line module include shadows and cfg-gated path attributes.
The expected verdict is computed by running real rustc dep-info across every relevant feature
subset x cfg(test) x debug-assertions world and across target triples whose cfg sets come from
`rustc --print cfg --target`. Escape seeds require exact guard exit code 1 and benign seeds exact
exit code 0. The semantic cases add round-20 regression shapes (target-cfg module declarations,
build-script literal/dead/dynamic cfgs, target-restricted config rustflags, dependency reexport
chains, nested dependency macros, `$crate` aliases, dependency features, target kinds, and
`--cfg test`) with expectations taken from real Cargo/rustc witnesses. Real rustc dep-info parsing
is also exercised with weird filenames. Run manually or periodically:
`python3 scripts/test_dto_guard_fuzz.py [--seeds N]`.
"""

import argparse
import random
import re
import subprocess
from pathlib import Path

from dto_guard_fixture_lib import build_env, build_xtask, manifest, run_xtask, with_repo

xtask = build_xtask()
RUSTC_TIMEOUT = 120
REPO_ROOT = Path(__file__).resolve().parent.parent
HELPER_DEP = 'fixture-helper = { path = "../helper" }\n'
SHADOW_MACRO = "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"

TARGET_ATOMS = (
    ("target_bool", "unix"),
    ("target_bool", "windows"),
    ("target_kv", "target_os", "macos"),
    ("target_kv", "target_os", "windows"),
    ("target_kv", "target_os", "linux"),
    ("target_kv", "target_arch", "aarch64"),
    ("target_kv", "target_arch", "x86_64"),
    ("target_kv", "target_pointer_width", "64"),
    ("target_kv", "target_pointer_width", "32"),
)

_TARGET_CFG_CACHE = {}


def clean_fixture_env():
    env = {
        key: value
        for key, value in build_env.items()
        if key not in ("CARGO_TARGET_DIR", "DTO_FUZZ_CFG")
    }
    for key in (
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    ):
        env.pop(key, None)
    return env


def host_triple():
    result = subprocess.run(
        ["rustc", "-vV"], cwd=REPO_ROOT, env=clean_fixture_env(), capture_output=True, text=True, timeout=60
    )
    if result.returncode != 0:
        raise AssertionError(f"rustc -vV failed: {result.stderr}")
    for line in result.stdout.splitlines():
        if line.startswith("host: "):
            return line.split(": ", 1)[1].strip()
    raise AssertionError("rustc -vV did not report a host triple")


def target_cfg_set(target):
    key = target or "host"
    if key in _TARGET_CFG_CACHE:
        return _TARGET_CFG_CACHE[key]
    command = ["rustc", "--print", "cfg"]
    if target is not None:
        command.extend(["--target", target])
    result = subprocess.run(
        command, cwd=REPO_ROOT, env=clean_fixture_env(), capture_output=True, text=True, timeout=60
    )
    if result.returncode != 0:
        raise AssertionError(f"rustc --print cfg --target {target} failed: {result.stderr}")
    cfg = {line.strip() for line in result.stdout.splitlines() if line.strip()}
    _TARGET_CFG_CACHE[key] = cfg
    return cfg


def candidate_target_cfg_sets():
    host = host_triple()
    triples = [None]
    for triple in (
        "x86_64-pc-windows-msvc",
        "x86_64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "wasm32-unknown-unknown",
    ):
        if triple != host:
            triples.append(triple)
    unique = []
    seen = set()
    for triple in triples:
        cfg = target_cfg_set(triple)
        key = frozenset(cfg)
        if key not in seen:
            seen.add(key)
            unique.append(cfg)
    return unique


def atom_target_present(node, cfg_set):
    if node[0] == "target_bool":
        return node[1] in cfg_set
    if node[0] == "target_kv":
        return f'{node[1]}="{node[2]}"' in cfg_set
    return False


def has_target_atom(node):
    kind = node[0]
    if kind in ("target_bool", "target_kv"):
        return True
    if kind == "not":
        return has_target_atom(node[1])
    if kind in ("any", "all"):
        return any(has_target_atom(child) for child in node[1])
    return False


def predicate_atoms(node, atoms):
    kind = node[0]
    if kind == "not":
        predicate_atoms(node[1], atoms)
    elif kind in ("any", "all"):
        for child in node[1]:
            predicate_atoms(child, atoms)
    else:
        atoms.add(node)


def render_cfg(node, target_cfgs):
    kind = node[0]
    if kind == "target_bool":
        if target_cfgs is None:
            return node[1]
        return "true" if atom_target_present(node, target_cfgs) else "false"
    if kind == "target_kv":
        if target_cfgs is None:
            return f'{node[1]} = "{node[2]}"'
        return "true" if atom_target_present(node, target_cfgs) else "false"
    if kind == "feature":
        return f'feature = "{node[1]}"'
    if kind == "bool":
        return node[1]
    if kind == "kv":
        return f'{node[1]} = "{node[2]}"'
    if kind == "not":
        return f"not({render_cfg(node[1], target_cfgs)})"
    return f"{kind}({', '.join(render_cfg(child, target_cfgs) for child in node[1])})"


def eval_cfg(node, target_cfgs, features, debug_assertions, test_cfg):
    kind = node[0]
    if kind == "target_bool":
        return atom_target_present(node, target_cfgs)
    if kind == "target_kv":
        return atom_target_present(node, target_cfgs)
    if kind == "feature":
        return node[1] in features
    if kind == "bool":
        if node[1] == "debug_assertions":
            return debug_assertions
        if node[1] == "test":
            return test_cfg
        raise AssertionError(f"unknown bool atom {node[1]}")
    if kind == "kv":
        raise AssertionError("kv predicate is only used for target cfgs")
    if kind == "not":
        return not eval_cfg(node[1], target_cfgs, features, debug_assertions, test_cfg)
    if kind == "any":
        return any(eval_cfg(child, target_cfgs, features, debug_assertions, test_cfg) for child in node[1])
    if kind == "all":
        return all(eval_cfg(child, target_cfgs, features, debug_assertions, test_cfg) for child in node[1])
    raise AssertionError(f"unknown predicate node {node}")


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


def build_predicate(rng, depth, features, allow_targets=True):
    atoms = [("feature", name) for name in features] + [("bool", "debug_assertions"), ("bool", "test")]
    if allow_targets:
        atoms.extend(TARGET_ATOMS)
    if depth <= 0 or rng.random() < 0.35:
        return rng.choice(atoms)
    kind = rng.choice(["not", "any", "all"])
    if kind == "not":
        return ("not", build_predicate(rng, depth - 1, features, allow_targets))
    children = [build_predicate(rng, depth - 1, features, allow_targets) for _ in range(rng.randint(2, 3))]
    return (kind, children)


def predicate_constant_on_worlds(node, declared_features, default_features, target_cfg_sets):
    values = set()
    for target_cfgs in target_cfg_sets:
        for mask in range(1 << (len(declared_features) + 1)):
            names = declared_features + ["default"]
            selected = [names[index] for index in range(len(names)) if mask & (1 << index)]
            enabled = set(closure_features(selected, default_features, declared_features))
            for test_cfg in (False, True):
                for debug_assertions in (True, False):
                    values.add(eval_cfg(node, target_cfgs, enabled, debug_assertions, test_cfg))
                    if len(values) > 1:
                        return False, None
    return True, next(iter(values))


def render_fuzz_source(shadow_pred, path_pred, target_cfgs, module_shadow, with_path):
    if module_shadow:
        lines = [
            f"#[cfg({render_cfg(shadow_pred, target_cfgs)})]",
            "mod common;",
            'include!("../../../outside.rs");',
        ]
    else:
        lines = [
            f"#[cfg({render_cfg(shadow_pred, target_cfgs)})]",
            "#[macro_export]",
            "macro_rules! include { ($($t:tt)*) => {}; }",
            'include!("../../../outside.rs");',
        ]
    if with_path:
        lines.extend(
            [
                f"#[cfg({render_cfg(path_pred, target_cfgs)})]",
                '#[path = "../../../outside.rs"]',
                "mod pwn;",
            ]
        )
    return "\n".join(lines) + "\npub fn lib() {}\n"


def rustc_world_escapes(repo, declared_features, default_features, shadow_pred, path_pred, module_shadow, with_path):
    consumer_src = repo / "crates/consumer/src"
    world_path = consumer_src / "__fuzz_world.rs"
    out_root = repo / "worlds"
    out_root.mkdir(exist_ok=True)
    used = set()
    predicate_atoms(shadow_pred, used)
    predicate_atoms(path_pred, used)
    used_features = sorted(atom[1] for atom in used if atom[0] == "feature")
    uses_test = ("bool", "test") in used
    uses_debug = ("bool", "debug_assertions") in used
    uses_target = any(atom[0].startswith("target_") for atom in used)
    target_sets = candidate_target_cfg_sets() if uses_target else [target_cfg_set(None)]

    if used_features:
        feature_worlds = []
        seen_signatures = set()
        names = declared_features + ["default"]
        for mask in range(1 << len(names)):
            selected = [names[index] for index in range(len(names)) if mask & (1 << index)]
            enabled = closure_features(selected, default_features, declared_features)
            signature = tuple(feature for feature in enabled if feature in used_features)
            if signature in seen_signatures:
                continue
            seen_signatures.add(signature)
            feature_worlds.append((signature, enabled))
        feature_worlds = [(list(signature), enabled) for signature, enabled in feature_worlds]
    else:
        feature_worlds = [([], [])]
    test_worlds = (False, True) if uses_test else (False,)
    debug_worlds = (True, False) if uses_debug else (True,)

    world_index = 0
    try:
        for target_cfgs in target_sets:
            for _, enabled in feature_worlds:
                for test_cfg in test_worlds:
                    for debug_assertions in debug_worlds:
                        source = render_fuzz_source(
                            shadow_pred, path_pred, target_cfgs, module_shadow, with_path
                        )
                        world_path.write_text(source)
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
                        command.append(str(world_path.relative_to(repo)))
                        result = subprocess.run(
                            command,
                            cwd=repo,
                            env=clean_fixture_env(),
                            capture_output=True,
                            text=True,
                            timeout=RUSTC_TIMEOUT,
                        )
                        dep_file = out_dir / "fuzz_probe.d"
                        if not dep_file.is_file():
                            raise AssertionError(
                                "rustc did not emit dep-info for world "
                                f"{world_index - 1}: {result.stderr[-500:]}"
                            )
                        if result.returncode != 0:
                            raise AssertionError(
                                f"rustc witness failed for world {world_index - 1}: {result.stderr[-500:]}"
                            )
                        if "outside.rs" in dep_file.read_text(errors="replace"):
                            return True, (
                                target_cfgs is not None,
                                enabled,
                                test_cfg,
                                debug_assertions,
                                result.stderr[-300:],
                            )
        return False, None
    finally:
        if world_path.exists():
            world_path.unlink()


def fuzz_seed(seed, cases):
    rng = random.Random(seed)
    feature_count = rng.randint(0, 3)
    declared = [f"f{index}" for index in range(feature_count)]
    default_features = [name for name in declared if rng.random() < 0.4]
    default_line = f"default = [{', '.join(repr(name).replace(chr(39), chr(34)) for name in default_features)}]\n"
    feature_lines = "".join(f"{name} = []\n" for name in declared)
    features_text = default_line + feature_lines
    manifest_text = manifest(features=features_text)
    shadow_pred = build_predicate(rng, 2, declared)
    true_predicate = rng.choice([("all", []), ("not", ("any", [])), ("any", [("bool", "debug_assertions"), ("not", ("bool", "debug_assertions"))])])
    if rng.random() < 0.25:
        shadow_pred = true_predicate
    path_pred = build_predicate(rng, 1, declared) if rng.random() < 0.6 else ("any", [])
    module_shadow = rng.random() < 0.35
    debug_tautology = ("any", [("bool", "debug_assertions"), ("not", ("bool", "debug_assertions"))])
    if module_shadow and shadow_pred == debug_tautology:
        shadow_pred = ("all", [])
    with_path = rng.random() < 0.6
    target_sets = candidate_target_cfg_sets()
    for predicate_name in ("shadow", "path"):
        predicate = shadow_pred if predicate_name == "shadow" else path_pred
        if has_target_atom(predicate):
            constant, _ = predicate_constant_on_worlds(predicate, declared, default_features, target_sets)
            if constant:
                replacement = rng.choice(
                    [("any", [])]
                    if predicate_name == "path"
                    else [true_predicate]
                )
                if predicate_name == "shadow":
                    shadow_pred = replacement
                else:
                    path_pred = replacement
    extra = {}
    if module_shadow:
        extra["crates/consumer/src/common.rs"] = SHADOW_MACRO
    source = render_fuzz_source(shadow_pred, path_pred, None, module_shadow, with_path)
    directory, repo = with_repo(
        source,
        manifest_text=manifest_text,
        extra=extra,
        prefix=f"gateway-dto-fuzz-{seed}-",
    )
    try:
        expected_failure, witness = rustc_world_escapes(
            repo, declared, default_features, shadow_pred, path_pred, module_shadow, with_path
        )
        result = run_xtask(xtask, "check-dto-packaged-paths", repo, timeout=180)
        output = result.stdout + result.stderr
        rendered_shadow = render_cfg(shadow_pred, None)
        rendered_path = render_cfg(path_pred, None)
        if expected_failure:
            if result.returncode != 1:
                raise AssertionError(
                    f"seed {seed} mismatch: expected exact escape rc=1, got rc={result.returncode}\n"
                    f"features:\n{features_text}\nshadow cfg: {rendered_shadow}\npath cfg: {rendered_path}\n"
                    f"module_shadow: {module_shadow} with_path: {with_path}\n"
                    f"witness: {witness}\noutput:\n{output}"
                )
        elif result.returncode != 0:
            raise AssertionError(
                f"seed {seed} mismatch: expected exact benign rc=0, got rc={result.returncode}\n"
                f"features:\n{features_text}\nshadow cfg: {rendered_shadow}\npath cfg: {rendered_path}\n"
                f"module_shadow: {module_shadow} with_path: {with_path}\n"
                f"witness: {witness}\noutput:\n{output}"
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
            assert result.returncode == 0, (
                f"weird filename {name!r} expected exact rc=0, got rc={result.returncode}:\n"
                f"{result.stdout}{result.stderr}"
            )
        finally:
            directory.cleanup()


def cargo_dep_witness(repo, cargo_args):
    result = subprocess.run(
        ["cargo", *cargo_args, "--offline", "--quiet"],
        cwd=repo,
        env=clean_fixture_env(),
        capture_output=True,
        text=True,
        timeout=240,
    )
    if result.returncode != 0:
        raise AssertionError(f"cargo witness failed: {result.stdout}{result.stderr}")
    texts = []
    for path in (repo / "target").rglob("*.d"):
        try:
            texts.append(path.read_text(errors="replace"))
        except OSError:
            pass
    return "\n".join(texts)


def cargo_all_escape(repo, _case):
    return "outside.rs" in cargo_dep_witness(repo, ["check", "--workspace", "--all-targets"])


def cargo_consumer_escape(repo, _case):
    return "outside.rs" in cargo_dep_witness(repo, ["check", "-p", "fixture-consumer"])


def render_target_cfg_source(text, cfg_set):
    def bool_atom(match):
        word = match.group(1)
        return "true" if word in cfg_set else "false"

    text = re.sub(r'\btarget_os\s*=\s*"([^"]+)"', lambda m: "true" if f'target_os="{m.group(1)}"' in cfg_set else "false", text)
    text = re.sub(r'\btarget_arch\s*=\s*"([^"]+)"', lambda m: "true" if f'target_arch="{m.group(1)}"' in cfg_set else "false", text)
    text = re.sub(
        r'\btarget_pointer_width\s*=\s*"([^"]+)"',
        lambda m: "true" if f'target_pointer_width="{m.group(1)}"' in cfg_set else "false",
        text,
    )
    return re.sub(r"\b(unix|windows)\b", bool_atom, text)


def target_world_escape(repo, case):
    source_rel = Path("crates/consumer/src/lib.rs")
    source_text = (repo / source_rel).read_text()
    world_rel = source_rel.with_name("__fuzz_target_world.rs")
    world_path = repo / world_rel
    out_root = repo / "target-worlds"
    out_root.mkdir(exist_ok=True)
    try:
        for index, cfg_set in enumerate(candidate_target_cfg_sets()):
            world_path.write_text(render_target_cfg_source(source_text, cfg_set))
            out_dir = out_root / str(index)
            out_dir.mkdir(exist_ok=True)
            result = subprocess.run(
                [
                    "rustc",
                    "--edition",
                    "2021",
                    "--crate-type",
                    "lib",
                    "--crate-name",
                    "fuzz_probe",
                    "--emit=dep-info",
                    "--out-dir",
                    str(out_dir),
                    str(world_rel),
                ],
                cwd=repo,
                env=clean_fixture_env(),
                capture_output=True,
                text=True,
                timeout=RUSTC_TIMEOUT,
            )
            dep_file = out_dir / "fuzz_probe.d"
            if not dep_file.is_file():
                raise AssertionError(
                    f"rustc did not emit target-world dep-info for {case['name']}: {result.stderr[-500:]}"
                )
            if "outside.rs" in dep_file.read_text(errors="replace"):
                return True
        return False
    finally:
        if world_path.exists():
            world_path.unlink()


def extra_semantic_cases():
    cases = [
        {
            "name": "target cfg module declaration shadow",
            "lib": '#[cfg(unix)]\nmod common;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
            "extra": {"crates/consumer/src/common.rs": SHADOW_MACRO},
            "witness": target_world_escape,
        },
        {
            "name": "target cfg module declaration unconditional control",
            "lib": 'mod common;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
            "extra": {"crates/consumer/src/common.rs": SHADOW_MACRO},
            "witness": target_world_escape,
        },
        {
            "name": "build script dead literal cfg",
            "lib": '#[cfg(shadow)]\nmacro_rules! include { ($($t:tt)*) => {}; }\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
            "extra": {"crates/consumer/build.rs": 'fn main() { let _note = "cargo:rustc-cfg=shadow"; }\n'},
            "witness": cargo_all_escape,
        },
        {
            "name": "build script live literal cfg control",
            "lib": '#[cfg(shadow)]\n' + SHADOW_MACRO + 'include!("../../../outside.rs");\npub fn lib() {}\n',
            "extra": {"crates/consumer/build.rs": 'fn main() { println!("cargo:rustc-cfg=shadow"); }\n'},
            "witness": cargo_all_escape,
        },
        {
            "name": "build script dynamic cfg fails closed",
            "lib": '#[cfg(not(bs_dyn))]\n' + SHADOW_MACRO + 'include!("../../../outside.rs");\npub fn lib() {}\n',
            "extra": {
                "crates/consumer/build.rs": (
                    'fn main() { let name = std::env::var("DTO_FUZZ_CFG")'
                    '.unwrap_or_else(|_| "bs_dyn".into()); println!("cargo:rustc-cfg={}", name); }\n'
                ),
            },
            "witness": cargo_all_escape,
        },
        {
            "name": "target-restricted config rustflags ignored",
            "lib": '#[cfg(shadow)]\nmacro_rules! include { ($($t:tt)*) => {}; }\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
            "extra": {".cargo/config.toml": "[target.'cfg(windows)']\nrustflags = [\"--cfg\", \"shadow\"]\n"},
            "witness": cargo_all_escape,
        },
        {
            "name": "build config rustflags control",
            "lib": '#[cfg(shadow)]\nmacro_rules! include { ($($t:tt)*) => {}; }\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
            "extra": {".cargo/config.toml": '[build]\nrustflags = ["--cfg", "shadow"]\n'},
            "witness": cargo_all_escape,
        },
        {
            "name": "dependency out-of-line reexport chain",
            "lib": 'fixture_helper::inc!("../../../outside.rs");\npub fn lib() {}\n',
            "manifest_text": manifest(deps=HELPER_DEP),
            "helper_lib": "mod sub;\npub use sub::inc;\n",
            "helper_deps": "",
            "extra": {"crates/helper/src/sub.rs": "pub use std::include as inc;\n"},
            "witness": cargo_all_escape,
        },
        {
            "name": "dependency nested macro reexport",
            "lib": 'include!(fixture_helper::m::dto_path!());\npub fn lib() {}\n',
            "manifest_text": manifest(deps=HELPER_DEP),
            "helper_lib": (
                '#[macro_export]\nmacro_rules! dto_path { () => { "../../../outside.rs" }; }\n'
                "pub mod m { pub use crate::dto_path; }\npub fn helper() {}\n"
            ),
            "helper_deps": "",
            "witness": cargo_all_escape,
        },
        {
            "name": "dependency crate alias include in macro body",
            "lib": "fixture_helper::m!();\npub fn lib() {}\n",
            "manifest_text": manifest(deps=HELPER_DEP),
            "helper_lib": (
                "pub use std::include as i;\n"
                '#[macro_export]\nmacro_rules! m { () => { mod inner { $crate::i!("../../../outside.rs"); } } }\n'
                "pub fn helper() {}\n"
            ),
            "helper_deps": "",
            "witness": cargo_all_escape,
        },
        {
            "name": "dependency default-features false shadow",
            "lib": '#[macro_use]\nextern crate fixture_helper;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
            "manifest_text": manifest(deps='fixture-helper = { path = "../helper", default-features = false }\n'),
            "extra": {
                "crates/helper/Cargo.toml": (
                    '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n'
                    '[features]\ndefault = ["shadow"]\nshadow = []\n'
                ),
            },
            "helper_lib": '#[cfg(feature = "shadow")]\n' + SHADOW_MACRO + "pub fn helper() {}\n",
            "helper_deps": "",
            "witness": cargo_consumer_escape,
        },
        {
            "name": "dependency default feature control",
            "lib": '#[macro_use]\nextern crate fixture_helper;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
            "manifest_text": manifest(deps=HELPER_DEP),
            "extra": {
                "crates/helper/Cargo.toml": (
                    '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n'
                    '[features]\ndefault = ["shadow"]\nshadow = []\n'
                ),
            },
            "helper_lib": '#[cfg(feature = "shadow")]\n' + SHADOW_MACRO + "pub fn helper() {}\n",
            "helper_deps": "",
            "witness": cargo_consumer_escape,
        },
        {
            "name": "cfg test rustflags tests subpath control",
            "lib": '#[cfg(test)]\n#[path = "../tests/support.rs"]\nmod support;\npub fn lib() {}\n',
            "extra": {
                ".cargo/config.toml": '[build]\nrustflags = ["--cfg", "test"]\n',
                "crates/consumer/tests/support.rs": "pub fn support() {}\n",
            },
            "witness": cargo_all_escape,
        },
        {
            "name": "example target normal polarity",
            "lib": "pub fn lib() {}\n",
            "manifest_text": manifest(
                autotests="false",
                extra_targets='[[example]]\nname = "ex"\npath = "tests/ex.rs"\n',
            ),
            "extra": {
                "crates/consumer/tests/ex.rs": '#[cfg(not(test))]\ninclude!("../../../outside.rs");\nfn main() {}\n',
            },
            "witness": cargo_all_escape,
        },
    ]
    for case in cases:
        directory, repo = with_repo(
            case["lib"],
            manifest_text=case.get("manifest_text", manifest()),
            extra=case.get("extra"),
            helper_lib=case.get("helper_lib"),
            helper_deps=case.get("helper_deps", 'fixture-proc = { path = "../proc" }\n'),
            prefix="gateway-dto-fuzz-extra-",
        )
        try:
            expected_failure = case["witness"](repo, case)
            result = run_xtask(xtask, "check-dto-packaged-paths", repo, timeout=180)
            output = result.stdout + result.stderr
            if expected_failure:
                assert result.returncode == 1, (
                    f"{case['name']}: expected exact escape rc=1, got rc={result.returncode}\n{output}"
                )
            else:
                assert result.returncode == 0, (
                    f"{case['name']}: expected exact benign rc=0, got rc={result.returncode}\n{output}"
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
    print(
        f"OK: DTO guard differential fuzz passed "
        f"({len(cases)} seeds, {failures} escape cases, weird filenames, extra semantics)"
    )


if __name__ == "__main__":
    main()
