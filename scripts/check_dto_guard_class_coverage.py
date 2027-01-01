#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Deterministic class-ledger check for the DTO package-boundary guard.

Verifies that every guard source module is owned by a review class, every class has both a
positive escape fixture and a benign control marker bound to an executed fixture file, guard files
stay under 800 lines, and the round-15..19 and compiler-oracle differential fixtures are wired
into the suite. Python markers are matched only against non-docstring string literals (so a
docstring or comment cannot satisfy a class), and Rust markers only against comment-stripped test
sources.
"""

import ast
from pathlib import Path
import io
import re
import tokenize

root = Path(__file__).resolve().parent.parent
guard_dir = root / "xtask/src/dto_path_guard"
max_lines = 800

classes = {
    "paths-modules": {
        "modules": ["path_targets", "paths", "include_syntax", "include_eval", "alias_paths", "static_targets", "probe_targets", "package_scan", "packaging", "token_util"],
        "positive": ("scripts/test_dto_packaged_guard_round16_cases.py", "escaping path attribute fails closed"),
        "negative": ("scripts/test_dto_packaged_guard_round19_cases.py", "benign exact path attribute inside crate"),
    },
    "cfg-features": {
        "modules": ["cfg", "cfg_conflicts", "cfg_polarity", "cfg_risk", "cfg_scan", "feature_solver", "profile_cfgs", "module_scope", "macro_exports", "probe_gates", "probe_shadow", "build_facts"],
        "positive": ("scripts/test_dto_packaged_guard_round16_cases.py", "optional feature cfg_attr path shadow alternative"),
        "negative": ("scripts/test_dto_packaged_guard_round16_cases.py", "cfg_attr path alternatives both shadowed"),
    },
    "includes-aliases": {
        "modules": ["build_includes", "include_aliases", "attribute_includes", "module_macros", "macro_expand", "macro_guard", "macro_invocations", "macro_rewrite", "macro_template"],
        "positive": ("scripts/test_dto_packaged_guard_round15_cases.py", "macro_use extern crate std keeps include"),
        "negative": ("scripts/test_dto_packaged_guard_round15_cases.py", "benign bracketed compile_error message"),
    },
    "proc-macro-synthesis": {
        "modules": ["proc_macro_risk", "proc_macro_invocation", "proc_macro_deps", "proc_macro_reexport", "proc_macro_scan", "proc_macro_safety", "proc_macro_builders", "proc_macro_strings", "proc_macro_sink", "proc_macro_taint", "proc_macro_allowlist", "proc_macro_text", "proc_macro_tokens", "proc_macro_format", "proc_macro_flow", "proc_macro_values", "proc_macro_token_aliases", "proc_macro_audit"],
        "positive": ("scripts/test_dto_packaged_guard_round16_cases.py", "split quote attribute interpolation"),
        "negative": ("scripts/test_dto_packaged_guard_round16_cases.py", "benign diagnostic builder"),
    },
    "excluded-audit": {
        "modules": ["excluded_audit", "rust_source", "source_scan"],
        "positive": ("scripts/test_dto_packaged_guard_round16_cases.py", "top level path in non mod rs uses parent dir"),
        "negative": ("scripts/test_dto_packaged_guard_round15_cases.py", "required feature shadow excluded test passes"),
    },
    "compiler-oracle": {
        "modules": ["probe", "guard_probes", "out_dir_stubs", "build_depinfo", "depinfo_scan", "depinfo_facts", "cargo_oracle", "toml_lite", "rustc_wrapper", "probe_deps", "probe_rewrite", "probe_rewrite_scope", "rustc_flags", "cargo_config", "observed_units"],
        "positive": ("scripts/test_dto_packaged_guard_differential.py", "check-dto-cargo-oracle"),
        "negative": ("scripts/test_dto_packaged_guard_differential.py", "benign diagnostic proc macro control"),
    },
}

REQUIRED_SUITE_SCRIPTS = (
    "test_dto_packaged_guard_round15_cases.py",
    "test_dto_packaged_guard_round16_cases.py",
    "test_dto_packaged_guard_round17_cases.py",
    "test_dto_packaged_guard_round18_cases.py",
    "test_dto_packaged_guard_round19_cases.py",
    "test_dto_packaged_guard_round20_cases.py",
    "test_dto_packaged_guard_differential.py",
    "check_dto_guard_class_coverage.py",
)


def strip_rust_comments(text):
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def python_call_string_literals(text):
    """String literal contents excluding docstrings, bare dead assignments, and if-False blocks."""
    try:
        tree = ast.parse(text)
    except SyntaxError as error:
        raise SystemExit(f"test corpus Python file cannot be parsed: {error}")
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", [])
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                docstrings.add(id(body[0].value))
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    dead = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Constant) and not node.test.value:
            for child in ast.walk(node):
                dead.add(id(child))
    parts = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) in docstrings or id(node) in dead:
                continue
            parent = parents.get(id(node))
            if isinstance(parent, ast.Assign) and parent.value is node:
                continue
            parts.append(node.value)
        elif isinstance(node, ast.JoinedStr):
            for value in node.values:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    if id(value) not in docstrings and id(value) not in dead:
                        parts.append(value.value)
    return "\n".join(parts)


def fixture_source_text(relative):
    path = root / relative
    if not path.is_file():
        raise SystemExit(f"class marker source {relative} does not exist")
    text = path.read_text()
    if relative.endswith(".py"):
        return python_call_string_literals(text)
    if relative.endswith(".rs"):
        return strip_rust_comments(text)
    raise SystemExit(f"class marker source {relative} has an unsupported file type")


def assert_fixture_source_wired(relative):
    if relative.startswith("scripts/"):
        suite_lines = (root / "scripts/test_guard_scripts.sh").read_text().splitlines()
        name = Path(relative).name
        needle = f'python3 "${{SCRIPT_DIR}}/{name}"'
        if not any(needle in line and not line.lstrip().startswith("#") for line in suite_lines):
            raise SystemExit(f"{relative} is not invoked by scripts/test_guard_scripts.sh")
        return
    if relative.startswith("xtask/src/dto_path_guard/tests/"):
        stem = Path(relative).stem
        tests_rs = (guard_dir / "tests.rs").read_text()
        if not re.search(rf"^\s*mod\s+{re.escape(stem)}\s*;", tests_rs, flags=re.M):
            raise SystemExit(f"{relative} is not registered with `mod {stem};` in tests.rs")
        return
    raise SystemExit(f"class marker source {relative} is not wired into a test suite")


def main():
    modules = {path.stem: path for path in guard_dir.glob("*.rs") if path.stem != "tests"}
    owned = {}
    for name, entry in classes.items():
        for module in entry["modules"]:
            if module in owned:
                raise SystemExit(f"module {module} owned by both {owned[module]} and {name}")
            owned[module] = name
    missing_owners = sorted(set(modules) - set(owned))
    if missing_owners:
        raise SystemExit(f"guard modules missing from class ledger: {missing_owners}")
    stale_owners = sorted(set(owned) - set(modules))
    if stale_owners:
        raise SystemExit(f"class ledger names missing guard modules: {stale_owners}")

    for module, path in sorted(modules.items()):
        text = path.read_text()
        lines = len(text.splitlines())
        if lines > max_lines:
            raise SystemExit(f"{path.relative_to(root)} has {lines} lines (limit {max_lines})")
        if not re.search(r"\bfn\s+[A-Za-z_][A-Za-z0-9_]*\s*\(", text):
            raise SystemExit(f"{path.relative_to(root)} is a stub: no function definition")

    tests_rs = (guard_dir / "tests.rs").read_text()
    registered = set(re.findall(r"^\s*mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", tests_rs, flags=re.M))
    test_files = {path.stem: path for path in (guard_dir / "tests").glob("*.rs")}
    for name, path in sorted(test_files.items()):
        lines = len(path.read_text().splitlines())
        if lines > max_lines:
            raise SystemExit(f"{path.relative_to(root)} has {lines} lines (limit {max_lines})")
        if name not in registered:
            raise SystemExit(f"test module {name} is not registered with `mod {name};` in tests.rs")
    for name in sorted(registered):
        if name not in test_files:
            raise SystemExit(f"tests.rs registers missing test module `{name}`")

    for name, entry in classes.items():
        for polarity in ("positive", "negative"):
            relative, marker = entry[polarity]
            assert_fixture_source_wired(relative)
            corpus = fixture_source_text(relative)
            if marker not in corpus:
                raise SystemExit(
                    f"class {name} missing {polarity} fixture marker {marker!r} in non-docstring literals of {relative}"
                )

    suite_lines = (root / "scripts/test_guard_scripts.sh").read_text().splitlines()
    for script in REQUIRED_SUITE_SCRIPTS:
        needle = f'python3 "${{SCRIPT_DIR}}/{script}"'
        if not any(needle in line and not line.lstrip().startswith("#") for line in suite_lines):
            raise SystemExit(f"{script} is not invoked by scripts/test_guard_scripts.sh")
    if "check-dto-cargo-oracle" not in (root / "xtask/src/main.rs").read_text():
        raise SystemExit("check-dto-cargo-oracle is not wired into xtask")
    readme_lines = (root / "scripts/README.md").read_text().splitlines()
    if not any(
        "dedicated full-matrix compiler oracle gate" in line
        and "not part of the default CI" in line
        and not line.lstrip().startswith("#")
        for line in readme_lines
    ):
        raise SystemExit("check-dto-cargo-oracle is not documented as a dedicated non-gating full-matrix gate")
    print("OK: DTO guard class ledger, size limits, and compiler-oracle wiring verified")


if __name__ == "__main__":
    main()
