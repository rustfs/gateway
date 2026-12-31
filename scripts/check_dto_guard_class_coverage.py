#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Deterministic class-ledger check for the DTO package-boundary guard.

Verifies that every guard source module is owned by a review class, every class has both a
positive escape fixture and a benign control marker in the test corpus, guard files stay under
800 lines, and the round-16/17 and compiler-oracle differential fixtures are wired into the suite.
The compiler oracle is also documented as a dedicated non-gating full-matrix gate.
"""

from pathlib import Path
import re
import tokenize
import io

root = Path(__file__).resolve().parent.parent
guard_dir = root / "xtask/src/dto_path_guard"
max_lines = 800

classes = {
    "paths-modules": {
        "modules": ["path_targets", "paths", "include_syntax", "include_eval", "alias_paths", "static_targets", "probe_targets", "package_scan", "packaging"],
        "positive": "escapes the repository root",
        "negative": "benign",
    },
    "cfg-features": {
        "modules": ["cfg", "cfg_conflicts", "cfg_polarity", "cfg_risk", "cfg_scan", "profile_cfgs", "module_scope", "macro_exports"],
        "positive": "optional feature cfg_attr path shadow alternative",
        "negative": "cfg_attr path alternatives both shadowed",
    },
    "includes-aliases": {
        "modules": ["build_includes", "include_aliases", "attribute_includes", "module_macros", "macro_expand", "macro_guard", "macro_invocations", "macro_rewrite", "macro_template"],
        "positive": "macro_use extern crate std keeps include",
        "negative": "benign formatted placeholder message",
    },
    "proc-macro-synthesis": {
        "modules": ["proc_macro_risk", "proc_macro_invocation", "proc_macro_deps", "proc_macro_reexport", "proc_macro_scan", "proc_macro_safety", "proc_macro_builders", "proc_macro_strings", "proc_macro_sink", "proc_macro_taint", "proc_macro_allowlist", "proc_macro_text", "proc_macro_tokens", "proc_macro_format"],
        "positive": "split quote attribute interpolation",
        "negative": "benign diagnostic builder",
    },
    "excluded-audit": {
        "modules": ["excluded_audit", "rust_source", "source_scan"],
        "positive": "top level path in non mod rs uses parent dir",
        "negative": "required feature shadow excluded test passes",
    },
    "compiler-oracle": {
        "modules": ["probe", "build_depinfo", "depinfo_scan", "depinfo_facts", "cargo_oracle"],
        "positive": "check-dto-cargo-oracle",
        "negative": "benign diagnostic proc macro control",
    },
}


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

    def strip_python_comments(text):
        try:
            tokens = tokenize.generate_tokens(io.StringIO(text).readline)
            return " ".join(token.string for token in tokens if token.type != tokenize.COMMENT)
        except tokenize.TokenError:
            raise SystemExit("test corpus Python file cannot be tokenized")

    def strip_rust_comments(text):
        text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
        return re.sub(r"//[^\n]*", " ", text)

    corpus_parts = []
    for path in (guard_dir / "tests").glob("*.rs"):
        corpus_parts.append(strip_rust_comments(path.read_text()))
    for path in sorted((root / "scripts").glob("test_dto_packaged_guard*.py")):
        corpus_parts.append(strip_python_comments(path.read_text()))
    corpus_parts.append(strip_python_comments((root / "scripts/test_dto_packaged_scan_cost.py").read_text()))
    corpus = "\n".join(corpus_parts)
    for name, entry in classes.items():
        if entry["positive"] not in corpus:
            raise SystemExit(f"class {name} missing positive fixture marker {entry['positive']!r}")
        if entry["negative"] not in corpus:
            raise SystemExit(f"class {name} missing benign control marker {entry['negative']!r}")

    suite_lines = (root / "scripts/test_guard_scripts.sh").read_text().splitlines()
    for script in (
        "test_dto_packaged_guard_round16_cases.py",
        "test_dto_packaged_guard_round17_cases.py",
        "test_dto_packaged_guard_round18_cases.py",
        "test_dto_packaged_guard_differential.py",
        "check_dto_guard_class_coverage.py",
    ):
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
