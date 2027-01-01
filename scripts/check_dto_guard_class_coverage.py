#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Deterministic class-ledger check for the DTO package-boundary guard.

Verifies that every guard source module is owned by a review class and mounted by the parent
module, every class has both a positive escape fixture and a benign control marker in string
literals of code executed when the fixture script runs (dead functions/branches and docstrings do
not count), guard and test sources stay under 800 lines (including the parent module and
`tests.rs`), fixture scripts are invoked as real commands by the guard suite (not comments,
echo/printf strings, heredocs, brace blocks, or statically false branches), test modules are
registered by uncommented `mod` declarations, the fixture helper self-tests run, and the compiler
oracle is wired into xtask and documented in the README registry row.
"""

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

root = Path(os.environ.get("GATEWAY_CHECK_ROOT", Path(__file__).resolve().parent.parent)).resolve()
guard_dir = root / "xtask/src/dto_path_guard"
max_lines = 800
min_module_code_lines = 10

classes = {
    "paths-modules": {
        "modules": ["path_targets", "paths", "include_syntax", "include_eval", "alias_paths", "static_targets", "probe_targets", "package_scan", "packaging", "token_util"],
        "positive": ("scripts/test_dto_packaged_guard_round16_cases.py", "escaping path attribute fails closed"),
        "negative": ("scripts/test_dto_packaged_guard_round19_cases.py", "benign exact path attribute inside crate"),
    },
    "cfg-features": {
        "modules": ["cfg", "cfg_conflicts", "cfg_polarity", "cfg_risk", "cfg_scan", "feature_solver", "profile_cfgs", "module_scope", "macro_exports", "probe_gates", "probe_shadow", "build_facts", "build_script_eval", "build_script_parse", "cargo_env"],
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
        "modules": ["probe", "guard_probes", "out_dir_stubs", "build_depinfo", "depinfo_scan", "depinfo_facts", "depinfo_integrity", "cargo_oracle", "cargo_graph", "expansion_oracle", "toml_lite", "rustc_wrapper", "probe_deps", "probe_rewrite", "probe_rewrite_scope", "rustc_flags", "cargo_config", "observed_units", "dep_reexports", "probe_closure", "probe_coverage", "probe_diag"],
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
    "test_dto_packaged_guard_round21_cases.py",
    "test_dto_guard_nextgen_cases.py",
    "test_dto_packaged_guard_differential.py",
    "test_dto_guard_fixture_selftest.py",
    "check_dto_guard_class_coverage.py",
)


def _blank(chars, start, end):
    for index in range(start, end):
        if chars[index] != "\n":
            chars[index] = " "


def strip_rust(text, blank_strings=False):
    """Strip comments (nested block and line) while respecting Rust strings and raw strings."""
    chars = list(text)
    n = len(text)
    i = 0
    while i < n:
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            _blank(chars, i, end)
            i = end
            continue
        if text.startswith("/*", i):
            depth = 1
            j = i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            _blank(chars, i, j)
            i = j
            continue
        raw_prefix = None
        for prefix in ("br", "cr", "r"):
            if text.startswith(prefix, i):
                k = i + len(prefix)
                hashes = 0
                while k < n and text[k] == "#":
                    hashes += 1
                    k += 1
                if k < n and text[k] == '"':
                    raw_prefix = (k, hashes)
                    break
        if raw_prefix is not None:
            quote, hashes = raw_prefix
            endmark = '"' + "#" * hashes
            end = text.find(endmark, quote + 1)
            end = n if end < 0 else end + len(endmark)
            if blank_strings:
                _blank(chars, i, end)
            i = end
            continue
        if text[i] == '"' or (text[i] in "bc" and i + 1 < n and text[i + 1] == '"'):
            start = i
            j = i + (2 if text[i] != '"' else 1)
            while j < n:
                if text[j] == "\\":
                    j += 2
                elif text[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            if blank_strings:
                _blank(chars, start, j)
            i = j
            continue
        if text[i] == "'":
            j = i + 1
            if j < n and text[j] == "\\":
                j += 2
                if j - 1 < n and text[j - 1] == "u":
                    while j < n and text[j] != "'":
                        j += 1
            elif j + 1 < n and text[j] != "'":
                j += 1
            else:
                i += 1
                continue
            if j < n and text[j] == "'":
                if blank_strings:
                    _blank(chars, i, j + 1)
                i = j + 1
                continue
            i += 1
            continue
        i += 1
    return "".join(chars)


def strip_rust_comments(text):
    return strip_rust(text, blank_strings=False)


def code_text(text):
    return strip_rust(text, blank_strings=True)


def _truth(node):
    if isinstance(node, ast.Constant):
        return bool(node.value)
    return None


def python_executed_string_literals(text):
    """String literal contents in code that runs on import, excluding docstrings and dead code."""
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
    functions = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.setdefault(node.name, []).append(node)
    executed_nodes = []
    called = set()
    visited_bodies = set()
    pending_bodies = [tree.body]
    while pending_bodies:
        body = pending_bodies.pop()
        live = _walk_live_stmts(body, called, visited_bodies)
        executed_nodes.extend(live)
        for name in list(called):
            for function in functions.get(name, []):
                marker = id(function)
                if marker not in visited_bodies:
                    visited_bodies.add(marker)
                    pending_bodies.append(function.body)
    live_ids = set()
    for node in executed_nodes:
        live_ids.add(id(node))
    parts = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        if id(node) in docstrings or id(node) not in live_ids:
            continue
        parent = parents.get(id(node))
        if isinstance(parent, ast.Assign) and parent.value is node:
            continue
        if isinstance(parent, ast.AnnAssign) and parent.value is node:
            continue
        parts.append(node.value)
    return "\n".join(parts)


def _walk_live_stmts(stmts, called, visited_bodies):
    live = []
    for index, stmt in enumerate(stmts):
        if index and isinstance(stmts[index - 1], (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            break
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            continue
        _walk_live_node(stmt, called, live)
    return live


def _walk_live_node(node, called, live):
    if isinstance(node, ast.If):
        _walk_live_node(node.test, called, live)
        truth = _truth(node.test)
        if truth is not False:
            for child in node.body:
                _walk_live_node(child, called, live)
        if truth is not True:
            for child in node.orelse:
                _walk_live_node(child, called, live)
        return
    if isinstance(node, (ast.For, ast.AsyncFor)):
        _walk_live_node(node.iter, called, live)
        if not (isinstance(node.iter, (ast.List, ast.Tuple, ast.Set)) and not node.iter.elts):
            for child in node.body:
                _walk_live_node(child, called, live)
        for child in node.orelse:
            _walk_live_node(child, called, live)
        return
    if isinstance(node, ast.While):
        _walk_live_node(node.test, called, live)
        truth = _truth(node.test)
        if truth is not False:
            for child in node.body:
                _walk_live_node(child, called, live)
        for child in node.orelse:
            _walk_live_node(child, called, live)
        return
    if isinstance(node, ast.IfExp):
        _walk_live_node(node.test, called, live)
        truth = _truth(node.test)
        if truth is not False:
            _walk_live_node(node.body, called, live)
        if truth is not True:
            _walk_live_node(node.orelse, called, live)
        return
    if isinstance(node, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return
    if isinstance(node, ast.Name):
        if isinstance(node.ctx, ast.Load):
            called.add(node.id)
        live.append(node)
        return
    live.append(node)
    for child in ast.iter_child_nodes(node):
        if isinstance(node, ast.stmt) and isinstance(child, ast.ExceptHandler):
            _walk_live_node(child, called, live)
            continue
        if isinstance(child, ast.stmt):
            _walk_live_node(child, called, live)
        else:
            _walk_live_node(child, called, live)


def strip_markdown_html_comments(text):
    return re.sub(r"<!--.*?-->", "", text, flags=re.S)


def shell_tokens(line):
    tokens = []
    cur = []
    started = False

    def flush():
        nonlocal cur, started
        if started:
            tokens.append("".join(cur))
            cur = []
            started = False

    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch in " \t\r":
            flush()
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            started = True
            i += 1
            while i < n and line[i] != quote:
                if quote == '"' and line[i] == "\\" and i + 1 < n:
                    if line[i + 1] in '"\\$`':
                        cur.append(line[i + 1])
                        i += 2
                        continue
                cur.append(line[i])
                i += 1
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            started = True
            cur.append(line[i + 1])
            i += 2
            continue
        if ch == "#" and not started:
            break
        if line.startswith("<<<", i):
            flush()
            tokens.append("<<<")
            i += 3
            continue
        if line.startswith("<<-", i):
            flush()
            tokens.append("<<-")
            i += 3
            continue
        if line.startswith("<<", i):
            flush()
            tokens.append("<<")
            i += 2
            continue
        if line.startswith("&&", i) or line.startswith("||", i):
            flush()
            tokens.append(line[i : i + 2])
            i += 2
            continue
        if ch in ";|()<>":
            flush()
            tokens.append(ch)
            i += 1
            continue
        if ch == "&":
            flush()
            tokens.append(ch)
            i += 1
            continue
        started = True
        cur.append(ch)
        i += 1
    flush()
    return tokens


def _cond_truth(tokens):
    norm = [token for token in tokens if token not in (";", "(" , ")")]
    if norm in (["false"], ["0"], ["!", "true"], ["!", ":"]):
        return False
    if norm in (["true"], [":"], ["!", "false"]):
        return True
    return None


def shell_invocations(text):
    """Script names invoked as real top-level commands outside dead branches and data blocks."""
    invoked = set()
    heredocs = []
    stack = []
    brace_depth = 0
    for raw in text.splitlines():
        if heredocs:
            delimiter, strip_tabs = heredocs[0]
            candidate = raw.lstrip("\t") if strip_tabs else raw
            if candidate == delimiter:
                heredocs.pop(0)
            continue
        tokens = shell_tokens(raw)
        if not tokens:
            continue
        cmd_pos = True
        case_depth = 0
        skip_next = False
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if skip_next:
                skip_next = False
                index += 1
                continue
            if token in ("<<", "<<-"):
                if index + 1 < len(tokens):
                    heredocs.append((tokens[index + 1], token == "<<-"))
                skip_next = True
                index += 1
                continue
            if token == "{":
                brace_depth += 1
                index += 1
                continue
            if token == "}":
                if brace_depth:
                    brace_depth -= 1
                index += 1
                continue
            if brace_depth:
                index += 1
                continue
            if token in (";", "&&", "||", "|", "&"):
                cmd_pos = True
                index += 1
                continue
            if token in (">", ">>", "<", "2>", "2>>", "1>"):
                skip_next = True
                index += 1
                continue
            top = stack[-1] if stack else None
            if token in ("then", "do") and top is not None and top["collecting"]:
                truth_false = _cond_truth(top["cond_tokens"]) is False
                truth_true = _cond_truth(top["cond_tokens"]) is True
                if top["kind"] == "if":
                    if not top["then_seen"]:
                        top["branch_inactive"] = truth_false
                        top["prior_taken"] = truth_true
                        top["then_seen"] = True
                    else:
                        top["branch_inactive"] = top["prior_taken"] or truth_false
                        top["prior_taken"] = top["prior_taken"] or truth_true
                elif top["kind"] == "while":
                    top["branch_inactive"] = truth_false
                elif top["kind"] == "until":
                    top["branch_inactive"] = truth_true
                elif top["kind"] in ("for", "select"):
                    top["branch_inactive"] = False
                top["collecting"] = False
                cmd_pos = True
                index += 1
                continue
            if cmd_pos and case_depth == 0 and token in ("if", "while", "until", "for", "select"):
                kind = token if token in ("if", "while", "until") else "for"
                stack.append(
                    {
                        "kind": kind,
                        "collecting": True,
                        "cond_tokens": [],
                        "branch_inactive": False,
                        "then_seen": False,
                        "prior_taken": False,
                    }
                )
                cmd_pos = True
                index += 1
                continue
            if cmd_pos and case_depth == 0 and token == "elif" and top is not None and top["kind"] == "if":
                top["collecting"] = True
                top["cond_tokens"] = []
                cmd_pos = True
                index += 1
                continue
            if cmd_pos and case_depth == 0 and token == "else" and top is not None and top["kind"] == "if":
                top["branch_inactive"] = top["prior_taken"]
                top["collecting"] = False
                cmd_pos = True
                index += 1
                continue
            if cmd_pos and case_depth == 0 and token == "fi":
                if stack and stack[-1]["kind"] == "if":
                    stack.pop()
                cmd_pos = True
                index += 1
                continue
            if cmd_pos and case_depth == 0 and token == "done":
                if stack and stack[-1]["kind"] in ("for", "while", "until"):
                    stack.pop()
                cmd_pos = True
                index += 1
                continue
            if cmd_pos and case_depth == 0 and token == "case":
                case_depth += 1
                cmd_pos = False
                index += 1
                continue
            if token == "esac" and case_depth:
                case_depth -= 1
                cmd_pos = True
                index += 1
                continue
            if token == "!" and cmd_pos:
                if top is not None and top["collecting"]:
                    top["cond_tokens"].append(token)
                index += 1
                continue
            if top is not None and top["collecting"]:
                top["cond_tokens"].append(token)
            active = all(not frame["branch_inactive"] for frame in stack)
            if cmd_pos and token == "python3":
                if index + 1 < len(tokens):
                    match = re.match(r"^\$\{SCRIPT_DIR\}/(.+)$", tokens[index + 1])
                    if match and active:
                        invoked.add(match.group(1))
                cmd_pos = False
                index += 1
                continue
            cmd_pos = False
            index += 1
    return invoked


def fixture_source_text(relative):
    path = root / relative
    if not path.is_file():
        raise SystemExit(f"class marker source {relative} does not exist")
    text = path.read_text()
    if relative.endswith(".py"):
        return python_executed_string_literals(text)
    if relative.endswith(".rs"):
        return strip_rust_comments(text)
    raise SystemExit(f"class marker source {relative} has an unsupported file type")


def assert_fixture_source_wired(relative, invoked):
    if relative.startswith("scripts/"):
        name = Path(relative).name
        if name not in invoked:
            raise SystemExit(f"{relative} is not invoked as a real command by scripts/test_guard_scripts.sh")
        return
    if relative.startswith("xtask/src/dto_path_guard/tests/"):
        stem = Path(relative).stem
        tests_rs = code_text((guard_dir / "tests.rs").read_text())
        if not re.search(rf"^\s*mod\s+{re.escape(stem)}\s*;", tests_rs, flags=re.M):
            raise SystemExit(f"{relative} is not registered with an uncommented `mod {stem};` in tests.rs")
        return
    raise SystemExit(f"class marker source {relative} is not wired into a test suite")


def check_size(path):
    lines = len(path.read_text().splitlines())
    if lines > max_lines:
        raise SystemExit(f"{path.relative_to(root)} has {lines} lines (limit {max_lines})")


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

    parent = guard_dir.with_suffix(".rs")
    if not parent.is_file():
        raise SystemExit("xtask/src/dto_path_guard.rs is missing")
    for path in (parent, guard_dir / "tests.rs"):
        check_size(path)
    parent_code = code_text(parent.read_text())
    visibility = r"(?:pub(?:\([^)]*\))?\s+)?"
    mounted = set(re.findall(rf"^\s*{visibility}mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", parent_code, flags=re.M))
    for name in sorted(mounted):
        if name != "tests" and name not in modules:
            raise SystemExit(f"dto_path_guard.rs declares missing module `{name}`")
    if "tests" not in mounted or not (guard_dir / "tests.rs").is_file():
        raise SystemExit("dto_path_guard.rs does not mount the tests module")
    path_mounted = set()
    for path in [parent, *modules.values()]:
        source = strip_rust_comments(path.read_text())
        for match in re.finditer(
            rf'#\[\s*path\s*=\s*"([^"]+)"\s*\](?:\s*#\[[^\]]*\])*\s*{visibility}mod\s+[A-Za-z_][A-Za-z0-9_]*\s*;',
            source,
        ):
            target = Path(match.group(1)).name
            if target.endswith(".rs"):
                path_mounted.add(target[:-3])
    for module in sorted(modules):
        if module not in mounted and module not in path_mounted:
            raise SystemExit(f"guard module {module} is not mounted with `mod` in the guard tree")
    for module in sorted(modules):
        path = modules[module]
        check_size(path)
        stripped = code_text(path.read_text())
        code_lines = [line for line in stripped.splitlines() if line.strip()]
        if len(code_lines) < min_module_code_lines:
            raise SystemExit(f"{path.relative_to(root)} is a stub: only {len(code_lines)} code lines")
        if not re.search(r"\bfn\s+[A-Za-z_][A-Za-z0-9_]*\s*\(", stripped):
            raise SystemExit(f"{path.relative_to(root)} is a stub: no function definition")
        if not re.search(r"\b(?:use|let|match|if|for|while|super::|crate::|const|struct|enum|impl)\b", stripped):
            raise SystemExit(f"{path.relative_to(root)} is a stub: no executable or structure use")

    tests_rs = code_text((guard_dir / "tests.rs").read_text())
    registered = set(re.findall(r"^\s*mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", tests_rs, flags=re.M))
    test_files = {path.stem: path for path in (guard_dir / "tests").glob("*.rs")}
    for name, path in sorted(test_files.items()):
        check_size(path)
        stripped = code_text(path.read_text())
        code_lines = [line for line in stripped.splitlines() if line.strip()]
        if len(code_lines) < min_module_code_lines or not re.search(r"\bfn\s+[A-Za-z_][A-Za-z0-9_]*\s*\(", stripped):
            raise SystemExit(f"{path.relative_to(root)} is a stub: no real test module content")
        if name != "support" and not re.search(r"#\s*\[\s*test\s*\]", stripped):
            raise SystemExit(f"{path.relative_to(root)} has no uncommented #[test]")
        if name not in registered:
            raise SystemExit(f"test module {name} is not registered with `mod {name};` in tests.rs")
    for name in sorted(registered):
        if name not in test_files:
            raise SystemExit(f"tests.rs registers missing test module `{name}`")

    suite_invocations = shell_invocations((root / "scripts/test_guard_scripts.sh").read_text())
    for name, entry in classes.items():
        for polarity in ("positive", "negative"):
            relative, marker = entry[polarity]
            assert_fixture_source_wired(relative, suite_invocations)
            corpus = fixture_source_text(relative)
            if marker not in corpus:
                raise SystemExit(
                    f"class {name} missing {polarity} fixture marker {marker!r} in executed string literals of {relative}"
                )

    for script in REQUIRED_SUITE_SCRIPTS:
        if script not in suite_invocations:
            raise SystemExit(f"{script} is not invoked as a real command by scripts/test_guard_scripts.sh")

    selftest = root / "scripts/test_dto_guard_fixture_selftest.py"
    if not selftest.is_file():
        raise SystemExit("fixture helper self-test script is missing")
    selftest_run = subprocess.run(
        [sys.executable, str(selftest)],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if selftest_run.returncode != 0:
        raise SystemExit(f"fixture helper self-tests failed:\n{selftest_run.stdout}{selftest_run.stderr}")

    main_rs = strip_rust_comments((root / "xtask/src/main.rs").read_text())
    if not re.search(r'Some\("check-dto-cargo-oracle"\)\s*=>\s*dto_path_guard::cargo_oracle_command', main_rs):
        raise SystemExit("check-dto-cargo-oracle is not dispatched from xtask/src/main.rs")
    for command, dispatch in (
        ("check-dto-all", "dto_path_guard::all_guard_command"),
        ("check-dto-graph-oracle", "dto_path_guard::graph_oracle_command"),
        ("check-dto-expansion-oracle", "dto_path_guard::expansion_oracle_command"),
    ):
        if not re.search(rf'Some\("{command}"\)\s*=>\s*{dispatch}', main_rs):
            raise SystemExit(f"{command} is not dispatched from xtask/src/main.rs")

    readme_lines = strip_markdown_html_comments((root / "scripts/README.md").read_text()).splitlines()
    registry_row = next(
        (
            line
            for line in readme_lines
            if line.startswith("| `check_generated_dto_packaged.sh` |")
        ),
        None,
    )
    if (
        registry_row is None
        or "dedicated full-matrix compiler oracle gate" not in registry_row
        or "not part of the default CI" not in registry_row
        or "scripts/check_dto_guard_class_coverage.py" not in registry_row
        or "check-dto-all" not in registry_row
        or "check-dto-graph-oracle" not in registry_row
        or "check-dto-expansion-oracle" not in registry_row
    ):
        raise SystemExit(
            "check-dto-cargo-oracle and next-generation oracle commands are not documented as "
            "dedicated non-gating gates in the check_generated_dto_packaged.sh README registry row"
        )
    print("OK: DTO guard class ledger, size limits, and compiler-oracle wiring verified")


if __name__ == "__main__":
    main()
