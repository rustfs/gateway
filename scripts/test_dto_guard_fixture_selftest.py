#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Self-tests for the shared DTO guard fixture helper contracts.

The fixture helpers turn a subprocess result into a pass/fail verdict. A panic (exit code 101)
or a usage error (exit code 2) must never satisfy a fixture that expects a guard or oracle
finding (exit code 1), so these synthetic results pin both directions of the verdict contract.
"""

import inspect
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from dto_guard_fixture_lib import (  # noqa: E402
    _assert_guard_result,
    assert_guard_returncode,
    assert_oracle_returncode,
    oracle_check_with_repo,
)


def expect_failure(label, call):
    try:
        call()
    except AssertionError:
        return
    raise AssertionError(f"{label}: expected an AssertionError")


def result(returncode, stdout="", stderr=""):
    return subprocess.CompletedProcess(["xtask"], returncode, stdout, stderr)


def run():
    if inspect.signature(oracle_check_with_repo).parameters["exact_rc"].default is not True:
        raise AssertionError("oracle_check_with_repo must default to exact return-code comparison")

    assert_guard_returncode("pass", 0, None)
    assert_guard_returncode("finding", 1, "loads outside.rs", "loads outside.rs")
    expect_failure("guard crash 101 with expected message", lambda: assert_guard_returncode(
        "crash", 101, "loads outside.rs", "loads outside.rs"))
    expect_failure("guard usage 2 with expected message", lambda: assert_guard_returncode(
        "usage", 2, "loads outside.rs", "loads outside.rs"))
    expect_failure("guard nonzero on pass fixture", lambda: assert_guard_returncode("fail", 1, None, ""))
    expect_failure("guard rc0 on finding fixture", lambda: assert_guard_returncode(
        "pass", 0, "loads outside.rs", "loads outside.rs"))

    _assert_guard_result("pass", result(0), None)
    _assert_guard_result("finding", result(1, stderr="loads outside.rs\n"), "loads outside.rs")
    expect_failure("panic rc101 satisfies expected finding", lambda: _assert_guard_result(
        "panic", result(101, stderr="loads outside.rs\n"), "loads outside.rs"))
    expect_failure("usage rc2 satisfies expected finding", lambda: _assert_guard_result(
        "usage", result(2, stderr="loads outside.rs\n"), "loads outside.rs"))
    expect_failure("missing diagnostic at rc1", lambda: _assert_guard_result(
        "missing", result(1, stderr="other\n"), "loads outside.rs"))
    expect_failure("rc0 satisfies expected finding", lambda: _assert_guard_result(
        "zero", result(0, stderr="loads outside.rs\n"), "loads outside.rs"))

    assert_oracle_returncode("oracle pass", 0, 0)
    assert_oracle_returncode("oracle finding", 1, 1, "loads outside.rs")
    expect_failure("oracle panic rc101 satisfies expected finding", lambda: assert_oracle_returncode(
        "panic", 101, 1, "loads outside.rs"))
    expect_failure("oracle usage rc2 satisfies expected finding", lambda: assert_oracle_returncode(
        "usage", 2, 1, "loads outside.rs"))
    expect_failure("oracle rc1 satisfies expected pass", lambda: assert_oracle_returncode(
        "nonzero", 1, 0, "loads outside.rs"))
    expect_failure("oracle rc0 satisfies expected finding", lambda: assert_oracle_returncode(
        "zero", 0, 1, "loads outside.rs"))
    expect_failure("legacy loose mode still rejects rc0", lambda: assert_oracle_returncode(
        "legacy", 0, 1, "", exact_rc=False))
    assert_oracle_returncode("legacy loose mode accepts nonzero", 1, 1, "", exact_rc=False)


def main():
    run()
    print("DTO guard fixture helper self-tests passed")


if __name__ == "__main__":
    main()
