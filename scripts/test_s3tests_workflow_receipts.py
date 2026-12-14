#!/usr/bin/env python3
# Copyright 2026 RustFS Team
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Execute the weekly suite step with the runner's inherited errexit.

Responsible for: status, artifact and diagnostic receipts after suite failure, and
strict failure before the suite starts, and case namespace isolation without hiding cleanup
errors. Not responsible for: Ceph execution or issue
posting. Upstream: e2e-s3tests.yml. Downstream: the existing guard self-test census.
"""

import os
import importlib.util
import json
import sys
import types
import pathlib
import re
import subprocess
import tempfile
import textwrap
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]
SHELLS = (("bash", "-e"), ("bash", "--noprofile", "--norc", "-eo", "pipefail"))
SUMMARY = "Measured fixture summary\n"


def suite_script(mode="ratchet"):
    """Read the actual literal block; resolve only its dispatch mode expression."""
    text = (ROOT / ".github/workflows/e2e-s3tests.yml").read_text()
    step = re.search(r"^      - name: Run the suite\n(.*?)(?=^      - name:|\Z)", text, re.M | re.S)
    if step is None:
        raise RuntimeError("the suite step is missing")
    script = textwrap.dedent(step.group(1).split("        run: |\n", 1)[1])
    script = script.replace("${{ inputs.mode || 'ratchet' }}", mode)
    if "${{" in script:
        raise RuntimeError("the suite script has an unresolved expression")
    return script


class WorkflowReceipts(unittest.TestCase):
    def run_step(self, shell, code, setup_failure=False, mode="ratchet"):
        with tempfile.TemporaryDirectory(prefix="gateway-s3tests-receipts-") as directory:
            base = pathlib.Path(directory)
            (base / "scripts").mkdir()
            stub = base / "scripts/ci_budget.sh"
            stub.write_text(
                '#!/usr/bin/env bash\nset -euo pipefail\n'
                'printf "executed\\n" > "$FIXTURE_CALLED"\n'
                'mkdir -p "$RUNNER_TEMP/s3tests-out"\n'
                'printf "Measured fixture summary\\n" > "$RUNNER_TEMP/s3tests-out/summary.md"\n'
                'exit "$FIXTURE_EXIT"\n'
            )
            stub.chmod(0o755)
            runner = base / "runner"
            if setup_failure:
                runner.write_text("a file cannot contain the suite directories")
            output, summary, called = base / "outputs", base / "summary", base / "called"
            output.touch()
            summary.touch()
            script = base / "step.sh"
            script.write_text(suite_script(mode))
            env = os.environ.copy()
            env.update(
                RUNNER_TEMP=str(runner), GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary),
                FIXTURE_CALLED=str(called), FIXTURE_EXIT=str(code),
            )
            result = subprocess.run([*shell, str(script)], cwd=base, env=env, capture_output=True, text=True)
            return result, output.read_text(), summary.read_text(), called.exists(), str(runner / "s3tests-out")

    def check_completed(self, shell, code, mode="ratchet"):
        result, outputs, summary, called, out = self.run_step(shell, code, mode=mode)
        self.assertEqual(result.returncode, code, "the step must preserve the actual runner verdict")
        self.assertTrue(called, "a reported suite verdict needs an executed command")
        records = dict(line.split("=", 1) for line in outputs.splitlines())
        self.assertEqual(records, {"status": str(code), "out": out}, "downstream steps need both actual receipts")
        self.assertTrue(summary.startswith(SUMMARY), "the measured artifact must reach the job summary")
        if code == 0:
            self.assertEqual(summary, SUMMARY, "a healthy run must retain only its measured summary")
            if mode == "record":
                self.assertIn("baseline proposal", result.stdout)
                self.assertNotIn("no regression against ci/s3tests/xfail.txt", result.stdout)
            else:
                self.assertIn("no regression against ci/s3tests/xfail.txt", result.stdout)
        elif code == 1:
            self.assertEqual(summary, SUMMARY, "a regression must retain its measured summary")
            self.assertIn("::error title=s3-tests regression::", result.stdout)
        elif code == 3:
            self.assertIn("## Ceph s3-tests did not run", summary)
            self.assertIn("::error title=s3-tests environment failure::", result.stdout)
            self.assertNotIn("::error title=s3-tests regression::", result.stdout)
        else:
            self.assertEqual(summary, SUMMARY, "runner failures must retain any measured summary")
            self.assertIn(f"::error title=s3-tests runner failure::The runner exited {code}.", result.stdout)

    def test_nonzero_verdicts_publish_receipts(self):
        for mode in ("ratchet", "record"):
            for shell in SHELLS:
                for code in (1, 2, 3, 17, 124, 143):
                    with self.subTest(mode=mode, shell=shell, code=code):
                        self.check_completed(shell, code, mode)

    def test_success_keeps_its_receipts(self):
        for mode in ("ratchet", "record"):
            for shell in SHELLS:
                with self.subTest(mode=mode, shell=shell):
                    self.check_completed(shell, 0, mode)

    def test_setup_failure_stops_before_a_suite_verdict(self):
        for mode in ("ratchet", "record"):
            for shell in SHELLS:
                with self.subTest(mode=mode, shell=shell):
                    result, outputs, summary, called, _ = self.run_step(shell, 0, setup_failure=True, mode=mode)
                    self.assertNotEqual(result.returncode, 0, "failed preparation must fail the step")
                    self.assertFalse(called, "failed preparation must not start the suite")
                    self.assertEqual(outputs, "", "failed preparation cannot publish a suite verdict")
                    self.assertEqual(summary, "", "failed preparation measured no suite summary")


class CaseNamespaces(unittest.TestCase):
    def setUp(self):
        sys.dont_write_bytecode = True
        self.fake_pytest = types.ModuleType("pytest")
        self.fake_pytest.UsageError = RuntimeError
        def hookimpl(**flags):
            def decorate(function):
                function.pytest_impl = flags
                return function
            return decorate
        self.fake_pytest.hookimpl = hookimpl
        self.suite = types.ModuleType("s3tests.functional")
        self.suite.prefix = "original-"
        self.sequence = iter(["case-one-", "case-two-"])
        self.suite.choose_bucket_prefix = lambda template: next(self.sequence)
        self.modules = mock.patch.dict(sys.modules, {"pytest": self.fake_pytest, "s3tests.functional": self.suite})
        self.modules.start()
        self.addCleanup(self.modules.stop)
        spec = importlib.util.spec_from_file_location("namespace_probe", ROOT / "ci/s3tests/case_namespace.py")
        self.plugin = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.plugin)
        self.environment = mock.patch.dict(os.environ, {"S3TESTS_BUCKET_PREFIX": "owned-{random}-"})
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def begin(self, name="setup_teardown", module="s3tests.functional"):
        def fixture():
            pass
        fixture.__module__ = module
        finalizers = []
        definition = types.SimpleNamespace(argname=name, func=fixture)
        request = types.SimpleNamespace(addfinalizer=finalizers.append)
        hook = self.plugin.pytest_fixture_setup(definition, request)
        next(hook)
        with self.assertRaises(StopIteration):
            next(hook)
        return finalizers

    @staticmethod
    def finish(finalizers):
        errors = []
        for finalizer in reversed(finalizers):
            try:
                finalizer()
            except RuntimeError as error:
                errors.append(str(error))
        return errors

    def test_failed_cleanup_is_reported_without_poisoning_the_next_case(self):
        retained = set()
        reached = []
        def cleanup():
            if self.suite.prefix in retained:
                raise RuntimeError("object remains under legal hold")
        first = self.begin()
        cleanup()
        first.append(cleanup)
        retained.add(self.suite.prefix)
        self.assertEqual(self.finish(first), ["object remains under legal hold"])
        self.assertEqual(self.suite.prefix, "original-")
        second = self.begin()
        cleanup()
        reached.append("second assertion executed")
        second.append(cleanup)
        self.assertEqual(self.finish(second), [])
        self.assertEqual(reached, ["second assertion executed"])
        self.assertEqual(retained, {"case-one-"}, "the held object must not be removed")

    def test_success_keeps_the_case_prefix_through_original_teardown(self):
        finalizers = self.begin()
        observed = []
        finalizers.append(lambda: observed.append(self.suite.prefix))
        self.assertEqual(self.finish(finalizers), [])
        self.assertEqual(observed, ["case-one-"])
        self.assertEqual(self.suite.prefix, "original-")
        self.assertTrue(self.plugin.pytest_fixture_setup.pytest_impl["hookwrapper"])

    def test_duplicate_prefix_is_refused_before_cleaning_another_case(self):
        self.suite.choose_bucket_prefix = lambda template: "same-"
        self.finish(self.begin())
        with self.assertRaisesRegex(RuntimeError, "already used"):
            self.begin()
        self.assertEqual(self.suite.prefix, "original-")

    def test_missing_or_fixed_prefix_template_is_refused(self):
        for value in (None, "", "owned-fixed-"):
            with self.subTest(value=value), mock.patch.dict(os.environ):
                if value is None:
                    os.environ.pop("S3TESTS_BUCKET_PREFIX", None)
                else:
                    os.environ["S3TESTS_BUCKET_PREFIX"] = value
                with self.assertRaisesRegex(RuntimeError, "random"):
                    self.begin()
                self.assertEqual(self.suite.prefix, "original-")

    def test_other_fixtures_and_modules_keep_their_original_namespace(self):
        for name, module in (("configfile", "s3tests.functional"), ("setup_teardown", "unrelated")):
            with self.subTest(name=name, module=module):
                finalizers = self.begin(name, module)
                self.assertEqual(finalizers, [])
                self.assertEqual(self.suite.prefix, "original-")

    def test_runner_loads_the_plugin_for_both_collection_and_execution(self):
        source = (ROOT / "ci/s3tests/run.sh").read_text().splitlines()
        setup = [line for line in source if line.startswith(("PYTEST=(", "export PYTHONPATH="))]
        commands = [line.strip() for line in source if '"${PYTEST[@]}"' in line]
        self.assertEqual(len(commands), 2, "both suite invocations must load the isolation hook")
        with tempfile.TemporaryDirectory(prefix="gateway-case-namespace-") as directory:
            capture = pathlib.Path(directory) / "capture.py"
            capture.write_text("#!" + sys.executable + "\nimport json,os,sys,importlib.util\n"
                               "spec=importlib.util.find_spec('case_namespace')\n"
                               "print(json.dumps([sys.argv[1:], spec.origin if spec else None]))\n")
            capture.chmod(0o755)
            environment = dict(os.environ, ROOT_DIR=str(ROOT), SUITE_PYTHON=str(capture), CONF="fixture", FILTER="all", JUNIT="fixture.xml")
            for command in commands:
                result = subprocess.run(["bash", "-eu", "-c", "\n".join(setup + [command])], env=environment, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                arguments, origin = json.loads(result.stdout)
                self.assertIn(["-p", "case_namespace"], [arguments[i:i+2] for i in range(len(arguments)-1)])
                self.assertEqual(origin, str(ROOT / "ci/s3tests/case_namespace.py"))


if __name__ == "__main__":
    unittest.main()
