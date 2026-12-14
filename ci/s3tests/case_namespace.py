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
"""Keep a failed Ceph cleanup local to its own case.

Responsible for: a fresh configured bucket prefix for each pinned cleanup fixture.
Not responsible for: test outcomes, deleting objects, or bypassing retention checks.
Upstream: run.sh loads this plugin. Downstream: the unmodified Ceph fixture.

The pinned fixture reads its module prefix during both setup and teardown:
https://github.com/ceph/s3-tests/blob/5522d1c351f75bc00ae0f64f742f3f095f5939d9/s3tests/functional/__init__.py
"""

import os
import sys

import pytest


_used_prefixes = set()


@pytest.hookimpl(hookwrapper=True)
def pytest_fixture_setup(fixturedef, request):
    if fixturedef.argname == "setup_teardown" and fixturedef.func.__module__ == "s3tests.functional":
        template = os.environ.get("S3TESTS_BUCKET_PREFIX", "")
        if "{random}" not in template:
            raise pytest.UsageError("S3TESTS_BUCKET_PREFIX must include {random} for case isolation")
        suite = sys.modules[fixturedef.func.__module__]
        prefix = suite.choose_bucket_prefix(template=template)
        if prefix in _used_prefixes:
            raise pytest.UsageError("the case bucket prefix was already used")
        _used_prefixes.add(prefix)
        previous = suite.prefix
        suite.prefix = prefix
        # Pytest finalizers run in reverse order. The original fixture registers its cleanup
        # after this hook, so restore only after that cleanup, including when it raises.
        request.addfinalizer(lambda: setattr(suite, "prefix", previous))
    yield
