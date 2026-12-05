#!/usr/bin/env bash
set -euo pipefail

# ADR-0057: request-authentication cryptography has one backend switch, in
# crates/http/src/crypto.rs. This guard fails when a second one appears:
#   1. rustfs-gateway-sig or rustfs-gateway takes a normal (non-dev) dependency on a
#      hash, MAC, curve or AWS-LC crate instead of calling rustfs_gateway_http::crypto;
#   2. a runtime source file in crates/http/src other than crypto.rs names one of those
#      crates;
#   3. `cfg(feature = "fips")` (or `not(...)`) appears in crates/{http,sig,gateway}/src
#      anywhere but crypto.rs;
#   4. the `fips` feature chain stops reaching the backend: http must map it to the
#      optional AWS-LC FIPS dependency, sig must forward it to http, and the facade must
#      forward it to both.
# Every input always exists, so a missing one fails rather than skips.

ROOT_DIR="${GATEWAY_CHECK_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

cd "$ROOT_DIR"

python3 - <<'PY'
import pathlib
import re
import sys
import tomllib

BACKEND = pathlib.Path("crates/http/src/crypto.rs")
BACKEND_TESTS = pathlib.Path("crates/http/src/crypto_tests.rs")
PRIMITIVE_CRATES = ("sha2", "hmac", "sha1", "p256", "aws-lc-rs")
PRIMITIVE_PATHS = re.compile(r"\b(?:sha2|hmac|sha1|p256|aws_lc_rs)::")
FIPS_CFG = re.compile(r"""feature\s*=\s*"fips\"""")

failures = []

def fail(message):
    failures.append(message)

def manifest(path):
    path = pathlib.Path(path)
    if not path.is_file():
        print(f"{path} is missing; the crypto backend check cannot run")
        raise SystemExit(1)
    return tomllib.loads(path.read_text())

def normal_dependencies(document):
    tables = [document.get("dependencies", {})]
    for target in document.get("target", {}).values():
        tables.append(target.get("dependencies", {}))
    names = set()
    for table in tables:
        for key, value in table.items():
            package = value.get("package", key) if isinstance(value, dict) else key
            names.add(package)
    return names

def code_lines(path):
    lines = []
    for line in path.read_text().splitlines():
        lines.append("" if line.lstrip().startswith("//") else line)
    return lines

for subject in (BACKEND, BACKEND_TESTS):
    if not subject.is_file():
        print(f"{subject} is missing; the crypto backend check cannot run")
        raise SystemExit(1)

http = manifest("crates/http/Cargo.toml")
sig = manifest("crates/sig/Cargo.toml")
facade = manifest("crates/gateway/Cargo.toml")

for label, document in (("rustfs-gateway-sig", sig), ("rustfs-gateway", facade)):
    for name in sorted(normal_dependencies(document) & set(PRIMITIVE_CRATES)):
        fail(f"{label} depends on `{name}` directly; call rustfs_gateway_http::crypto instead (ADR-0057)")

aws_lc = http.get("dependencies", {}).get("aws-lc-rs")
if not isinstance(aws_lc, dict) or aws_lc.get("optional") is not True:
    fail("rustfs-gateway-http must declare `aws-lc-rs` as an optional dependency (ADR-0057)")
http_fips = set(http.get("features", {}).get("fips", []))
if not {"dep:aws-lc-rs", "aws-lc-rs/fips"} <= http_fips:
    fail("rustfs-gateway-http's `fips` feature must enable `dep:aws-lc-rs` and `aws-lc-rs/fips`")
if "fips" in http.get("features", {}).get("default", []):
    fail("rustfs-gateway-http must not enable `fips` by default")
if "rustfs-gateway-http/fips" not in sig.get("features", {}).get("fips", []):
    fail("rustfs-gateway-sig's `fips` feature must forward to `rustfs-gateway-http/fips`")
facade_fips = set(facade.get("features", {}).get("fips", []))
if not {"rustfs-gateway-http/fips", "rustfs-gateway-sig/fips"} <= facade_fips:
    fail("rustfs-gateway's `fips` feature must forward to `rustfs-gateway-http/fips` and `rustfs-gateway-sig/fips`")
if "fips" in facade.get("features", {}).get("default", []):
    fail("rustfs-gateway must not enable `fips` by default")

for root in (pathlib.Path("crates/http/src"), pathlib.Path("crates/sig/src"), pathlib.Path("crates/gateway/src")):
    if not root.is_dir():
        print(f"{root} is missing; the crypto backend check cannot run")
        raise SystemExit(1)
    for path in sorted(root.rglob("*.rs")):
        if path in (BACKEND, BACKEND_TESTS):
            continue
        for number, line in enumerate(code_lines(path), start=1):
            if FIPS_CFG.search(line):
                fail(f"{path}:{number}: a `fips` cfg outside {BACKEND}; select the backend there only")
            if root.parts[1] == "http" and PRIMITIVE_PATHS.search(line):
                fail(f"{path}:{number}: names a crypto crate directly; use crate::crypto")

if not any(FIPS_CFG.search(line) for line in code_lines(BACKEND)):
    fail(f"{BACKEND} selects no backend on `feature = \"fips\"`")

if failures:
    for message in failures:
        print(message)
    raise SystemExit(1)

print("OK: one request-authentication crypto backend, selected in crates/http/src/crypto.rs")
PY
