#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Compiler-oracle differential fixtures for the DTO package-boundary guard.

For each case this script runs Cargo through `xtask check-dto-cargo-oracle`, independently checks
the emitted dep-info for the escape witness, and asserts that both the compiler oracle and the
static/probe guard agree on the verdict. Benign controls must pass both and load no witness.
"""

from dto_guard_fixture_lib import build_xtask, manifest, run_xtask, with_repo

xtask = build_xtask()
PROC_DIRECT_PLUS = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    (String::from("#") + "[path = \\"../../../outside.rs\\"] mod pwn;").parse().expect("ok")\n}\n'
)
PROC_HELPER_CALL = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    fixture_helper::make().parse().expect("ok")\n}\n'
)
HELPER_MAKE = (
    "pub fn make() -> String {\n    let mut s = String::new();\n"
    '    s.push_str("#");\n    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n    s\n}\n'
)
PROC_BENIGN_DIAG = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let _hint = "pass an item; #[path] is not supported";\n'
    '    let _unused = "do not use include! here";\n'
    "    TokenStream::new()\n}\n"
)


def dep_info_texts(repo):
    target = repo / "target"
    return [path.read_text(errors="replace") for path in target.rglob("*.d")]


def run_case(
    name,
    consumer_lib,
    manifest_text,
    extra,
    proc_lib,
    helper_lib,
    witness,
    all_features=False,
    proc_deps="",
    helper_deps='fixture-proc = { path = "../proc" }\n',
):
    directory, repo = with_repo(
        consumer_lib,
        manifest_text=manifest_text,
        extra=extra,
        proc_lib=proc_lib,
        helper_lib=helper_lib,
        prefix="gateway-dto-diff-",
        proc_deps=proc_deps,
        helper_deps=helper_deps,
    )
    try:
        oracle = run_xtask(
            xtask,
            "check-dto-cargo-oracle",
            repo,
            *(["--all-features"] if all_features else []),
            timeout=180,
        )
        oracle_out = oracle.stdout + oracle.stderr
        guard = run_xtask(xtask, "check-dto-packaged-paths", repo)
        guard_out = guard.stdout + guard.stderr
        dep_texts = "\n".join(dep_info_texts(repo))
        if witness:
            assert witness in dep_texts, f"{name}: Cargo dep-info did not load witness {witness}; oracle fixture invalid\n{oracle_out}"
            assert oracle.returncode == 1, f"{name}: Cargo oracle rc={oracle.returncode}, expected exact rc=1\n{oracle_out}"
            assert guard.returncode == 1, f"{name}: guard rc={guard.returncode}, expected exact rc=1\n{guard_out}"
        else:
            assert witness is None and "outside.rs" not in dep_texts, f"{name}: control unexpectedly loaded witness\n{dep_texts[:2000]}"
            assert oracle.returncode == 0, f"{name}: Cargo oracle failed on benign control\n{oracle_out}"
            assert guard.returncode == 0, f"{name}: guard failed on benign control\n{guard_out}"
    finally:
        directory.cleanup()


TESTS_MANIFEST = manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n')
REQUIRED_MANIFEST = manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\nrequired-features = ["never_enabled"]\n')
FEATURE_MANIFEST = manifest(
    features='default = []\nevil = []\n',
    extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n',
)

run_case(
    "direct plus proc macro synthesis",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    manifest(),
    None,
    PROC_DIRECT_PLUS,
    None,
    "outside.rs",
)
run_case(
    "helper crate proc macro synthesis",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    manifest(),
    None,
    PROC_HELPER_CALL,
    HELPER_MAKE,
    "outside.rs",
    proc_deps='fixture-helper = { path = "../helper" }\n',
    helper_deps="",
)
run_case(
    "required features path parent escape",
    "pub fn lib() {}\n",
    REQUIRED_MANIFEST,
    {
        "crates/consumer/tests/t.rs": 'mod sub;\n#[test]\nfn t() { sub::helper::pwn::outside(); }\n',
        "crates/consumer/tests/sub/mod.rs": "pub mod helper;\n",
        "crates/consumer/tests/sub/helper.rs": '#[path = "../../../outside.rs"]\npub mod pwn;\n',
        "crates/outside.rs": "pub fn outside() {}\n",
    },
    None,
    None,
    "outside.rs",
)
run_case(
    "inline module stem path target escape",
    'include!("sub2/wrapper.rs");\npub fn lib() {}\n',
    manifest(),
    {
        "crates/consumer/src/sub2/wrapper.rs": "mod m;\npub fn w() {}\n",
        "crates/consumer/src/sub2/m.rs": "mod inline {\n    #[path = \"../../../../../../generated/evil.rs\"]\n    mod pwn;\n}\n",
        "crates/consumer/src/sub2/m/inline/.keep": "",
        "generated/evil.rs": "pub fn evil() {}\n",
    },
    None,
    None,
    "generated/evil.rs",
)
run_case(
    "optional feature cfg_attr path shadow alternative",
    "pub fn lib() {}\n",
    FEATURE_MANIFEST,
    {
        "crates/consumer/tests/t.rs": '#[cfg_attr(feature = "evil", path = "d2.rs")]\nmod outer;\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/outer.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
        "crates/consumer/tests/d2.rs": "pub fn other() {}\n",
    },
    None,
    None,
    "outside.rs",
    all_features=True,
)
run_case(
    "benign diagnostic proc macro control",
    "fixture_proc::inject!();\npub fn lib() {}\n",
    manifest(),
    None,
    PROC_BENIGN_DIAG,
    None,
    None,
)
print("differential compiler-oracle fixtures passed")
