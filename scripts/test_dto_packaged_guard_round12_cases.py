#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-12 regression fixtures for the DTO package-boundary guard.

Covers the tenth adversarial review round: cfg-dead and conditional `macro_export` shadows,
`#[path]`-mounted test modules, spaced/commented attribute markers, local `let` and named/captured
`format!` arguments, `cfg_attr` module and attribute polarity, intra-crate/aliased/out-of-line
proc-macro reexports, `super` use chains, nested out-of-line module include aliases, `extern crate
std/core as` aliases, cfg-widened shadow probes, and file-level inner cfg gates.
"""

import os
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent.parent
workspace_manifest = root / "xtask/Cargo.toml"
target_dir = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")).resolve()
build_env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
subprocess.run(
    ["cargo", "build", "--quiet", "--locked", "--manifest-path", str(workspace_manifest)],
    env=build_env,
    cwd=root,
    check=True,
)
xtask = target_dir / "debug/xtask"
assert xtask.is_file(), f"prebuild did not produce {xtask}"


def run_guard(command, repo, *extra):
    return subprocess.run(
        [str(xtask), command, str(repo), *extra],
        env=build_env,
        capture_output=True,
        text=True,
        timeout=180,
    )


PROC_SYNTH = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
)
PROC_ATTR_SYNTH = (
    "use proc_macro::TokenStream;\n#[proc_macro_attribute]\n"
    "pub fn inject(_attr: TokenStream, _item: TokenStream) -> TokenStream {\n"
    '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
)
PROC_SPACED_PATH = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"# [path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
)
PROC_SPACED_COMMENT = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"# /* comment */ [cfg_attr(all(), path = "../../../outside.rs")] mod pwn;"#.parse().expect("ok")\n}\n'
)
PROC_LOCALS_FIXED = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let name = "incl";\n    let warn = "ude!";\n    let path = "../../../outside.rs";\n'
    '    format!("{}{}(\\"{path}\\");", name, warn).parse().expect("ok")\n}\n'
)
PROC_LOCALS_INPUT = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n"
    '    let name = "incl";\n    let warn = "ude!";\n    let raw = input.to_string();\n'
    '    let path = raw.trim_matches(\'"\');\n'
    '    format!("{}{}(\\"{}\\");", name, warn, path).parse().expect("ok")\n}\n'
)
PROC_NAMED_ARGS = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let path = "../../../outside.rs";\n'
    '    format!("{a}{b}(\\"{path}\\");", a = "incl", b = "ude!").parse().expect("ok")\n}\n'
)
PROC_LOCAL_SCOPE = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn safe(_input: TokenStream) -> TokenStream {\n"
    '    let name = "safe";\n    format!("{name}").parse().expect("ok")\n}\n'
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let name = "incl";\n    let warn = "ude!";\n'
    '    format!("{}{}", name, warn).parse().expect("ok")\n}\n'
)
PROC_BENIGN_LOCALS = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let name = "safe";\n    format!("{name}").parse().expect("ok")\n}\n'
)
PROC_CFGATTR_TEST_MODULE = (
    "use proc_macro::TokenStream;\n"
    '#[cfg_attr(feature = "unused", cfg(test))]\nmod risky;\n'
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { risky::body() }\n"
)
PROC_RISKY_MODULE = (
    'pub fn body() -> proc_macro::TokenStream { r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok") }\n'
)


def manifest(edition="2021", deps="", extra_targets="", features="never_enabled = []\n", lib_name=None):
    text = (
        f'[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "{edition}"\n'
        f"[features]\n{features}"
        f"[dependencies]\nfixture-proc = {{ path = \"../proc\" }}\n{deps}"
    )
    if lib_name:
        text += f'[lib]\nname = "{lib_name}"\n'
    return text + extra_targets


def rf_manifest(edition="2021", deps="", extra_targets="", required=True, features="never_enabled = []\n"):
    test = '[[test]]\nname = "t"\npath = "tests/t.rs"\n'
    if required:
        test += 'required-features = ["never_enabled"]\n'
    return manifest(edition, deps, test + extra_targets, features)


def write_repo(base: Path, consumer_lib: str, manifest_text: str, extra=None, proc_lib=None, helper_lib=None):
    repo = base / "repo"
    for directory in ("crates/proc/src", "crates/consumer/src", "crates/types/src", "crates/helper/src", "generated/dto"):
        (repo / directory).mkdir(parents=True, exist_ok=True)
    (repo / "outside.txt").write_text("hello data\n")
    (repo / "outside.rs").write_text("pub fn outside() {}\n")
    (repo / "data.txt").write_text("d\n")
    (repo / "generated/contract.rs").write_text("pub fn contract() {}\n")
    (repo / "generated/dto/flat.rs").write_text("pub struct Flat;\n")
    (repo / "crates/types/generated").symlink_to("../../generated/dto")
    (repo / "crates/types/Cargo.toml").write_text(
        '[package]\nname = "rustfs-gateway-types"\nversion = "0.1.0"\nedition = "2024"\n'
        "publish = false\ndescription = \"DTO guard fixture\"\nlicense = \"Apache-2.0\"\n"
    )
    (repo / "crates/types/src/lib.rs").write_text(
        '#[path = "../generated/flat.rs"]\nmod flat;\npub use flat::Flat;\n'
    )
    (repo / "crates/helper/Cargo.toml").write_text(
        '[package]\nname = "fixture-helper"\nversion = "0.1.0"\nedition = "2021"\n'
        '[dependencies]\nfixture-proc = { path = "../proc" }\n'
    )
    (repo / "crates/helper/src/lib.rs").write_text(helper_lib or "pub fn helper() {}\n")
    (repo / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types", "crates/helper"]\nresolver = "2"\n'
    )
    (repo / "crates/proc/Cargo.toml").write_text(
        '[package]\nname = "fixture-proc"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    )
    (repo / "crates/proc/src/lib.rs").write_text(proc_lib or PROC_SYNTH)
    (repo / "crates/consumer/Cargo.toml").write_text(manifest_text)
    (repo / "crates/consumer/src/lib.rs").write_text(consumer_lib)
    if extra:
        for relative, content in extra.items():
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    return repo


def check(name, consumer_lib, expected, manifest_text=None, extra=None, proc_lib=None, helper_lib=None):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r12-") as directory:
        repo = write_repo(
            Path(directory), consumer_lib, manifest_text or manifest(), extra, proc_lib, helper_lib
        )
        result = run_guard("check-dto-packaged-paths", repo)
        output = result.stdout + result.stderr
        if expected is None:
            assert result.returncode == 0, f"{name}: guard failed\n{output}"
        else:
            assert result.returncode != 0, f"{name}: guard unexpectedly passed\n{output}"
            assert expected in output, f"{name}: missing {expected!r} in\n{output}"


def rf_check(
    name,
    test_source,
    expected,
    extra=None,
    proc_lib=None,
    deps="",
    edition="2021",
    helper_lib=None,
    required=True,
    features="never_enabled = []\n",
):
    files = {"crates/consumer/tests/t.rs": test_source}
    if extra:
        files.update(extra)
    check(
        name,
        "pub fn lib() {}\n",
        expected,
        rf_manifest(edition, deps, required=required, features=features),
        files,
        proc_lib,
        helper_lib,
    )


OUTSIDE = "outside crate directory crates/consumer"
PROC_MSG = "invokes workspace proc macro"

# P1-1: cfg-dead and conditional macro_export shadows must not hide included code.
rf_check(
    "cfg any inline dead shadow",
    '#[cfg(any())]\nmod dead { #[macro_export] macro_rules! include { ($($t:tt)*) => {}; } }\n'
    'include!("../../../outside.rs");\n',
    OUTSIDE,
)
rf_check(
    "cfg any out-of-line dead shadow",
    '#[cfg(any())]\nmod common;\ninclude!("../../../outside.rs");\n',
    OUTSIDE,
    extra={"crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)
rf_check(
    "feature-gated shadow off by default",
    '#[cfg(feature = "never_enabled")]\nmod common;\ninclude!("../../../outside.rs");\n',
    OUTSIDE,
    required=False,
    extra={"crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)
rf_check(
    "required-feature target dead cfg shadow",
    '#[cfg(any())]\nmod common;\ninclude!("../../../outside.rs");\n',
    OUTSIDE,
    extra={"crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)
rf_check(
    "required-feature target live feature shadow",
    '#[cfg(feature = "never_enabled")]\nmod common;\ninclude!("../../../outside.rs");\n',
    None,
    extra={"crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)
rf_check(
    "cfg test inline shadow in test build",
    '#[cfg(test)]\nmod common { #[macro_export] macro_rules! include { ($($t:tt)*) => {}; } }\n'
    'include!("../../../outside.rs");\n',
    None,
)
rf_check(
    "path mounted module shadow",
    '#[path = "shared/inc.rs"]\nmod common;\ninclude!("../../../outside.rs");\n',
    None,
    extra={"crates/consumer/tests/shared/inc.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)
rf_check(
    "nested out-of-line module shadow",
    'mod a;\ninclude!("../../../outside.rs");\n',
    None,
    extra={
        "crates/consumer/tests/a.rs": "pub mod b;\n",
        "crates/consumer/tests/a/b.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)

# P1-3: spaced and commented attribute markers in proc-macro synthesis.
for name, proc_lib in (
    ("proc spaced path attribute", PROC_SPACED_PATH),
    ("proc commented cfg_attr marker", PROC_SPACED_COMMENT),
    ("proc local let format", PROC_LOCALS_FIXED),
    ("proc local let input format", PROC_LOCALS_INPUT),
    ("proc named format args", PROC_NAMED_ARGS),
    ("proc local scope shadow", PROC_LOCAL_SCOPE),
):
    rf_check(name, "fixture_proc::inject!();\n", f"{PROC_MSG} `fixture_proc::inject`", proc_lib=proc_lib)
rf_check(
    "proc benign local format",
    "fixture_proc::inject!();\n",
    None,
    proc_lib=PROC_BENIGN_LOCALS,
)

# P2-5: cfg_attr module gate evaluation.
rf_check(
    "proc cfg_attr feature cfg test module live",
    "fixture_proc::inject!();\n",
    "invokes workspace proc macro `fixture_proc::inject`",
    proc_lib=PROC_CFGATTR_TEST_MODULE,
    extra={"crates/proc/src/risky.rs": PROC_RISKY_MODULE},
)
rf_check(
    "proc cfg_attr any dead predicate module live",
    "fixture_proc::inject!();\n",
    "invokes workspace proc macro `fixture_proc::inject`",
    proc_lib=PROC_CFGATTR_TEST_MODULE.replace('cfg_attr(feature = "unused", cfg(test))', "cfg_attr(any(), cfg(test))"),
    extra={"crates/proc/src/risky.rs": PROC_RISKY_MODULE},
)

# P1-6: intra-crate, aliased, and out-of-line reexports.
RF_HELPER = 'fixture-helper = { path = "../helper" }\n'
for name, helper_lib, extra, invocation in (
    (
        "helper crate reexport",
        "pub mod m { pub use fixture_proc::inject; }\npub use crate::m::inject;\n",
        None,
        "fixture_helper::inject!();\n",
    ),
    (
        "helper self reexport",
        "mod m { pub use fixture_proc::inject; }\npub use self::m::inject;\n",
        None,
        "fixture_helper::inject!();\n",
    ),
    (
        "helper intra glob reexport",
        "pub mod m { pub use fixture_proc::inject; }\npub use m::*;\n",
        None,
        "fixture_helper::inject!();\n",
    ),
    (
        "helper crate glob reexport",
        "mod m { pub use fixture_proc::inject; }\npub use crate::m::*;\n",
        None,
        "fixture_helper::inject!();\n",
    ),
    (
        "helper use alias reexport",
        "use fixture_proc as fp;\npub use fp::inject;\n",
        None,
        "fixture_helper::inject!();\n",
    ),
    (
        "helper extern alias reexport",
        "extern crate fixture_proc as fp;\npub use fp::inject;\n",
        None,
        "fixture_helper::inject!();\n",
    ),
    (
        "helper out-of-line reexport",
        "pub mod m;\npub use m::inject;\n",
        {"crates/helper/src/m.rs": "pub use fixture_proc::inject;\n"},
        "fixture_helper::inject!();\n",
    ),
    (
        "helper out-of-line glob reexport",
        "pub mod m;\npub use m::*;\n",
        {"crates/helper/src/m.rs": "pub use fixture_proc::inject;\n"},
        "fixture_helper::inject!();\n",
    ),
    (
        "helper out-of-line module invoke",
        "pub mod m;\n",
        {"crates/helper/src/m.rs": "pub use fixture_proc::inject;\n"},
        "fixture_helper::m::inject!();\n",
    ),
):
    rf_check(name, invocation, PROC_MSG, deps=RF_HELPER, helper_lib=helper_lib, extra=extra)

# P2-7: super-qualified use chains in submodules.
rf_check(
    "super use in test module",
    "extern crate fixture_proc;\nmod m;\n",
    PROC_MSG,
    extra={"crates/consumer/tests/m.rs": "use super::fixture_proc::inject;\ninject!();\n"},
)
rf_check(
    "super direct invocation",
    "super::fixture_proc::inject!();\n",
    PROC_MSG,
)

# P2-8/P2-9: nested out-of-line and inline-module include aliases.
rf_check(
    "nested out-of-line module alias",
    'mod a;\nuse a::b::inc;\ninc!("../../../outside.rs");\n',
    OUTSIDE,
    extra={
        "crates/consumer/tests/a.rs": "pub mod b;\n",
        "crates/consumer/tests/a/b.rs": "pub use std::include as inc;\n",
        "crates/consumer/tests/b.rs": "pub fn dummy() {}\n",
    },
)
rf_check(
    "inline module out-of-line submodule alias",
    'mod a { pub mod b; }\nuse a::b::inc;\ninc!("../../../outside.rs");\n',
    OUTSIDE,
    extra={"crates/consumer/tests/a/b.rs": "pub use std::include as inc;\n"},
)

# P2-10: extern crate std/core aliases.
rf_check(
    "extern crate std alias include",
    'extern crate std as s;\nuse s::include as inc;\ninc!("../../../outside.rs");\n',
    OUTSIDE,
)
rf_check(
    "extern crate core qualified include",
    'extern crate core as c;\nc::include!("../../../outside.rs");\n',
    OUTSIDE,
)
check(
    "extern crate std alias include_str data passes",
    'extern crate std as s;\nuse s::include_str as inc;\npub const D: &str = inc!("../../../data.txt");\n',
    None,
)

# P1-11: narrow probes must not let widened cfg shadows hide unconditional dependencies.
check(
    "feature-gated shadow hides include under widening",
    '#[cfg(feature = "x")]\nmod common;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    manifest_text=manifest(features="never_enabled = []\nx = []\n"),
    extra={"crates/consumer/src/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)
check(
    "dead inline shadow hides include under widening",
    '#[cfg(any())]\nmod dead { #[macro_export] macro_rules! include { ($($t:tt)*) => {}; } }\n'
    'include!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
)
check(
    "default-feature shadow exposes no-default-features include",
    '#[cfg(feature = "x")]\nmod common;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    manifest_text=manifest(features='default = ["x"]\nx = []\n'),
    extra={"crates/consumer/src/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)

# P2-12: cfg_attr proc-macro payloads follow target polarity.
EXAMPLE_MANIFEST = manifest(
    extra_targets='[[example]]\nname = "e"\npath = "examples/e.rs"\nrequired-features = ["never_enabled"]\n',
)
check(
    "example cfg_attr test attribute is live under test harness",
    "pub fn lib() {}\n",
    PROC_MSG,
    manifest_text=EXAMPLE_MANIFEST,
    extra={"crates/consumer/examples/e.rs": "#[cfg_attr(test, fixture_proc::inject)]\nfn item() {}\nfn main() {}\n"},
    proc_lib=PROC_ATTR_SYNTH,
)
check(
    "example cfg_attr not test attribute is live",
    "pub fn lib() {}\n",
    PROC_MSG,
    manifest_text=EXAMPLE_MANIFEST,
    extra={"crates/consumer/examples/e.rs": "#[cfg_attr(not(test), fixture_proc::inject)]\nfn item() {}\nfn main() {}\n"},
    proc_lib=PROC_ATTR_SYNTH,
)
check(
    "lib cfg_attr any dead attribute passes",
    "pub fn lib() {}\n",
    None,
    manifest_text=rf_manifest(),
    extra={"crates/consumer/tests/t.rs": "#[cfg_attr(any(), fixture_proc::inject)]\nfn item() {}\n"},
    proc_lib=PROC_ATTR_SYNTH,
)

# P2-13: file-level inner cfg gates apply to the whole file.
rf_check(
    "inner cfg not test file is dead",
    "#![cfg(not(test))]\nfn helper() {}\nfixture_proc::inject!();\n",
    None,
)
rf_check(
    "inner cfg test file is live",
    "#![cfg(test)]\nfn helper() {}\nfixture_proc::inject!();\n",
    PROC_MSG,
)

print("round12 adversarial review fixtures passed")
