#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-13 regression fixtures for the DTO package-boundary guard.

Covers the eleventh adversarial review round: nested block-comment and unresolved-`format!`
attribute markers, crate/super-relative proc-macro invocation and reexport resolution,
`#[path]`-mounted reexport prefixes, example test-harness polarity, uninvoked `macro_rules!`
bodies, unreachable sibling files in `macro_export` aggregation, target-atom cfg truth,
`cfg_attr` path module candidates, and module-file feature propagation.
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
PROC_NESTED_COMMENT = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"# /* a /* b */ c */ [path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
)
PROC_UNRESOLVED_FORMAT = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n"
    "    let attr = input.to_string();\n    let kw = input.to_string();\n"
    '    format!("#[{} = \\"../../../outside.rs\\"] {} pwn;", attr, kw).parse().expect("ok")\n}\n'
)
PROC_UNRESOLVED_MARKER = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n"
    "    let marker = input.to_string();\n"
    '    format!("#{}[path = \\"../../../outside.rs\\"] mod pwn;", marker).parse().expect("ok")\n}\n'
)
PROC_BENIGN_FORMAT = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n"
    '    let _message = format!("value: {}", input.to_string());\n    input\n}\n'
)
PROC_HELPER_OWN = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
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


def rf_manifest(edition="2021", deps="", extra_targets="", required=False):
    test = '[[test]]\nname = "t"\npath = "tests/t.rs"\n'
    if required:
        test += 'required-features = ["never_enabled"]\n'
    return manifest(edition, deps, test + extra_targets)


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
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r13-") as directory:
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
    required=False,
    features="never_enabled = []\n",
):
    files = {"crates/consumer/tests/t.rs": test_source}
    if extra:
        files.update(extra)
    check(
        name,
        "pub fn lib() {}\n",
        expected,
        rf_manifest(edition, deps, required=required),
        files,
        proc_lib,
        helper_lib,
    )


OUTSIDE = "outside crate directory crates/consumer"
PROC_MSG = "invokes workspace proc macro"

# P1-1/P1-2: nested comments and unresolved format placeholders.
for name, proc_lib in (
    ("proc nested block comment", PROC_NESTED_COMMENT),
    ("proc unresolved format attr", PROC_UNRESOLVED_FORMAT),
    ("proc unresolved format marker", PROC_UNRESOLVED_MARKER),
):
    rf_check(name, "fixture_proc::inject!();\n", f"{PROC_MSG} `fixture_proc::inject`", proc_lib=proc_lib)
rf_check(
    "proc benign unresolved format",
    "fixture_proc::inject!();\n",
    None,
    proc_lib=PROC_BENIGN_FORMAT,
)

# P1-3: crate/super relative invocations of own-crate reexports.
for name, invocation in (
    ("helper crate qualified invoke", "crate::inject!();\n"),
    ("helper super direct invoke", "super::inject!();\n"),
    ("helper super use invoke", "use super::inject;\ninject!();\n"),
):
    check(
        name,
        "pub fn lib() {}\n",
        f"{PROC_MSG} `inject`",
        extra={
            "crates/helper/src/lib.rs": "pub use fixture_proc::inject;\nmod m;\n",
            "crates/helper/src/m.rs": invocation,
        },
        proc_lib=PROC_HELPER_OWN,
    )

# P1-4/P1-5: nested super reexports and path-mounted module prefixes.
RF_HELPER = 'fixture-helper = { path = "../helper" }\n'
rf_check(
    "nested super reexport",
    "fixture_helper::inject!();\n",
    PROC_MSG,
    deps=RF_HELPER,
    helper_lib="pub mod a { pub mod b { pub use super::m::inject; } pub mod m { pub use fixture_proc::inject; } }\n"
    "pub use a::b::inject;\n",
)
rf_check(
    "path mounted module reexport",
    "fixture_helper::inject!();\n",
    PROC_MSG,
    deps=RF_HELPER,
    helper_lib='#[path = "shared/m.rs"]\nmod m;\npub use m::inner::inject;\n',
    extra={"crates/helper/src/shared/m.rs": "pub mod inner { pub use fixture_proc::inject; }\n"},
)
rf_check(
    "cfg_attr path mounted module reexport",
    "fixture_helper::inject!();\n",
    PROC_MSG,
    deps=RF_HELPER,
    helper_lib='#[cfg_attr(test, path = "shared/m.rs")]\nmod m;\npub use m::inner::inject;\n',
    extra={"crates/helper/src/shared/m.rs": "pub mod inner { pub use fixture_proc::inject; }\n"},
)

# P1-6: example targets are also compiled with cfg(test) by cargo test --examples.
EXAMPLE_MANIFEST = manifest(
    extra_targets='[[example]]\nname = "e"\npath = "examples/e.rs"\nrequired-features = ["never_enabled"]\n',
)
check(
    "example cfg test include under test harness",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=EXAMPLE_MANIFEST,
    extra={"crates/consumer/examples/e.rs": '#[cfg(test)]\ninclude!("../../../outside.rs");\nfn main() {}\n'},
)
check(
    "example cfg test proc attribute under test harness",
    "pub fn lib() {}\n",
    PROC_MSG,
    manifest_text=EXAMPLE_MANIFEST,
    extra={"crates/consumer/examples/e.rs": "#[cfg(test)]\n#[fixture_proc::inject]\nfn item() {}\nfn main() {}\n"},
    proc_lib=PROC_ATTR_SYNTH,
)
check(
    "example cfg_attr test proc attribute under test harness",
    "pub fn lib() {}\n",
    PROC_MSG,
    manifest_text=EXAMPLE_MANIFEST,
    extra={"crates/consumer/examples/e.rs": "#[cfg_attr(test, fixture_proc::inject)]\nfn item() {}\nfn main() {}\n"},
    proc_lib=PROC_ATTR_SYNTH,
)

# P1-7/P1-8: uninvoked macro_rules! bodies and unreachable sibling files.
rf_check(
    "unused macro_rules body shadow",
    'macro_rules! unused { () => { #[macro_export] macro_rules! include { ($($t:tt)*) => {}; } }; }\n'
    'include!("../../../outside.rs");\n',
    OUTSIDE,
)
check(
    "unreachable sibling test shadow",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[test]]\nname = "suite"\npath = "tests/foo/main.rs"\n'),
    extra={
        "crates/consumer/tests/foo/main.rs": 'include!("../../../../outside.rs");\n',
        "crates/consumer/tests/foo/unused.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)
check(
    "unreachable sibling lib shadow",
    'include!("../../../outside.rs");\npub fn lib() {}\n',
    OUTSIDE,
    extra={"crates/consumer/src/unused.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)

# P1-9: target-atom cfg truth in static macro-export analysis.
rf_check(
    "cfg unix module shadow passes",
    '#[cfg(unix)]\nmod common;\ninclude!("../../../outside.rs");\n',
    None,
    extra={"crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)
rf_check(
    "cfg impossible target_os shadow fails",
    '#[cfg(target_os = "not_a_real_os")]\nmod common;\ninclude!("../../../outside.rs");\n',
    OUTSIDE,
    extra={"crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)
rf_check(
    "cfg unix macro_export in module passes",
    'mod common;\ninclude!("../../../outside.rs");\n',
    None,
    extra={
        "crates/consumer/tests/common.rs": "#[cfg(unix)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"
    },
)

# P1-10: cfg_attr(test, path = ...) module candidates.
rf_check(
    "cfg_attr test path module shadow",
    '#[cfg_attr(test, path = "shared/inc.rs")]\nmod common;\ninclude!("../../../outside.rs");\n',
    None,
    required=True,
    extra={"crates/consumer/tests/shared/inc.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)

# P2-11: feature-gated exports in non-target module files keep their target feature set.
check(
    "module file default feature shadow",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(
        features='default = ["x"]\nx = []\n',
        extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n',
    ),
    extra={
        "crates/consumer/tests/t.rs": '#[cfg(feature = "x")]\nmod common;\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/common/mod.rs": '#[cfg(feature = "x")]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n',
    },
)

# P2-12: no-default-features configuration must observe default-feature shadows disappearing.
check(
    "no-default-feature shadow exposes include",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(features='default = ["shadow"]\nshadow = []\n'),
    extra={
        "crates/consumer/src/lib.rs": '#[cfg(feature = "shadow")]\nmod common;\ninclude!("../../../outside.rs");\npub fn lib() {}\n',
        "crates/consumer/src/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)

print("round13 adversarial review fixtures passed")
