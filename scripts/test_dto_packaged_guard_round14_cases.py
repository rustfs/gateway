#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-14 regression fixtures for the DTO package-boundary guard.

Covers the twelfth adversarial review round: root-scoped `macro_export` shadow assignment,
crate-root vs submodule shadow visibility, per-root features/polarity/custom roots, path-mounted
submodule directories, cfg_attr path reexport candidates, module-relative use resolution,
String-builder proc-macro synthesis, benign attributed string heuristics, and own-package scoping
for crate-relative proc-macro invocations.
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
PROC_PUSHSTR = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    let mut s = String::from("#");\n'
    '    s.push_str("[path = \\"../../../outside.rs\\"] mod pwn;");\n'
    '    s.parse().expect("ok")\n}\n'
)
PROC_BENIGN_MSG = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"compile_error!("expected #[inject] on an item, not a mod block {}");"#.parse().expect("ok")\n}\n'
)
PROC_FORMAT_PARSE_SINK = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(input: TokenStream) -> TokenStream {\n"
    "    let name = input.to_string();\n"
    '    format!("compile_error!(\\"unknown option #[{}]\\");", name).parse().expect("ok")\n}\n'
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
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r14-") as directory:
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
RF_HELPER = 'fixture-helper = { path = "../helper" }\n'

# P1-1/P1-2: roots do not share shadow sets; crate-root macro_export is not unqualified in submodules.
check(
    "cross-root macro export union",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[test]]\nname = "a"\npath = "tests/a.rs"\n'),
    extra={
        "crates/consumer/tests/a.rs": '#[path = "b.rs"]\nmod b;\n#[path = "g.rs"]\nmod g;\n',
        "crates/consumer/tests/b.rs": 'include!("../../../outside.rs");\n',
        "crates/consumer/tests/g.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)
check(
    "submodule does not see crate-root macro export shadow",
    "pub fn lib() {}\n",
    OUTSIDE,
    manifest_text=manifest(extra_targets='[[test]]\nname = "t"\npath = "tests/t.rs"\n'),
    extra={
        "crates/consumer/tests/t.rs": "mod common;\nmod sub;\n",
        "crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
        "crates/consumer/tests/sub.rs": 'include!("../../../outside.rs");\n',
    },
)

# P1-3/P1-4/P1-5: cfg_attr path reexports, relative module uses, path-mounted submodule dirs.
rf_check(
    "cfg_attr path default module reexport",
    "fixture_helper::m::inject!();\n",
    PROC_MSG,
    deps=RF_HELPER,
    helper_lib='#[cfg_attr(test, path = "other.rs")]\npub mod m;\n',
    extra={
        "crates/helper/src/m.rs": "pub use fixture_proc::inject;\n",
        "crates/helper/src/other.rs": "pub fn other() {}\n",
    },
)
rf_check(
    "cfg_attr any path default module reexport",
    "fixture_helper::m::inject!();\n",
    PROC_MSG,
    deps=RF_HELPER,
    helper_lib='#[cfg_attr(any(), path = "other.rs")]\npub mod m;\n',
    extra={
        "crates/helper/src/m.rs": "pub use fixture_proc::inject;\n",
        "crates/helper/src/other.rs": "pub fn other() {}\n",
    },
)
rf_check(
    "module-relative bare use reexport",
    "fixture_helper::m::inject!();\n",
    PROC_MSG,
    deps=RF_HELPER,
    helper_lib="pub mod m;\n",
    extra={
        "crates/helper/src/m.rs": "mod inner;\npub use inner::inject;\n",
        "crates/helper/src/m/inner.rs": "pub use fixture_proc::inject;\n",
    },
)
rf_check(
    "path-mounted submodule reexport",
    "fixture_helper::inject!();\n",
    PROC_MSG,
    deps=RF_HELPER,
    helper_lib='#[path = "shared/m.rs"]\npub mod m;\npub use m::inner::inject;\n',
    extra={
        "crates/helper/src/shared/m.rs": "pub mod inner;\n",
        "crates/helper/src/shared/inner.rs": "pub use fixture_proc::inject;\n",
    },
)
rf_check(
    "path-mounted submodule shadow",
    '#[path = "../src/shared/m.rs"]\nmod m;\ninclude!("../../../outside.rs");\n',
    None,
    extra={
        "crates/consumer/src/shared/m.rs": "mod inner;\n",
        "crates/consumer/src/shared/inner.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)

# P2-6/P2-7: per-root feature/polarity export evaluation.
check(
    "feature intersection across required-feature targets",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(
        features="default = []\na = []\nb = []\n",
        extra_targets='[[test]]\nname = "ta"\npath = "tests/ta.rs"\nrequired-features = ["a"]\n'
        '[[test]]\nname = "tb"\npath = "tests/tb.rs"\nrequired-features = ["b"]\n',
    ),
    extra={
        "crates/consumer/src/lib.rs": "mod common;\npub fn lib() {}\n",
        "crates/consumer/src/common.rs": '#[cfg(feature = "a")]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n',
        "crates/consumer/tests/ta.rs": '#[path = "../src/common.rs"]\nmod common;\n'
        '#[cfg(feature = "a")]\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/tb.rs": '#[path = "../src/common.rs"]\nmod common;\n',
    },
)
rf_check(
    "cfg test module shadow in test harness",
    '#[path = "../src/common.rs"]\nmod common;\n#[cfg(test)]\ninclude!("../../../outside.rs");\n',
    None,
    extra={
        "crates/consumer/src/common.rs": "#[cfg(test)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"
    },
)
check(
    "cfg test module shadow in example harness",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(
        extra_targets='[[example]]\nname = "e"\npath = "examples/e.rs"\nrequired-features = ["never_enabled"]\n',
    ),
    extra={
        "crates/consumer/src/common.rs": "#[cfg(test)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
        "crates/consumer/examples/e.rs": '#[path = "../src/common.rs"]\nmod common;\n'
        '#[cfg(test)]\ninclude!("../../../outside.rs");\nfn main() {}\n',
    },
)

# P1-8/P1-9: String builders and benign attributed messages.
rf_check(
    "proc push_str builder",
    "fixture_proc::inject!();\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib=PROC_PUSHSTR,
)
rf_check(
    "proc benign bracketed message",
    "fixture_proc::inject!();\n",
    None,
    proc_lib=PROC_BENIGN_MSG,
)
rf_check(
    "proc formatted bracketed placeholder at parse sink fails closed",
    "fixture_proc::inject!();\n",
    f"{PROC_MSG} `fixture_proc::inject`",
    proc_lib=PROC_FORMAT_PARSE_SINK,
)

# P2-10: custom test root path shape.
check(
    "custom test root path",
    "pub fn lib() {}\n",
    None,
    manifest_text=manifest(extra_targets='[[test]]\nname = "bar"\npath = "tests/foo/bar.rs"\n'),
    extra={
        "crates/consumer/tests/foo/bar.rs": 'mod common;\ninclude!("../../../../outside.rs");\n',
        "crates/consumer/tests/foo/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)

# P2-11: crate:: local macro is not a dependency proc macro of the same name.
check(
    "crate local macro not dependency proc macro",
    "#[macro_export]\nmacro_rules! inject { () => { let _ = 1; }; }\n\
     pub fn lib() { crate::inject!(); }\n",
    None,
)

print("round14 adversarial review fixtures passed")
