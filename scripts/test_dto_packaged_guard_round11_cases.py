#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-11 regression fixtures for the DTO package-boundary guard.

Covers the ninth adversarial review round: attribute/derive-only proc-macro invocations, split
format/byte-string/`include_str!`/module synthesis, glob and module-alias reexports, crate/self and
chained `use` resolutions, same-test-crate `macro_export` shadows, module-renamed include aliases,
build-polarity checks for proc-macro invocations in examples and integration tests, and benign
literal/marker controls.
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
PROC_SAFE = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn safe(input: TokenStream) -> TokenStream { input }\n"
)
PROC_ATTR_SYNTH = (
    "use proc_macro::TokenStream;\n#[proc_macro_attribute]\n"
    "pub fn inject(_attr: TokenStream, _item: TokenStream) -> TokenStream {\n"
    '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
)
PROC_DERIVE_SYNTH = (
    "use proc_macro::TokenStream;\n#[proc_macro_derive(MyDerive)]\n"
    "pub fn derive_it(_input: TokenStream) -> TokenStream {\n"
    '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
)
PROC_FMT_SPLIT_PATH = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    format!("#[pat{} = \\"{}\\"] {}d pwn;", "h", "../../../outside.rs", "mo").parse().expect("ok")\n}\n'
)
PROC_FMT_SPLIT_INCLUDE = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    format!("{}{}(\\"{}\\");", "incl", "ude!", "../../../outside.rs").parse().expect("ok")\n}\n'
)
PROC_BYTE_STRING = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    std::str::from_utf8(b"#[path = \\"../../../outside.rs\\"] mod pwn;").expect("utf8").parse().expect("ok")\n}\n'
)
PROC_INCLUDE_STR_TEMPLATE = (
    "use proc_macro::TokenStream;\n"
    'const TEMPLATE: &str = include_str!("template.txt");\n'
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    TEMPLATE.replace("__OUT__", "../../../outside.rs").parse().expect("ok")\n}\n'
)
PROC_SECOND_MODULE = (
    "use proc_macro::TokenStream;\nmod risky;\n"
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { risky::BODY.parse().expect(\"ok\") }\n"
)
PROC_SECOND_MODULE_RISKY = 'pub const BODY: &str = r#"#[path = "../../../outside.rs"] mod pwn;"#;\n'
PROC_INNER_CFG_TEST = (
    "use proc_macro::TokenStream;\nmod tests;\n"
    "#[proc_macro]\npub fn safe(input: TokenStream) -> TokenStream { input }\n"
)
TESTS_INNER_CFG_TEST = (
    "#![cfg(test)]\npub const A: &str = \"nothing\";\n"
    'pub const B: &str = r#"#[path = "../../outside.rs"] mod pwn;"#;\n'
)
PROC_BENIGN_CROSS = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn passthrough(input: TokenStream) -> TokenStream {\n"
    '    let _name = "include";\n    let _warn = "expected ! or ident";\n    input\n}\n'
)
PROC_BENIGN_ATTR = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn passthrough(input: TokenStream) -> TokenStream {\n"
    '    let _doc = "accepts #[attr] items";\n    let _err = "expected mod item";\n    input\n}\n'
)
PROC_BENIGN_PATH = (
    "use proc_macro::TokenStream;\nconst MSG: &str = \"set path = value\";\n"
    "#[proc_macro]\npub fn passthrough(input: TokenStream) -> TokenStream { let _ = MSG; input }\n"
)


def manifest(edition="2021", deps="", extra_targets="", lib_name=None):
    text = (
        f'[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "{edition}"\n'
        "[features]\nnever_enabled = []\n"
        f"[dependencies]\nfixture-proc = {{ path = \"../proc\" }}\n{deps}"
    )
    if lib_name:
        text += f'[lib]\nname = "{lib_name}"\n'
    return text + extra_targets


def rf_manifest(edition="2021", deps="", extra_targets=""):
    return manifest(
        edition,
        deps,
        '[[test]]\nname = "t"\npath = "tests/t.rs"\nrequired-features = ["never_enabled"]\n' + extra_targets,
    )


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
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r11-") as directory:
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


def rf_check(name, test_source, expected, extra=None, proc_lib=None, deps="", edition="2021", helper_lib=None):
    files = {"crates/consumer/tests/t.rs": test_source}
    if extra:
        files.update(extra)
    check(name, "pub fn lib() {}\n", expected, rf_manifest(edition, deps), files, proc_lib, helper_lib)


PROC_MSG = "invokes workspace proc macro"

# P1-1: attribute and derive-only proc-macro invocations outside test builds.
check(
    "attribute-only proc macro item",
    "#[fixture_proc::inject]\nfn item() {}\n",
    "invokes workspace proc macro `fixture_proc::inject`",
    proc_lib=PROC_ATTR_SYNTH,
)
check(
    "derive-only proc macro item",
    "#[derive(fixture_proc::MyDerive)]\nstruct S;\n",
    "invokes workspace proc macro `fixture_proc::MyDerive`",
    proc_lib=PROC_DERIVE_SYNTH,
)
check(
    "attribute macro_use extern crate",
    "#[macro_use]\nextern crate fixture_proc;\n#[inject]\nfn item() {}\n",
    "invokes workspace proc macro `inject`",
    proc_lib=PROC_ATTR_SYNTH,
)
check(
    "derive bare import",
    "use fixture_proc::MyDerive;\n#[derive(MyDerive)]\nstruct S;\n",
    "invokes workspace proc macro `MyDerive`",
    proc_lib=PROC_DERIVE_SYNTH,
)

# P1-2: split format, byte string, include_str! template, and out-of-line module synthesis.
for name, proc_lib, extra in (
    ("proc fmt split include", PROC_FMT_SPLIT_INCLUDE, None),
    ("proc fmt split path", PROC_FMT_SPLIT_PATH, None),
    ("proc byte string path", PROC_BYTE_STRING, None),
    (
        "proc include_str template",
        PROC_INCLUDE_STR_TEMPLATE,
        {"crates/proc/src/template.txt": '#[path = "__OUT__"] mod pwn;\n'},
    ),
    ("proc second module", PROC_SECOND_MODULE, {"crates/proc/src/risky.rs": PROC_SECOND_MODULE_RISKY}),
    (
        "proc second module cfg feature",
        PROC_SECOND_MODULE.replace("mod risky;", '#[cfg(feature = "unused")]\nmod risky;'),
        {"crates/proc/src/risky.rs": PROC_SECOND_MODULE_RISKY},
    ),
):
    rf_check(name, "fixture_proc::inject!();\n", f"{PROC_MSG} `fixture_proc::inject`", extra=extra, proc_lib=proc_lib)

# P1-3: reexport globs, inline modules, and module aliases.
RF_HELPER = 'fixture-helper = { path = "../helper" }\n'
for name, helper_lib, invocation in (
    ("helper glob reexport", "pub use fixture_proc::*;\n", "fixture_helper::inject!();\n"),
    (
        "helper inline module reexport",
        "pub mod m { pub use fixture_proc::inject; }\n",
        "fixture_helper::m::inject!();\n",
    ),
    ("helper crate alias", "pub use fixture_proc as fp;\n", "fixture_helper::fp::inject!();\n"),
):
    rf_check(
        name,
        invocation,
        "invokes workspace proc macro",
        deps=RF_HELPER,
        helper_lib=helper_lib,
    )
check(
    "consumer own glob reexport",
    "pub use fixture_proc::*;\npub fn lib() {}\n",
    "invokes workspace proc macro `fixture_consumer::inject`",
    manifest_text=rf_manifest(),
    extra={"crates/consumer/tests/t.rs": "fixture_consumer::inject!();\n"},
)
check(
    "consumer own inline module reexport",
    "pub mod m { pub use fixture_proc::inject; }\npub fn lib() {}\n",
    "invokes workspace proc macro `fixture_consumer::m::inject`",
    manifest_text=rf_manifest(),
    extra={"crates/consumer/tests/t.rs": "fixture_consumer::m::inject!();\n"},
)

# P1-4: crate/self/chained use resolution.
for name, test_source in (
    (
        "use crate extern crate alias",
        "extern crate fixture_proc;\nuse crate::fixture_proc::inject;\ninject!();\n",
    ),
    (
        "use crate extern crate rename",
        "extern crate fixture_proc;\nuse crate::fixture_proc as fp;\nfp::inject!();\n",
    ),
    (
        "use crate extern crate item alias",
        "extern crate fixture_proc;\nuse crate::fixture_proc::inject as i;\ni!();\n",
    ),
    ("use self extern crate", "extern crate fixture_proc;\nuse self::fixture_proc::inject;\ninject!();\n"),
    ("use chained alias", "use fixture_proc::inject as x;\nuse self::x as y;\ny!();\n"),
    (
        "use crate root import in module",
        "use fixture_proc::inject;\nmod m { use crate::inject; inject!(); }\n",
    ),
):
    rf_check(name, test_source, PROC_MSG)

# P2-5: same test-crate module macro_export is reachable without cross-unit leakage.
check(
    "same test module macro_export shadows include",
    "pub fn lib() {}\n",
    None,
    manifest_text=rf_manifest(),
    extra={
        "crates/consumer/tests/t.rs": 'mod common;\ninclude!("../../../outside.rs");\npub fn f() { outside(); }\n',
        "crates/consumer/tests/common/mod.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)
check(
    "same test macro_use module shadows include",
    "pub fn lib() {}\n",
    None,
    manifest_text=rf_manifest(),
    extra={
        "crates/consumer/tests/t.rs": '#[macro_use]\nmod common;\ninclude!("../../../outside.rs");\npub fn f() { outside(); }\n',
        "crates/consumer/tests/common.rs": "macro_rules! include { ($($t:tt)*) => {}; }\n",
    },
)

# P2-6: crate and nested module renames for include aliases.
rf_check(
    "crate module rename include alias",
    "mod m { pub use std::include as myinclude; }\nuse crate::m as n;\nuse n::myinclude;\n"
    'myinclude!("../../../outside.rs");\n',
    "outside crate directory crates/consumer",
)
rf_check(
    "nested module rename include alias",
    "mod a { pub mod b { pub use std::include as inc; } }\nuse a::b as c;\nuse c::inc;\n"
    'inc!("../../../outside.rs");\n',
    "outside crate directory crates/consumer",
)
check(
    "crate module rename include_str data passes",
    "mod m { pub use std::include_str as s; }\nuse crate::m as n;\nuse n::s;\n"
    'pub const D: &str = s!("../../../data.txt");\n',
    None,
)
check(
    "nested module rename include_str data passes",
    "mod a { pub mod b { pub use std::include_str as s; } }\nuse a::b as c;\nuse c::s;\n"
    'pub const D: &str = s!("../../../data.txt");\n',
    None,
)

# P2-7: proc-macro invocations follow the per-target test polarity.
EXAMPLE_MANIFEST = manifest(
    extra_targets='[[example]]\nname = "e"\npath = "examples/e.rs"\nrequired-features = ["never_enabled"]\n',
)
check(
    "example cfg test proc invocation is live under test harness",
    "pub fn lib() {}\n",
    "invokes workspace proc macro `fixture_proc::inject`",
    manifest_text=EXAMPLE_MANIFEST,
    extra={"crates/consumer/examples/e.rs": "#[cfg(test)]\nfixture_proc::inject!();\nfn main() {}\n"},
)
check(
    "example cfg not test proc invocation is live",
    "pub fn lib() {}\n",
    "invokes workspace proc macro `fixture_proc::inject`",
    manifest_text=EXAMPLE_MANIFEST,
    extra={"crates/consumer/examples/e.rs": "#[cfg(not(test))]\nfixture_proc::inject!();\nfn main() {}\n"},
)
check(
    "example cfg test proc attribute is live under test harness",
    "pub fn lib() {}\n",
    "invokes workspace proc macro `fixture_proc::inject`",
    manifest_text=EXAMPLE_MANIFEST,
    extra={"crates/consumer/examples/e.rs": "#[cfg(test)]\n#[fixture_proc::inject]\nfn item() {}\nfn main() {}\n"},
    proc_lib=PROC_ATTR_SYNTH,
)
check(
    "example cfg not test proc attribute is live",
    "pub fn lib() {}\n",
    "invokes workspace proc macro `fixture_proc::inject`",
    manifest_text=EXAMPLE_MANIFEST,
    extra={"crates/consumer/examples/e.rs": "#[cfg(not(test))]\n#[fixture_proc::inject]\nfn item() {}\nfn main() {}\n"},
    proc_lib=PROC_ATTR_SYNTH,
)
rf_check(
    "test cfg not test proc invocation is dead",
    "#[cfg(not(test))]\nfixture_proc::inject!();\n",
    None,
)
rf_check(
    "test cfg test proc invocation is live",
    "#[cfg(test)]\nfixture_proc::inject!();\n",
    "invokes workspace proc macro `fixture_proc::inject`",
)

# P2-8/P2-9: benign heuristics and file-level cfg(test) sources.
rf_check(
    "proc benign cross literals",
    "fixture_proc::passthrough!();\n",
    None,
    proc_lib=PROC_BENIGN_CROSS,
)
rf_check(
    "proc benign attribute words",
    "fixture_proc::passthrough!();\n",
    None,
    proc_lib=PROC_BENIGN_ATTR,
)
rf_check(
    "proc benign path constant",
    "fixture_proc::passthrough!();\n",
    None,
    proc_lib=PROC_BENIGN_PATH,
)
rf_check(
    "proc file-level cfg test module is dead",
    "fixture_proc::safe!(const _: () = (););\n",
    None,
    proc_lib=PROC_INNER_CFG_TEST,
    extra={"crates/proc/src/tests.rs": TESTS_INNER_CFG_TEST},
)
rf_check(
    "proc cfg test inline module is dead",
    "fixture_proc::safe!(const _: () = (););\n",
    None,
    proc_lib=PROC_SAFE
    + '#[cfg(test)]\nmod tests {\n    const M: &str = r#"#[path = "../../outside.rs"] mod pwn;"#;\n}\n',
)

print("round11 adversarial review fixtures passed")
