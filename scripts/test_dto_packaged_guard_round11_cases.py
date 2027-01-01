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
from functools import partial

from dto_guard_fixture_lib import PROC_SYNTH, build_xtask, check_packaged_plain, manifest, rf_check_fixture, rf_manifest as _rf_manifest


xtask = build_xtask()


rf_manifest = partial(_rf_manifest, required=True)
check = partial(check_packaged_plain, xtask, prefix="gateway-dto-r11-", default_proc_lib=PROC_SYNTH)
rf_check = partial(rf_check_fixture, check, rf_manifest)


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
