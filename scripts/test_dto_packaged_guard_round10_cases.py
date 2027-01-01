#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-10 regression fixtures for the DTO package-boundary guard.

Covers the eighth adversarial review round: empty `#[macro_use]` modules, compilation-unit-scoped
`macro_export` shadows, proc-macro synthesis in constants and split strings, prefixed/reordered/
`#[macro_use] extern crate`/reexported proc-macro invocations, `cfg(test)` alias and example build
polarity, sibling/super/module-renamed include aliases, and proc-macro crate test strings.
"""
from functools import partial

from dto_guard_fixture_lib import PROC_SYNTH, build_xtask, check_packaged_plain, manifest, rf_check_fixture, rf_manifest as _rf_manifest


xtask = build_xtask()


rf_manifest = partial(_rf_manifest, required=True)
check = partial(check_packaged_plain, xtask, prefix="gateway-dto-r10-", default_proc_lib=PROC_SYNTH)
rf_check = partial(rf_check_fixture, check, rf_manifest)


PROC_SAFE = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn safe(input: TokenStream) -> TokenStream { input }\n"
)
PROC_SYNTH_MULTI = (
    "use proc_macro::TokenStream;\n"
    'const BODY: &str = r#"#[path = "../../../outside.rs"] mod pwn;"#;\n'
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n"
    "#[proc_macro_derive(MyDerive)]\n"
    "pub fn helper(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n"
)
PROC_CONST = (
    "use proc_macro::TokenStream;\n"
    'const BODY: &str = r#"#[path = "../../../outside.rs"] mod pwn;"#;\n'
    "#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n"
)
PROC_SPLIT = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    format!("#[{}{} = \\"{}\\"] mod pwn;", "path", "", "../../../outside.rs").parse().expect("ok")\n}\n'
)
PROC_TEST_STRING = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn safe(input: TokenStream) -> TokenStream { input }\n"
    "#[cfg(test)]\nmod tests {\n"
    '    #[test]\n    fn marker() { assert!(r#"#[path = "../../outside.rs"]"#.contains("path")); }\n}\n'
)


# P1-1: an empty #[macro_use] module must not disable builtin include detection.
rf_check(
    "empty macro_use module",
    '#[macro_use]\nmod empty;\ninclude!("../../../outside.rs");\npub fn use_it() { let _ = outside(); }\n',
    "outside crate directory crates/consumer",
    extra={"crates/consumer/tests/empty.rs": "pub fn helper() {}\n"},
)

# P1-2: macro_export shadows are scoped to their compilation unit.
check(
    "lib macro_export include does not shadow integration test",
    "#[macro_export]\nmacro_rules! include { () => {}; }\npub fn lib() {}\n",
    "outside crate directory crates/consumer",
    manifest_text=rf_manifest(),
    extra={"crates/consumer/tests/t.rs": 'include!("../../../outside.rs");\n'},
)
rf_check(
    "sibling test macro_export does not shadow another test",
    'include!("../../../outside.rs");\n',
    "outside crate directory crates/consumer",
    extra={"crates/consumer/tests/a.rs": "#[macro_export]\nmacro_rules! include { () => {}; }\n"},
)
check(
    "lib macro_export concat does not poison valid test concat",
    '#[macro_export]\nmacro_rules! concat { ($($t:tt)*) => { "" }; }\npub fn lib() {}\n',
    None,
    manifest_text=rf_manifest(),
    extra={
        "crates/consumer/tests/t.rs": 'include!(concat!("../src/inside.rs"));\n',
        "crates/consumer/src/inside.rs": "pub fn inside() {}\n",
    },
)
rf_check(
    "sibling test concat export does not poison valid test concat",
    'include!(concat!("../src/inside.rs"));\n',
    None,
    extra={
        "crates/consumer/tests/a.rs": "#[macro_export]\nmacro_rules! concat { ($($t:tt)*) => { \"\" }; }\n",
        "crates/consumer/src/inside.rs": "pub fn inside() {}\n",
    },
)
check(
    "lib macro_export include_str does not shadow test data include",
    "#[macro_export]\nmacro_rules! include_str { ($($t:tt)*) => { \"\" }; }\npub fn lib() {}\n",
    "outside crate directory crates/consumer",
    manifest_text=rf_manifest(),
    extra={"crates/consumer/tests/t.rs": 'pub const D: &str = include_str!("../../../outside.rs");\n'},
)

# P1-3: risky workspace proc-macro bodies in constants and split strings.
for name, proc_lib in (("proc const body", PROC_CONST), ("proc split string body", PROC_SPLIT)):
    rf_check(
        name,
        "fixture_proc::inject!();\n",
        "invokes workspace proc macro `fixture_proc::inject`",
        proc_lib=proc_lib,
    )

# P1-4: proc-macro invocation syntax, ordering, macro_use, and reexports.
PROC_MSG = "invokes workspace proc macro"
for name, test_source in (
    ("proc leading colon", "::fixture_proc::inject!();\n"),
    ("proc crate colon", "extern crate fixture_proc;\ncrate::fixture_proc::inject!();\n"),
    ("proc self colon", "extern crate fixture_proc;\nself::fixture_proc::inject!();\n"),
):
    rf_check(name, test_source, PROC_MSG)
rf_check(
    "proc macro_use extern crate function",
    "#[macro_use]\nextern crate fixture_proc;\ninject!();\n",
    PROC_MSG,
)
rf_check(
    "proc macro_use extern crate derive",
    "#[macro_use]\nextern crate fixture_proc;\n#[derive(MyDerive)]\nstruct S;\n",
    PROC_MSG,
    proc_lib=PROC_SYNTH_MULTI,
)
rf_check(
    "proc use order alias",
    "use fp::inject;\nuse fixture_proc as fp;\ninject!();\n",
    PROC_MSG,
)
rf_check(
    "proc use order glob",
    "use fp::*;\nuse fixture_proc as fp;\ninject!();\n",
    PROC_MSG,
)
rf_check(
    "proc helper reexport",
    "fixture_helper::inject!();\n",
    "invokes workspace proc macro `fixture_helper::inject`",
    deps='fixture-helper = { path = "../helper" }\n',
    helper_lib="pub use fixture_proc::inject;\n",
)
check(
    "proc own lib reexport",
    "pub use fixture_proc::inject;\npub fn lib() {}\n",
    "invokes workspace proc macro `fixture_consumer::inject`",
    manifest_text=rf_manifest(),
    extra={"crates/consumer/tests/t.rs": "fixture_consumer::inject!();\n"},
)

# P1-5: cfg(test)-gated include aliases in integration tests and support sources.
rf_check(
    "cfg test alias in excluded test",
    '#[cfg(test)]\nuse std::include as inc;\n#[cfg(test)]\ninc!("../../../outside.rs");\npub fn use_it() { outside(); }\n',
    "outside crate directory crates/consumer",
)
rf_check(
    "cfg test alias in support source",
    '#[path = "../../../fuzz/support/shared.rs"]\nmod shared;\n',
    "outside crate directory",
    extra={
        "fuzz/support/shared.rs": (
            '#[cfg(test)]\nuse std::include as inc;\n#[cfg(test)]\ninc!("../../outside.rs");\npub fn use_it() { outside(); }\n'
        )
    },
)

# P2-6: sibling/super/module-renamed include aliases, and valid data include controls.
rf_check(
    "nested super module reexport",
    "mod m { pub use std::include as myinclude; }\nmod k { pub use super::m::myinclude; }\n"
    'use k::myinclude;\nmyinclude!("../../../outside.rs");\n',
    "outside crate directory crates/consumer",
)
rf_check(
    "module rename reexport in test",
    "mod m { pub use std::include as myinclude; }\nuse m as n;\nuse n::myinclude;\n"
    'myinclude!("../../../outside.rs");\n',
    "outside crate directory crates/consumer",
)
rf_check(
    "crate qualified module invoke",
    "mod m { pub use std::include as myinclude; }\nmod k { pub use super::m::myinclude; }\n"
    'crate::k::myinclude!("../../../outside.rs");\n',
    "outside crate directory crates/consumer",
)
check(
    "lib module rename reexport",
    "pub mod m { pub use std::include as myinclude; }\npub use m as n;\npub fn lib() {}\n",
    "outside crate directory crates/consumer",
    manifest_text=rf_manifest(),
    extra={"crates/consumer/tests/t.rs": 'use fixture_consumer::n::myinclude;\nmyinclude!("../../../outside.rs");\n'},
)
check(
    "module sibling include_str data passes",
    "mod m { pub use std::include_str as s; }\nmod k { pub use super::m::s; }\n"
    'pub const D: &str = k::s!("../../../data.txt");\n',
    None,
)
check(
    "out-of-line sibling include_str data passes",
    'mod m;\nmod k;\npub const D: &str = k::s!("../../../data.txt");\n',
    None,
    extra={
        "crates/consumer/src/m.rs": "pub use std::include_str as s;\n",
        "crates/consumer/src/k.rs": "pub use super::m::s;\n",
    },
)

# P2-7: examples compile under both normal and test-harness cfg(test) polarities.
EXAMPLE_MANIFEST = manifest(
    extra_targets='[[example]]\nname = "e"\npath = "examples/e.rs"\nrequired-features = ["never_enabled"]\n',
)
check(
    "required-features example cfg not test",
    "pub fn lib() {}\n",
    "outside crate directory crates/consumer",
    manifest_text=EXAMPLE_MANIFEST,
    extra={"crates/consumer/examples/e.rs": '#[cfg(not(test))]\ninclude!("../../../outside.rs");\nfn main() { outside(); }\n'},
)
check(
    "normal example cfg test branch is live under test harness",
    "pub fn lib() {}\n",
    "outside crate directory crates/consumer",
    manifest_text=manifest(extra_targets='[[example]]\nname = "e"\npath = "examples/e.rs"\n'),
    extra={"crates/consumer/examples/e.rs": '#[cfg(test)]\ninclude!("../../../outside.rs");\nfn main() {}\n'},
)

# P3-1: a proc-macro crate's cfg(test) string must not mark safe exports dangerous.
check(
    "proc test string does not mark safe macro dangerous",
    "fixture_proc::safe!(const _: () = (););\n",
    None,
    proc_lib=PROC_TEST_STRING,
)

print("round10 adversarial review fixtures passed")
