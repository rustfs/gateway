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
from functools import partial

from dto_guard_fixture_lib import PROC_SYNTH, build_xtask, check_packaged_plain, manifest, rf_check_fixture, rf_manifest


xtask = build_xtask()


check = partial(check_packaged_plain, xtask, prefix="gateway-dto-r13-", default_proc_lib=PROC_SYNTH)
rf_check = partial(rf_check_fixture, check, rf_manifest)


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

# P1-9: target-atom cfg truth in static macro-export analysis. A host-true target-cfg gate on an
# out-of-line `mod` declaration is absent on non-host targets, where the builtin include! loads the
# outside file, so fail closed (round 20 P1-1/F1).
rf_check(
    "cfg unix module shadow fails closed for non-host targets",
    '#[cfg(unix)]\nmod common;\ninclude!("../../../outside.rs");\n',
    OUTSIDE,
    extra={"crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)
rf_check(
    "cfg impossible target_os shadow fails",
    '#[cfg(target_os = "not_a_real_os")]\nmod common;\ninclude!("../../../outside.rs");\n',
    OUTSIDE,
    extra={"crates/consumer/tests/common.rs": "#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"},
)
# Round 19 P1-4: a host-true target-cfg-gated shadow macro is absent on non-host
# targets, where the builtin include! loads the outside file, so fail closed.
rf_check(
    "cfg unix macro_export in module fails closed for non-host targets",
    'mod common;\ninclude!("../../../outside.rs");\n',
    OUTSIDE,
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
