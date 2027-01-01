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
from functools import partial

from dto_guard_fixture_lib import PROC_SYNTH, build_xtask, check_packaged_plain, manifest, rf_check_fixture, rf_manifest


xtask = build_xtask()


check = partial(check_packaged_plain, xtask, prefix="gateway-dto-r14-", default_proc_lib=PROC_SYNTH)
rf_check = partial(rf_check_fixture, check, rf_manifest)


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
