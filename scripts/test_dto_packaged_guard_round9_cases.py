#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-9 regression fixtures for the DTO package-boundary guard.

Covers the seventh adversarial review round and the PR #1991 scanner lessons: repetition fragment
backtracking, Rust 2024 precise-capture `use<...>` scanning, workspace proc-macro path synthesis
through renames and aliases, excluded-test alias resolution (out-of-line modules, self/crate/grouped
reexports, prelude globs, lib renames, `extern crate`, include! fragments, cross-crate reexports),
raw include alias/shadow/data/include_str evaluation, support macro_rules alias bodies, support macro
fact isolation, trusted template aliases and renamed dependencies, `[profile]` dotted/inline tables,
support data ownership in build dep-info, and climb-out-of-crate includes.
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


RF = (
    '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "{edition}"\n'
    "[features]\nnever_enabled = []\n[dependencies]\nfixture-proc = {{ path = \"../proc\" }}\n{deps}"
    '[[test]]\nname = "t"\npath = "tests/t.rs"\nrequired-features = ["never_enabled"]\n'
)

PROC_SYNTH = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
    '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
)
PROC_PARSE_QUOTE = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn parse_quote(_input: TokenStream) -> TokenStream {\n"
    '    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("ok")\n}\n'
)
PROC_SAFE_QUOTE = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn quote(input: TokenStream) -> TokenStream {\n"
    "    input\n}\n"
)
PROC_SAFE_SPANNED = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn quote_spanned(_input: TokenStream) -> TokenStream {\n"
    '    "const _: () = ();".parse().expect("ok")\n}\n'
)
PROC_SAFE_SYN = (
    "use proc_macro::TokenStream;\n#[proc_macro]\npub fn parse_quote(_input: TokenStream) -> TokenStream {\n"
    '    "const _: () = ();".parse().expect("ok")\n}\n'
)


def write_repo(base: Path, consumer_lib: str, manifest=None, extra=None, proc_lib=None,
               third_crate=None, ext=None, workspace_manifest_extra=None):
    repo = base / "repo"
    (repo / "crates/proc/src").mkdir(parents=True)
    (repo / "crates/consumer/src").mkdir(parents=True)
    (repo / "crates/types/src").mkdir(parents=True)
    (repo / "crates/helper/src").mkdir(parents=True)
    (repo / "generated/dto").mkdir(parents=True)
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
    )
    (repo / "crates/helper/src/lib.rs").write_text(third_crate or "pub fn helper() {}\n")
    members = '["crates/proc", "crates/consumer", "crates/types", "crates/helper"]'
    (repo / "Cargo.toml").write_text(
        f'[workspace]\nmembers = {members}\nresolver = "2"\n' + (workspace_manifest_extra or "")
    )
    (repo / "crates/proc/Cargo.toml").write_text(
        '[package]\nname = "fixture-proc"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    )
    (repo / "crates/proc/src/lib.rs").write_text(proc_lib or (
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        '    r#"const _: () = ();"#.parse().expect("ok")\n}\n'
    ))
    (repo / "crates/consumer/Cargo.toml").write_text(manifest or (
        '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n'
        '[dependencies]\nfixture-proc = { path = "../proc" }\n'
    ))
    (repo / "crates/consumer/src/lib.rs").write_text(consumer_lib)
    if extra:
        for relative, content in extra.items():
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    if ext:
        for relative, content in ext.items():
            path = base / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    return repo


def check(name, consumer_lib, expected, manifest=None, extra=None, proc_lib=None,
          third_crate=None, ext=None):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r9-") as directory:
        repo = write_repo(Path(directory), consumer_lib, manifest, extra, proc_lib, third_crate, ext)
        result = run_guard("check-dto-packaged-paths", repo)
        output = result.stdout + result.stderr
        if expected is None:
            assert result.returncode == 0, f"{name}: guard failed\n{output}"
        else:
            assert result.returncode != 0, f"{name}: guard unexpectedly passed\n{output}"
            assert expected in output, f"{name}: missing {expected!r} in\n{output}"


def rf_test(test_source, edition="2021", deps=""):
    manifest = RF.format(edition=edition, deps=deps)
    return manifest, {"crates/consumer/tests/t.rs": test_source}


# Finding 1: repetition backtracking selects the full fragment in excluded static scanning.
m, e = rf_test(
    "macro_rules! pick {\n"
    '    ($($t:ty)?) => { include_str!("../../../outside.rs") };\n'
    '    ($($t:tt)*) => { include_str!("../../../data.txt") };\n'
    "}\npick!(Vec<u8>);\n"
)
check("repetition type backtracking", "pub fn lib() {}\n", "outside crate directory crates/consumer",
      manifest=m, extra=e)

# Finding 2: Rust 2024 use<...> capture does not swallow aliases or root shadows.
m, e = rf_test(
    "fn f<'a>() -> impl Sized + use<'a> {}\n"
    "use std::include as myinclude;\n"
    'myinclude!("../../../outside.rs");\n',
    edition="2024",
)
check("use capture alias include", "pub fn lib() {}\n", "outside crate directory crates/consumer",
      manifest=m, extra=e)

manifest_syn = RF.format(
    edition="2024",
    deps='syn = { package = "fixture-proc", path = "../proc" }\n',
)
manifest_syn_lib = (
    '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n'
    "[dependencies]\nsyn = { package = \"fixture-proc\", path = \"../proc\" }\n"
)
repo_capture = {
    "crates/consumer/tests/t.rs": (
        "trait quote {}\nimpl quote for () {}\n"
        "fn f() -> impl Sized + use<> + quote { () }\n"
        "macro_rules! quote { ($($t:tt)*) => { syn::parse_quote! { $($t)* } }; }\n"
        'quote!(# cfg_attr @ (all()) path "../../../outside.rs" mod pwn;);\n'
    )
}
check("use capture root shadow token split", "pub fn lib() {}\n", "token-split attribute marker",
      manifest=manifest_syn, extra=repo_capture, proc_lib=PROC_PARSE_QUOTE)

# Finding 3: workspace proc-macro path synthesis in plain-token form, renames, and excluded tests.
check(
    "renamed proc macro plain invocation",
    "syn::parse_quote!(hello);\n",
    "invokes workspace proc macro `syn::parse_quote`",
    manifest=manifest_syn_lib,
    proc_lib=PROC_PARSE_QUOTE,
)
m, e = rf_test("fixture_proc::inject!();\n")
check("required-features proc macro invocation", "pub fn lib() {}\n",
      "invokes workspace proc macro `fixture_proc::inject`", manifest=m, extra=e, proc_lib=PROC_SYNTH)

# Finding 4: excluded test crate/reexport/include alias resolution.
ALIAS_TEST = 'use fixture_consumer::myinclude;\nmyinclude!("../../../outside.rs");\n'
g1_manifest, g1_extra = rf_test(ALIAS_TEST)
g1_extra["crates/consumer/src/m.rs"] = "pub use std::include as myinclude;\n"
check("out-of-line lib reexport", "pub mod m;\npub use m::myinclude;\n",
      "outside crate directory crates/consumer", manifest=g1_manifest, extra=g1_extra)

m, e = rf_test(ALIAS_TEST)
check("self lib reexport",
      "mod m { pub use std::include as myinclude; }\npub use self::m::myinclude;\n",
      "outside crate directory crates/consumer", manifest=m, extra=e)
m, e = rf_test(ALIAS_TEST)
check("crate lib reexport",
      "mod m { pub use std::include as myinclude; }\npub use crate::m::myinclude;\n",
      "outside crate directory crates/consumer", manifest=m, extra=e)

m, e = rf_test('use fixture_helper::myinclude;\nmyinclude!("../../../outside.rs");\n',
               deps='fixture-helper = { path = "../helper" }\n')
check("cross-crate reexport alias", "pub fn lib() {}\n",
      "outside crate directory crates/consumer", manifest=m, extra=e,
      third_crate="pub use std::include as myinclude;\n")

m, e = rf_test('include!("inc.rs");\nmyinclude!("../../../outside.rs");\n')
e["crates/consumer/tests/inc.rs"] = "use std::include as myinclude;\n"
check("include fragment alias", "pub fn lib() {}\n", "outside crate directory crates/consumer",
      manifest=m, extra=e)

m, e = rf_test('use weird::myinclude;\nmyinclude!("../../../outside.rs");\n')
m = m.replace('name = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n',
              'name = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nname = "weird"\n')
check("lib target name reexport", "pub use std::include as myinclude;\npub fn lib() {}\n",
      "outside crate directory crates/consumer", manifest=m, extra=e)

m, e = rf_test('extern crate fixture_consumer as fc;\nuse fc::myinclude;\nmyinclude!("../../../outside.rs");\n')
check("extern crate alias reexport", "pub use std::include as myinclude;\npub fn lib() {}\n",
      "outside crate directory crates/consumer", manifest=m, extra=e)

m, e = rf_test(ALIAS_TEST)
check("grouped crate reexport",
      'mod m { pub use std::include as myinclude; }\npub use crate::m::{myinclude};\n',
      "outside crate directory crates/consumer", manifest=m, extra=e)

m, e = rf_test(ALIAS_TEST)
e["crates/consumer/src/prelude.rs"] = "pub use std::include as myinclude;\n"
check("out-of-line prelude glob", "pub mod prelude;\npub use prelude::*;\n",
      "outside crate directory crates/consumer", manifest=m, extra=e)

# Finding 5: raw include evaluation and Rust-source data targets in excluded tests.
RAW_CASES = [
    ("concat alias", 'use std::concat as c;\ninclude!(c!("../../../", "outside.rs"));\n', "outside crate directory crates/consumer", None),
    ("concat shadow", 'macro_rules! concat { ($($t:tt)*) => { "../../../outside.rs" }; }\ninclude!(concat!());\n', "outside crate directory crates/consumer", None),
    ("env shadow", 'macro_rules! env { ($($t:tt)*) => { "../../../outside.rs" }; }\ninclude!(env!("X"));\n', "outside crate directory crates/consumer", None),
    ("nested concat alias", 'use std::concat as c;\ninclude!(c!("../../../", c!("out", "side.rs")));\n', "outside crate directory crates/consumer", None),
    ("concat env escape", 'include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../outside.rs"));\n', "outside the repository root", None),
    ("include_str rust source", 'pub const S: &str = include_str!("../../../outside.rs");\n', "outside crate directory crates/consumer", None),
    ("include_bytes rust source", 'pub const S: &[u8] = include_bytes!("../../../outside.rs");\n', "outside crate directory crates/consumer", None),
    ("include_str path", 'include!(include_str!("path.txt"));\n', "outside crate directory crates/consumer", {"crates/consumer/tests/path.txt": "../../../outside.rs"}),
    ("unresolved include env", 'include!(concat!(env!("HOME"), "/outside.rs"));\n', "cannot evaluate include! path expression", None),
    ("climb out and reenter", 'include!("../../consumer/src/inside.rs");\n', "climbs above crate directory crates/consumer", {"crates/consumer/src/inside.rs": "pub fn inside() {}\n"}),
]
for name, test_source, expected, extra_files in RAW_CASES:
    m, e = rf_test(test_source)
    if extra_files:
        e.update(extra_files)
    check(name, "pub fn lib() {}\n", expected, manifest=m, extra=e)

check("climb out of crate lib", 'include!("../../consumer/src/inside.rs");\n',
      "climbs above crate directory crates/consumer",
      extra={"crates/consumer/src/inside.rs": "pub fn inside() {}\n"})
check("climb out of crate path attribute",
      '#[path = "../../consumer/src/inside.rs"] mod inside;\n',
      "climbs above crate directory crates/consumer",
      extra={"crates/consumer/src/inside.rs": "pub fn inside() {}\n"})

# Finding 6: support macro_rules alias bodies expand in excluded tests.
SUPPORT_TEST = (
    "#[macro_use]\n#[path = \"../../../fuzz/support/shared.rs\"]\nmod shared;\n"
    'load!("../../../outside.rs");\n'
)
for name, test_source, support_source in [
    ("support alias in body", SUPPORT_TEST,
     'macro_rules! load { ($p:literal) => { use std::include as i; i!($p); }; }\n'),
    ("support alias at call site",
     'use std::include as myinclude;\n' + SUPPORT_TEST,
     'macro_rules! load { ($p:literal) => { myinclude!($p); }; }\n'),
    ("support std alias at call site",
     'use std as s;\n' + SUPPORT_TEST,
     'macro_rules! load { ($p:literal) => { s::include!($p); }; }\n'),
    ("support include_str macro",
     '#[macro_use]\n#[path = "../../../fuzz/support/shared.rs"]\nmod shared;\n'
     'pub const D: &str = load!("../../../outside.rs");\n',
     'macro_rules! load { ($p:literal) => { include_str!($p); }; }\n'),
]:
    m, e = rf_test(test_source)
    e["fuzz/support/shared.rs"] = support_source
    check(name, "pub fn lib() {}\n", "outside crate directory crates/consumer", manifest=m, extra=e)

# Finding 7: support macro guard facts do not leak into crate plans.
ext_quote = {
    "ext_quote/Cargo.toml": (
        '[package]\nname = "quote"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    ),
    "ext_quote/src/lib.rs": PROC_SAFE_QUOTE,
}
manifest_quote = (
    '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n'
    '[dependencies]\nfixture-proc = { path = "../proc" }\nquote = { path = "../../../ext_quote" }\n'
)
check("support quote comment glob no leak",
      "use quote::quote as q;\nfn f() { let x = 1; let _ = q!(#x); }\n",
      None, manifest=manifest_quote,
      extra={"fuzz/support/shared.rs": "//! A quoted header.\nuse super::*;\npub fn helper() {}\n"},
      ext=ext_quote)
check("support dispatch macro no leak",
      "pub fn lib() {}\n", None,
      extra={"fuzz/support/shared.rs": "macro_rules! dispatch { ($m:ident!) => { $m!(); }; }\n"})

# Finding 8: trusted template aliases, extern crate aliases, and renamed dependencies.
ext_template = {
    "ext_quote/Cargo.toml": (
        '[package]\nname = "quote"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    ),
    "ext_quote/src/lib.rs": PROC_SAFE_QUOTE + PROC_SAFE_SPANNED,
    "ext_evil/Cargo.toml": (
        '[package]\nname = "evil"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    ),
    "ext_evil/src/lib.rs": PROC_SAFE_QUOTE,
    "ext_syn/Cargo.toml": (
        '[package]\nname = "syn"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    ),
    "ext_syn/src/lib.rs": PROC_SAFE_SYN,
}
check("use std stringify alias", "use std::stringify;\npub const S: &str = stringify!(#x);\n", None)
check("use std stringify as s", "use std::stringify as s;\npub const S: &str = s!(#x);\n", None)
check("use core stringify", "use core::stringify;\npub const S: &str = stringify!(#x);\n", None)
check("use grouped std stringify", "use std::{stringify};\npub const S: &str = stringify!(#x);\n", None)
manifest_quote_evil = (
    '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n'
    "[dependencies]\nfixture-proc = { path = \"../proc\" }\n"
    'quote = { path = "../../../ext_quote" }\nevil = { path = "../../../ext_evil" }\n'
)
check("trusted plus untrusted alias",
      "use quote::quote as q;\nuse evil::quote as e;\nfn f() { let x = 1; let _ = q!(#x); }\n",
      None, manifest=manifest_quote_evil, ext=ext_template)
check("extern crate quote alias",
      "extern crate quote as q;\nfn f() { let x = 1; let _ = q::quote!(#x); }\n",
      None, manifest=manifest_quote, ext=ext_template)
check("extern crate quote",
      "extern crate quote;\nfn f() { let x = 1; let _ = quote::quote!(#x); }\n",
      None, manifest=manifest_quote, ext=ext_template)
check("quote root alias spanned",
      "use quote as q;\nfn f() { let x = 1; let _ = q::quote_spanned!(0 => #x); }\n",
      None, manifest=manifest_quote, ext=ext_template)
check("grouped self quote alias",
      "use quote::{self as q};\nfn f() { let x = 1; let _ = q::quote!(#x); }\n",
      None, manifest=manifest_quote, ext=ext_template)
manifest_renamed = (
    '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n'
    "[dependencies]\nfixture-proc = { path = \"../proc\" }\n"
    'pq = { package = "quote", path = "../../../ext_quote" }\n'
    'msyn = { package = "syn", path = "../../../ext_syn" }\n'
)
check("renamed quote dep alias",
      "use pq::quote as q;\nfn f() { let x = 1; let _ = q!(#x); }\n",
      None, manifest=manifest_renamed, ext=ext_template)
check("renamed syn dep alias",
      "use msyn::parse_quote as p;\nfn f() { let x = 1; let _ = p!(#x); }\n",
      None, manifest=manifest_renamed, ext=ext_template)

# Finding 10: [profile] dotted and inline tables are read from Cargo.toml.
with tempfile.TemporaryDirectory(prefix="gateway-dto-r9-profile-") as directory:
    base = Path(directory)
    repo = write_repo(
        base,
        '#[cfg(debug_assertions)] pub const D: &str = include_str!("../../../data.txt");\n',
    )
    (repo / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types"]\nresolver = "2"\n'
        "[profile]\ndev = { debug-assertions = false }\n"
    )
    result = run_guard("check-dto-packaged-paths", repo)
    assert result.returncode == 0, f"profile inline packaged paths:\n{result.stdout}{result.stderr}"
    target = base / "target"
    build = subprocess.run(
        ["cargo", "build", "--offline", "--manifest-path", str(repo / "Cargo.toml"), "--target-dir", str(target)],
        env=build_env, cwd=root, capture_output=True, text=True, timeout=180,
    )
    assert build.returncode == 0, build.stdout + build.stderr
    result = run_guard("check-dto-build-depinfo", repo, target / "debug/deps")
    assert result.returncode == 0, f"profile inline depinfo:\n{result.stdout}{result.stderr}"

# Finding 11: support sources participate in build dep-info with test-only data ownership.
with tempfile.TemporaryDirectory(prefix="gateway-dto-r9-support-") as directory:
    base = Path(directory)
    repo = write_repo(
        base,
        "pub fn lib() {}\n",
        extra={
            "fuzz/support/shared.rs": 'pub const D: &str = include_str!("../../data.txt");\n',
            "crates/consumer/tests/t.rs": (
                '#[path = "../../../fuzz/support/shared.rs"]\nmod shared;\n'
                '#[test]\nfn t() { assert_eq!(shared::D, "d\\n"); }\n'
            ),
        },
    )
    result = run_guard("check-dto-packaged-paths", repo)
    assert result.returncode == 0, f"support data packaged paths:\n{result.stdout}{result.stderr}"
    target = base / "target"
    build = subprocess.run(
        ["cargo", "test", "--offline", "--no-run", "--manifest-path", str(repo / "Cargo.toml"),
         "--target-dir", str(target)],
        env=build_env, cwd=root, capture_output=True, text=True, timeout=180,
    )
    assert build.returncode == 0, build.stdout + build.stderr
    result = run_guard("check-dto-build-depinfo", repo, target / "debug/deps")
    assert result.returncode == 0, f"support data depinfo:\n{result.stdout}{result.stderr}"

print("round9 adversarial review fixtures passed")
