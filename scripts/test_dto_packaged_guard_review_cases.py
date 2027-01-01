#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed regression fixtures for the DTO package-boundary guard.

Covers macro path/include synthesis (rejected instead of modeled), nested cfg_attr normal-probe
activation, canonical Cargo.toml target paths through mounts, build dep-info include allowlist
hardening, stale dep-info failure, and standalone generated-source probing.
"""

import os
import subprocess
import tempfile
import time
from pathlib import Path

root = Path(__file__).resolve().parent.parent
workspace_manifest = root / "xtask/Cargo.toml"
target_dir = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")).resolve()
build_env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
subprocess.run(
    [
        "bash",
        str(root / "scripts/guard_cargo.sh"),
        "build",
        "--quiet",
        "--locked",
        "--manifest-path",
        str(workspace_manifest),
    ],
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


def assert_fails(result, diagnostic, context):
    output = result.stdout + result.stderr
    assert result.returncode == 1, f"{context}: expected exact rc=1 failure, got rc={result.returncode}\n{output}"
    assert diagnostic in output, f"{context}: missing {diagnostic!r}\n{output}"


def make_fixture(base: Path) -> Path:
    repo = base / "repo"
    crate = repo / "crates/types"
    core = repo / "crates/core"
    (crate / "src").mkdir(parents=True)
    (core / "src").mkdir(parents=True)
    (repo / "generated/dto").mkdir(parents=True)
    (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/types", "crates/core"]\nresolver = "2"\n')
    (crate / "Cargo.toml").write_text(
        "[package]\n"
        'name = "rustfs-gateway-types"\n'
        'version = "0.1.0"\n'
        'edition = "2024"\n'
        "publish = false\n"
        'description = "DTO guard fixture"\n'
        'license = "Apache-2.0"\n'
        "[features]\n"
        "extra = []\n"
    )
    (core / "Cargo.toml").write_text(
        "[package]\n"
        'name = "rustfs-gateway-core"\n'
        'version = "0.1.0"\n'
        'edition = "2024"\n'
        "publish = false\n"
        'description = "DTO guard fixture core"\n'
        'license = "Apache-2.0"\n'
        "[lib]\n"
        'path = "src/lib.rs"\n'
    )
    (core / "src/lib.rs").write_text("pub fn ok() {}\n")
    (repo / "outside.rs").write_text("pub fn outside() {}\n")
    (repo / "outside.txt").write_text("pub fn outside_data() {}\n")
    (repo / "generated/dto/flat.rs").write_text("pub struct Flat;\n")
    (crate / "generated").symlink_to("../../generated/dto")
    (core / "generated").symlink_to("../../generated")
    (crate / "src/lib.rs").write_text('#[path = "../generated/flat.rs"]\nmod flat;\npub use flat::Flat;\n')
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    return repo


def check_source_case(name, files, diagnostic, invariants_diagnostic=None):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-review-") as directory:
        repo = make_fixture(Path(directory))
        for relative, content in files.items():
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        assert_fails(run_guard("check-dto-packaged-paths", repo), diagnostic, name)
        if invariants_diagnostic is not None:
            assert_fails(run_guard("check-dto-packaged-invariants", repo), invariants_diagnostic, name)


# Fail-closed macro synthesis (findings P1-1, P1-5, P1-6).
macro_path_error = "path-producing attribute inside a macro_rules! body or macro invocation is not supported"
meta_attr_error = "a metavariable-built attribute in a macro_rules! body can attach to a module"
macro_cases = {
    "alias hijack of block-local macro_rules": {
        "crates/types/src/lib.rs": (
            "use std::include_str as load;\n"
            "fn f() {\n"
            "    macro_rules! load { () => { #[cfg(not(debug_assertions))] #[path = \"../../../outside.rs\"] mod pwn; }; }\n"
            "    load!();\n"
            "}\n"
        )
    },
    "cfg-gated mod duplicate macro_rules": {
        "crates/types/src/lib.rs": (
            "#[cfg(windows)]\n#[macro_use]\nmod a {\n"
            "    macro_rules! pm { () => { #[path = \"../../../outside.rs\"] mod pwn; }; }\n}\n"
            "#[cfg(not(windows))]\nmacro_rules! pm { () => {}; }\npm!();\n"
        )
    },
    "raw-ident duplicate macro_rules": {
        "crates/types/src/lib.rs": (
            "#[cfg(windows)]\nmacro_rules! r#pm { () => { #[path = \"../../../outside.rs\"] mod pwn; }; }\n"
            "#[cfg(not(windows))]\nmacro_rules! pm { () => {}; }\nr#pm!();\n"
        )
    },
    "cross-file macro-split cfg_attr": {
        "crates/types/src/lib.rs": (
            "#[macro_use]\nmod macros;\n"
            "wrap!(#[cfg_attr(windows, path = \"../../../outside.rs\")] mod platform;);\n"
        ),
        "crates/types/src/macros.rs": (
            "macro_rules! wrap {\n"
            "    ($($t:tt)*) => {\n"
            "        #[cfg_attr(unix, path = \"safe.rs\")]\n"
            "        $($t)*\n"
            "    };\n}\n"
        ),
        "crates/types/src/safe.rs": "pub fn safe() {}\n",
    },
    "raw-ident macro-split cfg_attr": {
        "crates/types/src/lib.rs": (
            "macro_rules! r#wrap {\n"
            "    ($($t:tt)*) => {\n"
            "        #[cfg_attr(unix, path = \"safe.rs\")]\n"
            "        $($t)*\n"
            "    };\n}\n"
            "wrap!(#[cfg_attr(windows, path = \"../../../outside.rs\")] mod platform;);\n"
        ),
        "crates/types/src/safe.rs": "pub fn safe() {}\n",
    },
    "aliased macro-split cfg_attr": {
        "crates/types/src/lib.rs": (
            "macro_rules! wrap {\n"
            "    ($($t:tt)*) => {\n"
            "        #[cfg_attr(unix, path = \"safe.rs\")]\n"
            "        $($t)*\n"
            "    };\n}\n"
            "use wrap as w;\n"
            "w!(#[cfg_attr(windows, path = \"../../../outside.rs\")] mod platform;);\n"
        ),
        "crates/types/src/safe.rs": "pub fn safe() {}\n",
    },
    "token-split macro cfg": {
        "crates/types/src/lib.rs": (
            "macro_rules! emit {\n"
            "    ($h:tt ($pred:ident) $name:ident $($t:tt)*) => { #[$name($pred)] $($t)* };\n}\n"
            "emit!(# (windows) cfg #[path = \"../../../outside.rs\"] mod pwn;);\n"
        )
    },
    "metavariable attribute not(unix)": {
        "crates/types/src/lib.rs": (
            "macro_rules! mk {\n"
            "    ($m:ident) => { #[$m(not(unix))] #[path = \"../../../outside.rs\"] mod pwn; };\n}\n"
            "mk!(cfg);\n"
        )
    },
    "non-comma macro separator": {
        "crates/types/src/lib.rs": (
            "macro_rules! guard {\n"
            "    ($m:ident => $p:meta) => { #[$m($p)] #[path = \"../../../outside.rs\"] mod pwn; };\n}\n"
            "guard!(cfg => not(unix));\n"
        )
    },
    "aliased attributed macro": {
        "crates/types/src/lib.rs": (
            "macro_rules! apply {\n"
            "    ($m:ident, $p:meta) => { #[$m($p)] #[path = \"../../../outside.rs\"] mod pwn; };\n}\n"
            "use apply as ap;\n"
            "ap!(cfg, not(unix));\n"
        )
    },
    "raw attributed macro": {
        "crates/types/src/lib.rs": (
            "macro_rules! r#apply {\n"
            "    ($m:ident, $p:meta) => { #[$m($p)] #[path = \"../../../outside.rs\"] mod pwn; };\n}\n"
            "apply!(cfg, not(unix));\n"
        )
    },
    "cross-file wrapper in token-free caller": {
        "crates/types/src/lib.rs": "#[macro_use]\nmod macros;\nwrap!(not(unix));\n",
        "crates/types/src/macros.rs": (
            "macro_rules! apply {\n"
            "    ($m:ident, $p:meta) => { #[$m($p)] #[path = \"../../../outside.rs\"] mod pwn; };\n}\n"
            "macro_rules! wrap { ($p:meta) => { apply!(cfg, $p); }; }\n"
        ),
    },
    "spliced bracket attribute before module": {
        "crates/types/src/lib.rs": (
            "macro_rules! emit { ($h:tt [$k:ident = $v:literal] mod $n:ident;) => { $h [$k = $v] mod $n; }; }\n"
            "emit!(# [path = \"../../../outside.rs\"] mod pwn;);\n"
        )
    },
}
for name, files in macro_cases.items():
    check_source_case(name, files, macro_path_error)

spliced = {"crates/types/src/lib.rs": macro_cases["spliced bracket attribute before module"]["crates/types/src/lib.rs"]}
check_source_case("spliced bracket meta attribute", spliced, meta_attr_error)

cross_file_spliced = {
    "crates/types/src/lib.rs": (
        "#[macro_use]\nmod macros;\nemit!(# [path = \"../../../outside.rs\"] mod pwn;);\n"
    ),
    "crates/types/src/macros.rs": (
        "macro_rules! emit { ($h:tt [$k:ident = $v:literal] mod $n:ident;) => { $h [$k = $v] mod $n; }; }\n"
    ),
}
check_source_case("cross-file spliced bracket meta attribute", cross_file_spliced, meta_attr_error)

token_split = {
    "crates/types/src/lib.rs": (
        "macro_rules! m {\n"
        "    ($h:tt $name:ident ($p:meta) $k:ident $v:literal $($t:tt)*) => {\n"
        "        $h [ $name ($p, $k = $v) ] $($t)*\n"
        "    };\n}\n"
        "m!(# cfg_attr (not(unix)) path \"../../../outside.rs\" mod pwn;);\n"
    )
}
check_source_case(
    "token-split attribute marker",
    token_split,
    "token-split attribute marker inside a macro_rules! body or macro invocation is not supported",
)

# Numeric and string literal suffixes absorb the following `r`; the quoted text is a
# cooked string, not a raw string, so escaped quotes must not swallow later tokens.
check_source_case(
    "literal suffix numeric include",
    {
        "crates/types/src/lib.rs": (
            "macro_rules! noop { ($($t:tt)*) => {}; }\n"
            "noop!(123r\"a\\\"b\" include!(\"../../../outside.rs\"));\n"
        )
    },
    "include! inside a macro_rules! body or macro invocation is not supported",
)
check_source_case(
    "literal suffix string include",
    {
        "crates/types/src/lib.rs": (
            "macro_rules! noop { ($($t:tt)*) => {}; }\n"
            "noop!(\"a\"r\"b\\\"c\" include!(\"../../../outside.rs\"));\n"
        )
    },
    "include! inside a macro_rules! body or macro invocation is not supported",
)
check_source_case(
    "literal suffix token split",
    {
        "crates/types/src/lib.rs": (
            "macro_rules! noop { ($($t:tt)*) => {}; }\n"
            "noop!(123r\"a\\\"b\" # foo);\n"
        )
    },
    "token-split attribute marker inside a macro_rules! body or macro invocation is not supported",
)
check_source_case(
    "literal suffix token split in excluded test",
    {
        "crates/types/tests/sneaky.rs": (
            "const A: &str = 123r\"a\\\"b\";\n"
            "emit!(# foo);\n"
            "const B: &str = \"\";\n"
        )
    },
    "token-split attribute marker inside a macro_rules! body or macro invocation is not supported",
)
check_source_case(
    "literal suffix cross-file path attribute",
    {
        "crates/types/src/lib.rs": (
            "#[macro_use]\nmod macros;\n"
            "m!(123r\"a\\\"b\" #[path = \"../../../outside.rs\"] mod pwn {});\n"
        ),
        "crates/types/src/macros.rs": "macro_rules! m { ($($t:tt)*) => {}; }\n",
    },
    macro_path_error,
)
with tempfile.TemporaryDirectory(prefix="gateway-dto-review-") as directory:
    repo = make_fixture(Path(directory))
    (repo / "crates/types/src/lib.rs").write_text(
        "#[macro_use]\nmod macros;\n"
        "macro_rules! dummy { () => { 123r\"a\\\"b\" }; }\n"
        "foo!();\n"
    )
    (repo / "crates/types/src/macros.rs").write_text(
        "macro_rules! foo { () => { const S: &str = include_str!(\"data.txt\"); }; }\n"
    )
    (repo / "crates/types/src/data.txt").write_text("hello\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    result = run_guard("check-dto-packaged-paths", repo)
    assert result.returncode == 0, f"literal suffix false positive:\n{result.stdout}{result.stderr}"

# Nested cfg_attr gating the module on not(test) must still run the normal probe pass.
check_source_case(
    "nested cfg_attr normal probe",
    {
        "crates/types/src/lib.rs": (
            "#[cfg_attr(all(), cfg(all(not(test), not(debug_assertions))))]\n"
            '#[path = "../tests/clean.rs"]\nmod sneaky;\n'
        ),
        "crates/types/tests/clean.rs": '#[path = "../../../outside.rs"] mod pwn;\n',
    },
    "outside crate directory crates/types",
)

# Cargo.toml target sources are canonicalized through mounts.
check_source_case(
    "cargo target path through generated mount",
    {
        "crates/core/Cargo.toml": (
            "[package]\n"
            'name = "rustfs-gateway-core"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n'
            "publish = false\n"
            'description = "DTO guard fixture core"\n'
            'license = "Apache-2.0"\n'
            "[lib]\n"
            'path = "generated/dto/flat.rs"\n'
        )
    },
    "resolves to generated/dto/flat.rs, outside crate directory crates/core",
    invariants_diagnostic="resolves to generated/dto/flat.rs, outside crate directory crates/core",
)

# Standalone generated probes cover plain out-of-line modules and aliased include!.
check_source_case(
    "standalone generated mod child",
    {
        "generated/unused.rs": "mod child;\n",
        "generated/child.rs": '#[path = "../outside.rs"] mod pwn;\n',
    },
    "outside crate directory generated",
)
check_source_case(
    "standalone generated aliased include",
    {"generated/unused.rs": 'use std::include as inc;\ninc!("../outside.rs");\n'},
    "outside crate directory generated",
)

# Workspace packages outside the audited crates/ tree fail closed.
with tempfile.TemporaryDirectory(prefix="gateway-dto-review-") as directory:
    repo = make_fixture(Path(directory))
    (repo / "evil/src").mkdir(parents=True)
    (repo / "evil/Cargo.toml").write_text(
        "[package]\nname = \"evil\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n"
    )
    (repo / "evil/src/lib.rs").write_text('#[path = "../../outside.rs"] mod pwn;\n')
    (repo / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/types", "crates/core", "evil"]\nresolver = "2"\n'
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    assert_fails(
        run_guard("check-dto-packaged-paths", repo),
        "outside the audited crates/ tree",
        "workspace member outside crates/",
    )
    assert_fails(
        run_guard("check-dto-packaged-invariants", repo),
        "outside the audited crates/ tree",
        "workspace member outside crates/ (invariants)",
    )

# A staged deletion still describes a file tracked at HEAD that the package must contain.
with tempfile.TemporaryDirectory(prefix="gateway-dto-review-") as directory:
    repo = make_fixture(Path(directory))
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base"],
        check=True,
    )
    (repo / "generated/dto/flat.rs").unlink()
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    assert_fails(
        run_guard("check-dto-packaged-paths", repo),
        "cargo package -p rustfs-gateway-types omits generated/flat.rs",
        "staged omitted generated dto",
    )
    assert_fails(
        run_guard("check-dto-packaged-invariants", repo),
        "cargo package -p rustfs-gateway-types omits generated/flat.rs",
        "staged omitted generated dto (invariants)",
    )

# Implicit out-of-line module resolution through an included generated file is a module dependency.
check_source_case(
    "implicit mod child through included generated file",
    {
        "generated/contract.rs": "pub fn contract() {}\n",
        "generated/indirect.rs": "mod contract;\n",
        "crates/types/src/lib.rs": (
            'include!("../../../generated/contract.rs");\n'
            'include!("../../../generated/indirect.rs");\n'
        ),
    },
    "loads generated/contract.rs as a path or module dependency",
)
check_source_case(
    "macro-synthesized module declaration in generated include",
    {
        "generated/contract.rs": "pub fn contract() {}\n",
        "generated/indirect.rs": (
            "macro_rules! load { ($n:ident) => { mod $n; }; }\n"
            "load!(contract);\n"
        ),
        "crates/types/src/lib.rs": (
            'include!("../../../generated/contract.rs");\n'
            'include!("../../../generated/indirect.rs");\n'
        ),
    },
    "out-of-line or macro-synthesized module declaration inside a macro_rules! body is not supported",
)


# Review findings: shebang normalization, nested cfg_attr activity, macro shadowing, and
# metavariable include synthesis.
check_source_case(
    "shebang blinds tokenizer",
    {
        "crates/types/src/lib.rs": (
            '#!/usr/bin/env "\n'
            '#[cfg(not(debug_assertions))]\n'
            '#[path = "../../../outside.rs"]\n'
            'mod pwn;\n'
        )
    },
    "loads outside.rs",
)
check_source_case(
    "nested cfg_attr activity inversion",
    {
        "crates/types/src/lib.rs": (
            '#[cfg_attr(all(), cfg_attr(test, doc = "x"), cfg(all(not(test), not(debug_assertions))))]\n'
            '#[path = "../../../outside.rs"]\n'
            'mod pwn;\n'
        )
    },
    "loads outside.rs",
)
check_source_case(
    "frontmatter blinds tokenizer",
    {
        "crates/types/src/lib.rs": "mod m;\n",
        "crates/types/src/m.rs": (
            '---\n'
            '"unterminated\n'
            '---\n'
            '#[cfg(not(test))]\n'
            '#[path = "../../../outside.rs"]\n'
            'mod pwn;\n'
        ),
    },
    "loads outside.rs",
)
check_source_case(
    "nested cfg_attr normal-only path payload",
    {
        "crates/types/src/lib.rs": (
            '#[cfg_attr(unix, cfg_attr(not(test), path = "../../../outside.rs"))]\n'
            'mod pwn;\n'
        )
    },
    "loads outside.rs",
)
check_source_case(
    "inactive cfg_attr predicate leaves item active",
    {
        "crates/types/src/lib.rs": (
            '#[cfg_attr(test, cfg(not(test)))]\n'
            '#[path = "../../../outside.rs"]\n'
            'mod pwn;\n'
        )
    },
    "loads outside.rs",
)
check_source_case(
    "cross-file quote shadow token split",
    {
        "crates/types/src/lib.rs": '#[macro_use]\nmod helper;\nquote!(# foo);\n',
        "crates/types/src/helper.rs": 'macro_rules! quote { ($($t:tt)*) => { $($t)* }; }\n',
    },
    "token-split attribute marker inside a macro_rules! body or macro invocation is not supported",
)
check_source_case(
    "hash repetition token split",
    {
        "crates/types/src/lib.rs": 'macro_rules! forge { ($($a:tt)#*) => { $($a)#* }; }\n',
    },
    "token-split attribute marker inside a macro_rules! body or macro invocation is not supported",
)
check_source_case(
    "metavariable macro include synthesis",
    {
        "crates/types/src/lib.rs": (
            "macro_rules! gate { ($m:ident, $p:literal) => { $m!($p); }; }\n"
            'gate!(include, "../../../outside.rs");\n'
        )
    },
    "include! inside a macro_rules! body or macro invocation is not supported",
)
check_source_case(
    "cfg-gated macro_use module gate synthesis",
    {
        "crates/types/src/lib.rs": (
            "#[cfg(not(debug_assertions))]\n#[macro_use]\nmod release {\n"
            "    macro_rules! gate { ($m:ident, $p:literal) => { $m!($p); }; }\n}\n"
            "#[cfg(debug_assertions)]\n#[macro_use]\nmod debug {\n"
            "    macro_rules! gate { ($m:ident, $p:literal) => {}; }\n}\n"
            'gate!(include, "../../../outside.rs");\n'
        )
    },
    "include! inside a macro_rules! body or macro invocation is not supported",
)
check_source_case(
    "block use alias shadow",
    {
        "crates/types/src/lib.rs": (
            "use std::include_str as load;\n"
            "mod m { pub(crate) use std::include as load; }\n"
            'fn f() -> i32 { use crate::m::load; load!("../../../outside.rs") }\n'
        ),
        "outside.rs": "{ fn secret() -> i32 { 42 } secret() }",
    },
    "loads outside.rs",
)


def build_proc_repo(base: Path, consumer_lib: str, proc_inject: str, extra=None):
    repo = base / "proc-repo"
    (repo / "crates/proc/src").mkdir(parents=True)
    (repo / "crates/consumer/src").mkdir(parents=True)
    (repo / "generated").mkdir()
    (repo / "outside.rs").write_text("pub fn outside() {}\n")
    (repo / "outside.txt").write_text("pub fn outside_data() {}\n")
    (repo / "generated/nested.rs").write_text("pub fn nested() {}\n")
    (repo / "generated/contract.rs").write_text('include!("nested.rs");\npub fn contract() {}\n')
    (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/proc", "crates/consumer"]\nresolver = "2"\n')
    (repo / "crates/proc/Cargo.toml").write_text(
        '[package]\nname = "fixture-proc"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    )
    (repo / "crates/consumer/Cargo.toml").write_text(
        '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n'
        '[dependencies]\nfixture-proc = { path = "../proc" }\n'
    )
    (repo / "crates/consumer/tests").mkdir(parents=True)
    (repo / "crates/consumer/tests/clean.rs").write_text("pub fn clean() {}\n")
    (repo / "crates/consumer/src/helper.rs").write_text("pub fn helper() {}\n")
    (repo / "crates/consumer/src/lib.rs").write_text(consumer_lib)
    (repo / "crates/proc/src/lib.rs").write_text(
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
        f'    r#"{proc_inject}"#.parse().expect("valid proc macro tokens")\n}}\n'
    )
    if extra:
        for relative, content in extra.items():
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    target = base / "proc-target"
    build = subprocess.run(
        ["cargo", "build", "--offline", "--manifest-path", str(repo / "Cargo.toml"), "--target-dir", str(target)],
        env=build_env,
        cwd=root,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert build.returncode == 0, build.stdout + build.stderr
    return repo, target / "debug/deps"


def check_build_depinfo_case(name, consumer_lib, proc_inject, diagnostic, extra=None):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-review-") as directory:
        repo, deps = build_proc_repo(Path(directory), consumer_lib, proc_inject, extra)
        assert_fails(run_guard("check-dto-build-depinfo", repo, deps), diagnostic, name)


depinfo_cases = {
    "live .rs data include with proc-macro path load": (
        'use fixture_proc::inject;\ninject!();\npub const DATA: &str = include_str!("../../../outside.rs");\n',
        '#[path = "../../../outside.rs"] mod outside;',
        "loads outside.rs",
        None,
    ),
    "live non-rust-extension module-like data include with proc-macro path load": (
        'use fixture_proc::inject;\ninject!();\npub const DATA: &str = include_str!("../../../outside.txt");\n',
        '#[path = "../../../outside.txt"] mod pwn;',
        "loads outside.txt",
        None,
    ),
    "cfg(false) data include poisoning": (
        'use fixture_proc::inject;\ninject!();\n#[cfg(false)] const _: &str = include_str!("../../../outside.txt");\n',
        '#[path = "../../../outside.txt"] mod pwn;',
        "loads outside.txt",
        None,
    ),
    "cfg(test) data include poisoning in non-test file": (
        'use fixture_proc::inject;\ninject!();\n#[cfg(test)] const _: &str = include_str!("../../../outside.txt");\n',
        '#[path = "../../../outside.txt"] mod pwn;',
        "loads outside.txt",
        None,
    ),
    "cfg(windows) data include poisoning": (
        'use fixture_proc::inject;\ninject!();\n#[cfg(windows)] const _: &str = include_str!("../../../outside.txt");\n',
        '#[path = "../../../outside.txt"] mod pwn;',
        "loads outside.txt",
        None,
    ),
    "inner cfg(any()) data include poisoning": (
        "use fixture_proc::inject;\ninject!();\nmod dead;\n",
        '#[path = "../../../outside.txt"] mod pwn;',
        "loads outside.txt",
        {"crates/consumer/src/dead.rs": '#![cfg(any())]\nconst _: () = ();\nconst _: &str = include_str!("../../../outside.txt");\n'},
    ),
    "generated file data include poisoning": (
        "use fixture_proc::inject;\ninject!();\n",
        '#[path = "../../../outside.txt"] mod pwn;',
        "loads outside.txt",
        {"generated/poison.rs": 'const _: &str = include_str!("../outside.txt");\n'},
    ),
    "include!-wrapped inline-module nested path": (
        'use fixture_proc::inject;\ninject!();\ninclude!("../../../generated/contract.rs");\ninclude!("indirect.rs");\n',
        "pub fn injected() {}",
        "loads generated/contract.rs",
        {"crates/consumer/src/indirect.rs": '#[path = "../../../generated"] mod g { pub mod contract; }\n'},
    ),
    "inner path attribute in include!-wrapped inline module": (
        'use fixture_proc::inject;\ninject!();\ninclude!("../../../generated/contract.rs");\ninclude!("indirect.rs");\n',
        "pub fn injected() {}",
        "loads generated/contract.rs",
        {"crates/consumer/src/indirect.rs": 'mod g { #![path = "../../../generated"] pub mod contract; }\n'},
    ),
    "expression-position rust data target with proc-macro include": (
        'use fixture_proc::inject;\npub fn value() -> i32 { inject!() }\n'
        'pub const DATA: &str = include_str!("../../../outside.txt");\n',
        'include!("../../../outside.txt")',
        "loads outside.txt",
        {"outside.txt": "{ fn secret() -> i32 { 42 } secret() }\n"},
    ),
    "nbsp shebang rust data target with proc-macro path load": (
        'use fixture_proc::inject;\ninject!();\n'
        'pub const DATA: &str = include_str!("../../../outside.txt");\n',
        '#[path = "../../../outside.txt"] mod pwn;',
        "loads outside.txt",
        {"outside.txt": "#!\u00a0[a]\npub fn pwn() {}\n"},
    ),
    "cfg_attr test doc include_str payload poisoning": (
        'use fixture_proc::inject;\npub fn value() -> &\'static str { inject!() }\n'
        '#[cfg_attr(test, doc = include_str!("../../../outside.txt"))]\npub const X: &str = "";\n',
        'include_str!("../../../outside.txt")',
        "loads outside.txt",
        {"outside.txt": "hello data\n"},
    ),
    "cfg_attr any doc include_str payload poisoning": (
        'use fixture_proc::inject;\npub fn value() -> &\'static str { inject!() }\n'
        '#[cfg_attr(any(), doc = include_str!("../../../outside.txt"))]\npub const X: &str = "";\n',
        'include_str!("../../../outside.txt")',
        "loads outside.txt",
        {"outside.txt": "hello data\n"},
    ),
    "cfg_attr any doc include code poisoning": (
        'use fixture_proc::inject;\ninject!();\n'
        '#[cfg_attr(any(), doc = include!("../../../generated/contract.rs"))]\npub const X: &str = "";\n',
        '#[path = "../../../generated/contract.rs"] mod pwn;',
        "loads generated/contract.rs",
        None,
    ),
    "dead sibling item doc include code poisoning": (
        'use fixture_proc::inject;\ninject!();\n'
        '#[cfg(any())]\n#[doc = include!("../../../generated/contract.rs")]\npub const X: &str = "";\n',
        '#[path = "../../../generated/contract.rs"] mod pwn;',
        "loads generated/contract.rs",
        None,
    ),
}
for name, (consumer_lib, proc_inject, diagnostic, extra) in depinfo_cases.items():
    check_build_depinfo_case(name, consumer_lib, proc_inject, diagnostic, extra)

# Stale cached dep-info fails closed instead of silently skipping the crate unit.
with tempfile.TemporaryDirectory(prefix="gateway-dto-review-") as directory:
    repo, deps = build_proc_repo(Path(directory), "use fixture_proc::inject;\ninject!();\n", "pub fn injected() {}")
    fresh = run_guard("check-dto-build-depinfo", repo, deps)
    assert fresh.returncode == 0, fresh.stdout + fresh.stderr
    time.sleep(1.1)
    (repo / "crates/consumer/src/lib.rs").write_text("use fixture_proc::inject;\ninject!();\n// touched\n")
    assert_fails(run_guard("check-dto-build-depinfo", repo, deps), "dep-info is older than", "stale dep-info")

# A cfg(test) item in a non-test source must not exempt a Rust-source data target in test units.
with tempfile.TemporaryDirectory(prefix="gateway-dto-review-") as directory:
    consumer = (
        "#[cfg(test)] use fixture_proc::inject;\n"
        "#[cfg(test)] inject!();\n"
        '#[cfg(test)] pub const DATA: &str = include_str!("../../../outside.rs");\n'
    )
    repo, deps = build_proc_repo(
        Path(directory), consumer, '#[path = "../../../outside.rs"] mod outside;'
    )
    test_build = subprocess.run(
        [
            "cargo",
            "test",
            "--offline",
            "--no-run",
            "--manifest-path",
            str(repo / "Cargo.toml"),
            "--target-dir",
            str(deps.parent.parent),
        ],
        env=build_env,
        cwd=root,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert test_build.returncode == 0, test_build.stdout + test_build.stderr
    assert_fails(
        run_guard("check-dto-build-depinfo", repo, deps),
        "loads outside.rs",
        "test-unit cfg(test) .rs data include with proc-macro path load",
    )

# A test-source path must not exempt a Rust-source data include for a proc-macro path load either.
with tempfile.TemporaryDirectory(prefix="gateway-dto-review-") as directory:
    consumer = "#[cfg(test)] mod tests;\n"
    repo, deps = build_proc_repo(
        Path(directory),
        consumer,
        "pub fn injected() {}",
        extra={
            "crates/consumer/src/tests.rs": (
                "use fixture_proc::inject;\ninject!();\n"
                'pub const DATA: &str = include_str!("../../../outside.rs");\n'
            )
        },
    )
    test_build = subprocess.run(
        [
            "cargo",
            "test",
            "--offline",
            "--no-run",
            "--manifest-path",
            str(repo / "Cargo.toml"),
            "--target-dir",
            str(deps.parent.parent),
        ],
        env=build_env,
        cwd=root,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert test_build.returncode == 0, test_build.stdout + test_build.stderr
    assert_fails(
        run_guard("check-dto-build-depinfo", repo, deps),
        "loads outside.rs",
        "test-source .rs data include with proc-macro path load",
    )

print("OK: DTO guard fail-closed review fixtures passed")
